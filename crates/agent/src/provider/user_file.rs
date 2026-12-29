//! Bounded reads of files that other users control.
//!
//! The daemon commonly runs as root and reads configuration from every user's
//! home. A user can replace any of those files with a FIFO (which blocks
//! `open` and `read` forever), a symlink to a device such as `/dev/zero`, or
//! a huge sparse file, so reads here only accept regular files and stop at a
//! size cap instead of trusting the file to end.
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

/// The largest configuration file read. Generous because some tools keep
/// history in the same file as their settings (`~/.claude.json`).
pub(super) const MAX_CONFIG_BYTES: u64 = 32 * 1024 * 1024;

/// The largest manifest or front-matter document (`package.json`, `SKILL.md`)
/// read.
pub(super) const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// The deepest JSON5 nesting parsed. `json5` recurses without a limit, so a
/// deeply nested document would overflow the daemon's stack; `serde_json`
/// stops at 128 and this matches it.
const MAX_JSON5_DEPTH: usize = 128;

/// Opens `path` for reading only if it is a regular file (following
/// symlinks). On Unix the open does not block on a FIFO.
///
/// On Windows a path, or a link it follows, can name a named pipe
/// (`\\.\pipe\...`), which `metadata().is_file()` does not rule out: it only
/// looks at the directory and reparse-point attributes. Opening a pipe
/// connects to whoever serves it, so the open allows the server only
/// anonymous access to this process's identity (the default would let it
/// impersonate the daemon, SYSTEM included), and anything but a disk file is
/// refused before it is read: a read would wait for the server to write.
pub(super) fn open_regular(path: &Path) -> io::Result<File> {
    let file = open_options().open(path)?;
    #[cfg(windows)]
    if !is_disk_file(&file) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not a regular file: {}", path.display()),
        ));
    }
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not a regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// How [`open_regular`] opens a path: for reading, without blocking on a
/// FIFO, and without letting a pipe server act as this process.
fn open_options() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO without a writer would otherwise block the open itself.
        options.custom_flags(libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // SECURITY_ANONYMOUS; setting any quality-of-service flags also sets
        // SECURITY_SQOS_PRESENT, without which a pipe server may impersonate
        // the client.
        const SECURITY_ANONYMOUS: u32 = 0;
        options.security_qos_flags(SECURITY_ANONYMOUS);
    }
    options
}

/// Whether `file` is a file on disk, not a pipe, console or other character
/// device.
#[cfg(windows)]
fn is_disk_file(file: &File) -> bool {
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};

    // SAFETY: the handle is open for the duration of the call.
    unsafe { GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK }
}

/// Reads a regular file of at most `max_bytes`.
pub(super) fn read(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = open_regular(path)?;
    let mut contents = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut contents)?;
    if contents.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds {max_bytes} bytes: {}", path.display()),
        ));
    }
    Ok(contents)
}

/// Reads a UTF-8 regular file of at most `max_bytes`.
pub(super) fn read_to_string(path: &Path, max_bytes: u64) -> io::Result<String> {
    String::from_utf8(read(path, max_bytes)?)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Reads a configuration file; see [`MAX_CONFIG_BYTES`].
pub(super) fn read_config(path: &Path) -> io::Result<Vec<u8>> {
    read(path, MAX_CONFIG_BYTES)
}

/// Reads a UTF-8 configuration file; see [`MAX_CONFIG_BYTES`].
pub(super) fn read_config_string(path: &Path) -> io::Result<String> {
    read_to_string(path, MAX_CONFIG_BYTES)
}

/// Parses JSON5 (or JSONC) after checking its nesting depth, which `json5`
/// itself does not limit. A leading byte-order mark is ignored.
pub(super) fn parse_json5<T: serde::de::DeserializeOwned>(contents: &str) -> anyhow::Result<T> {
    let contents = contents.trim_start_matches('\u{feff}');
    anyhow::ensure!(
        json5_depth_within(contents, MAX_JSON5_DEPTH),
        "JSON5 document nests deeper than {MAX_JSON5_DEPTH} levels"
    );
    Ok(json5::from_str(contents)?)
}

/// Whether the arrays and objects in `contents` nest at most `max_depth`
/// deep, skipping brackets inside strings and comments.
fn json5_depth_within(contents: &str, max_depth: usize) -> bool {
    let mut depth = 0_usize;
    let mut chars = contents.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '[' | '{' => {
                depth += 1;
                if depth > max_depth {
                    return false;
                }
            }
            ']' | '}' => depth = depth.saturating_sub(1),
            '"' | '\'' => {
                while let Some(next) = chars.next() {
                    match next {
                        '\\' => {
                            chars.next();
                        }
                        _ if next == c => break,
                        _ => {}
                    }
                }
            }
            '/' => match chars.peek() {
                Some('/') => {
                    for next in chars.by_ref() {
                        if next == '\n' {
                            break;
                        }
                    }
                }
                Some('*') => {
                    chars.next();
                    let mut previous = '\0';
                    for next in chars.by_ref() {
                        if previous == '*' && next == '/' {
                            break;
                        }
                        previous = next;
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::Value;

    use super::{json5_depth_within, parse_json5, read, read_config};

    #[test]
    fn reads_small_regular_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("settings.json");
        fs::write(&path, b"{}").unwrap();

        assert_eq!(read_config(&path).unwrap(), b"{}");
    }

    #[test]
    fn rejects_files_over_the_cap() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("settings.json");
        fs::write(&path, vec![b' '; 17]).unwrap();

        assert!(read(&path, 16).is_err());
        assert_eq!(read(&path, 17).unwrap().len(), 17);
    }

    #[test]
    fn rejects_directories() {
        let directory = tempfile::tempdir().unwrap();

        assert!(read_config(directory.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_fifo_without_blocking() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".claude.json");
        let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `name` is a valid null-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

        // Without a writer, a blocking open would never return.
        assert!(read_config(&path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_symlink_to_a_device() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".claude.json");
        std::os::unix::fs::symlink("/dev/zero", &path).unwrap();

        assert!(read_config(&path).is_err());
    }

    #[cfg(windows)]
    fn test_pipe_name() -> std::path::PathBuf {
        std::path::PathBuf::from(format!(
            r"\\.\pipe\agentdesktop-test-{:016x}",
            rand::random::<u64>()
        ))
    }

    /// A named pipe is refused rather than read: a read would wait for its
    /// server to write.
    #[cfg(windows)]
    #[tokio::test]
    async fn rejects_a_named_pipe_without_blocking() {
        use std::time::Duration;

        use tokio::net::windows::named_pipe::ServerOptions;

        let path = test_pipe_name();
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&path)
            .unwrap();
        let hold = tokio::spawn(async move {
            server.connect().await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let read = tokio::task::spawn_blocking({
            let path = path.clone();
            move || read_config(&path)
        });
        let error = tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .expect("reading a pipe must not wait for its server")
            .unwrap()
            .expect_err("a named pipe is not a regular file");
        assert!(error.to_string().contains("not a regular file"), "{error}");
        hold.abort();
    }

    /// A pipe server that a path leads the daemon to cannot impersonate it:
    /// the daemon may be SYSTEM.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_pipe_server_cannot_impersonate_the_reader() {
        use std::os::windows::io::AsRawHandle;

        use tokio::net::windows::named_pipe::ServerOptions;
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            Security::{RevertToSelf, TOKEN_QUERY},
            System::{
                Pipes::ImpersonateNamedPipeClient,
                Threading::{GetCurrentThread, OpenThreadToken},
            },
        };

        let path = test_pipe_name();
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&path)
            .unwrap();
        // Opened the way discovery opens files, and kept open while the
        // server looks.
        let client = super::open_options().open(&path).unwrap();
        server.connect().await.unwrap();

        let usable_token = tokio::task::spawn_blocking(move || {
            // SAFETY: server is a connected pipe handle for these calls; the
            // thread reverts before it returns.
            unsafe {
                if ImpersonateNamedPipeClient(server.as_raw_handle()) == 0 {
                    return false;
                }
                // An anonymous client's token cannot be opened at all.
                let mut token = std::ptr::null_mut();
                let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0;
                RevertToSelf();
                if opened {
                    CloseHandle(token);
                }
                opened
            }
        })
        .await
        .unwrap();
        drop(client);
        assert!(!usable_token, "the pipe server got a token for the reader");
    }

    #[test]
    fn limits_json5_nesting() {
        let nested = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(parse_json5::<Value>(&nested).is_err());

        let shallow = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert!(parse_json5::<Value>(&shallow).is_ok());
    }

    #[test]
    fn json5_depth_ignores_brackets_in_strings_and_comments() {
        let document = "{ // [[[\n a: '[[[', b: \"{{\\\"{\", /* {{{ */ c: [1] }";
        assert!(json5_depth_within(document, 2));
        assert!(!json5_depth_within(document, 1));
        // Closing brackets in strings cannot hide real nesting.
        let disguised = "[\"]\"".repeat(10) + &"]".repeat(10);
        assert!(!json5_depth_within(&disguised, 5));
    }
}
