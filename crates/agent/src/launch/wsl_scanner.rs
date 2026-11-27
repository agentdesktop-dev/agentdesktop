//! The scanner a WSL distro runs for the Windows daemon (`agentdesktop
//! wsl-scan`): one JSON line in, one JSON line out. It reports the processes
//! that run a watched executable, whether each is in a box, and (when asked)
//! the posture of the launchers and the watched paths. No network, no state.
//!
//! The scanner and the daemon's use of its answer are separate: the daemon
//! side is in [`super::wsl_scan`].

use std::collections::BTreeMap;
#[cfg(any(target_os = "linux", all(test, unix)))]
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The version of the request and the answer.
pub(crate) const SCAN_VERSION: u32 = 1;

/// How the scanner starts its message when it refuses a request of another
/// version: the daemon reads it as a scanner older than itself.
pub(crate) const VERSION_REFUSAL: &str = "wsl-scan: unsupported request version";

/// The one line the daemon writes to the scanner's standard input.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScanRequest {
    pub version: u32,
    /// Also report the posture of launchers and watched paths.
    #[serde(default)]
    pub posture: bool,
    #[serde(default)]
    pub watch: Vec<WatchProgram>,
}

/// One program and the executable paths watched for it.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WatchProgram {
    /// The launch id: `claude-code`, `opencode` or `copilot`.
    pub program: String,
    #[serde(default)]
    pub paths: Vec<String>,
}

/// The one line the scanner writes to its standard output.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScanAnswer {
    pub version: u32,
    #[serde(default)]
    pub agentdesktop_version: String,
    /// Every process whose executable is a watched path or the executable
    /// of a WSL launcher of a watched program.
    #[serde(default)]
    pub processes: Vec<ScannedProcess>,
    /// Present when the request asked for the posture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launchers: Option<LauncherPosture>,
    #[serde(default)]
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScannedProcess {
    pub pid: u32,
    /// Start time in clock ticks since boot: with the pid, one process.
    pub start_ticks: u64,
    /// The executable the process runs.
    pub image: String,
    /// The real user id of the process.
    pub uid: u32,
    /// The process is in another user namespace than the scanner: it is in
    /// a box. A process whose namespace cannot be read counts as boxed.
    pub boxed: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LauncherPosture {
    /// By program id. A program whose launcher file does not exist has no
    /// entry.
    #[serde(default)]
    pub programs: BTreeMap<String, LauncherInfo>,
    /// By path: every watched path and every launcher executable.
    #[serde(default)]
    pub paths: BTreeMap<String, PathState>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LauncherInfo {
    /// The launcher file, in the launcher directory.
    pub path: String,
    /// The file hands the launch to the helper (`wsl-run`).
    pub is_wsl_launcher: bool,
    /// The program executable the launcher names with `--executable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PathState {
    pub present: bool,
    /// Owned by uid 0.
    pub root_owned: bool,
    /// Writable by an account other than root.
    pub user_writable: bool,
}

/// What the scanner reads from its host; a test points both at a fixture.
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) struct ScanEnv<'a> {
    /// `/proc`.
    pub proc_root: &'a Path,
    /// `/usr/local/bin`: where the launchers are looked for.
    pub launcher_dir: &'a Path,
    pub agentdesktop_version: &'a str,
}

/// The most a launcher file is read: the packaged ones are well under 2 KiB.
#[cfg(any(target_os = "linux", all(test, unix)))]
const LAUNCHER_READ_LIMIT: u64 = 64 * 1024;

/// The most of standard input the subcommand reads for its one request.
#[cfg(target_os = "linux")]
const REQUEST_READ_LIMIT: u64 = 1024 * 1024;

/// What `readlink` on `/proc/<pid>/exe` appends when the file was replaced
/// or removed while the process runs (an update of the program).
#[cfg(any(target_os = "linux", all(test, unix)))]
const DELETED_SUFFIX: &str = " (deleted)";

/// Scans for the processes and, when asked, the posture.
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) fn scan(request: &ScanRequest, env: &ScanEnv) -> ScanAnswer {
    let mut errors = Vec::new();
    let launchers: BTreeMap<String, LauncherInfo> = request
        .watch
        .iter()
        .filter_map(|program| {
            launcher_info(&program.program, env.launcher_dir)
                .map(|info| (program.program.clone(), info))
        })
        .collect();
    // Every watched path, the request's first, then the launchers'.
    let mut watched: Vec<String> = Vec::new();
    let launcher_paths = launchers
        .values()
        .filter_map(|info| info.executable.clone());
    for path in request
        .watch
        .iter()
        .flat_map(|program| program.paths.iter().cloned())
        .chain(launcher_paths)
    {
        if !watched.contains(&path) {
            watched.push(path);
        }
    }
    let processes = if watched.is_empty() {
        Vec::new()
    } else {
        scan_processes(env.proc_root, &watched, &mut errors)
    };
    let launchers = request.posture.then(|| LauncherPosture {
        paths: watched
            .iter()
            .map(|path| (path.clone(), path_state(Path::new(path))))
            .collect(),
        programs: launchers,
    });
    ScanAnswer {
        version: SCAN_VERSION,
        agentdesktop_version: env.agentdesktop_version.to_owned(),
        processes,
        launchers,
        errors,
    }
}

/// The processes under `proc_root` whose executable is one of `watched`.
/// A process that cannot be identified (no executable, no start time, no
/// uid) is skipped: it is gone or a kernel thread.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn scan_processes(
    proc_root: &Path,
    watched: &[String],
    errors: &mut Vec<String>,
) -> Vec<ScannedProcess> {
    let entries = match std::fs::read_dir(proc_root) {
        Ok(entries) => entries,
        Err(error) => {
            errors.push(format!("read {}: {error}", proc_root.display()));
            return Vec::new();
        }
    };
    let own_namespace = match std::fs::read_link(proc_root.join("self/ns/user")) {
        Ok(namespace) => Some(namespace),
        Err(error) => {
            // Without its own namespace the scanner cannot tell a box from
            // the distro: every process counts as boxed, and that is said.
            errors.push(format!("read the scanner's own user namespace: {error}"));
            None
        }
    };
    let mut processes = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .filter(|name| !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path();
        let Ok(exe) = std::fs::read_link(dir.join("exe")) else {
            continue;
        };
        let exe = exe.to_string_lossy();
        let image = exe.strip_suffix(DELETED_SUFFIX).unwrap_or(&exe);
        if !watched.iter().any(|path| path == image) {
            continue;
        }
        let Some(start_ticks) = std::fs::read_to_string(dir.join("stat"))
            .ok()
            .and_then(|stat| start_ticks(&stat))
        else {
            continue;
        };
        let Some(uid) = std::fs::read_to_string(dir.join("status"))
            .ok()
            .and_then(|status| real_uid(&status))
        else {
            continue;
        };
        let boxed = match std::fs::read_link(dir.join("ns/user")) {
            Ok(namespace) => own_namespace.as_ref() != Some(&namespace),
            Err(error) => {
                // Not counted, like a native process whose token cannot be
                // read; said unless the process has simply ended.
                if std::fs::symlink_metadata(&dir).is_ok() {
                    errors.push(format!("pid {pid}: read its user namespace: {error}"));
                }
                true
            }
        };
        processes.push(ScannedProcess {
            pid,
            start_ticks,
            image: image.to_owned(),
            uid,
            boxed,
        });
    }
    processes.sort_by_key(|process| process.pid);
    processes
}

/// Field 22 of `/proc/<pid>/stat`, read after the last `)` so that a
/// command name with spaces or parentheses does not shift the fields.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn start_ticks(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    // `rest` starts with field 3 (the state).
    rest.split_whitespace().nth(22 - 3)?.parse().ok()
}

/// The real uid: the first number of the `Uid:` line of `/proc/<pid>/status`.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn real_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The launcher of `program` in `launcher_dir`: the file named like the
/// program's executable. `None` when there is no such file.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn launcher_info(program: &str, launcher_dir: &Path) -> Option<LauncherInfo> {
    use std::io::Read;

    let profile = super::profile::program_profile(program)?;
    let path = launcher_dir.join(profile.exe_name.trim_end_matches(".exe"));
    let file = std::fs::File::open(&path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    let read = file.take(LAUNCHER_READ_LIMIT).read_to_end(&mut bytes);
    let (is_wsl_launcher, executable) = match read {
        Ok(_) => wsl_launcher(&String::from_utf8_lossy(&bytes)),
        Err(_) => (false, None),
    };
    Some(LauncherInfo {
        path: path.to_string_lossy().into_owned(),
        is_wsl_launcher,
        executable,
    })
}

/// Whether a launcher text hands the launch to the helper (a script whose
/// command line runs `wsl-run` with `--launcher`), and the `--executable`
/// it names, if any. A native launcher (`run --wait`) and a script that
/// execs the program are no WSL launchers.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn wsl_launcher(text: &str) -> (bool, Option<String>) {
    if !text.starts_with("#!") {
        return (false, None);
    }
    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        let words = shell_words(line);
        let Some(run) = words.iter().position(|word| word == "wsl-run") else {
            continue;
        };
        let after = &words[run + 1..];
        if !after.iter().any(|word| word == "--launcher") {
            continue;
        }
        let executable = after
            .iter()
            .position(|word| word == "--executable")
            .and_then(|index| after.get(index + 1))
            .filter(|path| launch_path_ok(path))
            .cloned();
        return (true, executable);
    }
    (false, None)
}

/// The words of one shell line, with single and double quotes removed;
/// enough for the packaged launchers, not a shell.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn shell_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quote = None;
    for ch in line.chars() {
        match (quote, ch) {
            (Some(open), _) if ch == open => quote = None,
            (Some(_), _) => word.push(ch),
            (None, '"' | '\'') => {
                quote = Some(ch);
                in_word = true;
            }
            (None, _) if ch.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            (None, _) => {
                word.push(ch);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(word);
    }
    words
}

/// An absolute path without control characters, of a sane length.
pub(crate) fn launch_path_ok(path: &str) -> bool {
    path.starts_with('/') && path.len() <= MAX_PATH_BYTES && !path.chars().any(char::is_control)
}

/// The longest path the scan handles, in bytes: Linux's `PATH_MAX`.
pub(crate) const MAX_PATH_BYTES: usize = 4096;

/// Whether `path` is there, owned by root, and writable by another account.
/// The parent directories are not looked at.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn path_state(path: &Path) -> PathState {
    use std::os::unix::fs::MetadataExt;

    match std::fs::metadata(path) {
        Ok(metadata) => {
            let mode = metadata.mode();
            let root_owned = metadata.uid() == 0;
            PathState {
                present: true,
                root_owned,
                user_writable: mode & 0o022 != 0 || (!root_owned && mode & 0o200 != 0),
            }
        }
        Err(_) => PathState::default(),
    }
}

/// One request line to one answer line (without the newline). An error is a
/// line that is no request this scanner knows; the caller prints it to
/// standard error and exits non-zero.
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) fn answer_line(input: &str, env: &ScanEnv) -> Result<String, String> {
    let request: ScanRequest = serde_json::from_str(input.trim_end_matches(['\r', '\n']))
        .map_err(|error| format!("wsl-scan: the request is not one this scanner reads: {error}"))?;
    if request.version != SCAN_VERSION {
        return Err(format!(
            "{VERSION_REFUSAL} {} (this scanner speaks version {SCAN_VERSION})",
            request.version
        ));
    }
    serde_json::to_string(&scan(&request, env))
        .map_err(|error| format!("wsl-scan: encode the answer: {error}"))
}

/// The `wsl-scan` subcommand: reads one line from standard input, writes the
/// answer to standard output and returns the exit code.
#[cfg(target_os = "linux")]
pub(crate) fn run_stdio() -> i32 {
    use std::io::{BufRead, Read, Write};

    let mut line = String::new();
    let stdin = std::io::stdin();
    let mut input = std::io::BufReader::new(stdin.lock().take(REQUEST_READ_LIMIT));
    if let Err(error) = input.read_line(&mut line) {
        eprintln!("wsl-scan: read the request: {error}");
        return 2;
    }
    let env = ScanEnv {
        proc_root: Path::new("/proc"),
        launcher_dir: Path::new("/usr/local/bin"),
        agentdesktop_version: env!("CARGO_PKG_VERSION"),
    };
    match answer_line(&line, &env) {
        Ok(answer) => {
            let mut stdout = std::io::stdout().lock();
            if writeln!(stdout, "{answer}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                return 1;
            }
            0
        }
        Err(message) => {
            eprintln!("{message}");
            2
        }
    }
}

#[cfg(test)]
mod tests;
