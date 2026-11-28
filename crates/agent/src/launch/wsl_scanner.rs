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

/// How the scanner starts its message when it cannot see the processes.
#[cfg(any(target_os = "linux", test))]
pub(crate) const BLIND_REFUSAL: &str = "wsl-scan: cannot scan the processes";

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
    /// The watched path the image matched through when the image is that
    /// path's resolved form (a link, or `..` in the path) and not the path
    /// as it was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched: Option<String>,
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

/// The most watched paths one request is scanned for; the rest are left out.
#[cfg(any(target_os = "linux", all(test, unix)))]
const MAX_WATCHED_PATHS: usize = 256;

/// How long the subcommand may run before it ends itself: shorter than the
/// time the daemon gives the call, so that a scanner that hangs does not
/// outlive the call by long.
#[cfg(target_os = "linux")]
pub(crate) const SCANNER_DEADLINE_SECONDS: u32 = 10;

/// What `readlink` on `/proc/<pid>/exe` appends when the file was replaced
/// or removed while the process runs (an update of the program).
#[cfg(any(target_os = "linux", all(test, unix)))]
const DELETED_SUFFIX: &str = " (deleted)";

/// Scans for the processes and, when asked, the posture.
#[cfg(all(test, unix))]
pub(crate) fn scan(request: &ScanRequest, env: &ScanEnv) -> ScanAnswer {
    scan_and_blindness(request, env).0
}

/// [`scan`], and why its answer would say nothing about the processes: the
/// scanner cannot read the process list or its own user namespace.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn scan_and_blindness(request: &ScanRequest, env: &ScanEnv) -> (ScanAnswer, Option<String>) {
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
        if watched.contains(&path) {
            continue;
        }
        if watched.len() >= MAX_WATCHED_PATHS {
            errors.push(format!(
                "more than {MAX_WATCHED_PATHS} watched paths; the rest are not scanned"
            ));
            break;
        }
        watched.push(path);
    }
    let (processes, blind) = if watched.is_empty() {
        (Vec::new(), None)
    } else {
        scan_processes(env.proc_root, &match_targets(&watched), &mut errors)
    };
    let launchers = request.posture.then(|| LauncherPosture {
        paths: watched
            .iter()
            .map(|path| (path.clone(), path_state(Path::new(path))))
            .collect(),
        programs: launchers,
    });
    let answer = ScanAnswer {
        version: SCAN_VERSION,
        agentdesktop_version: env.agentdesktop_version.to_owned(),
        processes,
        launchers,
        errors,
    };
    (answer, blind)
}

/// What an image is compared with: each watched path as it was asked for,
/// then the resolved form of each one that resolves to another path, with
/// the path it came from. Resolved once per request.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn match_targets(watched: &[String]) -> Vec<(String, Option<String>)> {
    let mut targets: Vec<(String, Option<String>)> =
        watched.iter().map(|path| (path.clone(), None)).collect();
    for path in watched {
        let Ok(resolved) = std::fs::canonicalize(path) else {
            continue;
        };
        let Some(resolved) = resolved.to_str() else {
            continue;
        };
        if resolved != path && !targets.iter().any(|(target, _)| target == resolved) {
            targets.push((resolved.to_owned(), Some(path.clone())));
        }
    }
    targets
}

/// The processes under `proc_root` whose executable is one of `targets`,
/// and why the scan is blind when it is. A process that cannot be
/// identified (no executable, no start time, no uid) is skipped: it is gone
/// or a kernel thread.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn scan_processes(
    proc_root: &Path,
    targets: &[(String, Option<String>)],
    errors: &mut Vec<String>,
) -> (Vec<ScannedProcess>, Option<String>) {
    let entries = match std::fs::read_dir(proc_root) {
        Ok(entries) => entries,
        Err(error) => {
            let message = format!("read {}: {error}", proc_root.display());
            errors.push(message.clone());
            return (Vec::new(), Some(message));
        }
    };
    let (own_namespace, blind) = match std::fs::read_link(proc_root.join("self/ns/user")) {
        Ok(namespace) => (Some(namespace), None),
        Err(error) => {
            // Without its own namespace the scanner cannot tell a box from
            // the distro: every process counts as boxed, and that is said.
            let message = format!("read the scanner's own user namespace: {error}");
            errors.push(message.clone());
            (None, Some(message))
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
        let Some((_, matched)) = targets.iter().find(|(target, _)| target == image) else {
            continue;
        };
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
            matched: matched.clone(),
        });
    }
    processes.sort_by_key(|process| process.pid);
    (processes, blind)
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

    use std::os::unix::fs::OpenOptionsExt;

    let profile = super::profile::program_profile(program)?;
    let path = launcher_dir.join(profile.exe_name.trim_end_matches(".exe"));
    // Looked at before it is opened: a FIFO would block the open, and a
    // device can act on it. Only a regular file is a launcher.
    let metadata = std::fs::metadata(&path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let (is_wsl_launcher, executable) = if metadata.len() > LAUNCHER_READ_LIMIT {
        (false, None)
    } else {
        // Non-blocking, in case the file was swapped since it was looked at.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(&path)
            .ok()
            .filter(|file| file.metadata().is_ok_and(|metadata| metadata.is_file()));
        let mut bytes = Vec::new();
        match file.map(|file| file.take(LAUNCHER_READ_LIMIT).read_to_end(&mut bytes)) {
            Some(Ok(_)) => wsl_launcher(&String::from_utf8_lossy(&bytes)),
            _ => (false, None),
        }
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

/// An absolute path of a sane length, without control, invisible or
/// direction-changing characters (it is shown in daemon-info as it is).
pub(crate) fn launch_path_ok(path: &str) -> bool {
    path.starts_with('/') && path.len() <= MAX_PATH_BYTES && !path.chars().any(hidden_or_control)
}

/// Characters that change how text reads without showing: controls, line
/// and paragraph separators and other whitespace than the space, zero-width
/// characters and marks, and bidirectional embeddings, overrides and
/// isolates.
pub(crate) fn hidden_or_control(ch: char) -> bool {
    ch.is_control()
        || (ch.is_whitespace() && ch != ' ')
        || matches!(ch,
            '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{feff}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}')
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
/// line that is no request this scanner knows, or a scan that cannot see the
/// processes (an answer would read as "nothing found"); the caller prints it
/// to standard error and exits non-zero.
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
    let (answer, blind) = scan_and_blindness(&request, env);
    if let Some(reason) = blind {
        return Err(format!("{BLIND_REFUSAL}: {reason}"));
    }
    serde_json::to_string(&answer).map_err(|error| format!("wsl-scan: encode the answer: {error}"))
}

/// The `wsl-scan` subcommand: ends itself after
/// [`SCANNER_DEADLINE_SECONDS`], refuses to run from a binary that is not
/// root-owned or that others can write, reads one line from standard input,
/// writes the answer to standard output and returns the exit code.
#[cfg(target_os = "linux")]
pub(crate) fn run_stdio() -> i32 {
    use std::io::Write;

    arm_deadline(SCANNER_DEADLINE_SECONDS);
    if let Err(message) = own_binary_check() {
        eprintln!("{message}");
        return 1;
    }
    let line = match read_request() {
        Ok(line) => line,
        Err(error) => {
            eprintln!("wsl-scan: read the request: {error}");
            return 2;
        }
    };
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
            if message.starts_with(BLIND_REFUSAL) {
                1
            } else {
                2
            }
        }
    }
}

/// `SIGALRM` after `seconds`: its default action ends the process, also
/// one blocked in a read.
#[cfg(target_os = "linux")]
fn arm_deadline(seconds: u32) {
    // The disposition and the mask are inherited across exec: whoever
    // started the scanner may have ignored or blocked SIGALRM. Both are
    // reset first, so that the alarm does end the process.
    // SAFETY: plain system calls on this process's own signal state; the
    // set is initialised by sigemptyset before it is used.
    unsafe {
        libc::signal(libc::SIGALRM, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGALRM);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::alarm(seconds);
    }
}

/// The one request line from standard input, at most
/// [`REQUEST_READ_LIMIT`] bytes.
#[cfg(target_os = "linux")]
fn read_request() -> std::io::Result<String> {
    use std::io::{BufRead, Read};

    let mut line = String::new();
    let stdin = std::io::stdin();
    let mut input = std::io::BufReader::new(stdin.lock().take(REQUEST_READ_LIMIT));
    input.read_line(&mut line)?;
    Ok(line)
}

/// The scanner runs as root in the distro: its own binary must be owned by
/// root and writable by nobody else.
#[cfg(target_os = "linux")]
fn own_binary_check() -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    // The name, for the message only.
    let path = std::env::current_exe().unwrap_or_else(|_| "/proc/self/exe".into());
    // The file this process runs, not whatever has that name now (after an
    // update the name may point to a new file, or the old one is deleted).
    let metadata = std::fs::metadata("/proc/self/exe")
        .map_err(|error| format!("{OWNER_REFUSAL}: {}: {error}", path.display()))?;
    binary_owner_ok(&path, metadata.uid(), metadata.mode())
}

/// How the scanner starts its message when its own binary is not safe to
/// run as root.
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) const OWNER_REFUSAL: &str = "wsl-scan: refusing to run as root";

/// Whether a binary of owner `uid` and permission `mode` may run as root.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn binary_owner_ok(path: &Path, uid: u32, mode: u32) -> Result<(), String> {
    if uid != 0 {
        return Err(format!(
            "{OWNER_REFUSAL}: {} is not owned by root (install agentdesktop at a root-owned path such as /usr/bin/agentdesktop)",
            path.display()
        ));
    }
    if mode & 0o022 != 0 {
        return Err(format!(
            "{OWNER_REFUSAL}: {} is writable by group or others",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
