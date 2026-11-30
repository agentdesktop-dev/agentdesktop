//! The Windows daemon's side of the violation scan in WSL 2 distros: which
//! distros are running, which of them may be called, the call to each one's
//! scanner, the cadence, the rule that turns a scanner's answer into
//! violations, and what the launches of a distro add to the watch list.
//!
//! Everything the scan does to the machine goes through a trait or a
//! closure (`wsl.exe`, the registry, the clock), so the whole of it runs on
//! any platform. The scanner itself is in [`super::wsl_scanner`].

// Only a Windows daemon runs the scan; on other systems the tests use it.
// The Windows build (checked with clippy for that target) has no exception.
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use agentdesktop_core::config::{ContainmentMode, ContainmentPolicy, DaemonConfig};
use agentdesktop_core::model::{WslPathPosture, WslPathSource, WslScannerState};

use super::wrap::ViolationLedger;
use super::wsl_scanner::{
    LauncherInfo, LauncherPosture, MAX_PATH_BYTES, SCAN_VERSION, ScanAnswer, ScanRequest,
    ScannedProcess, VERSION_REFUSAL, WatchProgram, hidden_or_control, launch_path_ok,
};

/// How often violations are looked for: above the idle time of a distro
/// (16 s), so that a scan never keeps a distro running.
pub(crate) const WSL_VIOLATION_INTERVAL: Duration = Duration::from_secs(60);
/// How often the posture of a distro is asked for, besides its first scan
/// after it appeared in the running list.
pub(crate) const WSL_POSTURE_INTERVAL: Duration = Duration::from_secs(3600);
/// How long one call into a distro may take before it is killed. A cold
/// start of a distro takes up to about ten seconds.
pub(crate) const WSL_SCAN_TIMEOUT: Duration = Duration::from_secs(15);

/// The largest answer of a scanner the daemon reads: far above what a
/// distro with a few hundred matching processes writes. A larger one is
/// `failed`, and the production runner stops the call once it is exceeded.
pub(crate) const MAX_SCAN_ANSWER_BYTES: usize = 1024 * 1024;
/// The most processes one answer may report; more is `failed`.
pub(crate) const MAX_SCANNED_PROCESSES: usize = 4096;
/// What is kept of a call's standard error.
pub(crate) const MAX_STDERR_BYTES: usize = 64 * 1024;
/// The longest scanner text (an error, its version) the daemon keeps.
const MAX_REPORTED_CHARS: usize = 200;
/// How many new violations of one scan get a log line each; the rest are
/// counted in one more line.
const VIOLATIONS_LOGGED: usize = 16;
/// How many of a scanner's own errors are logged per scan.
const SCANNER_ERRORS_LOGGED: usize = 8;
/// A call into a distro slower than this probably started the distro: it
/// stopped between the list and the call.
const COLD_START_HINT: Duration = Duration::from_secs(5);

/// How `wsl.exe` reports that the `--exec` target does not exist in the
/// distro: the scanner is `missing` there. Not yet confirmed on a Windows
/// machine; until it is, anything that does not match is `failed`.
const EXEC_TARGET_MISSING: ExecFailure = ExecFailure {
    exit_code: None,
    stderr_contains: &["execvpe(", "No such file or directory"],
};

/// How the scanner's own command line parser refuses a subcommand it does
/// not know: the agentdesktop in the distro predates the scan.
const UNKNOWN_SUBCOMMAND: ExecFailure = ExecFailure {
    exit_code: Some(2),
    stderr_contains: &["unrecognized subcommand"],
};

/// A failed call recognised by its exit code (any non-zero one when
/// `None`) and the texts its standard error contains, all of them.
struct ExecFailure {
    exit_code: Option<i32>,
    stderr_contains: &'static [&'static str],
}

impl ExecFailure {
    fn matches(&self, exit_code: Option<i32>, stderr: &str) -> bool {
        let code = match self.exit_code {
            Some(wanted) => exit_code == Some(wanted),
            None => exit_code.is_some_and(|code| code != 0),
        };
        code && self
            .stderr_contains
            .iter()
            .all(|text| stderr.contains(text))
    }

    /// The first of `lines` that holds every text of the rule.
    fn line<'a>(&self, lines: &[&'a str]) -> Option<&'a str> {
        lines
            .iter()
            .copied()
            .find(|line| self.stderr_contains.iter().all(|text| line.contains(text)))
    }
}

/// Text that `wsl.exe` wrote: UTF-8 (with or without a byte order mark) or
/// UTF-16LE (with or without one), NUL bytes removed.
fn decode_text(bytes: &[u8]) -> String {
    let text = if let Some(rest) = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        String::from_utf8_lossy(rest).into_owned()
    } else if let Some(rest) = bytes.strip_prefix(&[0xff, 0xfe]) {
        utf16le(rest)
    } else if looks_like_utf16le(bytes) {
        utf16le(bytes)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    text.replace('\0', "")
}

/// UTF-16LE text of mostly ASCII characters has its NUL bytes at the odd
/// offsets; NUL padding puts them at both.
fn looks_like_utf16le(bytes: &[u8]) -> bool {
    let (mut even, mut odd) = (0usize, 0usize);
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == 0 {
            if index % 2 == 0 {
                even += 1;
            } else {
                odd += 1;
            }
        }
    }
    odd > even
}

fn utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units)
}

/// At most [`MAX_REPORTED_CHARS`] characters of untrusted text, without
/// control, invisible or direction-changing characters.
pub(crate) fn reported(text: &str) -> String {
    text.chars()
        .map(|ch| if hidden_or_control(ch) { ' ' } else { ch })
        .take(MAX_REPORTED_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

// --- The list of running distros.

/// The distro names in the output of `wsl.exe --list --running --quiet`:
/// UTF-8 or UTF-16LE (with or without a byte order mark), LF or CRLF lines,
/// padded with NUL bytes or not. A line that is no valid distro name is
/// dropped, as are blank lines.
pub(crate) fn parse_running_list(output: &[u8]) -> Vec<String> {
    decode_text(output)
        .lines()
        .map(|line| line.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}'))
        .filter(|line| super::wsl_distro_name_ok(line))
        .map(str::to_owned)
        .collect()
}

// --- The registry.

/// A value under a distro's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RegistryValue {
    Text(String),
    Number(u32),
}

/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`, read through a
/// seam: the subkeys are one per distro, named by a GUID.
pub(crate) trait LxssRegistry: Send + Sync {
    fn subkeys(&self) -> Result<Vec<String>, String>;
    /// A value of a subkey; `None` when it is not there or not readable.
    fn value(&self, subkey: &str, name: &str) -> Option<RegistryValue>;
}

/// A distro as the registry knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RegisteredDistro {
    /// `DistributionName`.
    pub name: String,
    /// `Version`.
    pub version: u32,
}

/// The distros of the registry: every subkey with a text
/// `DistributionName` and a numeric `Version`; others are left out.
pub(crate) fn registered_distros(
    registry: &dyn LxssRegistry,
) -> Result<Vec<RegisteredDistro>, String> {
    Ok(registry
        .subkeys()?
        .into_iter()
        .filter_map(|subkey| {
            let Some(RegistryValue::Text(name)) = registry.value(&subkey, "DistributionName")
            else {
                return None;
            };
            let Some(RegistryValue::Number(version)) = registry.value(&subkey, "Version") else {
                return None;
            };
            Some(RegisteredDistro { name, version })
        })
        .collect())
}

/// The running distros the scan may call: named in the registry as WSL 2
/// and with a name that is valid. Order of `running` kept.
pub(crate) fn scan_targets(running: &[String], registered: &[RegisteredDistro]) -> Vec<String> {
    let mut targets: Vec<String> = Vec::new();
    for name in running {
        let wsl2 = registered
            .iter()
            .any(|distro| distro.name == *name && distro.version == 2);
        if wsl2 && super::wsl_distro_name_ok(name) && !targets.contains(name) {
            targets.push(name.clone());
        }
    }
    targets
}

/// The version of a registered distro.
fn registered_version(registered: &[RegisteredDistro], name: &str) -> u32 {
    registered
        .iter()
        .find(|distro| distro.name == name)
        .map_or(2, |distro| distro.version)
}

// --- The calls to `wsl.exe`.

/// One call of `wsl.exe`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WslCommand {
    /// The arguments after `wsl.exe`.
    pub args: Vec<String>,
    /// Environment variables added to the call.
    pub env: Vec<(String, String)>,
    /// Bytes written to standard input, which is then closed.
    pub stdin: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WslOutput {
    /// `None` when the process did not end with an exit code.
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Runs `wsl.exe` with no console window. Dropping the future of a call
/// kills the process: that is how a call that takes too long ends.
#[async_trait::async_trait]
pub(crate) trait WslRunner: Send + Sync {
    async fn run(&self, command: WslCommand) -> std::io::Result<WslOutput>;
}

/// `wsl.exe --list --running --quiet`, its output in UTF-8.
fn list_command() -> WslCommand {
    WslCommand {
        args: ["--list", "--running", "--quiet"]
            .map(str::to_owned)
            .to_vec(),
        env: vec![("WSL_UTF8".to_owned(), "1".to_owned())],
        stdin: None,
    }
}

/// The scanner of `distro`, as root, with `request` (one JSON line) on its
/// standard input. `distro` has passed `wsl_distro_name_ok`.
fn scan_command(distro: &str, agentdesktop: &str, request: Vec<u8>) -> WslCommand {
    WslCommand {
        args: vec![
            "-d".to_owned(),
            distro.to_owned(),
            "-u".to_owned(),
            "root".to_owned(),
            "--exec".to_owned(),
            agentdesktop.to_owned(),
            "wsl-scan".to_owned(),
        ],
        // What wsl.exe itself writes (no such distro, a failed start) in
        // UTF-8, like the distro's output, so that one decoding reads both.
        env: vec![("WSL_UTF8".to_owned(), "1".to_owned())],
        stdin: Some(request),
    }
}

/// The production [`WslRunner`]: starts `program` (the system's `wsl.exe`)
/// with no console window, writes the input and closes it, and reads at
/// most [`MAX_SCAN_ANSWER_BYTES`] + 1 bytes of output, stopping the
/// process when it writes more. The process is killed when the call is
/// dropped.
pub(crate) struct OsWslRunner {
    program: PathBuf,
}

impl OsWslRunner {
    #[cfg(any(windows, test))]
    pub(crate) fn new(program: PathBuf) -> Self {
        Self { program }
    }

    /// `%SystemRoot%\System32\wsl.exe`: never looked up on `PATH`.
    #[cfg(windows)]
    pub(crate) fn system() -> Self {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        Self::new(root.join("System32").join("wsl.exe"))
    }
}

/// The process a [`WslCommand`] starts: arguments as given, never through a
/// shell; the added environment; pipes for the three streams (standard
/// input only when there is input); no console window on Windows.
fn build_command(program: &Path, command: &WslCommand) -> std::process::Command {
    use std::process::Stdio;

    let mut process = std::process::Command::new(program);
    process.args(&command.args);
    for (name, value) in &command.env {
        process.env(name, value);
    }
    process
        .stdin(if command.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};
        // Suspended until it is in the daemon's job (see the runner).
        process.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
    }
    process
}

#[async_trait::async_trait]
impl WslRunner for OsWslRunner {
    async fn run(&self, command: WslCommand) -> std::io::Result<WslOutput> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut child = tokio::process::Command::from(build_command(&self.program, &command))
            .kill_on_drop(true)
            .spawn()?;
        // Started suspended: put into the daemon's job, so that the call
        // (and what it starts) ends with the daemon however that ends, and
        // only then let run.
        #[cfg(windows)]
        {
            let tied = match (child.raw_handle(), child.id()) {
                (Some(handle), Some(pid)) => super::host::windows::tie_suspended(handle as _, pid),
                _ => Err(std::io::Error::other("the started wsl.exe has no handle")),
            };
            if let Err(error) = tied {
                let _ = child.start_kill();
                return Err(std::io::Error::other(format!(
                    "tie wsl.exe to the daemon: {error}"
                )));
            }
        }
        let stdin = child.stdin.take();
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("no standard output"))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| std::io::Error::other("no standard error"))?;
        let input = command.stdin;
        let write = async move {
            if let (Some(mut pipe), Some(bytes)) = (stdin, input) {
                // A process that does not read its input fails on its own.
                let _ = pipe.write_all(&bytes).await;
                let _ = pipe.shutdown().await;
            }
        };
        let read_out = async {
            let mut bytes = Vec::new();
            let limit = MAX_SCAN_ANSWER_BYTES as u64 + 1;
            (&mut stdout).take(limit).read_to_end(&mut bytes).await?;
            if bytes.len() > MAX_SCAN_ANSWER_BYTES {
                // Too much to be an answer: no reason to wait for the rest.
                let _ = child.start_kill();
            }
            std::io::Result::Ok(bytes)
        };
        let read_err = async {
            let mut bytes = Vec::new();
            (&mut stderr)
                .take(MAX_STDERR_BYTES as u64)
                .read_to_end(&mut bytes)
                .await?;
            tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await?;
            std::io::Result::Ok(bytes)
        };
        let ((), stdout, stderr) = tokio::join!(write, read_out, read_err);
        let status = child.wait().await?;
        Ok(WslOutput {
            exit_code: status.code(),
            stdout: stdout?,
            stderr: stderr.unwrap_or_default(),
        })
    }
}

/// The production [`LxssRegistry`]:
/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` of the daemon's user.
#[cfg(windows)]
pub(crate) struct WindowsLxss;

#[cfg(windows)]
mod lxss {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt};

    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD, REG_SZ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
        RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    };

    use super::{LxssRegistry, RegistryValue, WindowsLxss};

    const LXSS: &str = r"Software\Microsoft\Windows\CurrentVersion\Lxss";
    /// More distros than anyone registers; the enumeration stops there.
    const MAX_SUBKEYS: u32 = 1024;

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// An open key, closed on drop.
    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by RegOpenKeyExW.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    impl LxssRegistry for WindowsLxss {
        fn subkeys(&self) -> Result<Vec<String>, String> {
            let path = wide(LXSS);
            let mut handle: HKEY = std::ptr::null_mut();
            // SAFETY: `path` is NUL-terminated; `handle` receives the key.
            let status = unsafe {
                RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut handle)
            };
            if status == ERROR_FILE_NOT_FOUND {
                // WSL was never used by this user: no distro.
                return Ok(Vec::new());
            }
            if status != ERROR_SUCCESS {
                return Err(format!("open HKCU\\{LXSS}: error {status}"));
            }
            let key = Key(handle);
            let mut names = Vec::new();
            for index in 0..MAX_SUBKEYS {
                // Key names are at most 255 characters.
                let mut name = [0u16; 256];
                let mut length = name.len() as u32;
                // SAFETY: `name` is valid for `length` units; the optional
                // pointers are null.
                let status = unsafe {
                    RegEnumKeyExW(
                        key.0,
                        index,
                        name.as_mut_ptr(),
                        &mut length,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if status == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if status != ERROR_SUCCESS {
                    return Err(format!("list HKCU\\{LXSS}: error {status}"));
                }
                names.push(String::from_utf16_lossy(&name[..length as usize]));
            }
            Ok(names)
        }

        fn value(&self, subkey: &str, name: &str) -> Option<RegistryValue> {
            let path = wide(&format!("{LXSS}\\{subkey}"));
            let value = wide(name);
            let mut kind = 0u32;
            let mut data = vec![0u8; 1024];
            let mut length = data.len() as u32;
            // SAFETY: `path` and `value` are NUL-terminated; `data` is valid
            // for `length` bytes.
            let status = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    path.as_ptr(),
                    value.as_ptr(),
                    RRF_RT_REG_SZ | RRF_RT_REG_DWORD,
                    &mut kind,
                    data.as_mut_ptr().cast(),
                    &mut length,
                )
            };
            if status != ERROR_SUCCESS {
                return None;
            }
            let bytes = data.get(..length as usize)?;
            match kind {
                REG_SZ => {
                    let units: Vec<u16> = bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|pair| u16::from_le_bytes(*pair))
                        .take_while(|unit| *unit != 0)
                        .collect();
                    Some(RegistryValue::Text(String::from_utf16_lossy(&units)))
                }
                REG_DWORD => Some(RegistryValue::Number(u32::from_le_bytes(
                    bytes.get(..4)?.try_into().ok()?,
                ))),
                _ => None,
            }
        }
    }
}

// --- The watch list.

/// A wrap-mode program of the applied policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WrapProgram {
    /// The launch id.
    pub program: &'static str,
    /// `linuxExecutable`, when the policy names one.
    pub linux_executable: Option<String>,
}

/// The programs the scan watches: those in wrap mode in `policy`, in the
/// order claude-code, opencode, copilot. None without a policy.
pub(crate) fn wrap_programs(policy: Option<&ContainmentPolicy>) -> Vec<WrapProgram> {
    let Some(policy) = policy else {
        return Vec::new();
    };
    super::wrap::wrap_programs()
        .into_iter()
        .filter_map(|profile| {
            let entry = (profile.containment_policy)(&policy.programs)?;
            (entry.mode == ContainmentMode::Wrap).then(|| WrapProgram {
                program: profile.program,
                linux_executable: entry
                    .linux_executable
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned()),
            })
        })
        .collect()
}

/// The executables the launches in a distro used, as their helpers
/// reported them, by distro and program. Kept in memory until the daemon
/// restarts, also after the launch ended.
#[derive(Clone, Default)]
pub(crate) struct WslLaunchPaths {
    inner: Arc<Mutex<LaunchPathsByProgram>>,
}

/// The most launch paths kept per distro and program; later ones are not
/// recorded.
const MAX_LAUNCH_PATHS: usize = 32;

/// The paths by `(distro, program)`.
type LaunchPathsByProgram = BTreeMap<(String, String), Vec<String>>;

impl WslLaunchPaths {
    /// Adds `executable`. Ignored when it is not an absolute path without
    /// control characters; a path already there is not added twice.
    pub(crate) fn record(&self, distro: &str, program: &str, executable: &str) {
        if !launch_path_ok(executable) {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let paths = inner
            .entry((distro.to_owned(), program.to_owned()))
            .or_default();
        if !paths.iter().any(|path| path == executable) && paths.len() < MAX_LAUNCH_PATHS {
            paths.push(executable.to_owned());
        }
    }

    /// The paths recorded for the program in the distro, in the order they
    /// were recorded.
    pub(crate) fn paths(&self, distro: &str, program: &str) -> Vec<String> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(distro.to_owned(), program.to_owned()))
            .cloned()
            .unwrap_or_default()
    }
}

/// A watched path and where it comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WatchedPath {
    pub path: String,
    pub source: agentdesktop_core::model::WslPathSource,
}

/// The paths watched for one program in one distro.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WatchedProgram {
    pub program: String,
    pub paths: Vec<WatchedPath>,
}

// --- The rule.

/// A run of a watched executable outside a box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WslViolation {
    pub program: String,
    pub pid: u32,
    pub start_ticks: u64,
    pub uid: u32,
}

/// The violations among `processes`: the image is a watched path of the
/// program, the process is not boxed, whatever its uid. Does not look at
/// earlier ticks.
pub(crate) fn wsl_violations(
    processes: &[ScannedProcess],
    watched: &[WatchedProgram],
) -> Vec<WslViolation> {
    processes
        .iter()
        .filter(|process| !process.boxed)
        .filter_map(|process| {
            // One process is one violation, of the first program watching
            // it: by its image, or by the watched path the scanner matched
            // it through (a link to the image).
            let program = watched.iter().find(|program| {
                program.paths.iter().any(|watched| {
                    watched.path == process.image
                        || process.matched.as_deref() == Some(watched.path.as_str())
                })
            })?;
            Some(WslViolation {
                program: program.program.clone(),
                pid: process.pid,
                start_ticks: process.start_ticks,
                uid: process.uid,
            })
        })
        .collect()
}

// --- What goes into the ledger.

/// What one scan of one distro leaves in the ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WslScanRecord {
    pub wsl_version: u32,
    pub scanner: WslScannerState,
    /// Why the scanner gave no answer.
    pub error: Option<String>,
    pub agentdesktop_version: Option<String>,
    /// By launch id.
    pub programs: BTreeMap<String, WslProgramFacts>,
    /// The violations of this scan.
    pub violations: Vec<WslViolation>,
}

/// What a scan knows about one program besides its violation count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WslProgramFacts {
    pub watched: bool,
    pub paths: Vec<WslPathPosture>,
    pub launcher_present: Option<bool>,
    pub launcher_names_executable: Option<bool>,
}

// --- The scan.

/// What a [`WslScan`] works with.
pub(crate) struct WslScanParts {
    /// `daemon.containment.wsl.agentdesktop`: the program run in the distros.
    pub agentdesktop: String,
    pub runner: Arc<dyn WslRunner>,
    pub registry: Arc<dyn LxssRegistry>,
    pub ledger: Arc<Mutex<ViolationLedger>>,
    pub launch_paths: WslLaunchPaths,
}

/// The scan: one [`WslScan::tick`] looks at every running distro once.
pub(crate) struct WslScan {
    parts: WslScanParts,
    /// What the scan keeps of each distro between ticks.
    distros: BTreeMap<String, DistroMemory>,
}

/// What the scan keeps of one distro, in memory.
#[derive(Default)]
struct DistroMemory {
    /// When the posture was last answered; `None` once the distro left the
    /// running list, so that its next scan asks again.
    posture_at: Option<u64>,
    /// The last posture answered, cut down to what was watched.
    posture: Option<LauncherPosture>,
    /// The watched paths the last answered posture was asked for.
    posture_paths: BTreeSet<String>,
    /// The scanner state of the last scan: a change is logged.
    state: Option<WslScannerState>,
}

/// What came of one call to a scanner.
enum CallResult {
    Answer(ScanAnswer),
    NoAnswer(WslScannerState, String),
}

impl WslScan {
    pub(crate) fn new(parts: WslScanParts) -> Self {
        Self {
            parts,
            distros: BTreeMap::new(),
        }
    }

    /// One tick: lists the running distros, calls the scanner of each one
    /// that may be called, and records the results in the ledger. A distro
    /// that is not running keeps its last result. Without `programs`
    /// nothing is called. `now_unix_seconds` is the clock of the cadence
    /// of the posture and of the ledger.
    pub(crate) async fn tick(&mut self, programs: &[WrapProgram], now_unix_seconds: u64) {
        if programs.is_empty() {
            return;
        }
        let running = match tokio::time::timeout(
            WSL_SCAN_TIMEOUT,
            self.parts.runner.run(list_command()),
        )
        .await
        {
            Ok(Ok(output)) => parse_running_list(&output.stdout),
            Ok(Err(error)) => {
                tracing::warn!(%error, "WSL scan: listing the running distros failed; tick skipped");
                return;
            }
            Err(_) => {
                tracing::warn!("WSL scan: listing the running distros timed out; tick skipped");
                return;
            }
        };
        let registered = match registered_distros(self.parts.registry.as_ref()) {
            Ok(registered) => registered,
            Err(error) => {
                tracing::warn!(%error, "WSL scan: reading the registered distros failed; tick skipped");
                return;
            }
        };
        // A distro that is no longer registered (unregistered, or removed)
        // leaves the results; a registered one that does not run keeps its
        // last result.
        let names: BTreeSet<String> = registered
            .iter()
            .map(|distro| distro.name.clone())
            .collect();
        self.distros.retain(|name, _| names.contains(name));
        {
            let mut ledger = self
                .parts
                .ledger
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // Its counts leave daemon-info: they are written once more.
            for (distro, posture) in ledger.wsl_distros() {
                if !names.contains(&distro) {
                    let violations: u64 = posture
                        .programs
                        .values()
                        .map(|program| program.violations)
                        .sum();
                    tracing::info!(
                        distro,
                        violations,
                        "WSL scan: a distro is no longer registered; its results are dropped"
                    );
                }
            }
            ledger.forget_unregistered_wsl_distros(&names);
        }
        let targets = scan_targets(&running, &registered);
        // A distro that left the list is asked for its posture when it is
        // back.
        for (name, memory) in &mut self.distros {
            if !targets.contains(name) {
                memory.posture_at = None;
            }
        }
        for distro in &targets {
            let version = registered_version(&registered, distro);
            self.scan_distro(distro, version, programs, now_unix_seconds)
                .await;
        }
    }

    /// Calls the scanner of one running distro and records the result.
    async fn scan_distro(
        &mut self,
        distro: &str,
        wsl_version: u32,
        programs: &[WrapProgram],
        now_unix_seconds: u64,
    ) {
        let memory = self.distros.entry(distro.to_owned()).or_default();
        let watched = watch_list(
            programs,
            memory.posture.as_ref(),
            distro,
            &self.parts.launch_paths,
        );
        // Once an hour, and also when a path is watched that the last
        // posture was not asked for (a launch reported a new executable):
        // its state is then known on this scan, not up to an hour later.
        let new_path = watched
            .iter()
            .flat_map(|program| program.paths.iter())
            .any(|path| !memory.posture_paths.contains(&path.path));
        let posture = new_path
            || memory.posture_at.is_none_or(|at| {
                now_unix_seconds >= at.saturating_add(WSL_POSTURE_INTERVAL.as_secs())
            });
        let request = ScanRequest {
            version: SCAN_VERSION,
            posture,
            watch: watched
                .iter()
                .map(|program| WatchProgram {
                    program: program.program.clone(),
                    paths: program.paths.iter().map(|path| path.path.clone()).collect(),
                })
                .collect(),
        };
        let asked_paths: BTreeSet<String> = watched
            .iter()
            .flat_map(|program| program.paths.iter().map(|path| path.path.clone()))
            .collect();
        let mut line = serde_json::to_vec(&request).unwrap_or_default();
        line.push(b'\n');
        let command = scan_command(distro, &self.parts.agentdesktop, line);
        let started = tokio::time::Instant::now();
        let result =
            match tokio::time::timeout(WSL_SCAN_TIMEOUT, self.parts.runner.run(command)).await {
                Ok(Ok(output)) => classify(&output),
                Ok(Err(error)) => CallResult::NoAnswer(
                    WslScannerState::Failed,
                    reported(&format!("wsl.exe could not be run: {error}")),
                ),
                Err(_) => CallResult::NoAnswer(
                    WslScannerState::Timeout,
                    format!(
                        "no answer within {} seconds; the call was stopped",
                        WSL_SCAN_TIMEOUT.as_secs()
                    ),
                ),
            };
        let timed_out = matches!(result, CallResult::NoAnswer(WslScannerState::Timeout, _));
        if !timed_out && started.elapsed() > COLD_START_HINT {
            tracing::debug!(
                distro,
                seconds = started.elapsed().as_secs(),
                "WSL scan: a slow call; the distro may have stopped after the list and been started by the call"
            );
        }
        let memory = self.distros.entry(distro.to_owned()).or_default();
        let (scanner, error, agentdesktop_version, processes) = match result {
            CallResult::Answer(answer) => {
                for message in answer.errors.iter().take(SCANNER_ERRORS_LOGGED) {
                    tracing::debug!(distro, error = %reported(message), "WSL scan: the scanner reports an error");
                }
                // A posture asked for and not answered is asked for again
                // on the next tick.
                if posture {
                    memory.posture_at = Some(now_unix_seconds);
                    memory.posture_paths = asked_paths.clone();
                }
                if let Some(launchers) = answer.launchers {
                    memory.posture = Some(kept_posture(launchers, programs, &watched));
                }
                let version = Some(reported(&answer.agentdesktop_version))
                    .filter(|version| !version.is_empty());
                // An answer is not silent about what the scanner could not
                // read: its first error is the distro's error.
                let error = answer
                    .errors
                    .first()
                    .map(|message| reported(&format!("the scanner reports: {message}")));
                (WslScannerState::Ok, error, version, answer.processes)
            }
            CallResult::NoAnswer(state, error) => (state, Some(error), None, Vec::new()),
        };
        // The posture just answered can name launcher executables: they are
        // watched in this scan already.
        let watched = watch_list(
            programs,
            memory.posture.as_ref(),
            distro,
            &self.parts.launch_paths,
        );
        let violations = wsl_violations(&processes, &watched);
        // Every process the scanner saw, boxed or not: one still running is
        // not counted again while the scanner still reports it (a path that
        // leaves the request drops its processes from the answer).
        let alive: Option<BTreeSet<(u32, u64)>> = (scanner == WslScannerState::Ok).then(|| {
            processes
                .iter()
                .map(|process| (process.pid, process.start_ticks))
                .collect()
        });
        if memory.state != Some(scanner) {
            memory.state = Some(scanner);
            let error = error.as_deref().unwrap_or("");
            match scanner {
                WslScannerState::Ok => tracing::info!(
                    distro,
                    version = agentdesktop_version.as_deref().unwrap_or(""),
                    "WSL scan: the scanner in the distro answers"
                ),
                _ => tracing::warn!(
                    distro,
                    state = ?scanner,
                    error,
                    "WSL scan: the scanner in the distro gives no answer"
                ),
            }
        }
        let record = WslScanRecord {
            wsl_version,
            scanner,
            error,
            agentdesktop_version,
            programs: program_facts(&watched, memory.posture.as_ref()),
            violations,
        };
        let new = {
            let mut ledger = self
                .parts
                .ledger
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let new = ledger.record_wsl_scan(distro, record, now_unix_seconds);
            if let Some(alive) = &alive {
                ledger.forget_ended_wsl_processes(distro, alive);
            }
            new
        };
        for violation in new.iter().take(VIOLATIONS_LOGGED) {
            tracing::warn!(
                distro,
                program = %violation.program,
                pid = violation.pid,
                uid = violation.uid,
                "a managed program runs outside a box in a WSL distro"
            );
        }
        if new.len() > VIOLATIONS_LOGGED {
            tracing::warn!(
                distro,
                more = new.len() - VIOLATIONS_LOGGED,
                "more managed programs run outside a box in a WSL distro than are logged one by one"
            );
        }
    }
}

/// What a call's output says: an answer, or the state of a scanner that
/// gave none. Untrusted input: bounded, and never a panic.
fn classify(output: &WslOutput) -> CallResult {
    // First: the production runner stops a call whose answer is too large,
    // so its exit code says nothing.
    if output.stdout.len() > MAX_SCAN_ANSWER_BYTES {
        return CallResult::NoAnswer(
            WslScannerState::Failed,
            format!("the answer is larger than {MAX_SCAN_ANSWER_BYTES} bytes"),
        );
    }
    if output.exit_code != Some(0) {
        let stderr = decode_text(&output.stderr);
        let lines: Vec<&str> = stderr
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        let code = output.exit_code.map_or_else(
            || "ended without an exit code".to_owned(),
            |code| format!("exit code {code}"),
        );
        // The line that decided the state; otherwise the last one, which is
        // the scanner's own (wsl.exe writes its warnings first).
        let (state, line) = if UNKNOWN_SUBCOMMAND.matches(output.exit_code, &stderr) {
            (WslScannerState::TooOld, UNKNOWN_SUBCOMMAND.line(&lines))
        } else if let Some(line) = lines.iter().find(|line| line.contains(VERSION_REFUSAL)) {
            (WslScannerState::TooOld, Some(*line))
        } else if EXEC_TARGET_MISSING.matches(output.exit_code, &stderr) {
            (WslScannerState::Missing, EXEC_TARGET_MISSING.line(&lines))
        } else {
            (WslScannerState::Failed, None)
        };
        let message = match line.or_else(|| lines.last().copied()) {
            Some(line) => line.to_owned(),
            // Nothing on standard error: say what standard output began
            // with, so that the cause can be told later.
            None => {
                let stdout = decode_text(&output.stdout);
                match stdout.lines().map(str::trim).find(|line| !line.is_empty()) {
                    Some(first) => {
                        format!("no message on standard error; standard output: {first}")
                    }
                    None => "no message".to_owned(),
                }
            }
        };
        return CallResult::NoAnswer(state, reported(&format!("{code}: {message}")));
    }
    #[derive(serde::Deserialize)]
    struct Version {
        version: Option<u32>,
    }
    let failed = |error: serde_json::Error| {
        CallResult::NoAnswer(
            WslScannerState::Failed,
            reported(&format!("the answer cannot be read: {error}")),
        )
    };
    match serde_json::from_slice::<Version>(&output.stdout) {
        Err(error) => return failed(error),
        Ok(Version { version: None }) => {
            return CallResult::NoAnswer(
                WslScannerState::Failed,
                "the answer has no version".to_owned(),
            );
        }
        Ok(Version {
            version: Some(version),
        }) if version != SCAN_VERSION => {
            return CallResult::NoAnswer(
                WslScannerState::TooOld,
                format!(
                    "the scanner answers with version {version}, this daemon reads {SCAN_VERSION}"
                ),
            );
        }
        Ok(_) => {}
    }
    let mut answer = match serde_json::from_slice::<ScanAnswer>(&output.stdout) {
        Ok(answer) => answer,
        Err(error) => return failed(error),
    };
    if answer.processes.len() > MAX_SCANNED_PROCESSES {
        return CallResult::NoAnswer(
            WslScannerState::Failed,
            format!("the answer reports more than {MAX_SCANNED_PROCESSES} processes"),
        );
    }
    // A path longer than any watched one cannot match: not kept.
    answer
        .processes
        .retain(|process| process.image.len() <= MAX_PATH_BYTES);
    CallResult::Answer(answer)
}

/// The paths watched for each program in `distro`, each once, in the order
/// policy, launcher, launch.
fn watch_list(
    programs: &[WrapProgram],
    posture: Option<&LauncherPosture>,
    distro: &str,
    launch_paths: &WslLaunchPaths,
) -> Vec<WatchedProgram> {
    programs
        .iter()
        .map(|program| {
            let mut paths: Vec<WatchedPath> = Vec::new();
            let mut add = |path: &str, source: WslPathSource| {
                if launch_path_ok(path) && !paths.iter().any(|watched| watched.path == path) {
                    paths.push(WatchedPath {
                        path: path.to_owned(),
                        source,
                    });
                }
            };
            if let Some(path) = &program.linux_executable {
                add(path, WslPathSource::Policy);
            }
            if let Some(path) = posture
                .and_then(|posture| posture.programs.get(program.program))
                .filter(|launcher| launcher.is_wsl_launcher)
                .and_then(|launcher| launcher.executable.as_deref())
            {
                add(path, WslPathSource::Launcher);
            }
            for path in launch_paths.paths(distro, program.program) {
                add(&path, WslPathSource::Launch);
            }
            WatchedProgram {
                program: program.program.to_owned(),
                paths,
            }
        })
        .collect()
}

/// The part of an answered posture the scan keeps: the launchers of the
/// programs watched, and the state of the paths asked for or named by
/// those launchers.
fn kept_posture(
    mut posture: LauncherPosture,
    programs: &[WrapProgram],
    watched: &[WatchedProgram],
) -> LauncherPosture {
    posture.programs.retain(|program, launcher| {
        programs.iter().any(|wrap| wrap.program == program) && launcher.path.len() <= MAX_PATH_BYTES
    });
    for launcher in posture.programs.values_mut() {
        if launcher
            .executable
            .as_deref()
            .is_some_and(|path| !launch_path_ok(path))
        {
            launcher.executable = None;
        }
    }
    let launcher_paths: Vec<&str> = posture
        .programs
        .values()
        .filter_map(|launcher: &LauncherInfo| launcher.executable.as_deref())
        .collect();
    let keep: BTreeSet<String> = watched
        .iter()
        .flat_map(|program| program.paths.iter().map(|path| path.path.clone()))
        .chain(launcher_paths.into_iter().map(str::to_owned))
        .collect();
    posture.paths.retain(|path, _| keep.contains(path));
    posture
}

/// The facts of each watched program, with the posture last answered.
fn program_facts(
    watched: &[WatchedProgram],
    posture: Option<&LauncherPosture>,
) -> BTreeMap<String, WslProgramFacts> {
    watched
        .iter()
        .map(|program| {
            let paths = program
                .paths
                .iter()
                .map(|path| {
                    let state = posture.and_then(|posture| posture.paths.get(&path.path));
                    WslPathPosture {
                        path: path.path.clone(),
                        source: path.source,
                        present: state.map(|state| state.present),
                        root_owned: state.map(|state| state.root_owned),
                        user_writable: state.map(|state| state.user_writable),
                    }
                })
                .collect();
            let launcher = posture.map(|posture| posture.programs.get(&program.program));
            (
                program.program.clone(),
                WslProgramFacts {
                    watched: !program.paths.is_empty(),
                    paths,
                    launcher_present: launcher
                        .map(|launcher| launcher.is_some_and(|launcher| launcher.is_wsl_launcher)),
                    launcher_names_executable: launcher.map(|launcher| {
                        launcher.is_some_and(|launcher| {
                            launcher.is_wsl_launcher && launcher.executable.is_some()
                        })
                    }),
                },
            )
        })
        .collect()
}

/// The scan loop of the Windows daemon: every [`WSL_VIOLATION_INTERVAL`],
/// starting at once, it reads the applied configuration and runs a tick.
pub(crate) async fn wsl_scan_loop(
    config: DaemonConfig,
    state_dir: PathBuf,
    mut scan: WslScan,
    now_unix_seconds: impl Fn() -> u64 + Send + 'static,
) {
    let mut interval = tokio::time::interval(WSL_VIOLATION_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let effective = match crate::api::load_effective_config(&config, &state_dir) {
            Ok(effective) => effective,
            Err(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "WSL scan could not read the applied configuration; tick skipped"
                );
                continue;
            }
        };
        let programs = wrap_programs(effective.containment.as_ref());
        if programs.is_empty() {
            continue;
        }
        scan.tick(&programs, now_unix_seconds()).await;
    }
}

#[cfg(test)]
mod tests;
