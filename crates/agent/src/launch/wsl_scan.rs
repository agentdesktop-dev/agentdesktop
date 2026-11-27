//! The Windows daemon's side of the violation scan in WSL 2 distros: which
//! distros are running, which of them may be called, the call to each one's
//! scanner, the cadence, the rule that turns a scanner's answer into
//! violations, and what the launches of a distro add to the watch list.
//!
//! Everything the scan does to the machine goes through a trait or a
//! closure (`wsl.exe`, the registry, the clock), so the whole of it runs on
//! any platform. The scanner itself is in [`super::wsl_scanner`].

// The scan is wired into the daemon in a later step.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentdesktop_core::config::{ContainmentPolicy, DaemonConfig};
use agentdesktop_core::model::{WslPathPosture, WslScannerState};

use super::wrap::ViolationLedger;
use super::wsl_scanner::ScannedProcess;

/// How often violations are looked for: above the idle time of a distro
/// (16 s), so that a scan never keeps a distro running.
pub(crate) const WSL_VIOLATION_INTERVAL: Duration = Duration::from_secs(60);
/// How often the posture of a distro is asked for, besides its first scan
/// after it appeared in the running list.
pub(crate) const WSL_POSTURE_INTERVAL: Duration = Duration::from_secs(3600);
/// How long one call into a distro may take before it is killed. A cold
/// start of a distro takes up to about ten seconds.
pub(crate) const WSL_SCAN_TIMEOUT: Duration = Duration::from_secs(15);

// --- The list of running distros.

/// The distro names in the output of `wsl.exe --list --running --quiet`:
/// UTF-8 or UTF-16LE (with or without a byte order mark), LF or CRLF lines,
/// padded with NUL bytes or not. A line that is no valid distro name is
/// dropped, as are blank lines.
pub(crate) fn parse_running_list(_output: &[u8]) -> Vec<String> {
    todo!("parse the list of running distros")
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
    _registry: &dyn LxssRegistry,
) -> Result<Vec<RegisteredDistro>, String> {
    todo!("read the registered distros")
}

/// The running distros the scan may call: named in the registry as WSL 2
/// and with a name that is valid. Order of `running` kept.
pub(crate) fn scan_targets(_running: &[String], _registered: &[RegisteredDistro]) -> Vec<String> {
    todo!("choose the distros to call")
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
pub(crate) fn wrap_programs(_policy: Option<&ContainmentPolicy>) -> Vec<WrapProgram> {
    todo!("the wrap-mode programs")
}

/// The executables the launches in a distro used, as their helpers
/// reported them, by distro and program. Kept in memory until the daemon
/// restarts, also after the launch ended.
#[derive(Clone, Default)]
pub(crate) struct WslLaunchPaths {
    inner: Arc<Mutex<LaunchPathsByProgram>>,
}

/// The paths by `(distro, program)`.
type LaunchPathsByProgram = BTreeMap<(String, String), Vec<String>>;

impl WslLaunchPaths {
    /// Adds `executable`. Ignored when it is not an absolute path without
    /// control characters; a path already there is not added twice.
    pub(crate) fn record(&self, _distro: &str, _program: &str, _executable: &str) {
        todo!("record a launch's executable")
    }

    /// The paths recorded for the program in the distro, in the order they
    /// were recorded.
    pub(crate) fn paths(&self, _distro: &str, _program: &str) -> Vec<String> {
        todo!("the launch paths of a program")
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
    _processes: &[ScannedProcess],
    _watched: &[WatchedProgram],
) -> Vec<WslViolation> {
    todo!("the violation rule")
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
}

impl WslScan {
    pub(crate) fn new(parts: WslScanParts) -> Self {
        Self { parts }
    }

    /// One tick: lists the running distros, calls the scanner of each one
    /// that may be called, and records the results in the ledger. A distro
    /// that is not running keeps its last result. Without `programs`
    /// nothing is called. `now_unix_seconds` is the clock of the cadence
    /// of the posture and of the ledger.
    pub(crate) async fn tick(&mut self, _programs: &[WrapProgram], _now_unix_seconds: u64) {
        let _ = &self.parts;
        todo!("one scan tick")
    }
}

/// The scan loop of the Windows daemon: every [`WSL_VIOLATION_INTERVAL`],
/// starting at once, it reads the applied configuration and runs a tick.
pub(crate) async fn wsl_scan_loop(
    _config: DaemonConfig,
    _state_dir: PathBuf,
    _scan: WslScan,
    _now_unix_seconds: impl Fn() -> u64 + Send + 'static,
) {
    todo!("the scan loop")
}

#[cfg(test)]
mod tests;
