//! The scanner a WSL distro runs for the Windows daemon (`agentdesktop
//! wsl-scan`): one JSON line in, one JSON line out. It reports the processes
//! that run a watched executable, whether each is in a box, and (when asked)
//! the posture of the launchers and the watched paths. No network, no state.
//!
//! The scanner and the daemon's use of its answer are separate: the daemon
//! side is in [`super::wsl_scan`].

// The scanner is wired to its subcommand and to the daemon loop in later steps.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The version of the request and the answer.
pub(crate) const SCAN_VERSION: u32 = 1;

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
pub(crate) struct ScanEnv<'a> {
    /// `/proc`.
    pub proc_root: &'a Path,
    /// `/usr/local/bin`: where the launchers are looked for.
    pub launcher_dir: &'a Path,
    pub agentdesktop_version: &'a str,
}

/// Scans for the processes and, when asked, the posture.
pub(crate) fn scan(_request: &ScanRequest, _env: &ScanEnv) -> ScanAnswer {
    todo!("the scanner")
}

/// One request line to one answer line (without the newline). An error is a
/// line that is no request this scanner knows; the caller prints it to
/// standard error and exits non-zero.
pub(crate) fn answer_line(_input: &str, _env: &ScanEnv) -> Result<String, String> {
    todo!("the scanner's line protocol")
}

/// The `wsl-scan` subcommand: reads one line from standard input, writes the
/// answer to standard output and returns the exit code.
pub(crate) fn run_stdio() -> i32 {
    todo!("the wsl-scan subcommand")
}

#[cfg(test)]
mod tests;
