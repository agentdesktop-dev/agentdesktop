//! The daemon's side of the violation scan in WSL distros, against a fake
//! `wsl.exe`, a fake registry and a clock the tests hold.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentdesktop_core::model::{
    WslDistroPosture, WslPathPosture, WslPathSource, WslProgramPosture, WslScannerState,
};

use super::*;
use crate::launch::wsl_scanner::ScannedProcess;

const CLAUDE: &str = "/opt/anthropic/claude-code/claude";
const OTHER_CLAUDE: &str = "/usr/lib/claude/claude";
const NPM_OPENCODE: &str = "/home/dev/.npm-global/bin/opencode";
const AGENTDESKTOP: &str = "/usr/bin/agentdesktop";
const T0: u64 = 1_700_000_000;

// ============================================================ the list

fn utf16le(text: &str, bom: bool) -> Vec<u8> {
    let mut bytes = if bom { vec![0xff, 0xfe] } else { Vec::new() };
    for unit in text.encode_utf16() {
        bytes.extend(unit.to_le_bytes());
    }
    bytes
}

fn names(output: &[u8]) -> Vec<String> {
    parse_running_list(output)
}

#[test]
fn a_list_in_utf16le_without_a_byte_order_mark_gives_the_names() {
    assert_eq!(
        names(&utf16le("Ubuntu-24.04\r\nDebian\r\n", false)),
        ["Ubuntu-24.04", "Debian"]
    );
}

#[test]
fn a_list_in_utf16le_with_a_byte_order_mark_gives_the_names() {
    assert_eq!(
        names(&utf16le("Ubuntu-24.04\r\nDebian\r\n", true)),
        ["Ubuntu-24.04", "Debian"]
    );
}

#[test]
fn a_list_in_utf8_with_crlf_or_lf_lines_gives_the_names() {
    assert_eq!(
        names(b"Ubuntu-24.04\r\nDebian\r\n"),
        ["Ubuntu-24.04", "Debian"]
    );
    assert_eq!(names(b"Ubuntu-24.04\nDebian\n"), ["Ubuntu-24.04", "Debian"]);
    assert_eq!(names(b"Ubuntu-24.04\r\nDebian"), ["Ubuntu-24.04", "Debian"]);
    let mut with_mark = vec![0xef, 0xbb, 0xbf];
    with_mark.extend(b"Ubuntu-24.04\r\n");
    assert_eq!(names(&with_mark), ["Ubuntu-24.04"]);
}

#[test]
fn a_list_padded_with_nul_bytes_gives_the_names() {
    let mut utf16 = utf16le("Ubuntu-24.04\r\nDebian\r\n", false);
    utf16.extend([0u8; 12]);
    assert_eq!(names(&utf16), ["Ubuntu-24.04", "Debian"]);
    let mut utf8 = b"Ubuntu-24.04\r\nDebian\r\n".to_vec();
    utf8.extend([0u8; 7]);
    assert_eq!(names(&utf8), ["Ubuntu-24.04", "Debian"]);
    let mut with_mark = utf16le("Ubuntu-24.04\r\n", true);
    with_mark.extend([0u8; 5]);
    assert_eq!(names(&with_mark), ["Ubuntu-24.04"]);
}

#[test]
fn a_name_that_is_not_a_valid_distro_name_is_dropped() {
    let too_long = "a".repeat(65);
    let longest = "b".repeat(64);
    let text = format!(
        "Ubuntu\r\nbad name\r\n..\\evil\r\nx;rm\r\nUb\u{fc}ntu\r\n{too_long}\r\n{longest}\r\nDebian_1.2-x\r\n"
    );
    for bytes in [utf16le(&text, false), text.clone().into_bytes()] {
        assert_eq!(names(&bytes), ["Ubuntu", longest.as_str(), "Debian_1.2-x"]);
    }
}

#[test]
fn blank_lines_and_the_messages_wsl_prints_for_an_empty_list_give_no_names() {
    for text in [
        "",
        "\r\n\r\n",
        "There are no running distributions.\r\n",
        "Windows Subsystem for Linux has no installed distributions.\r\nUse 'wsl.exe --list --online' to list available distributions.\r\n",
    ] {
        assert!(names(&utf16le(text, false)).is_empty(), "{text:?}");
        assert!(names(text.as_bytes()).is_empty(), "{text:?}");
    }
    assert!(names(&[]).is_empty());
    assert!(names(&[0u8; 9]).is_empty());
    assert_eq!(names(b"\r\nUbuntu\r\n\r\nDebian\r\n"), ["Ubuntu", "Debian"]);
}

#[test]
fn bytes_that_are_no_text_give_no_invalid_names_and_no_panic() {
    for bytes in [
        &[0xff, 0xfe, 0x41][..],
        &[0xfe, 0xff, 0x00, 0x41][..],
        &[0xff, 0xff, 0xff, 0xff][..],
        &[0x00, 0xd8, 0x00, 0xd8][..],
        &[0xc3][..],
    ] {
        for name in names(bytes) {
            assert!(
                crate::launch::wsl_distro_name_ok(&name),
                "{bytes:?}: {name:?}"
            );
        }
    }
}

// ============================================================ the registry

#[derive(Default)]
struct FakeRegistry {
    keys: Vec<(String, Vec<(&'static str, RegistryValue)>)>,
    fail: bool,
}

impl FakeRegistry {
    fn with(distros: &[(&str, u32)]) -> Self {
        let mut registry = Self::default();
        for (index, (name, version)) in distros.iter().enumerate() {
            registry.keys.push((
                format!("{{00000000-0000-0000-0000-00000000000{index}}}"),
                vec![
                    ("DistributionName", RegistryValue::Text((*name).to_owned())),
                    ("Version", RegistryValue::Number(*version)),
                    ("State", RegistryValue::Number(1)),
                ],
            ));
        }
        registry
    }
}

impl LxssRegistry for FakeRegistry {
    fn subkeys(&self) -> Result<Vec<String>, String> {
        if self.fail {
            return Err("access denied".to_owned());
        }
        Ok(self.keys.iter().map(|(key, _)| key.clone()).collect())
    }

    fn value(&self, subkey: &str, name: &str) -> Option<RegistryValue> {
        self.keys
            .iter()
            .find(|(key, _)| key == subkey)?
            .1
            .iter()
            .find(|(value, _)| *value == name)
            .map(|(_, value)| value.clone())
    }
}

fn registered(name: &str, version: u32) -> RegisteredDistro {
    RegisteredDistro {
        name: name.to_owned(),
        version,
    }
}

#[test]
fn the_registry_gives_the_name_and_version_of_each_distro_key() {
    let registry = FakeRegistry::with(&[("Ubuntu-24.04", 2), ("Debian", 2), ("Old", 1)]);
    let mut distros = registered_distros(&registry).unwrap();
    distros.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        distros,
        [
            registered("Debian", 2),
            registered("Old", 1),
            registered("Ubuntu-24.04", 2)
        ]
    );
}

#[test]
fn a_key_without_a_text_name_or_a_numeric_version_is_left_out() {
    let mut registry = FakeRegistry::with(&[("Ubuntu", 2)]);
    registry.keys.push((
        "{no-name}".to_owned(),
        vec![("Version", RegistryValue::Number(2))],
    ));
    registry.keys.push((
        "{no-version}".to_owned(),
        vec![(
            "DistributionName",
            RegistryValue::Text("NoVersion".to_owned()),
        )],
    ));
    registry.keys.push((
        "{wrong-types}".to_owned(),
        vec![
            ("DistributionName", RegistryValue::Number(7)),
            ("Version", RegistryValue::Text("2".to_owned())),
        ],
    ));
    registry.keys.push(("{empty}".to_owned(), vec![]));
    assert_eq!(
        registered_distros(&registry).unwrap(),
        [registered("Ubuntu", 2)]
    );
}

#[test]
fn an_unreadable_registry_is_an_error() {
    let registry = FakeRegistry {
        fail: true,
        ..FakeRegistry::default()
    };
    assert!(registered_distros(&registry).is_err());
}

fn strings(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn a_running_name_with_no_registry_entry_or_with_version_1_is_not_a_target() {
    let registry = [
        registered("Ubuntu", 2),
        registered("Debian", 2),
        registered("Old", 1),
    ];
    let running = strings(&["Ubuntu", "Ghost", "Old", "Debian"]);
    assert_eq!(scan_targets(&running, &registry), ["Ubuntu", "Debian"]);
    assert!(scan_targets(&strings(&["Ghost", "Old"]), &registry).is_empty());
    assert!(scan_targets(&[], &registry).is_empty());
    assert!(scan_targets(&running, &[]).is_empty());
}

#[test]
fn a_registered_name_that_is_not_a_valid_distro_name_is_not_a_target() {
    let registry = [registered("bad name", 2), registered("Ubuntu", 2)];
    assert_eq!(
        scan_targets(&strings(&["bad name", "Ubuntu"]), &registry),
        ["Ubuntu"]
    );
}

#[test]
fn a_name_listed_twice_is_a_target_once() {
    let registry = [registered("Ubuntu", 2)];
    assert_eq!(
        scan_targets(&strings(&["Ubuntu", "Ubuntu"]), &registry),
        ["Ubuntu"]
    );
}

// ============================================================ the watch list

fn policy(yaml: &str) -> Option<ContainmentPolicy> {
    agentdesktop_core::config::parse_daemon(yaml)
        .unwrap()
        .containment
}

#[test]
fn the_wrap_mode_programs_of_the_policy_are_watched_with_their_linux_executable() {
    let programs = wrap_programs(
        policy(concat!(
            "containment:\n  programs:\n",
            "    claudeCode:\n      linuxExecutable: /opt/anthropic/claude-code/claude\n",
            "    openCode:\n      executable: 'C:\\Program Files\\OpenCode\\opencode.exe'\n",
            "    copilot:\n      mode: native\n",
        ))
        .as_ref(),
    );
    assert_eq!(
        programs,
        [
            WrapProgram {
                program: "claude-code",
                linux_executable: Some(CLAUDE.to_owned()),
            },
            WrapProgram {
                program: "opencode",
                linux_executable: None,
            },
        ]
    );
}

#[test]
fn without_a_policy_or_without_wrap_programs_nothing_is_watched() {
    assert!(wrap_programs(None).is_empty());
    let native_only = policy("containment:\n  programs:\n    copilot:\n      mode: native\n");
    assert!(wrap_programs(native_only.as_ref()).is_empty());
}

#[test]
fn launch_paths_are_kept_by_distro_and_program_in_the_order_they_came() {
    let paths = WslLaunchPaths::default();
    assert!(paths.paths("Ubuntu", "claude-code").is_empty());
    paths.record("Ubuntu", "claude-code", CLAUDE);
    paths.record("Ubuntu", "claude-code", OTHER_CLAUDE);
    paths.record("Ubuntu", "claude-code", CLAUDE);
    paths.record("Ubuntu", "opencode", NPM_OPENCODE);
    paths.record("Debian", "claude-code", "/srv/claude");
    assert_eq!(paths.paths("Ubuntu", "claude-code"), [CLAUDE, OTHER_CLAUDE]);
    assert_eq!(paths.paths("Ubuntu", "opencode"), [NPM_OPENCODE]);
    assert_eq!(paths.paths("Debian", "claude-code"), ["/srv/claude"]);
    assert!(paths.paths("Debian", "opencode").is_empty());
}

#[test]
fn a_launch_path_that_is_not_an_absolute_path_without_control_characters_is_ignored() {
    let paths = WslLaunchPaths::default();
    for bad in [
        "",
        "claude",
        "bin/claude",
        "./claude",
        r"C:\claude",
        "/opt/cla\nude",
        "/opt/cla\0ude",
        "/opt/cla\tude",
    ] {
        paths.record("Ubuntu", "claude-code", bad);
    }
    assert!(paths.paths("Ubuntu", "claude-code").is_empty());
}

#[test]
fn launch_paths_are_shared_between_clones() {
    let paths = WslLaunchPaths::default();
    let clone = paths.clone();
    clone.record("Ubuntu", "claude-code", CLAUDE);
    assert_eq!(paths.paths("Ubuntu", "claude-code"), [CLAUDE]);
}

// ============================================================ the rule

fn process(pid: u32, ticks: u64, image: &str, uid: u32, boxed: bool) -> ScannedProcess {
    ScannedProcess {
        pid,
        start_ticks: ticks,
        image: image.to_owned(),
        uid,
        boxed,
        matched: None,
    }
}

fn watched(program: &str, paths: &[(&str, WslPathSource)]) -> WatchedProgram {
    WatchedProgram {
        program: program.to_owned(),
        paths: paths
            .iter()
            .map(|(path, source)| WatchedPath {
                path: (*path).to_owned(),
                source: *source,
            })
            .collect(),
    }
}

fn violation(program: &str, pid: u32, ticks: u64, uid: u32) -> WslViolation {
    WslViolation {
        program: program.to_owned(),
        pid,
        start_ticks: ticks,
        uid,
    }
}

#[test]
fn an_unboxed_watched_image_is_a_violation_for_root_and_for_a_user() {
    let found = wsl_violations(
        &[
            process(10, 100, CLAUDE, 0, false),
            process(11, 101, CLAUDE, 1000, false),
        ],
        &[watched("claude-code", &[(CLAUDE, WslPathSource::Policy)])],
    );
    assert_eq!(
        found,
        [
            violation("claude-code", 10, 100, 0),
            violation("claude-code", 11, 101, 1000)
        ]
    );
}

#[test]
fn a_boxed_process_and_a_process_of_another_image_are_no_violation() {
    let found = wsl_violations(
        &[
            process(10, 100, CLAUDE, 1000, true),
            process(11, 101, "/usr/bin/bash", 1000, false),
            process(12, 102, "/opt/anthropic/claude-code/claude2", 1000, false),
            process(13, 103, "/OPT/ANTHROPIC/CLAUDE-CODE/CLAUDE", 1000, false),
        ],
        &[watched("claude-code", &[(CLAUDE, WslPathSource::Policy)])],
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_path_of_any_source_makes_a_violation_of_its_program() {
    let found = wsl_violations(
        &[
            process(1, 10, CLAUDE, 1000, false),
            process(2, 20, OTHER_CLAUDE, 1000, false),
            process(3, 30, "/srv/claude", 1000, false),
            process(4, 40, NPM_OPENCODE, 1000, false),
        ],
        &[
            watched(
                "claude-code",
                &[
                    (CLAUDE, WslPathSource::Policy),
                    (OTHER_CLAUDE, WslPathSource::Launcher),
                    ("/srv/claude", WslPathSource::Launch),
                ],
            ),
            watched("opencode", &[(NPM_OPENCODE, WslPathSource::Launch)]),
        ],
    );
    assert_eq!(
        found,
        [
            violation("claude-code", 1, 10, 1000),
            violation("claude-code", 2, 20, 1000),
            violation("claude-code", 3, 30, 1000),
            violation("opencode", 4, 40, 1000),
        ]
    );
}

#[test]
fn nothing_watched_or_no_process_gives_no_violation() {
    assert!(wsl_violations(&[process(1, 1, CLAUDE, 0, false)], &[]).is_empty());
    assert!(
        wsl_violations(
            &[process(1, 1, CLAUDE, 0, false)],
            &[watched("claude-code", &[])]
        )
        .is_empty()
    );
    assert!(
        wsl_violations(
            &[],
            &[watched("claude-code", &[(CLAUDE, WslPathSource::Policy)])]
        )
        .is_empty()
    );
}

// ============================================================ the ledger

fn facts(watched: bool) -> WslProgramFacts {
    WslProgramFacts {
        watched,
        paths: vec![],
        launcher_present: None,
        launcher_names_executable: None,
    }
}

fn record(violations: Vec<WslViolation>) -> WslScanRecord {
    WslScanRecord {
        wsl_version: 2,
        scanner: WslScannerState::Ok,
        error: None,
        agentdesktop_version: Some("0.9.0".to_owned()),
        programs: BTreeMap::from([("claude-code".to_owned(), facts(true))]),
        violations,
    }
}

fn count(ledger: &ViolationLedger, distro: &str) -> u64 {
    ledger.wsl_distros()[distro].programs["claude-code"].violations
}

#[test]
fn a_ledger_without_a_scan_reports_no_distro() {
    assert!(ViolationLedger::new().wsl_distros().is_empty());
}

#[test]
fn a_scan_is_kept_with_its_time_and_counted_by_program() {
    let mut ledger = ViolationLedger::new();
    let new = ledger.record_wsl_scan(
        "Ubuntu",
        record(vec![
            violation("claude-code", 10, 100, 0),
            violation("claude-code", 11, 101, 1000),
        ]),
        T0,
    );
    assert_eq!(new.len(), 2);
    let distros = ledger.wsl_distros();
    let ubuntu = &distros["Ubuntu"];
    assert_eq!(ubuntu.wsl_version, 2);
    assert_eq!(ubuntu.scanned_at_unix_seconds, T0);
    assert_eq!(ubuntu.scanner, WslScannerState::Ok);
    assert_eq!(ubuntu.agentdesktop_version.as_deref(), Some("0.9.0"));
    assert_eq!(ubuntu.programs["claude-code"].violations, 2);
    assert_eq!(
        ubuntu.programs["claude-code"].last_violation_unix_seconds,
        Some(T0)
    );
    assert!(ubuntu.programs["claude-code"].watched);
}

#[test]
fn a_violation_seen_in_two_scans_is_counted_once_and_reported_new_once() {
    let mut ledger = ViolationLedger::new();
    let first = ledger.record_wsl_scan(
        "Ubuntu",
        record(vec![violation("claude-code", 10, 100, 1000)]),
        T0,
    );
    let second = ledger.record_wsl_scan(
        "Ubuntu",
        record(vec![violation("claude-code", 10, 100, 1000)]),
        T0 + 60,
    );
    assert_eq!(first, [violation("claude-code", 10, 100, 1000)]);
    assert!(second.is_empty());
    assert_eq!(count(&ledger, "Ubuntu"), 1);
    // The process is still running: the time moves on.
    assert_eq!(
        ledger.wsl_distros()["Ubuntu"].programs["claude-code"].last_violation_unix_seconds,
        Some(T0 + 60)
    );
}

#[test]
fn the_same_pid_with_another_start_time_is_another_process() {
    let mut ledger = ViolationLedger::new();
    ledger.record_wsl_scan(
        "Ubuntu",
        record(vec![violation("claude-code", 10, 100, 1000)]),
        T0,
    );
    let new = ledger.record_wsl_scan(
        "Ubuntu",
        record(vec![violation("claude-code", 10, 555, 1000)]),
        T0 + 60,
    );
    assert_eq!(new.len(), 1);
    assert_eq!(count(&ledger, "Ubuntu"), 2);
}

#[test]
fn the_same_pid_and_start_time_in_two_distros_counts_in_each() {
    let mut ledger = ViolationLedger::new();
    let one = ledger.record_wsl_scan(
        "Ubuntu",
        record(vec![violation("claude-code", 10, 100, 1000)]),
        T0,
    );
    let two = ledger.record_wsl_scan(
        "Debian",
        record(vec![violation("claude-code", 10, 100, 1000)]),
        T0,
    );
    assert_eq!((one.len(), two.len()), (1, 1));
    assert_eq!(count(&ledger, "Ubuntu"), 1);
    assert_eq!(count(&ledger, "Debian"), 1);
}

#[test]
fn a_scan_without_an_answer_keeps_the_counts_and_replaces_the_state() {
    let mut ledger = ViolationLedger::new();
    ledger.record_wsl_scan(
        "Ubuntu",
        record(vec![violation("claude-code", 10, 100, 1000)]),
        T0,
    );
    ledger.record_wsl_scan(
        "Ubuntu",
        WslScanRecord {
            scanner: WslScannerState::Timeout,
            error: Some("no answer in time".to_owned()),
            agentdesktop_version: None,
            violations: vec![],
            ..record(vec![])
        },
        T0 + 60,
    );
    let distros = ledger.wsl_distros();
    let ubuntu = &distros["Ubuntu"];
    assert_eq!(ubuntu.scanner, WslScannerState::Timeout);
    assert_eq!(ubuntu.error.as_deref(), Some("no answer in time"));
    assert_eq!(ubuntu.scanned_at_unix_seconds, T0 + 60);
    assert_eq!(ubuntu.programs["claude-code"].violations, 1);
    // A later answer does not count that process again.
    let again = ledger.record_wsl_scan(
        "Ubuntu",
        record(vec![violation("claude-code", 10, 100, 1000)]),
        T0 + 120,
    );
    assert!(again.is_empty());
    assert_eq!(count(&ledger, "Ubuntu"), 1);
    assert_eq!(ledger.wsl_distros()["Ubuntu"].error, None);
}

#[test]
fn the_wsl_results_leave_the_native_counts_alone() {
    let mut ledger = ViolationLedger::new();
    ledger.record_wsl_scan(
        "Ubuntu",
        record(vec![violation("claude-code", 10, 100, 1000)]),
        T0,
    );
    assert_eq!(ledger.count("claude-code"), 0);
    assert_eq!(ledger.last_violation_unix_seconds("claude-code"), None);
}

// ============================================================ the scan

/// What the fake `wsl.exe` does for the scanner of a distro.
#[derive(Clone)]
enum Scanner {
    Stdout(String),
    Raw(Vec<u8>),
    Exit(i32),
    Io,
    Hang,
    After(Duration, String),
}

struct KillOnDrop(Arc<AtomicUsize>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct FakeRunner {
    list: Mutex<Result<Vec<u8>, std::io::ErrorKind>>,
    scanners: Mutex<BTreeMap<String, Scanner>>,
    calls: Mutex<Vec<WslCommand>>,
    killed: Arc<AtomicUsize>,
}

impl FakeRunner {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            list: Mutex::new(Ok(Vec::new())),
            scanners: Mutex::new(BTreeMap::new()),
            calls: Mutex::new(Vec::new()),
            killed: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn running(&self, names: &[&str]) {
        let text: String = names.iter().map(|name| format!("{name}\r\n")).collect();
        *self.list.lock().unwrap() = Ok(utf16le(&text, false));
    }

    fn list_gives(&self, bytes: Vec<u8>) {
        *self.list.lock().unwrap() = Ok(bytes);
    }

    fn list_fails(&self) {
        *self.list.lock().unwrap() = Err(std::io::ErrorKind::TimedOut);
    }

    fn scanner(&self, distro: &str, scanner: Scanner) {
        self.scanners
            .lock()
            .unwrap()
            .insert(distro.to_owned(), scanner);
    }

    fn calls(&self) -> Vec<WslCommand> {
        self.calls.lock().unwrap().clone()
    }

    fn list_calls(&self) -> Vec<WslCommand> {
        self.calls()
            .into_iter()
            .filter(|call| call.args.first().map(String::as_str) == Some("--list"))
            .collect()
    }

    /// The calls into `distro`.
    fn scan_calls(&self, distro: &str) -> Vec<WslCommand> {
        self.calls()
            .into_iter()
            .filter(|call| {
                call.args.first().map(String::as_str) == Some("-d")
                    && call.args.get(1).map(String::as_str) == Some(distro)
            })
            .collect()
    }

    fn all_scan_calls(&self) -> usize {
        self.calls().len() - self.list_calls().len()
    }

    /// The request lines the scanner of `distro` got.
    fn requests(&self, distro: &str) -> Vec<serde_json::Value> {
        self.scan_calls(distro)
            .iter()
            .map(|call| {
                let stdin = call.stdin.clone().expect("the request is on stdin");
                serde_json::from_slice(&stdin).expect("the request is JSON")
            })
            .collect()
    }

    fn postures(&self, distro: &str) -> Vec<bool> {
        self.requests(distro)
            .iter()
            .map(|request| request["posture"].as_bool().unwrap())
            .collect()
    }
}

fn output(stdout: &[u8]) -> WslOutput {
    WslOutput {
        exit_code: Some(0),
        stdout: stdout.to_vec(),
        stderr: Vec::new(),
    }
}

#[async_trait::async_trait]
impl WslRunner for FakeRunner {
    async fn run(&self, command: WslCommand) -> std::io::Result<WslOutput> {
        self.calls.lock().unwrap().push(command.clone());
        if command.args.first().map(String::as_str) == Some("--list") {
            return match &*self.list.lock().unwrap() {
                Ok(bytes) => Ok(output(bytes)),
                Err(kind) => Err(std::io::Error::from(*kind)),
            };
        }
        let distro = command.args[1].clone();
        let scanner = self.scanners.lock().unwrap().get(&distro).cloned();
        match scanner.unwrap_or(Scanner::Io) {
            Scanner::Stdout(text) => Ok(output(text.as_bytes())),
            Scanner::Raw(bytes) => Ok(output(&bytes)),
            Scanner::Exit(code) => Ok(WslOutput {
                exit_code: Some(code),
                stdout: Vec::new(),
                stderr: b"error".to_vec(),
            }),
            Scanner::Io => Err(std::io::Error::other("cannot start wsl.exe")),
            Scanner::Hang => {
                let _killed = KillOnDrop(self.killed.clone());
                std::future::pending::<()>().await;
                unreachable!()
            }
            Scanner::After(delay, text) => {
                // Only a call that is dropped before it ends counts as killed.
                let killed = KillOnDrop(self.killed.clone());
                tokio::time::sleep(delay).await;
                std::mem::forget(killed);
                Ok(output(text.as_bytes()))
            }
        }
    }
}

fn proc_json(pid: u32, ticks: u64, image: &str, uid: u32, boxed: bool) -> serde_json::Value {
    serde_json::json!({"pid": pid, "startTicks": ticks, "image": image, "uid": uid, "boxed": boxed})
}

fn answer_with(processes: Vec<serde_json::Value>, launchers: Option<serde_json::Value>) -> String {
    let mut answer = serde_json::json!({
        "version": 1,
        "agentdesktopVersion": "0.9.0",
        "processes": processes,
        "errors": [],
    });
    if let Some(launchers) = launchers {
        answer["launchers"] = launchers;
    }
    answer.to_string()
}

fn answer(processes: Vec<serde_json::Value>) -> String {
    answer_with(processes, None)
}

fn posture_answer(processes: Vec<serde_json::Value>) -> String {
    answer_with(
        processes,
        Some(serde_json::json!({
            "programs": {"claude-code": {
                "path": "/usr/local/bin/claude",
                "isWslLauncher": true,
                "executable": CLAUDE,
            }},
            "paths": {CLAUDE: {"present": true, "rootOwned": true, "userWritable": false}},
        })),
    )
}

fn claude_programs() -> Vec<WrapProgram> {
    vec![WrapProgram {
        program: "claude-code",
        linux_executable: Some(CLAUDE.to_owned()),
    }]
}

struct Rig {
    runner: Arc<FakeRunner>,
    ledger: Arc<Mutex<ViolationLedger>>,
    launch_paths: WslLaunchPaths,
    scan: WslScan,
}

impl Rig {
    fn new(registered: &[(&str, u32)]) -> Self {
        crate::launch::tests::pin_tracing_dispatchers();
        let runner = FakeRunner::new();
        let ledger = Arc::new(Mutex::new(ViolationLedger::new()));
        let launch_paths = WslLaunchPaths::default();
        let scan = WslScan::new(WslScanParts {
            agentdesktop: AGENTDESKTOP.to_owned(),
            runner: runner.clone(),
            registry: Arc::new(FakeRegistry::with(registered)),
            ledger: ledger.clone(),
            launch_paths: launch_paths.clone(),
        });
        Self {
            runner,
            ledger,
            launch_paths,
            scan,
        }
    }

    /// One distro, running, with a scanner that answers `answer`.
    fn one(answer: String) -> Self {
        let rig = Self::new(&[("Ubuntu", 2)]);
        rig.runner.running(&["Ubuntu"]);
        rig.runner.scanner("Ubuntu", Scanner::Stdout(answer));
        rig
    }

    async fn tick(&mut self, now: u64) {
        self.scan.tick(&claude_programs(), now).await;
    }

    fn distros(&self) -> BTreeMap<String, WslDistroPosture> {
        self.ledger.lock().unwrap().wsl_distros()
    }

    fn distro(&self, name: &str) -> WslDistroPosture {
        self.distros()
            .remove(name)
            .unwrap_or_else(|| panic!("no result for {name}"))
    }

    fn program(&self, distro: &str, program: &str) -> WslProgramPosture {
        self.distro(distro).programs[program].clone()
    }
}

// --- Which distros are called.

#[tokio::test(start_paused = true)]
async fn only_listed_distros_are_called_and_an_unlisted_one_never_in_ten_ticks() {
    let mut rig = Rig::new(&[("Ubuntu", 2), ("Debian", 2)]);
    rig.runner.running(&["Ubuntu"]);
    rig.runner
        .scanner("Ubuntu", Scanner::Stdout(answer(vec![])));
    rig.runner
        .scanner("Debian", Scanner::Stdout(answer(vec![])));
    for tick in 0..10 {
        rig.tick(T0 + tick * 60).await;
    }
    assert_eq!(rig.runner.scan_calls("Ubuntu").len(), 10);
    assert_eq!(rig.runner.scan_calls("Debian").len(), 0);
    assert_eq!(rig.runner.list_calls().len(), 10);
    assert!(rig.distros().contains_key("Ubuntu"));
    assert!(!rig.distros().contains_key("Debian"));
}

#[tokio::test(start_paused = true)]
async fn with_nothing_running_no_distro_is_called_in_ten_ticks() {
    let mut rig = Rig::new(&[("Ubuntu", 2), ("Debian", 2)]);
    rig.runner.running(&[]);
    for tick in 0..10 {
        rig.tick(T0 + tick * 60).await;
    }
    assert_eq!(rig.runner.all_scan_calls(), 0);
    assert!(rig.distros().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_running_name_without_a_registry_entry_or_on_version_1_is_not_called() {
    let mut rig = Rig::new(&[("Ubuntu", 2), ("Old", 1)]);
    rig.runner.running(&["Ghost", "Old", "Ubuntu"]);
    rig.runner
        .scanner("Ubuntu", Scanner::Stdout(answer(vec![])));
    for tick in 0..10 {
        rig.tick(T0 + tick * 60).await;
    }
    assert_eq!(rig.runner.scan_calls("Ghost").len(), 0);
    assert_eq!(rig.runner.scan_calls("Old").len(), 0);
    assert_eq!(rig.runner.scan_calls("Ubuntu").len(), 10);
    assert_eq!(
        rig.distros().keys().cloned().collect::<Vec<_>>(),
        ["Ubuntu"]
    );
}

#[tokio::test(start_paused = true)]
async fn a_running_name_that_is_not_a_valid_distro_name_is_dropped_before_any_call() {
    let mut rig = Rig::new(&[("bad name", 2), ("Ubuntu", 2)]);
    rig.runner
        .list_gives(utf16le("bad name\r\nUbuntu\r\n", false));
    rig.runner
        .scanner("Ubuntu", Scanner::Stdout(answer(vec![])));
    rig.runner
        .scanner("bad name", Scanner::Stdout(answer(vec![])));
    rig.tick(T0).await;
    assert_eq!(rig.runner.scan_calls("bad name").len(), 0);
    assert_eq!(rig.runner.scan_calls("Ubuntu").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_list_that_fails_or_is_garbage_calls_no_distro_and_changes_no_result() {
    let mut rig = Rig::one(answer(vec![]));
    rig.tick(T0).await;
    let before = rig.distros();
    rig.runner.list_fails();
    rig.tick(T0 + 60).await;
    rig.runner
        .list_gives(b"\xff\xfe\x00\x00 not a list \x80".to_vec());
    rig.tick(T0 + 120).await;
    assert_eq!(rig.runner.scan_calls("Ubuntu").len(), 1);
    assert_eq!(rig.distros(), before);
}

#[tokio::test(start_paused = true)]
async fn without_wrap_programs_nothing_is_called_at_all() {
    let mut rig = Rig::one(answer(vec![]));
    rig.scan.tick(&[], T0).await;
    assert!(rig.runner.calls().is_empty());
    assert!(rig.distros().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_distro_that_stopped_keeps_its_last_result_and_time() {
    let mut rig = Rig::one(answer(vec![proc_json(10, 100, CLAUDE, 1000, false)]));
    rig.tick(T0).await;
    let before = rig.distro("Ubuntu");
    assert_eq!(before.scanned_at_unix_seconds, T0);
    rig.runner.running(&[]);
    rig.tick(T0 + 60).await;
    rig.tick(T0 + 120).await;
    assert_eq!(rig.runner.scan_calls("Ubuntu").len(), 1);
    assert_eq!(rig.distro("Ubuntu"), before);
}

#[tokio::test(start_paused = true)]
async fn each_running_distro_gets_its_own_call_and_its_own_result() {
    let mut rig = Rig::new(&[("Ubuntu", 2), ("Debian", 2)]);
    rig.runner.running(&["Ubuntu", "Debian"]);
    rig.runner
        .scanner("Ubuntu", Scanner::Stdout(answer(vec![])));
    rig.runner.scanner(
        "Debian",
        Scanner::Stdout(answer(vec![proc_json(10, 100, CLAUDE, 0, false)])),
    );
    rig.tick(T0).await;
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 0);
    assert_eq!(rig.program("Debian", "claude-code").violations, 1);
}

// --- The call.

#[tokio::test(start_paused = true)]
async fn the_running_list_is_asked_for_with_utf8_output() {
    let mut rig = Rig::one(answer(vec![]));
    rig.tick(T0).await;
    let list = rig.runner.list_calls();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].args, ["--list", "--running", "--quiet"]);
    assert!(
        list[0]
            .env
            .contains(&("WSL_UTF8".to_owned(), "1".to_owned())),
        "{:?}",
        list[0].env
    );
    assert_eq!(list[0].stdin, None);
}

#[tokio::test(start_paused = true)]
async fn the_scanner_is_run_as_root_with_the_configured_program_and_nothing_else_in_argv() {
    let mut rig = Rig::one(answer(vec![]));
    rig.tick(T0).await;
    let calls = rig.runner.scan_calls("Ubuntu");
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].args,
        [
            "-d",
            "Ubuntu",
            "-u",
            "root",
            "--exec",
            AGENTDESKTOP,
            "wsl-scan"
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn the_watch_list_is_on_stdin_as_one_json_line_and_never_in_argv() {
    let mut rig = Rig::one(answer(vec![]));
    rig.launch_paths
        .record("Ubuntu", "claude-code", OTHER_CLAUDE);
    rig.tick(T0).await;
    let calls = rig.runner.scan_calls("Ubuntu");
    let stdin = String::from_utf8(calls[0].stdin.clone().unwrap()).unwrap();
    assert!(stdin.ends_with('\n'), "{stdin:?}");
    assert_eq!(stdin.matches('\n').count(), 1, "{stdin:?}");
    let request: serde_json::Value = serde_json::from_str(&stdin).unwrap();
    assert_eq!(request["version"], 1);
    assert_eq!(request["posture"], true);
    let watch = request["watch"].as_array().unwrap();
    assert_eq!(watch.len(), 1);
    assert_eq!(watch[0]["program"], "claude-code");
    let paths: Vec<&str> = watch[0]["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| path.as_str().unwrap())
        .collect();
    assert!(paths.contains(&CLAUDE), "{paths:?}");
    assert!(paths.contains(&OTHER_CLAUDE), "{paths:?}");
    for call in rig.runner.calls() {
        for arg in &call.args {
            assert!(
                !arg.contains(CLAUDE)
                    && !arg.contains(OTHER_CLAUDE)
                    && !arg.contains("claude-code"),
                "the watch list is in argv: {arg}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_program_with_no_path_is_still_on_the_watch_list_with_no_paths() {
    let mut rig = Rig::one(answer(vec![]));
    let programs = [
        WrapProgram {
            program: "claude-code",
            linux_executable: Some(CLAUDE.to_owned()),
        },
        WrapProgram {
            program: "opencode",
            linux_executable: None,
        },
    ];
    rig.scan.tick(&programs, T0).await;
    let request = rig.runner.requests("Ubuntu").remove(0);
    let watch = request["watch"].as_array().unwrap();
    assert_eq!(watch.len(), 2);
    assert_eq!(watch[1]["program"], "opencode");
    assert_eq!(watch[1]["paths"], serde_json::json!([]));
}

// --- What comes back.

#[tokio::test(start_paused = true)]
async fn a_call_that_does_not_end_in_fifteen_seconds_is_killed_and_gives_timeout() {
    let mut rig = Rig::new(&[("Ubuntu", 2)]);
    rig.runner.running(&["Ubuntu"]);
    rig.runner.scanner("Ubuntu", Scanner::Hang);
    let started = tokio::time::Instant::now();
    rig.tick(T0).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(15) && elapsed < Duration::from_secs(16),
        "{elapsed:?}"
    );
    assert_eq!(
        rig.runner.killed.load(Ordering::SeqCst),
        1,
        "the call was dropped"
    );
    let result = rig.distro("Ubuntu");
    assert_eq!(result.scanner, WslScannerState::Timeout);
    assert!(result.error.is_some());
    assert_eq!(result.scanned_at_unix_seconds, T0);
    assert_eq!(WSL_SCAN_TIMEOUT, Duration::from_secs(15));
}

#[tokio::test(start_paused = true)]
async fn a_call_that_answers_within_the_time_is_not_a_timeout() {
    let mut rig = Rig::one(String::new());
    rig.runner.scanner(
        "Ubuntu",
        Scanner::After(Duration::from_secs(14), answer(vec![])),
    );
    rig.tick(T0).await;
    assert_eq!(rig.distro("Ubuntu").scanner, WslScannerState::Ok);
    assert_eq!(rig.runner.killed.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn one_distro_that_hangs_does_not_stop_the_next_one_from_being_scanned() {
    let mut rig = Rig::new(&[("Ubuntu", 2), ("Debian", 2)]);
    rig.runner.running(&["Ubuntu", "Debian"]);
    rig.runner.scanner("Ubuntu", Scanner::Hang);
    rig.runner
        .scanner("Debian", Scanner::Stdout(answer(vec![])));
    rig.tick(T0).await;
    assert_eq!(rig.distro("Ubuntu").scanner, WslScannerState::Timeout);
    assert_eq!(rig.distro("Debian").scanner, WslScannerState::Ok);
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_is_not_json_for_this_version_gives_failed() {
    for scanner in [
        Scanner::Stdout("not json at all".to_owned()),
        Scanner::Stdout(String::new()),
        Scanner::Stdout("[1,2,3]".to_owned()),
        Scanner::Stdout("{\"version\":1,\"processes\":[{".to_owned()),
        Scanner::Stdout("{\"version\":1,\"processes\":\"many\"}".to_owned()),
        Scanner::Raw(vec![0xff, 0xfe, 0x00, 0x80]),
        Scanner::Io,
    ] {
        let mut rig = Rig::one(String::new());
        rig.runner.scanner("Ubuntu", scanner);
        rig.tick(T0).await;
        let result = rig.distro("Ubuntu");
        assert_eq!(result.scanner, WslScannerState::Failed);
        assert!(result.error.is_some());
        assert_eq!(rig.program("Ubuntu", "claude-code").violations, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_scanner_that_exits_with_an_error_and_no_answer_is_not_ok() {
    for code in [1, 2, 127, -1] {
        let mut rig = Rig::one(String::new());
        rig.runner.scanner("Ubuntu", Scanner::Exit(code));
        rig.tick(T0).await;
        let result = rig.distro("Ubuntu");
        assert!(
            matches!(
                result.scanner,
                WslScannerState::Missing | WslScannerState::Failed | WslScannerState::TooOld
            ),
            "{code}: {:?}",
            result.scanner
        );
        assert!(result.error.is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_with_another_version_gives_too_old_and_counts_nothing() {
    for version in [0, 2, 99] {
        let text = serde_json::json!({
            "version": version,
            "agentdesktopVersion": "9.9.9",
            "processes": [proc_json(10, 100, CLAUDE, 1000, false)],
            "errors": [],
        })
        .to_string();
        let mut rig = Rig::one(text);
        rig.tick(T0).await;
        let result = rig.distro("Ubuntu");
        assert_eq!(result.scanner, WslScannerState::TooOld, "version {version}");
        assert_eq!(rig.program("Ubuntu", "claude-code").violations, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_with_fields_this_daemon_does_not_know_is_accepted() {
    let text = serde_json::json!({
        "version": 1,
        "agentdesktopVersion": "0.9.0",
        "processes": [{
            "pid": 10, "startTicks": 100, "image": CLAUDE, "uid": 1000, "boxed": false,
            "cgroup": "/user.slice", "comm": "claude",
        }],
        "errors": [],
        "futureField": {"nested": [1, 2, 3]},
    })
    .to_string();
    let mut rig = Rig::one(text);
    rig.tick(T0).await;
    assert_eq!(rig.distro("Ubuntu").scanner, WslScannerState::Ok);
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 1);
}

#[tokio::test(start_paused = true)]
async fn the_result_names_the_wsl_version_the_time_and_the_scanner_version() {
    let mut rig = Rig::one(answer(vec![]));
    rig.tick(T0).await;
    let result = rig.distro("Ubuntu");
    assert_eq!(result.wsl_version, 2);
    assert_eq!(result.scanned_at_unix_seconds, T0);
    assert_eq!(result.scanner, WslScannerState::Ok);
    assert_eq!(result.error, None);
    assert_eq!(result.agentdesktop_version.as_deref(), Some("0.9.0"));
}

// --- Cadence.

#[tokio::test(start_paused = true)]
async fn the_posture_is_asked_for_on_the_first_tick_and_then_once_an_hour() {
    let mut rig = Rig::one(answer(vec![]));
    let mut now = T0;
    let mut wanted = Vec::new();
    // Every minute for a little more than two hours.
    for minute in 0..125u64 {
        rig.tick(now).await;
        wanted.push(minute % 60 == 0);
        now += 60;
    }
    assert_eq!(rig.runner.postures("Ubuntu"), wanted);
    assert_eq!(WSL_POSTURE_INTERVAL, Duration::from_secs(3600));
}

#[tokio::test(start_paused = true)]
async fn the_posture_is_not_asked_for_one_second_before_the_hour_and_is_at_the_hour() {
    let mut rig = Rig::one(answer(vec![]));
    rig.tick(T0).await;
    rig.tick(T0 + 3599).await;
    rig.tick(T0 + 3600).await;
    assert_eq!(rig.runner.postures("Ubuntu"), [true, false, true]);
}

#[tokio::test(start_paused = true)]
async fn the_first_scan_after_a_distro_appears_in_the_list_asks_for_the_posture_again() {
    let mut rig = Rig::one(answer(vec![]));
    rig.tick(T0).await;
    rig.tick(T0 + 60).await;
    rig.runner.running(&[]);
    rig.tick(T0 + 120).await;
    rig.runner.running(&["Ubuntu"]);
    rig.tick(T0 + 180).await;
    rig.tick(T0 + 240).await;
    assert_eq!(rig.runner.postures("Ubuntu"), [true, false, true, false]);
}

#[tokio::test(start_paused = true)]
async fn each_distro_has_its_own_posture_clock() {
    let mut rig = Rig::new(&[("Ubuntu", 2), ("Debian", 2)]);
    rig.runner
        .scanner("Ubuntu", Scanner::Stdout(answer(vec![])));
    rig.runner
        .scanner("Debian", Scanner::Stdout(answer(vec![])));
    rig.runner.running(&["Ubuntu"]);
    rig.tick(T0).await;
    rig.tick(T0 + 60).await;
    rig.runner.running(&["Ubuntu", "Debian"]);
    rig.tick(T0 + 120).await;
    assert_eq!(rig.runner.postures("Ubuntu"), [true, false, false]);
    assert_eq!(rig.runner.postures("Debian"), [true]);
}

#[tokio::test(start_paused = true)]
async fn violations_are_looked_for_on_every_tick() {
    let mut rig = Rig::one(answer(vec![]));
    for tick in 0..5 {
        rig.tick(T0 + tick * 60).await;
    }
    assert_eq!(rig.runner.scan_calls("Ubuntu").len(), 5);
    assert_eq!(WSL_VIOLATION_INTERVAL, Duration::from_secs(60));
}

fn loop_config() -> DaemonConfig {
    agentdesktop_core::config::parse_daemon(
        "containment:\n  programs:\n    claudeCode:\n      linuxExecutable: /opt/anthropic/claude-code/claude\n",
    )
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn the_loop_ticks_at_once_and_then_every_sixty_seconds() {
    let rig = Rig::one(answer(vec![]));
    let runner = rig.runner.clone();
    let clock = Arc::new(AtomicUsize::new(0));
    let task = tokio::spawn(wsl_scan_loop(
        loop_config(),
        std::env::temp_dir(),
        rig.scan,
        {
            let clock = clock.clone();
            move || T0 + 60 * clock.fetch_add(1, Ordering::SeqCst) as u64
        },
    ));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(runner.list_calls().len(), 1, "the first tick is at once");
    tokio::time::sleep(Duration::from_secs(57)).await;
    assert_eq!(runner.list_calls().len(), 1, "none before 60 s");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(runner.list_calls().len(), 2);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(runner.list_calls().len(), 3);
    assert_eq!(runner.postures("Ubuntu"), [true, false, false]);
    assert_eq!(runner.requests("Ubuntu")[0]["watch"][0]["paths"][0], CLAUDE);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn the_loop_calls_nothing_when_the_applied_policy_has_no_wrap_program() {
    let rig = Rig::one(answer(vec![]));
    let runner = rig.runner.clone();
    let config = agentdesktop_core::config::parse_daemon("{}").unwrap();
    let task = tokio::spawn(wsl_scan_loop(config, std::env::temp_dir(), rig.scan, || T0));
    tokio::time::sleep(Duration::from_secs(200)).await;
    assert!(runner.calls().is_empty());
    assert!(!task.is_finished(), "the loop keeps running");
    task.abort();
}

// --- The rule in the loop: what counts.

#[tokio::test(start_paused = true)]
async fn an_unboxed_watched_process_counts_for_uid_0_and_uid_1000_and_a_boxed_one_does_not() {
    let mut rig = Rig::one(answer(vec![
        proc_json(10, 100, CLAUDE, 0, false),
        proc_json(11, 101, CLAUDE, 1000, false),
        proc_json(12, 102, CLAUDE, 1000, true),
        proc_json(13, 103, "/usr/bin/bash", 1000, false),
    ]));
    rig.tick(T0).await;
    let claude = rig.program("Ubuntu", "claude-code");
    assert_eq!(claude.violations, 2);
    assert_eq!(claude.last_violation_unix_seconds, Some(T0));
}

#[tokio::test(start_paused = true)]
async fn a_process_seen_on_two_ticks_counts_once_and_its_last_time_moves_on() {
    let mut rig = Rig::one(answer(vec![proc_json(10, 100, CLAUDE, 1000, false)]));
    rig.tick(T0).await;
    rig.tick(T0 + 60).await;
    rig.tick(T0 + 120).await;
    let claude = rig.program("Ubuntu", "claude-code");
    assert_eq!(claude.violations, 1);
    assert_eq!(claude.last_violation_unix_seconds, Some(T0 + 120));
}

#[tokio::test(start_paused = true)]
async fn the_same_pid_and_start_time_in_two_distros_counts_twice() {
    let mut rig = Rig::new(&[("Ubuntu", 2), ("Debian", 2)]);
    rig.runner.running(&["Ubuntu", "Debian"]);
    for distro in ["Ubuntu", "Debian"] {
        rig.runner.scanner(
            distro,
            Scanner::Stdout(answer(vec![proc_json(10, 100, CLAUDE, 1000, false)])),
        );
    }
    rig.tick(T0).await;
    rig.tick(T0 + 60).await;
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 1);
    assert_eq!(rig.program("Debian", "claude-code").violations, 1);
}

#[tokio::test(start_paused = true)]
async fn a_pid_that_comes_back_with_another_start_time_counts_again() {
    let mut rig = Rig::one(answer(vec![proc_json(10, 100, CLAUDE, 1000, false)]));
    rig.tick(T0).await;
    rig.runner.scanner(
        "Ubuntu",
        Scanner::Stdout(answer(vec![proc_json(10, 5000, CLAUDE, 1000, false)])),
    );
    rig.tick(T0 + 60).await;
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 2);
}

#[tokio::test(start_paused = true)]
async fn a_violation_in_the_results_does_not_change_the_native_counts() {
    let mut rig = Rig::one(answer(vec![proc_json(10, 100, CLAUDE, 1000, false)]));
    rig.tick(T0).await;
    assert_eq!(rig.ledger.lock().unwrap().count("claude-code"), 0);
}

#[tokio::test(start_paused = true)]
async fn each_new_violation_gets_one_log_line_with_distro_program_pid_and_uid() {
    let (logs, _guard) = crate::launch::tests::capture_logs();
    let mut rig = Rig::one(answer(vec![proc_json(4242, 100, CLAUDE, 1357, false)]));
    rig.tick(T0).await;
    rig.tick(T0 + 60).await;
    let text = logs.text();
    let lines: Vec<&str> = text.lines().filter(|line| line.contains("4242")).collect();
    assert_eq!(lines.len(), 1, "{text}");
    for needle in ["Ubuntu", "claude-code", "1357"] {
        assert!(lines[0].contains(needle), "{needle} not in {}", lines[0]);
    }
}

// --- Watch list sources and the posture in the result.

fn path_posture(
    path: &str,
    source: WslPathSource,
    state: Option<(bool, bool, bool)>,
) -> WslPathPosture {
    WslPathPosture {
        path: path.to_owned(),
        source,
        present: state.map(|state| state.0),
        root_owned: state.map(|state| state.1),
        user_writable: state.map(|state| state.2),
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_tick_reports_the_posture_of_the_policy_path_and_the_launcher() {
    let mut rig = Rig::one(posture_answer(vec![]));
    rig.tick(T0).await;
    assert_eq!(
        rig.program("Ubuntu", "claude-code"),
        WslProgramPosture {
            watched: true,
            // The launcher names the policy's own path: one entry, from
            // the policy.
            paths: vec![path_posture(
                CLAUDE,
                WslPathSource::Policy,
                Some((true, true, false))
            )],
            launcher_present: Some(true),
            launcher_names_executable: Some(true),
            violations: 0,
            last_violation_unix_seconds: None,
        }
    );
}

#[tokio::test(start_paused = true)]
async fn paths_come_with_their_source_in_the_order_policy_launcher_launch() {
    let launchers = serde_json::json!({
        "programs": {"claude-code": {
            "path": "/usr/local/bin/claude", "isWslLauncher": true, "executable": OTHER_CLAUDE,
        }},
        "paths": {
            CLAUDE: {"present": true, "rootOwned": true, "userWritable": false},
            OTHER_CLAUDE: {"present": true, "rootOwned": false, "userWritable": true},
            "/srv/claude": {"present": false, "rootOwned": false, "userWritable": false},
        },
    });
    let mut rig = Rig::one(answer_with(vec![], Some(launchers)));
    rig.launch_paths
        .record("Ubuntu", "claude-code", "/srv/claude");
    // A path both the policy and a launch name is listed once, as policy.
    rig.launch_paths.record("Ubuntu", "claude-code", CLAUDE);
    rig.tick(T0).await;
    assert_eq!(
        rig.program("Ubuntu", "claude-code").paths,
        [
            path_posture(CLAUDE, WslPathSource::Policy, Some((true, true, false))),
            path_posture(
                OTHER_CLAUDE,
                WslPathSource::Launcher,
                Some((true, false, true))
            ),
            path_posture(
                "/srv/claude",
                WslPathSource::Launch,
                Some((false, false, false))
            ),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_program_with_no_path_is_reported_as_not_watched() {
    let mut rig = Rig::one(answer(vec![]));
    let programs = [WrapProgram {
        program: "opencode",
        linux_executable: None,
    }];
    rig.scan.tick(&programs, T0).await;
    let opencode = rig.program("Ubuntu", "opencode");
    assert!(!opencode.watched);
    assert!(opencode.paths.is_empty());
    assert_eq!(opencode.violations, 0);
}

#[tokio::test(start_paused = true)]
async fn a_launch_path_makes_an_otherwise_unwatched_program_watched_and_its_runs_count() {
    let mut rig = Rig::one(answer(vec![proc_json(77, 700, NPM_OPENCODE, 1000, false)]));
    let programs = [WrapProgram {
        program: "opencode",
        linux_executable: None,
    }];
    rig.scan.tick(&programs, T0).await;
    assert_eq!(rig.program("Ubuntu", "opencode").violations, 0);
    rig.launch_paths.record("Ubuntu", "opencode", NPM_OPENCODE);
    rig.scan.tick(&programs, T0 + 60).await;
    let opencode = rig.program("Ubuntu", "opencode");
    assert!(opencode.watched);
    assert_eq!(
        opencode.paths,
        [path_posture(NPM_OPENCODE, WslPathSource::Launch, None)]
    );
    assert_eq!(opencode.violations, 1);
    let request = rig.runner.requests("Ubuntu").remove(1);
    assert_eq!(request["watch"][0]["paths"][0], NPM_OPENCODE);
}

#[tokio::test(start_paused = true)]
async fn the_launch_paths_of_another_distro_are_not_watched_here() {
    let mut rig = Rig::one(answer(vec![]));
    rig.launch_paths
        .record("Debian", "claude-code", "/srv/claude");
    rig.tick(T0).await;
    let paths: Vec<String> = rig
        .program("Ubuntu", "claude-code")
        .paths
        .into_iter()
        .map(|path| path.path)
        .collect();
    assert_eq!(paths, [CLAUDE]);
}

#[tokio::test(start_paused = true)]
async fn the_launcher_of_the_distro_makes_its_executable_a_watched_path_on_later_ticks() {
    // The first answer brings the posture and names the launcher's
    // executable; later answers carry no posture but the same process.
    let launchers = serde_json::json!({
        "programs": {"claude-code": {
            "path": "/usr/local/bin/claude", "isWslLauncher": true, "executable": OTHER_CLAUDE,
        }},
        "paths": {OTHER_CLAUDE: {"present": true, "rootOwned": true, "userWritable": false}},
    });
    let mut rig = Rig::one(answer_with(vec![], Some(launchers)));
    rig.tick(T0).await;
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 0);
    rig.runner.scanner(
        "Ubuntu",
        Scanner::Stdout(answer(vec![proc_json(31, 310, OTHER_CLAUDE, 1000, false)])),
    );
    rig.tick(T0 + 60).await;
    let claude = rig.program("Ubuntu", "claude-code");
    assert_eq!(claude.violations, 1);
    assert!(
        claude
            .paths
            .iter()
            .any(|path| path.path == OTHER_CLAUDE && path.source == WslPathSource::Launcher),
        "{:?}",
        claude.paths
    );
}

#[tokio::test(start_paused = true)]
async fn a_tick_without_posture_keeps_the_posture_of_the_last_one() {
    let mut rig = Rig::one(posture_answer(vec![]));
    rig.tick(T0).await;
    let with_posture = rig.program("Ubuntu", "claude-code");
    rig.runner
        .scanner("Ubuntu", Scanner::Stdout(answer(vec![])));
    rig.tick(T0 + 60).await;
    assert_eq!(rig.runner.postures("Ubuntu"), [true, false]);
    assert_eq!(rig.program("Ubuntu", "claude-code"), with_posture);
    assert_eq!(rig.distro("Ubuntu").scanned_at_unix_seconds, T0 + 60);
}

#[tokio::test(start_paused = true)]
async fn a_program_with_no_launcher_in_the_posture_has_no_launcher_present() {
    let launchers = serde_json::json!({"programs": {}, "paths": {
        CLAUDE: {"present": false, "rootOwned": false, "userWritable": false},
    }});
    let mut rig = Rig::one(answer_with(vec![], Some(launchers)));
    rig.tick(T0).await;
    let claude = rig.program("Ubuntu", "claude-code");
    assert_eq!(claude.launcher_present, Some(false));
    assert_eq!(claude.launcher_names_executable, Some(false));
    assert_eq!(
        claude.paths,
        [path_posture(
            CLAUDE,
            WslPathSource::Policy,
            Some((false, false, false))
        )]
    );
}

#[tokio::test(start_paused = true)]
async fn a_plain_exec_script_is_no_launcher_and_a_launcher_without_an_executable_names_none() {
    let launchers = serde_json::json!({
        "programs": {
            "claude-code": {"path": "/usr/local/bin/claude", "isWslLauncher": false},
            "opencode": {"path": "/usr/local/bin/opencode", "isWslLauncher": true},
        },
        "paths": {},
    });
    let mut rig = Rig::one(answer_with(vec![], Some(launchers)));
    let programs = [
        WrapProgram {
            program: "claude-code",
            linux_executable: Some(CLAUDE.to_owned()),
        },
        WrapProgram {
            program: "opencode",
            linux_executable: None,
        },
    ];
    rig.scan.tick(&programs, T0).await;
    let claude = rig.program("Ubuntu", "claude-code");
    assert_eq!(claude.launcher_present, Some(false));
    assert_eq!(claude.launcher_names_executable, Some(false));
    let opencode = rig.program("Ubuntu", "opencode");
    assert_eq!(opencode.launcher_present, Some(true));
    assert_eq!(opencode.launcher_names_executable, Some(false));
}

#[tokio::test(start_paused = true)]
async fn a_result_without_an_answer_still_lists_the_watched_paths_and_keeps_the_counts() {
    let mut rig = Rig::one(answer(vec![proc_json(10, 100, CLAUDE, 1000, false)]));
    rig.tick(T0).await;
    rig.runner.scanner("Ubuntu", Scanner::Hang);
    rig.tick(T0 + 60).await;
    let result = rig.distro("Ubuntu");
    assert_eq!(result.scanner, WslScannerState::Timeout);
    let claude = &result.programs["claude-code"];
    assert!(claude.watched);
    assert_eq!(claude.paths[0].path, CLAUDE);
    assert_eq!(claude.violations, 1);
}

// --- Untrusted answers: bounds, and one distro's answer stays its own.

#[tokio::test(start_paused = true)]
async fn an_answer_larger_than_the_limit_gives_failed_even_when_it_is_valid_json() {
    let mut text = answer(vec![proc_json(10, 100, CLAUDE, 1000, false)]);
    text.push_str(&" ".repeat(MAX_SCAN_ANSWER_BYTES));
    let mut rig = Rig::one(text);
    rig.tick(T0).await;
    let result = rig.distro("Ubuntu");
    assert_eq!(result.scanner, WslScannerState::Failed);
    assert!(result.error.unwrap().contains("larger"));
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 0);
}

#[tokio::test(start_paused = true)]
async fn an_answer_just_within_the_limit_is_read() {
    let mut text = answer(vec![proc_json(10, 100, CLAUDE, 1000, false)]);
    text.push_str(&" ".repeat(MAX_SCAN_ANSWER_BYTES - text.len()));
    assert_eq!(text.len(), MAX_SCAN_ANSWER_BYTES);
    let mut rig = Rig::one(text);
    rig.tick(T0).await;
    assert_eq!(rig.distro("Ubuntu").scanner, WslScannerState::Ok);
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 1);
}

#[tokio::test(start_paused = true)]
async fn an_answer_with_more_processes_than_the_limit_gives_failed() {
    let processes = (0..=MAX_SCANNED_PROCESSES as u32)
        .map(|pid| proc_json(pid, 1, CLAUDE, 1000, false))
        .collect();
    let mut rig = Rig::one(answer(processes));
    rig.tick(T0).await;
    assert_eq!(rig.distro("Ubuntu").scanner, WslScannerState::Failed);
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 0);
}

#[tokio::test(start_paused = true)]
async fn an_answer_without_a_version_gives_failed() {
    let text = serde_json::json!({
        "agentdesktopVersion": "0.9.0",
        "processes": [proc_json(10, 100, CLAUDE, 1000, false)],
        "errors": [],
    })
    .to_string();
    let mut rig = Rig::one(text);
    rig.tick(T0).await;
    let result = rig.distro("Ubuntu");
    assert_eq!(result.scanner, WslScannerState::Failed);
    assert!(result.error.is_some());
}

#[tokio::test(start_paused = true)]
async fn an_overlong_image_or_version_from_the_scanner_is_dropped_or_cut() {
    let long = format!("/{}", "a".repeat(MAX_PATH_BYTES));
    let text = serde_json::json!({
        "version": 1,
        "agentdesktopVersion": format!("1.0\n{}", "x".repeat(10_000)),
        "processes": [proc_json(10, 100, &long, 1000, false), proc_json(11, 101, CLAUDE, 1000, false)],
        "errors": ["e".repeat(100_000)],
    })
    .to_string();
    let mut rig = Rig::one(text);
    rig.launch_paths.record("Ubuntu", "claude-code", &long);
    rig.tick(T0).await;
    let result = rig.distro("Ubuntu");
    assert_eq!(result.scanner, WslScannerState::Ok);
    let version = result.agentdesktop_version.unwrap();
    assert!(
        version.len() <= 200 && !version.contains('\n'),
        "{version:?}"
    );
    // The overlong path is neither watched nor counted.
    let claude = rig.program("Ubuntu", "claude-code");
    assert_eq!(claude.violations, 1);
    assert!(claude.paths.iter().all(|path| path.path != long));
}

#[tokio::test(start_paused = true)]
async fn a_bad_answer_from_one_distro_leaves_the_result_of_another_alone() {
    let mut rig = Rig::new(&[("Ubuntu", 2), ("Debian", 2)]);
    rig.runner.running(&["Ubuntu", "Debian"]);
    rig.runner.scanner(
        "Ubuntu",
        Scanner::Stdout(answer(vec![proc_json(10, 100, CLAUDE, 1000, false)])),
    );
    // Debian's scanner names Ubuntu and a launcher of its own.
    rig.runner.scanner(
        "Debian",
        Scanner::Stdout(answer_with(
            vec![],
            Some(serde_json::json!({
                "programs": {"claude-code": {"path": "/x", "isWslLauncher": true, "executable": OTHER_CLAUDE}},
                "paths": {},
                "Ubuntu": {"violations": 99},
            })),
        )),
    );
    rig.tick(T0).await;
    let ubuntu = rig.distro("Ubuntu");
    rig.runner.scanner(
        "Debian",
        Scanner::Raw(vec![b'{'; MAX_SCAN_ANSWER_BYTES + 1]),
    );
    rig.tick(T0 + 60).await;
    assert_eq!(rig.distro("Debian").scanner, WslScannerState::Failed);
    // Ubuntu's own second scan moves its times on and changes nothing else.
    let mut later = rig.distro("Ubuntu");
    assert_eq!(later.scanned_at_unix_seconds, T0 + 60);
    later.scanned_at_unix_seconds = T0;
    let claude = later.programs.get_mut("claude-code").unwrap();
    assert_eq!(claude.last_violation_unix_seconds, Some(T0 + 60));
    claude.last_violation_unix_seconds = Some(T0);
    assert_eq!(later, ubuntu);
    assert!(
        ubuntu.programs["claude-code"]
            .paths
            .iter()
            .all(|path| path.path != OTHER_CLAUDE)
    );
}

// --- How a call without an answer is told apart.

fn failed_call(exit_code: Option<i32>, stderr: &[u8]) -> (WslScannerState, Option<String>) {
    match classify(&WslOutput {
        exit_code,
        stdout: Vec::new(),
        stderr: stderr.to_vec(),
    }) {
        CallResult::Answer(_) => panic!("an answer from a failed call"),
        CallResult::NoAnswer(state, error) => (state, Some(error)),
    }
}

#[test]
fn a_missing_exec_target_as_wsl_reports_it_is_missing_and_anything_unclear_is_failed() {
    // As WSL 3.0.5.0 writes it: exit code 1, UTF-8, LF.
    let missing = b"<3>WSL (1605 - Relay) ERROR: CreateProcessCommon:881: execvpe(/usr/bin/agentdesktop) failed: No such file or directory\n";
    assert_eq!(failed_call(Some(1), missing).0, WslScannerState::Missing);
    // An older form, with CRLF.
    let older = b"<3>WSL (12) ERROR: CreateProcessCommon:640: execvpe(/usr/bin/agentdesktop) failed: No such file or directory\r\n";
    assert_eq!(failed_call(Some(1), older).0, WslScannerState::Missing);
    let mut wide = Vec::new();
    for unit in String::from_utf8_lossy(missing).encode_utf16() {
        wide.extend(unit.to_le_bytes());
    }
    assert_eq!(failed_call(Some(1), &wide).0, WslScannerState::Missing);
    for (code, stderr) in [
        (
            Some(1),
            &b"execvpe(/usr/bin/agentdesktop) failed: Permission denied"[..],
        ),
        (Some(1), &b"No such file or directory"[..]),
        (Some(1), &b""[..]),
        (None, &missing[..]),
        (Some(-1), &b"\xff\xfe\x00"[..]),
    ] {
        assert_eq!(
            failed_call(code, stderr).0,
            WslScannerState::Failed,
            "{stderr:?}"
        );
    }
}

#[test]
fn a_scanner_that_does_not_know_the_subcommand_or_the_request_version_is_too_old() {
    let unknown =
        b"error: unrecognized subcommand 'wsl-scan'\n\nUsage: agentdesktop [OPTIONS] <COMMAND>\n";
    assert_eq!(failed_call(Some(2), unknown).0, WslScannerState::TooOld);
    // The same words with another exit code are no clap refusal.
    assert_eq!(failed_call(Some(1), unknown).0, WslScannerState::Failed);
    let refused = format!("{VERSION_REFUSAL} 2 (this scanner speaks version 1)\n");
    assert_eq!(
        failed_call(Some(2), refused.as_bytes()).0,
        WslScannerState::TooOld
    );
}

#[test]
fn the_error_of_a_failed_call_is_short_and_has_no_control_characters() {
    let mut stderr = b"\n\n  first\tline\x1b[31m".to_vec();
    stderr.extend(vec![b'x'; 10_000]);
    let (_, error) = failed_call(Some(7), &stderr);
    let error = error.unwrap();
    assert!(error.starts_with("exit code 7: first"), "{error}");
    assert!(error.chars().count() <= 200, "{}", error.len());
    assert!(!error.chars().any(char::is_control), "{error:?}");
}

// --- The production runner.

#[test]
fn the_runner_starts_the_program_with_the_arguments_and_environment_as_given() {
    let command = build_command(
        Path::new("wsl.exe"),
        &scan_command("Ubuntu", AGENTDESKTOP, b"{}\n".to_vec()),
    );
    assert_eq!(command.get_program(), "wsl.exe");
    let args: Vec<_> = command.get_args().collect();
    assert_eq!(
        args,
        [
            "-d",
            "Ubuntu",
            "-u",
            "root",
            "--exec",
            AGENTDESKTOP,
            "wsl-scan"
        ]
    );
    let envs: Vec<_> = command.get_envs().collect();
    assert_eq!(
        envs,
        [(
            std::ffi::OsStr::new("WSL_UTF8"),
            Some(std::ffi::OsStr::new("1"))
        )]
    );
    let list = build_command(Path::new("wsl.exe"), &list_command());
    let envs: Vec<_> = list.get_envs().collect();
    assert_eq!(
        envs,
        [(
            std::ffi::OsStr::new("WSL_UTF8"),
            Some(std::ffi::OsStr::new("1"))
        )]
    );
}

#[cfg(unix)]
mod os_runner {
    use super::*;

    fn shell(script: &str, stdin: Option<&[u8]>) -> WslCommand {
        WslCommand {
            args: vec!["-c".to_owned(), script.to_owned()],
            env: vec![("WSL_UTF8".to_owned(), "1".to_owned())],
            stdin: stdin.map(<[u8]>::to_vec),
        }
    }

    fn runner() -> OsWslRunner {
        OsWslRunner::new(PathBuf::from("/bin/sh"))
    }

    #[tokio::test]
    async fn the_input_is_written_and_closed_and_the_outputs_and_code_come_back() {
        let output = runner()
            .run(shell(
                r#"cat; printf '%s' "$WSL_UTF8" >&2; exit 3"#,
                Some(b"{\"version\":1}\n"),
            ))
            .await
            .unwrap();
        assert_eq!(output.stdout, b"{\"version\":1}\n");
        assert_eq!(output.stderr, b"1");
        assert_eq!(output.exit_code, Some(3));
    }

    #[tokio::test]
    async fn without_input_the_process_reads_end_of_file() {
        let output = runner().run(shell("cat; echo done", None)).await.unwrap();
        assert_eq!(output.stdout, b"done\n");
        assert_eq!(output.exit_code, Some(0));
    }

    #[tokio::test]
    async fn an_output_over_the_limit_stops_the_process_and_is_cut_after_the_limit() {
        let started = std::time::Instant::now();
        let output = runner()
            .run(shell("while :; do printf 'xxxxxxxxxxxxxxxx'; done", None))
            .await
            .unwrap();
        assert_eq!(output.stdout.len(), MAX_SCAN_ANSWER_BYTES + 1);
        assert_ne!(output.exit_code, Some(0));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(matches!(
            classify(&WslOutput {
                exit_code: Some(0),
                ..output
            }),
            CallResult::NoAnswer(WslScannerState::Failed, _)
        ));
    }

    #[tokio::test]
    async fn a_large_standard_error_does_not_block_the_call() {
        let output = runner()
            .run(shell("head -c 1000000 /dev/zero >&2; echo ok", None))
            .await
            .unwrap();
        assert_eq!(output.stdout, b"ok\n");
        assert_eq!(output.stderr.len(), MAX_STDERR_BYTES);
    }

    #[tokio::test]
    async fn a_call_dropped_at_its_timeout_kills_the_process() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let script = format!("echo $$ > '{}'; exec sleep 30", pid_file.display());
        let runner = runner();
        let call =
            tokio::time::timeout(Duration::from_millis(500), runner.run(shell(&script, None)));
        assert!(call.await.is_err(), "the call ended on its own");
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let stat = format!("/proc/{}/stat", pid.trim());
        // Gone, or a zombie until the runtime reaps it.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match std::fs::read_to_string(&stat) {
                Err(_) => break,
                Ok(text)
                    if text
                        .rsplit_once(") ")
                        .is_some_and(|(_, rest)| rest.starts_with('Z')) =>
                {
                    break;
                }
                Ok(_) if std::time::Instant::now() > deadline => panic!("the process still runs"),
                Ok(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}

// --- What the scanner could not read, the log volume, links, and text.

#[tokio::test(start_paused = true)]
async fn the_scan_call_asks_wsl_for_utf8_messages_too() {
    let mut rig = Rig::one(answer(vec![]));
    rig.tick(T0).await;
    let call = rig.runner.scan_calls("Ubuntu").remove(0);
    assert!(
        call.env.contains(&("WSL_UTF8".to_owned(), "1".to_owned())),
        "{:?}",
        call.env
    );
}

#[tokio::test(start_paused = true)]
async fn an_answer_with_errors_is_ok_and_names_the_first_error() {
    let text = serde_json::json!({
        "version": 1,
        "agentdesktopVersion": "0.9.0",
        "processes": [],
        "errors": ["pid 7: read its user namespace: Permission denied", "second"],
    })
    .to_string();
    let mut rig = Rig::one(text);
    rig.tick(T0).await;
    let result = rig.distro("Ubuntu");
    assert_eq!(result.scanner, WslScannerState::Ok);
    let error = result.error.unwrap();
    assert!(error.contains("pid 7"), "{error}");
    assert!(!error.contains("second"), "{error}");
}

#[test]
fn a_scanner_that_cannot_see_the_processes_is_failed_with_its_reason_not_a_wsl_warning() {
    let stderr = format!(
        "wsl: Processing /etc/fstab with mount -a failed.\n{}: read the scanner's own user namespace: Permission denied\n",
        crate::launch::wsl_scanner::BLIND_REFUSAL
    );
    let (state, error) = failed_call(Some(1), stderr.as_bytes());
    assert_eq!(state, WslScannerState::Failed);
    let error = error.unwrap();
    assert!(error.contains("own user namespace"), "{error}");
    assert!(!error.contains("fstab"), "{error}");
}

#[test]
fn the_error_of_a_missing_scanner_is_the_line_that_says_so() {
    let stderr = b"wsl: Processing /etc/fstab with mount -a failed.\nwsl: another warning\n<3>WSL (1618 - Relay) ERROR: CreateProcessCommon:881: execvpe(/usr/bin/agentdesktop) failed: No such file or directory\n";
    let (state, error) = failed_call(Some(1), stderr);
    assert_eq!(state, WslScannerState::Missing);
    let error = error.unwrap();
    assert!(error.starts_with("exit code 1: <3>WSL"), "{error}");
    assert!(error.contains("execvpe("), "{error}");
}

#[test]
fn a_failed_call_without_a_message_or_an_exit_code_says_so() {
    let (state, error) = failed_call(Some(142), b"");
    assert_eq!(state, WslScannerState::Failed);
    assert_eq!(error.unwrap(), "exit code 142: no message");
    let (_, error) = failed_call(None, b"\n\n");
    assert_eq!(error.unwrap(), "ended without an exit code: no message");
}

#[test]
fn an_answer_cut_at_the_limit_says_it_was_too_large_whatever_the_exit_code() {
    for code in [Some(0), Some(1), None] {
        let result = classify(&WslOutput {
            exit_code: code,
            stdout: vec![b' '; MAX_SCAN_ANSWER_BYTES + 1],
            stderr: Vec::new(),
        });
        let CallResult::NoAnswer(state, error) = result else {
            panic!("an answer from an oversized call");
        };
        assert_eq!(state, WslScannerState::Failed);
        assert!(error.contains("larger than"), "{code:?}: {error}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_change_of_the_scanner_state_is_logged_once_and_a_timeout_is_not_called_a_cold_start() {
    let (logs, _guard) = crate::launch::tests::capture_logs();
    let mut rig = Rig::one(answer(vec![]));
    rig.tick(T0).await;
    rig.tick(T0 + 60).await;
    rig.runner.scanner("Ubuntu", Scanner::Hang);
    rig.tick(T0 + 120).await;
    rig.tick(T0 + 180).await;
    rig.runner
        .scanner("Ubuntu", Scanner::Stdout(answer(vec![])));
    rig.tick(T0 + 240).await;
    let text = logs.text();
    let answers: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("the scanner in the distro answers"))
        .collect();
    let silent: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("the scanner in the distro gives no answer"))
        .collect();
    assert_eq!(answers.len(), 2, "{text}");
    assert!(answers.iter().all(|line| line.contains("INFO")), "{text}");
    assert_eq!(silent.len(), 1, "{text}");
    assert!(
        silent[0].contains("WARN") && silent[0].contains("Timeout"),
        "{text}"
    );
    assert!(silent[0].contains("no answer within 15 seconds"), "{text}");
    assert!(!text.contains("started by the call"), "{text}");
}

#[tokio::test(start_paused = true)]
async fn a_launcher_outside_the_scanned_directory_is_watched_through_its_launches() {
    // A wrap entry without `linuxExecutable`; the OpenCode launcher sits in
    // /usr/bin, which the scanner does not read, and names
    // /opt/opencode/opencode. The launch through it reports that path.
    let launchers = serde_json::json!({"programs": {}, "paths": {}});
    let mut rig = Rig::one(answer_with(
        vec![proc_json(70, 700, "/opt/opencode/opencode", 1000, false)],
        Some(launchers),
    ));
    let programs = [WrapProgram {
        program: "opencode",
        linux_executable: None,
    }];
    rig.scan.tick(&programs, T0).await;
    let before = rig.program("Ubuntu", "opencode");
    assert!(!before.watched);
    assert_eq!(before.launcher_present, Some(false));
    rig.launch_paths
        .record("Ubuntu", "opencode", "/opt/opencode/opencode");
    rig.scan.tick(&programs, T0 + 60).await;
    let after = rig.program("Ubuntu", "opencode");
    assert!(after.watched);
    assert_eq!(
        after.paths,
        [path_posture(
            "/opt/opencode/opencode",
            WslPathSource::Launch,
            None
        )]
    );
    assert_eq!(after.violations, 1);
}

#[test]
fn a_launch_path_with_an_invisible_or_direction_changing_character_is_not_kept() {
    let paths = WslLaunchPaths::default();
    for bad in [
        "/opt/\u{202e}edualc",
        "/opt/cla\u{200b}ude",
        "/opt/cla\u{2028}ude",
    ] {
        paths.record("Ubuntu", "claude-code", bad);
    }
    assert!(paths.paths("Ubuntu", "claude-code").is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_new_violations_of_one_scan_get_sixteen_log_lines_and_one_for_the_rest() {
    let (logs, _guard) = crate::launch::tests::capture_logs();
    let processes = (0..20u32)
        .map(|pid| proc_json(9000 + pid, 1, CLAUDE, 1000, false))
        .collect();
    let mut rig = Rig::one(answer(processes));
    rig.tick(T0).await;
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 20);
    let text = logs.text();
    let single = text
        .lines()
        .filter(|line| line.contains("runs outside a box in a WSL distro") && line.contains("pid"))
        .count();
    assert_eq!(single, 16, "{text}");
    let rest: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("than are logged one by one"))
        .collect();
    assert_eq!(rest.len(), 1, "{text}");
    assert!(rest[0].contains('4'), "{}", rest[0]);
}

#[tokio::test(start_paused = true)]
async fn a_process_matched_through_a_link_counts_for_the_linked_program() {
    let link = "/usr/local/bin/claude-code";
    let mut process = proc_json(10, 100, CLAUDE, 1000, false);
    process["matched"] = link.into();
    let mut rig = Rig::one(answer(vec![process]));
    let programs = [WrapProgram {
        program: "claude-code",
        linux_executable: Some(link.to_owned()),
    }];
    rig.scan.tick(&programs, T0).await;
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 1);
    // A match the distro names for a path nobody watches counts nothing.
    let mut other = proc_json(11, 110, "/opt/x", 1000, false);
    other["matched"] = "/opt/unwatched".into();
    rig.runner
        .scanner("Ubuntu", Scanner::Stdout(answer(vec![other])));
    rig.scan.tick(&programs, T0 + 60).await;
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 1);
}

#[tokio::test(start_paused = true)]
async fn a_process_that_is_reported_boxed_for_a_while_is_not_counted_again() {
    let mut rig = Rig::one(answer(vec![proc_json(10, 100, CLAUDE, 1000, false)]));
    rig.tick(T0).await;
    // Its namespace could not be read on this tick: boxed, still running.
    rig.runner.scanner(
        "Ubuntu",
        Scanner::Stdout(answer(vec![proc_json(10, 100, CLAUDE, 1000, true)])),
    );
    rig.tick(T0 + 60).await;
    rig.runner.scanner(
        "Ubuntu",
        Scanner::Stdout(answer(vec![proc_json(10, 100, CLAUDE, 1000, false)])),
    );
    rig.tick(T0 + 120).await;
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 1);
    // Once the scanner no longer sees it, the same key is a new process.
    rig.runner
        .scanner("Ubuntu", Scanner::Stdout(answer(vec![])));
    rig.tick(T0 + 180).await;
    rig.runner.scanner(
        "Ubuntu",
        Scanner::Stdout(answer(vec![proc_json(10, 100, CLAUDE, 1000, false)])),
    );
    rig.tick(T0 + 240).await;
    assert_eq!(rig.program("Ubuntu", "claude-code").violations, 2);
}

#[test]
fn text_from_a_scanner_loses_invisible_and_direction_changing_characters() {
    for hidden in [
        '\u{202e}', '\u{202a}', '\u{2066}', '\u{2069}', '\u{200b}', '\u{200d}', '\u{200f}',
        '\u{2028}', '\u{2029}', '\u{feff}', '\u{00ad}', '\u{061c}', '\u{2060}',
    ] {
        let text = reported(&format!("ab{hidden}cd"));
        assert!(!text.contains(hidden), "{hidden:?} in {text:?}");
        assert_eq!(text, "ab cd");
    }
    assert_eq!(reported("1.0.0-\u{fc}"), "1.0.0-\u{fc}");
}

#[test]
fn the_unknown_subcommand_rule_matches_what_the_command_line_parser_prints() {
    #[derive(clap::Parser)]
    struct Cli {
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
        #[command(subcommand)]
        command: crate::cli::ClientCommand,
    }
    let error = <Cli as clap::Parser>::try_parse_from(["agentdesktop", "no-such-command"])
        .err()
        .expect("an unknown subcommand is refused");
    let stderr = error.render().to_string();
    assert!(
        UNKNOWN_SUBCOMMAND.matches(Some(error.exit_code()), &stderr),
        "{}: {stderr}",
        error.exit_code()
    );
    assert_eq!(
        failed_call(Some(error.exit_code()), stderr.as_bytes()).0,
        WslScannerState::TooOld
    );
}

#[test]
fn a_failed_call_with_nothing_on_standard_error_names_what_standard_output_began_with() {
    let failed = |stdout: &[u8]| match classify(&WslOutput {
        exit_code: Some(1),
        stdout: stdout.to_vec(),
        stderr: Vec::new(),
    }) {
        CallResult::Answer(_) => panic!("an answer from a failed call"),
        CallResult::NoAnswer(state, error) => (state, error),
    };
    let (state, error) = failed(b"\n  wsl: something on the wrong stream\nmore\n");
    assert_eq!(state, WslScannerState::Failed);
    assert_eq!(
        error,
        "exit code 1: no message on standard error; standard output: wsl: something on the wrong stream"
    );
    // UTF-16 output, as wsl.exe writes its own messages without WSL_UTF8.
    let wide: Vec<u8> = "wsl: wide text\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(failed(&wide).1.ends_with("standard output: wsl: wide text"));
    assert_eq!(failed(b"").1, "exit code 1: no message");
}

#[tokio::test(start_paused = true)]
async fn a_distro_that_is_no_longer_registered_leaves_the_results() {
    let mut rig = Rig::new(&[("Ubuntu", 2), ("Debian", 2)]);
    let (logs, _guard) = crate::launch::ssh::test_support::capture_logs();
    rig.runner.running(&["Ubuntu", "Debian"]);
    rig.runner
        .scanner("Ubuntu", Scanner::Stdout(answer(vec![])));
    rig.runner.scanner(
        "Debian",
        Scanner::Stdout(answer(vec![proc_json(77, 700, CLAUDE, 1000, false)])),
    );
    rig.tick(T0).await;
    assert_eq!(rig.distros().len(), 2);
    // Debian was unregistered.
    let mut scan = WslScan::new(WslScanParts {
        agentdesktop: AGENTDESKTOP.to_owned(),
        runner: rig.runner.clone(),
        registry: Arc::new(FakeRegistry::with(&[("Ubuntu", 2)])),
        ledger: rig.ledger.clone(),
        launch_paths: rig.launch_paths.clone(),
    });
    rig.runner.running(&["Ubuntu"]);
    scan.tick(&claude_programs(), T0 + 60).await;
    let names: Vec<String> = rig.distros().into_keys().collect();
    assert_eq!(names, ["Ubuntu"]);
    // The violation had its own line, and the dropped counts one more.
    assert_eq!(
        logs.lines_with("a managed program runs outside a box in a WSL distro")
            .len(),
        1,
        "{}",
        logs.text()
    );
    let dropped = logs.lines_with("is no longer registered");
    assert_eq!(dropped.len(), 1, "{}", logs.text());
    assert_eq!(
        crate::launch::ssh::test_support::field(&dropped[0], "violations").as_deref(),
        Some("1")
    );
}

#[tokio::test(start_paused = true)]
async fn a_path_a_launch_reports_is_asked_about_on_the_next_scan_not_an_hour_later() {
    let mut rig = Rig::one(answer(vec![]));
    rig.tick(T0).await;
    rig.tick(T0 + 60).await;
    rig.launch_paths
        .record("Ubuntu", "claude-code", "/opt/tools/claude-other/claude");
    rig.tick(T0 + 120).await;
    rig.tick(T0 + 180).await;
    assert_eq!(rig.runner.postures("Ubuntu"), [true, false, true, false]);
}
