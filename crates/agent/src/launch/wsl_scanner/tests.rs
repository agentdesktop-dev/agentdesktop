//! The distro-side scanner over a `/proc` fixture tree and launcher files.

use super::*;

// The fixtures need a Unix file system; the serde test runs everywhere.
#[cfg(unix)]
const CLAUDE_LAUNCHER: &str =
    include_str!("../../../../../scripts/linux-package/templates/goldens/claude-wsl");
#[cfg(unix)]
const OPENCODE_LAUNCHER: &str =
    include_str!("../../../../../scripts/linux-package/templates/goldens/opencode-wsl");
#[cfg(unix)]
const COPILOT_LAUNCHER: &str =
    include_str!("../../../../../scripts/linux-package/templates/goldens/copilot-wsl");

const CLAUDE: &str = "/opt/anthropic/claude-code/claude";
#[cfg(unix)]
const OWN_NAMESPACE: &str = "user:[4026531837]";
#[cfg(unix)]
const BOX_NAMESPACE: &str = "user:[4026532901]";

fn watch(program: &str, paths: &[&str]) -> WatchProgram {
    WatchProgram {
        program: program.to_owned(),
        paths: paths.iter().map(|path| (*path).to_owned()).collect(),
    }
}

fn request(posture: bool, watch: Vec<WatchProgram>) -> ScanRequest {
    ScanRequest {
        version: 1,
        posture,
        watch,
    }
}

#[test]
fn the_request_and_the_answer_use_camel_case_and_ignore_fields_they_do_not_know() {
    let parsed: ScanRequest = serde_json::from_str(
        r#"{"version":1,"posture":true,"watch":[{"program":"claude-code","paths":["/a"],"future":1}],"extra":{}}"#,
    )
    .unwrap();
    assert_eq!(parsed, request(true, vec![watch("claude-code", &["/a"])]));
    let minimal: ScanRequest = serde_json::from_str(r#"{"version":1}"#).unwrap();
    assert!(!minimal.posture && minimal.watch.is_empty());
    let answer = ScanAnswer {
        version: 1,
        agentdesktop_version: "0.9.0".to_owned(),
        processes: vec![ScannedProcess {
            pid: 7,
            start_ticks: 99,
            image: CLAUDE.to_owned(),
            uid: 1000,
            boxed: false,
            matched: None,
        }],
        launchers: None,
        errors: vec![],
    };
    let json = serde_json::to_value(&answer).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "version": 1,
            "agentdesktopVersion": "0.9.0",
            "processes": [{"pid": 7, "startTicks": 99, "image": CLAUDE, "uid": 1000, "boxed": false}],
            "errors": [],
        })
    );
    assert_eq!(serde_json::from_value::<ScanAnswer>(json).unwrap(), answer);
}

#[cfg(unix)]
mod fixture {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};

    use super::*;

    /// A fake `/proc` and a launcher directory.
    pub(super) struct Host {
        pub(super) dir: tempfile::TempDir,
    }

    impl Host {
        pub(super) fn new() -> Self {
            let host = Self {
                dir: tempfile::tempdir().unwrap(),
            };
            std::fs::create_dir_all(host.proc()).unwrap();
            std::fs::create_dir_all(host.launchers()).unwrap();
            std::fs::create_dir_all(host.proc().join("self/ns")).unwrap();
            symlink(OWN_NAMESPACE, host.proc().join("self/ns/user")).unwrap();
            // Entries of /proc that are no process.
            std::fs::create_dir_all(host.proc().join("sys")).unwrap();
            std::fs::write(host.proc().join("version"), "Linux version 6\n").unwrap();
            host
        }

        pub(super) fn proc(&self) -> PathBuf {
            self.dir.path().join("proc")
        }

        pub(super) fn launchers(&self) -> PathBuf {
            self.dir.path().join("launchers")
        }

        /// A process: `comm` may hold spaces and parentheses.
        pub(super) fn process(
            &self,
            pid: u32,
            comm: &str,
            image: &str,
            uid: u32,
            start_ticks: u64,
            namespace: Option<&str>,
        ) {
            let dir = self.proc().join(pid.to_string());
            std::fs::create_dir_all(dir.join("ns")).unwrap();
            symlink(image, dir.join("exe")).unwrap();
            std::fs::write(
                dir.join("stat"),
                format!(
                    "{pid} ({comm}) S 1 {pid} {pid} 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 {start_ticks} 1000000 100 18446744073709551615 0 0 0\n"
                ),
            )
            .unwrap();
            std::fs::write(
                dir.join("status"),
                format!(
                    "Name:\tx\nUmask:\t0022\nState:\tS (sleeping)\nPid:\t{pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
                ),
            )
            .unwrap();
            if let Some(namespace) = namespace {
                symlink(namespace, dir.join("ns/user")).unwrap();
            }
        }

        pub(super) fn launcher(&self, name: &str, text: &str) {
            std::fs::write(self.launchers().join(name), text).unwrap();
        }

        pub(super) fn scan(&self, request: &ScanRequest) -> ScanAnswer {
            let proc = self.proc();
            let launchers = self.launchers();
            scan(
                request,
                &ScanEnv {
                    proc_root: &proc,
                    launcher_dir: &launchers,
                    agentdesktop_version: "0.9.0",
                },
            )
        }

        pub(super) fn line(&self, input: &str) -> Result<String, String> {
            let proc = self.proc();
            let launchers = self.launchers();
            answer_line(
                input,
                &ScanEnv {
                    proc_root: &proc,
                    launcher_dir: &launchers,
                    agentdesktop_version: "0.9.0",
                },
            )
        }
    }

    pub(super) fn file_with_mode(path: &Path, mode: u32) {
        std::fs::write(path, b"x").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

#[cfg(unix)]
mod over_a_proc_fixture {
    use super::fixture::{Host, file_with_mode};
    use super::*;

    fn images(answer: &ScanAnswer) -> Vec<(u32, String)> {
        let mut found: Vec<(u32, String)> = answer
            .processes
            .iter()
            .map(|process| (process.pid, process.image.clone()))
            .collect();
        found.sort();
        found
    }

    #[test]
    fn a_process_of_a_watched_image_is_reported_with_its_identity() {
        let host = Host::new();
        host.process(4242, "claude", CLAUDE, 1000, 777_001, Some(OWN_NAMESPACE));
        let answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        assert_eq!(answer.version, 1);
        assert_eq!(answer.agentdesktop_version, "0.9.0");
        assert!(answer.errors.is_empty(), "{:?}", answer.errors);
        assert_eq!(
            answer.processes,
            vec![ScannedProcess {
                pid: 4242,
                start_ticks: 777_001,
                image: CLAUDE.to_owned(),
                uid: 1000,
                boxed: false,
                matched: None,
            }]
        );
    }

    #[test]
    fn processes_of_every_uid_are_reported_with_the_uid_of_each() {
        let host = Host::new();
        host.process(10, "claude", CLAUDE, 0, 1, Some(OWN_NAMESPACE));
        host.process(11, "claude", CLAUDE, 1000, 2, Some(OWN_NAMESPACE));
        host.process(12, "claude", CLAUDE, 1001, 3, Some(OWN_NAMESPACE));
        let mut answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        answer.processes.sort_by_key(|process| process.pid);
        let uids: Vec<(u32, u32)> = answer
            .processes
            .iter()
            .map(|process| (process.pid, process.uid))
            .collect();
        assert_eq!(uids, [(10, 0), (11, 1000), (12, 1001)]);
    }

    #[test]
    fn a_process_in_another_user_namespace_is_boxed_and_one_in_the_scanners_is_not() {
        let host = Host::new();
        host.process(20, "claude", CLAUDE, 1000, 5, Some(BOX_NAMESPACE));
        host.process(21, "claude", CLAUDE, 1000, 6, Some(OWN_NAMESPACE));
        let mut answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        answer.processes.sort_by_key(|process| process.pid);
        assert_eq!(
            answer
                .processes
                .iter()
                .map(|process| (process.pid, process.boxed))
                .collect::<Vec<_>>(),
            [(20, true), (21, false)]
        );
    }

    #[test]
    fn a_process_whose_namespace_cannot_be_read_counts_as_boxed() {
        let host = Host::new();
        host.process(30, "claude", CLAUDE, 1000, 5, None);
        let answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        assert_eq!(answer.processes.len(), 1);
        assert!(answer.processes[0].boxed);
    }

    #[test]
    fn other_images_are_not_reported_and_nothing_watched_reports_nothing() {
        let host = Host::new();
        host.process(40, "bash", "/usr/bin/bash", 1000, 5, Some(OWN_NAMESPACE));
        host.process(
            41,
            "claude",
            "/home/dev/.local/bin/claude",
            1000,
            6,
            Some(OWN_NAMESPACE),
        );
        host.process(42, "claude", CLAUDE, 1000, 7, Some(OWN_NAMESPACE));
        let answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        assert_eq!(images(&answer), [(42, CLAUDE.to_owned())]);
        let nothing = host.scan(&request(false, vec![]));
        assert!(nothing.processes.is_empty());
        let no_paths = host.scan(&request(false, vec![watch("claude-code", &[])]));
        assert!(no_paths.processes.is_empty());
    }

    #[test]
    fn a_process_that_matches_two_entries_is_reported_once() {
        let host = Host::new();
        host.process(50, "claude", CLAUDE, 1000, 5, Some(OWN_NAMESPACE));
        host.launcher("claude", CLAUDE_LAUNCHER);
        let answer = host.scan(&request(
            false,
            vec![
                watch("claude-code", &[CLAUDE, CLAUDE]),
                watch("opencode", &[CLAUDE]),
            ],
        ));
        assert_eq!(images(&answer), [(50, CLAUDE.to_owned())]);
    }

    #[test]
    fn processes_that_cannot_be_identified_are_skipped_and_the_rest_are_reported() {
        let host = Host::new();
        // No exe link (a kernel thread or a process that is gone).
        std::fs::create_dir_all(host.proc().join("60")).unwrap();
        // An exe but no stat: no start time, no identity.
        host.process(61, "claude", CLAUDE, 1000, 5, Some(OWN_NAMESPACE));
        std::fs::remove_file(host.proc().join("61/stat")).unwrap();
        // An exe and a stat that is garbage.
        host.process(62, "claude", CLAUDE, 1000, 5, Some(OWN_NAMESPACE));
        std::fs::write(host.proc().join("62/stat"), "garbage").unwrap();
        host.process(63, "claude", CLAUDE, 1000, 9, Some(OWN_NAMESPACE));
        let answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        assert_eq!(images(&answer), [(63, CLAUDE.to_owned())]);
    }

    #[test]
    fn the_start_time_survives_a_command_name_with_spaces_and_parentheses() {
        let host = Host::new();
        host.process(
            70,
            "a) S 1 (b c",
            CLAUDE,
            1000,
            123_456,
            Some(OWN_NAMESPACE),
        );
        let answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        assert_eq!(answer.processes[0].start_ticks, 123_456);
    }

    #[test]
    fn entries_of_the_proc_root_that_are_no_process_are_ignored() {
        let host = Host::new();
        host.process(80, "claude", CLAUDE, 1000, 5, Some(OWN_NAMESPACE));
        std::fs::create_dir_all(host.proc().join("12abc")).unwrap();
        let answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        assert!(answer.errors.is_empty(), "{:?}", answer.errors);
        assert_eq!(images(&answer), [(80, CLAUDE.to_owned())]);
    }

    #[test]
    fn an_unreadable_proc_root_is_an_error_in_the_answer_and_no_panic() {
        let host = Host::new();
        let missing = host.dir.path().join("no-proc");
        let launchers = host.launchers();
        let answer = scan(
            &request(false, vec![watch("claude-code", &[CLAUDE])]),
            &ScanEnv {
                proc_root: &missing,
                launcher_dir: &launchers,
                agentdesktop_version: "0.9.0",
            },
        );
        assert_eq!(answer.version, 1);
        assert!(answer.processes.is_empty());
        assert!(!answer.errors.is_empty());
    }

    // --- Launchers.

    #[test]
    fn the_executable_a_wsl_launcher_names_is_watched_without_being_in_the_request() {
        let host = Host::new();
        host.launcher("claude", CLAUDE_LAUNCHER);
        host.process(90, "claude", CLAUDE, 1000, 5, Some(OWN_NAMESPACE));
        host.process(
            91,
            "other",
            "/opt/other/claude",
            1000,
            6,
            Some(OWN_NAMESPACE),
        );
        let answer = host.scan(&request(false, vec![watch("claude-code", &[])]));
        assert_eq!(images(&answer), [(90, CLAUDE.to_owned())]);
    }

    #[test]
    fn the_launcher_of_a_program_that_is_not_in_the_request_adds_nothing() {
        let host = Host::new();
        host.launcher("claude", CLAUDE_LAUNCHER);
        host.process(92, "claude", CLAUDE, 1000, 5, Some(OWN_NAMESPACE));
        let answer = host.scan(&request(false, vec![watch("opencode", &[])]));
        assert!(answer.processes.is_empty());
    }

    #[test]
    fn the_posture_is_only_in_the_answer_when_it_is_asked_for() {
        let host = Host::new();
        host.launcher("claude", CLAUDE_LAUNCHER);
        let without = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        assert!(without.launchers.is_none());
        let with = host.scan(&request(true, vec![watch("claude-code", &[CLAUDE])]));
        assert!(with.launchers.is_some());
        let json = serde_json::to_value(&without).unwrap();
        assert!(json.get("launchers").is_none(), "{json}");
    }

    #[test]
    fn the_packaged_launchers_are_recognised_and_only_the_claude_one_names_an_executable() {
        let host = Host::new();
        host.launcher("claude", CLAUDE_LAUNCHER);
        host.launcher("opencode", OPENCODE_LAUNCHER);
        host.launcher("copilot", COPILOT_LAUNCHER);
        let answer = host.scan(&request(
            true,
            vec![
                watch("claude-code", &[]),
                watch("opencode", &[]),
                watch("copilot", &[]),
            ],
        ));
        let programs = answer.launchers.unwrap().programs;
        let launcher = |name: &str| host.launchers().join(name).to_string_lossy().into_owned();
        assert_eq!(
            programs["claude-code"],
            LauncherInfo {
                path: launcher("claude"),
                is_wsl_launcher: true,
                executable: Some(CLAUDE.to_owned()),
            }
        );
        assert_eq!(
            programs["opencode"],
            LauncherInfo {
                path: launcher("opencode"),
                is_wsl_launcher: true,
                executable: None,
            }
        );
        assert_eq!(
            programs["copilot"],
            LauncherInfo {
                path: launcher("copilot"),
                is_wsl_launcher: true,
                executable: None,
            }
        );
    }

    #[test]
    fn a_script_that_only_execs_the_program_is_no_wsl_launcher() {
        let host = Host::new();
        host.launcher(
            "claude",
            "#!/bin/sh\nexec /opt/anthropic/claude-code/claude \"$@\"\n",
        );
        host.launcher(
            "opencode",
            "#!/bin/sh\nexec \"/usr/bin/agentdesktop\" --socket \"$S\" run --wait opencode -- \"$@\"\n",
        );
        std::fs::write(
            host.launchers().join("copilot"),
            [0x7f, b'E', b'L', b'F', 0, 159, 146, 0xff],
        )
        .unwrap();
        let answer = host.scan(&request(
            true,
            vec![
                watch("claude-code", &[]),
                watch("opencode", &[]),
                watch("copilot", &[]),
            ],
        ));
        let programs = answer.launchers.unwrap().programs;
        for program in ["claude-code", "opencode", "copilot"] {
            assert!(!programs[program].is_wsl_launcher, "{program}");
            assert_eq!(programs[program].executable, None, "{program}");
        }
    }

    #[test]
    fn a_program_without_a_launcher_file_has_no_launcher_entry() {
        let host = Host::new();
        host.launcher("claude", CLAUDE_LAUNCHER);
        let answer = host.scan(&request(
            true,
            vec![watch("claude-code", &[]), watch("opencode", &[])],
        ));
        let programs = answer.launchers.unwrap().programs;
        assert!(programs.contains_key("claude-code"));
        assert!(!programs.contains_key("opencode"));
    }

    // --- Path posture.

    #[test]
    fn a_path_that_is_not_there_is_not_present() {
        let host = Host::new();
        let answer = host.scan(&request(true, vec![watch("claude-code", &[CLAUDE])]));
        assert_eq!(
            answer.launchers.unwrap().paths[CLAUDE],
            PathState {
                present: false,
                root_owned: false,
                user_writable: false
            }
        );
    }

    #[test]
    fn a_file_others_can_write_is_user_writable_and_one_nobody_else_can_write_is_not() {
        let host = Host::new();
        let open = host.dir.path().join("open");
        let closed = host.dir.path().join("closed");
        file_with_mode(&open, 0o666);
        file_with_mode(&closed, 0o555);
        let paths = [
            open.to_string_lossy().into_owned(),
            closed.to_string_lossy().into_owned(),
        ];
        let answer = host.scan(&request(
            true,
            vec![watch("claude-code", &[&paths[0], &paths[1]])],
        ));
        let states = answer.launchers.unwrap().paths;
        assert!(states[&paths[0]].present && states[&paths[0]].user_writable);
        assert!(states[&paths[1]].present);
        // Whatever owns the fixture, a file nobody can write is not
        // writable by a user.
        assert!(!states[&paths[1]].user_writable);
    }

    #[test]
    fn root_ownership_follows_the_owner_of_the_file() {
        let host = Host::new();
        let file = host.dir.path().join("owned");
        file_with_mode(&file, 0o755);
        let path = file.to_string_lossy().into_owned();
        let answer = host.scan(&request(true, vec![watch("claude-code", &[&path])]));
        let state = answer.launchers.unwrap().paths[&path].clone();
        // SAFETY: geteuid has no preconditions.
        let owner_is_root = unsafe { libc::geteuid() } == 0;
        assert_eq!(state.root_owned, owner_is_root);
        // The owner can write it: writable by a user unless the user is root.
        assert_eq!(state.user_writable, !owner_is_root);
    }

    #[test]
    fn every_watched_path_and_every_launcher_executable_has_a_path_state() {
        let host = Host::new();
        host.launcher("claude", CLAUDE_LAUNCHER);
        let answer = host.scan(&request(
            true,
            vec![watch("claude-code", &["/usr/lib/other/claude"])],
        ));
        let paths = answer.launchers.unwrap().paths;
        assert!(paths.contains_key("/usr/lib/other/claude"));
        assert!(paths.contains_key(CLAUDE));
    }

    // --- The line protocol.

    #[test]
    fn a_request_line_gets_one_answer_line_that_parses_back() {
        let host = Host::new();
        host.process(100, "claude", CLAUDE, 1000, 5, Some(OWN_NAMESPACE));
        let line = host
            .line(&format!(
                r#"{{"version":1,"posture":false,"watch":[{{"program":"claude-code","paths":["{CLAUDE}"]}}]}}"#
            ))
            .unwrap();
        assert!(!line.contains('\n'), "{line:?}");
        let answer: ScanAnswer = serde_json::from_str(&line).unwrap();
        assert_eq!(answer.version, 1);
        assert_eq!(answer.processes.len(), 1);
    }

    #[test]
    fn a_request_with_fields_the_scanner_does_not_know_is_accepted() {
        let host = Host::new();
        let line = host
            .line(r#"{"version":1,"posture":false,"watch":[],"later":{"x":1}}"#)
            .unwrap();
        assert!(serde_json::from_str::<ScanAnswer>(&line).is_ok());
    }

    #[test]
    fn a_line_that_is_no_request_or_asks_for_another_version_is_refused() {
        let host = Host::new();
        for input in [
            "",
            "garbage",
            "{",
            r#"{"posture":true}"#,
            r#"{"version":2,"posture":false,"watch":[]}"#,
            r#"{"version":0}"#,
        ] {
            assert!(host.line(input).is_err(), "{input:?}");
        }
    }
}

#[cfg(unix)]
mod beyond_the_fixture_basics {
    use super::fixture::Host;
    use super::*;

    #[test]
    fn a_process_whose_executable_was_replaced_while_it_runs_is_still_reported() {
        let host = Host::new();
        host.process(
            110,
            "claude",
            &format!("{CLAUDE} (deleted)"),
            1000,
            5,
            Some(OWN_NAMESPACE),
        );
        let answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        assert_eq!(answer.processes.len(), 1);
        assert_eq!(answer.processes[0].image, CLAUDE);
    }

    #[test]
    fn a_process_whose_namespace_cannot_be_read_is_named_in_the_errors() {
        let host = Host::new();
        host.process(120, "claude", CLAUDE, 1000, 5, None);
        host.process(121, "claude", CLAUDE, 1000, 6, Some(OWN_NAMESPACE));
        let answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        assert_eq!(answer.errors.len(), 1, "{:?}", answer.errors);
        assert!(answer.errors[0].contains("pid 120"), "{:?}", answer.errors);
    }

    #[test]
    fn without_its_own_namespace_the_scanner_says_so_and_counts_every_process_as_boxed() {
        let host = Host::new();
        std::fs::remove_file(host.proc().join("self/ns/user")).unwrap();
        host.process(130, "claude", CLAUDE, 1000, 5, Some(OWN_NAMESPACE));
        let answer = host.scan(&request(false, vec![watch("claude-code", &[CLAUDE])]));
        assert!(answer.processes[0].boxed);
        assert!(!answer.errors.is_empty());
    }

    #[test]
    fn a_quoted_executable_in_a_launcher_is_read_without_its_quotes() {
        let host = Host::new();
        host.launcher(
            "claude",
            "#!/bin/sh\nexec \"/usr/local/bin/agentdesktop\" wsl-run --launcher \"$0\" --executable '/opt/my claude/claude' claude -- \"$@\"\n",
        );
        let answer = host.scan(&request(true, vec![watch("claude-code", &[])]));
        assert_eq!(
            answer.launchers.unwrap().programs["claude-code"]
                .executable
                .as_deref(),
            Some("/opt/my claude/claude")
        );
    }

    #[test]
    fn a_launcher_that_names_no_absolute_executable_names_none() {
        let host = Host::new();
        host.launcher(
            "claude",
            "#!/bin/sh\nexec agentdesktop wsl-run --launcher \"$0\" --executable claude claude -- \"$@\"\n",
        );
        let answer = host.scan(&request(true, vec![watch("claude-code", &[])]));
        let launcher = &answer.launchers.unwrap().programs["claude-code"];
        assert!(launcher.is_wsl_launcher);
        assert_eq!(launcher.executable, None);
    }

    #[test]
    fn a_request_of_another_version_is_refused_with_the_words_the_daemon_reads() {
        let host = Host::new();
        let error = host
            .line(r#"{"version":2,"posture":false,"watch":[]}"#)
            .unwrap_err();
        assert!(error.starts_with(VERSION_REFUSAL), "{error}");
    }
}

#[cfg(unix)]
mod what_the_scanner_must_not_do {
    use super::fixture::Host;
    use super::*;

    #[test]
    fn a_scanner_without_its_own_namespace_answers_no_line_but_an_error() {
        let host = Host::new();
        std::fs::remove_file(host.proc().join("self/ns/user")).unwrap();
        host.process(140, "claude", CLAUDE, 1000, 5, Some(OWN_NAMESPACE));
        let error = host
            .line(&format!(
                r#"{{"version":1,"watch":[{{"program":"claude-code","paths":["{CLAUDE}"]}}]}}"#
            ))
            .unwrap_err();
        assert!(error.starts_with(BLIND_REFUSAL), "{error}");
        assert!(error.contains("own user namespace"), "{error}");
    }

    #[test]
    fn a_scanner_that_cannot_read_the_process_list_answers_no_line_but_an_error() {
        let host = Host::new();
        let missing = host.dir.path().join("no-proc");
        let launchers = host.launchers();
        let error = answer_line(
            &format!(
                r#"{{"version":1,"watch":[{{"program":"claude-code","paths":["{CLAUDE}"]}}]}}"#
            ),
            &ScanEnv {
                proc_root: &missing,
                launcher_dir: &launchers,
                agentdesktop_version: "0.9.0",
            },
        )
        .unwrap_err();
        assert!(error.starts_with(BLIND_REFUSAL), "{error}");
    }

    #[test]
    fn a_watched_path_that_is_a_link_matches_the_image_it_resolves_to() {
        let host = Host::new();
        let real = host.dir.path().join("opt/claude");
        std::fs::create_dir_all(real.parent().unwrap()).unwrap();
        std::fs::write(&real, b"x").unwrap();
        let link = host.dir.path().join("bin/claude");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let real = std::fs::canonicalize(&real).unwrap();
        let real = real.to_str().unwrap();
        let link = link.to_str().unwrap();
        host.process(150, "claude", real, 1000, 5, Some(OWN_NAMESPACE));
        let answer = host.scan(&request(false, vec![watch("claude-code", &[link])]));
        assert_eq!(answer.processes.len(), 1, "{answer:?}");
        assert_eq!(answer.processes[0].image, real);
        assert_eq!(answer.processes[0].matched.as_deref(), Some(link));
        // Asked for as it is, the image matches as itself.
        let direct = host.scan(&request(false, vec![watch("claude-code", &[real])]));
        assert_eq!(direct.processes[0].matched, None);
    }

    #[test]
    fn a_fifo_in_place_of_a_launcher_is_no_launcher_and_does_not_block() {
        let host = Host::new();
        let fifo =
            std::ffi::CString::new(host.launchers().join("claude").to_str().unwrap()).unwrap();
        // SAFETY: the path is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        let proc = host.proc();
        let launchers = host.launchers();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let answer = scan(
                &request(true, vec![watch("claude-code", &[])]),
                &ScanEnv {
                    proc_root: &proc,
                    launcher_dir: &launchers,
                    agentdesktop_version: "0.9.0",
                },
            );
            let _ = done.send(answer);
        });
        let answer = finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the scan blocked on the FIFO");
        assert!(
            !answer
                .launchers
                .unwrap()
                .programs
                .contains_key("claude-code")
        );
    }

    #[test]
    fn a_launcher_file_larger_than_the_read_limit_is_no_launcher() {
        let host = Host::new();
        let mut text = CLAUDE_LAUNCHER.to_owned();
        text.push_str(&"#".repeat(LAUNCHER_READ_LIMIT as usize));
        host.launcher("claude", &text);
        let answer = host.scan(&request(true, vec![watch("claude-code", &[])]));
        let launcher = &answer.launchers.unwrap().programs["claude-code"];
        assert!(!launcher.is_wsl_launcher);
        assert_eq!(launcher.executable, None);
    }

    #[test]
    fn only_a_root_owned_binary_that_nobody_else_can_write_may_scan() {
        let path = Path::new("/usr/bin/agentdesktop");
        assert_eq!(binary_owner_ok(path, 0, 0o100755), Ok(()));
        assert_eq!(binary_owner_ok(path, 0, 0o100555), Ok(()));
        for (uid, mode) in [
            (1000, 0o100755),
            (0, 0o100775),
            (0, 0o100757),
            (1000, 0o100700),
        ] {
            let error = binary_owner_ok(path, uid, mode).unwrap_err();
            assert!(error.starts_with(OWNER_REFUSAL), "{error}");
        }
    }
}

/// Forks a child that runs `prepare`, arms a one-second deadline and blocks
/// reading a pipe that never ends; returns its wait status, or panics when
/// it is still running after five seconds.
#[cfg(target_os = "linux")]
fn blocked_child_status(prepare: fn()) -> i32 {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: the child only rearranges its signal state and descriptors,
    // arms the alarm, reads and exits; it never returns into the harness.
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        prepare();
        // SAFETY: both descriptors are valid in the child.
        unsafe {
            libc::dup2(fds[0], 0);
            libc::close(fds[1]);
        }
        arm_deadline(1);
        let _ = read_request();
        // SAFETY: _exit ends the child without running the harness's code.
        unsafe { libc::_exit(0) };
    }
    // The write end stays open: the child's read never sees end of input.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut status = 0;
    loop {
        // SAFETY: `status` receives the child's status.
        let done = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
        if done == child {
            break;
        }
        if std::time::Instant::now() > deadline {
            // SAFETY: the child and the descriptors are ours.
            unsafe {
                libc::kill(child, libc::SIGKILL);
                libc::waitpid(child, &mut status, 0);
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            panic!("the scanner did not end at its deadline");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // SAFETY: the descriptors are ours.
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
    status
}

/// The deadline ends a scanner that blocks on its input.
#[cfg(target_os = "linux")]
#[test]
fn a_scanner_blocked_on_its_input_ends_itself_at_its_deadline() {
    assert!(
        std::time::Duration::from_secs(u64::from(SCANNER_DEADLINE_SECONDS))
            < crate::launch::wsl_scan::WSL_SCAN_TIMEOUT
    );
    let status = blocked_child_status(|| {});
    assert!(libc::WIFSIGNALED(status), "status {status}");
    assert_eq!(libc::WTERMSIG(status), libc::SIGALRM);
}

/// A scanner started with SIGALRM ignored and blocked (both survive exec)
/// still ends at its deadline.
#[cfg(target_os = "linux")]
#[test]
fn a_scanner_started_with_the_alarm_ignored_and_blocked_still_ends_at_its_deadline() {
    let status = blocked_child_status(|| {
        // SAFETY: plain system calls on the child's own signal state.
        unsafe {
            libc::signal(libc::SIGALRM, libc::SIG_IGN);
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGALRM);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        }
    });
    assert!(libc::WIFSIGNALED(status), "status {status}");
    assert_eq!(libc::WTERMSIG(status), libc::SIGALRM);
}

#[cfg(unix)]
mod path_rules {
    use super::fixture::Host;
    use super::*;

    #[test]
    fn a_launcher_executable_with_an_invisible_character_names_none() {
        let host = Host::new();
        host.launcher(
            "claude",
            "#!/bin/sh\nexec agentdesktop wsl-run --launcher \"$0\" --executable /opt/cla\u{202e}ude claude -- \"$@\"\n",
        );
        let answer = host.scan(&request(true, vec![watch("claude-code", &[])]));
        let launcher = &answer.launchers.unwrap().programs["claude-code"];
        assert!(launcher.is_wsl_launcher);
        assert_eq!(launcher.executable, None);
    }

    #[test]
    fn a_duplicate_path_does_not_count_against_the_limit_of_watched_paths() {
        let host = Host::new();
        let mut paths: Vec<String> = (0..MAX_WATCHED_PATHS)
            .map(|index| format!("/opt/p{index}/claude"))
            .collect();
        paths.push(paths[0].clone());
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let answer = host.scan(&request(false, vec![watch("claude-code", &refs)]));
        assert!(answer.errors.is_empty(), "{:?}", answer.errors);
        paths.push("/opt/one-more/claude".to_owned());
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let answer = host.scan(&request(false, vec![watch("claude-code", &refs)]));
        assert_eq!(answer.errors.len(), 1, "{:?}", answer.errors);
    }
}
