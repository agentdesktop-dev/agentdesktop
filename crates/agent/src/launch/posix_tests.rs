//! Tests for the POSIX launch plan and the MXC bubblewrap request.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use super::engine::{Engine, mxc::MxcEngine};
use super::plan::{ConsolePlan, PathStyle};
use super::tests::FakeRelay;
use super::*;

const HOME: &str = "/home/dev";
const LAUNCH_DIR: &str = "/home/dev/.local/state/agentdesktop/launches/0123456789abcdef";

fn relay() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 4000))
}

fn posix_plan(
    existing: &[&str],
    egress: agentdesktop_core::config::ContainmentEgress,
    args: &[&str],
) -> plan::LaunchPlan {
    posix_plan_for(&profile::CLAUDE_CODE, existing, egress, args)
}

fn posix_plan_for(
    profile: &profile::ProgramProfile,
    existing: &[&str],
    egress: agentdesktop_core::config::ContainmentEgress,
    args: &[&str],
) -> plan::LaunchPlan {
    let existing: BTreeSet<String> = existing.iter().map(|path| (*path).to_owned()).collect();
    let exists = |path: &Path| existing.contains(path.to_str().unwrap());
    let is_dir = |path: &Path| path.to_str() == Some("/ws/.git");
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    plan_program(
        &LaunchInput {
            style: PathStyle::Posix,
            host_proxy: Some(relay()),
            launch_id: "0123456789abcdef".into(),
            executable: PathBuf::from("/home/dev/.local/share/claude/versions/2.1.0"),
            client_exe_dir: PathBuf::from("/usr/local/bin"),
            cwd: PathBuf::from("/ws"),
            args: check_args_for(PathStyle::Posix, &args).unwrap(),
            home: PathBuf::from(HOME),
            state_dir: PathBuf::from("/home/dev/.local/state/agentdesktop"),
            launch_dir: PathBuf::from(LAUNCH_DIR),
            git_dir: None,
            program_files_claude: None,
            egress,
            relay_base_url: crate::llm_proxy::sessions::sandbox_base_url(
                MxcEngine.box_relay(PathStyle::Posix, relay()),
            ),
            pairing: "test-pairing".into(),
            base_env: BTreeMap::from([("LANG".to_owned(), "C.UTF-8".to_owned())]),
            ssh_enabled: false,
            exists: &exists,
            is_dir: &is_dir,
            console: ConsolePlan::Window,
        },
        profile,
        (!profile.is_claude()).then_some("claude-haiku-4-5"),
    )
}

fn deny() -> agentdesktop_core::config::ContainmentEgress {
    agentdesktop_core::config::ContainmentEgress::Deny
}

#[test]
fn the_box_reaches_the_relay_at_the_gateway_and_windows_keeps_loopback() {
    assert_eq!(
        MxcEngine.box_relay(PathStyle::Posix, relay()).to_string(),
        "10.0.2.2:4000"
    );
    assert_eq!(MxcEngine.box_relay(PathStyle::Windows, relay()), relay());
}

#[test]
fn a_posix_plan_writes_posix_paths_and_environment() {
    let plan = posix_plan(&["/ws/.git", "/home/dev/.local/share/claude"], deny(), &[]);
    let env = &plan.env;
    assert_eq!(
        env["PATH"],
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/home/dev/.local/share/claude/versions:/usr/local/bin"
    );
    assert_eq!(env["HOME"], HOME);
    assert_eq!(env["TMPDIR"], "/tmp");
    assert_eq!(env["CLAUDE_CONFIG_DIR"], "/home/dev/.claude");
    assert_eq!(env["GIT_CONFIG_GLOBAL"], format!("{LAUNCH_DIR}/git_config"));
    assert_eq!(env["ANTHROPIC_BASE_URL"], "http://10.0.2.2:4000/sandbox");
    assert_eq!(env["LANG"], "C.UTF-8");
    for windows_only in ["TEMP", "TMP", "CLAUDE_CODE_USE_POWERSHELL_TOOL"] {
        assert!(!env.contains_key(windows_only), "{windows_only}");
    }
    let all = plan
        .readwrite
        .iter()
        .chain(&plan.readonly)
        .chain(&plan.denied);
    for path in all {
        let text = path.to_str().unwrap();
        assert!(text.starts_with('/') && !text.contains('\\'), "{text}");
    }
    assert!(plan.readwrite.contains(&PathBuf::from("/ws")));
    assert!(plan.readwrite.contains(&PathBuf::from("/home/dev/.claude")));
}

/// Absent configuration paths are denied on Linux as on Windows.
#[test]
fn a_posix_plan_denies_absent_configuration_paths() {
    let plan = posix_plan(&["/ws/.git"], deny(), &[]);
    for path in ["/ws/.mcp.json", "/ws/.claude", "/ws/.git/hooks", "/ws/HEAD"] {
        assert!(plan.denied.contains(&PathBuf::from(path)), "{path}");
    }
    // An absent `commondir` cannot be denied without breaking git; an
    // existing one is pinned.
    assert!(!plan.denied.contains(&PathBuf::from("/ws/.git/commondir")));
    let worktree = posix_plan(&["/ws/.git", "/ws/.git/commondir"], deny(), &[]);
    assert!(
        worktree
            .readonly
            .contains(&PathBuf::from("/ws/.git/commondir"))
    );
    // What exists and configures the program is read-only, not denied.
    let plan = posix_plan(
        &["/ws/.git", "/ws/.git/config", "/ws/.mcp.json"],
        deny(),
        &[],
    );
    assert!(plan.readonly.contains(&PathBuf::from("/ws/.git/config")));
    assert!(plan.readonly.contains(&PathBuf::from("/ws/.mcp.json")));
    assert!(!plan.denied.contains(&PathBuf::from("/ws/.mcp.json")));
}

/// The backend leaves an empty directory at a denied path that did not exist;
/// the daemon records those paths and removes exactly the empty directories.
#[test]
fn placeholder_directories_of_denied_paths_are_removed_after_the_launch() {
    let workspace = tempfile::tempdir().unwrap();
    let launch = tempfile::tempdir().unwrap();
    let path = |name: &str| workspace.path().join(name);
    std::fs::write(path("existing"), b"keep").unwrap();
    let denied = vec![
        path("existing"),
        path("stub"),
        path("filled"),
        path("file"),
        path("never"),
    ];
    record_denied_stubs(launch.path(), &denied, &|path| path.exists()).unwrap();
    let listed = std::fs::read_to_string(launch.path().join(DENIED_STUBS_FILE)).unwrap();
    assert!(!listed.contains("existing"));
    // What a launch can leave: the backend's empty directory, a directory
    // with content, a file.
    std::fs::create_dir(path("stub")).unwrap();
    std::fs::create_dir(path("filled")).unwrap();
    std::fs::write(path("filled").join("x"), b"x").unwrap();
    std::fs::write(path("file"), b"x").unwrap();
    // The daemon's own placeholder: an empty file for a JSON entry whose
    // directory exists, never for another recorded path and never over
    // something that exists.
    std::fs::create_dir(path(".claude")).unwrap();
    let denied_json = vec![
        path("opencode.json"),
        path("stub"),
        path(".opencode"),
        path(".claude/settings.json"),
        path("absent/settings.json"),
    ];
    let second = tempfile::tempdir().unwrap();
    record_denied_stubs(second.path(), &denied_json, &|path| path.exists()).unwrap();
    let created = create_file_placeholders(second.path()).unwrap();
    assert_eq!(
        created,
        vec![path("opencode.json"), path(".claude/settings.json")]
    );
    assert_eq!(
        std::fs::metadata(path(".claude/settings.json"))
            .unwrap()
            .len(),
        0
    );
    assert!(!path("absent").exists());
    assert_eq!(std::fs::metadata(path("opencode.json")).unwrap().len(), 0);
    assert!(!path("opencode.jsonc").exists());
    assert!(path("stub").is_dir());
    assert!(!path(".opencode").exists());
    remove_denied_stubs(second.path());
    assert!(!path("opencode.json").exists());
    assert!(!path(".claude/settings.json").exists());
    assert!(path(".claude").is_dir());
    remove_denied_stubs(launch.path());
    assert!(!path("stub").exists());
    assert!(path("filled").join("x").exists());
    assert!(path("file").exists());
    assert!(path("existing").exists());
    // Nothing recorded, nothing done.
    let empty = tempfile::tempdir().unwrap();
    record_denied_stubs(empty.path(), &[path("existing")], &|path| path.exists()).unwrap();
    assert!(!empty.path().join(DENIED_STUBS_FILE).exists());
    remove_denied_stubs(empty.path());
}

#[test]
fn the_bubblewrap_request_names_the_relay_as_the_only_way_out() {
    let plan = posix_plan(&["/ws/.git"], deny(), &["-p", "it's a test"]);
    let bytes = MxcEngine.request(&plan, "0123456789abcdef").unwrap();
    let request: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(request["version"], "1.0.0");
    assert_eq!(request["containment"], "bubblewrap");
    assert_eq!(request["containerId"], "agentdesktop-0123456789abcdef");
    assert_eq!(
        request["process"]["commandLine"],
        format!(
            r". '{LAUNCH_DIR}/box_env' && exec '/home/dev/.local/share/claude/versions/2.1.0' '-p' 'it'\''s a test'"
        )
    );
    // The backend passes `env` as process arguments, so the request has
    // none; the pairing is nowhere in it.
    assert_eq!(request["process"]["env"], serde_json::json!([]));
    assert!(!String::from_utf8_lossy(&bytes).contains("test-pairing"));
    assert!(
        request["filesystem"]["readonlyPaths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|path| path == format!("{LAUNCH_DIR}/box_env").as_str())
    );
    assert_eq!(request["process"]["cwd"], "/ws");
    assert_eq!(request["process"]["inheritDefaultEnv"], false);
    assert_eq!(
        request["network"],
        serde_json::json!({
            "egress": { "default": "deny" },
            "ingress": { "default": "deny", "hostLoopback": "deny" }
        })
    );
    assert_eq!(
        request["runtimeConfig"],
        serde_json::json!({ "networkProxy": "http://127.0.0.1:4000" })
    );
    assert!(request.get("ui").is_none());
}

// `gateway` gives the bubblewrap request `deny` gives; the
// difference is in the relay.
#[test]
fn a_bubblewrap_request_under_gateway_equals_the_one_under_deny() {
    let gateway = agentdesktop_core::config::ContainmentEgress::Gateway;
    let args = ["-p", "hi"];
    let under_deny = MxcEngine
        .request(
            &posix_plan(&["/ws/.git"], deny(), &args),
            "0123456789abcdef",
        )
        .unwrap();
    let under_gateway = MxcEngine
        .request(
            &posix_plan(&["/ws/.git"], gateway, &args),
            "0123456789abcdef",
        )
        .unwrap();
    let deny_json: serde_json::Value = serde_json::from_slice(&under_deny).unwrap();
    let gateway_json: serde_json::Value = serde_json::from_slice(&under_gateway).unwrap();
    assert_eq!(gateway_json["network"], deny_json["network"]);
    assert_eq!(gateway_json["runtimeConfig"], deny_json["runtimeConfig"]);
    assert_eq!(
        gateway_json["network"]["egress"],
        serde_json::json!({ "default": "deny" })
    );
}

#[test]
fn the_windows_request_under_gateway_emits_egress_deny() {
    let plan = posix_plan(
        &[],
        agentdesktop_core::config::ContainmentEgress::Gateway,
        &[],
    );
    let request = serde_json::to_value(MxcEngine.to_request(&plan, "0123456789abcdef")).unwrap();
    assert_eq!(
        request["network"]["egress"],
        serde_json::json!({ "default": "deny" })
    );
}

#[test]
fn a_bubblewrap_request_refuses_open_egress_and_a_missing_relay() {
    let open = posix_plan(
        &[],
        agentdesktop_core::config::ContainmentEgress::Allow,
        &[],
    );
    let error = MxcEngine.request(&open, "0").unwrap_err();
    assert!(format!("{error:#}").contains("egress: allow"), "{error:#}");
    let mut no_relay = posix_plan(&[], deny(), &[]);
    no_relay.host_proxy = None;
    assert!(MxcEngine.request(&no_relay, "0").is_err());
}

#[test]
fn the_backend_report_decides_whether_a_linux_host_can_run_a_box() {
    use super::engine::mxc::bubblewrap_ready;
    assert_eq!(
        bubblewrap_ready(
            br#"[{"backend":"bubblewrap","capabilities":["proxyEnforcement"]},{"backend":"lxc"}]"#
        ),
        Ok(())
    );
    assert_eq!(
        bubblewrap_ready(
            br#"[{"backend":"bubblewrap","warnings":["needs slirp4netns","second"]}]"#
        ),
        Err("needs slirp4netns; second".to_owned())
    );
    assert!(bubblewrap_ready(br#"[{"backend":"bubblewrap"}]"#).is_err());
    assert!(
        bubblewrap_ready(br#"[{"backend":"lxc"}]"#)
            .unwrap_err()
            .contains("no bubblewrap backend")
    );
    assert!(bubblewrap_ready(b"not json").is_err());
}

const WXC_PROBE: &str = include_str!("testdata/wxc-probe-base-container.json");

#[test]
fn the_windows_probe_report_decides_whether_a_box_can_be_confined_to_its_proxy() {
    use super::engine::mxc::windows_probe_allows_gateway as allows;
    assert_eq!(allows(WXC_PROBE.as_bytes()), Ok(Vec::new()));

    let edited = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut report: serde_json::Value = serde_json::from_str(WXC_PROBE).unwrap();
        edit(&mut report);
        allows(&serde_json::to_vec(&report).unwrap()).unwrap_err()
    };
    let reason = edited(&|r| r["tier"] = "isolation-session".into());
    assert!(reason.contains("\"isolation-session\""), "{reason}");
    let reason =
        edited(&|r| r["probes"]["baseContainerSupportsIngressHostLoopbackAllow"] = false.into());
    assert!(
        reason.contains("baseContainerSupportsIngressHostLoopbackAllow = false"),
        "{reason}"
    );
    let reason = edited(&|r| {
        r["probes"]
            .as_object_mut()
            .unwrap()
            .remove("baseContainerSupportsIngressHostLoopbackAllow");
    });
    assert!(
        reason.contains("no probes.baseContainerSupportsIngressHostLoopbackAllow"),
        "{reason}"
    );
    let reason = edited(&|r| {
        r.as_object_mut().unwrap().remove("tier");
    });
    assert!(reason.contains("names no tier"), "{reason}");
    let reason = edited(&|r| r["tier"] = 1.into());
    assert!(reason.contains("not a string"), "{reason}");

    for empty in [&b""[..], b"\n", b"[]", b"null"] {
        assert!(allows(empty).is_err(), "{empty:?}");
    }
    assert!(allows(b"").unwrap_err().contains("not JSON"));
}

#[test]
fn an_accepted_windows_probe_report_hands_back_its_warnings() {
    use super::engine::mxc::windows_probe_allows_gateway as allows;
    let mut report: serde_json::Value = serde_json::from_str(WXC_PROBE).unwrap();
    report["warnings"] = serde_json::json!(["bfscfg missing", 7]);
    assert_eq!(
        allows(&serde_json::to_vec(&report).unwrap()),
        Ok(vec!["bfscfg missing".to_owned(), "7".to_owned()])
    );
    // A refused report stays refused whatever warnings it carries.
    report["tier"] = "isolation-session".into();
    assert!(allows(&serde_json::to_vec(&report).unwrap()).is_err());
}

/// The executor's warnings on an accepted probe reach the daemon log, with
/// the executor that gave them; the launch is still allowed.
#[cfg(unix)]
#[test]
fn an_executor_probe_with_warnings_is_accepted_and_its_warnings_are_logged() {
    use std::os::unix::fs::PermissionsExt;
    super::tests::pin_tracing_dispatchers();
    let (logs, _guard) = super::tests::capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let mut report: serde_json::Value = serde_json::from_str(WXC_PROBE).unwrap();
    report["warnings"] = serde_json::json!(["bfscfg missing", "second"]);
    let probe = dir.path().join("probe.json");
    std::fs::write(&probe, serde_json::to_vec(&report).unwrap()).unwrap();
    let executor = dir.path().join("warning");
    std::fs::write(
        &executor,
        format!(
            "#!/bin/sh\n[ \"$1\" = --probe ] || exit 2; cat '{}'\n",
            probe.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&executor, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(host::proxy_enforcement(&executor), Ok(()));
    let text = logs.text();
    let line = text
        .lines()
        .find(|line| line.contains("reports warnings"))
        .unwrap_or_else(|| panic!("no warning line: {text}"));
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains("bfscfg missing; second"), "{line}");
    assert!(line.contains(&executor.display().to_string()), "{line}");

    // No warnings, no line.
    std::fs::write(&probe, WXC_PROBE).unwrap();
    let before = logs.text().len();
    assert_eq!(host::proxy_enforcement(&executor), Ok(()));
    assert!(!logs.text()[before..].contains("reports warnings"));
}

#[test]
fn posix_arguments_are_single_quoted_and_control_characters_refused() {
    let quoted = check_args_for(
        PathStyle::Posix,
        &["a b".to_owned(), "$(x)".to_owned(), String::new()],
    );
    assert_eq!(
        quoted,
        Ok(vec![
            "'a b'".to_owned(),
            "'$(x)'".to_owned(),
            "''".to_owned()
        ])
    );
    assert!(check_args_for(PathStyle::Posix, &["a\nb".to_owned()]).is_err());
}

#[test]
fn the_program_has_no_exe_suffix_on_a_posix_host() {
    struct Fs;
    impl ProgramFs for Fs {
        fn canonicalize(&self, path: &Path) -> std::io::Result<PathBuf> {
            Ok(path.to_owned())
        }
        fn is_file(&self, path: &Path) -> bool {
            path == Path::new("/home/dev/.local/bin/claude")
        }
    }
    assert_eq!(
        resolve_program_styled(
            &profile::CLAUDE_CODE,
            Path::new(HOME),
            &[],
            &Fs,
            PathStyle::Posix
        ),
        Ok(PathBuf::from("/home/dev/.local/bin/claude"))
    );
    assert!(
        resolve_program_styled(
            &profile::CLAUDE_CODE,
            Path::new(HOME),
            &[],
            &Fs,
            PathStyle::Windows
        )
        .is_err()
    );
}

/// `/usr/local` and `/opt` are outside the backend's baseline; a POSIX plan
/// grants them read-only when they exist, and never writable.
#[test]
fn a_posix_plan_grants_system_tool_directories_read_only() {
    let plan = posix_plan(&["/usr/local", "/opt"], deny(), &[]);
    for directory in ["/usr/local", "/opt"] {
        assert!(plan.readonly.contains(&PathBuf::from(directory)));
        assert!(!plan.readwrite.contains(&PathBuf::from(directory)));
    }
    let plan = posix_plan(&["/usr/local"], deny(), &[]);
    assert!(!plan.readonly.contains(&PathBuf::from("/opt")));
}

/// A program's system-wide configuration that cannot work in the box is
/// masked for that program only, and only when it exists.
#[test]
fn a_posix_plan_masks_system_configuration_the_box_cannot_use() {
    let existing = ["/etc/opencode", "/etc/github-copilot"];
    let denied = |profile| posix_plan_for(profile, &existing, deny(), &[]).denied;
    let opencode = denied(&profile::OPENCODE);
    assert!(opencode.contains(&PathBuf::from("/etc/opencode")));
    assert!(!opencode.contains(&PathBuf::from("/etc/github-copilot")));
    let copilot = denied(&profile::COPILOT);
    assert!(copilot.contains(&PathBuf::from("/etc/github-copilot")));
    assert!(!copilot.contains(&PathBuf::from("/etc/opencode")));
    let claude = denied(&profile::CLAUDE_CODE);
    assert!(!claude.iter().any(|path| path.starts_with("/etc")));
    let absent = posix_plan_for(&profile::OPENCODE, &[], deny(), &[]).denied;
    assert!(!absent.contains(&PathBuf::from("/etc/opencode")));
}

/// Windows grants OpenCode's absent workspace pins read-only; a POSIX box
/// cannot bind a missing path, so they are denied there.
#[test]
fn a_posix_opencode_plan_denies_absent_workspace_pins() {
    let plan = posix_plan_for(&profile::OPENCODE, &[], deny(), &[]);
    for pin in ["/ws/opencode.json", "/ws/opencode.jsonc", "/ws/.opencode"] {
        assert!(plan.denied.contains(&PathBuf::from(pin)), "{pin}");
        assert!(!plan.readonly.contains(&PathBuf::from(pin)), "{pin}");
    }
    let plan = posix_plan_for(&profile::OPENCODE, &["/ws/opencode.json"], deny(), &[]);
    assert!(plan.readonly.contains(&PathBuf::from("/ws/opencode.json")));
}

/// The Copilot package cache on Linux: its own platform directory, and
/// exactly one primed version because the executable carries none.
#[test]
fn the_copilot_package_cache_probe_reads_the_linux_platform_directory() {
    let cache = tempfile::tempdir().unwrap();
    let version = |name: &str| {
        let directory = cache.path().join("pkg").join("linux-x64").join(name);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("index.js"), b"// extracted").unwrap();
        directory
    };
    assert!(probe_copilot_pkg_cache_for(cache.path(), None, "linux-x64").is_err());
    let primed = version("1.0.88");
    assert_eq!(
        probe_copilot_pkg_cache_for(cache.path(), None, "linux-x64"),
        Ok(primed)
    );
    // A Windows cache beside it is another platform's.
    assert!(probe_copilot_pkg_cache_for(cache.path(), None, "win32-x64").is_err());
    version("1.0.89");
    let error = probe_copilot_pkg_cache_for(cache.path(), None, "linux-x64").unwrap_err();
    assert!(error.contains("exactly one primed version"), "{error}");
    assert!(!error.contains("copilot.exe"), "{error}");
}

/// Git over ssh in a POSIX box: Unix sockets in the launch directory, no
/// port and no launcher script.
#[test]
fn a_posix_plan_with_ssh_points_git_and_ssh_at_the_launch_sockets() {
    let existing: BTreeSet<String> = BTreeSet::new();
    let exists = |path: &Path| existing.contains(path.to_str().unwrap());
    let is_dir = |_: &Path| false;
    let plan = plan_program(
        &LaunchInput {
            style: PathStyle::Posix,
            host_proxy: Some(relay()),
            launch_id: "0123456789abcdef".into(),
            executable: PathBuf::from("/home/dev/.local/share/claude/versions/2.1.0"),
            client_exe_dir: PathBuf::from("/usr/local/bin"),
            cwd: PathBuf::from("/ws"),
            args: Vec::new(),
            home: PathBuf::from(HOME),
            state_dir: PathBuf::from("/home/dev/.local/state/agentdesktop"),
            launch_dir: PathBuf::from(LAUNCH_DIR),
            git_dir: None,
            program_files_claude: None,
            egress: deny(),
            relay_base_url: crate::llm_proxy::sessions::sandbox_base_url(
                MxcEngine.box_relay(PathStyle::Posix, relay()),
            ),
            pairing: "test-pairing".into(),
            base_env: BTreeMap::new(),
            ssh_enabled: true,
            exists: &exists,
            is_dir: &is_dir,
            console: ConsolePlan::Window,
        },
        &profile::CLAUDE_CODE,
        None,
    );
    let env = &plan.env;
    assert_eq!(env["SSH_AUTH_SOCK"], format!("{LAUNCH_DIR}/ssh/agent.sock"));
    assert_eq!(
        env["GIT_SSH_COMMAND"],
        format!("ssh -F '{LAUNCH_DIR}/ssh_config'")
    );
    assert!(!env.contains_key("GIT_SSH"));
    assert!(
        plan.readonly
            .contains(&PathBuf::from(format!("{LAUNCH_DIR}/ssh")))
    );
    assert!(
        plan.readonly
            .contains(&PathBuf::from(format!("{LAUNCH_DIR}/ssh_config")))
    );
    assert!(
        !plan
            .readonly
            .contains(&PathBuf::from(format!("{LAUNCH_DIR}/git_ssh")))
    );
    assert!(
        plan.readwrite
            .contains(&PathBuf::from(format!("{LAUNCH_DIR}/known_hosts")))
    );
}

// The config is written for a POSIX daemon only; its paths are POSIX paths.
#[cfg(unix)]
#[test]
fn the_posix_ssh_config_reaches_each_host_through_its_socket() {
    let legs = vec![
        (
            "github.com".to_owned(),
            PathBuf::from(format!("{LAUNCH_DIR}/ssh/leg-0.sock")),
        ),
        (
            "git.example.com".to_owned(),
            PathBuf::from(format!("{LAUNCH_DIR}/ssh/leg-1.sock")),
        ),
    ];
    let contents = posix_ssh_config_contents(
        Path::new(LAUNCH_DIR),
        &legs,
        Path::new("/usr/local/bin/agentdesktop"),
    );
    assert!(contents.contains(&format!(
        "Host github.com\n\tProxyCommand '/usr/local/bin/agentdesktop' --box-ssh-connect '{LAUNCH_DIR}/ssh/leg-0.sock' %p\n\tUserKnownHostsFile \"{LAUNCH_DIR}/known_hosts\"\n\tStrictHostKeyChecking accept-new\n"
    )));
    assert!(contents.contains("Host git.example.com\n"));
    assert!(contents.contains("leg-1.sock"));
    assert!(!contents.contains("HostName 127.0.0.1"));
}

/// What a box creates at `.git/commondir` is removed when the launch ends;
/// one that was there before is never recorded.
#[test]
fn a_commondir_the_box_creates_is_removed_after_the_launch() {
    let workspace = tempfile::tempdir().unwrap();
    let launch = tempfile::tempdir().unwrap();
    let git = workspace.path().join(".git");
    std::fs::create_dir(&git).unwrap();
    let record = |launch: &Path| {
        record_forbidden_new(launch, workspace.path(), &|path| path.exists(), &|path| {
            path.is_dir()
        })
        .unwrap()
    };
    record(launch.path());
    remove_denied_stubs(launch.path());
    assert!(git.is_dir());
    std::fs::write(git.join("commondir"), b"/tmp/elsewhere").unwrap();
    remove_denied_stubs(launch.path());
    assert!(!git.join("commondir").exists());
    // Present before the launch: left alone.
    std::fs::write(git.join("commondir"), b"../main/.git").unwrap();
    let second = tempfile::tempdir().unwrap();
    record(second.path());
    assert!(!second.path().join(FORBIDDEN_NEW_FILE).exists());
    remove_denied_stubs(second.path());
    assert!(git.join("commondir").exists());
}

#[test]
fn the_box_environment_file_exports_the_plan_environment() {
    let env = BTreeMap::from([
        ("PLAIN".to_owned(), "value".to_owned()),
        ("QUOTED".to_owned(), "it's $HOME `x`\nline".to_owned()),
        ("_OK9".to_owned(), String::new()),
        ("bad-name".to_owned(), "dropped".to_owned()),
        ("9BAD".to_owned(), "dropped".to_owned()),
        (String::new(), "dropped".to_owned()),
    ]);
    assert_eq!(
        crate::launch::box_env_contents(&env),
        "export PLAIN='value'\nexport QUOTED='it'\\''s $HOME `x`\nline'\nexport _OK9=''\n"
    );
    // The plan of a POSIX launch names the file and its environment still
    // carries the pairing for it; the file is written private.
    let dir = tempfile::tempdir().unwrap();
    let mut plan = posix_plan(&[], deny(), &[]);
    assert_eq!(
        plan.env_file.as_deref(),
        Some(Path::new(LAUNCH_DIR).join("box_env").as_path())
    );
    plan.env_file = Some(dir.path().join("box_env"));
    crate::launch::write_box_env(&plan).unwrap();
    let written = std::fs::read_to_string(dir.path().join("box_env")).unwrap();
    assert!(written.contains("test-pairing"), "{written}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("box_env"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

// --- Which relay address a launch gets.

#[test]
fn a_posix_launch_gets_its_own_relay_listener() {
    let own: SocketAddr = "127.0.0.1:45123".parse().unwrap();
    let fake = FakeRelay::new(Ok(own));
    let (box_relay, host_proxy, identity) = relay_addresses(
        &MxcEngine,
        PathStyle::Posix,
        relay(),
        Some(&fake),
        "sess-1",
        agentdesktop_core::config::ContainmentEgress::Deny,
        None,
    )
    .unwrap();
    assert!(identity.is_none());
    assert_eq!(box_relay.to_string(), "10.0.2.2:45123");
    assert_eq!(host_proxy, Some(own));
    assert_eq!(*fake.opened.lock().unwrap(), vec!["sess-1".to_owned()]);
}

#[test]
fn a_windows_launch_uses_the_daemon_listener_and_opens_none() {
    let fake = FakeRelay::new(Ok("127.0.0.1:45123".parse().unwrap()));
    let (box_relay, host_proxy, identity) = relay_addresses(
        &MxcEngine,
        PathStyle::Windows,
        relay(),
        Some(&fake),
        "sess-1",
        agentdesktop_core::config::ContainmentEgress::Deny,
        None,
    )
    .unwrap();
    assert!(identity.is_none());
    assert_eq!(box_relay, relay());
    assert_eq!(host_proxy, None);
    assert!(fake.opened.lock().unwrap().is_empty());
}

#[test]
fn a_launch_listener_that_cannot_be_bound_is_an_error() {
    let fake = FakeRelay::new(Err("address in use"));
    let error = relay_addresses(
        &MxcEngine,
        PathStyle::Posix,
        relay(),
        Some(&fake),
        "sess-1",
        agentdesktop_core::config::ContainmentEgress::Deny,
        None,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "address in use");
}

#[test]
fn a_posix_launch_without_a_launch_relay_is_an_error() {
    let error = relay_addresses(
        &MxcEngine,
        PathStyle::Posix,
        relay(),
        None,
        "sess-1",
        agentdesktop_core::config::ContainmentEgress::Deny,
        None,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "no launch relay is available");
}

#[test]
fn a_windows_launch_under_gateway_opens_a_launch_listener_for_the_box_identity() {
    use crate::llm_proxy::peer::PeerRule;
    let own: SocketAddr = "127.0.0.1:45123".parse().unwrap();
    let fake = FakeRelay::new(Ok(own));
    let (box_relay, host_proxy, identity) = relay_addresses(
        &MxcEngine,
        PathStyle::Windows,
        relay(),
        Some(&fake),
        "sess-1",
        agentdesktop_core::config::ContainmentEgress::Gateway,
        None,
    )
    .unwrap();
    // The box reaches the launch's own listener on host loopback.
    assert_eq!(box_relay, own);
    assert_eq!(host_proxy, Some(own));
    assert_eq!(*fake.opened.lock().unwrap(), vec!["sess-1".to_owned()]);
    let specs = fake.specs.lock().unwrap();
    assert_eq!(specs.len(), 1);
    assert_eq!(specs[0].alias, "127.0.0.1:0".parse().unwrap());
    // The launch gets the identity the listener checks, to set its SID once
    // the box runs.
    let identity = identity.expect("an identity for the listener's peer rule");
    assert!(
        matches!(&specs[0].peer, PeerRule::AppContainer(listener) if Arc::ptr_eq(listener, &identity)),
        "{:?}",
        specs[0].peer
    );
    assert_eq!(identity.sid(), None);
}

#[test]
fn a_windows_launch_under_deny_or_allow_uses_the_daemon_listener_and_opens_none() {
    for egress in [
        agentdesktop_core::config::ContainmentEgress::Deny,
        agentdesktop_core::config::ContainmentEgress::Allow,
    ] {
        let fake = FakeRelay::new(Ok("127.0.0.1:45123".parse().unwrap()));
        let (box_relay, host_proxy, identity) = relay_addresses(
            &MxcEngine,
            PathStyle::Windows,
            relay(),
            Some(&fake),
            "sess-1",
            egress,
            None,
        )
        .unwrap();
        assert_eq!(box_relay, relay(), "{egress:?}");
        assert_eq!(host_proxy, None, "{egress:?}");
        assert!(identity.is_none(), "{egress:?}");
        assert!(fake.opened.lock().unwrap().is_empty(), "{egress:?}");
    }
}

#[test]
fn a_windows_launch_under_gateway_without_a_launch_relay_is_an_error() {
    let error = relay_addresses(
        &MxcEngine,
        PathStyle::Windows,
        relay(),
        None,
        "sess-1",
        agentdesktop_core::config::ContainmentEgress::Gateway,
        None,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "no launch relay is available");
}

/// A Linux box keeps its alias, and the uid check only where it had it: under
/// `gateway`, whose outbound requests carry no credential.
#[cfg(target_os = "linux")]
#[test]
fn a_posix_launch_names_its_listener_under_the_gateway_address_and_checks_the_uid_under_gateway() {
    use crate::llm_proxy::peer::PeerRule;
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata("/proc/self").unwrap().uid();
    for (egress, expected) in [
        (
            agentdesktop_core::config::ContainmentEgress::Gateway,
            Some(uid),
        ),
        (agentdesktop_core::config::ContainmentEgress::Deny, None),
    ] {
        let fake = FakeRelay::new(Ok("127.0.0.1:45123".parse().unwrap()));
        let (_, _, identity) = relay_addresses(
            &MxcEngine,
            PathStyle::Posix,
            relay(),
            Some(&fake),
            "sess-1",
            egress,
            None,
        )
        .unwrap();
        assert!(identity.is_none());
        let specs = fake.specs.lock().unwrap();
        assert_eq!(specs[0].alias, "10.0.2.2:0".parse().unwrap(), "{egress:?}");
        match (&specs[0].peer, expected) {
            (PeerRule::Uid(found), Some(uid)) => assert_eq!(*found, uid, "{egress:?}"),
            (PeerRule::None, None) => {}
            (other, _) => panic!("{egress:?}: {other:?}"),
        }
    }
}

// --- Placeholders are not integrity changes.

#[test]
fn an_empty_placeholder_at_a_recorded_path_is_not_a_change() {
    use super::integrity::{Change, ChangeKind, FileSnapshot};
    let dir = tempfile::tempdir().unwrap();
    let appeared = |kind| Change {
        kind,
        before: FileSnapshot::Absent,
        after: FileSnapshot::Absent,
    };
    let empty_dir = dir.path().join("hooks");
    std::fs::create_dir(&empty_dir).unwrap();
    let empty_file = dir.path().join("mcp.json");
    std::fs::write(&empty_file, b"").unwrap();
    let full_dir = dir.path().join("agents");
    std::fs::create_dir(&full_dir).unwrap();
    std::fs::write(full_dir.join("x.md"), b"x").unwrap();
    let written = dir.path().join("settings.json");
    std::fs::write(&written, b"{}").unwrap();
    let unrecorded = dir.path().join("other");
    std::fs::create_dir(&unrecorded).unwrap();
    let recorded = vec![
        empty_dir.clone(),
        empty_file.clone(),
        full_dir.clone(),
        written.clone(),
    ];

    assert!(is_placeholder(
        &integrity::RealIntegrityFs,
        &recorded,
        &empty_dir,
        &appeared(ChangeKind::Appeared)
    ));
    assert!(is_placeholder(
        &integrity::RealIntegrityFs,
        &recorded,
        &empty_file,
        &appeared(ChangeKind::Appeared)
    ));
    // Content at a recorded path, a path that was not recorded, and any
    // other kind of change are changes.
    assert!(!is_placeholder(
        &integrity::RealIntegrityFs,
        &recorded,
        &full_dir,
        &appeared(ChangeKind::Appeared)
    ));
    assert!(!is_placeholder(
        &integrity::RealIntegrityFs,
        &recorded,
        &written,
        &appeared(ChangeKind::Appeared)
    ));
    assert!(!is_placeholder(
        &integrity::RealIntegrityFs,
        &recorded,
        &unrecorded,
        &appeared(ChangeKind::Appeared)
    ));
    assert!(!is_placeholder(
        &integrity::RealIntegrityFs,
        &recorded,
        &empty_dir,
        &appeared(ChangeKind::Modified)
    ));
    assert!(!is_placeholder(
        &integrity::RealIntegrityFs,
        &[],
        &empty_dir,
        &appeared(ChangeKind::Appeared)
    ));
}

/// An executor that does not answer its backend report in time refuses the
/// launch instead of hanging it, and is stopped.
#[cfg(unix)]
#[test]
fn an_executor_that_does_not_answer_its_probe_in_time_is_refused_and_killed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, body: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let pid_file = dir.path().join("pid");
    let hanging = write(
        "hanging",
        &format!("echo $$ > '{}'\nexec sleep 30", pid_file.display()),
    );
    std::fs::write(dir.path().join("probe.json"), WXC_PROBE).unwrap();
    let answering = write(
        "answering",
        &format!(
            r#"[ "$1" = --probe ] || exit 2; cat '{}'"#,
            dir.path().join("probe.json").display()
        ),
    );

    // The positive control: an executor that answers at once.
    assert_eq!(host::proxy_enforcement(&answering), Ok(()));

    // An executor without the option: the error exit is the reason.
    let unknown_option = write(
        "unknown_option",
        "echo 'error: unexpected argument' >&2; exit 2",
    );
    let reason = host::proxy_enforcement(&unknown_option).unwrap_err();
    assert!(reason.contains("--probe failed"), "{reason}");

    let assert_killed = |executor: &Path, pid_file: &Path| {
        let started = std::time::Instant::now();
        let reason = host::proxy_enforcement(executor).unwrap_err();
        assert!(
            started.elapsed() < host::PROXY_ENFORCEMENT_TIMEOUT + Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert!(reason.contains("did not answer within"), "{reason}");
        // `exec` keeps the pid: the process that was asked is gone.
        let pid: i32 = std::fs::read_to_string(pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // SAFETY: signal 0 only checks for existence.
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "the executor still runs");
    };
    assert_killed(&hanging, &pid_file);

    // Its report written and its output closed, but it does not exit.
    let lingering_pid = dir.path().join("lingering_pid");
    let lingering = write(
        "lingering",
        &format!(
            "echo $$ > '{}'\ncat '{}'\nexec >&-\nexec sleep 30",
            lingering_pid.display(),
            dir.path().join("probe.json").display()
        ),
    );
    assert_killed(&lingering, &lingering_pid);
}

/// The plan of a launch in a WSL distro whose helper is
/// `/usr/bin/agentdesktop`, with ssh: the helper's directory is granted
/// read-only, so the ssh check before the box starts finds the connector.
#[cfg(target_os = "linux")]
#[test]
fn the_plan_grants_the_helpers_directory_read_only_so_an_install_in_usr_bin_passes_the_ssh_check() {
    let existing: BTreeSet<&str> = ["/usr/bin"].into();
    let exists = |path: &Path| existing.contains(path.to_str().unwrap());
    let is_dir = |_: &Path| false;
    let plan = plan_program(
        &LaunchInput {
            style: PathStyle::Posix,
            host_proxy: Some(relay()),
            launch_id: "0123456789abcdef".into(),
            executable: PathBuf::from("/opt/anthropic/claude-code/claude"),
            client_exe_dir: PathBuf::from("/usr/bin"),
            cwd: PathBuf::from("/ws"),
            args: Vec::new(),
            home: PathBuf::from(HOME),
            state_dir: PathBuf::from("/home/dev/.local/state/agentdesktop"),
            launch_dir: PathBuf::from(LAUNCH_DIR),
            git_dir: None,
            program_files_claude: None,
            egress: deny(),
            relay_base_url: crate::llm_proxy::sessions::sandbox_base_url(
                MxcEngine.box_relay(PathStyle::Posix, relay()),
            ),
            pairing: "test-pairing".into(),
            base_env: BTreeMap::new(),
            ssh_enabled: true,
            exists: &exists,
            is_dir: &is_dir,
            console: ConsolePlan::Window,
        },
        &profile::CLAUDE_CODE,
        None,
    );
    assert!(
        plan.readonly.contains(&PathBuf::from("/usr/bin")),
        "{:?}",
        plan.readonly
    );
    let ssh_present = |path: &Path| path == Path::new("/usr/bin/ssh");
    assert_eq!(
        super::wsl_ssh::ssh_setup_refusal(
            &[PathBuf::from("/usr/bin")],
            &ssh_present,
            Path::new("/usr/bin/agentdesktop"),
            &plan.readonly,
        ),
        None
    );
    // A helper elsewhere is not in the plan's grants.
    assert!(
        super::wsl_ssh::ssh_setup_refusal(
            &[PathBuf::from("/usr/bin")],
            &ssh_present,
            Path::new("/home/dev/bin/agentdesktop"),
            &plan.readonly,
        )
        .is_some()
    );
}
