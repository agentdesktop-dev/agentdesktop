//! Tests for contained launches in WSL distros: the four routes of the
//! Windows daemon, the distro name rule and `RemoteChild`. They run on the
//! launch test harness with a fake `ClientProcesses` and a fake launch relay;
//! no distro, VM or network is involved.

use agentdesktop_core::model::{
    ManagedSettingsSource, WslLaunchEnded, WslLaunchGrant, WslLaunchRequest, WslLaunchStarted,
};

use super::*;

const DAEMON_SID: &str = "S-1-5-21-1";
const CLIENT_PID: u32 = 4242;
const OTHER_PID: u32 = 4343;
const DISTRO: &str = "Ubuntu-24.04";
const UNKNOWN_LAUNCH: &str = "0123456789abcdef";
const RELAY_ADDRESS: &str = "127.0.0.1:45123";
const NOT_AVAILABLE: &str = "egress: allow is not available for WSL launches";

/// All three programs configured for a launch under `deny`.
const ALL_PROGRAMS_CONFIG: &str = concat!(
    "llmGateway:\n  url: https://gateway.example.com\n  authentication:\n    type: oidc\n    issuer: https://login.example.com\n    clientId: agentdesktop\n",
    "programs:\n  claudeCode: {}\n  openCode:\n    model: claude-sonnet\n    models:\n      claude-sonnet: {}\n  copilot:\n    models:\n      sonnet:\n        provider: agentdesktop-anthropic\n",
);

/// A wrap entry that names a Linux executable and no Windows one.
const LINUX_WRAP_CONFIG: &str = concat!(
    "llmGateway:\n  url: https://gateway.example.com\n  authentication:\n    type: oidc\n    issuer: https://login.example.com\n    clientId: agentdesktop\n",
    "programs:\n  claudeCode: {}\n",
    "containment:\n  programs:\n    claudeCode:\n      linuxExecutable: /opt/anthropic/claude-code/claude\n",
);

fn wsl_peer(pid: Option<u32>) -> PipePeer {
    PipePeer {
        user_sid: Some(DAEMON_SID.to_owned()),
        app_container: false,
        pid,
    }
}

fn relay_address() -> std::net::SocketAddr {
    RELAY_ADDRESS.parse().unwrap()
}

/// The Windows daemon as the WSL routes see it: its own user connects as the
/// client process `CLIENT_PID`, a relay answers a loopback address.
fn wsl_setup() -> Setup {
    Setup {
        daemon_sid: Some(DAEMON_SID),
        peer: Some(wsl_peer(Some(CLIENT_PID))),
        wsl: Some(FakeWsl::new()),
        launch_relay: Some(Arc::new(FakeRelay::new(Ok(relay_address())))),
        claude_installed: false,
        ..Setup::default()
    }
}

fn started_body() -> serde_json::Value {
    serde_json::to_value(WslLaunchStarted {
        cwd: PathBuf::from("/home/dev/app"),
        managed_settings_source: Some(ManagedSettingsSource::File),
        managed_hooks_locked: true,
        managed_mcp_locked: true,
    })
    .unwrap()
}

fn ended_body(exit_code: Option<i32>, integrity_drift: bool) -> serde_json::Value {
    serde_json::to_value(WslLaunchEnded {
        exit_code,
        integrity_drift,
        drift_paths: Vec::new(),
        message: None,
        drift_paths_total: None,
    })
    .unwrap()
}

impl Harness {
    /// A call on a WSL route. `pid` overrides the pipe peer's pid for this
    /// request: a number, or `none` for a peer whose pid is unknown.
    async fn wsl_call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
        pid: Option<&str>,
    ) -> (u16, String) {
        let mut request = self.client.request(method, format!("{}{path}", self.base));
        if let Some(pid) = pid {
            request = request.header("x-test-peer-pid", pid);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    async fn wsl_launch(&self, distro: &str, program: &str) -> (u16, String) {
        self.wsl_launch_with(distro, program, Some(BOX_PORT)).await
    }

    async fn wsl_launch_with(
        &self,
        distro: &str,
        program: &str,
        box_port: Option<u16>,
    ) -> (u16, String) {
        self.wsl_launch_request(WslLaunchRequest {
            distro: distro.to_owned(),
            program: program.to_owned(),
            box_port,
            channel: Some(1),
        })
        .await
    }

    /// `POST /v1/launch/wsl` with exactly this request.
    async fn wsl_launch_request(&self, request: WslLaunchRequest) -> (u16, String) {
        let body = serde_json::to_value(request).unwrap();
        self.wsl_call(reqwest::Method::POST, "/v1/launch/wsl", Some(body), None)
            .await
    }

    async fn wsl_grant_for(&self, program: &str) -> WslLaunchGrant {
        let (status, body) = self.wsl_launch(DISTRO, program).await;
        assert_eq!(status, 200, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    async fn wsl_grant(&self) -> WslLaunchGrant {
        self.wsl_grant_for("claude-code").await
    }

    async fn wsl_started(&self, id: &str, pid: Option<&str>) -> (u16, String) {
        self.wsl_call(
            reqwest::Method::POST,
            &format!("/v1/launch/wsl/{id}/started"),
            Some(started_body()),
            pid,
        )
        .await
    }

    async fn wsl_ended(
        &self,
        id: &str,
        body: serde_json::Value,
        pid: Option<&str>,
    ) -> (u16, String) {
        self.wsl_call(
            reqwest::Method::POST,
            &format!("/v1/launch/wsl/{id}/ended"),
            Some(body),
            pid,
        )
        .await
    }

    async fn wsl_wait_status(&self, id: &str, pid: Option<&str>) -> (u16, String) {
        self.wsl_call(
            reqwest::Method::GET,
            &format!("/v1/launch/wsl/{id}/wait"),
            None,
            pid,
        )
        .await
    }

    /// Holds a `wait` request open in a task of its own.
    fn wsl_wait(&self, id: &str) -> tokio::task::JoinHandle<(u16, String)> {
        let client = self.client.clone();
        let url = format!("{}/v1/launch/wsl/{id}/wait", self.base);
        tokio::spawn(async move {
            let response = client.get(url).send().await.unwrap();
            (response.status().as_u16(), response.text().await.unwrap())
        })
    }

    fn fake_wsl(&self) -> &Arc<FakeWsl> {
        self.wsl.as_ref().expect("the harness has WSL state")
    }

    fn client_process(&self) -> Arc<FakeClientProcess> {
        self.fake_wsl().process(CLIENT_PID)
    }

    fn live_sessions(&self) -> usize {
        self.sessions.len(self.credentials.clock.now())
    }

    /// Nothing was registered for a refused request.
    async fn assert_wsl_untouched(&self) {
        self.assert_no_session();
        assert!(self.listed().await.is_empty(), "no launch is listed");
    }

    /// For a peer the guard refuses: the launch list is refused too, so only
    /// the sessions and the credential source can be looked at.
    fn assert_no_session(&self) {
        assert_eq!(self.live_sessions(), 0, "no session is registered");
        assert!(self.credentials.calls().is_empty(), "no credential is read");
        self.assert_untouched();
    }

    async fn only_launch(&self) -> Launch {
        let mut listed = self.listed().await;
        assert_eq!(listed.len(), 1, "{listed:?}");
        listed.remove(0)
    }
}

async fn past_two_poll_intervals() {
    tokio::time::sleep(POLL_INTERVAL * 2).await;
}

// ============================================================ the distro name rule

#[test]
fn a_distro_name_of_letters_digits_dot_underscore_and_hyphen_is_accepted() {
    for name in ["Ubuntu-24.04", "a.b_c-1", "a", "Debian", &"a".repeat(64)] {
        assert!(wsl_distro_name_ok(name), "{name}");
    }
}

#[test]
fn a_distro_name_that_is_empty_too_long_or_has_other_characters_is_refused() {
    let too_long = "a".repeat(65);
    for name in [
        "",
        too_long.as_str(),
        "a b",
        "a/b",
        "a\\b",
        "..\\x",
        "a:b",
        "a\nb",
        "a\0b",
        "Ubuntu\u{e9}",
        "\u{30c7}\u{30a3}\u{30b9}\u{30c8}\u{30ed}",
        " ",
    ] {
        assert!(!wsl_distro_name_ok(name), "{name:?}");
    }
}

// ================================================================ refusals

#[tokio::test(start_paused = true)]
async fn without_wsl_state_every_wsl_route_answers_404() {
    // The state is absent on every daemon but the Windows one; the answer
    // comes before the containment checks.
    let h = Harness::start(Setup {
        wsl: None,
        availability: Availability::Missing,
        ..wsl_setup()
    })
    .await;

    let (status, body) = h.wsl_launch(DISTRO, "claude-code").await;
    assert_eq!(status, 404, "{body}");
    let (status, body) = h.wsl_started(UNKNOWN_LAUNCH, None).await;
    assert_eq!(status, 404, "{body}");
    let (status, body) = h
        .wsl_ended(UNKNOWN_LAUNCH, ended_body(Some(0), false), None)
        .await;
    assert_eq!(status, 404, "{body}");
    let (status, body) = h.wsl_wait_status(UNKNOWN_LAUNCH, None).await;
    assert_eq!(status, 404, "{body}");
    h.assert_wsl_untouched().await;
}

#[tokio::test(start_paused = true)]
async fn containment_that_is_unavailable_gets_the_existing_refusal() {
    let h = Harness::start(Setup {
        availability: Availability::Unavailable("executor is missing"),
        ..wsl_setup()
    })
    .await;
    let (status, body) = h.wsl_launch(DISTRO, "claude-code").await;
    assert_eq!((status, body.as_str()), (409, "executor is missing"));
    h.assert_wsl_untouched().await;
}

#[tokio::test(start_paused = true)]
async fn an_unknown_program_gets_the_existing_refusal() {
    let h = Harness::start(wsl_setup()).await;
    for program in ["codex", "claude", ""] {
        let (status, body) = h.wsl_launch(DISTRO, program).await;
        assert_eq!(status, 400, "{program}: {body}");
        assert_eq!(
            body, "program must be one of claude-code, opencode, copilot",
            "{program}"
        );
    }
    h.assert_wsl_untouched().await;
}

#[tokio::test(start_paused = true)]
async fn a_bad_distro_name_answers_400() {
    let h = Harness::start(wsl_setup()).await;
    let too_long = "a".repeat(65);
    for distro in ["", "a b", "a/b", "a\\b", "Ubuntu\u{e9}", too_long.as_str()] {
        let (status, body) = h.wsl_launch(distro, "claude-code").await;
        assert_eq!(status, 400, "{distro:?}: {body}");
    }
    h.assert_wsl_untouched().await;
}

#[tokio::test(start_paused = true)]
async fn a_peer_without_a_pid_is_refused_with_403() {
    let h = Harness::start(Setup {
        peer: Some(wsl_peer(None)),
        ..wsl_setup()
    })
    .await;
    let (status, body) = h.wsl_launch(DISTRO, "claude-code").await;
    assert_eq!(status, 403, "{body}");
    assert!(h.fake_wsl().opened().is_empty(), "no process was opened");
    h.assert_wsl_untouched().await;
}

#[tokio::test(start_paused = true)]
async fn a_client_process_that_cannot_be_opened_is_refused_with_403() {
    let h = Harness::start(Setup {
        wsl: Some(FakeWsl::refusing("not a process of the daemon's user")),
        ..wsl_setup()
    })
    .await;
    let (status, body) = h.wsl_launch(DISTRO, "claude-code").await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(h.fake_wsl().opened(), vec![CLIENT_PID]);
    h.assert_wsl_untouched().await;
}

#[tokio::test(start_paused = true)]
async fn an_app_container_peer_is_refused_by_the_guard_on_every_wsl_route() {
    let h = Harness::start(Setup {
        peer: Some(PipePeer {
            app_container: true,
            ..wsl_peer(Some(CLIENT_PID))
        }),
        ..wsl_setup()
    })
    .await;
    let (status, body) = h.wsl_launch(DISTRO, "claude-code").await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(h.wsl_started(UNKNOWN_LAUNCH, None).await.0, 403);
    assert_eq!(
        h.wsl_ended(UNKNOWN_LAUNCH, ended_body(Some(0), false), None)
            .await
            .0,
        403
    );
    assert_eq!(h.wsl_wait_status(UNKNOWN_LAUNCH, None).await.0, 403);
    assert!(h.fake_wsl().opened().is_empty());
    h.assert_no_session();
}

#[tokio::test(start_paused = true)]
async fn a_peer_of_another_user_is_refused_by_the_guard() {
    let h = Harness::start(Setup {
        peer: Some(PipePeer {
            user_sid: Some("S-1-5-21-2".to_owned()),
            ..wsl_peer(Some(CLIENT_PID))
        }),
        ..wsl_setup()
    })
    .await;
    assert_eq!(h.wsl_launch(DISTRO, "claude-code").await.0, 403);
    h.assert_no_session();
}

#[tokio::test(start_paused = true)]
async fn under_allow_a_wsl_launch_answers_409() {
    let h = Harness::start(Setup {
        egress: agentdesktop_core::config::ContainmentEgress::Allow,
        ..wsl_setup()
    })
    .await;
    let (status, body) = h.wsl_launch(DISTRO, "claude-code").await;
    assert_eq!((status, body.as_str()), (409, NOT_AVAILABLE));
    h.assert_wsl_untouched().await;
}

#[tokio::test(start_paused = true)]
async fn under_allow_the_other_programs_are_refused_with_409_too() {
    let h = Harness::start(Setup {
        config: ALL_PROGRAMS_CONFIG,
        egress: agentdesktop_core::config::ContainmentEgress::Allow,
        ..wsl_setup()
    })
    .await;
    for program in ["opencode", "copilot"] {
        let (status, body) = h.wsl_launch(DISTRO, program).await;
        assert_eq!(status, 409, "{program}: {body}");
    }
    h.assert_wsl_untouched().await;
}

// ================================================================ the grant

#[tokio::test(start_paused = true)]
async fn a_granted_launch_has_a_session_with_the_programs_client_id_and_its_label() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;

    assert!(is_launch_id(&grant.launch_id), "{}", grant.launch_id);
    let sessions = h.sessions.list(h.credentials.clock.now());
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert_eq!(sessions[0].id, grant.session_id);
    assert_eq!(sessions[0].client_id, "claude-code");
    assert_eq!(
        sessions[0].label,
        format!("wsl {DISTRO} {}", grant.launch_id)
    );
}

#[tokio::test(start_paused = true)]
async fn the_grant_carries_the_pairing_the_relay_the_egress_and_the_executor() {
    let h = Harness::start(Setup {
        git: Some(agentdesktop_core::config::GitConfig {
            allow: vec!["https://git.example.com/team/".to_owned()],
            ..Default::default()
        }),
        ..wsl_setup()
    })
    .await;
    let grant = h.wsl_grant().await;

    // The pairing is the session's: it authorizes that session.
    let authorized = h
        .sessions
        .authorize(&grant.pairing, h.credentials.clock.now())
        .expect("the pairing belongs to a live session");
    assert_eq!(authorized.id, grant.session_id);
    let relay: std::net::SocketAddr = grant.relay.as_deref().unwrap().parse().expect("host:port");
    assert!(relay.ip().is_loopback(), "{:?}", grant.relay);
    assert_eq!(grant.relay.as_deref(), Some(RELAY_ADDRESS));
    assert_eq!(
        grant.egress,
        agentdesktop_core::config::ContainmentEgress::Deny
    );
    assert_eq!(grant.git_allow, vec!["https://git.example.com/team/"]);
    assert_eq!(grant.executor, "/opt/mxc/lxc-exec");
    assert_eq!(grant.program, "claude-code");
    assert_eq!(grant.model, None);
    assert_eq!(grant.linux_executable, None);
    assert!(!grant.managed_only);
}

#[tokio::test(start_paused = true)]
async fn the_launch_relay_is_opened_for_the_launchs_own_session() {
    let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
    let h = Harness::start(Setup {
        launch_relay: Some(relay.clone()),
        ..wsl_setup()
    })
    .await;
    let grant = h.wsl_grant().await;
    assert_eq!(*relay.opened.lock().unwrap(), vec![grant.session_id]);
}

#[tokio::test(start_paused = true)]
async fn without_a_git_block_the_grant_allows_no_git_prefix() {
    let h = Harness::start(wsl_setup()).await;
    assert!(h.wsl_grant().await.git_allow.is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_grant_for_opencode_and_copilot_carries_the_model_only() {
    let h = Harness::start(Setup {
        config: ALL_PROGRAMS_CONFIG,
        ..wsl_setup()
    })
    .await;
    let opencode = h.wsl_grant_for("opencode").await;
    assert_eq!(opencode.model.as_deref(), Some("claude-sonnet"));
    assert_eq!(opencode.program, "opencode");
    let copilot = h.wsl_grant_for("copilot").await;
    assert_eq!(copilot.model.as_deref(), Some("sonnet"));
    assert_eq!(copilot.program, "copilot");
}

#[tokio::test(start_paused = true)]
async fn a_wrap_entry_passes_the_linux_executable_on_unresolved() {
    // The file does not exist on this host: the helper resolves it in the
    // distro, the daemon only passes the configured path on.
    let h = Harness::start(Setup {
        config: LINUX_WRAP_CONFIG,
        ..wsl_setup()
    })
    .await;
    let grant = h.wsl_grant().await;
    assert_eq!(
        grant.linux_executable.as_deref(),
        Some("/opt/anthropic/claude-code/claude")
    );
    assert!(grant.managed_only);
}

#[tokio::test(start_paused = true)]
async fn a_wrap_entry_without_a_linux_executable_grants_a_managed_only_launch() {
    let h = Harness::start(Setup {
        config: concat!(
            "llmGateway:\n  url: https://gateway.example.com\n  authentication:\n    type: oidc\n    issuer: https://login.example.com\n    clientId: agentdesktop\n",
            "programs:\n  claudeCode: {}\n",
            "containment:\n  programs:\n    claudeCode:\n      executable: 'C:\\Program Files\\Anthropic\\ClaudeCode\\claude.exe'\n",
        ),
        ..wsl_setup()
    })
    .await;
    let grant = h.wsl_grant().await;
    assert_eq!(grant.linux_executable, None);
    assert!(
        grant.managed_only,
        "a wrap entry makes the launch managed-only"
    );
}

#[tokio::test(start_paused = true)]
async fn nothing_is_resolved_or_written_on_the_daemons_side() {
    // No Windows program is installed in this harness, and the launch has no
    // launch directory on the daemon's host.
    let h = Harness::start(wsl_setup()).await;
    let _ = h.wsl_grant().await;
    h.assert_untouched();
}

#[tokio::test(start_paused = true)]
async fn the_launch_list_shows_the_launch_as_running_with_its_distro() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;

    let launch = h.only_launch().await;
    assert_eq!(launch.launch_id, grant.launch_id);
    assert_eq!(launch.session_id, grant.session_id);
    assert_eq!(launch.program, "claude-code");
    assert_eq!(launch.status, LaunchStatus::Running);
    assert_eq!(launch.exit_code, None);
    assert_eq!(launch.distro.as_deref(), Some(DISTRO));
    assert_eq!(
        launch.console,
        agentdesktop_core::model::LaunchConsole::Attached
    );
    assert_eq!(launch.cwd, PathBuf::new(), "the cwd is empty until started");
    let (_, text) = h.launches().await;
    assert!(text.contains(r#""distro":"Ubuntu-24.04""#), "{text}");
}

#[tokio::test(start_paused = true)]
async fn a_native_launch_has_no_distro_field() {
    let h = Harness::start(Setup::default()).await;
    let _ = h.launch_ok().await;
    let (status, text) = h.launches().await;
    assert_eq!(status, 200, "{text}");
    let listed: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert!(listed[0].get("distro").is_none(), "{text}");
}

#[tokio::test(start_paused = true)]
async fn a_running_launch_with_a_living_client_stays_running() {
    let h = Harness::start(wsl_setup()).await;
    let _ = h.wsl_grant().await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(h.only_launch().await.status, LaunchStatus::Running);
    assert_eq!(h.live_sessions(), 1);
}

// ============================================================ started and ended

#[tokio::test(start_paused = true)]
async fn started_sets_the_cwd_and_the_managed_settings_fields() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;

    let (status, body) = h.wsl_started(&grant.launch_id, None).await;
    assert_eq!((status, body.as_str()), (204, ""));

    let launch = h.only_launch().await;
    assert_eq!(launch.cwd, PathBuf::from("/home/dev/app"));
    assert_eq!(
        launch.managed_settings_source,
        Some(ManagedSettingsSource::File)
    );
    assert!(launch.managed_hooks_locked);
    assert!(launch.managed_mcp_locked);
    assert_eq!(launch.status, LaunchStatus::Running);
}

#[tokio::test(start_paused = true)]
async fn ended_with_an_exit_code_makes_the_launch_exited_and_revokes_the_session() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    assert_eq!(h.wsl_started(&grant.launch_id, None).await.0, 204);

    let (status, body) = h
        .wsl_ended(&grant.launch_id, ended_body(Some(7), false), None)
        .await;
    assert_eq!((status, body.as_str()), (204, ""));
    past_two_poll_intervals().await;

    let launch = h.only_launch().await;
    assert_eq!(launch.status, LaunchStatus::Exited);
    assert_eq!(launch.exit_code, Some(7));
    assert!(launch.ended_at_unix_seconds.is_some());
    assert!(!launch.integrity_drift);
    assert_eq!(h.live_sessions(), 0, "the session is revoked");
    assert!(
        h.sessions
            .authorize(&grant.pairing, h.credentials.clock.now())
            .is_none(),
        "the pairing no longer authorizes"
    );
}

#[tokio::test(start_paused = true)]
async fn an_exit_code_of_zero_and_a_message_are_recorded() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    let body = serde_json::to_value(WslLaunchEnded {
        exit_code: Some(0),
        integrity_drift: false,
        drift_paths: Vec::new(),
        message: Some("the box ended".to_owned()),
        drift_paths_total: None,
    })
    .unwrap();
    assert_eq!(h.wsl_ended(&grant.launch_id, body, None).await.0, 204);
    past_two_poll_intervals().await;
    let launch = h.only_launch().await;
    assert_eq!(launch.status, LaunchStatus::Exited);
    assert_eq!(launch.exit_code, Some(0));
}

#[tokio::test(start_paused = true)]
async fn ended_with_changed_paths_alone_records_the_drift() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    let body = serde_json::json!({
        "exitCode": 0,
        "driftPaths": ["/home/dev/ws/.git/config", "a\nforged line"],
    });
    assert_eq!(h.wsl_ended(&grant.launch_id, body, None).await.0, 204);
    past_two_poll_intervals().await;
    assert!(h.only_launch().await.integrity_drift);
}

#[tokio::test(start_paused = true)]
async fn ended_with_integrity_drift_records_the_drift() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    assert_eq!(
        h.wsl_ended(&grant.launch_id, ended_body(Some(0), true), None)
            .await
            .0,
        204
    );
    past_two_poll_intervals().await;
    let launch = h.only_launch().await;
    assert_eq!(launch.status, LaunchStatus::Exited);
    assert!(launch.integrity_drift);
}

#[tokio::test(start_paused = true)]
async fn the_client_no_longer_alive_without_ended_exits_the_launch_without_a_code() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    h.client_process().die();

    past_two_poll_intervals().await;

    let launch = h.only_launch().await;
    assert_eq!(launch.status, LaunchStatus::Exited);
    assert_eq!(launch.exit_code, None);
    assert!(launch.ended_at_unix_seconds.is_some());
    assert_eq!(h.live_sessions(), 0, "the session is revoked");
    assert!(
        h.sessions
            .authorize(&grant.pairing, h.credentials.clock.now())
            .is_none()
    );
}

// ==================================================== who may report, and when

#[tokio::test(start_paused = true)]
async fn started_ended_and_wait_for_an_unknown_launch_id_answer_404() {
    let h = Harness::start(wsl_setup()).await;
    let _ = h.wsl_grant().await;
    assert_eq!(h.wsl_started(UNKNOWN_LAUNCH, None).await.0, 404);
    assert_eq!(
        h.wsl_ended(UNKNOWN_LAUNCH, ended_body(Some(0), false), None)
            .await
            .0,
        404
    );
    assert_eq!(h.wsl_wait_status(UNKNOWN_LAUNCH, None).await.0, 404);
    assert_eq!(h.only_launch().await.status, LaunchStatus::Running);
}

#[tokio::test(start_paused = true)]
async fn reports_from_a_peer_with_another_pid_answer_404_and_change_nothing() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    let other = OTHER_PID.to_string();
    for pid in [other.as_str(), "none"] {
        assert_eq!(
            h.wsl_started(&grant.launch_id, Some(pid)).await.0,
            404,
            "{pid}"
        );
        assert_eq!(
            h.wsl_ended(&grant.launch_id, ended_body(Some(9), true), Some(pid))
                .await
                .0,
            404,
            "{pid}"
        );
        assert_eq!(
            h.wsl_wait_status(&grant.launch_id, Some(pid)).await.0,
            404,
            "{pid}"
        );
    }
    past_two_poll_intervals().await;
    let launch = h.only_launch().await;
    assert_eq!(launch.status, LaunchStatus::Running);
    assert_eq!(launch.cwd, PathBuf::new());
    assert!(!launch.integrity_drift);
    assert_eq!(h.live_sessions(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_second_ended_answers_404_and_keeps_the_first_exit_code() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    assert_eq!(
        h.wsl_ended(&grant.launch_id, ended_body(Some(7), false), None)
            .await
            .0,
        204
    );
    // At once, before the poller has seen the first one, and again after.
    let (status, body) = h
        .wsl_ended(&grant.launch_id, ended_body(Some(9), true), None)
        .await;
    assert_eq!(status, 404, "{body}");
    past_two_poll_intervals().await;
    assert_eq!(
        h.wsl_ended(&grant.launch_id, ended_body(Some(9), true), None)
            .await
            .0,
        404
    );
    let launch = h.only_launch().await;
    assert_eq!(launch.exit_code, Some(7));
    assert!(!launch.integrity_drift);
}

// ======================================================================= wait

#[tokio::test(start_paused = true)]
async fn wait_stays_open_while_the_launch_runs_and_answers_when_ended_arrived() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    let wait = h.wsl_wait(&grant.launch_id);

    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!wait.is_finished(), "the launch is still running");

    assert_eq!(
        h.wsl_ended(&grant.launch_id, ended_body(Some(0), false), None)
            .await
            .0,
        204
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .expect("wait answers after ended")
        .unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({})
    );
}

#[tokio::test(start_paused = true)]
async fn wait_answers_when_the_client_process_is_gone() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    let wait = h.wsl_wait(&grant.launch_id);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!wait.is_finished());

    h.client_process().die();

    let (status, body) = tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .expect("wait answers after the client is gone")
        .unwrap();
    assert_eq!(status, 200, "{body}");
}

#[tokio::test(start_paused = true)]
async fn wait_answers_when_the_session_is_revoked() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    let wait = h.wsl_wait(&grant.launch_id);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!wait.is_finished());

    assert!(h.sessions.revoke(&grant.session_id));

    let (status, body) = tokio::time::timeout(Duration::from_secs(10), wait)
        .await
        .expect("wait answers after the session is revoked")
        .unwrap();
    assert_eq!(status, 200, "{body}");
}

// ============================================================ RemoteChild

fn remote(client: &Arc<FakeClientProcess>) -> (RemoteChild, RemoteHandle) {
    let process: Arc<dyn ClientProcess> = client.clone();
    remote_child(process)
}

#[test]
fn a_remote_child_is_running_while_the_client_is_alive_and_nothing_was_reported() {
    let client = Arc::new(FakeClientProcess::new(CLIENT_PID));
    let (child, _handle) = remote(&client);
    let mut child: Box<dyn LaunchChild> = Box::new(child);
    assert_eq!(child.pid(), CLIENT_PID);
    assert_eq!(child.try_wait().unwrap(), None);
    assert_eq!(child.try_wait().unwrap(), None);
}

#[test]
fn a_remote_child_returns_the_reported_code_after_ended() {
    for code in [0, 7, 130, -1] {
        let client = Arc::new(FakeClientProcess::new(CLIENT_PID));
        let (mut child, handle) = remote(&client);
        assert_eq!(child.try_wait().unwrap(), None);
        handle.ended(Some(code));
        assert_eq!(child.try_wait().unwrap(), Some(code));
    }
}

#[test]
fn the_reported_code_wins_over_a_client_that_has_exited_since() {
    let client = Arc::new(FakeClientProcess::new(CLIENT_PID));
    let (mut child, handle) = remote(&client);
    handle.ended(Some(3));
    client.die();
    assert_eq!(child.try_wait().unwrap(), Some(3));
}

#[test]
fn a_remote_child_whose_client_is_not_alive_has_exited_without_a_code() {
    // `LaunchChild::try_wait` has no "exited without a code" value: the
    // poller records no code when it cannot tell, which is its `Err` path.
    let client = Arc::new(FakeClientProcess::new(CLIENT_PID));
    let (mut child, _handle) = remote(&client);
    client.die();
    assert!(child.try_wait().is_err(), "exited, code unknown");
}

#[test]
fn killing_a_remote_child_kills_the_client_process() {
    let client = Arc::new(FakeClientProcess::new(CLIENT_PID));
    let (mut child, _handle) = remote(&client);
    child.kill().unwrap();
    assert_eq!(client.kills(), 1);
    assert!(!client.alive());
}

#[test]
fn killing_a_remote_child_whose_client_has_gone_is_not_an_error() {
    let client = Arc::new(FakeClientProcess::new(CLIENT_PID));
    let (mut child, _handle) = remote(&client);
    client.die();
    assert!(child.kill().is_ok());
}

// ================================================================ `egress: gateway`

const GATEWAY_EGRESS: agentdesktop_core::config::ContainmentEgress =
    agentdesktop_core::config::ContainmentEgress::Gateway;
const BOX_PORT: u16 = 41234;
const OLD_HELPER_REFUSAL: &str = "egress: gateway needs the WSL helper of this version";

fn gateway_wsl_setup(relay: &Arc<FakeRelay>) -> Setup {
    Setup {
        egress: GATEWAY_EGRESS,
        launch_relay: Some(relay.clone()),
        ..wsl_setup()
    }
}

#[tokio::test(start_paused = true)]
async fn under_gateway_a_launch_with_a_box_port_opens_its_listener_under_that_port() {
    let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
    let h = Harness::start(gateway_wsl_setup(&relay)).await;

    let (status, body) = h
        .wsl_launch_with(DISTRO, "claude-code", Some(BOX_PORT))
        .await;
    assert_eq!(status, 200, "{body}");
    let grant: WslLaunchGrant = serde_json::from_str(&body).unwrap();
    assert_eq!(grant.egress, GATEWAY_EGRESS);
    assert_eq!(grant.relay.as_deref(), Some(RELAY_ADDRESS));

    assert_eq!(*relay.opened.lock().unwrap(), vec![grant.session_id]);
    let specs = relay.specs.lock().unwrap();
    assert_eq!(
        specs[0].alias,
        format!("10.0.2.2:{BOX_PORT}").parse().unwrap()
    );
    assert!(
        matches!(specs[0].peer, crate::llm_proxy::peer::PeerRule::Preface),
        "{:?}",
        specs[0].peer
    );
}

#[tokio::test(start_paused = true)]
async fn under_gateway_a_launch_without_a_box_port_answers_409_and_opens_nothing() {
    let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
    let h = Harness::start(gateway_wsl_setup(&relay)).await;
    // The positive control: the same daemon grants the launch with a port.
    assert_eq!(
        h.wsl_launch_with(DISTRO, "claude-code", Some(BOX_PORT))
            .await
            .0,
        200
    );
    let opened = relay.opened.lock().unwrap().len();

    let (status, body) = h.wsl_launch_with(DISTRO, "claude-code", None).await;
    assert_eq!((status, body.as_str()), (409, OLD_HELPER_REFUSAL));
    assert_eq!(relay.opened.lock().unwrap().len(), opened, "no listener");
    assert_eq!(h.live_sessions(), 1, "no session beyond the first launch");
}

#[tokio::test(start_paused = true)]
async fn under_gateway_a_box_port_of_zero_answers_409_and_opens_nothing() {
    let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
    let h = Harness::start(gateway_wsl_setup(&relay)).await;

    let (status, body) = h.wsl_launch_with(DISTRO, "claude-code", Some(0)).await;
    assert_eq!(status, 409, "{body}");
    assert!(body.contains("forwarder"), "{body}");
    assert!(relay.opened.lock().unwrap().is_empty(), "no listener");
    assert_eq!(h.live_sessions(), 0, "no session");
}

/// The listener's peer rule follows the policy, not the port field.
#[test]
fn the_wsl_listener_checks_the_preface_under_gateway_whatever_the_port() {
    use crate::llm_proxy::peer::PeerRule;
    for port in [Some(BOX_PORT), None] {
        let spec = wsl_listener_spec(GATEWAY_EGRESS, port);
        assert!(matches!(spec.peer, PeerRule::Preface), "{port:?}");
        assert_eq!(spec.alias.port(), port.unwrap_or(0));
    }
    for port in [Some(BOX_PORT), None] {
        let spec = wsl_listener_spec(agentdesktop_core::config::ContainmentEgress::Deny, port);
        assert!(matches!(spec.peer, PeerRule::None), "{port:?}");
        assert_eq!(spec.alias, "10.0.2.2:0".parse().unwrap());
    }
}

#[tokio::test(start_paused = true)]
async fn under_gateway_the_other_programs_are_granted_with_a_box_port() {
    let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
    let h = Harness::start(Setup {
        config: ALL_PROGRAMS_CONFIG,
        ..gateway_wsl_setup(&relay)
    })
    .await;
    for (program, model) in [("opencode", "claude-sonnet"), ("copilot", "sonnet")] {
        let (status, body) = h.wsl_launch_with(DISTRO, program, Some(BOX_PORT)).await;
        assert_eq!(status, 200, "{program}: {body}");
        let grant: WslLaunchGrant = serde_json::from_str(&body).unwrap();
        assert_eq!(grant.model.as_deref(), Some(model), "{program}");
        assert_eq!(grant.egress, GATEWAY_EGRESS, "{program}");
        let (status, body) = h.wsl_launch_with(DISTRO, program, None).await;
        assert_eq!(
            (status, body.as_str()),
            (409, OLD_HELPER_REFUSAL),
            "{program}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn under_deny_a_box_port_is_ignored_and_the_listener_keeps_its_shape() {
    let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
    let h = Harness::start(Setup {
        egress: agentdesktop_core::config::ContainmentEgress::Deny,
        launch_relay: Some(relay.clone()),
        ..wsl_setup()
    })
    .await;
    for box_port in [None, Some(BOX_PORT)] {
        let (status, body) = h.wsl_launch_with(DISTRO, "claude-code", box_port).await;
        assert_eq!(status, 200, "{box_port:?}: {body}");
        let grant: WslLaunchGrant = serde_json::from_str(&body).unwrap();
        assert_eq!(
            grant.egress,
            agentdesktop_core::config::ContainmentEgress::Deny
        );
        assert_eq!(grant.relay.as_deref(), Some(RELAY_ADDRESS));
    }
    // Under `deny` the listener is the one of the Linux box: the gateway
    // address of the box's network under the listener's own port, no peer
    // check, whatever the port field says.
    for spec in relay.specs.lock().unwrap().iter() {
        assert_eq!(spec.alias, "10.0.2.2:0".parse().unwrap());
        assert!(matches!(spec.peer, crate::llm_proxy::peer::PeerRule::None));
    }
}

#[tokio::test(start_paused = true)]
async fn under_allow_a_box_port_changes_nothing() {
    let h = Harness::start(Setup {
        egress: agentdesktop_core::config::ContainmentEgress::Allow,
        ..wsl_setup()
    })
    .await;
    let (status, body) = h
        .wsl_launch_with(DISTRO, "claude-code", Some(BOX_PORT))
        .await;
    assert_eq!((status, body.as_str()), (409, NOT_AVAILABLE));
    h.assert_wsl_untouched().await;
}

// ============================================================ the channel

const CHANNEL_REFUSAL: &str = "this launch needs agentdesktop with channel 1 in the distro and on Windows; update agentdesktop in the distro";

/// The policies a WSL launch can run under.
fn channel_egresses() -> [agentdesktop_core::config::ContainmentEgress; 2] {
    [
        agentdesktop_core::config::ContainmentEgress::Deny,
        GATEWAY_EGRESS,
    ]
}

fn channel_setup(
    egress: agentdesktop_core::config::ContainmentEgress,
    relay: &Arc<FakeRelay>,
) -> Setup {
    Setup {
        egress,
        launch_relay: Some(relay.clone()),
        ..wsl_setup()
    }
}

#[tokio::test(start_paused = true)]
async fn the_grant_names_the_channel_and_no_relay_and_the_entry_is_opened_not_a_listener() {
    for egress in channel_egresses() {
        let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
        let h = Harness::start(channel_setup(egress, &relay)).await;

        let (status, body) = h
            .wsl_launch_with(DISTRO, "claude-code", Some(BOX_PORT))
            .await;
        assert_eq!(status, 200, "{egress:?}: {body}");
        let grant: WslLaunchGrant = serde_json::from_str(&body).unwrap();
        assert_eq!(grant.channel, Some(1), "{egress:?}");
        assert_eq!(
            grant.relay, None,
            "{egress:?}: the launch has no Windows address"
        );
        assert!(!body.contains("relay"), "{egress:?}: {body}");
        assert_eq!(grant.egress, egress);

        assert!(
            relay.opened.lock().unwrap().is_empty(),
            "{egress:?}: a TCP listener was opened"
        );
        let entries = relay.entries.lock().unwrap();
        assert_eq!(entries.len(), 1, "{egress:?}: one entry");
        assert_eq!(entries[0].0, grant.session_id, "{egress:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_entry_is_known_to_the_box_as_the_gateway_address_under_the_forwarder_port() {
    for egress in channel_egresses() {
        let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
        let h = Harness::start(channel_setup(egress, &relay)).await;
        assert_eq!(
            h.wsl_launch_with(DISTRO, "claude-code", Some(BOX_PORT))
                .await
                .0,
            200
        );
        let entries = relay.entries.lock().unwrap();
        let spec = &entries[0].1;
        assert_eq!(
            spec.alias,
            format!("10.0.2.2:{BOX_PORT}").parse().unwrap(),
            "{egress:?}"
        );
        assert!(
            matches!(spec.peer, crate::llm_proxy::peer::PeerRule::Channel),
            "{egress:?}: {:?}",
            spec.peer
        );
    }
}

#[tokio::test(start_paused = true)]
async fn the_other_programs_get_a_channel_grant_too() {
    let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
    let h = Harness::start(Setup {
        config: ALL_PROGRAMS_CONFIG,
        ..channel_setup(GATEWAY_EGRESS, &relay)
    })
    .await;
    for program in ["opencode", "copilot"] {
        let (status, body) = h.wsl_launch_with(DISTRO, program, Some(BOX_PORT)).await;
        assert_eq!(status, 200, "{program}: {body}");
        let grant: WslLaunchGrant = serde_json::from_str(&body).unwrap();
        assert_eq!((grant.channel, grant.relay), (Some(1), None), "{program}");
    }
    assert!(relay.opened.lock().unwrap().is_empty());
    assert_eq!(relay.entries.lock().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_request_without_the_channel_or_the_box_port_is_refused_with_409_and_registers_nothing() {
    let cases: [(&str, Option<u16>, Option<u32>); 5] = [
        ("no channel", Some(BOX_PORT), None),
        ("channel 2", Some(BOX_PORT), Some(2)),
        ("channel 0", Some(BOX_PORT), Some(0)),
        ("no box port", None, Some(1)),
        ("box port 0", Some(0), Some(1)),
    ];
    for egress in channel_egresses() {
        let relay = Arc::new(FakeRelay::new(Ok(relay_address())));
        let h = Harness::start(channel_setup(egress, &relay)).await;
        for (what, box_port, channel) in cases {
            let (status, body) = h
                .wsl_launch_request(WslLaunchRequest {
                    distro: DISTRO.to_owned(),
                    program: "claude-code".to_owned(),
                    box_port,
                    channel,
                })
                .await;
            assert_eq!(
                (status, body.as_str()),
                (409, CHANNEL_REFUSAL),
                "{egress:?}, {what}"
            );
            assert!(
                relay.opened.lock().unwrap().is_empty(),
                "{egress:?}, {what}"
            );
            assert!(
                relay.entries.lock().unwrap().is_empty(),
                "{egress:?}, {what}"
            );
            h.assert_wsl_untouched().await;
        }
        // The positive control: the same daemon grants the complete request.
        assert_eq!(
            h.wsl_launch_with(DISTRO, "claude-code", Some(BOX_PORT))
                .await
                .0,
            200,
            "{egress:?}"
        );
    }
}
