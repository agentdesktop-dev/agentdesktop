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
const DISTRO: &str = "Ubuntu-24.04";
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

#[test]
fn a_distro_name_that_starts_with_a_hyphen_is_refused() {
    for name in ["-", "-d", "--help", "-Ubuntu"] {
        assert!(!wsl_distro_name_ok(name), "{name:?}");
    }
    assert!(wsl_distro_name_ok("Ubuntu-"));
}

// ================================================================ refusals

#[tokio::test(start_paused = true)]
async fn without_wsl_state_the_wsl_route_answers_404() {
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
async fn an_app_container_peer_is_refused_by_the_guard_on_the_wsl_route() {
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
async fn the_grant_carries_the_pairing_the_egress_and_the_executor() {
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

// ======================================================================= wait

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
    let error = child.try_wait().expect_err("exited, code unknown");
    assert!(is_client_gone(&error));
}

fn is_client_gone(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<crate::launch::LaunchClientGone>())
}

#[test]
fn an_end_without_a_code_is_a_gone_client_only_when_the_client_has_ended() {
    // A killed helper ends the channel without a report and its Windows
    // client ends with it: recorded like a killed terminal client elsewhere.
    let client = Arc::new(FakeClientProcess::new(CLIENT_PID));
    let (mut child, handle) = remote(&client);
    handle.ended(None);
    let error = child.try_wait().expect_err("no code");
    assert!(!is_client_gone(&error), "the client still runs");
    client.die();
    let error = child.try_wait().expect_err("no code");
    assert!(is_client_gone(&error));
}

#[test]
fn a_revoked_launch_stays_revoked_when_its_client_has_ended() {
    let client = Arc::new(FakeClientProcess::new(CLIENT_PID));
    let (mut child, handle) = remote(&client);
    handle.revoked();
    handle.ended(None);
    client.die();
    let error = child.try_wait().expect_err("no code");
    assert!(!is_client_gone(&error));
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

fn gateway_wsl_setup(relay: &Arc<FakeRelay>) -> Setup {
    Setup {
        egress: GATEWAY_EGRESS,
        launch_relay: Some(relay.clone()),
        ..wsl_setup()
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

// ============================================================ the channel host

/// What the daemon handed to the launch's channel, for the one launch granted.
fn channel_host(h: &Harness) -> Arc<dyn crate::launch::wsl_channel::ChannelHost> {
    let channels = h.fake_wsl().channels.lock().unwrap();
    assert_eq!(channels.len(), 1, "one channel per launch");
    channels[0].host.clone()
}

#[tokio::test(start_paused = true)]
async fn the_channel_is_served_for_the_launch_and_its_client() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    let channels = h.fake_wsl().channels.lock().unwrap();
    assert_eq!(channels.len(), 1);
    assert_eq!(channels[0].launch_id, grant.launch_id);
    assert_eq!(channels[0].client_pid, CLIENT_PID);
}

#[tokio::test(start_paused = true)]
async fn a_pipe_name_that_exists_refuses_the_launch_with_500_and_revokes_its_session() {
    let h = Harness::start(Setup {
        wsl: Some(FakeWsl {
            pipe_error: Some(std::io::ErrorKind::PermissionDenied),
            ..FakeWsl::new()
        }),
        ..wsl_setup()
    })
    .await;
    let (status, body) = h.wsl_launch(DISTRO, "claude-code").await;
    assert_eq!(
        (status, body.as_str()),
        (500, "the launch's channel pipe exists already")
    );
    assert_eq!(h.live_sessions(), 0, "the session is revoked");
    assert!(h.listed().await.is_empty(), "nothing is recorded");
}

#[tokio::test(start_paused = true)]
async fn started_on_the_channel_sets_the_cwd_and_the_managed_settings_fields() {
    let h = Harness::start(wsl_setup()).await;
    let _ = h.wsl_grant().await;
    channel_host(&h).started(WslLaunchStarted {
        cwd: PathBuf::from("/home/dev/app"),
        executable: None,
        managed_settings_source: Some(ManagedSettingsSource::File),
        managed_hooks_locked: true,
        managed_mcp_locked: true,
    });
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

fn started_with(executable: Option<&str>) -> WslLaunchStarted {
    WslLaunchStarted {
        cwd: PathBuf::from("/home/dev/app"),
        executable: executable.map(str::to_owned),
        managed_settings_source: None,
        managed_hooks_locked: false,
        managed_mcp_locked: false,
    }
}

#[tokio::test(start_paused = true)]
async fn started_with_an_executable_adds_a_launch_path_for_the_distro_and_program() {
    let h = Harness::start(wsl_setup()).await;
    let _ = h.wsl_grant().await;
    let paths = h.fake_wsl().launch_paths.clone();
    assert!(paths.paths(DISTRO, "claude-code").is_empty());
    channel_host(&h).started(started_with(Some("/home/dev/.local/bin/claude")));
    assert_eq!(
        paths.paths(DISTRO, "claude-code"),
        ["/home/dev/.local/bin/claude"]
    );
    // Only for that distro and that program.
    assert!(paths.paths("Debian", "claude-code").is_empty());
    assert!(paths.paths(DISTRO, "opencode").is_empty());
}

#[tokio::test(start_paused = true)]
async fn started_without_an_executable_or_with_one_that_is_no_absolute_path_adds_nothing() {
    for executable in [None, Some("claude"), Some(""), Some("/opt/cla\nude")] {
        let h = Harness::start(wsl_setup()).await;
        let _ = h.wsl_grant().await;
        channel_host(&h).started(started_with(executable));
        assert!(
            h.fake_wsl()
                .launch_paths
                .paths(DISTRO, "claude-code")
                .is_empty(),
            "{executable:?}"
        );
        // The rest of the report is applied all the same.
        assert_eq!(h.only_launch().await.cwd, PathBuf::from("/home/dev/app"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_launch_path_stays_after_the_launch_ended() {
    let h = Harness::start(wsl_setup()).await;
    let _ = h.wsl_grant().await;
    let host = channel_host(&h);
    host.started(started_with(Some("/opt/anthropic/claude-code/claude")));
    host.ended(WslLaunchEnded {
        exit_code: Some(0),
        integrity_drift: false,
        drift_paths: vec![],
        message: None,
        drift_paths_total: None,
        agent_use_not_sent: None,
    });
    past_two_poll_intervals().await;
    assert_eq!(h.only_launch().await.status, LaunchStatus::Exited);
    assert_eq!(
        h.fake_wsl().launch_paths.paths(DISTRO, "claude-code"),
        ["/opt/anthropic/claude-code/claude"]
    );
}

#[tokio::test(start_paused = true)]
async fn ended_on_the_channel_records_the_code_and_the_drift_and_revokes_the_session() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    channel_host(&h).ended(WslLaunchEnded {
        exit_code: Some(7),
        integrity_drift: false,
        drift_paths: vec!["/home/dev/ws/.git/config".to_owned()],
        message: Some("the box ended".to_owned()),
        drift_paths_total: Some(40),
        agent_use_not_sent: None,
    });
    past_two_poll_intervals().await;

    let launch = h.only_launch().await;
    assert_eq!(launch.status, LaunchStatus::Exited);
    assert_eq!(launch.exit_code, Some(7));
    assert!(
        launch.integrity_drift,
        "changed paths alone record the drift"
    );
    assert_eq!(h.live_sessions(), 0, "the session is revoked");
    assert!(
        h.sessions
            .authorize(&grant.pairing, h.credentials.clock.now())
            .is_none(),
        "the pairing no longer authorizes"
    );
}

#[tokio::test(start_paused = true)]
async fn a_channel_lost_without_ended_exits_the_launch_without_a_code() {
    let h = Harness::start(wsl_setup()).await;
    let _ = h.wsl_grant().await;
    let host = channel_host(&h);
    assert!(host.session_live());
    host.lost();
    assert!(!host.session_live(), "the session is revoked at once");
    past_two_poll_intervals().await;

    let launch = h.only_launch().await;
    assert_eq!(launch.status, LaunchStatus::Exited);
    assert_eq!(launch.exit_code, None);
    assert_eq!(h.live_sessions(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_channel_sees_the_session_revoked() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    let host = channel_host(&h);
    assert!(host.session_live());
    assert!(h.sessions.revoke(&grant.session_id));
    assert!(!host.session_live());
}

#[tokio::test(start_paused = true)]
async fn the_wait_started_and_ended_routes_are_gone() {
    let h = Harness::start(wsl_setup()).await;
    let grant = h.wsl_grant().await;
    let base = format!("/v1/launch/wsl/{}", grant.launch_id);
    let (status, _) = h
        .wsl_call(reqwest::Method::GET, &format!("{base}/wait"), None, None)
        .await;
    assert_eq!(status, 404);
    for route in ["started", "ended"] {
        let (status, _) = h
            .wsl_call(
                reqwest::Method::POST,
                &format!("{base}/{route}"),
                Some(serde_json::json!({})),
                None,
            )
            .await;
        assert_eq!(status, 404, "{route}");
    }
    assert_eq!(h.only_launch().await.status, LaunchStatus::Running);
}

mod ssh;

#[tokio::test(start_paused = true)]
async fn reports_the_helper_could_not_send_are_logged_with_the_end() {
    let (logs, _guard) = crate::launch::ssh::test_support::capture_logs();
    let h = Harness::start(wsl_setup()).await;
    let _ = h.wsl_grant().await;
    channel_host(&h).ended(WslLaunchEnded {
        exit_code: Some(0),
        integrity_drift: false,
        drift_paths: vec![],
        message: None,
        drift_paths_total: None,
        agent_use_not_sent: Some(4),
    });
    let line = logs
        .lines_with("could not report some ssh agent use")
        .pop()
        .expect("no line");
    assert_eq!(
        crate::launch::ssh::test_support::field(&line, "not_sent").as_deref(),
        Some("4")
    );
}

#[tokio::test(start_paused = true)]
async fn a_revoked_session_ends_the_launch_with_a_line_that_names_the_revoke() {
    for through_the_channel in [true, false] {
        let (logs, _guard) = crate::launch::ssh::test_support::capture_logs();
        let h = Harness::start(wsl_setup()).await;
        let grant = h.wsl_grant().await;
        if through_the_channel {
            channel_host(&h).revoked();
        } else {
            assert!(h.sessions.revoke(&grant.session_id));
        }
        past_two_poll_intervals().await;
        past_two_poll_intervals().await;
        let launch = h.only_launch().await;
        assert_eq!(launch.status, LaunchStatus::Exited);
        assert_eq!(launch.exit_code, None);
        let text = logs.text();
        assert!(
            text.contains("the launch's session was revoked or expired; the launch ends"),
            "{through_the_channel}: {text}"
        );
        assert!(
            !text.contains("lost track"),
            "{through_the_channel}: {text}"
        );
    }
}
