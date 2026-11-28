//! Git over ssh through the whole helper in a distro: what it sets up for
//! the box from the grant, what it leaves out, and its agent socket over the
//! channel. The Windows daemon is the test, speaking frames; the distro's
//! agent is a scripted agent behind a Unix socket.

use std::os::unix::fs::PermissionsExt;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::launch::ssh::test_support::*;
use crate::launch::ssh::{AgentUpstream, SSH_AGENTC_ADD_IDENTITY};

const LAUNCH: &str = "0123456789abcdef";
const SEED: &str = "git.example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
const HOSTS: [&str; 2] = ["git.example.invalid", "code.example.invalid"];

fn ssh_grant(keys: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "sshHosts": HOSTS,
        "sshKeys": keys,
        "sshKnownHosts": [SEED],
    })
}

/// The test environment with an `ssh` in the distro's PATH.
fn with_ssh(lab: &Arc<Lab>) {
    lab.script("bin/ssh", "exit 0");
}

fn launch_dir(lab: &Lab) -> PathBuf {
    lab.path(&format!("state/wsl-launches/{LAUNCH}"))
}

/// A box that copies what the launch prepared aside, then waits for `go`.
fn capturing_ssh_box(go: &std::path::Path) -> (tempfile::TempDir, String) {
    let captured = tempfile::tempdir().unwrap();
    let dir = captured.path().display();
    let script = format!(
        "d=$(dirname \"$3\")\ncp \"$3\" '{dir}/request.json'\ncp \"$d/box_env\" '{dir}/box_env'\ncp \"$d/ssh_config\" '{dir}/ssh_config' 2>/dev/null\ncp \"$d/known_hosts\" '{dir}/known_hosts' 2>/dev/null\nstat -c %a \"$d/ssh/agent.sock\" > '{dir}/socket_mode' 2>/dev/null\nstat -c %a \"$d/ssh\" > '{dir}/ssh_dir_mode' 2>/dev/null\nls \"$d\" > '{dir}/listing'\nwhile [ ! -e '{go}' ]; do sleep 0.05; done",
        go = go.display()
    );
    (captured, script)
}

fn read_capture(captured: &tempfile::TempDir, name: &str) -> Option<String> {
    std::fs::read_to_string(captured.path().join(name)).ok()
}

/// The value of `export NAME='...'` in the box's environment file.
fn exported(box_env: &str, name: &str) -> Option<String> {
    let line = box_env
        .lines()
        .find_map(|line| line.strip_prefix(&format!("export {name}=")))?;
    let mut value = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                for inner in chars.by_ref() {
                    if inner == '\'' {
                        break;
                    }
                    value.push(inner);
                }
            }
            '\\' => value.push(chars.next()?),
            other => value.push(other),
        }
    }
    Some(value)
}

fn request_paths(request: &str, which: &str) -> Vec<String> {
    let request: serde_json::Value = serde_json::from_str(request).unwrap();
    request["filesystem"][which]
        .as_array()
        .unwrap_or_else(|| panic!("no {which}"))
        .iter()
        .map(|path| path.as_str().unwrap().to_owned())
        .collect()
}

/// Runs a whole launch whose box ends at once, and returns what it captured.
async fn captured_launch(
    changes: serde_json::Value,
    ssh_in_distro: bool,
) -> (Arc<Lab>, tempfile::TempDir) {
    let go = tempfile::tempdir().unwrap();
    let go_file = go.path().join("go");
    std::fs::write(&go_file, b"").unwrap();
    let (captured, script) = capturing_ssh_box(&go_file);
    let (lab, mut daemon) = Lab::channel(&script, changes);
    if ssh_in_distro {
        with_ssh(&lab);
    }
    let task = running(&lab);
    daemon.handshake().await;
    daemon.report("ended").await;
    daemon.send(&wire::ack_ok());
    assert_eq!(finished(task, 20).await, 0);
    (lab, captured)
}

// --- What the helper sets up

#[tokio::test]
async fn with_ssh_hosts_the_launch_gets_an_agent_socket_an_ssh_config_known_hosts_and_the_environment()
 {
    let (lab, captured) = captured_launch(ssh_grant(serde_json::json!(["*"])), true).await;
    let launch = launch_dir(&lab);
    let launch_text = launch.display().to_string();

    let box_env = read_capture(&captured, "box_env").unwrap();
    assert_eq!(
        exported(&box_env, "SSH_AUTH_SOCK"),
        Some(format!("{launch_text}/ssh/agent.sock")),
        "{box_env}"
    );
    let git_ssh = exported(&box_env, "GIT_SSH_COMMAND").expect("GIT_SSH_COMMAND");
    assert!(
        git_ssh.starts_with("ssh -F ") && git_ssh.contains(&format!("{launch_text}/ssh_config")),
        "{git_ssh}"
    );

    // The socket is the user's alone and the directory it is in is private.
    let mode =
        read_capture(&captured, "socket_mode").expect("the socket existed when the box started");
    assert_eq!(mode.trim(), "600");
    let dir_mode = read_capture(&captured, "ssh_dir_mode").unwrap();
    assert_eq!(dir_mode.trim(), "700");

    // The directory with the socket is granted read-only, the ssh_config
    // read-only, the known_hosts read-write.
    let request = read_capture(&captured, "request.json").unwrap();
    let readonly = request_paths(&request, "readonlyPaths");
    assert!(
        readonly.contains(&format!("{launch_text}/ssh")),
        "{readonly:?}"
    );
    assert!(
        readonly.contains(&format!("{launch_text}/ssh_config")),
        "{readonly:?}"
    );
    let readwrite = request_paths(&request, "readwritePaths");
    assert!(
        readwrite.contains(&format!("{launch_text}/known_hosts")),
        "{readwrite:?}"
    );
    assert!(
        !readwrite.contains(&format!("{launch_text}/ssh")),
        "{readwrite:?}"
    );

    // One block per host, through the helper to the forwarder.
    let port = box_port_of(&lab);
    let ssh_config = read_capture(&captured, "ssh_config").expect("an ssh_config");
    for (index, host) in HOSTS.iter().enumerate() {
        assert!(
            ssh_config.contains(&format!("Host {host}\n")),
            "{ssh_config}"
        );
        assert!(
            ssh_config.contains(&format!(
                "--box-ssh-relay 10.0.2.2:{port} ssh-leg-{index}.agentdesktop.invalid:%p"
            )),
            "{ssh_config}"
        );
    }
    assert!(!ssh_config.contains("IdentityAgent"), "{ssh_config}");

    // The seeds of the grant are in the known_hosts, and nothing the grant
    // did not name for these hosts.
    let known_hosts = read_capture(&captured, "known_hosts").expect("a known_hosts");
    assert!(
        known_hosts.lines().any(|line| line == SEED),
        "{known_hosts}"
    );
}

#[tokio::test]
async fn without_ssh_hosts_in_the_grant_nothing_of_the_ssh_setup_exists() {
    for changes in [
        serde_json::json!({}),
        // Keys and seeds do not make a setup.
        serde_json::json!({"sshKeys": ["*"], "sshKnownHosts": [SEED]}),
        serde_json::json!({"sshHosts": [], "sshKeys": ["*"]}),
    ] {
        let (lab, captured) = captured_launch(changes.clone(), true).await;
        let box_env = read_capture(&captured, "box_env").unwrap();
        assert!(
            exported(&box_env, "SSH_AUTH_SOCK").is_none(),
            "{changes}: {box_env}"
        );
        assert!(
            exported(&box_env, "GIT_SSH_COMMAND").is_none(),
            "{changes}: {box_env}"
        );
        let listing = read_capture(&captured, "listing").unwrap();
        for name in ["ssh", "ssh_config", "known_hosts"] {
            assert!(
                !listing.lines().any(|line| line == name),
                "{changes}: {listing}"
            );
        }
        let request = read_capture(&captured, "request.json").unwrap();
        let launch_text = launch_dir(&lab).display().to_string();
        assert!(
            !request_paths(&request, "readonlyPaths")
                .iter()
                .any(|path| path.starts_with(&format!("{launch_text}/ssh"))),
            "{changes}"
        );
    }
}

#[tokio::test]
async fn without_ssh_in_the_distro_the_launch_runs_without_the_ssh_setup() {
    let (_lab, captured) = captured_launch(ssh_grant(serde_json::json!(["*"])), false).await;
    let box_env = read_capture(&captured, "box_env").unwrap();
    assert!(exported(&box_env, "SSH_AUTH_SOCK").is_none(), "{box_env}");
    assert!(exported(&box_env, "GIT_SSH_COMMAND").is_none(), "{box_env}");
    let listing = read_capture(&captured, "listing").unwrap();
    assert!(!listing.lines().any(|line| line == "ssh"), "{listing}");
}

#[tokio::test]
async fn the_launch_dir_and_its_socket_are_gone_when_the_launch_ends() {
    let (lab, _captured) = captured_launch(ssh_grant(serde_json::json!(["*"])), true).await;
    assert!(lab.launch_dirs().is_empty(), "{:?}", lab.launch_dirs());
}

// --- The agent socket over the channel

async fn wait_for(path: &std::path::Path) {
    let end = tokio::time::Instant::now() + 15 * SECOND;
    while !path.exists() {
        assert!(
            tokio::time::Instant::now() < end,
            "{} never appeared",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn read_frame(stream: &mut (impl AsyncReadExt + Unpin)) -> Option<Vec<u8>> {
    let mut header = [0u8; 4];
    tokio::time::timeout(10 * SECOND, stream.read_exact(&mut header))
        .await
        .ok()?
        .ok()?;
    let mut out = header.to_vec();
    out.resize(4 + u32::from_be_bytes(header) as usize, 0);
    stream.read_exact(&mut out[4..]).await.ok()?;
    Some(out)
}

/// Serves `agent` on a Unix socket: one frame in, one frame out, until the
/// connection ends.
fn serve_agent(path: &std::path::Path, agent: Arc<FakeAgent>) {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        while let Ok((mut connection, _)) = listener.accept().await {
            let agent = agent.clone();
            tokio::spawn(async move {
                while let Some(request) = read_frame(&mut connection).await {
                    let Ok(reply) = agent.round_trip(&request).await else {
                        return;
                    };
                    if connection.write_all(&reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
}

/// The helper running with `socket` as the launching shell's agent.
fn running_with_agent(lab: &Arc<Lab>, socket: Option<PathBuf>) -> tokio::task::JoinHandle<i32> {
    let lab = lab.clone();
    tokio::spawn(async move {
        let mut env = lab.env("");
        env.ssh_auth_sock = socket;
        run(
            env,
            &lab.path("client"),
            None,
            "claude",
            vec!["-p".to_owned(), "hi".to_owned()],
        )
        .await
    })
}

struct Running {
    daemon: FakeDaemon,
    task: tokio::task::JoinHandle<i32>,
    go_file: PathBuf,
    socket: tokio::net::UnixStream,
    _go: tempfile::TempDir,
    lab: Arc<Lab>,
}

/// A launch with ssh whose box waits; the test holds a connection to the
/// box's agent socket.
async fn with_agent_socket(
    keys: serde_json::Value,
    distro_agent: Option<Arc<FakeAgent>>,
) -> Running {
    let go = tempfile::tempdir().unwrap();
    let go_file = go.path().join("go");
    let (lab, mut daemon) = Lab::channel(
        &format!(
            "while [ ! -e '{}' ]; do sleep 0.05; done",
            go_file.display()
        ),
        ssh_grant(keys),
    );
    with_ssh(&lab);
    let agent_socket = distro_agent.map(|agent| {
        let path = lab.path("distro-agent.sock");
        serve_agent(&path, agent);
        path
    });
    let task = running_with_agent(&lab, agent_socket);
    daemon.handshake().await;
    daemon.report("started").await;
    // Before the box starts, the helper lists the agents once; the
    // Windows agent of this daemon holds no key.
    let probe = daemon
        .until(10 * SECOND, |got| got.frame_type == 2)
        .await
        .expect("no list before the box started");
    let probe = probe.last().unwrap();
    assert_eq!(probe.payload, list_request());
    daemon.send(&wire::data(probe.stream, &frame(&identities_payload(&[]))));
    let path = launch_dir(&lab).join("ssh/agent.sock");
    wait_for(&path).await;
    let socket = tokio::net::UnixStream::connect(&path).await.unwrap();
    Running {
        daemon,
        task,
        go_file,
        socket,
        _go: go,
        lab,
    }
}

impl Running {
    /// What the helper asked of the daemon on the channel for the next
    /// request: the stream it opened (if it opened one) and the frame it
    /// sent on it.
    async fn windows_request(&mut self) -> (u32, Vec<u8>) {
        let seen = self
            .daemon
            .until(10 * SECOND, |got| got.frame_type == 2)
            .await
            .expect("no request for the Windows agent on the channel");
        let data = seen.last().unwrap().clone();
        (data.stream, data.payload)
    }

    async fn finish(mut self) {
        std::fs::write(&self.go_file, b"").unwrap();
        self.daemon.report("ended").await;
        self.daemon.send(&wire::ack_ok());
        assert_eq!(finished(self.task, 20).await, 0);
        drop(self.lab);
    }
}

fn keys_in(reply: &[u8]) -> Vec<Vec<u8>> {
    parse_identities(reply)
        .unwrap_or_else(|| panic!("not a clean list: {reply:?}"))
        .into_iter()
        .map(|(blob, _)| blob)
        .collect()
}

#[tokio::test]
async fn the_box_lists_and_signs_with_the_windows_agent_through_a_stream_of_the_channel() {
    let mut r = with_agent_socket(serde_json::json!(["*"]), None).await;

    r.socket.write_all(&list_request()).await.unwrap();
    let (stream, request) = r.windows_request().await;
    assert_eq!(request, list_request(), "the request goes on verbatim");
    r.daemon.send(&wire::data(
        stream,
        &frame(&identities_payload(&[(key(1), "w".to_owned())])),
    ));
    let reply = read_frame(&mut r.socket)
        .await
        .expect("an answer for the box");
    assert_eq!(keys_in(&reply), vec![key(1)]);

    r.socket.write_all(&sign_request(&key(1))).await.unwrap();
    let (same, request) = r.windows_request().await;
    assert_eq!(same, stream, "one stream for the connection");
    assert_eq!(request, sign_request(&key(1)));
    r.daemon.send(&wire::data(
        stream,
        &frame(&sign_response_payload(b"windows")),
    ));
    let reply = read_frame(&mut r.socket).await.expect("a signature");
    assert_eq!(signature_tag(&reply).as_deref(), Some(&b"windows"[..]));

    // What may not pass is refused here, and the daemon never hears of it.
    r.socket
        .write_all(&frame(&[SSH_AGENTC_ADD_IDENTITY, 0, 0, 0, 0]))
        .await
        .unwrap();
    assert_eq!(
        read_frame(&mut r.socket).await.as_deref(),
        Some(&FAILURE[..])
    );
    let more = r.daemon.until(SECOND, |got| got.frame_type == 2).await;
    assert!(more.is_none(), "{more:?}");
    r.finish().await;
}

#[tokio::test]
async fn the_distro_agents_keys_join_the_windows_keys_and_its_use_is_reported() {
    let distro = FakeAgent::new("distro", &[(key(2), "d")]);
    let mut r = with_agent_socket(serde_json::json!(["*"]), Some(distro.clone())).await;

    r.socket.write_all(&list_request()).await.unwrap();
    let (stream, _) = r.windows_request().await;
    r.daemon.send(&wire::data(
        stream,
        &frame(&identities_payload(&[(key(1), "w".to_owned())])),
    ));
    let reply = read_frame(&mut r.socket).await.unwrap();
    assert_eq!(keys_in(&reply), vec![key(1), key(2)]);

    // The distro key is signed by the distro agent: nothing more goes to the
    // daemon but the report of it.
    r.socket.write_all(&sign_request(&key(2))).await.unwrap();
    let reply = read_frame(&mut r.socket).await.unwrap();
    assert_eq!(signature_tag(&reply).as_deref(), Some(&b"distro"[..]));
    assert_eq!(distro.signed(), vec![key(2)]);
    let reports = r
        .daemon
        .until(10 * SECOND, |got| {
            got.frame_type == 6 && got.json()["agentUse"]["op"] == "sign_request"
        })
        .await
        .expect("no report of the distro sign");
    assert!(
        reports
            .iter()
            .filter(|got| got.frame_type == 2 && got.stream == stream)
            .count()
            == 0,
        "the sign went to the Windows agent too: {reports:?}"
    );
    let last = reports.last().unwrap().json();
    assert_eq!(last["agentUse"]["key"], fingerprint(&key(2)));
    r.finish().await;
}

#[tokio::test]
async fn a_distro_key_the_grants_policy_does_not_allow_is_not_listed_and_never_signed() {
    let distro = FakeAgent::new("distro", &[(key(2), "d")]);
    let allowed = fingerprint(&key(1));
    let mut r = with_agent_socket(serde_json::json!([allowed]), Some(distro.clone())).await;

    r.socket.write_all(&list_request()).await.unwrap();
    let (stream, _) = r.windows_request().await;
    r.daemon.send(&wire::data(
        stream,
        &frame(&identities_payload(&[(key(1), "w".to_owned())])),
    ));
    let reply = read_frame(&mut r.socket).await.unwrap();
    assert_eq!(keys_in(&reply), vec![key(1)]);

    r.socket.write_all(&sign_request(&key(2))).await.unwrap();
    assert_eq!(
        read_frame(&mut r.socket).await.as_deref(),
        Some(&FAILURE[..])
    );
    assert!(
        distro.signed().is_empty(),
        "the distro agent was asked to sign"
    );
    r.finish().await;
}

#[tokio::test]
async fn the_agent_socket_of_a_launch_has_the_mode_of_the_users_alone() {
    let r = with_agent_socket(serde_json::json!(["*"]), None).await;
    let path = launch_dir(&r.lab).join("ssh/agent.sock");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    r.finish().await;
}

#[tokio::test]
async fn a_distro_sign_still_open_when_the_box_ends_is_reported_before_the_end() {
    let distro = FakeAgent::new("distro", &[(key(2), "d")]);
    let mut r = with_agent_socket(serde_json::json!(["*"]), Some(distro.clone())).await;
    r.socket.write_all(&list_request()).await.unwrap();
    let (stream, _) = r.windows_request().await;
    r.daemon
        .send(&wire::data(stream, &frame(&identities_payload(&[]))));
    assert_eq!(
        keys_in(&read_frame(&mut r.socket).await.unwrap()),
        vec![key(2)]
    );

    distro.set(Behavior::Hang);
    r.socket.write_all(&sign_request(&key(2))).await.unwrap();
    let end = tokio::time::Instant::now() + 10 * SECOND;
    while distro.signed().is_empty() {
        assert!(
            tokio::time::Instant::now() < end,
            "the sign never reached the agent"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // The box ends with the sign still open.
    std::fs::write(&r.go_file, b"").unwrap();
    let frames = r.daemon.report("ended").await;
    let cancelled = frames.iter().any(|got| {
        got.frame_type == 6
            && got.json()["agentUse"]["op"] == "sign_request"
            && got.json()["agentUse"]["decision"] == "canceled"
            && got.json()["agentUse"]["key"] == fingerprint(&key(2))
    });
    assert!(cancelled, "{frames:?}");
    r.daemon.send(&wire::ack_ok());
    assert_eq!(finished(r.task, 20).await, 0);
}

#[tokio::test]
async fn a_channel_that_ends_while_the_agents_are_listed_starts_no_box() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("box-ran");
    let (lab, mut daemon) = Lab::channel(
        &format!("touch '{}'", marker.display()),
        ssh_grant(serde_json::json!(["*"])),
    );
    with_ssh(&lab);
    let task = running(&lab);
    daemon.handshake().await;
    daemon.report("started").await;
    // The list before the box: never answered, and the daemon ends the
    // channel meanwhile.
    daemon
        .until(10 * SECOND, |got| got.frame_type == 2)
        .await
        .expect("no list before the box");
    daemon.send(&wire::goaway("revoked"));
    assert_eq!(finished(task, 20).await, DAEMON_GONE_EXIT);
    assert!(!marker.exists(), "the box ran");
    assert!(lab.launch_dirs().is_empty());
}
