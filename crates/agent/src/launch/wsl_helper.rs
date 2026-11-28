//! The box-side helper of a contained launch in a WSL distro: it reads the
//! grant from the Windows client, checks that nothing it uses lies on a
//! Windows drive, builds the box with the launch steps of a Linux daemon,
//! runs it on the caller's terminal and reports its start and end.

use std::path::{Path, PathBuf};

use agentdesktop_core::model::WslLaunchGrant;

/// Reads the one line the Windows client prints: a grant, or
/// `{"error":{"status":..,"message":..}}` (answered as that message).
pub(crate) fn parse_grant_line(line: &str) -> Result<WslLaunchGrant, String> {
    let value: serde_json::Value = serde_json::from_str(line.trim())
        .map_err(|_| "the Windows agentdesktop client did not answer with a launch".to_owned())?;
    if let Some(error) = value.get("error") {
        return Err(error
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("the Windows agentdesktop daemon refused the launch")
            .to_owned());
    }
    let grant: WslLaunchGrant = serde_json::from_value(value)
        .map_err(|_| "the Windows agentdesktop client did not answer with a launch".to_owned())?;
    // The id names the launch directory: only the form the daemon generates.
    if !launch_id_ok(&grant.launch_id) {
        return Err(
            "the Windows agentdesktop client answered with a malformed launch id".to_owned(),
        );
    }
    Ok(grant)
}

/// A launch id as the daemon generates it: 16 lowercase hex digits.
fn launch_id_ok(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The mount point and filesystem type of each line of a mountinfo text.
/// Mount points are written with octal escapes for space, tab, newline and
/// backslash.
fn mounts(mountinfo: &str) -> Vec<(PathBuf, &str)> {
    mountinfo
        .lines()
        .filter_map(|line| {
            let (before, after) = line.split_once(" - ")?;
            let mount_point = before.split(' ').nth(4)?;
            let fs_type = after.split(' ').next()?;
            Some((PathBuf::from(unescape_mount_point(mount_point)), fs_type))
        })
        .collect()
}

fn unescape_mount_point(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let octal = bytes
            .get(index + 1..index + 4)
            .filter(|_| bytes[index] == b'\\')
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match octal {
            Some(byte) => {
                out.push(byte);
                index += 4;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether `path` lies on a Windows drive mount: the longest mount point in
/// `mountinfo` (the text of `/proc/self/mountinfo`) that is a prefix of
/// `path`, by path components, has filesystem type `9p`, `drvfs` or `virtiofs`.
pub(crate) fn on_windows_drive(mountinfo: &str, path: &Path) -> bool {
    mounts(mountinfo)
        .into_iter()
        .filter(|(mount_point, _)| path.starts_with(mount_point))
        // A later line for the same mount point is mounted over the earlier.
        .enumerate()
        .max_by_key(|(order, (mount_point, _))| (mount_point.components().count(), *order))
        .is_some_and(|(_, (_, fs_type))| matches!(fs_type, "9p" | "drvfs" | "virtiofs"))
}

/// `dirs` without the entries that lie on a Windows drive mount, in order.
pub(crate) fn drop_windows_path_dirs(mountinfo: &str, dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    dirs.into_iter()
        .filter(|dir| !on_windows_drive(mountinfo, dir))
        .collect()
}

/// What the helper reads from its surroundings; a test supplies its own.
#[cfg(target_os = "linux")]
pub(crate) struct HelperEnv {
    /// `WSL_DISTRO_NAME`; `None` outside WSL.
    pub distro: Option<String>,
    /// Whether this process is itself in a box.
    pub in_box: bool,
    pub cwd: PathBuf,
    pub home: PathBuf,
    /// The helper's state directory (`$XDG_STATE_HOME/agentdesktop`).
    pub state_dir: PathBuf,
    /// The text of `/proc/self/mountinfo`.
    pub mountinfo: String,
    pub path_dirs: Vec<PathBuf>,
    /// The managed executable the launcher names (`--executable`).
    pub launcher_executable: Option<PathBuf>,
    /// The launcher's own path (`--launcher`), so that a `PATH` search
    /// does not find the launcher again.
    pub launcher: Option<PathBuf>,
    /// The effective uid. A launch as root is refused: in NAT mode a
    /// connection from Windows has a socket of uid 0.
    pub euid: u32,
    /// `SSH_AUTH_SOCK` of the shell that started the launch: the distro's ssh
    /// agent, whose keys the box may use under the grant's key policy.
    pub ssh_auth_sock: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
impl HelperEnv {
    pub(crate) fn from_process() -> Result<Self, String> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or("HOME is not set")?;
        let state_base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(".local/state"));
        Ok(Self {
            distro: std::env::var("WSL_DISTRO_NAME")
                .ok()
                .filter(|name| !name.is_empty()),
            // Each program's box carries one of these.
            in_box: [
                "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST",
                "OPENCODE_CONFIG_CONTENT",
                "COPILOT_PROVIDER_HEADERS",
            ]
            .iter()
            .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty())),
            cwd: std::env::current_dir()
                .map_err(|error| format!("read the current directory: {error}"))?,
            state_dir: state_base.join("agentdesktop"),
            // Without the mount table a Windows drive cannot be told apart.
            mountinfo: std::fs::read_to_string("/proc/self/mountinfo")
                .ok()
                .filter(|text| !text.trim().is_empty())
                .ok_or("cannot read /proc/self/mountinfo")?,
            path_dirs: std::env::var_os("PATH")
                .map(|path| std::env::split_paths(&path).collect())
                .unwrap_or_default(),
            home,
            launcher_executable: None,
            launcher: None,
            // SAFETY: geteuid has no preconditions.
            euid: unsafe { libc::geteuid() },
            ssh_auth_sock: std::env::var_os("SSH_AUTH_SOCK")
                .filter(|socket| !socket.is_empty())
                .map(PathBuf::from),
        })
    }
}

/// How long the helper waits for the daemon's `HELLO` before it gives up
/// without building a box.
#[cfg(target_os = "linux")]
pub(crate) const DAEMON_HELLO_WAIT: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_secs(10)
} else {
    std::time::Duration::from_secs(5)
};

/// The longest changed path an end report carries, in bytes.
#[cfg(target_os = "linux")]
const REPORTED_PATH_BYTES: usize = 1024;

/// The `REPORT` of the end of a launch, cut to one frame: as many of the
/// changed paths (each cut to 1024 bytes) as fit, and `driftPathsTotal`.
#[cfg(target_os = "linux")]
pub(crate) fn ended_report(exit_code: Option<i32>, drift: &[String]) -> serde_json::Value {
    let report = |paths: &[&str]| {
        serde_json::json!({"ended": {
            "exitCode": exit_code,
            "integrityDrift": !drift.is_empty(),
            "driftPaths": paths,
            "driftPathsTotal": drift.len(),
        }})
    };
    let mut size = report(&[]).to_string().len();
    let mut kept: Vec<&str> = Vec::new();
    for path in drift {
        let mut end = path.len().min(REPORTED_PATH_BYTES);
        while !path.is_char_boundary(end) {
            end -= 1;
        }
        let path = &path[..end];
        // Its JSON form, and the comma before it.
        let added = serde_json::Value::from(path).to_string().len() + usize::from(!kept.is_empty());
        if size + added > crate::channel::MAX_PAYLOAD {
            break;
        }
        size += added;
        kept.push(path);
    }
    report(&kept)
}

/// What the helper prints when the client ends without a grant: the client's
/// exit status tells an old client (its argument parser rejects `--channel`
/// and it exits 2) from one that failed.
#[cfg(target_os = "linux")]
pub(crate) fn no_grant_message(client_exit: Option<i32>) -> String {
    match client_exit {
        Some(2) => {
            "the Windows agentdesktop is older than this helper; update agentdesktop on Windows"
                .to_owned()
        }
        _ => "the Windows agentdesktop client did not answer with a launch".to_owned(),
    }
}

/// The one line the helper prints on stderr when the channel ended the
/// launch instead of the box.
#[cfg(target_os = "linux")]
pub(crate) fn channel_end_line(ending: &crate::channel::Ending) -> String {
    use crate::channel::{Ending, GoawayReason};
    match ending {
        Ending::GoAway(GoawayReason::Revoked) => "the launch's session was revoked on Windows",
        Ending::GoAway(GoawayReason::Protocol) | Ending::Protocol(_) => {
            "the channel to the Windows agentdesktop daemon failed"
        }
        Ending::GoAway(GoawayReason::Ended | GoawayReason::Stopping)
        | Ending::Eof
        | Ending::Io(_)
        | Ending::Closed => "the Windows agentdesktop daemon ended the launch",
    }
    .to_owned()
}

/// What the forwarder in the helper needs to serve a launch's box over the
/// channel.
#[cfg(target_os = "linux")]
pub(crate) struct ChannelForwarderSpec {
    /// The uid whose connections are forwarded: the helper's own.
    pub uid: u32,
    /// The uid owning the socket whose local address is the first argument
    /// and whose remote address is the second (the accepted socket's own),
    /// `None` when no row names that connection. In the helper it reads
    /// `/proc/net/tcp` and `/proc/net/tcp6`; a test supplies a table.
    #[allow(clippy::type_complexity)]
    pub peer_uid: std::sync::Arc<
        dyn Fn(std::net::SocketAddr, std::net::SocketAddr) -> Option<u32> + Send + Sync,
    >,
    /// The channel to the daemon.
    pub mux: std::sync::Arc<crate::channel::Mux>,
}

/// Serves the box's connections on `listener` over the channel: each one
/// opens a `relay` stream, bytes pass both ways with half-close, no preface.
/// A peer of another uid, or without a row, is closed; at most
/// [`FORWARDER_MAX_CONNECTIONS`] are held. Runs until it is dropped.
#[cfg(target_os = "linux")]
pub(crate) async fn forward_channel(listener: tokio::net::TcpListener, spec: ChannelForwarderSpec) {
    use std::sync::Arc;

    let spec = Arc::new(spec);
    let room = Arc::new(tokio::sync::Semaphore::new(FORWARDER_MAX_CONNECTIONS));
    // Dropping the forwarder ends its connections.
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let Ok(slot) = room.clone().try_acquire_owned() else {
                    continue;
                };
                let spec = spec.clone();
                connections.spawn(async move {
                    let _slot = slot;
                    forward_over_channel(stream, peer, &spec).await;
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

/// One box connection: the peer check, a `relay` stream, then bytes both
/// ways until both directions are closed or the stream is reset.
#[cfg(target_os = "linux")]
async fn forward_over_channel(
    mut stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    spec: &ChannelForwarderSpec,
) {
    // Only the helper's uid: the box runs as it. A connection from Windows
    // (no row in mirrored mode, uid 0 through the NAT relay) or of another
    // user of the distro must not reach the launch's relay.
    let Ok(local) = stream.local_addr() else {
        return;
    };
    let lookup = spec.peer_uid.clone();
    let owner = tokio::task::spawn_blocking(move || lookup(peer, local))
        .await
        .ok()
        .flatten();
    if owner != Some(spec.uid) {
        return;
    }
    let Ok(mut channel) = spec.mux.open(crate::channel::StreamKind::Relay) else {
        return;
    };
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut channel).await;
}

/// The most connections the forwarder holds: 128 tunnels plus model and git
/// connections. Further ones are closed.
#[cfg(target_os = "linux")]
pub(crate) const FORWARDER_MAX_CONNECTIONS: usize = 160;

/// Aborts a task when dropped.
#[cfg(target_os = "linux")]
struct AbortOnDrop(tokio::task::JoinHandle<()>);

#[cfg(target_os = "linux")]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Exit code when the Windows daemon or its client went away during the
/// launch.
#[cfg(target_os = "linux")]
pub(crate) const DAEMON_GONE_EXIT: i32 = 3;

/// Exit code when a signal ended the helper before a launch existed.
#[cfg(target_os = "linux")]
const STOPPED_EXIT: i32 = 130;

/// The client's answer, or `None` when `stop` completes first. A client
/// whose reader ended without an answer counts as one that did not answer
/// with a launch.
#[cfg(target_os = "linux")]
async fn grant_or_stop<S: Future<Output = ()>>(
    grant: tokio::sync::oneshot::Receiver<Result<WslLaunchGrant, String>>,
    stop: S,
) -> Option<Result<WslLaunchGrant, String>> {
    tokio::select! {
        grant = grant => Some(grant.unwrap_or_else(|_| {
            Err("the Windows agentdesktop client did not answer with a launch".to_owned())
        })),
        () = stop => None,
    }
}

/// How long the Windows client gets to pass on the last report and exit.
#[cfg(target_os = "linux")]
const CLIENT_EXIT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long the box gets to end after SIGTERM before it is killed.
#[cfg(target_os = "linux")]
const BOX_STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Waits for the Windows client to exit, at most `limit`; then ends it. The
/// user's command returns whether or not the client does. Returns the
/// client's exit code when it exited on its own.
#[cfg(target_os = "linux")]
async fn finish_client(
    client: &mut tokio::process::Child,
    limit: std::time::Duration,
) -> Option<i32> {
    match tokio::time::timeout(limit, client.wait()).await {
        Ok(status) => status.ok().and_then(|status| status.code()),
        Err(_) => {
            let _ = client.kill().await;
            None
        }
    }
}

#[cfg(target_os = "linux")]
const WINDOWS_DRIVE_REFUSAL: &str =
    "workspace on a Windows drive is not supported for WSL launches; use a directory in the distro";

/// Removes the launch directories earlier helpers left behind: one whose
/// helper is gone, and one without a pid file that is older than a minute (a
/// helper that died before it wrote one). A live helper's directory is not
/// touched. Runs under an exclusive lock so two starting helpers do not
/// clean up at once.
#[cfg(target_os = "linux")]
fn sweep_dead(launches: &Path) {
    use std::os::fd::AsRawFd;
    let Ok(lock) = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(launches.join(".lock"))
    else {
        return;
    };
    // SAFETY: flock on an open descriptor; released when `lock` is dropped.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(launches) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let owner = std::fs::read_to_string(dir.join("pid"))
            .ok()
            .and_then(|text| {
                let (pid, start) = text.trim().split_once(' ')?;
                Some((pid.parse::<u32>().ok()?, start.parse::<u64>().ok()?))
            });
        let stale = match owner {
            Some((pid, start)) => !super::host::process_alive(pid, start),
            None => entry
                .metadata()
                .and_then(|metadata| metadata.modified())
                .ok()
                .and_then(|modified| modified.elapsed().ok())
                .is_some_and(|age| age > std::time::Duration::from_secs(60)),
        };
        if stale {
            super::remove_denied_stubs(&dir);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// The box side of a launch in a WSL distro, on the caller's terminal. The
/// Windows daemon holds the session, the relay and the credential; this
/// process asks it for the launch through the Windows client, builds the box
/// with the launch steps a Linux daemon uses, runs it and reports the end.
/// Returns the process exit code.
#[cfg(target_os = "linux")]
pub(crate) async fn run(
    env: HelperEnv,
    windows_client: &Path,
    windows_socket: Option<&str>,
    program: &str,
    args: Vec<String>,
) -> i32 {
    match run_launch(env, windows_client, windows_socket, program, args).await {
        Ok(code) => code,
        Err(message) => {
            eprintln!("agentdesktop: {message}");
            1
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_launch(
    env: HelperEnv,
    windows_client: &Path,
    windows_socket: Option<&str>,
    program: &str,
    args: Vec<String>,
) -> Result<i32, String> {
    use std::os::unix::process::CommandExt;

    let Some(distro) = env.distro.clone() else {
        return Err("wsl-run starts launches from inside a WSL distro only".to_owned());
    };
    if env.in_box {
        return Err("refusing to start a launch from inside an agentdesktop box".to_owned());
    }
    // In NAT mode a connection from Windows reaches the forwarder as a
    // socket of uid 0: a helper running as root would let it through.
    if env.euid == 0 {
        return Err("run the launcher as your distro user, not as root".to_owned());
    }
    // The launcher's name for Claude Code is the command's, as for `run`.
    let program = if program == "claude" {
        "claude-code"
    } else {
        program
    };
    let profile = super::profile::program_profile(program).ok_or_else(super::unknown_program)?;
    if on_windows_drive(&env.mountinfo, &env.cwd) {
        return Err(WINDOWS_DRIVE_REFUSAL.to_owned());
    }
    // The program's settings and the launch state live under the home.
    if on_windows_drive(&env.mountinfo, &env.home) {
        return Err(
            "home directory on a Windows drive is not supported for WSL launches".to_owned(),
        );
    }
    // Before anything is started: a signal from here on ends the launch in
    // order instead of ending this process.
    let signal =
        |kind| tokio::signal::unix::signal(kind).map_err(|error| format!("watch signals: {error}"));
    let mut signals = [
        signal(tokio::signal::unix::SignalKind::interrupt())?,
        signal(tokio::signal::unix::SignalKind::terminate())?,
        signal(tokio::signal::unix::SignalKind::hangup())?,
        signal(tokio::signal::unix::SignalKind::quit())?,
    ];
    let launches = env.state_dir.join("wsl-launches");
    crate::secure_fs::ensure_private_dir(&launches)
        .map_err(|error| format!("prepare {}: {error:#}", launches.display()))?;
    sweep_dead(&launches);

    // The forwarder's port is bound before the launch is asked for: the
    // daemon names it to the box as its relay.
    let forwarder = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|error| format!("bind the relay forwarder: {error}"))?;
    let forwarder_address = forwarder
        .local_addr()
        .map_err(|error| format!("bind the relay forwarder: {error}"))?;
    let box_port = forwarder_address.port().to_string();

    // The Windows client: in a process group of its own, so the terminal's
    // signals stay with this process and the box.
    let mut command = tokio::process::Command::new(windows_client);
    if let Some(socket) = windows_socket {
        command.arg("--socket").arg(socket);
    }
    let mut client = command
        .args([
            "wsl-launch",
            "--distro",
            &distro,
            "--program",
            profile.program,
            "--box-port",
            &box_port,
            "--channel",
            CHANNEL_VERSION,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|error| format!("start {}: {error}", windows_client.display()))?;
    let to_client = client.stdin.take().ok_or("the client has no input")?;
    // The reader that reads the grant line is the channel's: bytes it holds
    // after the line are the daemon's first frames. It reads in a task of
    // its own, which hands it back: the wait for the grant can be as long as
    // a sign-in on Windows, and a signal ends it.
    let mut from_client =
        tokio::io::BufReader::new(client.stdout.take().ok_or("the client has no output")?);
    let (grant_tx, grant_rx) = tokio::sync::oneshot::channel();
    let reading = tokio::spawn(async move {
        let mut line = String::new();
        match read_grant_line(&mut from_client, &mut line).await {
            // No line at all: the sender goes unused, and the client's exit
            // status tells why.
            Ok(0) => {}
            Ok(_) => {
                let _ = grant_tx.send(parse_grant_line(&line));
            }
            Err(error) => {
                let _ = grant_tx.send(Err(format!(
                    "read from the Windows agentdesktop client: {error}"
                )));
            }
        }
        (from_client, line.is_empty())
    });
    let Some(grant) = grant_or_stop(grant_rx, any_signal(&mut signals)).await else {
        // Stopped before there was a launch: the client goes, and with it
        // whatever the daemon had begun for it.
        reading.abort();
        let _ = client.kill().await;
        return Ok(STOPPED_EXIT);
    };
    let (from_client, no_line) = reading
        .await
        .map_err(|error| format!("read from the Windows agentdesktop client: {error}"))?;
    if no_line {
        drop(to_client);
        let code = finish_client(&mut client, CLIENT_EXIT_WAIT).await;
        return Err(no_grant_message(code));
    }
    let grant = match grant {
        Ok(grant) if grant.channel == Some(1) => grant,
        other => {
            // A grant without the channel comes from a client that does not
            // speak it.
            let message = other.map_or_else(|message| message, |_| no_grant_message(Some(2)));
            drop(to_client);
            finish_client(&mut client, CLIENT_EXIT_WAIT).await;
            return Err(message);
        }
    };

    let launch_id = grant.launch_id.clone();
    let mux = std::sync::Arc::new(crate::channel::Mux::start(
        tokio::io::join(from_client, to_client),
        crate::channel::Role::Helper,
        &launch_id,
    ));
    // The box is built only once the daemon has answered on the channel.
    let ready = tokio::select! {
        ready = tokio::time::timeout(DAEMON_HELLO_WAIT, mux.ready()) => ready,
        () = any_signal(&mut signals) => {
            mux.close();
            let _ = client.kill().await;
            return Ok(STOPPED_EXIT);
        }
    };
    if !matches!(ready, Ok(Ok(()))) {
        mux.close();
        finish_client(&mut client, CLIENT_EXIT_WAIT).await;
        return Err("no channel to the Windows agentdesktop daemon".to_owned());
    }

    // The box's connections reach the relay through the forwarder and the
    // channel, under every policy. It ends with this function.
    let _forwarding = AbortOnDrop(tokio::spawn(forward_channel(
        forwarder,
        ChannelForwarderSpec {
            // SAFETY: geteuid has no preconditions.
            uid: unsafe { libc::geteuid() },
            peer_uid: std::sync::Arc::new(|peer, local| {
                let read = |path| std::fs::read_to_string(path).unwrap_or_default();
                crate::llm_proxy::tcp_peer_uid(
                    &read("/proc/net/tcp"),
                    &read("/proc/net/tcp6"),
                    peer,
                    local,
                )
            }),
            mux: mux.clone(),
        },
    )));

    let launch_dir = launches.join(&launch_id);
    // The user's known_hosts entries of the ssh hosts, read with the
    // distro's ssh-keygen before the box is prepared.
    let user_known_hosts = if grant.ssh_hosts.is_empty() {
        super::wsl_ssh::Prefetched::default()
    } else {
        let dirs = drop_windows_path_dirs(&env.mountinfo, env.path_dirs.clone());
        match super::wsl_ssh::find_program(&dirs, "ssh-keygen", &is_executable_file) {
            Some(program) => {
                let runner = super::wsl_ssh::KeygenRunner::new(program);
                // A signal or the end of the channel ends the wait, and the
                // launch, before any box exists.
                tokio::select! {
                    found = runner.lookup_all(&grant.ssh_hosts) => found,
                    () = any_signal(&mut signals) => {
                        mux.close();
                        let _ = client.kill().await;
                        return Ok(STOPPED_EXIT);
                    }
                    ending = mux.closed() => {
                        finish_client(&mut client, CLIENT_EXIT_WAIT).await;
                        eprintln!("agentdesktop: {}", channel_end_line(&ending));
                        return Ok(DAEMON_GONE_EXIT);
                    }
                }
            }
            None => super::wsl_ssh::Prefetched::default(),
        }
    };
    let prepared = prepare_box(
        &env,
        &grant,
        profile,
        args,
        &launch_dir,
        forwarder_address,
        &mux,
        &user_known_hosts,
    );
    let PreparedBox {
        executor,
        request_path,
        integrity_check,
        posture,
        cwd,
        program_executable,
        ssh,
    } = match prepared {
        Ok(prepared) => prepared,
        Err(message) => {
            super::remove_denied_stubs(&launch_dir);
            let _ = std::fs::remove_dir_all(&launch_dir);
            end_launch(
                &mux,
                &mut client,
                serde_json::json!({"ended": {"integrityDrift": false, "message": message}}),
                0,
            )
            .await;
            return Err(message);
        }
    };
    // Not waited for: the box starts whatever the daemon answers. Its answer
    // comes before the one to `ended`, which is waited for.
    let answers_owed = usize::from(
        mux.report(serde_json::json!({"started": {
            "cwd": cwd,
            "executable": program_executable,
            "managedSettingsSource": posture.source,
            "managedHooksLocked": posture.hooks_locked,
            "managedMcpLocked": posture.mcp_locked,
        }}))
        .is_ok(),
    );
    // What git over ssh will find is known before the box takes the
    // terminal: a notice is written now, and later ones go to the daemon.
    // A signal or the end of the channel meanwhile ends the launch before
    // its box starts. The list itself ends early when the channel does, so
    // the channel is looked at once more after it.
    if let Some(ssh) = &ssh {
        enum Before {
            Stopped,
            ChannelEnded(crate::channel::Ending),
        }
        let before = tokio::select! {
            () = ssh.probe() => None,
            () = any_signal(&mut signals) => Some(Before::Stopped),
            ending = mux.closed() => Some(Before::ChannelEnded(ending)),
        };
        let before = match before {
            None if mux.is_ended() => Some(Before::ChannelEnded(mux.closed().await)),
            other => other,
        };
        if let Some(before) = before {
            super::remove_denied_stubs(&launch_dir);
            let _ = std::fs::remove_dir_all(&launch_dir);
            return Ok(match before {
                Before::Stopped => {
                    end_launch(
                        &mux,
                        &mut client,
                        ended_report(Some(STOPPED_EXIT), &[]),
                        answers_owed,
                    )
                    .await;
                    STOPPED_EXIT
                }
                Before::ChannelEnded(ending) => {
                    finish_client(&mut client, CLIENT_EXIT_WAIT).await;
                    eprintln!("agentdesktop: {}", channel_end_line(&ending));
                    DAEMON_GONE_EXIT
                }
            });
        }
    }

    // The box, on this terminal. It dies with this process.
    let terminal = super::console::save_terminal();
    let mut spawn = std::process::Command::new(&executor);
    spawn
        .arg("--log-file")
        .arg(launch_dir.join("wxc-exec.log"))
        .arg(&request_path);
    // SAFETY: prctl is async-signal-safe and touches only this child.
    unsafe {
        spawn.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = match spawn.spawn() {
        Ok(child) => child,
        Err(error) => {
            let message = format!("start {}: {error}", executor.display());
            super::remove_denied_stubs(&launch_dir);
            let _ = std::fs::remove_dir_all(&launch_dir);
            end_launch(
                &mux,
                &mut client,
                serde_json::json!({"ended": {"integrityDrift": false, "message": message}}),
                answers_owed,
            )
            .await;
            return Err(message);
        }
    };
    let box_pid = child.id();
    // A resize of the terminal reaches the program: the watcher reads the
    // size of this terminal and signals the box's processes.
    {
        use std::io::IsTerminal;
        use std::os::fd::AsFd;
        let stdout = std::io::stdout();
        if stdout.is_terminal()
            && let Ok(duplicate) = stdout.as_fd().try_clone_to_owned()
        {
            super::console::watch_resize(std::fs::File::from(duplicate), box_pid);
        }
    }
    let (exit_tx, mut exit_rx) = tokio::sync::mpsc::unbounded_channel::<Option<i32>>();
    std::thread::spawn(move || {
        let _ = exit_tx.send(child.wait().ok().and_then(|status| status.code()));
    });
    let mut integrity_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + std::time::Duration::from_secs(60),
        std::time::Duration::from_secs(60),
    );
    let mut drift = std::collections::BTreeSet::new();
    // How the channel ended, when it ended before the box: the daemon no
    // longer holds the launch, and the box is killed at once.
    let mut channel_ended: Option<crate::channel::Ending> = None;
    let mut closed = std::pin::pin!(mux.closed());
    // A signal asks the box to end and kills it after the grace period.
    let mut kill_at: Option<tokio::time::Instant> = None;
    let exit_code = loop {
        let grace_over = async {
            match kill_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let asked = tokio::select! {
            code = exit_rx.recv() => break code.flatten(),
            () = any_signal(&mut signals) => true,
            ending = &mut closed, if channel_ended.is_none() => {
                channel_ended = Some(ending);
                super::console::signal_tree(box_pid, libc::SIGKILL);
                false
            }
            () = grace_over => {
                super::console::signal_tree(box_pid, libc::SIGKILL);
                kill_at = None;
                false
            }
            _ = integrity_tick.tick() => {
                drift.extend(integrity_check.verify_and_list(&launch_id).await);
                false
            }
        };
        if asked && kill_at.is_none() {
            super::console::signal_tree(box_pid, libc::SIGTERM);
            kill_at = Some(tokio::time::Instant::now() + BOX_STOP_GRACE);
        }
    };
    drift.extend(integrity_check.verify_and_list(&launch_id).await);
    super::remove_denied_stubs(&launch_dir);
    let _ = std::fs::remove_dir_all(&launch_dir);
    super::console::restore_terminal(terminal);
    if let Some(ending) = channel_ended {
        mux.close();
        finish_client(&mut client, CLIENT_EXIT_WAIT).await;
        eprintln!("agentdesktop: {}", channel_end_line(&ending));
        return Ok(DAEMON_GONE_EXIT);
    }
    let drift: Vec<String> = drift
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    // What the box's agent still had open is reported before the end, and
    // the count of reports that could not be sent goes with it.
    let mut report = ended_report(exit_code, &drift);
    if let Some(ssh) = ssh {
        let unsent = ssh.finish().await;
        if unsent > 0 {
            report["ended"]["agentUseNotSent"] = serde_json::json!(unsent);
        }
    }
    end_launch(&mux, &mut client, report, answers_owed).await;
    Ok(exit_code.unwrap_or(1))
}

/// Resolves on the first of the signals that end a launch in order.
#[cfg(target_os = "linux")]
async fn any_signal(signals: &mut [tokio::signal::unix::Signal; 4]) {
    let [interrupt, terminate, hangup, quit] = signals;
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
        _ = hangup.recv() => {}
        _ = quit.recv() => {}
    }
}

/// The channel version the helper speaks, as passed to the client.
#[cfg(target_os = "linux")]
const CHANNEL_VERSION: &str = "1";

/// How long the helper waits for the daemon's answer to `ended`.
#[cfg(target_os = "linux")]
const ENDED_ACK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The longest first line the helper reads from the client; a grant is far
/// shorter.
#[cfg(target_os = "linux")]
const GRANT_LINE_LIMIT: u64 = 64 * 1024;

/// Reads the client's first line, at most [`GRANT_LINE_LIMIT`] bytes; what
/// follows it stays in the reader, for the channel.
#[cfg(target_os = "linux")]
async fn read_grant_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut String,
) -> std::io::Result<usize> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    reader.take(GRANT_LINE_LIMIT).read_line(line).await
}

/// Reports the end, waits for the daemon's answer to it (at most
/// [`ENDED_ACK_WAIT`]), closes the channel, which closes the client's stdin,
/// and lets the client exit. The daemon answers reports in order, so the
/// answers it owes for `answers_owed` earlier reports come first.
#[cfg(target_os = "linux")]
async fn end_launch(
    mux: &crate::channel::Mux,
    client: &mut tokio::process::Child,
    report: serde_json::Value,
    answers_owed: usize,
) {
    // The report waits for room in the queue, then for the answers, within
    // one limit.
    let ended = async {
        if mux.report_when_room(report).await.is_err() {
            return;
        }
        for _ in 0..=answers_owed {
            if mux.next_ack().await.is_none() {
                return;
            }
        }
    };
    let _ = tokio::time::timeout(ENDED_ACK_WAIT, ended).await;
    mux.close();
    finish_client(client, CLIENT_EXIT_WAIT).await;
}

/// The program a launch runs. The policy's path comes first, then the one
/// the launcher names; both are held to the managed-executable rules. `PATH`
/// is searched only when neither is given and the policy does not wrap the
/// program, and then without the launcher itself.
#[cfg(target_os = "linux")]
fn resolve_executable(
    env: &HelperEnv,
    grant: &WslLaunchGrant,
    profile: &'static super::profile::ProgramProfile,
    fs: &dyn super::ProgramFs,
) -> Result<PathBuf, String> {
    let managed = grant
        .linux_executable
        .as_deref()
        .map(Path::new)
        .or(env.launcher_executable.as_deref());
    match managed {
        Some(configured) => {
            let resolved =
                super::wrap::resolve_managed_program_posix(profile, configured, &env.home, fs);
            if grant.linux_executable.is_some() {
                return resolved;
            }
            // The path is the launcher's: name it, not the policy field.
            let field = format!(
                "containment.programs.{}.linuxExecutable",
                profile.containment_field
            );
            resolved.map_err(|message| message.replace(&field, "the launcher's --executable"))
        }
        None if grant.managed_only => Err(format!(
            "the policy allows only the managed {program}: start it through its packaged launcher, or set containment.programs.{field}.linuxExecutable",
            program = profile.program,
            field = profile.containment_field,
        )),
        None => {
            let name = profile.exe_name.trim_end_matches(".exe");
            let launcher = env
                .launcher
                .as_deref()
                .and_then(|path| fs.canonicalize(path).ok());
            let mut dirs = drop_windows_path_dirs(&env.mountinfo, env.path_dirs.clone());
            if let Some(launcher) = launcher {
                dirs.retain(|dir| {
                    fs.canonicalize(&dir.join(name)).ok().as_ref() != Some(&launcher)
                });
            }
            super::resolve_program_styled(
                profile,
                &env.home,
                &dirs,
                fs,
                super::plan::PathStyle::Posix,
            )
        }
    }
}

/// What [`prepare_box`] leaves for the run.
#[cfg(target_os = "linux")]
struct PreparedBox {
    executor: PathBuf,
    request_path: PathBuf,
    integrity_check: super::IntegrityCheck,
    posture: crate::provider::claude_code::managed::ManagedSettingsPosture,
    /// The workspace.
    cwd: PathBuf,
    /// The program the box runs, as resolved: reported to the daemon, whose
    /// violation scan watches it.
    program_executable: PathBuf,
    /// The box's ssh agent, with git over ssh; it ends when dropped.
    ssh: Option<DistroSsh>,
}

/// The box's ssh agent socket of a launch and the channel it reports on.
#[cfg(target_os = "linux")]
struct DistroSsh {
    task: Option<tokio::task::JoinHandle<()>>,
    channel: std::sync::Arc<super::ssh::merged::HelperChannel>,
    context: std::sync::Arc<super::ssh::merged::BoxAgentContext>,
}

/// How long the list before the box starts may take in all.
#[cfg(target_os = "linux")]
const SSH_PROBE_WAIT: std::time::Duration = std::time::Duration::from_secs(6);

/// How long the agent socket gets to end its connections when the launch
/// ends, and the counted list reports to go out.
#[cfg(target_os = "linux")]
const SSH_AGENT_STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

#[cfg(target_os = "linux")]
impl DistroSsh {
    /// Lists both agents once, as the box's first list would, before the
    /// box starts: a notice (no allowed key, too many keys) is written to
    /// the terminal now. From then on notices go to the daemon.
    async fn probe(&self) {
        use super::ssh::AgentUpstream;
        let merged = super::ssh::merged::MergedUpstream::new(
            self.context.windows.connect(),
            self.context.distro.clone(),
            self.context.policy.clone(),
            self.context.reporter.clone(),
        );
        let list = [0, 0, 0, 1, super::ssh::SSH_AGENTC_REQUEST_IDENTITIES];
        let _ = tokio::time::timeout(SSH_PROBE_WAIT, merged.round_trip(&list)).await;
        self.channel.quiet();
    }

    /// Stops the socket and its connections (a request still open is
    /// reported as canceled) and sends the reports still counted. Returns
    /// how many reports were not sent.
    async fn finish(mut self) -> u64 {
        self.channel.stop();
        if let Some(mut task) = self.task.take()
            && tokio::time::timeout(SSH_AGENT_STOP_WAIT, &mut task)
                .await
                .is_err()
        {
            task.abort();
        }
        let _ = tokio::time::timeout(SSH_AGENT_STOP_WAIT, self.channel.flush_lists()).await;
        self.channel.count_unflushed();
        self.channel.unsent()
    }
}

#[cfg(target_os = "linux")]
impl Drop for DistroSsh {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Builds the launch in the distro: the steps a Linux daemon runs for a
/// launch, in its order. With ssh hosts in the grant, git over ssh is set up
/// too (see [`start_distro_ssh`]), unless a check says it cannot work; then
/// one line says why and the launch runs without it.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn prepare_box(
    env: &HelperEnv,
    grant: &WslLaunchGrant,
    profile: &'static super::profile::ProgramProfile,
    args: Vec<String>,
    launch_dir: &Path,
    relay: std::net::SocketAddr,
    mux: &std::sync::Arc<crate::channel::Mux>,
    user_known_hosts: &super::wsl_ssh::Prefetched,
) -> Result<PreparedBox, String> {
    use super::engine::Engine;
    use super::plan::PathStyle;
    use super::{LaunchHost, host::HostEnvironment};

    let own_exe =
        std::env::current_exe().map_err(|error| format!("find this executable: {error}"))?;
    let host = HostEnvironment::new(env.home.clone(), env.state_dir.clone(), &own_exe);
    let cwd = super::validate_cwd(&env.cwd, &host.cwd_context(), host.cwd_fs())?;
    if on_windows_drive(&env.mountinfo, &cwd) {
        return Err(WINDOWS_DRIVE_REFUSAL.to_owned());
    }
    super::check_denied_args(profile, &args)?;
    let args = super::check_args_for(PathStyle::Posix, &args)?;
    let executable = resolve_executable(env, grant, profile, host.program_fs())?;
    if on_windows_drive(&env.mountinfo, &executable) {
        return Err(format!(
            "{} is on a Windows drive; a WSL launch runs a program installed in the distro",
            executable.display()
        ));
    }
    if profile.program == "copilot" {
        super::probe_copilot_pkg_cache_for(
            &super::harness_path(&env.home, super::profile::COPILOT_PKG_CACHE),
            None,
            super::COPILOT_PKG_LINUX,
        )?;
    }
    let executor = PathBuf::from(&grant.executor);
    super::host::bubblewrap_ready(&executor)?;
    // The relay as the box's proxy: the forwarder, which carries the box's
    // connections over the channel.
    let engine = super::engine::mxc::MxcEngine;
    let box_relay = engine.box_relay(PathStyle::Posix, relay);
    let prepare = |error: anyhow::Error| format!("prepare launch: {error:#}");

    super::prepare_program_home(profile, &env.home).map_err(prepare)?;
    super::create_launch_dir(launch_dir).map_err(prepare)?;
    // First file: the sweep of a later helper tells a live launch by it.
    let own_pid = std::process::id();
    std::fs::write(
        launch_dir.join("pid"),
        format!(
            "{own_pid} {}",
            super::console::process_start_ticks(own_pid).unwrap_or_default()
        ),
    )
    .map_err(|error| format!("prepare launch: {error}"))?;
    let exists = |path: &Path| host.exists(path);
    let is_dir = |path: &Path| host.is_dir(path);
    let plan = |ssh_enabled: bool| {
        super::plan_program(
            &super::LaunchInput {
                style: PathStyle::Posix,
                host_proxy: Some(relay),
                launch_id: grant.launch_id.clone(),
                executable: executable.clone(),
                client_exe_dir: host.client_exe_dir(),
                cwd: cwd.clone(),
                args: args.clone(),
                home: env.home.clone(),
                state_dir: env.state_dir.clone(),
                launch_dir: launch_dir.to_owned(),
                git_dir: None,
                program_files_claude: None,
                egress: grant.egress,
                relay_base_url: crate::llm_proxy::sessions::sandbox_base_url(box_relay),
                pairing: grant.pairing.clone(),
                base_env: host.base_env(),
                ssh_enabled,
                console: super::plan::ConsolePlan::Attach {
                    client_pid: own_pid,
                },
                exists: &exists,
                is_dir: &is_dir,
            },
            profile,
            grant.model.as_deref(),
        )
    };
    // Git over ssh: the grant names the hosts, and the box's ssh must find
    // ssh in the distro and this binary as its connector inside a read-only
    // grant of the box.
    let mut ssh_setup = None;
    let mut launch_plan = plan(!grant.ssh_hosts.is_empty());
    if !grant.ssh_hosts.is_empty() {
        let checked = ssh_setup_checked(
            env,
            grant,
            &launch_plan.readonly,
            &own_exe,
            launch_dir,
            relay,
        );
        match checked {
            Ok(config) => ssh_setup = Some(config),
            Err(line) => {
                eprintln!("agentdesktop: {line}");
                launch_plan = plan(false);
            }
        }
    }
    let ssh_hosts: &[String] = if ssh_setup.is_some() {
        &grant.ssh_hosts
    } else {
        &[]
    };
    // Without the ssh setup, the gitconfig sends ssh remotes of allowed
    // hosts to the relay's refusal.
    super::generate_gitconfig(
        launch_dir,
        &grant.pairing,
        box_relay,
        &grant.git_allow,
        &host.git_identity(),
        ssh_hosts,
    )
    .map_err(prepare)?;
    // No granted path may lead to a Windows drive, a link to one included.
    for granted in launch_plan.readwrite.iter().chain(&launch_plan.readonly) {
        let real = std::fs::canonicalize(granted).unwrap_or_else(|_| granted.clone());
        if on_windows_drive(&env.mountinfo, &real) {
            return Err(format!(
                "{} is on a Windows drive; a WSL launch uses directories in the distro only",
                granted.display()
            ));
        }
    }
    let ssh_agent = match ssh_setup {
        Some(ssh_config) => Some(
            start_distro_ssh(env, grant, launch_dir, &ssh_config, mux, user_known_hosts)
                .map_err(prepare)?,
        ),
        None => None,
    };
    super::prepare_posix_placeholders(launch_dir, &mut launch_plan, &cwd, &host)
        .map_err(|error| format!("prepare launch: {error}"))?;
    let request = engine
        .request(&launch_plan, &grant.launch_id)
        .map_err(|error| format!("encode launch request: {error:#}"))?;
    let request_path = super::write_request(launch_dir, &request).map_err(prepare)?;
    super::write_box_env(&launch_plan).map_err(prepare)?;
    let roots = super::integrity::integrity_paths_for(profile, &env.home, &cwd);
    let fs = host.integrity_fs();
    let baseline = super::integrity::snapshot(&roots, fs.as_ref());
    let integrity_check = super::IntegrityCheck {
        roots,
        baseline,
        fs,
        placeholders: super::recorded_denied_stubs(launch_dir).into(),
    };
    let posture = if profile.is_claude() {
        crate::provider::claude_code::managed::managed_settings_state(&host.managed_sources())
    } else {
        crate::provider::claude_code::managed::ManagedSettingsPosture::default()
    };
    Ok(PreparedBox {
        executor,
        request_path,
        integrity_check,
        posture,
        cwd,
        program_executable: executable,
        ssh: ssh_agent,
    })
}

/// The `ssh_config` of the box when git over ssh can work for it, or the one
/// line that says why not: `ssh` must be in the distro, this binary (the
/// box's connector) inside a read-only grant of the plan, and every host a
/// bare host name.
#[cfg(target_os = "linux")]
fn ssh_setup_checked(
    env: &HelperEnv,
    grant: &WslLaunchGrant,
    readonly: &[PathBuf],
    connector: &Path,
    launch_dir: &Path,
    forwarder: std::net::SocketAddr,
) -> Result<String, String> {
    let path_dirs = drop_windows_path_dirs(&env.mountinfo, env.path_dirs.clone());
    if let Some(line) =
        super::wsl_ssh::ssh_setup_refusal(&path_dirs, &is_executable_file, connector, readonly)
    {
        return Err(line);
    }
    super::wsl_ssh::ssh_config_for_distro(launch_dir, &grant.ssh_hosts, connector, forwarder.port())
        .map_err(|message| format!("git over ssh is not set up for this launch: {message}"))
}

/// A regular file with an execute bit.
#[cfg(target_os = "linux")]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

/// Git over ssh for the box, before it starts: the private `ssh` directory
/// with the agent socket (served until the returned guard is dropped), the
/// `ssh_config` and the `known_hosts` (the grant's seeds, then the user's
/// entries of the granted hosts). All of it goes with the launch directory.
#[cfg(target_os = "linux")]
fn start_distro_ssh(
    env: &HelperEnv,
    grant: &WslLaunchGrant,
    launch_dir: &Path,
    ssh_config: &str,
    mux: &std::sync::Arc<crate::channel::Mux>,
    user_known_hosts: &super::wsl_ssh::Prefetched,
) -> anyhow::Result<DistroSsh> {
    use anyhow::Context;

    use super::ssh::{AgentPolicy, merged, unix};
    let sockets = launch_dir.join(super::POSIX_SSH_SOCKET_DIR);
    crate::secure_fs::ensure_private_dir(&sockets)?;
    let listener = unix::bind_private(&sockets.join(super::POSIX_SSH_AGENT_SOCKET))?;
    let config = launch_dir.join(super::SSH_CONFIG_FILE);
    crate::secure_fs::atomic_write(&config, ssh_config.as_bytes(), 0o600)
        .with_context(|| format!("write {}", config.display()))?;
    let lines = super::wsl_ssh::known_hosts_lines(
        &grant.ssh_known_hosts,
        &grant.ssh_hosts,
        user_known_hosts,
    );
    let mut known = lines.join("\n");
    if !known.is_empty() {
        known.push('\n');
    }
    let known_hosts = launch_dir.join(super::KNOWN_HOSTS_FILE);
    crate::secure_fs::atomic_write(&known_hosts, known.as_bytes(), 0o600)
        .with_context(|| format!("write {}", known_hosts.display()))?;
    // A grant with hosts and no keys allows no key of the distro's agent.
    let keys = grant.ssh_keys.clone().unwrap_or_default();
    let channel = std::sync::Arc::new(merged::HelperChannel::new(mux.clone()));
    let context = std::sync::Arc::new(merged::BoxAgentContext {
        policy: AgentPolicy::from_config_keys(&keys),
        windows: std::sync::Arc::new(merged::ChannelAgentConnector::new(channel.clone())),
        distro: merged::distro_agent(env.ssh_auth_sock.as_deref()),
        liveness: channel.clone(),
        reporter: channel.clone(),
        launch_id: grant.launch_id.clone(),
        // SAFETY: geteuid has no preconditions.
        uid: unsafe { libc::geteuid() },
    });
    Ok(DistroSsh {
        task: Some(tokio::spawn(merged::serve_box_agent(
            listener,
            context.clone(),
        ))),
        channel,
        context,
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{drop_windows_path_dirs, on_windows_drive, parse_grant_line};
    use agentdesktop_core::{config::ContainmentEgress, model::WslLaunchGrant};

    const MOUNTINFO: &str = "\
22 1 8:16 / / rw,relatime - ext4 /dev/sdb rw,discard,errors=remount-ro
23 22 0:5 / /dev rw,nosuid,relatime - devtmpfs none rw
31 22 0:30 / /mnt/wsl rw,relatime shared:2 - tmpfs tmpfs rw
40 22 0:38 C:\\ /mnt/c rw,noatime - 9p C:\\ rw,dirsync,aname=drvfs;path=C:\\;uid=1000;gid=1000
41 22 0:39 D:\\ /mnt/d rw,noatime - drvfs D:\\ rw,uid=1000
";

    const NESTED_MOUNTINFO: &str = "\
22 1 8:16 / / rw,relatime - ext4 /dev/sdb rw
40 22 0:38 C:\\ /mnt/c rw,noatime - 9p C:\\ rw,dirsync
50 40 8:32 / /mnt/c/linux rw,relatime - ext4 /dev/sdc rw
";

    fn grant_json() -> serde_json::Value {
        serde_json::json!({
            "launchId": "0123456789abcdef",
            "sessionId": "fedcba9876543210",
            "pairing": "pairing-secret",
            "relay": "127.0.0.1:45123",
            "egress": "deny",
            "gitAllow": ["https://git.example.com/team/"],
            "model": "claude-sonnet",
            "linuxExecutable": "/opt/anthropic/claude",
            "executor": "/opt/mxc/lxc-exec",
            "program": "claude-code",
        })
    }

    #[test]
    fn a_grant_line_parses_to_the_grant() {
        let line = serde_json::to_string(&grant_json()).unwrap();
        let grant: WslLaunchGrant = parse_grant_line(&line).unwrap();
        assert_eq!(grant.launch_id, "0123456789abcdef");
        assert_eq!(grant.session_id, "fedcba9876543210");
        assert_eq!(grant.pairing, "pairing-secret");
        assert_eq!(grant.relay.as_deref(), Some("127.0.0.1:45123"));
        assert_eq!(grant.egress, ContainmentEgress::Deny);
        assert_eq!(grant.git_allow, vec!["https://git.example.com/team/"]);
        assert_eq!(grant.model.as_deref(), Some("claude-sonnet"));
        assert_eq!(
            grant.linux_executable.as_deref(),
            Some("/opt/anthropic/claude")
        );
        assert_eq!(grant.executor, "/opt/mxc/lxc-exec");
        assert_eq!(grant.program, "claude-code");
    }

    #[test]
    fn a_launch_id_that_is_not_the_daemons_form_is_refused() {
        for id in [
            "../../home/dev",
            "0123456789abcde",
            "0123456789abcdef0",
            "0123456789ABCDEF",
            "0123456789abcde/",
            "",
        ] {
            let mut grant = grant_json();
            grant["launchId"] = id.into();
            let error = parse_grant_line(&grant.to_string()).unwrap_err();
            assert!(error.contains("launch id"), "{id:?}: {error}");
        }
    }

    #[test]
    fn a_path_on_a_virtiofs_mount_is_on_a_windows_drive() {
        let mountinfo =
            "22 1 8:16 / / rw - ext4 /dev/sdb rw\n40 22 0:38 / /mnt/c rw - virtiofs drvfsa rw\n";
        assert!(on_windows_drive(mountinfo, Path::new("/mnt/c/app")));
        assert!(!on_windows_drive(mountinfo, Path::new("/home/dev")));
    }

    #[test]
    fn a_grant_line_may_end_with_a_newline() {
        let line = format!("{}\n", serde_json::to_string(&grant_json()).unwrap());
        assert!(parse_grant_line(&line).is_ok());
    }

    #[test]
    fn an_error_object_is_answered_as_its_message() {
        let line = r#"{"error":{"status":409,"message":"egress: allow is not available for WSL launches"}}"#;
        assert_eq!(
            parse_grant_line(line).unwrap_err(),
            "egress: allow is not available for WSL launches"
        );
    }

    #[test]
    fn garbage_is_an_error_that_does_not_echo_a_grant() {
        for line in [
            "",
            "not json",
            "{",
            "[]",
            "null",
            r#"{"foo":1}"#,
            r#"{"error":5}"#,
        ] {
            let error = parse_grant_line(line).unwrap_err();
            assert!(!error.is_empty(), "{line:?}");
        }
    }

    #[test]
    fn a_path_on_a_9p_or_drvfs_mount_is_on_a_windows_drive() {
        for path in ["/mnt/c", "/mnt/c/Users/dev/app", "/mnt/d", "/mnt/d/src"] {
            assert!(on_windows_drive(MOUNTINFO, Path::new(path)), "{path}");
        }
    }

    #[test]
    fn a_path_elsewhere_is_not_on_a_windows_drive() {
        for path in [
            "/",
            "/home/dev/app",
            "/mnt/wsl",
            "/mnt/wsl/instances/x",
            "/mnt",
            "/mnt/cc/app",
            "/mnt/c2",
            "/usr/bin",
        ] {
            assert!(!on_windows_drive(MOUNTINFO, Path::new(path)), "{path}");
        }
    }

    #[test]
    fn the_longest_mount_point_decides() {
        assert!(on_windows_drive(
            NESTED_MOUNTINFO,
            Path::new("/mnt/c/Users/dev")
        ));
        assert!(!on_windows_drive(
            NESTED_MOUNTINFO,
            Path::new("/mnt/c/linux/work")
        ));
        assert!(!on_windows_drive(
            NESTED_MOUNTINFO,
            Path::new("/mnt/c/linux")
        ));
    }

    #[test]
    fn no_mountinfo_means_no_windows_drive() {
        assert!(!on_windows_drive("", Path::new("/mnt/c/app")));
    }

    #[test]
    fn path_directories_on_windows_drives_are_dropped_in_order() {
        let dirs: Vec<PathBuf> = [
            "/usr/local/bin",
            "/mnt/c/Windows/System32",
            "/home/dev/bin",
            "/mnt/d/tools",
            "/mnt/wsl/bin",
            "/usr/bin",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        assert_eq!(
            drop_windows_path_dirs(MOUNTINFO, dirs),
            vec![
                PathBuf::from("/usr/local/bin"),
                PathBuf::from("/home/dev/bin"),
                PathBuf::from("/mnt/wsl/bin"),
                PathBuf::from("/usr/bin"),
            ]
        );
    }

    #[test]
    fn dropping_from_no_directories_gives_none() {
        assert!(drop_windows_path_dirs(MOUNTINFO, Vec::new()).is_empty());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod run_tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::{DAEMON_GONE_EXIT, HelperEnv, run};

    static SCRIPT_SOURCES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    struct Lab {
        dir: tempfile::TempDir,
    }

    impl Lab {
        /// A home with a workspace, a `claude` on PATH, an executor that
        /// answers the backend question and then runs `box_script`, and a
        /// stand-in for the Windows client that prints a grant and then runs
        /// `client_tail`.
        fn new(box_script: &str, client_tail: &str) -> Self {
            Self::with_grant(box_script, client_tail, serde_json::json!({}))
        }

        /// `new`, with fields of the grant the client prints replaced.
        fn with_grant(box_script: &str, client_tail: &str, changes: serde_json::Value) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let lab = Self { dir };
            for sub in ["home/ws", "bin", "state"] {
                std::fs::create_dir_all(lab.path(sub)).unwrap();
            }
            lab.script("bin/claude", "exit 0");
            lab.script(
                "executor",
                &format!(
                    "if [ \"$1\" = --available-backends ]; then echo '[{{\"backend\":\"bubblewrap\",\"capabilities\":[\"proxyEnforcement\"]}}]'; exit 0; fi\n{box_script}"
                ),
            );
            let mut grant = serde_json::json!({
                "launchId": "0123456789abcdef",
                "sessionId": "fedcba9876543210",
                "pairing": "pairing-for-the-test",
                "relay": "127.0.0.1:9",
                "egress": "deny",
                "gitAllow": [],
                "executor": lab.path("executor"),
                "program": "claude-code",
            });
            grant
                .as_object_mut()
                .unwrap()
                .extend(changes.as_object().unwrap().clone());
            std::fs::write(lab.path("grant.json"), grant.to_string()).unwrap();
            lab.script(
                "client",
                &format!(
                    "touch '{}'\nprintf '%s\\n' \"$@\" > '{}'\necho '{grant}'\n{client_tail}",
                    lab.path("client-started").display(),
                    lab.path("client-args").display()
                ),
            );
            lab
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.dir.path().join(relative)
        }

        fn script(&self, relative: &str, body: &str) {
            let path = self.path(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            // The file that gets executed is written by a child process: a
            // descriptor open for writing in this multi-threaded process can
            // be inherited by a fork another test makes at that moment, and
            // executing the file while a forked child still holds it fails
            // with ETXTBSY.
            let source = self.dir.path().join(format!(
                "script-source-{}",
                SCRIPT_SOURCES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::write(&source, format!("#!/bin/sh\n{body}\n")).unwrap();
            let status = std::process::Command::new("cp")
                .arg(&source)
                .arg(&path)
                .status()
                .unwrap();
            assert!(status.success(), "cp {source:?} {path:?}");
            std::fs::remove_file(&source).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn env(&self, mountinfo: &str) -> HelperEnv {
            HelperEnv {
                distro: Some("Test-Distro".to_owned()),
                in_box: false,
                cwd: self.path("home/ws"),
                home: self.path("home"),
                state_dir: self.path("state"),
                mountinfo: mountinfo.to_owned(),
                path_dirs: vec![self.path("bin")],
                launcher_executable: None,
                launcher: None,
                euid: 1000,
                ssh_auth_sock: None,
            }
        }

        fn launch_dirs(&self) -> Vec<String> {
            std::fs::read_dir(self.path("state/wsl-launches"))
                .map(|entries| {
                    entries
                        .flatten()
                        .filter(|entry| entry.path().is_dir())
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default()
        }

        async fn run(&self, mountinfo: &str) -> i32 {
            run(
                self.env(mountinfo),
                &self.path("client"),
                None,
                "claude",
                vec!["-p".to_owned(), "hi".to_owned()],
            )
            .await
        }
    }

    /// The program a launch would run, for a grant with these two fields.
    fn resolved(
        lab: &Lab,
        env: &HelperEnv,
        linux_executable: Option<PathBuf>,
        managed_only: bool,
    ) -> Result<PathBuf, String> {
        use crate::launch::LaunchHost;
        let grant: agentdesktop_core::model::WslLaunchGrant =
            serde_json::from_value(serde_json::json!({
                "launchId": "0123456789abcdef",
                "sessionId": "fedcba9876543210",
                "pairing": "pairing-for-the-test",
                "relay": "127.0.0.1:9",
                "egress": "deny",
                "linuxExecutable": linux_executable,
                "managedOnly": managed_only,
                "executor": lab.path("executor"),
                "program": "claude-code",
            }))
            .unwrap();
        let host = crate::launch::host::HostEnvironment::new(
            env.home.clone(),
            env.state_dir.clone(),
            &lab.path("executor"),
        );
        let profile = crate::launch::profile::program_profile("claude-code").unwrap();
        super::resolve_executable(env, &grant, profile, host.program_fs())
    }

    #[test]
    fn the_launcher_names_the_program_when_the_policy_names_none() {
        let lab = Lab::new("exit 0", "");
        lab.script("opt/claude", "exit 0");
        let mut env = lab.env("");
        env.launcher_executable = Some(lab.path("opt/claude"));
        // Also under a wrap policy that names no path for the distro.
        for managed_only in [false, true] {
            assert_eq!(
                resolved(&lab, &env, None, managed_only),
                Ok(lab.path("opt/claude").canonicalize().unwrap())
            );
        }
    }

    #[test]
    fn the_policy_path_wins_over_the_launcher_path() {
        let lab = Lab::new("exit 0", "");
        lab.script("opt/claude", "exit 0");
        lab.script("policy/claude", "exit 0");
        let mut env = lab.env("");
        env.launcher_executable = Some(lab.path("opt/claude"));
        assert_eq!(
            resolved(&lab, &env, Some(lab.path("policy/claude")), true),
            Ok(lab.path("policy/claude").canonicalize().unwrap())
        );
    }

    #[test]
    fn a_launcher_path_under_home_or_with_another_name_is_refused() {
        let lab = Lab::new("exit 0", "");
        lab.script("home/tools/claude", "exit 0");
        lab.script("opt/other", "exit 0");
        let mut env = lab.env("");
        for (path, expected) in [
            ("home/tools/claude", "must not be under the user's home"),
            ("opt/other", "must name the program's executable claude"),
            ("opt/missing/claude", "is not a file"),
        ] {
            env.launcher_executable = Some(lab.path(path));
            let error = resolved(&lab, &env, None, false).unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert!(error.contains("the launcher's --executable"), "{error}");
            assert!(!error.contains("linuxExecutable"), "{error}");
        }
    }

    #[test]
    fn a_wrap_policy_without_a_managed_path_never_searches_path() {
        // `bin/claude` is on PATH, and would be found by a search.
        let lab = Lab::new("exit 0", "");
        let error = resolved(&lab, &lab.env(""), None, true).unwrap_err();
        assert!(error.contains("only the managed claude"), "{error}");
        assert!(
            error.contains("containment.programs.claudeCode.linuxExecutable"),
            "{error}"
        );
    }

    #[test]
    fn a_path_search_skips_the_launcher_itself() {
        // The launcher comes first on PATH, the program after it.
        let lab = Lab::new("exit 0", "");
        lab.script("launchers/claude", "exit 0");
        let mut env = lab.env("");
        env.path_dirs = vec![lab.path("launchers"), lab.path("bin")];
        assert_eq!(
            resolved(&lab, &env, None, false),
            Ok(lab.path("launchers/claude").canonicalize().unwrap()),
            "without the launcher's path the first match is taken"
        );
        // Named through a symbolic link, as a package might install it.
        std::os::unix::fs::symlink(lab.path("launchers/claude"), lab.path("link")).unwrap();
        env.launcher = Some(lab.path("link"));
        assert_eq!(
            resolved(&lab, &env, None, false),
            Ok(lab.path("bin/claude").canonicalize().unwrap())
        );
        // With only the launcher on PATH nothing is found.
        env.path_dirs = vec![lab.path("launchers")];
        assert!(resolved(&lab, &env, None, false).is_err());
    }

    #[tokio::test]
    async fn a_workspace_on_a_windows_drive_is_refused_before_the_client_starts() {
        let lab = Lab::new("exit 0", "");
        let mountinfo = format!(
            "20 1 8:1 / / rw - ext4 /dev/sda rw\n90 20 0:50 / {} rw - 9p drvfs rw\n",
            lab.path("home/ws").display()
        );
        assert_eq!(lab.run(&mountinfo).await, 1);
        assert!(
            !lab.path("client-started").exists(),
            "the client was started"
        );
        assert!(lab.launch_dirs().is_empty());
    }

    #[tokio::test]
    async fn a_home_on_a_windows_drive_is_refused_before_the_client_starts() {
        let lab = Lab::new("exit 0", "");
        let mountinfo = format!(
            "20 1 8:1 / / rw - ext4 /dev/sda rw\n90 20 0:50 / {} rw - 9p drvfs rw\n91 90 8:2 / {} rw - ext4 /dev/sdb rw\n",
            lab.path("home").display(),
            lab.path("home/ws").display()
        );
        assert_eq!(lab.run(&mountinfo).await, 1);
        assert!(!lab.path("client-started").exists());
    }

    #[tokio::test]
    async fn a_program_home_linked_to_a_windows_drive_is_refused_and_no_box_runs() {
        // The stand-in box leaves a marker at an absolute path when it runs.
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("box-ran");
        let (lab, mut daemon) = Lab::channel(
            &format!("touch '{}'", marker.display()),
            serde_json::json!({}),
        );
        std::fs::create_dir_all(lab.path("win/claude")).unwrap();
        std::os::unix::fs::symlink(lab.path("win/claude"), lab.path("home/.claude")).unwrap();
        let mountinfo = format!(
            "20 1 8:1 / / rw - ext4 /dev/sda rw\n90 20 0:50 / {} rw - 9p drvfs rw\n",
            lab.path("win").display()
        );
        let run_with = |mountinfo: String| {
            let lab = lab.clone();
            tokio::spawn(async move { lab.run(&mountinfo).await })
        };
        let task = run_with(mountinfo);
        daemon.handshake().await;
        let ended = daemon.report("ended").await.pop().unwrap();
        assert!(ended.json()["ended"]["message"].is_string(), "{ended:?}");
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 20).await, 1);
        assert!(!marker.exists(), "the box ran");
        assert!(lab.launch_dirs().is_empty());
        // The same launch without the Windows mount runs the box.
        let task = run_with("20 1 8:1 / / rw - ext4 /dev/sda rw\n".to_owned());
        daemon.handshake().await;
        daemon.report("ended").await;
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 20).await, 0);
        assert!(marker.exists(), "the stand-in box did not run");
    }

    #[tokio::test]
    async fn the_wait_for_the_grant_ends_on_a_stop_an_answer_or_a_reader_that_ended() {
        let (_tx, rx) = tokio::sync::oneshot::channel();
        assert!(super::grant_or_stop(rx, async {}).await.is_none());

        let (tx, rx) = tokio::sync::oneshot::channel();
        tx.send(Err("refused".to_owned())).unwrap();
        let answer = super::grant_or_stop(rx, std::future::pending()).await;
        assert_eq!(answer.unwrap().unwrap_err(), "refused");

        // A reader that ended without an answer is an error, not a hang.
        let (tx, rx) = tokio::sync::oneshot::channel::<Result<_, String>>();
        drop(tx);
        let answer = super::grant_or_stop(rx, std::future::pending()).await;
        assert!(answer.unwrap().is_err());
    }

    #[tokio::test]
    async fn a_malformed_launch_id_builds_and_removes_nothing() {
        let lab = Lab::new("exit 0", "");
        std::fs::write(lab.path("home/ws/keep"), b"x").unwrap();
        lab.script(
            "client",
            "echo '{\"launchId\":\"../../home/ws\",\"sessionId\":\"s\",\"pairing\":\"p\",\"relay\":\"127.0.0.1:9\",\"egress\":\"deny\",\"gitAllow\":[],\"executor\":\"/nonexistent\",\"program\":\"claude-code\"}'",
        );
        assert_eq!(lab.run("").await, 1);
        assert!(lab.path("home/ws/keep").exists());
    }

    #[tokio::test]
    async fn a_refusal_from_the_daemon_is_printed_and_nothing_is_built() {
        let lab = Lab::new("exit 0", "");
        lab.script(
            "client",
            "echo '{\"error\":{\"status\":409,\"message\":\"egress: allow is not available for WSL launches\"}}'",
        );
        assert_eq!(lab.run("").await, 1);
        assert!(lab.launch_dirs().is_empty());
    }

    /// The port the helper told the Windows client about.
    fn box_port_of(lab: &Lab) -> u16 {
        let args = std::fs::read_to_string(lab.path("client-args")).unwrap();
        let args: Vec<&str> = args.lines().collect();
        let at = args
            .iter()
            .position(|arg| *arg == "--box-port")
            .unwrap_or_else(|| panic!("the client got no --box-port: {args:?}"));
        let port: u16 = args[at + 1].parse().expect("a port number");
        assert_ne!(port, 0, "{args:?}");
        port
    }

    /// A box that copies the launch's request and files aside, and the
    /// directory they land in.
    fn capturing_box() -> (tempfile::TempDir, String) {
        let captured = tempfile::tempdir().unwrap();
        let dir = captured.path().display();
        let script = format!(
            "d=$(dirname \"$3\")\ncp \"$3\" '{dir}/request.json'\ncp \"$d/box_env\" '{dir}/box_env'\ncp \"$d/git_config\" '{dir}/git_config'"
        );
        (captured, script)
    }

    // --- Over the channel.

    use crate::channel::wire::{self, Got};
    use std::io::{Read, Write as _};
    use std::sync::Arc;
    use std::time::Duration;

    const SECOND: Duration = Duration::from_secs(1);

    /// The daemon's end of a launch, played by the test: the client
    /// stand-in connects its stdio to two fifos, the test reads and writes
    /// frames on the other ends.
    struct FakeDaemon {
        to_helper: Option<std::fs::File>,
        from_helper: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        pending: Vec<u8>,
        /// Answers `started` as soon as it reads it, as the daemon does.
        answers_started: bool,
        /// Made by the client stand-in once it has printed the grant and its
        /// relays between the fifos and its stdio are running.
        ready: PathBuf,
    }

    fn mkfifo(path: &std::path::Path) {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a valid C string.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    }

    impl Lab {
        /// A lab whose client stand-in prints `first` (a grant line, and
        /// maybe more) and then joins its stdio to the fifos of the
        /// returned daemon. `changes` replace fields of the grant.
        fn channel(box_script: &str, changes: serde_json::Value) -> (Arc<Lab>, FakeDaemon) {
            Self::channel_with(box_script, changes, None)
        }

        /// `channel`, with bytes the client prints right after the grant
        /// line in the same write.
        fn channel_with(
            box_script: &str,
            changes: serde_json::Value,
            after_grant: Option<Vec<u8>>,
        ) -> (Arc<Lab>, FakeDaemon) {
            let mut changes = changes.as_object().cloned().unwrap_or_default();
            changes.insert("channel".into(), 1.into());
            changes.insert("relay".into(), serde_json::Value::Null);
            let lab = Self::with_grant(box_script, "", serde_json::Value::Object(changes));
            let ready = lab.path("relays-ready");
            let (to, from) = (lab.path("to-helper"), lab.path("from-helper"));
            mkfifo(&to);
            mkfifo(&from);
            let grant = std::fs::read_to_string(lab.path("grant.json")).unwrap();
            let first = lab.path("first.bin");
            let mut bytes = format!("{grant}\n").into_bytes();
            bytes.extend(after_grant.unwrap_or_default());
            std::fs::write(&first, bytes).unwrap();
            lab.script(
                "client",
                &format!(
                    "touch '{started}'\nprintf '%s\\n' \"$@\" > '{args}'\nexec 3<&0\n( cat <&3 > '{from}'; touch '{closed}' ) &\ninput=$!\ncat '{to}' &\noutput=$!\ncat '{first}'\ntouch '{ready}'\nwhile kill -0 $input 2>/dev/null && kill -0 $output 2>/dev/null; do sleep 0.05; done\nkill $input $output 2>/dev/null\nexit 0",
                    started = lab.path("client-started").display(),
                    args = lab.path("client-args").display(),
                    first = first.display(),
                    from = from.display(),
                    to = to.display(),
                    closed = lab.path("stdin-closed").display(),
                    ready = lab.path("relays-ready").display(),
                ),
            );
            let open = |path: &std::path::Path| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .unwrap()
            };
            let to_helper = open(&to);
            let mut reading = open(&from);
            let (tx, from_helper) = tokio::sync::mpsc::unbounded_channel();
            std::thread::spawn(move || {
                let mut buffer = vec![0u8; 65536];
                while let Ok(n) = reading.read(&mut buffer) {
                    if n == 0 || tx.send(buffer[..n].to_vec()).is_err() {
                        break;
                    }
                }
            });
            (
                Arc::new(lab),
                FakeDaemon {
                    to_helper: Some(to_helper),
                    from_helper,
                    pending: Vec::new(),
                    answers_started: true,
                    ready,
                },
            )
        }
    }

    impl FakeDaemon {
        fn send(&mut self, bytes: &[u8]) {
            let file = self.to_helper.as_mut().expect("the daemon's end is open");
            file.write_all(bytes).unwrap();
            file.flush().unwrap();
        }

        /// Closes the daemon's end: the client's stdout ends.
        fn close(&mut self) {
            self.to_helper = None;
        }

        /// The next frame the helper sent.
        async fn frame(&mut self, within: Duration) -> Option<Got> {
            let end = tokio::time::Instant::now() + within;
            loop {
                if self.pending.len() >= 10 {
                    let length = u32::from_be_bytes(self.pending[..4].try_into().unwrap()) as usize;
                    if self.pending.len() >= 10 + length {
                        let frame: Vec<u8> = self.pending.drain(..10 + length).collect();
                        let got = Got {
                            frame_type: frame[4],
                            stream: u32::from_be_bytes(frame[6..10].try_into().unwrap()),
                            payload: frame[10..].to_vec(),
                        };
                        // As the daemon does: `started` is answered at once.
                        if self.answers_started
                            && got.frame_type == 6
                            && got.json().get("started").is_some()
                            && self.to_helper.is_some()
                        {
                            self.send(&wire::ack_ok());
                        }
                        return Some(got);
                    }
                }
                let left = end.saturating_duration_since(tokio::time::Instant::now());
                let chunk = tokio::time::timeout(left, self.from_helper.recv())
                    .await
                    .ok()??;
                self.pending.extend(chunk);
            }
        }

        /// Frames until `wanted`, which is included.
        async fn until(
            &mut self,
            within: Duration,
            mut wanted: impl FnMut(&Got) -> bool,
        ) -> Option<Vec<Got>> {
            let end = tokio::time::Instant::now() + within;
            let mut seen = Vec::new();
            loop {
                let left = end.saturating_duration_since(tokio::time::Instant::now());
                let got = self.frame(left).await?;
                let done = wanted(&got);
                seen.push(got);
                if done {
                    return Some(seen);
                }
            }
        }

        /// Waits until the client stand-in has printed the grant and its
        /// relays between the fifos and its stdio are running. The helper
        /// waits for the daemon's HELLO from the moment it has read the
        /// grant, so the HELLO is sent once the stand-in relays it at once,
        /// and never ahead of the grant line.
        async fn relays_ready(&mut self) {
            let end = tokio::time::Instant::now() + 30 * SECOND;
            while !self.ready.exists() {
                assert!(
                    tokio::time::Instant::now() < end,
                    "the client stand-in never became ready"
                );
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            std::fs::remove_file(&self.ready).unwrap();
        }

        /// The daemon's `HELLO`, and the helper's read back.
        async fn handshake(&mut self) -> Got {
            self.relays_ready().await;
            self.send(&wire::hello_daemon());
            self.frame(5 * SECOND).await.expect("the helper's HELLO")
        }

        /// Everything up to the report that has `key`.
        async fn report(&mut self, key: &str) -> Vec<Got> {
            self.until(10 * SECOND, |got| {
                got.frame_type == 6 && got.json().get(key).is_some()
            })
            .await
            .unwrap_or_else(|| panic!("no {key} report"))
        }
    }

    fn running(lab: &Arc<Lab>) -> tokio::task::JoinHandle<i32> {
        let lab = lab.clone();
        tokio::spawn(async move { lab.run("").await })
    }

    async fn finished(task: tokio::task::JoinHandle<i32>, seconds: u64) -> i32 {
        tokio::time::timeout(Duration::from_secs(seconds), task)
            .await
            .expect("the helper did not end")
            .unwrap()
    }

    /// The test support itself: what the helper writes to the client's
    /// stdin comes out at the daemon's end, and the reverse.
    #[tokio::test]
    async fn the_client_stand_in_joins_the_helpers_stdio_to_the_daemons_end() {
        use std::process::{Command, Stdio};
        let (lab, mut daemon) = Lab::channel("exit 0", serde_json::json!({}));
        let mut client = Command::new(lab.path("client"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = client.stdout.take().unwrap();
        let mut stdin = client.stdin.take().unwrap();

        stdin.write_all(&wire::hello_helper()).unwrap();
        stdin.flush().unwrap();
        let hello = daemon
            .frame(5 * SECOND)
            .await
            .expect("a frame at the daemon");
        assert_eq!(hello.frame_type, 0);

        daemon.relays_ready().await;
        daemon.send(&wire::hello_daemon());
        let grant_line_and_hello = tokio::task::spawn_blocking(move || {
            let mut bytes = vec![0u8; 4096];
            let mut got = Vec::new();
            let wanted = b"{\"version\":1}".len();
            while !got.ends_with(b"{\"version\":1}") || got.len() < wanted {
                let n = stdout.read(&mut bytes).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&bytes[..n]);
            }
            got
        })
        .await
        .unwrap();
        assert!(
            grant_line_and_hello.starts_with(b"{"),
            "the grant line first"
        );
        assert!(grant_line_and_hello.ends_with(b"{\"version\":1}"));

        drop(stdin);
        daemon.close();
        let _ = client.wait();
    }

    #[tokio::test]
    async fn the_client_is_started_with_the_channel_version() {
        let (lab, mut daemon) = Lab::channel("exit 0", serde_json::json!({}));
        let task = running(&lab);
        daemon.handshake().await;
        daemon.report("ended").await;
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 20).await, 0);
        let args = std::fs::read_to_string(lab.path("client-args")).unwrap();
        let args: Vec<&str> = args.lines().collect();
        let at = args
            .iter()
            .position(|arg| *arg == "--channel")
            .unwrap_or_else(|| panic!("no --channel in {args:?}"));
        assert_eq!(args[at + 1], "1");
    }

    #[tokio::test]
    async fn the_helper_says_hello_with_its_launch_id_and_reports_started_and_ended_as_frames() {
        let (lab, mut daemon) = Lab::channel("exit 7", serde_json::json!({}));
        // `started` is answered only after the box has ended: the helper
        // does not wait for it.
        daemon.answers_started = false;
        let task = running(&lab);
        let hello = daemon.handshake().await;
        assert_eq!(hello.frame_type, 0);
        assert_eq!(
            hello.json(),
            serde_json::json!({"version": 1, "launchId": "0123456789abcdef"})
        );
        let seen = daemon.report("ended").await;
        let started = seen
            .iter()
            .find(|got| got.frame_type == 6 && got.json().get("started").is_some())
            .expect("a started report");
        assert_eq!(
            started.json()["started"]["cwd"],
            lab.path("home/ws").to_string_lossy().as_ref()
        );
        let ended = seen.last().unwrap().json();
        assert_eq!(ended["ended"]["exitCode"], 7);
        assert_eq!(ended["ended"]["integrityDrift"], false);
        // The answers, in the order of the reports.
        daemon.send(&wire::ack_ok());
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 20).await, 7);
        assert!(lab.launch_dirs().is_empty(), "{:?}", lab.launch_dirs());
    }

    #[tokio::test]
    async fn the_started_report_names_the_executable_the_launch_runs() {
        let (lab, mut daemon) = Lab::channel("exit 0", serde_json::json!({}));
        let task = running(&lab);
        daemon.handshake().await;
        let seen = daemon.report("ended").await;
        let started = seen
            .iter()
            .find(|got| got.frame_type == 6 && got.json().get("started").is_some())
            .expect("a started report");
        let wanted = std::fs::canonicalize(lab.path("bin/claude")).unwrap();
        assert_eq!(
            started.json()["started"]["executable"],
            wanted.to_string_lossy().as_ref()
        );
        daemon.send(&wire::ack_ok());
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 20).await, 0);
    }

    #[tokio::test]
    async fn the_started_report_names_the_executable_the_policy_names() {
        let (lab, mut daemon) = Lab::channel("exit 0", serde_json::json!({}));
        lab.script("opt/claude", "exit 0");
        let mut grant: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(lab.path("grant.json")).unwrap())
                .unwrap();
        grant["linuxExecutable"] = lab.path("opt/claude").to_string_lossy().as_ref().into();
        grant["managedOnly"] = true.into();
        // The client stand-in prints the grant it was built with.
        let first = std::fs::read_to_string(lab.path("first.bin")).unwrap();
        let rewritten = first.replacen(first.lines().next().unwrap(), &grant.to_string(), 1);
        std::fs::write(lab.path("first.bin"), rewritten).unwrap();
        let task = running(&lab);
        daemon.handshake().await;
        let seen = daemon.report("ended").await;
        let started = seen
            .iter()
            .find(|got| got.frame_type == 6 && got.json().get("started").is_some())
            .expect("a started report");
        let wanted = std::fs::canonicalize(lab.path("opt/claude")).unwrap();
        assert_eq!(
            started.json()["started"]["executable"],
            wanted.to_string_lossy().as_ref()
        );
        daemon.send(&wire::ack_ok());
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 20).await, 0);
    }

    #[tokio::test]
    async fn after_ended_the_helper_waits_for_the_ack_before_it_closes_the_clients_stdin() {
        let (lab, mut daemon) = Lab::channel("exit 0", serde_json::json!({}));
        let task = running(&lab);
        daemon.handshake().await;
        daemon.report("ended").await;
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert!(!task.is_finished(), "the helper ended without the ACK");
        assert!(
            !lab.path("stdin-closed").exists(),
            "the client's stdin was closed before the ACK"
        );
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 20).await, 0);
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !lab.path("stdin-closed").exists() && std::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            lab.path("stdin-closed").exists(),
            "stdin was not closed after the ACK"
        );
    }

    #[tokio::test]
    async fn a_client_that_does_not_exit_does_not_hold_the_command() {
        // The client keeps running after its stdin closed, and ignores it.
        let (lab, mut daemon) = Lab::channel("exit 4", serde_json::json!({}));
        let script = std::fs::read_to_string(lab.path("client")).unwrap();
        let body = script
            .strip_prefix("#!/bin/sh\n")
            .and_then(|body| body.trim_end().strip_suffix("exit 0"))
            .expect("the stand-in client ends with exit 0");
        lab.script("client", &format!("{body}exec sleep 120 < /dev/null"));
        let started = std::time::Instant::now();
        let task = running(&lab);
        daemon.handshake().await;
        daemon.report("ended").await;
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 60).await, 4);
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the helper waited for the client without a limit: {:?}",
            started.elapsed()
        );
        assert!(lab.launch_dirs().is_empty());
    }

    #[tokio::test]
    async fn the_grant_line_and_the_daemons_hello_in_one_read_are_both_handled() {
        let (lab, mut daemon) =
            Lab::channel_with("exit 0", serde_json::json!({}), Some(wire::hello_daemon()));
        let task = running(&lab);
        // No HELLO is sent from here: it came with the grant line.
        let hello = daemon.frame(5 * SECOND).await.expect("the helper's HELLO");
        assert_eq!(hello.frame_type, 0);
        daemon.report("ended").await;
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 20).await, 0);
    }

    #[tokio::test]
    async fn a_client_stdout_that_ends_kills_the_box_and_the_helper_exits_3() {
        let (lab, mut daemon) = Lab::channel("sleep 60", serde_json::json!({}));
        let task = running(&lab);
        daemon.handshake().await;
        daemon.report("started").await;
        daemon.close();
        assert_eq!(finished(task, 20).await, DAEMON_GONE_EXIT);
        assert!(lab.launch_dirs().is_empty());
    }

    #[tokio::test]
    async fn goaway_and_a_broken_channel_end_the_launch_with_exit_3() {
        for ending in [
            wire::goaway("revoked"),
            wire::goaway("stopping"),
            // A frame of a type that does not exist.
            wire::raw(9, 0, 0, b""),
        ] {
            let (lab, mut daemon) = Lab::channel("sleep 60", serde_json::json!({}));
            let task = running(&lab);
            daemon.handshake().await;
            daemon.report("started").await;
            daemon.send(&ending);
            assert_eq!(finished(task, 20).await, DAEMON_GONE_EXIT, "{ending:?}");
            assert!(lab.launch_dirs().is_empty());
        }
    }

    #[tokio::test]
    async fn without_the_daemons_hello_in_time_the_helper_exits_1_and_builds_no_box() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("box-ran");
        let (lab, mut daemon) = Lab::channel(
            &format!("touch '{}'", marker.display()),
            serde_json::json!({}),
        );
        let task = running(&lab);
        // The helper says hello; the daemon never does.
        let hello = daemon.frame(5 * SECOND).await.expect("the helper's HELLO");
        assert_eq!(hello.frame_type, 0);
        assert_eq!(finished(task, 20).await, 1);
        assert!(!marker.exists(), "the box ran");
        assert!(lab.launch_dirs().is_empty());
    }

    #[tokio::test]
    async fn a_helper_running_as_root_is_refused_before_the_client_starts() {
        let (lab, mut daemon) = Lab::channel("exit 0", serde_json::json!({}));
        let mut env = lab.env("");
        env.euid = 0;
        let code = run(env, &lab.path("client"), None, "claude", Vec::new()).await;
        assert_eq!(code, 1);
        assert!(
            !lab.path("client-started").exists(),
            "the client was started"
        );
        assert!(lab.launch_dirs().is_empty());
        // The positive control: the same lab runs as an ordinary user.
        let task = running(&lab);
        daemon.handshake().await;
        daemon.report("ended").await;
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 20).await, 0);
    }

    #[tokio::test]
    async fn a_client_that_ends_with_exit_2_and_no_grant_is_an_old_windows_install() {
        let lab = Lab::new("exit 0", "");
        lab.script("client", "exit 2");
        assert_eq!(lab.run("").await, 1);
        assert!(lab.launch_dirs().is_empty());
        assert!(
            super::super::wsl_helper::no_grant_message(Some(2))
                .contains("older than this helper; update agentdesktop on Windows"),
            "{}",
            super::super::wsl_helper::no_grant_message(Some(2))
        );
        for other in [None, Some(0), Some(1)] {
            assert!(
                !super::super::wsl_helper::no_grant_message(other).contains("older"),
                "{other:?}"
            );
        }
    }

    #[test]
    fn a_launch_the_channel_ended_says_which_side_ended_it() {
        use crate::channel::{Ending, GoawayReason, Rule};
        let line = super::super::wsl_helper::channel_end_line;
        assert_eq!(
            line(&Ending::GoAway(GoawayReason::Revoked)),
            "the launch's session was revoked on Windows"
        );
        assert_eq!(
            line(&Ending::GoAway(GoawayReason::Stopping)),
            "the Windows agentdesktop daemon ended the launch"
        );
        assert_eq!(
            line(&Ending::Eof),
            "the Windows agentdesktop daemon ended the launch"
        );
        assert_eq!(
            line(&Ending::Protocol(Rule::Credit)),
            "the channel to the Windows agentdesktop daemon failed"
        );
    }

    // --- The forwarder under each policy, through the whole helper.

    #[tokio::test]
    async fn under_deny_the_forwarder_serves_and_a_box_connection_opens_a_relay_stream_without_a_preface()
     {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let go = tempfile::tempdir().unwrap();
        let go_file = go.path().join("go");
        let (lab, mut daemon) = Lab::channel(
            &format!(
                "while [ ! -e '{}' ]; do sleep 0.05; done",
                go_file.display()
            ),
            serde_json::json!({"egress": "deny"}),
        );
        let task = running(&lab);
        daemon.handshake().await;
        daemon.report("started").await;
        let port = box_port_of(&lab);

        // The box's own connection: same uid, loopback.
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("the forwarder listens under deny too");
        client
            .write_all(b"GET /sandbox HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let seen = daemon
            .until(5 * SECOND, |got| got.frame_type == 2)
            .await
            .expect("no DATA from the box connection");
        let open = &seen[seen.len() - 2];
        assert_eq!(
            (open.frame_type, open.stream, open.payload.clone()),
            (1, 1, vec![1])
        );
        assert_eq!(
            seen.last().unwrap().payload,
            b"GET /sandbox HTTP/1.1\r\n\r\n",
            "the box's bytes and nothing before them"
        );
        daemon.send(&wire::data(1, b"HTTP/1.1 200 OK\r\n\r\n"));
        daemon.send(&wire::fin(1));
        let mut response = Vec::new();
        tokio::time::timeout(5 * SECOND, client.read_to_end(&mut response))
            .await
            .expect("the response did not end")
            .unwrap();
        assert_eq!(response, b"HTTP/1.1 200 OK\r\n\r\n");

        std::fs::write(&go_file, b"").unwrap();
        daemon.report("ended").await;
        daemon.send(&wire::ack_ok());
        assert_eq!(finished(task, 20).await, 0);
    }

    #[tokio::test]
    async fn with_a_channel_the_proxy_the_base_url_and_the_gitconfig_name_the_forwarder_port_under_each_policy()
     {
        for egress in ["deny", "gateway"] {
            let (captured, script) = capturing_box();
            let (lab, mut daemon) = Lab::channel(&script, serde_json::json!({ "egress": egress }));
            let task = running(&lab);
            daemon.handshake().await;
            daemon.report("ended").await;
            daemon.send(&wire::ack_ok());
            assert_eq!(finished(task, 20).await, 0, "{egress}");

            let port = box_port_of(&lab);
            let read = |name: &str| std::fs::read_to_string(captured.path().join(name)).unwrap();
            let request: serde_json::Value = serde_json::from_str(&read("request.json")).unwrap();
            assert_eq!(
                request["runtimeConfig"]["networkProxy"],
                format!("http://127.0.0.1:{port}"),
                "{egress}"
            );
            let box_env = read("box_env");
            assert!(
                box_env.contains(&format!("http://10.0.2.2:{port}/sandbox")),
                "{egress}: {box_env}"
            );
            let git_config = read("git_config");
            assert!(
                git_config.contains(&format!("10.0.2.2:{port}")),
                "{egress}: {git_config}"
            );
        }
    }

    // --- The report of the end.

    #[test]
    fn an_ended_report_with_100_paths_of_1024_bytes_fits_one_frame_and_counts_them_all() {
        let drift: Vec<String> = (0..100)
            .map(|n| format!("{n:04}{}", "p".repeat(2000)))
            .collect();
        let report = super::super::wsl_helper::ended_report(Some(0), &drift);
        let text = report.to_string();
        assert!(
            text.len() <= crate::channel::MAX_PAYLOAD,
            "{} bytes",
            text.len()
        );
        let ended = &report["ended"];
        assert_eq!(ended["driftPathsTotal"], 100);
        assert_eq!(ended["integrityDrift"], true);
        assert_eq!(ended["exitCode"], 0);
        let paths = ended["driftPaths"].as_array().unwrap();
        assert!(!paths.is_empty() && paths.len() < 100, "{}", paths.len());
        assert!(paths.iter().all(|p| p.as_str().unwrap().len() <= 1024));
        // The ones kept are the first ones, in order.
        assert!(paths[0].as_str().unwrap().starts_with("0000"));
    }

    #[test]
    fn an_ended_report_with_a_few_short_paths_lists_them_all() {
        let drift = vec![
            "/home/dev/.claude/settings.json".to_owned(),
            "/etc/x".to_owned(),
        ];
        let report = super::super::wsl_helper::ended_report(Some(3), &drift);
        let ended = &report["ended"];
        assert_eq!(ended["driftPaths"], serde_json::json!(drift));
        assert_eq!(ended["driftPathsTotal"], 2);
        let none = super::super::wsl_helper::ended_report(None, &[]);
        assert_eq!(none["ended"]["integrityDrift"], false);
        assert_eq!(none["ended"]["driftPathsTotal"], 0);
    }

    mod ssh_tests;
}

#[cfg(all(test, target_os = "linux"))]
mod channel_forwarder_tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::{ChannelForwarderSpec, FORWARDER_MAX_CONNECTIONS, forward_channel};
    use crate::channel::wire::{self, LAUNCH, Raw};
    use crate::channel::{Mux, Role};

    const UID: u32 = 1000;
    const SECOND: Duration = Duration::from_secs(1);

    struct Forwarding {
        address: SocketAddr,
        raw: Raw,
        task: tokio::task::JoinHandle<()>,
        _mux: Arc<Mux>,
    }

    impl Drop for Forwarding {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn start(
        peer_uid: impl Fn(SocketAddr, SocketAddr) -> Option<u32> + Send + Sync + 'static,
    ) -> Forwarding {
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        let mux = Arc::new(Mux::start(ours, Role::Helper, LAUNCH));
        let mut raw = Raw { io: theirs };
        raw.send(&wire::hello_daemon()).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(forward_channel(
            listener,
            ChannelForwarderSpec {
                uid: UID,
                peer_uid: Arc::new(peer_uid),
                mux: mux.clone(),
            },
        ));
        Forwarding {
            address,
            raw,
            task,
            _mux: mux,
        }
    }

    fn own(_: SocketAddr, _: SocketAddr) -> Option<u32> {
        Some(UID)
    }

    async fn ends_within(stream: &mut TcpStream, within: Duration) -> bool {
        let mut buffer = [0u8; 64];
        matches!(
            tokio::time::timeout(within, stream.read(&mut buffer)).await,
            Ok(Ok(0)) | Ok(Err(_))
        )
    }

    #[tokio::test]
    async fn bytes_pass_both_ways_on_a_relay_stream_and_no_preface_goes_first() {
        let mut f = start(own).await;
        let mut client = TcpStream::connect(f.address).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let seen = f
            .raw
            .until(5 * SECOND, |got| got.frame_type == 2)
            .await
            .expect("no DATA");
        let open = &seen[seen.len() - 2];
        assert_eq!(
            (open.frame_type, open.stream, open.payload.clone()),
            (1, 1, vec![1])
        );
        assert_eq!(seen.last().unwrap().payload, b"ping");

        f.raw.send(&wire::data(1, b"pong")).await;
        let mut back = [0u8; 4];
        tokio::time::timeout(5 * SECOND, client.read_exact(&mut back))
            .await
            .expect("no answer")
            .unwrap();
        assert_eq!(&back, b"pong");
        client.write_all(b"again").await.unwrap();
        let more = f
            .raw
            .until(5 * SECOND, |got| got.frame_type == 2)
            .await
            .expect("no second DATA")
            .pop()
            .unwrap();
        assert_eq!((more.stream, more.payload), (1, b"again".to_vec()));
    }

    #[tokio::test]
    async fn a_half_close_from_the_box_still_delivers_the_whole_response() {
        let mut f = start(own).await;
        let mut client = TcpStream::connect(f.address).await.unwrap();
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        // DATA, then FIN, in that order.
        let seen = f
            .raw
            .until(5 * SECOND, |got| got.frame_type == 4)
            .await
            .expect("no FIN");
        let kinds: Vec<u8> = seen.iter().map(|got| got.frame_type).collect();
        assert!(kinds.ends_with(&[2, 4]), "{kinds:?}");

        let response = vec![7u8; 40_000];
        for chunk in response.chunks(16384) {
            f.raw.send(&wire::data(1, chunk)).await;
        }
        f.raw.send(&wire::fin(1)).await;
        let mut got = Vec::new();
        tokio::time::timeout(5 * SECOND, client.read_to_end(&mut got))
            .await
            .expect("the response did not end")
            .unwrap();
        assert_eq!(got, response);
    }

    #[tokio::test]
    async fn the_owner_is_asked_for_the_whole_connection_not_the_peer_port_alone() {
        // The box's socket is bound before it connects, so the table can
        // hold the one row of that connection: (peer, forwarder) is the
        // helper's; any other pair, the same peer port included, is root's.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = socket.local_addr().unwrap();
        let forwarder = Arc::new(std::sync::OnceLock::<SocketAddr>::new());
        let table = forwarder.clone();
        let mut f = start(move |asked_peer, asked_local| {
            if asked_peer == peer && Some(&asked_local) == table.get() {
                Some(UID)
            } else {
                Some(0)
            }
        })
        .await;
        forwarder.set(f.address).unwrap();

        let mut client = socket.connect(f.address).await.unwrap();
        client.write_all(b"x").await.unwrap();
        assert!(
            f.raw
                .until(5 * SECOND, |got| got.frame_type == 1)
                .await
                .is_some(),
            "the connection's own row was not found"
        );
        // Another connection of the same table: not its row, closed.
        let mut other = TcpStream::connect(f.address).await.unwrap();
        let _ = other.write_all(b"x").await;
        assert!(ends_within(&mut other, 2 * SECOND).await, "stays open");
    }

    #[tokio::test]
    async fn a_peer_of_another_uid_or_without_a_row_is_closed_and_no_stream_is_opened() {
        // The positive control: a peer of the helper's uid opens a stream.
        let mut served = start(own).await;
        let mut client = TcpStream::connect(served.address).await.unwrap();
        client.write_all(b"x").await.unwrap();
        assert!(
            served
                .raw
                .until(5 * SECOND, |got| got.frame_type == 1)
                .await
                .is_some()
        );
        drop(served);

        type PeerTable = fn(SocketAddr, SocketAddr) -> Option<u32>;
        let rows: [(&str, PeerTable); 3] = [
            ("another uid", |_, _| Some(UID + 1)),
            ("root", |_, _| Some(0)),
            ("no row", |_, _| None),
        ];
        for (what, peer_uid) in rows {
            let mut f = start(peer_uid).await;
            let mut client = TcpStream::connect(f.address).await.unwrap();
            let _ = client.write_all(b"x").await;
            assert!(
                ends_within(&mut client, 2 * SECOND).await,
                "{what}: stays open"
            );
            let frames = f.raw.until(SECOND, |got| got.frame_type == 1).await;
            assert!(frames.is_none(), "{what}: a stream was opened");
        }
    }

    #[tokio::test]
    async fn the_connection_past_the_limit_is_closed_and_opens_no_stream() {
        let mut f = start(own).await;
        let opens = Arc::new(AtomicUsize::new(0));
        let counted = opens.clone();
        // Drain the frames of the daemon's end and count the streams.
        let mut raw = Raw {
            io: std::mem::replace(&mut f.raw.io, tokio::io::duplex(1).0),
        };
        let draining = tokio::spawn(async move {
            while let Some(got) = raw.frame(Duration::from_secs(60)).await {
                if got.frame_type == 1 {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let mut clients = Vec::new();
        for _ in 0..FORWARDER_MAX_CONNECTIONS {
            let mut client = TcpStream::connect(f.address).await.unwrap();
            client.write_all(b"x").await.unwrap();
            clients.push(client);
        }
        let through = async {
            while opens.load(Ordering::SeqCst) < FORWARDER_MAX_CONNECTIONS {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(10 * SECOND, through)
            .await
            .expect("the connections up to the limit were not all opened as streams");

        let mut over = TcpStream::connect(f.address).await.unwrap();
        let _ = over.write_all(b"x").await;
        assert!(
            ends_within(&mut over, 2 * SECOND).await,
            "connection {} stays open",
            FORWARDER_MAX_CONNECTIONS + 1
        );
        assert_eq!(opens.load(Ordering::SeqCst), FORWARDER_MAX_CONNECTIONS);
        draining.abort();
    }

    #[tokio::test]
    async fn when_the_daemon_ends_the_stream_the_box_connection_ends_within_a_second() {
        let mut f = start(own).await;
        let mut client = TcpStream::connect(f.address).await.unwrap();
        client.write_all(b"x").await.unwrap();
        f.raw
            .until(5 * SECOND, |got| got.frame_type == 2)
            .await
            .unwrap();
        f.raw.send(&wire::rst(1, 3)).await;
        assert!(
            ends_within(&mut client, SECOND).await,
            "the box connection stays open"
        );
    }

    #[tokio::test]
    async fn a_fin_from_the_daemon_ends_the_box_connections_read_and_leaves_its_write_open() {
        let mut f = start(own).await;
        let mut client = TcpStream::connect(f.address).await.unwrap();
        client.write_all(b"x").await.unwrap();
        f.raw
            .until(5 * SECOND, |got| got.frame_type == 2)
            .await
            .unwrap();
        f.raw.send(&wire::fin(1)).await;
        assert!(ends_within(&mut client, SECOND).await, "no end of file");
        client.write_all(b"after").await.unwrap();
        let more = f
            .raw
            .until(5 * SECOND, |got| got.frame_type == 2)
            .await
            .expect("the box's write did not go through after the FIN")
            .pop()
            .unwrap();
        assert_eq!(more.payload, b"after");
    }
}
