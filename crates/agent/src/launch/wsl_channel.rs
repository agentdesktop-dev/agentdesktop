//! The daemon's end of a launch's channel: the name of the per-launch pipe,
//! who is admitted on it, and the serving of the channel (reports, streams,
//! the ways it ends).

// The daemon serves these channels on Windows only; elsewhere the code is
// built for its tests.
#![cfg_attr(not(windows), allow(dead_code))]

use std::sync::Arc;
use std::time::Duration;

use agentdesktop_core::model::{WslLaunchEnded, WslLaunchStarted};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::channel::{Ending, GoawayReason, Mux, Role, Stream, StreamKind};
use crate::llm_proxy::REVOCATION_POLL;

/// The prefix of every launch's pipe name.
const PIPE_PREFIX: &str = r"\\.\pipe\agentdesktop-wsl-";
/// A pause after a failed `connect`, so a pipe that keeps failing does not
/// spin until the admission deadline.
const CONNECT_RETRY: Duration = Duration::from_millis(50);
/// `agentUse` reports logged per second and launch; the rest are counted.
const AGENT_USE_LOGGED_PER_SECOND: u32 = 20;

/// The name of the per-launch pipe: it follows from the launch id, the grant
/// does not carry it.
pub(crate) fn channel_pipe_name(launch_id: &str) -> String {
    format!("{PIPE_PREFIX}{launch_id}")
}

/// The SDDL of the per-launch pipe: the daemon's own pattern for a user-mode
/// pipe, with no ACE for an AppContainer.
pub(crate) fn channel_pipe_sddl(daemon_sid: &str) -> String {
    super::user_mode_pipe_sddl(daemon_sid)
}

/// Creates the launch's pipe: the first instance of its name (a name that
/// exists is a squat and fails), the only instance (`max_instances(1)`), no
/// remote clients, under [`channel_pipe_sddl`].
#[cfg(windows)]
pub(crate) fn create_channel_pipe(
    launch_id: &str,
    daemon_sid: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    windows_pipe::create(
        &channel_pipe_name(launch_id),
        &channel_pipe_sddl(daemon_sid),
    )
}

/// How long the client has to connect after the grant.
pub(crate) const ADMIT_WAIT: Duration = Duration::from_secs(10);

/// One instance of the per-launch pipe, as the admission logic uses it. On
/// Windows it is the named pipe server; a test supplies a fake.
#[async_trait::async_trait]
pub(crate) trait PipeServer: Send {
    /// Waits for a client to connect.
    async fn connect(&mut self) -> std::io::Result<()>;
    /// The pid of the connected client (`GetNamedPipeClientProcessId`).
    fn client_pid(&self) -> std::io::Result<u32>;
    /// Drops the connected client; the instance can `connect` again.
    fn disconnect(&mut self) -> std::io::Result<()>;
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AdmitError {
    /// No admitted connection within [`ADMIT_WAIT`].
    Timeout,
    /// The instance could not be used again and could not be replaced.
    Rebind(std::io::ErrorKind),
}

/// Waits for the launch's client: a connection whose pid is `expected_pid`.
/// Another pid is logged and disconnected, and the same instance is used
/// again, so the name is never free for another process while the launch
/// waits. When the instance cannot be used again, `rebind` makes a new one
/// (with the first-instance flag); if that fails the launch is refused.
pub(crate) async fn admit_client<P, R>(
    pipe: P,
    expected_pid: u32,
    mut rebind: R,
) -> Result<P, AdmitError>
where
    P: PipeServer,
    R: FnMut() -> std::io::Result<P> + Send,
{
    let deadline = tokio::time::Instant::now() + ADMIT_WAIT;
    let mut pipe = pipe;
    loop {
        let connected = match tokio::time::timeout_at(deadline, pipe.connect()).await {
            Err(_) => return Err(AdmitError::Timeout),
            Ok(connected) => connected,
        };
        match connected {
            Ok(()) => match pipe.client_pid() {
                Ok(pid) if pid == expected_pid => return Ok(pipe),
                Ok(pid) => {
                    tracing::warn!(
                        pid,
                        "WSL channel pipe: a process other than the launch's client connected; disconnected"
                    );
                }
                Err(error) => {
                    tracing::warn!(%error, "WSL channel pipe: the pid of a connected process could not be read; disconnected");
                }
            },
            Err(error) => {
                tracing::debug!(%error, "WSL channel pipe: connect failed");
                if tokio::time::timeout_at(deadline, tokio::time::sleep(CONNECT_RETRY))
                    .await
                    .is_err()
                {
                    return Err(AdmitError::Timeout);
                }
            }
        }
        if pipe.disconnect().is_err() {
            // The name is free between the drop and the new bind; a process
            // that takes it makes the bind fail, and the launch is refused.
            drop(pipe);
            pipe = rebind().map_err(|error| AdmitError::Rebind(error.kind()))?;
        }
    }
}

/// What the daemon does with a launch's reports and its end.
pub(crate) trait ChannelHost: Send + Sync {
    /// `REPORT started` (the first one).
    fn started(&self, started: WslLaunchStarted);
    /// `REPORT ended` (the first one): the exit is recorded.
    fn ended(&self, ended: WslLaunchEnded);
    /// Whether the launch's session is still live.
    fn session_live(&self) -> bool;
    /// The channel ended without an `ended` report: the launch exited
    /// without a code.
    fn lost(&self);
}

/// Serves the streams the helper opens: the relay entry for `relay`, the ssh
/// agent broker for `agent`.
pub(crate) trait StreamServer: Send + Sync {
    fn serve(&self, kind: StreamKind, stream: Stream);
}

/// How [`serve_channel`] ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChannelEnd {
    /// `ended` was reported, answered, and the channel closed.
    Ended,
    /// The helper's side went away or broke a rule.
    Lost(Ending),
    /// The session was revoked.
    Revoked,
    /// The daemon is stopping.
    Stopping,
}

/// Serves one launch's channel on `io` until it ends: reports go to `host`
/// and are answered, streams to `streams`, the session is checked every
/// `REVOCATION_POLL`, and `stopping` ends the channel with `GOAWAY
/// stopping`.
pub(crate) async fn serve_channel<IO>(
    io: IO,
    launch_id: &str,
    host: Arc<dyn ChannelHost>,
    streams: Arc<dyn StreamServer>,
    stopping: tokio::sync::oneshot::Receiver<()>,
) -> ChannelEnd
where
    IO: AsyncRead + AsyncWrite + Send + 'static,
{
    let mux = Mux::start(io, Role::Daemon, launch_id);
    let mut stopping = stopping;
    let mut stop_armed = true;
    let mut poll = tokio::time::interval(REVOCATION_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut reports = Reports::new(launch_id);
    let end = loop {
        tokio::select! {
            // Reports first: one that arrived just before the pipe ended is
            // still applied.
            biased;
            report = mux.next_report() => {
                let Some(report) = report else { break None };
                if reports.handle(report, &mux, host.as_ref()) {
                    // What came behind `ended` is answered before the GOAWAY.
                    reports.take_queued(&mux, host.as_ref());
                    mux.goaway(GoawayReason::Ended);
                    break Some(ChannelEnd::Ended);
                }
            }
            stop = &mut stopping, if stop_armed => {
                if stop.is_ok() {
                    mux.goaway(GoawayReason::Stopping);
                    break Some(ChannelEnd::Stopping);
                }
                // Nobody will ask any more.
                stop_armed = false;
            }
            accepted = mux.accept() => {
                let Some((kind, stream)) = accepted else { break None };
                tracing::debug!(launch_id, stream = stream.id(), ?kind, "WSL channel: stream opened");
                streams.serve(kind, stream);
            }
            _ = poll.tick() => {
                if !host.session_live() {
                    mux.revoke();
                    break Some(ChannelEnd::Revoked);
                }
            }
        }
    };
    // Reports received before the channel ended count, however it ended: an
    // `ended` among them records the exit.
    let ended = reports.take_queued(&mux, host.as_ref());
    // The pipe is closed once this returns, even when the peer reads nothing.
    let ending = mux.closed().await;
    let end = end.unwrap_or(if ended {
        ChannelEnd::Ended
    } else {
        ChannelEnd::Lost(ending)
    });
    match &end {
        ChannelEnd::Ended => {}
        ChannelEnd::Lost(ending) => {
            tracing::info!(
                launch_id,
                ?ending,
                "WSL channel ended without an end report; the launch exited without a code"
            );
            host.lost();
        }
        ChannelEnd::Revoked | ChannelEnd::Stopping => host.lost(),
    }
    end
}

/// The state of a launch's reports: one `started`, then one `ended`.
struct Reports {
    launch_id: String,
    started: bool,
    ended: bool,
    agent_use_second: Option<tokio::time::Instant>,
    agent_use_logged: u32,
    agent_use_skipped: u32,
}

impl Reports {
    fn new(launch_id: &str) -> Self {
        Self {
            launch_id: launch_id.to_owned(),
            started: false,
            ended: false,
            agent_use_second: None,
            agent_use_logged: 0,
            agent_use_skipped: 0,
        }
    }

    /// Applies one report and answers it. Returns true once `ended` was
    /// recorded.
    fn handle(&mut self, report: serde_json::Value, mux: &Mux, host: &dyn ChannelHost) -> bool {
        let refuse = |message: &str| mux.ack(serde_json::json!({"error": message}));
        if self.ended {
            refuse("the launch has ended already");
            return false;
        }
        if let Some(started) = report.get("started") {
            if self.started {
                refuse("started was reported already");
                return false;
            }
            match serde_json::from_value::<WslLaunchStarted>(started.clone()) {
                Ok(started) => {
                    self.started = true;
                    host.started(started);
                    mux.ack(serde_json::json!({"ok": true}));
                }
                Err(error) => refuse(&format!("started is malformed: {error}")),
            }
            return false;
        }
        if let Some(ended) = report.get("ended") {
            return match serde_json::from_value::<WslLaunchEnded>(ended.clone()) {
                Ok(ended) => {
                    self.ended = true;
                    host.ended(ended);
                    mux.ack(serde_json::json!({"ok": true}));
                    true
                }
                Err(error) => {
                    refuse(&format!("ended is malformed: {error}"));
                    false
                }
            };
        }
        if report.get("agentUse").is_some() {
            self.agent_use(&report);
            return false;
        }
        tracing::debug!(launch_id = %self.launch_id, "WSL channel: a report of an unknown kind was ignored");
        false
    }

    /// Applies the reports already received, without waiting for more.
    /// Returns whether `ended` was among them.
    fn take_queued(&mut self, mux: &Mux, host: &dyn ChannelHost) -> bool {
        let mut ended = false;
        while let Some(report) = mux.queued_report() {
            ended |= self.handle(report, mux, host);
        }
        ended
    }

    /// Logs `agentUse` at a bounded rate, counting what it does not log.
    fn agent_use(&mut self, report: &serde_json::Value) {
        let now = tokio::time::Instant::now();
        let new_second = self
            .agent_use_second
            .is_none_or(|since| now.duration_since(since) >= Duration::from_secs(1));
        if new_second {
            if self.agent_use_skipped > 0 {
                tracing::info!(launch_id = %self.launch_id, skipped = self.agent_use_skipped, "WSL launch: ssh agent use reports not logged");
            }
            self.agent_use_second = Some(now);
            self.agent_use_logged = 0;
            self.agent_use_skipped = 0;
        }
        if self.agent_use_logged < AGENT_USE_LOGGED_PER_SECOND {
            self.agent_use_logged += 1;
            tracing::info!(launch_id = %self.launch_id, report = %report["agentUse"], "WSL launch: ssh agent use, as its helper reports");
        } else {
            self.agent_use_skipped += 1;
        }
    }
}

/// What a launch's channel needs from the daemon besides its pipe.
pub(crate) struct ChannelLaunch {
    pub(crate) launch_id: String,
    /// The client process the grant went to; the only one admitted.
    pub(crate) client_pid: u32,
    pub(crate) host: Arc<dyn ChannelHost>,
    pub(crate) streams: Arc<dyn StreamServer>,
    pub(crate) stopping: tokio::sync::oneshot::Receiver<()>,
}

/// Creates a launch's pipe and serves its channel in a task of its own. A
/// seam: the Windows daemon uses named pipes, a test a fake.
pub(crate) trait ChannelPipes: Send + Sync {
    /// Creates the pipe now (a name that exists already is an error and
    /// nothing is served), then admits the client and serves the channel
    /// in the background. A client that does not come in time, or a pipe
    /// that cannot be kept, ends the launch through `host.lost()`.
    fn serve(&self, launch: ChannelLaunch) -> std::io::Result<()>;
}

/// The daemon's named pipes. Elsewhere than Windows there are no such
/// launches.
pub(crate) struct OsChannelPipes {
    /// The daemon's own SID: the pipe's owner and only user.
    pub(crate) daemon_sid: Option<String>,
}

#[cfg(not(windows))]
impl ChannelPipes for OsChannelPipes {
    fn serve(&self, _launch: ChannelLaunch) -> std::io::Result<()> {
        let _ = &self.daemon_sid;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "launches in WSL distros need the Windows daemon",
        ))
    }
}

#[cfg(windows)]
impl ChannelPipes for OsChannelPipes {
    fn serve(&self, launch: ChannelLaunch) -> std::io::Result<()> {
        let Some(daemon_sid) = self.daemon_sid.clone() else {
            return Err(std::io::Error::other(
                "the daemon's own SID is unknown; cannot scope the launch's pipe",
            ));
        };
        let pipe = create_channel_pipe(&launch.launch_id, &daemon_sid)?;
        tracing::info!(launch_id = %launch.launch_id, pipe = %channel_pipe_name(&launch.launch_id), "WSL channel pipe created");
        tokio::spawn(async move {
            let rebind = || create_channel_pipe(&launch.launch_id, &daemon_sid);
            match admit_client(pipe, launch.client_pid, rebind).await {
                Ok(pipe) => {
                    serve_channel(
                        pipe,
                        &launch.launch_id,
                        launch.host,
                        launch.streams,
                        launch.stopping,
                    )
                    .await;
                }
                Err(error) => {
                    tracing::warn!(launch_id = %launch.launch_id, ?error, "WSL channel: the launch's client did not connect; the launch ends");
                    launch.host.lost();
                }
            }
        });
        Ok(())
    }
}

#[cfg(windows)]
mod windows_pipe {
    use std::os::windows::io::AsRawHandle;

    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

    use crate::windows_security::SecurityDescriptor;

    /// The first and only instance of `name`, local clients only, under
    /// `sddl`. A name that exists already fails (`ERROR_ACCESS_DENIED`).
    pub(super) fn create(name: &str, sddl: &str) -> std::io::Result<NamedPipeServer> {
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(true)
            .max_instances(1)
            .reject_remote_clients(true);
        let descriptor = SecurityDescriptor::from_sddl(sddl).map_err(std::io::Error::other)?;
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        // SAFETY: attributes and its descriptor remain valid for the
        // duration of CreateNamedPipeW and are released only after the call
        // returns (the daemon.rs bind_named_pipe idiom).
        unsafe {
            options.create_with_security_attributes_raw(
                name,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
        }
    }

    #[async_trait::async_trait]
    impl super::PipeServer for NamedPipeServer {
        async fn connect(&mut self) -> std::io::Result<()> {
            NamedPipeServer::connect(self).await
        }

        fn client_pid(&self) -> std::io::Result<u32> {
            let mut pid = 0u32;
            // SAFETY: the handle is a connected pipe instance; `pid` is a
            // valid out-parameter.
            let ok = unsafe { GetNamedPipeClientProcessId(self.as_raw_handle() as _, &mut pid) };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(pid)
        }

        fn disconnect(&mut self) -> std::io::Result<()> {
            NamedPipeServer::disconnect(self)
        }
    }
}

#[cfg(test)]
mod tests;
