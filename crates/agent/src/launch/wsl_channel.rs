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
/// A pause after a failed `connect` or bind, so a pipe that keeps failing
/// does not spin until the admission deadline.
const CONNECT_RETRY: Duration = Duration::from_millis(50);
/// How long a new instance may fail to bind after the old one was dropped:
/// the old handle closes only once its cancelled read has completed, which
/// the runtime handles shortly after the drop.
const REBIND_WAIT: Duration = Duration::from_secs(1);
/// A pause between two binds: short, since the name is free meanwhile.
const REBIND_RETRY: Duration = Duration::from_millis(2);
/// `agentUse` reports other than signs logged per second and launch; the
/// rest are counted. Sign reports are always logged.
const AGENT_USE_LOGGED_PER_SECOND: u32 = 20;
/// Sign reports logged one by one per second and launch; the rest are
/// counted by key and outcome.
const SIGNS_LOGGED_PER_SECOND: u32 = 100;
/// The keys signs are counted by; further keys are counted as `other`.
const SIGNS_COUNTED_KEYS: usize = 256;
/// The largest count a coalesced `agentUse` report may carry.
const AGENT_USE_MAX_COUNT: u64 = 1 << 32;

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
    /// Drops the connected client, discarding what it wrote.
    fn disconnect(&mut self) -> std::io::Result<()>;
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AdmitError {
    /// No admitted connection within [`ADMIT_WAIT`].
    Timeout,
    /// No new instance could be bound (a process took the name).
    Rebind(std::io::ErrorKind),
}

/// Waits for the launch's client: a connection whose pid is `expected_pid`.
/// Any other outcome of a `connect` (another pid, an unreadable pid, an
/// error) is logged, the instance is disconnected and dropped, and `rebind`
/// makes a new one (with the first-instance flag, so a process that took the
/// name in between makes the bind fail and the launch is refused).
///
/// An instance is never connected twice: the runtime starts a read as soon
/// as a client connects and keeps its outcome (the refused peer's bytes, or
/// the error that `disconnect` gave it) in the instance, where the next
/// client's first read would find it.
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
        let failed = match connected {
            Ok(()) => match pipe.client_pid() {
                Ok(pid) if pid == expected_pid => return Ok(pipe),
                Ok(pid) => {
                    tracing::warn!(
                        pid,
                        "WSL channel pipe: a process other than the launch's client connected; disconnected"
                    );
                    false
                }
                Err(error) => {
                    tracing::warn!(%error, "WSL channel pipe: the pid of a connected process could not be read; disconnected");
                    false
                }
            },
            Err(error) => {
                // For example a client that came and went before the
                // connect (`ERROR_NO_DATA`).
                tracing::debug!(%error, "WSL channel pipe: connect failed");
                true
            }
        };
        if let Err(error) = pipe.disconnect() {
            tracing::debug!(%error, "WSL channel pipe: disconnect failed; the instance is dropped anyway");
        }
        drop(pipe);
        // The name is free until the new instance exists; the client tries
        // again on a name it does not find.
        pipe = rebind_within(deadline, &mut rebind).await?;
        if failed && !pause_until(deadline, CONNECT_RETRY).await {
            return Err(AdmitError::Timeout);
        }
    }
}

/// Binds a new instance, trying again for up to [`REBIND_WAIT`] (never past
/// `deadline`) while the dropped one still holds the name.
async fn rebind_within<P, R>(
    deadline: tokio::time::Instant,
    rebind: &mut R,
) -> Result<P, AdmitError>
where
    R: FnMut() -> std::io::Result<P> + Send,
{
    let until = deadline.min(tokio::time::Instant::now() + REBIND_WAIT);
    loop {
        match rebind() {
            Ok(pipe) => return Ok(pipe),
            Err(error) => {
                if tokio::time::Instant::now() + REBIND_RETRY > until {
                    return Err(AdmitError::Rebind(error.kind()));
                }
                tracing::debug!(%error, "WSL channel pipe: a new instance could not be bound yet");
                tokio::time::sleep(REBIND_RETRY).await;
            }
        }
    }
}

/// Sleeps `pause` unless that passes `deadline`; false when it would.
async fn pause_until(deadline: tokio::time::Instant, pause: Duration) -> bool {
    tokio::time::timeout_at(deadline, tokio::time::sleep(pause))
        .await
        .is_ok()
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
    /// The channel ended because the launch's session ended (revoked or
    /// expired): the launch exited without a code, for that reason.
    fn revoked(&self) {
        self.lost();
    }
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
    reports.log_skipped();
    reports.log_open_signs();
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
        ChannelEnd::Revoked => {
            tracing::info!(
                launch_id,
                "WSL launch: its session was revoked or expired; the channel ended"
            );
            host.revoked();
        }
        ChannelEnd::Stopping => host.lost(),
    }
    end
}

/// The state of a launch's reports: one `started`, then one `ended`.
struct Reports {
    launch_id: String,
    started: bool,
    ended: bool,
    /// The clock second (as the log's timestamps show it) of the budgets.
    agent_use_second: Option<u64>,
    agent_use_logged: u32,
    agent_use_skipped: u32,
    signs_second: Option<u64>,
    signs_logged: u32,
    /// Signs not logged one by one, counted by key and outcome.
    signs_counted: std::collections::BTreeMap<(String, String), u64>,
    /// Signs of distro keys the helper said it started and has not yet
    /// reported as done, by key.
    signs_open: std::collections::BTreeMap<String, u64>,
    /// The keys whose open signs are counted under `other`, with their
    /// counts, so that only their outcomes take them off it.
    signs_open_other: std::collections::BTreeMap<String, u64>,
    #[cfg(test)]
    origin: tokio::time::Instant,
}

/// The keys whose open signs are kept apart under `other`.
const SIGNS_OPEN_OTHER_KEYS: usize = 1024;

/// The outcomes a sign report can have; any other text is counted as
/// `other`.
const SIGN_DECISIONS: [&str; 4] = ["allow", "agent_refused", "upstream_unreachable", "canceled"];

impl Reports {
    fn new(launch_id: &str) -> Self {
        Self {
            launch_id: launch_id.to_owned(),
            started: false,
            ended: false,
            agent_use_second: None,
            agent_use_logged: 0,
            agent_use_skipped: 0,
            signs_second: None,
            signs_logged: 0,
            signs_counted: std::collections::BTreeMap::new(),
            signs_open: std::collections::BTreeMap::new(),
            signs_open_other: std::collections::BTreeMap::new(),
            #[cfg(test)]
            origin: tokio::time::Instant::now(),
        }
    }

    /// The second of the clock the log lines are stamped with, so that a
    /// bound "per second" holds per second of the log.
    #[cfg(not(test))]
    fn second(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }

    /// In tests, seconds of tokio's clock since these reports began.
    #[cfg(test)]
    fn second(&self) -> u64 {
        self.origin.elapsed().as_secs()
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

    /// Logs `agentUse`: every sign; other uses at a bounded rate, counting
    /// what is not logged.
    fn agent_use(&mut self, report: &serde_json::Value) {
        let Some(used) = AgentUse::from_report(&report["agentUse"]) else {
            tracing::debug!(launch_id = %self.launch_id, "WSL channel: a malformed agentUse report was ignored");
            return;
        };
        let second = self.second();
        if used.op == "sign_request" && used.decision == "started" {
            // Not logged: remembered until its outcome comes, so that a sign
            // still open when the channel ends is logged then.
            // A key named `other` is kept apart like any key past the bound,
            // so that it cannot take down the bucket of those.
            if used.key != "other"
                && (self.signs_open.len() < SIGNS_COUNTED_KEYS
                    || self.signs_open.contains_key(&used.key))
            {
                *self.signs_open.entry(used.key.clone()).or_default() += used.count;
            } else if self.signs_open_other.len() < SIGNS_OPEN_OTHER_KEYS
                || self.signs_open_other.contains_key(&used.key)
            {
                *self.signs_open_other.entry(used.key.clone()).or_default() += used.count;
                *self.signs_open.entry("other".to_owned()).or_default() += used.count;
            } else {
                tracing::debug!(launch_id = %self.launch_id, "WSL channel: a sign start beyond the bound of open keys was not kept");
            }
            return;
        }
        if used.op == "sign_request" && used.decision != "refuse" {
            self.sign_done(&used.key, used.count);
            // Every sign is logged or counted: one by one up to a bound
            // each second, the rest by key and outcome, written the next
            // second and when the channel ends.
            if self.signs_second != Some(second) {
                self.log_counted_signs();
                self.signs_second = Some(second);
                self.signs_logged = 0;
            }
            if self.signs_logged >= SIGNS_LOGGED_PER_SECOND {
                let decision = if SIGN_DECISIONS.contains(&used.decision.as_str()) {
                    used.decision.clone()
                } else {
                    "other".to_owned()
                };
                let mut kind = (used.key.clone(), decision);
                if self.signs_counted.len() >= SIGNS_COUNTED_KEYS
                    && !self.signs_counted.contains_key(&kind)
                {
                    // Past the bound, one bucket for everything.
                    kind = ("other".to_owned(), "other".to_owned());
                }
                *self.signs_counted.entry(kind).or_default() += used.count;
                return;
            }
            self.signs_logged += 1;
        } else {
            if self.agent_use_second != Some(second) {
                self.log_skipped();
                self.agent_use_second = Some(second);
                self.agent_use_logged = 0;
            }
            if self.agent_use_logged >= AGENT_USE_LOGGED_PER_SECOND {
                self.agent_use_skipped += 1;
                return;
            }
            self.agent_use_logged += 1;
        }
        // The source and the launch are the daemon's own; what the helper
        // reported is cleaned text, quoted, so it can neither start a line
        // nor pass for another field. A refusal, a notice or an event of the
        // box's agent socket is the helper's own, not the distro agent's.
        let source = if used.decision == "refuse"
            || used.decision == "rate_limited"
            || used.op == "connection"
            || matches!(used.decision.as_str(), "no_allowed_key" | "list_cut")
        {
            "helper"
        } else {
            "distro"
        };
        let request = used
            .op
            .strip_prefix("refused:")
            .and_then(|number| number.parse::<u8>().ok())
            .map(crate::launch::ssh::agent_message_name);
        // The routine session-bind refusal is named as the broker names it
        // for launches on Windows and Linux; its key is no key.
        let session_bind = request == Some("extension") && used.key == "session-bind@openssh.com";
        let (request, key) = if session_bind {
            (Some("extension:session-bind@openssh.com"), "-")
        } else {
            (request, used.key.as_str())
        };
        match request {
            Some(request) => tracing::info!(
                launch_id = %self.launch_id,
                source,
                op_name = ?used.op,
                request,
                decision = ?used.decision,
                key = ?key,
                count = used.count,
                "WSL launch: ssh agent use, as its helper reports"
            ),
            None => tracing::info!(
                launch_id = %self.launch_id,
                source,
                op_name = ?used.op,
                decision = ?used.decision,
                key = ?used.key,
                count = used.count,
                "WSL launch: ssh agent use, as its helper reports"
            ),
        }
    }

    /// A sign of `key` ended: it is no longer open.
    fn sign_done(&mut self, key: &str, count: u64) {
        // `other` is taken down only by an outcome of a key counted there.
        let (key, count) = if self.signs_open.contains_key(key) && key != "other" {
            (key, count)
        } else if let Some(open) = self.signs_open_other.get_mut(key) {
            let done = count.min(*open);
            *open -= done;
            if *open == 0 {
                self.signs_open_other.remove(key);
            }
            ("other", done)
        } else {
            return;
        };
        if let Some(open) = self.signs_open.get_mut(key) {
            *open = open.saturating_sub(count);
            if *open == 0 {
                self.signs_open.remove(key);
            }
        }
    }

    /// Logs the signs of distro keys still open when the channel ends (the
    /// session was revoked, the daemon stops, the helper went away): the
    /// helper can no longer say how they ended.
    fn log_open_signs(&mut self) {
        for (key, count) in std::mem::take(&mut self.signs_open) {
            tracing::info!(
                launch_id = %self.launch_id,
                source = "distro",
                op_name = ?"sign_request",
                decision = ?"canceled",
                key = ?key,
                count,
                "WSL launch: ssh agent use, as its helper reports, open when the channel ended"
            );
        }
    }

    /// Logs the signs counted and not logged one by one, one line per key
    /// and outcome.
    fn log_counted_signs(&mut self) {
        for ((key, decision), count) in std::mem::take(&mut self.signs_counted) {
            tracing::info!(
                launch_id = %self.launch_id,
                source = "distro",
                op_name = ?"sign_request",
                decision = ?decision,
                key = ?key,
                count,
                "WSL launch: ssh agent use, as its helper reports, counted"
            );
        }
    }

    /// Logs the count of `agentUse` reports not logged since the last time,
    /// if any: on the next second, and when the channel ends.
    fn log_skipped(&mut self) {
        self.log_counted_signs();
        if self.agent_use_skipped > 0 {
            tracing::info!(launch_id = %self.launch_id, skipped = self.agent_use_skipped, "WSL launch: ssh agent use reports not logged");
            self.agent_use_skipped = 0;
        }
    }
}

/// An `agentUse` report as the daemon logs it: three texts, each cleaned of
/// control, invisible and direction-changing characters and cut short, and
/// how many uses it stands for (the helper coalesces lists). Nothing else
/// the report carries is read.
struct AgentUse {
    op: String,
    key: String,
    decision: String,
    count: u64,
}

impl AgentUse {
    /// `None` unless the report is an object whose `op`, `key` and
    /// `decision` are strings and whose `count` is a whole number from 1 up
    /// to a bound, where present.
    fn from_report(value: &serde_json::Value) -> Option<Self> {
        let object = value.as_object()?;
        let text = |name: &str| -> Option<String> {
            match object.get(name) {
                None => Some("-".to_owned()),
                Some(serde_json::Value::String(text)) => {
                    let cleaned = super::wsl_scan::reported(text);
                    Some(if cleaned.is_empty() {
                        "-".to_owned()
                    } else {
                        cleaned
                    })
                }
                Some(_) => None,
            }
        };
        let count = match object.get("count") {
            None => 1,
            Some(count) => count
                .as_u64()
                .filter(|count| (1..=AGENT_USE_MAX_COUNT).contains(count))?,
        };
        Some(Self {
            op: text("op")?,
            key: text("key")?,
            decision: text("decision")?,
            count,
        })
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
