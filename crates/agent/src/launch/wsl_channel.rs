//! The daemon's end of a launch's channel: the name of the per-launch pipe,
//! who is admitted on it, and the serving of the channel (reports, streams,
//! the ways it ends).

use std::sync::Arc;
use std::time::Duration;

use agentdesktop_core::model::{WslLaunchEnded, WslLaunchStarted};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::channel::{Ending, Stream, StreamKind};

/// The name of the per-launch pipe: it follows from the launch id, the grant
/// does not carry it.
// STUB (tests first)
pub(crate) fn channel_pipe_name(_launch_id: &str) -> String {
    String::new()
}

/// The SDDL of the per-launch pipe: the daemon's own pattern for a user-mode
/// pipe, with no ACE for an AppContainer.
// STUB (tests first)
pub(crate) fn channel_pipe_sddl(_daemon_sid: &str) -> String {
    String::new()
}

/// Creates the launch's pipe: the first instance of its name (a name that
/// exists is a squat and fails), the only instance (`max_instances(1)`), no
/// remote clients, under [`channel_pipe_sddl`].
#[cfg(windows)]
// STUB (tests first)
pub(crate) fn create_channel_pipe(
    _launch_id: &str,
    _daemon_sid: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    Err(std::io::Error::other("not implemented"))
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
// STUB (tests first): admits without a connection.
pub(crate) async fn admit_client<P, R>(
    pipe: P,
    _expected_pid: u32,
    _rebind: R,
) -> Result<P, AdmitError>
where
    P: PipeServer,
    R: FnMut() -> std::io::Result<P> + Send,
{
    Ok(pipe)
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
// STUB (tests first): returns at once.
pub(crate) async fn serve_channel<IO>(
    _io: IO,
    _launch_id: &str,
    _host: Arc<dyn ChannelHost>,
    _streams: Arc<dyn StreamServer>,
    _stopping: tokio::sync::oneshot::Receiver<()>,
) -> ChannelEnd
where
    IO: AsyncRead + AsyncWrite + Send + 'static,
{
    ChannelEnd::Ended
}

#[cfg(test)]
mod tests;
