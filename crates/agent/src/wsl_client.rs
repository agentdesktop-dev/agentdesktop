//! The Windows client of a launch in a WSL distro: a byte pump between the
//! helper's stdio (a pair of pipes through interop) and one connection to
//! the launch's named pipe at the daemon.

use std::future::Future;
use std::io::{Read, Write};
use std::time::Duration;

use agentdesktop_core::model::WslLaunchGrant;
use tokio::io::{AsyncRead, AsyncWrite};

/// What the client prints when the daemon's grant carries no channel.
pub(crate) const OLD_DAEMON_MESSAGE: &str =
    "the Windows agentdesktop daemon is older than this client; restart it after the update";

/// How long the client waits for a pipe that is busy.
pub(crate) const PIPE_BUSY_LIMIT: Duration = Duration::from_secs(5);

/// `ERROR_PIPE_BUSY`: every instance of the pipe is in use.
pub(crate) const ERROR_PIPE_BUSY: i32 = 231;

/// A refusal of the grant request: the status and the message the helper is
/// shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GrantFailure {
    pub(crate) status: u16,
    pub(crate) message: String,
}

/// Opens the pipe with `open`. A busy pipe is tried again for up to
/// [`PIPE_BUSY_LIMIT`]; `NotFound` (the launch is gone) and
/// `PermissionDenied` (the pipe is not ours) are not tried again.
// STUB (tests first): one attempt.
pub(crate) async fn open_with_retry<P, F, Fut>(mut open: F) -> std::io::Result<P>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::io::Result<P>>,
{
    open().await
}

/// Moves bytes between `stdin` and `pipe`, and `pipe` and `stdout`, until
/// one side ends; returns the exit code: 0 when stdin ended (what was read
/// is written to the pipe first, then the pipe is closed; the stdout thread
/// is never waited for), 3 when the pipe ended or failed (what was read is
/// written to stdout, for at most a second).
// STUB (tests first): ends at once, as if the pipe had ended.
pub(crate) async fn pump<I, O, P>(_stdin: I, _stdout: O, _pipe: P) -> i32
where
    I: Read + Send + 'static,
    O: Write + Send + 'static,
    P: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    3
}

/// The whole client: asks for the grant, checks it names a channel, opens
/// the pipe `open_pipe(launch_id)`, and only then prints the grant line on
/// `stdout`; after it only channel bytes pass. A refusal, an older daemon or
/// a pipe that cannot be opened prints `{"error":{"status":..,"message":..}}`
/// instead and returns 1. Otherwise the code of [`pump`].
// STUB (tests first): prints nothing.
pub(crate) async fn launch<G, GF, O, OF, P, I, W>(
    _request_grant: G,
    _open_pipe: O,
    _stdin: I,
    _stdout: W,
) -> i32
where
    G: FnOnce() -> GF,
    GF: Future<Output = Result<WslLaunchGrant, GrantFailure>>,
    O: FnOnce(String) -> OF,
    OF: Future<Output = std::io::Result<P>>,
    P: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    I: Read + Send + 'static,
    W: Write + Send + 'static,
{
    0
}

#[cfg(test)]
mod tests;
