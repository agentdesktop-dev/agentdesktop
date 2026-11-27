//! The multiplexer: streams with credit over one byte stream, with one
//! reader and one writer task on the halves it is given.

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::codec::{GoawayReason, Rule, StreamKind};

/// Which end of the channel this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// The helper in the distro: opens streams, sends reports.
    Helper,
    /// The daemon: admits streams, answers reports, ends the channel.
    Daemon,
}

/// How the channel ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ending {
    /// The daemon said so.
    GoAway(GoawayReason),
    /// The other side closed without a word.
    Eof,
    /// A rule was broken, by the peer.
    Protocol(Rule),
    /// The pipe failed.
    Io(std::io::ErrorKind),
}

/// What one stream holds right now: the counters the bound is checked on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StreamStats {
    /// What this side may still send before the peer returns credit.
    pub(crate) send_credit: i64,
    /// Bytes `poll_write` took that are not on the wire yet.
    pub(crate) queued: usize,
    /// Bytes received that the consumer has not read.
    pub(crate) received: usize,
}

/// One end of a stream. Reads end at the peer's `FIN`; `poll_shutdown`
/// sends `FIN`; dropping it without a shutdown resets the stream.
pub(crate) struct Stream {
    id: u32,
}

impl Stream {
    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    /// A handle that reads the counters of this stream while the stream
    /// itself is in use elsewhere.
    pub(crate) fn probe(&self) -> Probe {
        Probe { id: self.id }
    }

    /// The reason of the `RST` that ended the stream, when one did.
    // STUB (tests first)
    pub(crate) fn reset_reason(&self) -> Option<u8> {
        None
    }

    // STUB (tests first)
    pub(crate) fn stats(&self) -> StreamStats {
        StreamStats {
            send_credit: 0,
            queued: 0,
            received: 0,
        }
    }
}

// STUB (tests first): the real one sends `RST cancelled` unless the stream
// was shut down.
impl Drop for Stream {
    fn drop(&mut self) {}
}

/// The counters of one stream, readable from anywhere.
#[derive(Clone)]
pub(crate) struct Probe {
    id: u32,
}

impl Probe {
    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    // STUB (tests first)
    pub(crate) fn stats(&self) -> StreamStats {
        StreamStats {
            send_credit: 0,
            queued: 0,
            received: 0,
        }
    }
}

// STUB (tests first): reads end at once, writes are swallowed.
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// One end of the channel.
pub(crate) struct Mux {
    role: Role,
    next_id: std::sync::atomic::AtomicU64,
}

impl Mux {
    /// Starts the reader and writer tasks on `io` (which must be used inside
    /// a tokio runtime). The helper's `HELLO` carries `launch_id`, the
    /// daemon's reader checks it.
    pub(crate) fn start<IO>(io: IO, role: Role, launch_id: &str) -> Mux
    where
        IO: AsyncRead + AsyncWrite + Send + 'static,
    {
        Mux::start_with(io, role, launch_id, 1)
    }

    /// `start`, with the first stream id the helper will use (odd): for the
    /// test of the end of the id space.
    // STUB (tests first): no tasks are started.
    pub(crate) fn start_with<IO>(_io: IO, role: Role, _launch_id: &str, first_stream: u32) -> Mux
    where
        IO: AsyncRead + AsyncWrite + Send + 'static,
    {
        Mux {
            role,
            next_id: std::sync::atomic::AtomicU64::new(u64::from(first_stream)),
        }
    }

    /// Waits for the peer's `HELLO`. The caller sets its own time limit.
    // STUB (tests first)
    pub(crate) async fn ready(&self) -> Result<(), Ending> {
        Ok(())
    }

    /// Opens a stream (helper). Fails once the channel has ended, or when
    /// the highest id has been used.
    // STUB (tests first)
    pub(crate) fn open(&self, _kind: StreamKind) -> Result<Stream, Ending> {
        let id = self
            .next_id
            .fetch_add(2, std::sync::atomic::Ordering::SeqCst);
        Ok(Stream { id: id as u32 })
    }

    /// The next stream the peer opened and this side admitted (daemon).
    /// `None` once the channel has ended. Streams over the limit or of an
    /// unknown kind are answered with `RST` and never appear here.
    // STUB (tests first)
    pub(crate) async fn accept(&self) -> Option<(StreamKind, Stream)> {
        let _ = self.role;
        None
    }

    /// Sends a report (helper).
    // STUB (tests first)
    pub(crate) fn report(&self, _value: serde_json::Value) -> Result<(), Ending> {
        Ok(())
    }

    /// The next report the helper sent (daemon); `None` at the end.
    // STUB (tests first)
    pub(crate) async fn next_report(&self) -> Option<serde_json::Value> {
        None
    }

    /// Answers a report (daemon).
    // STUB (tests first)
    pub(crate) fn ack(&self, _value: serde_json::Value) {}

    /// The next answer the daemon sent (helper); `None` at the end.
    // STUB (tests first)
    pub(crate) async fn next_ack(&self) -> Option<serde_json::Value> {
        None
    }

    /// Ends the channel (daemon): `GOAWAY`, then the pipe is closed.
    // STUB (tests first)
    pub(crate) fn goaway(&self, _reason: GoawayReason) {}

    /// Ends the channel because the session was revoked (daemon): `RST
    /// revoked` on every open stream, `GOAWAY revoked`, and the pipe is
    /// closed within a second even when the peer reads nothing.
    // STUB (tests first)
    pub(crate) fn revoke(&self) {}

    /// Resolves when the channel has ended, with how.
    // STUB (tests first)
    pub(crate) async fn closed(&self) -> Ending {
        Ending::Eof
    }

    /// Streams open now.
    // STUB (tests first)
    pub(crate) fn open_streams(&self) -> usize {
        0
    }

    /// Bytes held in all stream buffers, received and queued.
    // STUB (tests first)
    pub(crate) fn buffered_bytes(&self) -> usize {
        0
    }
}
