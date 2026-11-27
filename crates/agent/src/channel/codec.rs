//! Frames: the 10-byte header, the payload rules per type, and the decoder
//! that turns bytes into frames.

/// Header bytes: length (4), type (1), flags (1), stream (4), big-endian.
pub(crate) const HEADER_LEN: usize = 10;
/// The most payload bytes of one frame.
pub(crate) const MAX_PAYLOAD: usize = 16384;
/// The credit each direction of a stream starts with.
pub(crate) const INITIAL_CREDIT: usize = 128 * 1024;
/// A receiver returns credit once its consumer has taken this much.
pub(crate) const WINDOW_STEP: usize = 32 * 1024;
/// Open streams per channel.
pub(crate) const MAX_STREAMS: usize = 192;
/// The protocol version in `HELLO`.
pub(crate) const VERSION: u32 = 1;

/// What a stream carries (the payload byte of `OPEN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StreamKind {
    Relay = 1,
    Agent = 2,
}

/// Why a stream ended (the payload byte of `RST`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RstReason {
    Refused = 1,
    Limit = 2,
    Revoked = 3,
    Protocol = 4,
    Cancelled = 5,
}

/// Why the daemon ended the channel (`GOAWAY`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GoawayReason {
    Ended,
    Revoked,
    Stopping,
    Protocol,
}

impl GoawayReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ended => "ended",
            Self::Revoked => "revoked",
            Self::Stopping => "stopping",
            Self::Protocol => "protocol",
        }
    }
}

/// A rule of the protocol that a peer broke. The codec finds the first
/// group; the multiplexer the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// `length` over 16384.
    Length,
    /// A type that is not one of the nine.
    Type,
    /// `flags` not 0.
    Flags,
    /// A frame on a stream it does not belong on: `DATA`, `WINDOW`, `OPEN`
    /// or `FIN` on stream 0; `HELLO`, `REPORT`, `ACK` or `GOAWAY` on another.
    Stream,
    /// A fixed-size payload of another size.
    PayloadSize,
    /// `DATA` without bytes.
    EmptyData,
    /// `WINDOW` of 0.
    WindowZero,
    /// A JSON payload that does not parse.
    Json,
    /// The input ended inside a frame.
    Truncated,
    /// A frame before `HELLO`, or a second `HELLO`.
    Order,
    /// `HELLO` with another version or launch id.
    Hello,
    /// An even id, an id not above the last, `OPEN` from the daemon, or a
    /// frame other than `OPEN` for an id that was never opened.
    StreamId,
    /// `DATA` past the credit, or a `WINDOW` that lifts the credit above
    /// 128 KiB.
    Credit,
    /// `DATA` or `FIN` after the sender's own `FIN`.
    AfterFin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProtocolError {
    pub(crate) rule: Rule,
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "channel protocol error: {:?}", self.rule)
    }
}

impl std::error::Error for ProtocolError {}

/// One frame. Kinds and reasons stay numbers so that a value this version
/// does not know can still be represented.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Frame {
    Hello(serde_json::Value),
    Open { stream: u32, kind: u8 },
    Data { stream: u32, payload: Vec<u8> },
    Window { stream: u32, increment: u32 },
    Fin { stream: u32 },
    Rst { stream: u32, reason: u8 },
    Report(serde_json::Value),
    Ack(serde_json::Value),
    Goaway(serde_json::Value),
}

impl Frame {
    /// Appends the frame's bytes to `out`. A payload over 16384 bytes is a
    /// `Length` error and nothing is appended.
    // STUB (tests first)
    pub(crate) fn encode(&self, _out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        Ok(())
    }
}

/// Turns bytes, in pieces of any size, into frames. After an error it
/// answers every further call with the same error.
pub(crate) struct Decoder {
    buffer: Vec<u8>,
}

impl Decoder {
    pub(crate) fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    /// Feeds `bytes` and returns the frames they complete.
    // STUB (tests first)
    pub(crate) fn push(&mut self, _bytes: &[u8]) -> Result<Vec<Frame>, ProtocolError> {
        Ok(Vec::new())
    }

    /// The input ended: an error when it ended inside a frame.
    // STUB (tests first)
    pub(crate) fn finish(&self) -> Result<(), ProtocolError> {
        Ok(())
    }

    /// Bytes held for a frame that is not complete yet.
    pub(crate) fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// Bytes the decoder has allocated for them.
    pub(crate) fn capacity(&self) -> usize {
        self.buffer.capacity()
    }
}
