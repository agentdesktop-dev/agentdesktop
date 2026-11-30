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
#[cfg_attr(not(windows), allow(dead_code))]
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
    /// A frame of a type only the other side sends: `REPORT` from the
    /// daemon, `ACK` or `GOAWAY` from the helper.
    Sender,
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
    fn type_byte(&self) -> u8 {
        match self {
            Self::Hello(_) => 0,
            Self::Open { .. } => 1,
            Self::Data { .. } => 2,
            Self::Window { .. } => 3,
            Self::Fin { .. } => 4,
            Self::Rst { .. } => 5,
            Self::Report(_) => 6,
            Self::Ack(_) => 7,
            Self::Goaway(_) => 8,
        }
    }

    /// The stream the frame is on; 0 for the control frames.
    pub(crate) fn stream(&self) -> u32 {
        match self {
            Self::Open { stream, .. }
            | Self::Data { stream, .. }
            | Self::Window { stream, .. }
            | Self::Fin { stream }
            | Self::Rst { stream, .. } => *stream,
            Self::Hello(_) | Self::Report(_) | Self::Ack(_) | Self::Goaway(_) => 0,
        }
    }

    /// The frame type's name, for log lines.
    pub(crate) fn name(&self) -> &'static str {
        type_name(self.type_byte())
    }

    /// Appends the frame's bytes to `out`. A payload over 16384 bytes is a
    /// `Length` error and nothing is appended.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        let json;
        let small;
        let payload: &[u8] = match self {
            Self::Hello(value) | Self::Report(value) | Self::Ack(value) | Self::Goaway(value) => {
                json = serde_json::to_vec(value).map_err(|_| ProtocolError { rule: Rule::Json })?;
                &json
            }
            Self::Open { kind, .. } => {
                small = [*kind];
                &small
            }
            Self::Data { payload, .. } => payload,
            Self::Window { increment, .. } => {
                return encode_parts(out, 3, self.stream(), &increment.to_be_bytes());
            }
            Self::Fin { .. } => &[],
            Self::Rst { reason, .. } => {
                small = [*reason];
                &small
            }
        };
        encode_parts(out, self.type_byte(), self.stream(), payload)
    }
}

fn encode_parts(
    out: &mut Vec<u8>,
    frame_type: u8,
    stream: u32,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    if payload.len() > MAX_PAYLOAD {
        return Err(ProtocolError { rule: Rule::Length });
    }
    out.reserve(HEADER_LEN + payload.len());
    // The bound above keeps the length within u32.
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.push(frame_type);
    out.push(0);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

pub(crate) fn type_name(frame_type: u8) -> &'static str {
    match frame_type {
        0 => "HELLO",
        1 => "OPEN",
        2 => "DATA",
        3 => "WINDOW",
        4 => "FIN",
        5 => "RST",
        6 => "REPORT",
        7 => "ACK",
        8 => "GOAWAY",
        _ => "unknown",
    }
}

/// A header that passed the checks that need no payload.
#[derive(Clone, Copy)]
struct Header {
    length: usize,
    frame_type: u8,
    stream: u32,
}

fn parse_header(bytes: &[u8; HEADER_LEN]) -> Result<Header, ProtocolError> {
    let length = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let frame_type = bytes[4];
    let flags = bytes[5];
    let stream = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
    let error = |rule| Err(ProtocolError { rule });
    // Checked before anything is allocated for the payload.
    if length as usize > MAX_PAYLOAD {
        return error(Rule::Length);
    }
    if frame_type > 8 {
        return error(Rule::Type);
    }
    if flags != 0 {
        return error(Rule::Flags);
    }
    let control = matches!(frame_type, 0 | 6 | 7 | 8);
    let on_stream = matches!(frame_type, 1..=4);
    if (control && stream != 0) || (on_stream && stream == 0) {
        return error(Rule::Stream);
    }
    let length = length as usize;
    let size_ok = match frame_type {
        1 | 5 => length == 1,
        3 => length == 4,
        4 => length == 0,
        _ => true,
    };
    if !size_ok {
        return error(Rule::PayloadSize);
    }
    if frame_type == 2 && length == 0 {
        return error(Rule::EmptyData);
    }
    Ok(Header {
        length,
        frame_type,
        stream,
    })
}

fn parse_frame(header: Header, payload: &[u8]) -> Result<Frame, ProtocolError> {
    let json = || {
        serde_json::from_slice::<serde_json::Value>(payload)
            .map_err(|_| ProtocolError { rule: Rule::Json })
    };
    let stream = header.stream;
    Ok(match header.frame_type {
        0 => Frame::Hello(json()?),
        1 => Frame::Open {
            stream,
            kind: payload[0],
        },
        2 => Frame::Data {
            stream,
            payload: payload.to_vec(),
        },
        3 => {
            let increment = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if increment == 0 {
                return Err(ProtocolError {
                    rule: Rule::WindowZero,
                });
            }
            Frame::Window { stream, increment }
        }
        4 => Frame::Fin { stream },
        5 => Frame::Rst {
            stream,
            reason: payload[0],
        },
        6 => Frame::Report(json()?),
        7 => Frame::Ack(json()?),
        _ => Frame::Goaway(json()?),
    })
}

/// Turns bytes, in pieces of any size, into frames. After an error it
/// answers every further call with the same error.
pub(crate) struct Decoder {
    /// The start of a frame that is not complete yet: never more than one
    /// header and one payload.
    buffer: Vec<u8>,
    failed: Option<ProtocolError>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub(crate) fn new() -> Self {
        Self {
            buffer: Vec::new(),
            failed: None,
        }
    }

    /// Feeds `bytes` and returns the frames they complete.
    #[cfg(test)]
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<Vec<Frame>, ProtocolError> {
        let mut frames = Vec::new();
        self.push_into(bytes, &mut frames)?;
        Ok(frames)
    }

    /// `push`, but the frames complete before an error are kept in `frames`.
    pub(crate) fn push_into(
        &mut self,
        bytes: &[u8],
        frames: &mut Vec<Frame>,
    ) -> Result<(), ProtocolError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let result = self.push_inner(bytes, frames);
        if let Err(error) = result {
            self.failed = Some(error);
            self.buffer = Vec::new();
        }
        result
    }

    fn push_inner(
        &mut self,
        mut bytes: &[u8],
        frames: &mut Vec<Frame>,
    ) -> Result<(), ProtocolError> {
        // First complete the frame held from earlier pieces.
        if !self.buffer.is_empty() {
            if self.buffer.len() < HEADER_LEN {
                let take = (HEADER_LEN - self.buffer.len()).min(bytes.len());
                self.buffer.extend_from_slice(&bytes[..take]);
                bytes = &bytes[take..];
                if self.buffer.len() < HEADER_LEN {
                    return Ok(());
                }
            }
            let header = parse_header(&self.header_of_buffer())?;
            let want = HEADER_LEN + header.length;
            if self.buffer.capacity() < want {
                self.buffer.reserve_exact(want - self.buffer.len());
            }
            let take = (want - self.buffer.len()).min(bytes.len());
            self.buffer.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.buffer.len() < want {
                return Ok(());
            }
            frames.push(parse_frame(header, &self.buffer[HEADER_LEN..])?);
            // Release what a large frame took.
            self.buffer = Vec::new();
        }
        // Then whole frames straight from the input; only a tail is copied.
        loop {
            if bytes.len() < HEADER_LEN {
                break;
            }
            let mut head = [0u8; HEADER_LEN];
            head.copy_from_slice(&bytes[..HEADER_LEN]);
            let header = parse_header(&head)?;
            let want = HEADER_LEN + header.length;
            if bytes.len() < want {
                break;
            }
            frames.push(parse_frame(header, &bytes[HEADER_LEN..want])?);
            bytes = &bytes[want..];
        }
        if !bytes.is_empty() {
            let mut capacity = HEADER_LEN;
            if bytes.len() >= HEADER_LEN {
                let mut head = [0u8; HEADER_LEN];
                head.copy_from_slice(&bytes[..HEADER_LEN]);
                capacity += parse_header(&head)?.length;
            }
            let mut tail = Vec::with_capacity(capacity.max(bytes.len()));
            tail.extend_from_slice(bytes);
            self.buffer = tail;
        }
        Ok(())
    }

    fn header_of_buffer(&self) -> [u8; HEADER_LEN] {
        let mut head = [0u8; HEADER_LEN];
        head.copy_from_slice(&self.buffer[..HEADER_LEN]);
        head
    }

    /// The input ended: an error when it ended inside a frame.
    pub(crate) fn finish(&self) -> Result<(), ProtocolError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if self.buffer.is_empty() {
            Ok(())
        } else {
            Err(ProtocolError {
                rule: Rule::Truncated,
            })
        }
    }

    /// Bytes held for a frame that is not complete yet.
    #[cfg(test)]
    pub(crate) fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// Bytes the decoder has allocated for them.
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.buffer.capacity()
    }
}
