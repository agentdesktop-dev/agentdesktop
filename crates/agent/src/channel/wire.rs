//! Test support: frames written and read by hand, from the format table
//! alone, so that tests of the multiplexer, the daemon and the helper do not
//! depend on the codec they test.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) const LAUNCH: &str = "0123456789abcdef";

/// One frame as bytes: length, type, flags, stream, payload.
pub(crate) fn raw(frame_type: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub(crate) fn hello_helper() -> Vec<u8> {
    raw(
        0,
        0,
        0,
        format!("{{\"version\":1,\"launchId\":\"{LAUNCH}\"}}").as_bytes(),
    )
}

pub(crate) fn hello_daemon() -> Vec<u8> {
    raw(0, 0, 0, b"{\"version\":1}")
}

pub(crate) fn open(stream: u32, kind: u8) -> Vec<u8> {
    raw(1, 0, stream, &[kind])
}

pub(crate) fn data(stream: u32, payload: &[u8]) -> Vec<u8> {
    raw(2, 0, stream, payload)
}

pub(crate) fn window(stream: u32, increment: u32) -> Vec<u8> {
    raw(3, 0, stream, &increment.to_be_bytes())
}

pub(crate) fn fin(stream: u32) -> Vec<u8> {
    raw(4, 0, stream, &[])
}

pub(crate) fn rst(stream: u32, reason: u8) -> Vec<u8> {
    raw(5, 0, stream, &[reason])
}

pub(crate) fn report(json: &serde_json::Value) -> Vec<u8> {
    raw(6, 0, 0, json.to_string().as_bytes())
}

pub(crate) fn ack_ok() -> Vec<u8> {
    raw(7, 0, 0, b"{\"ok\":true}")
}

pub(crate) fn goaway(reason: &str) -> Vec<u8> {
    raw(8, 0, 0, format!("{{\"reason\":\"{reason}\"}}").as_bytes())
}

/// A frame read back: type, stream, payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Got {
    pub(crate) frame_type: u8,
    pub(crate) stream: u32,
    pub(crate) payload: Vec<u8>,
}

impl Got {
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.payload).unwrap_or(serde_json::Value::Null)
    }
}

/// Reads one frame; `None` at the end of the input or after `within`.
pub(crate) async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    within: Duration,
) -> Option<Got> {
    tokio::time::timeout(within, async {
        let mut header = [0u8; 10];
        reader.read_exact(&mut header).await.ok()?;
        let length = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; length];
        reader.read_exact(&mut payload).await.ok()?;
        Some(Got {
            frame_type: header[4],
            stream: u32::from_be_bytes(header[6..10].try_into().unwrap()),
            payload,
        })
    })
    .await
    .ok()
    .flatten()
}

/// Reads frames until `wanted` says yes to one; the frames before it are
/// returned with it. `None` when the input ends or `within` passes first.
pub(crate) async fn read_until<R, F>(
    reader: &mut R,
    within: Duration,
    mut wanted: F,
) -> Option<Vec<Got>>
where
    R: tokio::io::AsyncRead + Unpin,
    F: FnMut(&Got) -> bool,
{
    let mut seen = Vec::new();
    let end = tokio::time::Instant::now() + within;
    loop {
        let left = end.saturating_duration_since(tokio::time::Instant::now());
        let got = read_frame(reader, left).await?;
        let done = wanted(&got);
        seen.push(got);
        if done {
            return Some(seen);
        }
    }
}

pub(crate) async fn send<W: tokio::io::AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) {
    writer.write_all(bytes).await.unwrap();
    writer.flush().await.unwrap();
}

/// The end the test holds when it plays the other side: reads frames from
/// the multiplexer and writes raw ones to it.
pub(crate) struct Raw {
    pub(crate) io: tokio::io::DuplexStream,
}

impl Raw {
    pub(crate) async fn send(&mut self, bytes: &[u8]) {
        send(&mut self.io, bytes).await;
    }

    pub(crate) async fn frame(&mut self, within: Duration) -> Option<Got> {
        read_frame(&mut self.io, within).await
    }

    pub(crate) async fn until(
        &mut self,
        within: Duration,
        wanted: impl FnMut(&Got) -> bool,
    ) -> Option<Vec<Got>> {
        read_until(&mut self.io, within, wanted).await
    }
}
