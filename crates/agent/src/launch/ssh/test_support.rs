//! Test support shared by the tests of the ssh agent paths of WSL launches:
//! agent frames written by hand, a scripted agent that answers by content,
//! and capture of log lines.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;

use super::{
    AgentUpstream, SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE,
    SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, key_fingerprint,
};

pub(crate) const FAILURE: [u8; 5] = [0, 0, 0, 1, SSH_AGENT_FAILURE];
/// Embedded in every sign request's data; must never reach a log.
pub(crate) const SIGN_PAYLOAD_MARKER: &str = "SIGN-PAYLOAD-MARKER-7f3a";

pub(crate) fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

pub(crate) fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

/// The ed25519 public key blob number `n` (1 to 7): key bytes of 32
/// consecutive values, a different run for each number.
pub(crate) fn key(n: u8) -> Vec<u8> {
    let first = (n - 1) * 0x20 + 1;
    let bytes: Vec<u8> = (first..first + 32).collect();
    let mut blob = string(b"ssh-ed25519");
    blob.extend(string(&bytes));
    blob
}

pub(crate) fn fingerprint(blob: &[u8]) -> String {
    key_fingerprint(blob)
}

/// `REQUEST_IDENTITIES` as one frame.
pub(crate) fn list_request() -> Vec<u8> {
    frame(&[SSH_AGENTC_REQUEST_IDENTITIES])
}

/// `SIGN_REQUEST` for `blob` as one frame.
pub(crate) fn sign_request(blob: &[u8]) -> Vec<u8> {
    let mut data = b"session-id-and-userauth-request:".to_vec();
    data.extend_from_slice(SIGN_PAYLOAD_MARKER.as_bytes());
    let mut payload = vec![SSH_AGENTC_SIGN_REQUEST];
    payload.extend(string(blob));
    payload.extend(string(&data));
    payload.extend_from_slice(&0u32.to_be_bytes());
    frame(&payload)
}

/// An `IDENTITIES_ANSWER` payload (no frame).
pub(crate) fn identities_payload(keys: &[(Vec<u8>, String)]) -> Vec<u8> {
    let mut payload = vec![SSH_AGENT_IDENTITIES_ANSWER];
    payload.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    for (blob, comment) in keys {
        payload.extend(string(blob));
        payload.extend(string(comment.as_bytes()));
    }
    payload
}

/// A `SIGN_RESPONSE` payload (no frame) whose signature bytes are `tag`.
pub(crate) fn sign_response_payload(tag: &[u8]) -> Vec<u8> {
    let mut signature = string(b"ssh-ed25519");
    signature.extend(string(tag));
    let mut payload = vec![SSH_AGENT_SIGN_RESPONSE];
    payload.extend(string(&signature));
    payload
}

/// The bare payload of a complete frame whose length prefix is right.
pub(crate) fn unframe(bytes: &[u8]) -> Option<&[u8]> {
    let declared = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    (declared == bytes.len() - 4).then(|| &bytes[4..])
}

/// The keys of an `IDENTITIES_ANSWER` frame, in order.
pub(crate) fn parse_identities(reply: &[u8]) -> Option<Vec<(Vec<u8>, String)>> {
    let payload = unframe(reply)?;
    if payload.first() != Some(&SSH_AGENT_IDENTITIES_ANSWER) {
        return None;
    }
    let count = u32::from_be_bytes(payload.get(1..5)?.try_into().ok()?) as usize;
    let mut cursor = 5;
    let mut keys = Vec::new();
    for _ in 0..count {
        let mut next = || -> Option<Vec<u8>> {
            let length = u32::from_be_bytes(payload.get(cursor..cursor + 4)?.try_into().ok()?);
            let bytes = payload.get(cursor + 4..cursor + 4 + length as usize)?;
            cursor += 4 + length as usize;
            Some(bytes.to_vec())
        };
        let blob = next()?;
        let comment = String::from_utf8(next()?).ok()?;
        keys.push((blob, comment));
    }
    // Nothing may follow the last key.
    (cursor == payload.len()).then_some(keys)
}

/// The tag a [`FakeAgent`] put in the signature of a `SIGN_RESPONSE` frame.
pub(crate) fn signature_tag(reply: &[u8]) -> Option<Vec<u8>> {
    let payload = unframe(reply)?;
    if payload.first() != Some(&SSH_AGENT_SIGN_RESPONSE) {
        return None;
    }
    let signature = payload.get(5..)?;
    let algorithm = u32::from_be_bytes(signature.get(..4)?.try_into().ok()?) as usize;
    let rest = signature.get(4 + algorithm..)?;
    let length = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
    rest.get(4..4 + length).map(<[u8]>::to_vec)
}

/// How a [`FakeAgent`] behaves.
// Only the tests that run on Linux script anything but `Up`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone)]
pub(crate) enum Behavior {
    /// Lists its keys, signs for them, answers `FAILURE` to the rest.
    Up,
    /// Cannot be reached.
    Down,
    /// Takes the request and never answers.
    Hang,
    /// `Up`, after this long (in tokio's time).
    Slow(Duration),
    /// A locked agent: `FAILURE` to everything.
    Locked,
    /// These bytes, verbatim, to everything.
    Raw(Vec<u8>),
    /// Answers a list with a `SIGN_RESPONSE` and a sign with an
    /// `IDENTITIES_ANSWER`.
    WrongType,
}

/// An agent that answers by content and records what it was asked.
pub(crate) struct FakeAgent {
    tag: Vec<u8>,
    keys: Mutex<Vec<(Vec<u8>, String)>>,
    behavior: Mutex<Behavior>,
    requests: Mutex<Vec<Vec<u8>>>,
}

impl FakeAgent {
    /// An agent whose signatures carry `tag`, holding `keys`.
    pub(crate) fn new(tag: &str, keys: &[(Vec<u8>, &str)]) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.as_bytes().to_vec(),
            keys: Mutex::new(
                keys.iter()
                    .map(|(blob, comment)| (blob.clone(), (*comment).to_owned()))
                    .collect(),
            ),
            behavior: Mutex::new(Behavior::Up),
            requests: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn set(&self, behavior: Behavior) {
        *self.behavior.lock().unwrap() = behavior;
    }

    pub(crate) fn set_keys(&self, keys: &[(Vec<u8>, &str)]) {
        *self.keys.lock().unwrap() = keys
            .iter()
            .map(|(blob, comment)| (blob.clone(), (*comment).to_owned()))
            .collect();
    }

    /// Every request payload it received, in order, without the frame.
    pub(crate) fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().unwrap().clone()
    }

    pub(crate) fn calls(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    /// The key blobs of the sign requests it received, in order.
    pub(crate) fn signed(&self) -> Vec<Vec<u8>> {
        self.requests()
            .iter()
            .filter(|payload| payload.first() == Some(&SSH_AGENTC_SIGN_REQUEST))
            .filter_map(|payload| {
                let length = u32::from_be_bytes(payload.get(1..5)?.try_into().ok()?) as usize;
                payload.get(5..5 + length).map(<[u8]>::to_vec)
            })
            .collect()
    }

    fn answer(&self, payload: &[u8]) -> Vec<u8> {
        let keys = self.keys.lock().unwrap().clone();
        match payload.first() {
            Some(&SSH_AGENTC_REQUEST_IDENTITIES) => frame(&identities_payload(&keys)),
            Some(&SSH_AGENTC_SIGN_REQUEST) => {
                let blob = payload
                    .get(1..5)
                    .and_then(|length| length.try_into().ok())
                    .map(u32::from_be_bytes)
                    .and_then(|length| payload.get(5..5 + length as usize));
                match blob {
                    Some(blob) if keys.iter().any(|(held, _)| held == blob) => {
                        frame(&sign_response_payload(&self.tag))
                    }
                    _ => FAILURE.to_vec(),
                }
            }
            _ => FAILURE.to_vec(),
        }
    }
}

#[async_trait]
impl AgentUpstream for FakeAgent {
    async fn round_trip(&self, request: &[u8]) -> Result<Vec<u8>> {
        let payload = unframe(request).unwrap_or(request).to_vec();
        self.requests.lock().unwrap().push(payload.clone());
        let behavior = self.behavior.lock().unwrap().clone();
        match behavior {
            Behavior::Up => Ok(self.answer(&payload)),
            Behavior::Down => anyhow::bail!("fake agent: not reachable"),
            Behavior::Hang => std::future::pending().await,
            Behavior::Slow(delay) => {
                tokio::time::sleep(delay).await;
                Ok(self.answer(&payload))
            }
            Behavior::Locked => Ok(FAILURE.to_vec()),
            Behavior::Raw(bytes) => Ok(bytes),
            Behavior::WrongType => Ok(match payload.first() {
                Some(&SSH_AGENTC_REQUEST_IDENTITIES) => frame(&sign_response_payload(&self.tag)),
                _ => frame(&identities_payload(&self.keys.lock().unwrap())),
            }),
        }
    }
}

// --- log capture (the idiom of the broker tests)

#[derive(Clone, Default)]
pub(crate) struct LogCapture(Arc<Mutex<Vec<u8>>>);

pub(crate) struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> LogWriter {
        LogWriter(self.0.clone())
    }
}

impl LogCapture {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    /// The lines that contain `marker`.
    pub(crate) fn lines_with(&self, marker: &str) -> Vec<String> {
        self.text()
            .lines()
            .filter(|line| line.contains(marker))
            .map(str::to_owned)
            .collect()
    }
}

pub(crate) fn capture_logs() -> (LogCapture, tracing::subscriber::DefaultGuard) {
    crate::launch::tests::pin_tracing_dispatchers();
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    (capture, tracing::subscriber::set_default(subscriber))
}

/// The `name=value` fields of a formatted event line, in order. A value is
/// either quoted (escapes for `"` and `\` understood) or runs to the next
/// space, which is how the formatter writes them: a value that contains a
/// space and a `name=` of its own shows up as a field here.
pub(crate) fn fields(line: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let starts_name = at == 0 || chars[at - 1] == ' ';
        if starts_name && (chars[at].is_ascii_alphabetic() || chars[at] == '_') {
            let mut end = at;
            while end < chars.len()
                && (chars[end].is_ascii_alphanumeric() || matches!(chars[end], '_' | '.'))
            {
                end += 1;
            }
            if chars.get(end) == Some(&'=') {
                let name: String = chars[at..end].iter().collect();
                let mut value = String::new();
                let mut cursor = end + 1;
                if chars.get(cursor) == Some(&'"') {
                    cursor += 1;
                    while cursor < chars.len() && chars[cursor] != '"' {
                        if chars[cursor] == '\\' && cursor + 1 < chars.len() {
                            cursor += 1;
                        }
                        value.push(chars[cursor]);
                        cursor += 1;
                    }
                    cursor += 1;
                } else {
                    while cursor < chars.len() && chars[cursor] != ' ' {
                        value.push(chars[cursor]);
                        cursor += 1;
                    }
                }
                out.push((name, value));
                at = cursor;
                continue;
            }
        }
        at += 1;
    }
    out
}

/// The value of the field `name`, when the line has exactly one.
pub(crate) fn field(line: &str, name: &str) -> Option<String> {
    let mut found = fields(line)
        .into_iter()
        .filter(|(field, _)| field == name)
        .map(|(_, value)| value);
    let first = found.next()?;
    found.next().is_none().then_some(first)
}
