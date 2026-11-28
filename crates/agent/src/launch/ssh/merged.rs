//! The ssh agent of a box in a WSL distro, in the helper: one socket for the
//! box that merges the keys of the Windows OpenSSH agent (reached through a
//! channel stream the daemon serves and filters) with the keys of the ssh
//! agent of the shell that launched the box (filtered here with the grant's
//! key policy).
//!
//! Effects sit behind traits: the two upstream agents ([`AgentUpstream`]),
//! the way to a Windows agent stream ([`StreamOpener`], [`AgentConnector`]),
//! the owner's liveness ([`super::Liveness`]) and the reports of distro agent
//! use ([`AgentUseReporter`]). Time is tokio's, so a test with paused time
//! does not wait for [`MERGE_AGENT_TIMEOUT`].
//!
//! The box can only list and sign. A sign goes to the agent that listed the
//! key on the same connection, and to no agent for a key that was not
//! listed. Lists are always re-encoded here, so nothing an upstream adds
//! after its keys reaches the box.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{
    AgentLines, AgentPolicy, AgentUpstream, ConnectionBudget, FAILURE_FRAME, Liveness,
    MAX_AGENT_CONNECTIONS, MAX_AGENT_MESSAGE, RequestRate, SSH_AGENT_IDENTITIES_ANSWER,
    SSH_AGENT_SIGN_RESPONSE, SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST,
    broker_connection_logged, key_fingerprint, push_ssh_string, read_ssh_string, read_u32,
    validated_reply_payload,
};
use crate::channel::{Mux, StreamKind};
use crate::llm_proxy::REVOCATION_POLL;

/// How long each agent gets to answer a list request.
pub(crate) const MERGE_AGENT_TIMEOUT: Duration = Duration::from_secs(5);

/// The most keys one merged list names; further keys are left out.
pub(crate) const MAX_MERGED_KEYS: usize = 256;

/// Which agent holds a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeySource {
    Windows,
    Distro,
}

/// One request the helper sent to the distro's agent, as it is reported to
/// the daemon (`REPORT {"agentUse": {"op", "key", "decision"}}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DistroAgentUse {
    /// `request_identities` or `sign_request`.
    pub(crate) op: String,
    /// The fingerprint of the key a sign request names, `-` for a list.
    pub(crate) key: String,
    /// `allow` when the agent answered, `upstream_unreachable` when it
    /// failed, timed out or answered wrongly.
    pub(crate) decision: String,
}

/// What the merge tells the user once per launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MergeNotice {
    /// A merged list was empty; `distro_asked` says whether there was a
    /// distro agent to ask.
    NoAllowedKey { distro_asked: bool },
    /// A merged list was cut at the limit; `left_out` keys were not listed.
    ListCut { listed: usize, left_out: usize },
}

/// Where requests to the distro's agent are reported.
#[async_trait::async_trait]
pub(crate) trait AgentUseReporter: Send + Sync {
    /// A request to the distro agent, reported without waiting (lists, and
    /// a sign that was cancelled before it ended).
    fn distro_request(&self, used: DistroAgentUse);

    /// A sign request the distro agent finished: the reply goes to the box
    /// only once this has returned, so a report that waits for room holds
    /// the box back instead of being lost.
    async fn distro_sign(&self, used: DistroAgentUse) {
        self.distro_request(used);
    }

    /// Something the user should know about the merged list.
    fn notice(&self, _notice: MergeNotice) {}

    /// A request refused in the helper (`op` as the broker names it, the
    /// key's fingerprint or `-`); it reached no agent.
    fn refused(&self, _op: &str, _key: &str) {}

    /// A box connection the agent socket closed unserved (`why`: over the
    /// cap, or another uid).
    fn connection_refused(&self, _why: &str) {}

    /// A request of the box refused for the launch's rate (`op` its name).
    fn rate_limited(&self, _op: &str) {}

    /// A sign of a distro key goes to the agent now (`key` its
    /// fingerprint): if the launch ends before its outcome is reported, the
    /// daemon still knows it was open.
    /// Waits for room, so that the start is not lost: the daemon then
    /// knows the sign is open even when the launch ends before its outcome.
    async fn sign_started(&self, _key: &str) {}
}

/// The Windows side of one box connection: the agent behind one `agent`
/// stream of the channel.
pub(crate) trait AgentConnector: Send + Sync {
    /// The upstream for one new box connection.
    fn connect(&self) -> Arc<dyn AgentUpstream>;
}

/// A stream that carries agent frames.
pub(crate) trait AgentIo: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AgentIo for T {}

/// Opens streams of kind `agent` on the channel.
pub(crate) trait StreamOpener: Send + Sync {
    fn open_agent_stream(&self) -> Result<Box<dyn AgentIo>>;
}

/// `REQUEST_IDENTITIES` as one frame: what the merge asks both agents,
/// whatever bytes the box's request carried after its type.
const LIST_REQUEST: [u8; 5] = [0, 0, 0, 1, SSH_AGENTC_REQUEST_IDENTITIES];

/// What a connection has listed: whether it listed at all, and which agent
/// gave each key of its last list.
#[derive(Default)]
struct Listed {
    done: bool,
    sources: HashMap<Vec<u8>, KeySource>,
}

/// The two agents of one box connection, merged. Created per box
/// connection: the map from key blob to the agent that listed it lives as
/// long as the connection.
pub(crate) struct MergedUpstream {
    windows: Arc<dyn AgentUpstream>,
    distro: Option<Arc<dyn AgentUpstream>>,
    policy: AgentPolicy,
    reporter: Arc<dyn AgentUseReporter>,
    listed: Mutex<Listed>,
}

impl MergedUpstream {
    /// `policy` filters the distro agent's keys; the Windows agent's keys
    /// are filtered by the daemon.
    pub(crate) fn new(
        windows: Arc<dyn AgentUpstream>,
        distro: Option<Arc<dyn AgentUpstream>>,
        policy: AgentPolicy,
        reporter: Arc<dyn AgentUseReporter>,
    ) -> Self {
        Self {
            windows,
            distro,
            policy,
            reporter,
            listed: Mutex::new(Listed::default()),
        }
    }

    /// The agent that listed `blob` on this connection, `None` for a key
    /// that was not listed (or not allowed).
    pub(crate) fn source_of(&self, blob: &[u8]) -> Option<KeySource> {
        self.lock().sources.get(blob).copied()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Listed> {
        self.listed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn report(&self, op: &str, key: String, answered: bool) {
        self.reporter.distro_request(DistroAgentUse {
            op: op.to_owned(),
            key,
            decision: if answered {
                "allow"
            } else {
                "upstream_unreachable"
            }
            .to_owned(),
        });
    }

    /// Asks both agents at once, each for at most [`MERGE_AGENT_TIMEOUT`],
    /// and answers the merged list, re-encoded: the Windows keys first, then
    /// the distro keys the policy allows that Windows did not list. An agent
    /// that fails, is slow, is locked or answers wrongly lists nothing.
    async fn list(&self) -> Vec<u8> {
        let windows = async {
            match tokio::time::timeout(MERGE_AGENT_TIMEOUT, self.windows.round_trip(&LIST_REQUEST))
                .await
            {
                Ok(Ok(reply)) => parse_identities(&reply),
                _ => None,
            }
        };
        let distro = async {
            let agent = self.distro.as_ref()?;
            let keys =
                match tokio::time::timeout(MERGE_AGENT_TIMEOUT, agent.round_trip(&LIST_REQUEST))
                    .await
                {
                    Ok(Ok(reply)) => parse_identities(&reply),
                    _ => None,
                };
            self.report("request_identities", "-".to_owned(), keys.is_some());
            keys
        };
        let (windows, distro) = tokio::join!(windows, distro);

        let mut sources: HashMap<Vec<u8>, KeySource> = HashMap::new();
        let mut left_out: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut kept: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        // The payload so far: the type byte and the count.
        let mut size = 5usize;
        let candidates = windows
            .unwrap_or_default()
            .into_iter()
            .map(|key| (key, KeySource::Windows))
            .chain(
                distro
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(blob, _)| self.policy.allows_key(&key_fingerprint(blob)))
                    .map(|key| (key, KeySource::Distro)),
            );
        for ((blob, comment), source) in candidates {
            if sources.contains_key(&blob) || left_out.contains(&blob) {
                continue;
            }
            let added = 8 + blob.len() + comment.len();
            if kept.len() >= MAX_MERGED_KEYS || size + added > MAX_AGENT_MESSAGE {
                // Counted only, up to what the two answers held.
                left_out.insert(blob);
                continue;
            }
            size += added;
            sources.insert(blob.clone(), source);
            kept.push((blob, comment));
        }
        {
            let mut listed = self.lock();
            listed.done = true;
            listed.sources = sources;
        }
        if kept.is_empty() {
            self.reporter.notice(MergeNotice::NoAllowedKey {
                distro_asked: self.distro.is_some(),
            });
        } else if !left_out.is_empty() {
            self.reporter.notice(MergeNotice::ListCut {
                listed: kept.len(),
                left_out: left_out.len(),
            });
        }
        let mut payload = vec![SSH_AGENT_IDENTITIES_ANSWER];
        payload.extend_from_slice(&(kept.len() as u32).to_be_bytes());
        for (blob, comment) in &kept {
            push_ssh_string(&mut payload, blob);
            push_ssh_string(&mut payload, comment);
        }
        framed(&payload)
    }

    /// Routes a sign request by its key: to the agent that listed the key on
    /// this connection (Windows when both did); a connection that has not
    /// listed yet lists first. A key no agent listed is refused here.
    async fn sign(&self, request: &[u8], blob: &[u8]) -> Vec<u8> {
        let listed = self.lock().done;
        if !listed {
            self.list().await;
        }
        let Some(source) = self.source_of(blob) else {
            self.reporter
                .refused("sign_request", &key_fingerprint(blob));
            return FAILURE_FRAME.to_vec();
        };
        match source {
            KeySource::Windows => match self.windows.round_trip(request).await {
                Ok(reply) if is_sign_response(&reply) => reply,
                _ => FAILURE_FRAME.to_vec(),
            },
            KeySource::Distro => {
                let Some(agent) = self.distro.as_ref() else {
                    return FAILURE_FRAME.to_vec();
                };
                // A request cancelled before the agent answered is still
                // reported, as canceled.
                let fingerprint = key_fingerprint(blob);
                self.reporter.sign_started(&fingerprint).await;
                let mut pending = PendingReport {
                    reporter: self.reporter.as_ref(),
                    key: Some(fingerprint),
                };
                let reply = agent.round_trip(request).await;
                let answered = matches!(&reply, Ok(reply) if is_sign_response(reply));
                // The agent answered, and refused (a key it keeps for other
                // destinations, a confirmation declined).
                let refused =
                    matches!(&reply, Ok(reply) if reply.as_slice() == FAILURE_FRAME.as_slice());
                let decision = if answered {
                    "allow"
                } else if refused {
                    "agent_refused"
                } else {
                    "upstream_unreachable"
                };
                // The reply waits for the report: a sign of a distro key is
                // never answered without the daemon hearing of it. Until the
                // report is in, a cancel still reports the sign, as canceled.
                self.reporter
                    .distro_sign(DistroAgentUse {
                        op: "sign_request".to_owned(),
                        key: pending.key.clone().unwrap_or_default(),
                        decision: decision.to_owned(),
                    })
                    .await;
                pending.key = None;
                match reply {
                    Ok(reply) if answered => reply,
                    _ => FAILURE_FRAME.to_vec(),
                }
            }
        }
    }
}

/// A sign request on its way to the distro agent; dropped before the agent
/// answered, it is reported as canceled.
struct PendingReport<'a> {
    reporter: &'a dyn AgentUseReporter,
    key: Option<String>,
}

impl Drop for PendingReport<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.reporter.distro_request(DistroAgentUse {
                op: "sign_request".to_owned(),
                key,
                decision: "canceled".to_owned(),
            });
        }
    }
}

#[async_trait::async_trait]
impl AgentUpstream for MergedUpstream {
    /// Its FAILURE is its own refusal as often as an agent's.
    fn is_agent(&self) -> bool {
        false
    }

    async fn round_trip(&self, request: &[u8]) -> Result<Vec<u8>> {
        let Some(payload) = validated_reply_payload(request) else {
            bail!("a request frame that does not parse");
        };
        Ok(match payload[0] {
            SSH_AGENTC_REQUEST_IDENTITIES => self.list().await,
            SSH_AGENTC_SIGN_REQUEST => match sign_request_blob(payload) {
                Some(blob) => self.sign(request, blob).await,
                None => {
                    self.reporter.refused("sign_request", "-");
                    FAILURE_FRAME.to_vec()
                }
            },
            // Only list and sign reach an agent.
            _ => FAILURE_FRAME.to_vec(),
        })
    }
}

/// `[0..4]` length, then the payload.
fn framed(payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

/// The key blob of a `SIGN_REQUEST` payload that parses completely: the key,
/// the data, the flags, and nothing after them.
fn sign_request_blob(payload: &[u8]) -> Option<&[u8]> {
    let mut cursor = 1;
    let blob = read_ssh_string(payload, &mut cursor)?;
    read_ssh_string(payload, &mut cursor)?;
    read_u32(payload, &mut cursor)?;
    (cursor == payload.len() && !blob.is_empty()).then_some(blob)
}

/// The keys of an `IDENTITIES_ANSWER` frame, in order; `None` for anything
/// else, for a count the payload cannot hold, or for a key cut short. Bytes
/// after the last key are not read.
fn parse_identities(reply: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let payload = validated_reply_payload(reply)?;
    if payload[0] != SSH_AGENT_IDENTITIES_ANSWER {
        return None;
    }
    let mut cursor = 1;
    let count = read_u32(payload, &mut cursor)? as usize;
    // Each key takes at least two length fields.
    if count > (payload.len() - cursor) / 8 {
        return None;
    }
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        let blob = read_ssh_string(payload, &mut cursor)?;
        let comment = read_ssh_string(payload, &mut cursor)?;
        if blob.is_empty() {
            return None;
        }
        keys.push((blob.to_vec(), comment.to_vec()));
    }
    Some(keys)
}

/// A `SIGN_RESPONSE` frame with one signature and nothing after it.
fn is_sign_response(reply: &[u8]) -> bool {
    let Some(payload) = validated_reply_payload(reply) else {
        return false;
    };
    if payload[0] != SSH_AGENT_SIGN_RESPONSE {
        return false;
    }
    let mut cursor = 1;
    read_ssh_string(payload, &mut cursor).is_some() && cursor == payload.len()
}

/// The Windows agent as one `agent` stream per box connection, opened on
/// the first request.
pub(crate) struct ChannelAgentConnector {
    opener: Arc<dyn StreamOpener>,
}

impl ChannelAgentConnector {
    pub(crate) fn new(opener: Arc<dyn StreamOpener>) -> Self {
        Self { opener }
    }
}

impl AgentConnector for ChannelAgentConnector {
    fn connect(&self) -> Arc<dyn AgentUpstream> {
        Arc::new(ChannelAgent {
            opener: self.opener.clone(),
            stream: tokio::sync::Mutex::new(None),
        })
    }
}

/// One `agent` stream used as an upstream: complete frames both ways. The
/// stream is opened on the first request and kept for the next; a request
/// that fails or is cancelled midway drops it (which resets it), so a late
/// reply can never answer a later request.
pub(crate) struct ChannelAgent {
    opener: Arc<dyn StreamOpener>,
    stream: tokio::sync::Mutex<Option<Box<dyn AgentIo>>>,
}

#[async_trait::async_trait]
impl AgentUpstream for ChannelAgent {
    async fn round_trip(&self, request: &[u8]) -> Result<Vec<u8>> {
        let mut held = self.stream.lock().await;
        let mut stream = match held.take() {
            Some(stream) => stream,
            None => self.opener.open_agent_stream()?,
        };
        stream.write_all(request).await?;
        stream.flush().await?;
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).await?;
        let declared = u32::from_be_bytes(header) as usize;
        if declared == 0 || declared > MAX_AGENT_MESSAGE {
            bail!("agent reply length out of bounds: {declared}");
        }
        let mut reply = header.to_vec();
        reply.resize(4 + declared, 0);
        stream.read_exact(&mut reply[4..]).await?;
        *held = Some(stream);
        Ok(reply)
    }
}

/// The helper's end of the channel as the agent path uses it: it opens
/// `agent` streams, says whether the channel stands, and reports use of the
/// distro agent.
pub(crate) struct HelperChannel {
    mux: Arc<Mux>,
    /// Set when the launch ends: the agent socket and its connections stop.
    stopped: std::sync::atomic::AtomicBool,
    /// Set once the box owns the terminal: notices go to the daemon then.
    quiet: std::sync::atomic::AtomicBool,
    /// Reports that are counted rather than sent one by one (lists,
    /// refusals, refused connections), by op, key and decision.
    counted: Mutex<HashMap<CountedKey, CountedReports>>,
    /// The notices already given in this launch.
    shown: Mutex<std::collections::HashSet<&'static str>>,
    /// Reports that found no room or no channel and were not sent.
    unsent: std::sync::atomic::AtomicU64,
}

/// Op, key and decision of counted reports.
type CountedKey = (String, String, String);

/// Counted reports of one op, key and decision: at most one sent per
/// [`LIST_REPORT_INTERVAL`], the others counted into the next.
#[derive(Default)]
struct CountedReports {
    last_sent: Option<tokio::time::Instant>,
    pending: u64,
}

/// How often the helper sends a counted report of one op, key and decision.
pub(crate) const LIST_REPORT_INTERVAL: Duration = Duration::from_secs(1);

/// The kinds of counted reports kept apart; further keys are counted as `-`.
const COUNTED_KEYS: usize = 64;

impl HelperChannel {
    pub(crate) fn new(mux: Arc<Mux>) -> Self {
        Self {
            mux,
            stopped: std::sync::atomic::AtomicBool::new(false),
            quiet: std::sync::atomic::AtomicBool::new(false),
            counted: Mutex::new(HashMap::new()),
            shown: Mutex::new(std::collections::HashSet::new()),
            unsent: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The launch ends: the channel no longer counts as live for the agent
    /// socket, which stops.
    pub(crate) fn stop(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// The box owns the terminal from now on: a notice is reported to the
    /// daemon instead of written to the terminal.
    pub(crate) fn quiet(&self) {
        self.quiet.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Reports that were not sent, for the end report.
    pub(crate) fn unsent(&self) -> u64 {
        self.unsent.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn not_sent(&self) {
        self.unsent
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn counted(&self) -> std::sync::MutexGuard<'_, HashMap<CountedKey, CountedReports>> {
        self.counted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Counts one report of `op`, `key` and `decision`; sends it with the
    /// count when the last one of its kind is a second old (or there was
    /// none), otherwise it goes with the next one or [`Self::flush_lists`].
    fn count(&self, op: &str, key: &str, decision: &str) {
        let now = tokio::time::Instant::now();
        let mut counted = self.counted();
        let mut kind: CountedKey = (op.to_owned(), key.to_owned(), decision.to_owned());
        if counted.len() >= COUNTED_KEYS && !counted.contains_key(&kind) {
            kind.1 = "-".to_owned();
        }
        let reports = counted.entry(kind.clone()).or_default();
        reports.pending = reports.pending.saturating_add(1);
        let due = reports
            .last_sent
            .is_none_or(|sent| now.duration_since(sent) >= LIST_REPORT_INTERVAL);
        if due
            && self
                .mux
                .try_report_usage(counted_report(&kind, reports.pending))
                .is_ok()
        {
            reports.last_sent = Some(now);
            reports.pending = 0;
        }
    }

    /// Sends the reports still counted, each kind with its count, waiting
    /// for room; the caller sets the time limit. A count is taken off only
    /// once its report is queued, so a limit that ends this midway loses
    /// nothing that is not then counted as not sent.
    pub(crate) async fn flush_lists(&self) {
        let pending: Vec<(CountedKey, u64)> = self
            .counted()
            .iter()
            .filter(|(_, reports)| reports.pending > 0)
            .map(|(kind, reports)| (kind.clone(), reports.pending))
            .collect();
        for (kind, count) in pending {
            if self
                .mux
                .report_usage(counted_report(&kind, count))
                .await
                .is_err()
            {
                return;
            }
            if let Some(reports) = self.counted().get_mut(&kind) {
                reports.pending -= count.min(reports.pending);
            }
        }
    }

    /// Reports counted and never sent, added to [`Self::unsent`].
    pub(crate) fn count_unflushed(&self) {
        let left: u64 = self.counted().values().map(|reports| reports.pending).sum();
        self.unsent
            .fetch_add(left, std::sync::atomic::Ordering::SeqCst);
    }

    /// The line a notice prints, the first time it comes in this launch;
    /// `None` after that.
    pub(crate) fn notice_line(&self, notice: MergeNotice) -> Option<String> {
        let first = self
            .shown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(notice_kind(notice));
        first.then(|| notice_text(notice))
    }
}

/// The name of a kind of notice, as reported to the daemon.
fn notice_kind(notice: MergeNotice) -> &'static str {
    match notice {
        MergeNotice::NoAllowedKey { .. } => "no_allowed_key",
        MergeNotice::ListCut { .. } => "list_cut",
    }
}

/// The text of a notice: what was asked and what the user can do. No key
/// data.
pub(crate) fn notice_text(notice: MergeNotice) -> String {
    match notice {
        MergeNotice::NoAllowedKey { distro_asked: true } => "git over ssh: neither the Windows OpenSSH agent nor the ssh agent of this shell holds a key the policy allows; start the Windows ssh-agent service and add a key, or add an allowed key to the agent in the distro".to_owned(),
        MergeNotice::NoAllowedKey { distro_asked: false } => "git over ssh: the Windows OpenSSH agent holds no key the policy allows, and this shell has no ssh agent (SSH_AUTH_SOCK is not set); start the Windows ssh-agent service and add a key, or start an agent in the distro".to_owned(),
        MergeNotice::ListCut { listed, left_out } => format!(
            "git over ssh: the agents hold more keys than the box is offered; {listed} listed, {left_out} left out (the Windows agent's keys come first)"
        ),
    }
}

/// A counted report standing for `count` of one kind.
fn counted_report(kind: &CountedKey, count: u64) -> serde_json::Value {
    serde_json::json!({"agentUse": {
        "op": kind.0,
        "key": kind.1,
        "decision": kind.2,
        "count": count,
    }})
}

impl StreamOpener for HelperChannel {
    fn open_agent_stream(&self) -> Result<Box<dyn AgentIo>> {
        let stream = self
            .mux
            .open(StreamKind::Agent)
            .map_err(|ending| anyhow!("the channel has ended: {ending:?}"))?;
        Ok(Box::new(stream))
    }
}

impl Liveness for HelperChannel {
    /// True while the channel is open, no `GOAWAY` has been seen, and the
    /// launch has not ended.
    fn live(&self) -> bool {
        !self.mux.is_ended() && !self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl AgentUseReporter for HelperChannel {
    /// Lists are counted: at most one report per decision and
    /// [`LIST_REPORT_INTERVAL`], carrying the count. A sign (canceled) is
    /// sent as it comes; one that finds no room, or a channel that has
    /// ended, is counted as not sent.
    fn distro_request(&self, used: DistroAgentUse) {
        if used.op == "request_identities" {
            self.count(&used.op, "-", &used.decision);
            return;
        }
        if self
            .mux
            .try_report_usage(serde_json::json!({"agentUse": {
                "op": used.op,
                "key": used.key,
                "decision": used.decision,
            }}))
            .is_err()
        {
            self.not_sent();
        }
    }

    async fn distro_sign(&self, used: DistroAgentUse) {
        // Waits for room; returns at once on a channel that has ended.
        if self
            .mux
            .report_usage(serde_json::json!({"agentUse": {
                "op": used.op,
                "key": used.key,
                "decision": used.decision,
            }}))
            .await
            .is_err()
        {
            self.not_sent();
        }
    }

    /// Written to the terminal before the box starts; once the box owns the
    /// terminal, reported to the daemon instead. Once per launch either way.
    fn notice(&self, notice: MergeNotice) {
        let Some(line) = self.notice_line(notice) else {
            return;
        };
        if self.quiet.load(std::sync::atomic::Ordering::SeqCst) {
            self.count("request_identities", "-", notice_kind(notice));
        } else {
            eprintln!("agentdesktop: {line}");
        }
    }

    fn refused(&self, op: &str, key: &str) {
        self.count(op, key, "refuse");
    }

    fn connection_refused(&self, why: &str) {
        self.count("connection", "-", why);
    }

    fn rate_limited(&self, op: &str) {
        self.count(op, "-", "rate_limited");
    }

    async fn sign_started(&self, key: &str) {
        if self
            .mux
            .report_usage(serde_json::json!({"agentUse": {
                "op": "sign_request",
                "key": key,
                "decision": "started",
            }}))
            .await
            .is_err()
        {
            self.not_sent();
        }
    }
}

/// The ssh agent of the launching shell: a new connection per request to the
/// socket `SSH_AUTH_SOCK` named; `None` when it named none.
pub(crate) fn distro_agent(socket: Option<&Path>) -> Option<Arc<dyn AgentUpstream>> {
    let socket = socket.filter(|socket| !socket.as_os_str().is_empty())?;
    Some(Arc::new(super::unix::UserAgent::new(PathBuf::from(socket))))
}

/// What the box's agent socket serves for a launch.
pub(crate) struct BoxAgentContext {
    /// `git.ssh.keys` from the grant.
    pub(crate) policy: AgentPolicy,
    pub(crate) windows: Arc<dyn AgentConnector>,
    pub(crate) distro: Option<Arc<dyn AgentUpstream>>,
    pub(crate) liveness: Arc<dyn Liveness>,
    pub(crate) reporter: Arc<dyn AgentUseReporter>,
    pub(crate) launch_id: String,
    /// The uid whose processes may use the socket.
    pub(crate) uid: u32,
}

/// The owner named in the helper's log lines for the box's agent: the
/// helper holds no session.
const HELPER_OWNER: &str = "-";

/// Serves one box connection: the broker with a [`MergedUpstream`] of its
/// own and a Windows upstream from `ctx.windows`. The broker filters the
/// merged list with the grant's policy again.
// The socket serves its connections with the launch's one rate; this form,
// with a rate of its own, is what the tests of one connection use.
#[cfg(test)]
pub(crate) async fn serve_box_agent_connection<C>(client: C, ctx: &BoxAgentContext) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    serve_box_agent_connection_rated(client, ctx, Arc::new(RequestRate::new())).await
}

/// [`serve_box_agent_connection`] counting the box's requests against
/// `rate`, the launch's (shared by its connections).
pub(crate) async fn serve_box_agent_connection_rated<C>(
    client: C,
    ctx: &BoxAgentContext,
    rate: Arc<RequestRate>,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let merged = MergedUpstream::new(
        ctx.windows.connect(),
        ctx.distro.clone(),
        ctx.policy.clone(),
        ctx.reporter.clone(),
    );
    // Refusals of the broker (operations other than list and sign, signs
    // for keys outside the policy, requests over the launch's rate) are
    // reported to the daemon too.
    let reporter = ctx.reporter.clone();
    let lines = AgentLines::new(HELPER_OWNER, &ctx.launch_id)
        .with_rate(rate)
        .with_refusals(Arc::new(move |op: &str, key: &str, decision: &str| {
            if decision == "rate_limited" {
                reporter.rate_limited(op);
            } else {
                reporter.refused(op, key);
            }
        }));
    broker_connection_logged(client, &merged, &ctx.policy, ctx.liveness.as_ref(), &lines).await
}

/// The uid of the process at the other end of a box connection.
pub(crate) type PeerUid = fn(&tokio::net::UnixStream) -> Option<u32>;

fn socket_peer_uid(connection: &tokio::net::UnixStream) -> Option<u32> {
    connection.peer_cred().ok().map(|peer| peer.uid())
}

/// Accepts the box's connections on `listener` until dropped or the owner
/// goes away: a peer of another uid is closed unread, at most eight
/// connections are held, and every connection goes to
/// [`serve_box_agent_connection_rated`] with the launch's one rate. When the
/// owner goes away, the
/// connections are ended and waited for, so a request they still had open
/// is reported before this returns; dropping it ends them without waiting.
pub(crate) async fn serve_box_agent(listener: tokio::net::UnixListener, ctx: Arc<BoxAgentContext>) {
    serve_box_agent_with(listener, ctx, socket_peer_uid).await;
}

/// [`serve_box_agent`] with the way to read a peer's uid supplied.
pub(crate) async fn serve_box_agent_with(
    listener: tokio::net::UnixListener,
    ctx: Arc<BoxAgentContext>,
    peer_uid: PeerUid,
) {
    let budget = ConnectionBudget::new(MAX_AGENT_CONNECTIONS);
    // One rate of requests for the launch, whatever its connections.
    let rate = Arc::new(RequestRate::new());
    let mut connections = tokio::task::JoinSet::new();
    let mut poll = tokio::time::interval(REVOCATION_POLL);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((connection, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                if peer_uid(&connection) != Some(ctx.uid) {
                    tracing::info!(launch_id = %ctx.launch_id, "ssh agent socket client is another user; closed");
                    ctx.reporter.connection_refused("other_uid");
                    continue;
                }
                let Some(permit) = budget.try_acquire() else {
                    tracing::info!(launch_id = %ctx.launch_id, "ssh agent socket connection over the cap; closed");
                    ctx.reporter.connection_refused("over_cap");
                    continue;
                };
                let ctx = ctx.clone();
                let rate = rate.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    let _ = serve_box_agent_connection_rated(connection, &ctx, rate).await;
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            _ = poll.tick() => {
                if !ctx.liveness.live() {
                    connections.shutdown().await;
                    return;
                }
            }
        }
    }
}
