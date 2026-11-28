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
    AgentPolicy, AgentUpstream, ConnectionBudget, FAILURE_FRAME, Liveness, MAX_AGENT_CONNECTIONS,
    MAX_AGENT_MESSAGE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_SIGN_RESPONSE,
    SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, broker_connection_live,
    key_fingerprint, push_ssh_string, read_ssh_string, read_u32, validated_reply_payload,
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

/// Where requests to the distro's agent are reported.
pub(crate) trait AgentUseReporter: Send + Sync {
    fn distro_request(&self, used: DistroAgentUse);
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
            if sources.contains_key(&blob) {
                continue;
            }
            let added = 8 + blob.len() + comment.len();
            if kept.len() >= MAX_MERGED_KEYS || size + added > MAX_AGENT_MESSAGE {
                break;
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
                // Reported however the request ends, a cancelled one as
                // unreachable.
                let mut pending = PendingReport {
                    reporter: self.reporter.as_ref(),
                    key: Some(key_fingerprint(blob)),
                };
                match agent.round_trip(request).await {
                    Ok(reply) if is_sign_response(&reply) => {
                        pending.finish(true);
                        reply
                    }
                    _ => {
                        pending.finish(false);
                        FAILURE_FRAME.to_vec()
                    }
                }
            }
        }
    }
}

/// The report of one sign request sent to the distro agent; when the request
/// is dropped before it ends, it is reported as unreachable.
struct PendingReport<'a> {
    reporter: &'a dyn AgentUseReporter,
    key: Option<String>,
}

impl PendingReport<'_> {
    fn finish(&mut self, answered: bool) {
        if let Some(key) = self.key.take() {
            self.reporter.distro_request(DistroAgentUse {
                op: "sign_request".to_owned(),
                key,
                decision: if answered {
                    "allow"
                } else {
                    "upstream_unreachable"
                }
                .to_owned(),
            });
        }
    }
}

impl Drop for PendingReport<'_> {
    fn drop(&mut self) {
        self.finish(false);
    }
}

#[async_trait::async_trait]
impl AgentUpstream for MergedUpstream {
    async fn round_trip(&self, request: &[u8]) -> Result<Vec<u8>> {
        let Some(payload) = validated_reply_payload(request) else {
            bail!("a request frame that does not parse");
        };
        Ok(match payload[0] {
            SSH_AGENTC_REQUEST_IDENTITIES => self.list().await,
            SSH_AGENTC_SIGN_REQUEST => match sign_request_blob(payload) {
                Some(blob) => self.sign(request, blob).await,
                None => FAILURE_FRAME.to_vec(),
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
}

impl HelperChannel {
    pub(crate) fn new(mux: Arc<Mux>) -> Self {
        Self { mux }
    }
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
    /// True while the channel is open and no `GOAWAY` has been seen.
    fn live(&self) -> bool {
        !self.mux.is_ended()
    }
}

impl AgentUseReporter for HelperChannel {
    fn distro_request(&self, used: DistroAgentUse) {
        // A report on a channel that has ended goes nowhere; the launch
        // ends with it.
        let _ = self.mux.report(serde_json::json!({"agentUse": {
            "op": used.op,
            "key": used.key,
            "decision": used.decision,
        }}));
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
pub(crate) async fn serve_box_agent_connection<C>(client: C, ctx: &BoxAgentContext) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let merged = MergedUpstream::new(
        ctx.windows.connect(),
        ctx.distro.clone(),
        ctx.policy.clone(),
        ctx.reporter.clone(),
    );
    broker_connection_live(
        client,
        &merged,
        &ctx.policy,
        ctx.liveness.as_ref(),
        HELPER_OWNER,
        &ctx.launch_id,
    )
    .await
}

/// Accepts the box's connections on `listener` until dropped or the owner
/// goes away: a peer of another uid is closed unread, at most eight
/// connections are held, and every connection goes to
/// [`serve_box_agent_connection`]. Dropping it ends the connections.
pub(crate) async fn serve_box_agent(listener: tokio::net::UnixListener, ctx: Arc<BoxAgentContext>) {
    let budget = ConnectionBudget::new(MAX_AGENT_CONNECTIONS);
    let mut connections = tokio::task::JoinSet::new();
    let mut poll = tokio::time::interval(REVOCATION_POLL);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((connection, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                if !connection.peer_cred().is_ok_and(|peer| peer.uid() == ctx.uid) {
                    tracing::info!(launch_id = %ctx.launch_id, "ssh agent socket client is another user; closed");
                    continue;
                }
                let Some(permit) = budget.try_acquire() else {
                    tracing::info!(launch_id = %ctx.launch_id, "ssh agent socket connection over the cap; closed");
                    continue;
                };
                let ctx = ctx.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    let _ = serve_box_agent_connection(connection, &ctx).await;
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            _ = poll.tick() => {
                if !ctx.liveness.live() {
                    return;
                }
            }
        }
    }
}
