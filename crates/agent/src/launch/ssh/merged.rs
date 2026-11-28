//! The ssh agent of a box in a WSL distro, in the helper: one socket for the
//! box that merges the keys of the Windows OpenSSH agent (reached through a
//! channel stream the daemon serves and filters) with the keys of the ssh
//! agent of the shell that launched the box (filtered here with the grant's
//! key policy).
//!
//! Stubs: the bodies that do the work are not written yet; the module only
//! gives the tests their types. Effects sit behind traits: the two upstream
//! agents ([`AgentUpstream`]), the way to a Windows agent stream
//! ([`StreamOpener`], [`AgentConnector`]), the owner's liveness
//! ([`super::Liveness`]) and the reports of distro agent use
//! ([`AgentUseReporter`]). Time is tokio's, so a test with paused time does
//! not wait for [`MERGE_AGENT_TIMEOUT`].

// The stubs are not called from production code yet.
#![allow(dead_code)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{AgentPolicy, AgentUpstream, Liveness};
use crate::channel::Mux;

/// How long each agent gets to answer a list request.
pub(crate) const MERGE_AGENT_TIMEOUT: Duration = Duration::from_secs(5);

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

/// The two agents of one box connection, merged. Created per box
/// connection: the map from key blob to the agent that listed it lives as
/// long as the connection.
pub(crate) struct MergedUpstream {
    windows: Arc<dyn AgentUpstream>,
    distro: Option<Arc<dyn AgentUpstream>>,
    policy: AgentPolicy,
    reporter: Arc<dyn AgentUseReporter>,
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
        }
    }

    /// The agent that listed `blob` on this connection, `None` for a key
    /// that was not listed (or not allowed).
    pub(crate) fn source_of(&self, _blob: &[u8]) -> Option<KeySource> {
        todo!("the blob-to-source map")
    }
}

#[async_trait::async_trait]
impl AgentUpstream for MergedUpstream {
    async fn round_trip(&self, _request: &[u8]) -> Result<Vec<u8>> {
        todo!("merge the two agents")
    }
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
        })
    }
}

/// One `agent` stream used as an upstream: complete frames both ways.
pub(crate) struct ChannelAgent {
    opener: Arc<dyn StreamOpener>,
}

#[async_trait::async_trait]
impl AgentUpstream for ChannelAgent {
    async fn round_trip(&self, _request: &[u8]) -> Result<Vec<u8>> {
        let _ = &self.opener;
        todo!("one request and one reply on the agent stream")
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
        let _ = &self.mux;
        todo!("open an agent stream")
    }
}

impl Liveness for HelperChannel {
    /// True while the channel is open and no `GOAWAY` has been seen.
    fn live(&self) -> bool {
        // Stub: a channel never ends.
        true
    }
}

impl AgentUseReporter for HelperChannel {
    fn distro_request(&self, _used: DistroAgentUse) {
        todo!("send the agentUse report")
    }
}

/// The ssh agent of the launching shell: a new connection per request to the
/// socket `SSH_AUTH_SOCK` named; `None` when it named none.
pub(crate) fn distro_agent(_socket: Option<&Path>) -> Option<Arc<dyn AgentUpstream>> {
    // Stub: no distro agent.
    None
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

/// Serves one box connection: the broker with a [`MergedUpstream`] of its
/// own and a Windows upstream from `ctx.windows`.
pub(crate) async fn serve_box_agent_connection<C>(_client: C, _ctx: &BoxAgentContext) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    todo!("serve a box agent connection")
}

/// Accepts the box's connections on `listener` until dropped: a peer of
/// another uid is closed unread, at most eight connections are held, and
/// every connection goes to [`serve_box_agent_connection`].
pub(crate) async fn serve_box_agent(
    _listener: tokio::net::UnixListener,
    _ctx: Arc<BoxAgentContext>,
) {
    todo!("accept the box's agent connections")
}
