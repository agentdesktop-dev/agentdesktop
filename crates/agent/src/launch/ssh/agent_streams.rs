//! The daemon's end of the ssh agent streams of a launch in a WSL distro: the
//! streams of kind `agent` the helper opens are brokered to the Windows
//! OpenSSH agent under the configured key policy, at most eight at a time
//! per launch, and end with the launch's session. The streams of kind `relay`
//! go to the relay entry as before.
//!
//! Stubs: the bodies that do the work are not written yet; the module only
//! gives the tests their types.

// The stubs are not called from production code yet.
#![allow(dead_code)]

use std::sync::Arc;

use super::{AgentPolicy, AgentUpstream, ConnectionBudget, Liveness, MAX_AGENT_CONNECTIONS};
use crate::channel::{Stream, StreamKind};
use crate::launch::wsl_channel::StreamServer;

/// Agent streams one launch may have open at once.
pub(crate) const AGENT_STREAMS_PER_LAUNCH: usize = MAX_AGENT_CONNECTIONS;

/// The agent streams of one launch.
pub(crate) struct AgentStreams {
    policy: AgentPolicy,
    windows_agent: Arc<dyn AgentUpstream>,
    liveness: Arc<dyn Liveness>,
    budget: ConnectionBudget,
    session_id: String,
    launch_id: String,
}

impl AgentStreams {
    /// `keys` is `git.ssh.keys` as configured; `windows_agent` is the user's
    /// Windows OpenSSH agent; `liveness` says whether the launch's session
    /// stands.
    pub(crate) fn new(
        keys: &[String],
        windows_agent: Arc<dyn AgentUpstream>,
        liveness: Arc<dyn Liveness>,
        session_id: String,
        launch_id: String,
    ) -> Self {
        Self {
            policy: AgentPolicy::from_config_keys(keys),
            windows_agent,
            liveness,
            budget: ConnectionBudget::new(AGENT_STREAMS_PER_LAUNCH),
            session_id,
            launch_id,
        }
    }

    /// Serves one stream: the broker on it, under the launch's policy, until
    /// the stream or the session ends. A stream over the budget is dropped,
    /// which resets it.
    pub(crate) fn serve(&self, _stream: Stream) {
        todo!("serve an agent stream")
    }
}

/// What serves a WSL launch's streams: `agent` streams to the launch's
/// [`AgentStreams`] when it has ssh hosts and are refused otherwise, `relay`
/// streams to the relay entry.
pub(crate) struct SshChannelStreams {
    relay: Arc<dyn StreamServer>,
    agent: Option<Arc<AgentStreams>>,
}

impl SshChannelStreams {
    pub(crate) fn new(relay: Arc<dyn StreamServer>, agent: Option<Arc<AgentStreams>>) -> Self {
        Self { relay, agent }
    }
}

impl StreamServer for SshChannelStreams {
    fn serve(&self, kind: StreamKind, stream: Stream) {
        // Stub: relay streams pass; agent streams are refused (dropped, so
        // reset) whatever the launch has.
        let _ = &self.agent;
        if kind == StreamKind::Relay {
            self.relay.serve(kind, stream);
        }
    }
}
