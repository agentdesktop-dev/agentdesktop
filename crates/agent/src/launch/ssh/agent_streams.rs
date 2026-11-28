//! The daemon's end of the ssh agent streams of a launch in a WSL distro: the
//! streams of kind `agent` the helper opens are brokered to the Windows
//! OpenSSH agent under the configured key policy, at most eight at a time
//! per launch, and end with the launch's session. The streams of kind `relay`
//! go to the relay entry as before.
//!
//! The helper is not trusted here: whatever it asks, the list it gets holds
//! only the keys the daemon's configuration allows, a sign for any other key
//! never reaches the Windows agent, and operations other than list and sign
//! are refused.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{
    AgentPolicy, AgentUpstream, ConnectionBudget, Liveness, MAX_AGENT_CONNECTIONS,
    broker_connection_live,
};
use crate::channel::{Stream, StreamKind};
use crate::launch::wsl_channel::StreamServer;

/// Agent streams one launch may have open at once.
pub(crate) const AGENT_STREAMS_PER_LAUNCH: usize = MAX_AGENT_CONNECTIONS;

/// Refused agent streams of a launch, logged at most once a second: the
/// first of a second with the count of those not logged before it.
pub(crate) struct RefusedStreams {
    launch_id: String,
    state: Mutex<(Option<tokio::time::Instant>, u64)>,
}

impl RefusedStreams {
    pub(crate) fn new(launch_id: String) -> Self {
        Self {
            launch_id,
            state: Mutex::new((None, 0)),
        }
    }

    fn refused(&self, stream: u32, reason: &str) {
        let now = tokio::time::Instant::now();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (last, not_logged) = &mut *state;
        if last.is_some_and(|last| now.duration_since(last) < Duration::from_secs(1)) {
            *not_logged += 1;
            return;
        }
        *last = Some(now);
        let earlier = std::mem::take(not_logged);
        tracing::info!(
            launch_id = %self.launch_id,
            stream,
            reason,
            not_logged = earlier,
            "ssh agent stream refused"
        );
    }
}

/// The agent streams of one launch.
pub(crate) struct AgentStreams {
    policy: AgentPolicy,
    windows_agent: Arc<dyn AgentUpstream>,
    liveness: Arc<dyn Liveness>,
    budget: ConnectionBudget,
    session_id: String,
    launch_id: String,
    refused: RefusedStreams,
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
            refused: RefusedStreams::new(launch_id.clone()),
            launch_id,
        }
    }

    /// Serves one stream: the broker on it, under the launch's policy, until
    /// the stream or the session ends. A stream over the budget is dropped,
    /// which resets it.
    pub(crate) fn serve(&self, stream: Stream) {
        let Some(permit) = self.budget.try_acquire() else {
            self.refused
                .refused(stream.id(), "the launch has eight agent streams open");
            return;
        };
        if !self.liveness.live() {
            return;
        }
        let policy = self.policy.clone();
        let windows_agent = self.windows_agent.clone();
        let liveness = self.liveness.clone();
        let session_id = self.session_id.clone();
        let launch_id = self.launch_id.clone();
        // The task ends with the stream: when the helper ends or resets it
        // (also while a request waits on the agent, which frees the place
        // at once), or within a poll of the session ending. The stream is
        // reset when it is dropped.
        let ended = stream.ended();
        tokio::spawn(async move {
            let _permit = permit;
            let broker = broker_connection_live(
                stream,
                windows_agent.as_ref(),
                &policy,
                liveness.as_ref(),
                &session_id,
                &launch_id,
            );
            tokio::select! {
                _ = broker => {}
                () = ended => {}
            }
        });
    }
}

/// What serves a WSL launch's streams: `agent` streams to the launch's
/// [`AgentStreams`] when it has ssh hosts and are refused otherwise, `relay`
/// streams to the relay entry.
pub(crate) struct SshChannelStreams {
    relay: Arc<dyn StreamServer>,
    agent: Option<Arc<AgentStreams>>,
    refused: RefusedStreams,
}

impl SshChannelStreams {
    #[cfg(test)]
    pub(crate) fn new(relay: Arc<dyn StreamServer>, agent: Option<Arc<AgentStreams>>) -> Self {
        Self::for_launch(relay, agent, "-".to_owned())
    }

    /// `new`, naming the launch in the log lines of refused streams.
    pub(crate) fn for_launch(
        relay: Arc<dyn StreamServer>,
        agent: Option<Arc<AgentStreams>>,
        launch_id: String,
    ) -> Self {
        Self {
            relay,
            agent,
            refused: RefusedStreams::new(launch_id),
        }
    }
}

impl StreamServer for SshChannelStreams {
    fn serve(&self, kind: StreamKind, stream: Stream) {
        match kind {
            StreamKind::Relay => self.relay.serve(kind, stream),
            StreamKind::Agent => match &self.agent {
                Some(agent) => agent.serve(stream),
                // A launch without ssh hosts has no agent: the stream is
                // dropped, which resets it.
                None => {
                    self.refused
                        .refused(stream.id(), "the launch has no ssh hosts");
                    drop(stream);
                }
            },
        }
    }
}
