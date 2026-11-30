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
    AgentLines, AgentPolicy, AgentUpstream, ConnectionBudget, Liveness, MAX_AGENT_CONNECTIONS,
    RequestRate, broker_connection_logged,
};
use crate::channel::{Stream, StreamKind, StreamWatch};
use crate::launch::wsl_channel::StreamServer;

/// How much wider the daemon's limit on a helper's agent requests is than
/// the helper's limit on its box.
pub(crate) const HELPER_STREAM_RATE_FACTOR: f64 = 2.0;

/// Agent streams one launch may have open at once.
pub(crate) const AGENT_STREAMS_PER_LAUNCH: usize = MAX_AGENT_CONNECTIONS;

/// Refused agent streams of a launch, logged at most once a second: the
/// first of a second with the count of those not logged before it.
pub(crate) struct RefusedStreams {
    launch_id: String,
    state: Mutex<(Option<tokio::time::Instant>, u64)>,
}

impl Drop for RefusedStreams {
    /// The count of the last second is written too.
    fn drop(&mut self) {
        let (_, not_logged) = *self
            .state
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if not_logged > 0 {
            tracing::info!(
                launch_id = %self.launch_id,
                not_logged,
                "ssh agent streams refused and not logged one by one"
            );
        }
    }
}

/// The owner of one agent stream: the launch's session, and the stream
/// itself, which the helper may reset (it gave up on a request) or lose with
/// the channel. Either ends the request within a poll, logged as canceled.
struct StreamOwner {
    session: Arc<dyn Liveness>,
    stream: StreamWatch,
}

impl Liveness for StreamOwner {
    fn live(&self) -> bool {
        self.session.live() && !self.stream.gone()
    }
}

impl RefusedStreams {
    pub(crate) fn new(launch_id: String) -> Self {
        Self {
            launch_id,
            state: Mutex::new((None, 0)),
        }
    }

    pub(crate) fn refused(&self, stream: u32, reason: &str) {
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
    refused: RefusedStreams,
    /// The broker's lines of the launch: list lines counted across streams.
    lines: Arc<AgentLines>,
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
            refused: RefusedStreams::new(launch_id.clone()),
            // Twice the box's limit: the helper's limit on its box is the
            // tighter one, and this bounds a helper that does not keep it.
            lines: Arc::new(
                AgentLines::new(&session_id, &launch_id)
                    .with_rate(Arc::new(RequestRate::scaled(HELPER_STREAM_RATE_FACTOR))),
            ),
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
        let lines = self.lines.clone();
        // The request ends when the helper resets the stream (it gave up on
        // it), when the channel ends, or when the session ends: each within
        // a poll, with the request's line (canceled when it was in flight),
        // and the place among the eight is free again.
        let owner = StreamOwner {
            session: self.liveness.clone(),
            stream: stream.watch(),
        };
        tokio::spawn(async move {
            let _permit = permit;
            let _ =
                broker_connection_logged(stream, windows_agent.as_ref(), &policy, &owner, &lines)
                    .await;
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
