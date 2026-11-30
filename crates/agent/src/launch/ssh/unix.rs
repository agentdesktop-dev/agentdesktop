//! The Unix-socket transport of the ssh agent proxy and the ssh legs, for a
//! Linux box.
//!
//! A Linux box has a private network and reaches only the relay, so nothing
//! here listens on a port. The daemon binds Unix sockets in a directory of
//! the launch directory, which is granted to the box: `agent.sock` carries
//! the brokered agent protocol (`SSH_AUTH_SOCK`), and one `leg-<n>.sock` per
//! allowlisted host is a byte pump to that host's port 22, reached from the
//! box's ssh through `ProxyCommand`.

use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

use super::{
    AgentLines, AgentPolicy, AgentUpstream, ConnectionBudget, MAX_AGENT_CONNECTIONS,
    MAX_AGENT_MESSAGE, MAX_LEG_CONNECTIONS, SessionClock, broker_connection_shared,
    serve_leg_connection,
};
use crate::llm_proxy::{REVOCATION_POLL, sessions::SessionRegistry};

/// The socket of leg `index` in the launch's socket directory.
pub(crate) fn leg_socket_name(index: usize) -> String {
    format!("leg-{index}.sock")
}

/// The user's own agent: a fresh connection per request, complete frames
/// both ways, like the Windows upstream.
pub(crate) struct UserAgent {
    socket: PathBuf,
}

impl UserAgent {
    pub(crate) fn new(socket: PathBuf) -> Self {
        Self { socket }
    }
}

#[async_trait::async_trait]
impl AgentUpstream for UserAgent {
    async fn round_trip(&self, request: &[u8]) -> Result<Vec<u8>> {
        let mut agent = UnixStream::connect(&self.socket)
            .await
            .with_context(|| format!("connect {}", self.socket.display()))?;
        agent
            .write_all(request)
            .await
            .context("write the request")?;
        let mut header = [0u8; 4];
        agent
            .read_exact(&mut header)
            .await
            .context("read the reply length")?;
        let declared = u32::from_be_bytes(header) as usize;
        if declared == 0 || declared > MAX_AGENT_MESSAGE {
            bail!("agent reply length out of bounds: {declared}");
        }
        let mut reply = header.to_vec();
        reply.resize(4 + declared, 0);
        agent
            .read_exact(&mut reply[4..])
            .await
            .context("read the reply")?;
        Ok(reply)
    }
}

/// Binds a socket only this user can connect to. A leftover file at the path
/// is an error: the launch directory is new.
pub(crate) fn bind_private(path: &Path) -> Result<UnixListener> {
    let listener =
        UnixListener::bind(path).with_context(|| format!("bind socket {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restrict socket {}", path.display()))?;
    Ok(listener)
}

/// Whether the peer of `stream` is a process of this daemon's user. The
/// socket's mode already says so; this is the second check.
fn peer_is_this_user(stream: &UnixStream) -> bool {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    stream.peer_cred().is_ok_and(|peer| peer.uid() == uid)
}

/// Starts the agent broker on `listener`. `user_agent` is the socket of the
/// user's own agent (the daemon's `SSH_AUTH_SOCK`); without one the launch
/// fails, because the box's environment already names the broker socket.
pub(crate) fn start_agent_socket_server(
    listener: UnixListener,
    user_agent: Option<PathBuf>,
    policy: AgentPolicy,
    sessions: SessionRegistry,
    session_id: String,
    launch_id: String,
    clock: SessionClock,
) -> Result<()> {
    let Some(socket) = user_agent else {
        bail!("the daemon has no SSH_AUTH_SOCK, so there is no ssh agent to broker");
    };
    tracing::info!(session = %session_id, launch_id = %launch_id, "ssh agent socket created");
    tokio::spawn(async move {
        let budget = ConnectionBudget::new(MAX_AGENT_CONNECTIONS);
        let upstream = Arc::new(UserAgent { socket });
        // One for the launch: its list lines are counted across connections.
        let lines = Arc::new(AgentLines::new(&session_id, &launch_id));
        let mut poll = tokio::time::interval(REVOCATION_POLL);
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((connection, _)) = accepted else { continue };
                    if !peer_is_this_user(&connection) {
                        tracing::info!(session = %session_id, launch_id = %launch_id, "ssh agent socket client is another user; closed");
                        continue;
                    }
                    match budget.try_acquire() {
                        None => tracing::info!(session = %session_id, launch_id = %launch_id, "ssh agent socket connection over the cap; closed"),
                        Some(permit) => {
                            let upstream = upstream.clone();
                            let policy = policy.clone();
                            let sessions = sessions.clone();
                            let lines = lines.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = broker_connection_shared(
                                    connection,
                                    upstream.as_ref(),
                                    &policy,
                                    &sessions,
                                    &lines,
                                )
                                .await;
                            });
                        }
                    }
                }
                _ = poll.tick() => {
                    if !sessions.live(&session_id, clock()) {
                        break;
                    }
                }
            }
        }
    });
    Ok(())
}

/// Serves one host's leg on a Unix socket: each connection is a byte pump to
/// `host:22`, capped and torn down with the session like a TCP leg.
pub(crate) async fn serve_unix_leg(
    listener: UnixListener,
    host: String,
    sessions: SessionRegistry,
    session_id: String,
    launch_id: String,
    clock: SessionClock,
) {
    let budget = ConnectionBudget::new(MAX_LEG_CONNECTIONS);
    let mut poll = tokio::time::interval(REVOCATION_POLL);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((client, _)) = accepted else { continue };
                if !peer_is_this_user(&client) {
                    continue;
                }
                match budget.try_acquire() {
                    None => tracing::info!(session = %session_id, launch_id = %launch_id, host = %host, "ssh leg connection over the cap; closed"),
                    Some(permit) => {
                        let sessions = sessions.clone();
                        let session_id = session_id.clone();
                        let launch_id = launch_id.clone();
                        let host = host.clone();
                        tokio::spawn(async move {
                            // A socket leg has no port of its own; the line
                            // carries the destination's.
                            serve_leg_connection(
                                client, permit, &host, 22, &sessions, &session_id, &launch_id,
                            )
                            .await;
                        });
                    }
                }
            }
            _ = poll.tick() => {
                if !sessions.live(&session_id, clock()) {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_user_agent_round_trip_carries_one_complete_frame_each_way() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("agent");
        let agent = UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (mut connection, _) = agent.accept().await.unwrap();
            let mut request = [0u8; 5];
            connection.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [0, 0, 0, 1, 11]);
            connection
                .write_all(&[0, 0, 0, 5, 12, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let upstream = UserAgent { socket };
        let reply = upstream.round_trip(&[0, 0, 0, 1, 11]).await.unwrap();
        assert_eq!(reply, [0, 0, 0, 5, 12, 0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn a_reply_with_an_impossible_length_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("agent");
        let agent = UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (mut connection, _) = agent.accept().await.unwrap();
            let mut request = [0u8; 5];
            connection.read_exact(&mut request).await.unwrap();
            connection.write_all(&[0, 0, 0, 0]).await.unwrap();
        });
        let upstream = UserAgent { socket };
        assert!(upstream.round_trip(&[0, 0, 0, 1, 11]).await.is_err());
    }

    #[tokio::test]
    async fn a_private_socket_is_owner_only_and_never_replaces_a_file() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("s");
        let _listener = bind_private(&socket).unwrap();
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(bind_private(&socket).is_err());
        let client = UnixStream::connect(&socket).await.unwrap();
        assert!(peer_is_this_user(&client));
    }

    #[tokio::test]
    async fn without_a_user_agent_the_broker_does_not_start() {
        let directory = tempfile::tempdir().unwrap();
        let listener = bind_private(&directory.path().join("s")).unwrap();
        let error = start_agent_socket_server(
            listener,
            None,
            AgentPolicy::from_config_keys(&[]),
            SessionRegistry::default(),
            "s".into(),
            "l".into(),
            Arc::new(|| 0),
        )
        .unwrap_err();
        assert!(error.to_string().contains("SSH_AUTH_SOCK"));
    }
}
