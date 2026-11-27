//! Who may use a launch listener: the peer rule of its binding, and the
//! pieces the rules are built from (the box's identity, the lookups of a
//! connection's owning process, the TCP table rows).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// What a launch listener demands of the connections it accepts, besides the
/// requests' own pairing.
#[derive(Clone, Debug)]
pub(crate) enum PeerRule {
    /// No check.
    None,
    /// The socket belongs to this uid (Linux, `/proc/net/tcp`).
    Uid(u32),
    /// The connection's owning process has the box's AppContainer SID
    /// (Windows, through the TCP table).
    AppContainer(Arc<BoxIdentity>),
    /// The first bytes of the connection are the pairing preface of the
    /// WSL helper's forwarder.
    Preface,
    /// The stream came through a launch's channel: the per-launch pipe
    /// admitted its client, so there is no peer to check.
    Channel,
}

/// What the owner of a connection can be asked, on Windows by the TCP table
/// and the process token. A seam, so the rule runs on any host with fakes.
pub(crate) trait PeerLookup: Send + Sync {
    /// The pid owning the connection whose local endpoint is `peer` and whose
    /// remote endpoint is `local` (the listener's address).
    fn owner_pid(&self, peer: SocketAddr, local: SocketAddr) -> Option<u32>;
    /// The AppContainer SID of the process `pid`; `None` when it has none or
    /// its token cannot be read.
    fn app_container_sid(&self, pid: u32) -> Option<String>;
    /// When the process `pid` was created; `None` when it cannot be read.
    fn created_at(&self, pid: u32) -> Option<SystemTime>;
}

/// The box of one launch, as the listener recognizes its connections: the
/// SID is set once the box runs, the lookup answers for each connection.
pub(crate) struct BoxIdentity {
    pub(crate) lookup: Arc<dyn PeerLookup>,
    /// How long after the listener opened (or the box started) a connection
    /// waits for the SID.
    pub(crate) watch: Duration,
    opened: std::sync::Mutex<Instant>,
    sid: tokio::sync::watch::Sender<Option<String>>,
}

impl BoxIdentity {
    /// An identity whose SID is not known yet; `watch` runs from now.
    pub(crate) fn new(lookup: Arc<dyn PeerLookup>, watch: Duration) -> Self {
        Self {
            lookup,
            watch,
            opened: std::sync::Mutex::new(Instant::now()),
            sid: tokio::sync::watch::Sender::new(None),
        }
    }

    /// Restarts the watch: the box has just been started, and the launch
    /// scans for its SID from now on.
    pub(crate) fn box_started(&self) {
        *self
            .opened
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Instant::now();
    }

    /// When the hold of early connections started.
    #[cfg(test)]
    pub(crate) fn hold_started(&self) -> Instant {
        *self
            .opened
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Records the box's AppContainer SID.
    pub(crate) fn set_sid(&self, sid: String) {
        self.sid.send_replace(Some(sid));
    }

    /// The box's SID, when it is known.
    pub(crate) fn sid(&self) -> Option<String> {
        self.sid.borrow().clone()
    }

    /// The box's SID, once it is known; `None` when the watch time has
    /// passed without it.
    pub(crate) async fn wait_for_sid(&self) -> Option<String> {
        let mut sid = self.sid.subscribe();
        let opened = *self
            .opened
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let deadline = tokio::time::Instant::from_std(opened + self.watch);
        tokio::time::timeout_at(deadline, sid.wait_for(Option::is_some))
            .await
            .ok()?
            .ok()?
            .clone()
    }

    /// Whether the connection from `peer` to the listener at `local`,
    /// accepted at `accepted`, is owned by a process of this box. Blocking:
    /// it reads the TCP table, a process token and the process times.
    pub(crate) fn owns(
        &self,
        sid: &str,
        peer: SocketAddr,
        local: SocketAddr,
        accepted: SystemTime,
    ) -> bool {
        // Pid 0 owns the rows of closed connections (`TIME_WAIT`).
        let Some(pid) = self.lookup.owner_pid(peer, local).filter(|pid| *pid != 0) else {
            return false;
        };
        // The connection is held while the SID is unknown: its owner may
        // exit meanwhile and its pid go to a later process of the box. The
        // owner must already have existed when the connection was accepted.
        self.lookup
            .app_container_sid(pid)
            .is_some_and(|found| found == sid)
            && self
                .lookup
                .created_at(pid)
                .is_some_and(|created| created <= accepted)
    }
}

impl std::fmt::Debug for BoxIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxIdentity")
            .field("sid", &self.sid())
            .field("watch", &self.watch)
            .finish()
    }
}

/// One row of the IPv4 TCP table with owners (`MIB_TCPROW_OWNER_PID`): the
/// addresses are the network-order bytes read as the machine's `u32`, the
/// ports carry their network-order bytes in the low 16 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct TcpRow {
    pub local_addr: u32,
    pub local_port: u32,
    pub remote_addr: u32,
    pub remote_port: u32,
    pub owning_pid: u32,
}

/// The owning pid of the row whose local endpoint is `peer` and whose remote
/// endpoint is `local`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn tcp_owner_pid(rows: &[TcpRow], peer: SocketAddr, local: SocketAddr) -> Option<u32> {
    let (SocketAddr::V4(peer), SocketAddr::V4(local)) = (peer, local) else {
        return None;
    };
    let address = |ip: std::net::Ipv4Addr| u32::from_ne_bytes(ip.octets());
    let port = |port: u16| u32::from(port.to_be());
    rows.iter()
        .find(|row| {
            row.local_addr == address(*peer.ip())
                && row.local_port & 0xffff == port(peer.port())
                && row.remote_addr == address(*local.ip())
                && row.remote_port & 0xffff == port(local.port())
        })
        .map(|row| row.owning_pid)
}

/// The lookup of this system: the TCP table and process tokens on Windows.
/// Elsewhere there is no such box, and it finds no owner.
pub(crate) fn system_lookup() -> Arc<dyn PeerLookup> {
    Arc::new(SystemLookup)
}

struct SystemLookup;

impl PeerLookup for SystemLookup {
    #[cfg(windows)]
    fn owner_pid(&self, peer: SocketAddr, local: SocketAddr) -> Option<u32> {
        match crate::launch::host::windows::tcp_table() {
            Ok(rows) => tcp_owner_pid(&rows, peer, local),
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "reading the TCP table failed");
                None
            }
        }
    }

    #[cfg(not(windows))]
    fn owner_pid(&self, _peer: SocketAddr, _local: SocketAddr) -> Option<u32> {
        None
    }

    #[cfg(windows)]
    fn app_container_sid(&self, pid: u32) -> Option<String> {
        crate::launch::host::windows::app_container_sid(pid)
            .ok()
            .flatten()
    }

    #[cfg(not(windows))]
    fn app_container_sid(&self, _pid: u32) -> Option<String> {
        None
    }

    #[cfg(windows)]
    fn created_at(&self, pid: u32) -> Option<SystemTime> {
        crate::launch::host::windows::process_created_at(pid).ok()
    }

    #[cfg(not(windows))]
    fn created_at(&self, _pid: u32) -> Option<SystemTime> {
        None
    }
}
