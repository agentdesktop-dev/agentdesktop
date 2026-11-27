//! Who may use a launch listener: the peer rule of its binding, and the
//! pieces the rules are built from (the box's identity, the lookups of a
//! connection's owning process, the TCP table rows).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
}

/// The box of one launch, as the listener recognizes its connections: the
/// SID is set once the box runs, the lookup answers for each connection.
pub(crate) struct BoxIdentity {
    pub(crate) lookup: Arc<dyn PeerLookup>,
    /// How long after the listener opened a connection waits for the SID.
    pub(crate) watch: Duration,
    sid: Mutex<Option<String>>,
}

impl BoxIdentity {
    /// An identity whose SID is not known yet; `watch` runs from now.
    pub(crate) fn new(lookup: Arc<dyn PeerLookup>, watch: Duration) -> Self {
        Self {
            lookup,
            watch,
            sid: Mutex::new(None),
        }
    }

    /// Records the box's AppContainer SID.
    pub(crate) fn set_sid(&self, sid: String) {
        *self
            .sid
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sid);
    }

    /// The box's SID, when it is known.
    pub(crate) fn sid(&self) -> Option<String> {
        self.sid
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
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
pub(crate) struct TcpRow {
    pub local_addr: u32,
    pub local_port: u32,
    pub remote_addr: u32,
    pub remote_port: u32,
    pub owning_pid: u32,
}

/// The owning pid of the row whose local endpoint is `peer` and whose remote
/// endpoint is `local`.
// STUB (PR 11 tests first)
pub(crate) fn tcp_owner_pid(rows: &[TcpRow], peer: SocketAddr, local: SocketAddr) -> Option<u32> {
    let _ = (rows, peer, local);
    None
}
