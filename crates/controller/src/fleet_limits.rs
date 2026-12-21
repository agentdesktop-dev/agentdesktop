//! Bounds on the device-facing fleet API.
//!
//! The fleet listener has to be reachable by every enrolled device, and client
//! certificates are optional on it because enrollment runs before a device has
//! one. These limits keep a client from holding resources on it indefinitely.

use std::{
    collections::HashMap,
    convert::Infallible,
    future::Future,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use agentdesktop_core::config::{ControllerFleetLimitsConfig, ControllerTelemetryRateLimit};
use agentdesktop_proto::fleet::{
    AgentMessage,
    fleet_agent_server::{FleetAgent, FleetAgentServer, SERVICE_NAME},
};
use anyhow::Context as _;
use futures_core::Stream;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, oneshot},
    time::Instant,
};
use tokio_stream::StreamExt as _;
use tonic::{
    Code, Status,
    body::Body,
    codegen::{Service, http},
    server::NamedService,
    service::Routes,
    transport::{
        Server, ServerTlsConfig,
        server::{TcpConnectInfo, TcpIncoming, TlsConnectInfo},
    },
};
use tower_layer::{Identity, Layer, Stack};

use crate::metrics::{FLEET_LISTENER, Limit, LimitMetrics, ListenerMetrics, Outcome};

mod connections;

pub(crate) use connections::{ConnectionLimits, Connections, LimitedConnection};
use connections::{LimitedIncoming, ReleaseOnDrop, SessionBusy, TrackRequests};

/// Limits applied to the fleet gRPC listener.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FleetLimits {
    /// The limits that depend on the deployment, set by the controller
    /// configuration (`fleetListener.limits`), where each is documented.
    pub configured: ControllerFleetLimitsConfig,
    /// Time a client has to finish the TLS handshake after connecting. Tonic sets
    /// no limit by default, so a client could hold a connection open forever by
    /// never sending its ClientHello.
    pub tls_handshake: Duration,
    /// Time a request handler has to produce its response. A streaming RPC's
    /// response is produced once the stream opens, so this does not end
    /// established streams such as `Connect`. Tonic enforces it, and
    /// `CountTimeouts` counts the requests it ends.
    pub request: Duration,
    /// How often an HTTP/2 PING checks a connection, and how long an unanswered
    /// PING waits before the connection is closed.
    pub keepalive_interval: Duration,
    pub keepalive_timeout: Duration,
    /// How long a connection may be silent before TCP keepalive probes start,
    /// for peers that vanish without closing.
    pub tcp_keepalive: Duration,
    /// Time a new connection has to make its first request, and time a
    /// connection may stay without any request in progress after its last one
    /// finished. A connection with a device's request in progress (including
    /// an open `Connect` stream) is never idle; any other request counts as
    /// activity when it starts and ends.
    pub first_request: Duration,
    pub idle_connection: Duration,
    /// HTTP/2 streams one connection may have open at once
    /// (`SETTINGS_MAX_CONCURRENT_STREAMS`). The client waits for one to close
    /// before opening another, so one connection cannot occupy an unbounded
    /// share of the server. Streams count until they close, not only while
    /// their handler runs, so this also bounds open `Connect` streams and
    /// responses the client does not read. hyper defaults to 200, but tonic
    /// passes `None` when this is not set, which removes the limit.
    pub concurrent_streams_per_connection: u32,
    /// Streams the server may reset over a connection's lifetime because the
    /// client broke the HTTP/2 protocol on them. Past this, the connection is
    /// closed with `ENHANCE_YOUR_CALM`. A client can otherwise provoke resets
    /// without end, which bypasses the protection against clients resetting
    /// streams themselves ("MadeYouReset"). h2 and hyper default to 1024, but
    /// tonic passes `None` when this is not set, which removes the limit.
    pub error_resets_per_connection: usize,
    /// Largest request from a caller without a device certificate: enrollment,
    /// which runs before a device has one, and any other call made without one
    /// (rejected by its handler, but only after the request has been decoded).
    /// Enrollment requests are small (a hostname and a CSR).
    pub unauthenticated_message_bytes: usize,
    /// How long `EnrollDevice` waits for an in-flight slot before it is
    /// refused. It waits rather than failing at once because the user has
    /// already signed in.
    pub enrollment_completion_wait: Duration,
    /// How often a device may open a `Connect` stream: up to
    /// `stream_open_burst` in a burst, refilled at one per `stream_open_refill`.
    /// Each open checks the access token with the identity provider.
    pub stream_open_burst: u32,
    pub stream_open_refill: Duration,
    /// How often a device may renew its certificate: up to `renewal_burst` in
    /// a burst, refilled at one per `renewal_refill`. A device renews its
    /// 30-day certificate about once a month, and each renewal writes two
    /// rows to the append-only audit log.
    pub renewal_burst: u32,
    pub renewal_refill: Duration,
    /// Telemetry events stored from one device, set by the controller
    /// configuration (`telemetry.deviceRateLimit`, see
    /// `FleetLimits::with_telemetry_rate_limit`). `None`, the default, stores
    /// every event.
    pub device_telemetry: Option<ControllerTelemetryRateLimit>,
}

/// Default limits. The controller configuration replaces `configured` (see
/// `FleetLimits::from_config`).
const FLEET_LIMITS: FleetLimits = FleetLimits {
    configured: ControllerFleetLimitsConfig::DEFAULT,
    tls_handshake: Duration::from_secs(10),
    request: Duration::from_secs(30),
    keepalive_interval: Duration::from_secs(30),
    keepalive_timeout: Duration::from_secs(20),
    tcp_keepalive: Duration::from_secs(60),
    first_request: Duration::from_secs(20),
    idle_connection: Duration::from_secs(120),
    concurrent_streams_per_connection: 64,
    error_resets_per_connection: 1024,
    unauthenticated_message_bytes: 64 * 1024,
    enrollment_completion_wait: Duration::from_secs(10),
    stream_open_burst: 20,
    stream_open_refill: Duration::from_secs(60),
    renewal_burst: 5,
    renewal_refill: Duration::from_secs(60 * 60),
    device_telemetry: None,
};

impl FleetLimits {
    /// The limits for a controller: the deployment-dependent ones from its
    /// configuration, and the defaults for the rest. Fails when a configured
    /// limit is out of range.
    pub fn from_config(config: &ControllerFleetLimitsConfig) -> anyhow::Result<Self> {
        config.validate()?;
        anyhow::ensure!(
            config.enrollment_in_flight <= Semaphore::MAX_PERMITS,
            "fleetListener.limits.enrollmentInFlight must be at most {}",
            Semaphore::MAX_PERMITS
        );
        Ok(Self {
            configured: *config,
            ..FLEET_LIMITS
        })
    }

    /// Limits the telemetry events stored from each device to `limit`; `None`
    /// stores every event.
    #[must_use]
    pub fn with_telemetry_rate_limit(
        mut self,
        limit: Option<ControllerTelemetryRateLimit>,
    ) -> Self {
        self.device_telemetry = limit;
        self
    }

    /// Binds the fleet listener on `address`, over TLS when `tls` is given,
    /// with every connection and request limit applied. The listener serves
    /// the fleet service with its message limits (`FleetListener::serve`).
    /// The limits that act are counted in `metrics`.
    pub fn listener(
        &self,
        address: SocketAddr,
        tls: Option<ServerTlsConfig>,
        metrics: &LimitMetrics,
    ) -> anyhow::Result<FleetListener> {
        // The listener and the request layer share one registry: the listener
        // admits and closes connections, and the layer marks them busy.
        let connections = Connections::new(self.connection_limits(), FLEET_LISTENER, metrics);
        let metrics = metrics.listener(FLEET_LISTENER);
        let mut server = Server::builder()
            .timeout(self.request)
            .http2_keepalive_interval(Some(self.keepalive_interval))
            .http2_keepalive_timeout(Some(self.keepalive_timeout))
            .max_concurrent_streams(self.concurrent_streams_per_connection)
            .http2_max_local_error_reset_streams(Some(self.error_resets_per_connection))
            .layer(CountTimeouts {
                timeout: self.request,
                metrics: metrics.clone(),
            })
            .layer(connections.track_requests());
        if let Some(tls) = tls {
            server = server
                .tls_config(tls.timeout(self.tls_handshake))
                .context("configure fleet listener TLS")?;
        }
        let incoming = TcpIncoming::bind(address)
            .with_context(|| format!("bind fleet listener on {address}"))?
            .with_nodelay(Some(true))
            .with_keepalive(Some(self.tcp_keepalive));
        let local_address = incoming
            .local_addr()
            .context("read fleet listener address")?;
        Ok(FleetListener {
            limits: *self,
            server,
            incoming: connections.incoming(incoming),
            local_address,
            metrics,
        })
    }

    /// The fleet gRPC service with message size limits applied.
    fn fleet_service<T: FleetAgent>(
        &self,
        service: T,
        metrics: ListenerMetrics,
    ) -> FleetService<T> {
        let service = Arc::new(service);
        FleetService {
            unauthenticated: FleetAgentServer::from_arc(service.clone())
                .max_decoding_message_size(self.unauthenticated_message_bytes)
                .max_encoding_message_size(self.configured.max_message_bytes),
            devices: FleetAgentServer::from_arc(service)
                .max_decoding_message_size(self.configured.max_message_bytes)
                .max_encoding_message_size(self.configured.max_message_bytes),
            metrics,
        }
    }

    /// The connection admission and idle limits for the fleet listener.
    fn connection_limits(&self) -> ConnectionLimits {
        ConnectionLimits {
            max_connections: self.configured.max_connections,
            connections_per_address: self.configured.connections_per_address,
            first_request: self.first_request,
            idle: self.idle_connection,
        }
    }
}

/// The bound fleet listener, from `FleetLimits::listener`.
pub struct FleetListener {
    limits: FleetLimits,
    server: Server<Stack<TrackRequests, Stack<CountTimeouts, Identity>>>,
    incoming: LimitedIncoming<TcpIncoming>,
    local_address: SocketAddr,
    metrics: ListenerMetrics,
}

impl FleetListener {
    /// The address the listener is bound to.
    pub fn local_address(&self) -> SocketAddr {
        self.local_address
    }

    /// Serves `service`, with the fleet message limits, and the other `routes`
    /// until the listener fails.
    pub async fn serve<T: FleetAgent>(
        self,
        service: T,
        routes: Routes,
    ) -> Result<(), tonic::transport::Error> {
        let mut server = self.server;
        server
            .add_routes(routes.add_service(self.limits.fleet_service(service, self.metrics)))
            .serve_with_incoming(self.incoming)
            .await
    }

    #[cfg(test)]
    fn connections(&self) -> &Connections {
        self.incoming.connections()
    }
}

/// The fleet gRPC service, with a smaller request limit for enrollment and for
/// callers without a device certificate. Tonic sets message limits per service,
/// so those requests go to their own instance of the generated server.
struct FleetService<T> {
    unauthenticated: FleetAgentServer<T>,
    devices: FleetAgentServer<T>,
    metrics: ListenerMetrics,
}

impl<T> Clone for FleetService<T> {
    fn clone(&self) -> Self {
        Self {
            unauthenticated: self.unauthenticated.clone(),
            devices: self.devices.clone(),
            metrics: self.metrics.clone(),
        }
    }
}

/// How the fleet limits treat a `FleetAgent` method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RpcClass {
    /// Called before the device has a certificate. Its requests get the small
    /// message limit whether or not a certificate is presented, and its handler
    /// must take a permit from `EnrollmentLimiter` before any other work.
    Enrollment,
    /// Called with a device certificate: the device message limit. Without a
    /// certificate it gets the small limit, and its handler rejects it.
    Device,
    /// The device's `Connect` stream. Its connection stays busy for as long as
    /// the session lasts, not only while the handler runs (see `SessionBusy`).
    /// Every RPC whose response is a stream needs this class, and only those.
    Connect,
}

/// Every `FleetAgent` method in `fleet.proto`, with its class. A test fails
/// when an RPC is missing here, so a new or renamed one cannot skip its limits.
const RPC_CLASSES: &[(&str, RpcClass)] = &[
    ("GetLoginConfiguration", RpcClass::Enrollment),
    ("EnrollDevice", RpcClass::Enrollment),
    ("RenewDeviceCertificate", RpcClass::Device),
    ("GetLlmGatewayCredential", RpcClass::Device),
    ("GetDeviceUsage", RpcClass::Device),
    ("AttachUser", RpcClass::Device),
    ("DetachUser", RpcClass::Device),
    ("Connect", RpcClass::Connect),
];

/// The class of the `FleetAgent` method at `path`, or `None` for another path.
fn rpc_class(path: &str) -> Option<RpcClass> {
    let method = path
        .strip_prefix('/')?
        .strip_prefix(SERVICE_NAME)?
        .strip_prefix('/')?;
    RPC_CLASSES
        .iter()
        .find(|(name, _)| *name == method)
        .map(|(_, class)| *class)
}

fn is_enrollment(path: &str) -> bool {
    rpc_class(path) == Some(RpcClass::Enrollment)
}

/// Whether `path` is the `Connect` stream, whose response lasts as long as the
/// device's session.
fn is_connect(path: &str) -> bool {
    rpc_class(path) == Some(RpcClass::Connect)
}

/// Whether the TLS client presented a certificate signed by the device CA
/// (the handshake rejects any other).
fn has_device_certificate<B>(request: &http::Request<B>) -> bool {
    request
        .extensions()
        .get::<TlsConnectInfo<TcpConnectInfo>>()
        .and_then(TlsConnectInfo::peer_certs)
        .is_some_and(|certificates| !certificates.is_empty())
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

impl<T, B> Service<http::Request<B>> for FleetService<T>
where
    FleetAgentServer<T>:
        Service<http::Request<B>, Response = http::Response<Body>, Error = Infallible>,
    <FleetAgentServer<T> as Service<http::Request<B>>>::Future: Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self.unauthenticated.poll_ready(context) {
            Poll::Ready(Ok(())) => self.devices.poll_ready(context),
            other => other,
        }
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        let (response, limit) =
            if is_enrollment(request.uri().path()) || !has_device_certificate(&request) {
                (
                    self.unauthenticated.call(request),
                    Limit::UnauthenticatedMessageBytes,
                )
            } else {
                (self.devices.call(request), Limit::MaxMessageBytes)
            };
        let metrics = self.metrics.clone();
        Box::pin(async move {
            let response = response.await?;
            // A request over the size limit fails to decode before its handler
            // runs, and tonic answers `OUT_OF_RANGE` with the status kept on
            // the response. No handler returns that code. A `Connect` message
            // over the limit fails the stream instead (`DeviceStream::next`).
            if response
                .extensions()
                .get::<Status>()
                .is_some_and(|status| status.code() == Code::OutOfRange)
            {
                metrics.hit(limit, Outcome::Rejected);
            }
            Ok(response)
        })
    }
}

/// Counts the requests that tonic's request timeout (`FleetLimits::request`)
/// ends. Tonic applies that timeout outside every layer we add, so this layer
/// can't see the response it gives, only the request dropped unanswered.
/// Tonic's timeout is the shorter of `timeout` and the client's own
/// `grpc-timeout`, so a request dropped before `timeout` was ended by its
/// client, and isn't counted.
#[derive(Clone)]
pub(crate) struct CountTimeouts {
    timeout: Duration,
    metrics: ListenerMetrics,
}

impl<S> Layer<S> for CountTimeouts {
    type Service = TimeoutsCounted<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TimeoutsCounted {
            inner,
            timeout: self.timeout,
            metrics: self.metrics.clone(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct TimeoutsCounted<S> {
    inner: S,
    timeout: Duration,
    metrics: ListenerMetrics,
}

impl<S> Service<http::Request<Body>> for TimeoutsCounted<S>
where
    S: Service<http::Request<Body>>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let mut unanswered = Unanswered {
            started: Instant::now(),
            timeout: self.timeout,
            metrics: Some(self.metrics.clone()),
        };
        let response = self.inner.call(request);
        Box::pin(async move {
            let response = response.await;
            unanswered.answer();
            response
        })
    }
}

/// How much sooner than `CountTimeouts` tonic starts its timeout's clock: it
/// starts it just before it passes the request in.
const TIMEOUT_SLACK: Duration = Duration::from_millis(10);

/// A request in progress, counted as timed out if it's dropped unanswered at
/// the deadline.
struct Unanswered {
    started: Instant,
    timeout: Duration,
    /// `None` once the request is answered.
    metrics: Option<ListenerMetrics>,
}

impl Unanswered {
    fn answer(&mut self) {
        self.metrics = None;
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        if let Some(metrics) = &self.metrics
            && self.started.elapsed() + TIMEOUT_SLACK >= self.timeout
        {
            metrics.hit(Limit::RequestTimeout, Outcome::TimedOut);
        }
    }
}

impl<T> NamedService for FleetService<T> {
    const NAME: &'static str = SERVICE_NAME;
}

/// The address a per-address limit counts against: an IPv4 address, or the /64
/// network of an IPv6 one, since one IPv6 host usually controls a whole /64.
pub(crate) fn address_key(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => address,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        },
    }
}

/// Admission control for the unauthenticated enrollment RPCs.
#[derive(Clone)]
pub(crate) struct EnrollmentLimiter {
    in_flight: Arc<Semaphore>,
    peers: Arc<Mutex<PeerBuckets>>,
    /// Each address's budget: `burst` enrollment requests, refilled at one per
    /// `refill`.
    burst: u32,
    refill: Duration,
    completion_wait: Duration,
    metrics: ListenerMetrics,
}

/// Enrollment buckets by address, in two generations. When the current
/// generation fills up it becomes the previous one, and the old previous one is
/// dropped; a peer found in the previous generation moves back to the current
/// one. Active peers keep their buckets, and the table never holds more than
/// two generations.
#[derive(Default)]
struct PeerBuckets {
    current: HashMap<IpAddr, Bucket>,
    previous: HashMap<IpAddr, Bucket>,
}

const PEERS_PER_GENERATION: usize = 10_000;

impl PeerBuckets {
    fn bucket(&mut self, peer: IpAddr, fresh: Bucket) -> &mut Bucket {
        if !self.current.contains_key(&peer) {
            let bucket = self.previous.remove(&peer).unwrap_or(fresh);
            if self.current.len() >= PEERS_PER_GENERATION {
                self.previous = std::mem::take(&mut self.current);
            }
            self.current.insert(peer, bucket);
        }
        self.current
            .get_mut(&peer)
            .expect("bucket was just inserted")
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }
}

/// The longest a `Bucket` asks a caller to wait for its next token.
const LONGEST_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

/// A token bucket: up to `burst` tokens, refilled at one per `refill`.
#[derive(Clone, Copy)]
struct Bucket {
    burst: f64,
    refill: Duration,
    tokens: f64,
    updated: Instant,
}

impl Bucket {
    fn full(burst: u32, refill: Duration, now: Instant) -> Self {
        let burst = f64::from(burst);
        Self {
            burst,
            refill,
            tokens: burst,
            updated: now,
        }
    }

    /// Refills the bucket for the time since its last use, then takes one token.
    fn take(&mut self, now: Instant) -> bool {
        self.tokens = self.refilled(now);
        self.updated = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }

    /// Refills the bucket, then spends one token even when none is left (the
    /// bucket goes into debt). Returns when the next token is available:
    /// `None` when one is left now.
    fn spend(&mut self, now: Instant) -> Option<Instant> {
        self.tokens = self.refilled(now) - 1.0;
        self.updated = now;
        self.next_token(now)
    }

    /// When the bucket next holds a whole token: `None` when it does now.
    fn next_token(&self, now: Instant) -> Option<Instant> {
        let tokens = self.refilled(now);
        if tokens >= 1.0 {
            return None;
        }
        // Capped, so an absurdly long refill setting cannot overflow the instant.
        let wait = Duration::try_from_secs_f64(self.refill.as_secs_f64() * (1.0 - tokens))
            .map_or(LONGEST_WAIT, |wait| wait.min(LONGEST_WAIT));
        Some(now + wait)
    }

    fn refilled(&self, now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(self.updated);
        (self.tokens + elapsed.as_secs_f64() / self.refill.as_secs_f64()).min(self.burst)
    }
}

impl EnrollmentLimiter {
    pub(crate) fn new(limits: &FleetLimits, metrics: &LimitMetrics) -> Self {
        Self {
            in_flight: Arc::new(Semaphore::new(limits.configured.enrollment_in_flight)),
            peers: Arc::default(),
            burst: limits.configured.enrollment_burst,
            refill: limits.configured.enrollment_refill,
            completion_wait: limits.enrollment_completion_wait,
            metrics: metrics.listener(FLEET_LISTENER),
        }
    }

    /// Admits one `GetLoginConfiguration` from `peer`, or rejects it with
    /// `RESOURCE_EXHAUSTED`. Hold the returned permit until the request finishes.
    pub(crate) fn admit(&self, peer: Option<SocketAddr>) -> Result<OwnedSemaphorePermit, Status> {
        self.spend(peer)?;
        self.in_flight
            .clone()
            .try_acquire_owned()
            .map_err(|_| self.in_flight_refusal())
    }

    /// Admits one `EnrollDevice` from `peer`. It spends the address's budget
    /// like `admit`, since enrolling does not depend on an earlier admitted
    /// request, then waits up to `enrollment_completion_wait` for an in-flight
    /// slot rather than failing at once. Hold the returned permit until the
    /// request finishes.
    pub(crate) async fn admit_enrollment(
        &self,
        peer: Option<SocketAddr>,
    ) -> Result<OwnedSemaphorePermit, Status> {
        self.spend(peer)?;
        match tokio::time::timeout(self.completion_wait, self.in_flight.clone().acquire_owned())
            .await
        {
            Ok(Ok(permit)) => Ok(permit),
            _ => Err(self.in_flight_refusal()),
        }
    }

    /// Spends one request from `peer`'s budget, or rejects the request.
    fn spend(&self, peer: Option<SocketAddr>) -> Result<(), Status> {
        // The address's budget is spent before a slot is sought, so a request
        // refused for want of a slot still counts against it. Otherwise, while
        // a flood holds every slot, the flooding addresses would keep their
        // whole budget and take the slots back the moment they free up.
        if let Some(peer) = peer
            && !self.take(peer.ip(), Instant::now())
        {
            self.metrics.hit(Limit::EnrollmentRate, Outcome::Rejected);
            if let Some(refused) = ENROLLMENT_RATE.event(Instant::now()) {
                tracing::warn!(
                    latest_address = %address_key(peer.ip()),
                    refused_since_last_warning = refused,
                    "refused enrollment requests over the per-address rate limit"
                );
            }
            return Err(Status::resource_exhausted(
                "too many enrollment requests from this address; retry later",
            ));
        }
        Ok(())
    }

    fn take(&self, peer: IpAddr, now: Instant) -> bool {
        let mut peers = self.peers.lock().expect("enrollment limiter lock poisoned");
        peers
            .bucket(
                address_key(peer),
                Bucket::full(self.burst, self.refill, now),
            )
            .take(now)
    }

    fn in_flight_refusal(&self) -> Status {
        self.metrics
            .hit(Limit::EnrollmentInFlight, Outcome::Rejected);
        if let Some(refused) = ENROLLMENT_IN_FLIGHT.event(Instant::now()) {
            tracing::warn!(
                refused_since_last_warning = refused,
                "refused enrollment requests with every in-flight slot taken"
            );
        }
        Status::resource_exhausted("too many enrollment requests in progress; retry later")
    }
}

/// `Connect` state by device. A device has at most one open stream: opening a
/// new stream tells the device's previous one to close, so a device that
/// reconnects (after sleep, for example) is never blocked by a stream the
/// controller has not yet noticed is dead. The device's message budget, its
/// telemetry budget and its budget for opening streams live here too, so
/// reconnecting does not reset them, and so does its budget for certificate
/// renewals.
#[derive(Clone)]
pub(crate) struct DeviceStreams {
    devices: Arc<Mutex<HashMap<String, DeviceState>>>,
    next: Arc<AtomicU64>,
    limits: FleetLimits,
    metrics: ListenerMetrics,
}

struct DeviceState {
    /// The open stream's generation and the signal that replaces it.
    current: Option<(u64, oneshot::Sender<StreamEnd>)>,
    /// Shared with the device's open stream, which spends it per message
    /// without taking the registry lock.
    messages: Arc<Mutex<Bucket>>,
    /// Shared with the device's open stream like `messages`; `None` when
    /// telemetry is not limited.
    telemetry: Option<Arc<Mutex<Bucket>>>,
    opens: Bucket,
    renewals: Bucket,
}

impl DeviceState {
    fn new(limits: &FleetLimits, now: Instant) -> Self {
        let configured = &limits.configured;
        Self {
            current: None,
            messages: Arc::new(Mutex::new(Bucket::full(
                configured.device_message_burst,
                configured.device_message_refill,
                now,
            ))),
            telemetry: limits
                .device_telemetry
                .map(|limit| Arc::new(Mutex::new(Bucket::full(limit.burst, limit.refill, now)))),
            opens: Bucket::full(limits.stream_open_burst, limits.stream_open_refill, now),
            renewals: Bucket::full(limits.renewal_burst, limits.renewal_refill, now),
        }
    }
}

/// Device entries kept before idle ones (no open stream) are dropped, or twice
/// `max_connections` if that is more: each open stream holds a connection, so
/// dropping idle entries always frees at least half the table. Only devices
/// with a certificate from the device CA get an entry.
const MAX_TRACKED_DEVICES: usize = 100_000;

impl DeviceStreams {
    pub(crate) fn new(limits: &FleetLimits, metrics: &LimitMetrics) -> Self {
        Self {
            devices: Arc::default(),
            next: Arc::default(),
            limits: *limits,
            metrics: metrics.listener(FLEET_LISTENER),
        }
    }

    fn with_device<T>(&self, device_id: &str, f: impl FnOnce(&mut DeviceState) -> T) -> T {
        let mut devices = self
            .devices
            .lock()
            .expect("device stream registry lock poisoned");
        let max_devices =
            MAX_TRACKED_DEVICES.max(self.limits.configured.max_connections.saturating_mul(2));
        if devices.len() >= max_devices && !devices.contains_key(device_id) {
            devices.retain(|_, device| device.current.is_some());
        }
        let device = devices
            .entry(device_id.to_owned())
            .or_insert_with(|| DeviceState::new(&self.limits, Instant::now()));
        f(device)
    }

    /// Admits one more `Connect` from `device_id`, or rejects it with
    /// `RESOURCE_EXHAUSTED` when the device opens streams too often. Call this
    /// before any per-stream work, such as checking the access token. A stream
    /// opens only with the returned permit.
    pub(crate) fn admit_open(&self, device_id: &str) -> Result<StreamPermit, Status> {
        let admitted = self.with_device(device_id, |device| device.opens.take(Instant::now()));
        if admitted {
            Ok(StreamPermit {
                streams: self.clone(),
                device_id: device_id.to_owned(),
            })
        } else {
            self.metrics.hit(Limit::StreamOpenRate, Outcome::Rejected);
            if let Some(refused) = STREAM_OPENS.event(Instant::now()) {
                tracing::warn!(
                    latest_device_id = device_id,
                    refused_since_last_warning = refused,
                    "refused Connect streams from devices that open them too often"
                );
            }
            Err(Status::resource_exhausted(
                "this device opened too many streams; retry later",
            ))
        }
    }
}

impl DeviceStreams {
    /// Admits one `RenewDeviceCertificate` from `device_id`, or rejects it with
    /// `RESOURCE_EXHAUSTED` when the device renews too often. Call this before
    /// checking the access token, which calls the identity provider.
    pub(crate) fn admit_renewal(&self, device_id: &str) -> Result<(), Status> {
        if self.with_device(device_id, |device| device.renewals.take(Instant::now())) {
            return Ok(());
        }
        self.metrics.hit(Limit::RenewalRate, Outcome::Rejected);
        if let Some(refused) = RENEWALS.event(Instant::now()) {
            tracing::warn!(
                latest_device_id = device_id,
                refused_since_last_warning = refused,
                "refused certificate renewals from devices that renew too often"
            );
        }
        Err(Status::resource_exhausted(
            "this device renewed its certificate too often; retry later",
        ))
    }
}

impl DeviceStreams {
    /// Tells the open stream of `device_id`, if any, to close because the
    /// device was removed. The device keeps its budgets.
    pub(crate) fn remove(&self, device_id: &str) {
        let current = self
            .devices
            .lock()
            .expect("device stream registry lock poisoned")
            .get_mut(device_id)
            .and_then(|device| device.current.take());
        if let Some((_, current)) = current {
            let _ = current.send(StreamEnd::Removed);
        }
    }
}

/// Why a device's open stream was told to end.
#[derive(Clone, Copy, Debug)]
enum StreamEnd {
    Superseded,
    Removed,
}

impl StreamEnd {
    fn event<T>(self) -> StreamEvent<T> {
        match self {
            Self::Superseded => StreamEvent::Superseded,
            Self::Removed => StreamEvent::Removed,
        }
    }
}

/// Permission to open one `Connect` stream for a device, from
/// `DeviceStreams::admit_open`.
pub(crate) struct StreamPermit {
    streams: DeviceStreams,
    device_id: String,
}

impl StreamPermit {
    /// Opens the device's stream for its `Connect` request, and tells the
    /// device's previous stream, if any, to close.
    pub(crate) fn open<S>(self, request: tonic::Request<S>) -> DeviceStream<S> {
        let busy = SessionBusy::release_for(&request);
        let generation = self.streams.next.fetch_add(1, Ordering::Relaxed);
        let (replace, superseded) = oneshot::channel();
        let (previous, messages, telemetry) = self.streams.with_device(&self.device_id, |device| {
            (
                device.current.replace((generation, replace)),
                device.messages.clone(),
                device.telemetry.clone(),
            )
        });
        if let Some((_, previous)) = previous {
            let _ = previous.send(StreamEnd::Superseded);
        }
        DeviceStream {
            inbound: request.into_inner(),
            ending: Ok(superseded),
            registration: Registration {
                streams: self.streams,
                device_id: self.device_id,
                generation,
                messages,
                telemetry,
            },
            _busy: busy,
        }
    }
}

/// A device's open `Connect` stream, from `StreamPermit::open`. It reads the
/// device's messages within the device's budget. It holds the stream's
/// registration, until a newer stream from the device replaces it, and the
/// connection's busy release when the request has one (see `SessionBusy`).
/// Dropping it gives up both.
pub(crate) struct DeviceStream<S = tonic::Streaming<AgentMessage>> {
    inbound: S,
    /// Resolves when the stream must end: the device opened a newer stream,
    /// or was removed. Once it has, why.
    ending: Result<oneshot::Receiver<StreamEnd>, StreamEnd>,
    registration: Registration,
    _busy: Option<ReleaseOnDrop>,
}

/// What a device's stream yields next.
#[derive(Debug)]
pub(crate) enum StreamEvent<T> {
    /// A message from the device, read within its budget.
    Message(T),
    /// The device opened a newer stream, so this one should close.
    Superseded,
    /// The device was removed from the controller, so this stream should close.
    Removed,
    /// The device closed its request stream.
    Ended,
    /// The device's request stream failed.
    Failed(Status),
}

impl<S> DeviceStream<S> {
    /// Waits for the device's next message, or for a newer stream from the
    /// device to replace this one, or for the device to be removed. A device that has spent its message budget
    /// is not read from until the budget refills; HTTP/2 flow control then
    /// makes it wait to send, so a busy device is slowed down rather than
    /// disconnected. A message the device had already sent when the budget
    /// refilled was held back, and counts as `device_message_rate`. A message
    /// larger than the HTTP/2 stream window (1 MiB) can't be sent ahead in
    /// full, so it isn't counted.
    ///
    /// Cancel-safe: a message is spent from the budget, and counted as held
    /// back, only when one is read.
    pub(crate) async fn next<T>(&mut self) -> StreamEvent<T>
    where
        S: Stream<Item = Result<T, Status>> + Unpin,
    {
        let Self {
            inbound,
            ending,
            registration,
            ..
        } = self;
        let receiver = match ending {
            Ok(receiver) => receiver,
            Err(ended) => return ended.event(),
        };
        // Also says whether the message was held back: already sent when the
        // budget refilled.
        let read = async {
            let ready = registration.bucket().next_token(Instant::now());
            let Some(ready) = ready else {
                return (false, inbound.next().await);
            };
            tokio::time::sleep_until(ready).await;
            match std::future::poll_fn(|context| {
                Poll::Ready(Pin::new(&mut *inbound).poll_next(context))
            })
            .await
            {
                Poll::Ready(message) => (true, message),
                Poll::Pending => (false, inbound.next().await),
            }
        };
        tokio::select! {
            end = receiver => {
                // A signal dropped unsent ends the stream as replaced.
                let end = end.unwrap_or(StreamEnd::Superseded);
                *ending = Err(end);
                end.event()
            }
            (held, message) = read => match message {
                Some(Ok(message)) => {
                    if held {
                        registration.held_back();
                    }
                    registration.spend_message(Instant::now());
                    StreamEvent::Message(message)
                }
                Some(Err(status)) => {
                    // The only status decoding gives a message over the size
                    // limit.
                    if status.code() == Code::OutOfRange {
                        registration
                            .streams
                            .metrics
                            .hit(Limit::MaxMessageBytes, Outcome::Rejected);
                    }
                    StreamEvent::Failed(status)
                }
                None => StreamEvent::Ended,
            },
        }
    }

    /// The fleet listener's metrics, for limits the session applies itself.
    pub(crate) fn metrics(&self) -> &ListenerMetrics {
        &self.registration.streams.metrics
    }

    /// Spends one telemetry event from the device's telemetry budget. Returns
    /// whether to store the event: always when telemetry is not limited.
    pub(crate) fn admit_telemetry(&self) -> bool {
        self.registration.admit_telemetry(Instant::now())
    }
}

/// A stream's place as its device's registered stream, with the device's
/// message budget. Dropping it unregisters the stream.
struct Registration {
    streams: DeviceStreams,
    device_id: String,
    generation: u64,
    messages: Arc<Mutex<Bucket>>,
    telemetry: Option<Arc<Mutex<Bucket>>>,
}

impl Registration {
    fn bucket(&self) -> std::sync::MutexGuard<'_, Bucket> {
        self.messages
            .lock()
            .expect("device message budget lock poisoned")
    }

    /// Spends one message from the device's budget. Returns when the budget
    /// allows the next one: `None` when it allows it now.
    fn spend_message(&self, now: Instant) -> Option<Instant> {
        self.bucket().spend(now)
    }

    /// Spends one telemetry event from the device's telemetry budget, or
    /// counts and warns about a dropped one.
    fn admit_telemetry(&self, now: Instant) -> bool {
        let Some(telemetry) = &self.telemetry else {
            return true;
        };
        if telemetry
            .lock()
            .expect("device telemetry budget lock poisoned")
            .take(now)
        {
            return true;
        }
        self.streams
            .metrics
            .hit(Limit::DeviceTelemetryRate, Outcome::Dropped);
        if let Some(dropped) = DEVICE_TELEMETRY.event(now) {
            tracing::warn!(
                latest_device_id = %self.device_id,
                dropped_since_last_warning = dropped,
                "dropped telemetry events from devices over telemetry.deviceRateLimit"
            );
        }
        false
    }

    /// Counts a message that was read only once the device's budget refilled.
    fn held_back(&self) {
        self.streams
            .metrics
            .hit(Limit::DeviceMessageRate, Outcome::Throttled);
        if let Some(throttled) = DEVICE_MESSAGES.event(Instant::now()) {
            tracing::warn!(
                latest_device_id = %self.device_id,
                throttled_since_last_warning = throttled,
                "slowed reading from devices that send messages faster than their budget"
            );
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut devices = self
            .streams
            .devices
            .lock()
            .expect("device stream registry lock poisoned");
        // A newer stream for the same device keeps its registration.
        if let Some(device) = devices.get_mut(&self.device_id)
            && device
                .current
                .as_ref()
                .is_some_and(|(generation, _)| *generation == self.generation)
        {
            device.current = None;
        }
    }
}

/// A warning for an event that can repeat at a high rate, such as a refused
/// request, connection or message, where a line per event would flood the
/// log. It logs at most one line per `WARNING_INTERVAL` and says how many
/// events it stands for: every event since the last warning, from
/// any client or device, reported with the first event after the interval
/// (however much later that is). A warning that names a client or device names
/// only the latest one.
pub(crate) struct ThrottledWarning {
    state: Mutex<WarningState>,
}

struct WarningState {
    last: Option<Instant>,
    events: u64,
}

const WARNING_INTERVAL: Duration = Duration::from_secs(10);

impl ThrottledWarning {
    pub(crate) const fn new() -> Self {
        Self {
            state: Mutex::new(WarningState {
                last: None,
                events: 0,
            }),
        }
    }

    /// Counts one event. Returns the number of events since the last warning,
    /// including this one, when it is time to log another.
    pub(crate) fn event(&self, now: Instant) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.events += 1;
        if state
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < WARNING_INTERVAL)
        {
            return None;
        }
        state.last = Some(now);
        Some(std::mem::take(&mut state.events))
    }
}

static ENROLLMENT_RATE: ThrottledWarning = ThrottledWarning::new();
static ENROLLMENT_IN_FLIGHT: ThrottledWarning = ThrottledWarning::new();
static STREAM_OPENS: ThrottledWarning = ThrottledWarning::new();
static RENEWALS: ThrottledWarning = ThrottledWarning::new();
static DEVICE_MESSAGES: ThrottledWarning = ThrottledWarning::new();
static DEVICE_TELEMETRY: ThrottledWarning = ThrottledWarning::new();

#[cfg(test)]
mod tests;
