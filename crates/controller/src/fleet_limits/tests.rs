use std::{net::SocketAddr, pin::Pin, time::Duration};

use agentdesktop_proto::fleet::{
    AgentMessage, AttachUserRequest, AttachUserResponse, ControllerMessage, DetachUserRequest,
    DetachUserResponse, DeviceCertificateResponse, DeviceUsageRequest, DeviceUsageResponse,
    EnrollDeviceRequest, EnrollResponse, LlmGatewayCredentialRequest, LlmGatewayCredentialResponse,
    LoginConfiguration, LoginConfigurationRequest, RenewDeviceCertificateRequest,
    fleet_agent_client::FleetAgentClient, fleet_agent_server::FleetAgent,
};
use futures_core::Stream;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
    time,
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Code, Request, Response, Status, Streaming,
    service::Routes,
    transport::{Identity, ServerTlsConfig},
};

use super::{
    Connections, DeviceStreams, FLEET_LIMITS, FleetLimits, RPC_CLASSES, RpcClass, rpc_class,
};
use crate::metrics::{Limit, LimitMetrics, Outcome, Telemetry};

/// Fails the test, instead of hanging it, when the server never ends the wait.
async fn bounded<T>(call: impl std::future::Future<Output = T>) -> T {
    time::timeout(Duration::from_secs(5), call)
        .await
        .expect("the server did not enforce the limit")
}

/// A fleet service whose calls take `delay`; `Connect` sends a message after each
/// `delay`, twice, then ends its session. Like the controller's `Connect`, it
/// holds the device's stream for the session, which keeps the connection busy.
#[derive(Clone)]
struct Slow {
    delay: Duration,
}

type MessageStream = Pin<Box<dyn Stream<Item = Result<ControllerMessage, Status>> + Send>>;

#[tonic::async_trait]
impl FleetAgent for Slow {
    type ConnectStream = MessageStream;

    async fn get_login_configuration(
        &self,
        _: Request<LoginConfigurationRequest>,
    ) -> Result<Response<LoginConfiguration>, Status> {
        time::sleep(self.delay).await;
        Ok(Response::new(LoginConfiguration::default()))
    }

    async fn enroll_device(
        &self,
        _: Request<EnrollDeviceRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        Err(Status::unimplemented("test"))
    }

    async fn renew_device_certificate(
        &self,
        _: Request<RenewDeviceCertificateRequest>,
    ) -> Result<Response<DeviceCertificateResponse>, Status> {
        Err(Status::unimplemented("test"))
    }

    async fn get_llm_gateway_credential(
        &self,
        _: Request<LlmGatewayCredentialRequest>,
    ) -> Result<Response<LlmGatewayCredentialResponse>, Status> {
        Err(Status::unimplemented("test"))
    }

    async fn get_device_usage(
        &self,
        _: Request<DeviceUsageRequest>,
    ) -> Result<Response<DeviceUsageResponse>, Status> {
        Err(Status::unimplemented("test"))
    }

    async fn attach_user(
        &self,
        _: Request<AttachUserRequest>,
    ) -> Result<Response<AttachUserResponse>, Status> {
        Err(Status::unimplemented("test"))
    }

    async fn detach_user(
        &self,
        _: Request<DetachUserRequest>,
    ) -> Result<Response<DetachUserResponse>, Status> {
        Err(Status::unimplemented("test"))
    }

    async fn connect(
        &self,
        request: Request<Streaming<AgentMessage>>,
    ) -> Result<Response<Self::ConnectStream>, Status> {
        let stream = DeviceStreams::new(&FLEET_LIMITS, &LimitMetrics::disabled())
            .admit_open("device")
            .expect("the first open is admitted")
            .open(request);
        let (sender, receiver) = mpsc::channel(2);
        let delay = self.delay;
        tokio::spawn(async move {
            let _stream = stream;
            for _ in 0..2 {
                time::sleep(delay).await;
                if sender.send(Ok(ControllerMessage::default())).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(receiver))))
    }
}

/// Serves `service` with `limits`, over TLS when `identity` is given.
async fn serve(limits: FleetLimits, identity: Option<Identity>, service: Slow) -> SocketAddr {
    let tls = identity.map(|identity| ServerTlsConfig::new().identity(identity));
    serve_tracked(limits, tls, service).await.0
}

/// Like `serve`, with any TLS configuration, also returning the connection registry.
async fn serve_tracked(
    limits: FleetLimits,
    tls: Option<ServerTlsConfig>,
    service: impl FleetAgent,
) -> (SocketAddr, Connections) {
    serve_measured(limits, tls, service, &LimitMetrics::disabled()).await
}

/// Like `serve_tracked`, counting the limits that act in `metrics`.
async fn serve_measured(
    limits: FleetLimits,
    tls: Option<ServerTlsConfig>,
    service: impl FleetAgent,
    metrics: &LimitMetrics,
) -> (SocketAddr, Connections) {
    // As the controller does at startup, so TLS works whichever rustls
    // backends the test build enables.
    crate::install_rustls_provider();
    // The controller's own listener, so these tests exercise what it runs.
    let listener = limits
        .listener(SocketAddr::from(([127, 0, 0, 1], 0)), tls, metrics)
        .unwrap();
    let address = listener.local_address();
    let connections = listener.connections().clone();
    tokio::spawn(listener.serve(service, Routes::default()));
    (address, connections)
}

async fn client(address: SocketAddr) -> FleetAgentClient<tonic::transport::Channel> {
    // The generated `connect` RPC shadows the client's `connect` constructor.
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    FleetAgentClient::new(channel)
}

/// Reads and discards everything the server sends until it closes the connection.
async fn until_closed(mut stream: TcpStream) {
    let mut buffer = [0_u8; 1024];
    while matches!(stream.read(&mut buffer).await, Ok(read) if read > 0) {}
}

#[tokio::test]
async fn a_client_that_never_finishes_the_tls_handshake_is_disconnected() {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let identity = Identity::from_pem(certified.cert.pem(), certified.signing_key.serialize_pem());
    let limits = FleetLimits {
        tls_handshake: Duration::from_millis(200),
        ..FLEET_LIMITS
    };
    let address = serve(
        limits,
        Some(identity),
        Slow {
            delay: Duration::ZERO,
        },
    )
    .await;

    // Connect and never send a ClientHello.
    let stream = TcpStream::connect(address).await.unwrap();

    bounded(until_closed(stream)).await;
}

#[tokio::test]
async fn a_request_that_runs_too_long_is_ended() {
    let limits = FleetLimits {
        request: Duration::from_millis(200),
        ..FLEET_LIMITS
    };
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_measured(
        limits,
        None,
        Slow {
            delay: Duration::from_secs(30),
        },
        &telemetry.limits(),
    )
    .await;

    let error = bounded(
        client(address)
            .await
            .get_login_configuration(LoginConfigurationRequest {}),
    )
    .await
    .expect_err("a request outlived the request timeout");

    assert_eq!(error.code(), Code::Cancelled, "{error}");
    assert_eq!(
        telemetry.hits("fleet", Limit::RequestTimeout, Outcome::TimedOut),
        1
    );
}

#[tokio::test]
async fn a_request_ended_by_its_own_deadline_is_not_counted() {
    let limits = FleetLimits {
        request: Duration::from_secs(4),
        ..FLEET_LIMITS
    };
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_measured(
        limits,
        None,
        Slow {
            delay: Duration::from_secs(30),
        },
        &telemetry.limits(),
    )
    .await;
    let mut request = Request::new(LoginConfigurationRequest {});
    request.set_timeout(Duration::from_millis(200));

    let error = bounded(client(address).await.get_login_configuration(request))
        .await
        .expect_err("a request outlived its own deadline");

    // Tonic ended it at the client's deadline, the shorter one. The client
    // gives up there too, so give the server time to drop the request.
    assert_eq!(error.code(), Code::Cancelled, "{error}");
    time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        telemetry.hits("fleet", Limit::RequestTimeout, Outcome::TimedOut),
        0
    );
}

#[tokio::test]
async fn the_request_timeout_does_not_end_an_open_stream() {
    let limits = FleetLimits {
        request: Duration::from_millis(200),
        ..FLEET_LIMITS
    };
    // Each message arrives after more than the request timeout.
    let delay = limits.request * 2;
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_measured(limits, None, Slow { delay }, &telemetry.limits()).await;
    let (_outbound, receiver) = mpsc::channel::<AgentMessage>(1);

    let mut stream = bounded(client(address).await.connect(ReceiverStream::new(receiver)))
        .await
        .expect("open the stream")
        .into_inner();

    for message in 0..2 {
        let received = bounded(stream.message())
            .await
            .unwrap_or_else(|error| panic!("stream ended at message {message}: {error}"));
        assert!(received.is_some(), "stream closed at message {message}");
    }
    assert_eq!(
        telemetry.hits("fleet", Limit::RequestTimeout, Outcome::TimedOut),
        0
    );
}

#[tokio::test]
async fn a_connection_that_stops_answering_pings_is_closed() {
    let limits = FleetLimits {
        keepalive_interval: Duration::from_millis(100),
        keepalive_timeout: Duration::from_millis(100),
        ..FLEET_LIMITS
    };
    let address = serve(
        limits,
        None,
        Slow {
            delay: Duration::ZERO,
        },
    )
    .await;
    let mut stream = TcpStream::connect(address).await.unwrap();

    // Open an HTTP/2 connection (preface and an empty SETTINGS frame), then go
    // silent: never acknowledge the server's SETTINGS or PINGs.
    stream.write_all(PREFACE).await.unwrap();

    bounded(until_closed(stream)).await;
}

/// The error code of the GOAWAY the server sends, or `None` if it closes the
/// connection without one.
async fn goaway_code(mut stream: TcpStream) -> Option<u32> {
    loop {
        let mut header = [0_u8; 9];
        stream.read_exact(&mut header).await.ok()?;
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        let mut payload = vec![0_u8; length];
        stream.read_exact(&mut payload).await.ok()?;
        // GOAWAY: last stream ID, then the error code.
        if header[3] == 0x7 {
            return Some(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
        }
    }
}

#[tokio::test]
async fn a_client_that_provokes_too_many_stream_resets_is_disconnected() {
    let limits = FleetLimits {
        error_resets_per_connection: 1,
        ..FLEET_LIMITS
    };
    let address = serve(
        limits,
        None,
        Slow {
            delay: Duration::ZERO,
        },
    )
    .await;
    let mut stream = TcpStream::connect(address).await.unwrap();

    // The preface and an empty SETTINGS frame, then two PRIORITY frames that
    // make streams 1 and 3 depend on themselves. Each is a stream error, so the
    // server resets the stream.
    let mut frames = PREFACE.to_vec();
    for stream_id in [1_u32, 3] {
        frames.extend_from_slice(&[0, 0, 5, 0x2, 0]);
        frames.extend_from_slice(&stream_id.to_be_bytes());
        frames.extend_from_slice(&stream_id.to_be_bytes());
        frames.push(0);
    }
    stream.write_all(&frames).await.unwrap();

    // ENHANCE_YOUR_CALM
    assert_eq!(bounded(goaway_code(stream)).await, Some(0xb));
}

/// How long two concurrent half-second calls take on one connection.
async fn two_calls_on_one_connection(limits: FleetLimits) -> Duration {
    let delay = Duration::from_millis(500);
    let address = serve(limits, None, Slow { delay }).await;
    let mut client = client(address).await;
    // One quick call first, so the HTTP/2 SETTINGS exchange (which carries the
    // stream limit) has completed before the measured calls.
    let _ = client.get_device_usage(DeviceUsageRequest::default()).await;
    let (mut first, mut second) = (client.clone(), client);
    let started = time::Instant::now();
    let (a, b) = bounded(async {
        tokio::join!(
            first.get_login_configuration(LoginConfigurationRequest {}),
            second.get_login_configuration(LoginConfigurationRequest {}),
        )
    })
    .await;
    a.unwrap();
    b.unwrap();
    started.elapsed()
}

#[tokio::test]
async fn streams_beyond_the_per_connection_limit_wait() {
    let limits = FleetLimits {
        concurrent_streams_per_connection: 1,
        ..FLEET_LIMITS
    };

    let elapsed = two_calls_on_one_connection(limits).await;

    assert!(
        elapsed >= Duration::from_millis(950),
        "ran concurrently: {elapsed:?}"
    );
}

fn small_messages() -> FleetLimits {
    let mut limits = FleetLimits {
        unauthenticated_message_bytes: 128,
        ..FLEET_LIMITS
    };
    limits.configured.max_message_bytes = 1024;
    limits
}

#[tokio::test]
async fn an_oversized_enrollment_request_is_rejected() {
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_measured(
        small_messages(),
        None,
        Slow {
            delay: Duration::ZERO,
        },
        &telemetry.limits(),
    )
    .await;

    let error = bounded(client(address).await.enroll_device(EnrollDeviceRequest {
        hostname: "h".repeat(512),
        ..Default::default()
    }))
    .await
    .expect_err("an oversized enrollment request was accepted");

    assert_eq!(error.code(), Code::OutOfRange, "{error}");
    assert_eq!(
        telemetry.hits(
            "fleet",
            Limit::UnauthenticatedMessageBytes,
            Outcome::Rejected
        ),
        1
    );
    assert_eq!(
        telemetry.hits("fleet", Limit::MaxMessageBytes, Outcome::Rejected),
        0
    );
}

/// The device that `Pki`'s device certificate identifies.
const DEVICE_ID: &str = "7ca03414-bb20-4c80-98ef-7b0538b988ba";

/// A device CA with a server certificate for `localhost` and a certificate for
/// the device `DEVICE_ID`, which the controller issues.
struct Pki {
    ca: tonic::transport::Certificate,
    server: Identity,
    device: Identity,
}

fn pki() -> Pki {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose,
    };

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let leaf = |name: &str| {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap();
        Identity::from_pem(certificate.pem(), key.serialize_pem())
    };
    Pki {
        ca: tonic::transport::Certificate::from_pem(ca.pem()),
        server: leaf("localhost"),
        device: leaf(&format!("{DEVICE_ID}.device.agentdesktop.invalid")),
    }
}

/// Serves with the production TLS shape: device CA, client certificate optional.
async fn serve_mtls(limits: FleetLimits, pki: &Pki) -> (SocketAddr, Connections) {
    serve_mtls_with(
        limits,
        pki,
        Slow {
            delay: Duration::ZERO,
        },
    )
    .await
}

/// Like `serve_mtls`, serving `service`.
async fn serve_mtls_with(
    limits: FleetLimits,
    pki: &Pki,
    service: impl FleetAgent,
) -> (SocketAddr, Connections) {
    serve_mtls_measured(limits, pki, service, &LimitMetrics::disabled()).await
}

/// Like `serve_mtls_with`, counting the limits that act in `metrics`.
async fn serve_mtls_measured(
    limits: FleetLimits,
    pki: &Pki,
    service: impl FleetAgent,
    metrics: &LimitMetrics,
) -> (SocketAddr, Connections) {
    let tls = ServerTlsConfig::new()
        .identity(pki.server.clone())
        .client_ca_root(pki.ca.clone())
        .client_auth_optional(true);
    serve_measured(limits, Some(tls), service, metrics).await
}

/// A TLS endpoint for `address`, presenting the device certificate when `device`.
fn tls_endpoint(address: SocketAddr, pki: &Pki, device: bool) -> tonic::transport::Endpoint {
    let mut tls = tonic::transport::ClientTlsConfig::new()
        .ca_certificate(pki.ca.clone())
        .domain_name("localhost");
    if device {
        tls = tls.identity(pki.device.clone());
    }
    tonic::transport::Endpoint::from_shared(format!("https://{address}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
}

async fn tls_client(
    address: SocketAddr,
    pki: &Pki,
    device: bool,
) -> FleetAgentClient<tonic::transport::Channel> {
    FleetAgentClient::new(tls_endpoint(address, pki, device).connect().await.unwrap())
}

fn renewal(bytes: usize) -> RenewDeviceCertificateRequest {
    RenewDeviceCertificateRequest {
        certificate_signing_request_der: vec![0; bytes],
    }
}

#[tokio::test]
async fn device_calls_keep_the_larger_message_limit() {
    let pki = pki();
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_mtls_measured(
        small_messages(),
        &pki,
        Slow {
            delay: Duration::ZERO,
        },
        &telemetry.limits(),
    )
    .await;
    let mut client = tls_client(address, &pki, true).await;

    // Over the unauthenticated limit but within the device limit: reaches the handler.
    let within = bounded(client.renew_device_certificate(renewal(512)))
        .await
        .expect_err("the test service rejects every renewal");
    assert_eq!(within.code(), Code::Unimplemented, "{within}");
    assert_eq!(
        telemetry.hits("fleet", Limit::MaxMessageBytes, Outcome::Rejected),
        0
    );

    let over = bounded(client.renew_device_certificate(renewal(4096)))
        .await
        .expect_err("an oversized device request was accepted");
    assert_eq!(over.code(), Code::OutOfRange, "{over}");
    assert_eq!(
        telemetry.hits("fleet", Limit::MaxMessageBytes, Outcome::Rejected),
        1
    );
    assert_eq!(
        telemetry.hits(
            "fleet",
            Limit::UnauthenticatedMessageBytes,
            Outcome::Rejected
        ),
        0
    );
}

#[tokio::test]
async fn callers_without_a_device_certificate_get_the_small_limit_on_every_call() {
    let pki = pki();
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_mtls_measured(
        small_messages(),
        &pki,
        Slow {
            delay: Duration::ZERO,
        },
        &telemetry.limits(),
    )
    .await;
    let mut client = tls_client(address, &pki, false).await;

    let error = bounded(client.renew_device_certificate(renewal(512)))
        .await
        .expect_err("a large request without a certificate reached the handler");

    assert_eq!(error.code(), Code::OutOfRange, "{error}");
    assert_eq!(
        telemetry.hits(
            "fleet",
            Limit::UnauthenticatedMessageBytes,
            Outcome::Rejected
        ),
        1
    );
    assert_eq!(
        telemetry.hits("fleet", Limit::MaxMessageBytes, Outcome::Rejected),
        0
    );
}

#[tokio::test]
async fn enrollment_gets_the_small_limit_even_with_a_device_certificate() {
    let pki = pki();
    let (address, _) = serve_mtls(small_messages(), &pki).await;
    let mut client = tls_client(address, &pki, true).await;

    // Over the unauthenticated limit but within the device limit.
    let error = bounded(client.enroll_device(EnrollDeviceRequest {
        hostname: "h".repeat(512),
        ..Default::default()
    }))
    .await
    .expect_err("a large enrollment request reached the handler");

    assert_eq!(error.code(), Code::OutOfRange, "{error}");
}

#[tokio::test]
async fn a_tls_connection_that_never_makes_a_request_is_closed() {
    use std::io::Read;

    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let pki = pki();
    let mut limits = FLEET_LIMITS;
    limits.first_request = Duration::from_millis(300);
    let (address, _) = serve_mtls(limits, &pki).await;
    let ca = pki.ca.clone().into_inner();

    // Finish the TLS handshake, then send nothing: not even the HTTP/2
    // preface, so the server is still detecting the protocol.
    let closed = tokio::task::spawn_blocking(move || {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(&ca).expect("parse device CA"))
            .expect("trust device CA");
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut tls = rustls::ClientConnection::new(
            std::sync::Arc::new(config),
            "localhost".try_into().expect("server name"),
        )
        .expect("TLS client");
        let mut socket = std::net::TcpStream::connect(address).expect("connect");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        while tls.is_handshaking() {
            tls.complete_io(&mut socket).expect("TLS handshake");
        }

        let mut stream = rustls::Stream::new(&mut tls, &mut socket);
        let mut buffer = [0_u8; 1024];
        loop {
            match stream.read(&mut buffer) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return false;
                }
                Err(_) => return true,
            }
        }
    })
    .await
    .unwrap();

    assert!(closed, "the server kept a silent TLS connection open");
}

#[tokio::test]
async fn a_tls_connection_idle_after_its_last_request_is_closed() {
    let pki = pki();
    let mut limits = FLEET_LIMITS;
    // Far past the test's bound, so only the idle close can end the connection.
    limits.first_request = Duration::from_secs(60);
    limits.idle_connection = Duration::from_millis(200);
    let (address, connections) = serve_mtls(limits, &pki).await;
    let mut client = tls_client(address, &pki, true).await;
    bounded(client.get_login_configuration(LoginConfigurationRequest {}))
        .await
        .unwrap();
    assert_eq!(connections.open_count(), 1);

    bounded(async {
        while connections.open_count() > 0 {
            time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

/// Whether the server keeps `stream` open for a while. An accepted connection
/// receives the server's HTTP/2 SETTINGS and then waits for the client; a
/// rejected one is closed (end of stream) right away.
async fn stays_open(mut stream: TcpStream) -> bool {
    let mut buffer = [0_u8; 1024];
    let closed = time::timeout(Duration::from_millis(300), async {
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await;
    closed.is_err()
}

#[tokio::test]
async fn at_the_per_address_cap_the_addresses_longest_idle_connection_makes_room() {
    let mut limits = FLEET_LIMITS;
    limits.configured.connections_per_address = 2;
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_measured(
        limits,
        None,
        Slow {
            delay: Duration::ZERO,
        },
        &telemetry.limits(),
    )
    .await;
    let oldest = TcpStream::connect(address).await.unwrap();
    time::sleep(Duration::from_millis(50)).await;
    let newer = TcpStream::connect(address).await.unwrap();
    time::sleep(Duration::from_millis(50)).await;

    let newest = TcpStream::connect(address).await.unwrap();

    bounded(until_closed(oldest)).await;
    assert!(stays_open(newest).await, "the new connection was refused");
    assert_eq!(
        telemetry.hits("fleet", Limit::ConnectionsPerAddress, Outcome::Evicted),
        1
    );
    assert_eq!(
        telemetry.hits("fleet", Limit::ConnectionsPerAddress, Outcome::Rejected),
        0
    );
    drop(newer);
}

#[tokio::test]
async fn at_the_per_address_cap_a_new_connection_is_closed_when_every_connection_is_busy() {
    let pki = pki();
    let mut limits = FLEET_LIMITS;
    limits.configured.connections_per_address = 1;
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_mtls_measured(
        limits,
        &pki,
        Slow {
            delay: Duration::from_millis(500),
        },
        &telemetry.limits(),
    )
    .await;
    let (_outbound, receiver) = mpsc::channel::<AgentMessage>(1);
    let mut stream = bounded(
        tls_client(address, &pki, true)
            .await
            .connect(ReceiverStream::new(receiver)),
    )
    .await
    .expect("open the stream")
    .into_inner();

    let newcomer = TcpStream::connect(address).await.unwrap();
    bounded(until_closed(newcomer)).await;

    // The busy connection was kept.
    assert!(bounded(stream.message()).await.unwrap().is_some());
    assert_eq!(
        telemetry.hits("fleet", Limit::ConnectionsPerAddress, Outcome::Rejected),
        1
    );
    assert_eq!(
        telemetry.hits("fleet", Limit::ConnectionsPerAddress, Outcome::Evicted),
        0
    );
}

#[test]
fn at_its_cap_an_address_evicts_only_its_own_idle_connections() {
    use tokio::sync::oneshot::error::TryRecvError;

    let mut limits = FLEET_LIMITS;
    limits.configured.max_connections = 2;
    limits.configured.connections_per_address = 1;
    let telemetry = Telemetry::new().unwrap();
    let connections = Connections::new(limits.connection_limits(), "fleet", &telemetry.limits());
    let first_address = |port| SocketAddr::from(([192, 0, 2, 1], port));
    let (_first, mut first_evicted) = connections
        .register(first_address(1))
        .expect("first connection");
    let other = SocketAddr::from(([192, 0, 2, 2], 1));
    let (_other, mut other_evicted) = connections
        .register(other)
        .expect("a connection from another address");

    // At the total cap and at the first address's cap: the first address's
    // own connection makes room, though the other one has been idle as long.
    assert!(connections.register(first_address(2)).is_some());
    assert_eq!(first_evicted.try_recv(), Ok(()));
    assert_eq!(other_evicted.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(
        telemetry.hits("fleet", Limit::ConnectionsPerAddress, Outcome::Evicted),
        1
    );
    assert_eq!(
        telemetry.hits("fleet", Limit::MaxConnections, Outcome::Evicted),
        0
    );

    // A busy connection is never evicted, so its address is refused.
    let _busy = connections
        .start_request(other, true)
        .expect("busy request");
    assert!(
        connections
            .register(SocketAddr::from(([192, 0, 2, 2], 2)))
            .is_none()
    );
    assert_eq!(other_evicted.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(
        telemetry.hits("fleet", Limit::ConnectionsPerAddress, Outcome::Rejected),
        1
    );
}

#[test]
fn a_connection_made_idle_by_its_last_request_is_evictable_at_its_address_cap() {
    use tokio::sync::oneshot::error::TryRecvError;

    let mut limits = FLEET_LIMITS;
    limits.configured.connections_per_address = 1;
    let connections = Connections::new(
        limits.connection_limits(),
        "fleet",
        &LimitMetrics::disabled(),
    );
    let peer = |port| SocketAddr::from(([192, 0, 2, 1], port));
    let (_first, mut first_evicted) = connections.register(peer(1)).expect("first connection");
    let busy = connections
        .start_request(peer(1), true)
        .expect("busy request");
    assert!(connections.register(peer(2)).is_none());

    // The request's end queues the connection as idle again.
    drop(busy);
    assert_eq!(first_evicted.try_recv(), Err(TryRecvError::Empty));
    assert!(connections.register(peer(3)).is_some());
    assert_eq!(first_evicted.try_recv(), Ok(()));
}

#[test]
fn a_request_without_a_device_certificate_does_not_keep_its_connection_from_eviction() {
    let mut limits = FLEET_LIMITS;
    limits.configured.max_connections = 1;
    let connections = Connections::new(
        limits.connection_limits(),
        "fleet",
        &LimitMetrics::disabled(),
    );
    let (_anonymous, mut evicted) = connections
        .register(SocketAddr::from(([192, 0, 2, 1], 1)))
        .expect("first connection");
    let _request = connections
        .start_request(SocketAddr::from(([192, 0, 2, 1], 1)), false)
        .expect("anonymous request");

    assert!(
        connections
            .register(SocketAddr::from(([192, 0, 2, 2], 1)))
            .is_some()
    );
    assert_eq!(evicted.try_recv(), Ok(()));
}

#[test]
fn at_either_cap_the_longest_idle_connection_is_evicted_not_the_oldest() {
    use tokio::sync::oneshot::error::TryRecvError;

    let mut total_cap = FLEET_LIMITS;
    total_cap.configured.max_connections = 2;
    let mut address_cap = FLEET_LIMITS;
    address_cap.configured.connections_per_address = 2;
    for (limits, limit) in [
        (total_cap, Limit::MaxConnections),
        (address_cap, Limit::ConnectionsPerAddress),
    ] {
        let telemetry = Telemetry::new().unwrap();
        let connections =
            Connections::new(limits.connection_limits(), "fleet", &telemetry.limits());
        let peer = |port| SocketAddr::from(([192, 0, 2, 1], port));
        let (_oldest, mut oldest_evicted) = connections.register(peer(1)).expect("oldest");
        let (_newer, mut newer_evicted) = connections.register(peer(2)).expect("newer");
        // The oldest connection's request ends after the newer one went idle.
        drop(
            connections
                .start_request(peer(1), true)
                .expect("busy request"),
        );

        assert!(connections.register(peer(3)).is_some());
        assert_eq!(newer_evicted.try_recv(), Ok(()));
        assert_eq!(oldest_evicted.try_recv(), Err(TryRecvError::Empty));
        // The cap that was reached counts the eviction, and not the other.
        let other = if limit == Limit::MaxConnections {
            Limit::ConnectionsPerAddress
        } else {
            Limit::MaxConnections
        };
        assert_eq!(telemetry.hits("fleet", limit, Outcome::Evicted), 1);
        assert_eq!(telemetry.hits("fleet", other, Outcome::Evicted), 0);
        assert_eq!(telemetry.hits("fleet", limit, Outcome::Rejected), 0);
    }
}

/// A request that does not make its connection busy (no device certificate)
/// still makes it the most recently active, when the request starts and when
/// it ends.
#[test]
fn at_either_cap_a_connection_with_a_recent_anonymous_request_is_evicted_last() {
    use tokio::sync::oneshot::error::TryRecvError;

    let mut total_cap = FLEET_LIMITS;
    total_cap.configured.max_connections = 2;
    let mut address_cap = FLEET_LIMITS;
    address_cap.configured.connections_per_address = 2;
    for limits in [total_cap, address_cap] {
        let connections = Connections::new(
            limits.connection_limits(),
            "fleet",
            &LimitMetrics::disabled(),
        );
        let peer = |port| SocketAddr::from(([192, 0, 2, 1], port));
        let (_oldest, mut oldest_evicted) = connections.register(peer(1)).expect("oldest");
        let (_newer, mut newer_evicted) = connections.register(peer(2)).expect("newer");

        // The oldest connection's request is still in progress.
        let request = connections
            .start_request(peer(1), false)
            .expect("anonymous request");
        let (_third, mut third_evicted) = connections.register(peer(3)).expect("third");
        assert_eq!(newer_evicted.try_recv(), Ok(()));
        assert_eq!(oldest_evicted.try_recv(), Err(TryRecvError::Empty));

        // It ends after the third connection was accepted.
        drop(request);
        assert!(connections.register(peer(4)).is_some());
        assert_eq!(third_evicted.try_recv(), Ok(()));
        assert_eq!(oldest_evicted.try_recv(), Err(TryRecvError::Empty));
    }
}

#[test]
fn a_request_on_an_evicted_connection_is_not_counted() {
    let mut limits = FLEET_LIMITS;
    limits.configured.max_connections = 1;
    let connections = Connections::new(
        limits.connection_limits(),
        "fleet",
        &LimitMetrics::disabled(),
    );
    let peer = |last| SocketAddr::from(([192, 0, 2, last], 1));
    let (_first, mut first_evicted) = connections.register(peer(1)).expect("first connection");
    assert!(connections.register(peer(2)).is_some());
    assert_eq!(first_evicted.try_recv(), Ok(()));

    // The evicted connection fails its next read or write.
    assert!(connections.start_request(peer(1), true).is_none());
}

#[test]
fn the_idle_maps_hold_only_idle_connections() {
    let connections = Connections::new(
        FLEET_LIMITS.connection_limits(),
        "fleet",
        &LimitMetrics::disabled(),
    );
    let peer = |port| SocketAddr::from(([192, 0, 2, 1], port));
    let _first = connections.register(peer(1)).expect("first connection");
    let _second = connections.register(peer(2)).expect("second connection");

    for _ in 0..100 {
        drop(connections.start_request(peer(1), true).expect("request"));
    }
    assert_eq!(connections.idle_entries(), (2, 2));

    let _busy = connections.start_request(peer(2), true).expect("request");
    assert_eq!(connections.idle_entries(), (1, 1));
}

#[test]
fn an_evicted_connection_stays_out_of_the_idle_maps_when_its_anonymous_request_ends() {
    use tokio::sync::oneshot::error::TryRecvError;

    let mut limits = FLEET_LIMITS;
    limits.configured.max_connections = 1;
    let connections = Connections::new(
        limits.connection_limits(),
        "fleet",
        &LimitMetrics::disabled(),
    );
    let peer = |last| SocketAddr::from(([192, 0, 2, last], 1));
    let (_first, mut first_evicted) = connections.register(peer(1)).expect("first connection");
    let request = connections
        .start_request(peer(1), false)
        .expect("anonymous request");
    let (_second, mut second_evicted) = connections.register(peer(2)).expect("second");
    assert_eq!(first_evicted.try_recv(), Ok(()));

    drop(request);
    assert_eq!(connections.idle_entries(), (1, 1));
    // So the next connection evicts the second one rather than being refused.
    assert!(connections.register(peer(3)).is_some());
    assert_eq!(second_evicted.try_recv(), Ok(()));
    assert_eq!(first_evicted.try_recv(), Err(TryRecvError::Closed));
}

#[tokio::test]
async fn at_the_total_cap_the_longest_idle_connection_makes_room() {
    let mut limits = FLEET_LIMITS;
    limits.configured.max_connections = 2;
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_measured(
        limits,
        None,
        Slow {
            delay: Duration::ZERO,
        },
        &telemetry.limits(),
    )
    .await;
    let oldest = TcpStream::connect(address).await.unwrap();
    time::sleep(Duration::from_millis(50)).await;
    let newer = TcpStream::connect(address).await.unwrap();
    time::sleep(Duration::from_millis(50)).await;

    let newest = TcpStream::connect(address).await.unwrap();

    bounded(until_closed(oldest)).await;
    assert!(stays_open(newest).await, "the new connection was refused");
    assert_eq!(
        telemetry.hits("fleet", Limit::MaxConnections, Outcome::Evicted),
        1
    );
    assert_eq!(
        telemetry.hits("fleet", Limit::MaxConnections, Outcome::Rejected),
        0
    );
    drop(newer);
}

#[tokio::test]
async fn at_the_total_cap_a_new_connection_is_closed_when_every_connection_is_busy() {
    let pki = pki();
    let mut limits = FLEET_LIMITS;
    limits.configured.max_connections = 1;
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_mtls_measured(
        limits,
        &pki,
        Slow {
            delay: Duration::from_millis(500),
        },
        &telemetry.limits(),
    )
    .await;
    let (_outbound, receiver) = mpsc::channel::<AgentMessage>(1);
    let mut stream = bounded(
        tls_client(address, &pki, true)
            .await
            .connect(ReceiverStream::new(receiver)),
    )
    .await
    .expect("open the stream")
    .into_inner();

    let newcomer = TcpStream::connect(address).await.unwrap();
    bounded(until_closed(newcomer)).await;

    // The busy connection was kept, and the refused one never counted.
    assert!(bounded(stream.message()).await.unwrap().is_some());
    assert_eq!(telemetry.connections("fleet"), 1);
    assert_eq!(
        telemetry.hits("fleet", Limit::MaxConnections, Outcome::Rejected),
        1
    );
    assert_eq!(
        telemetry.hits("fleet", Limit::MaxConnections, Outcome::Evicted),
        0
    );
}

#[tokio::test]
async fn http1_is_refused() {
    // Gateways used to fetch the JWKS here over HTTP/1; they use the gateway
    // listener now, and the fleet listener speaks only HTTP/2.
    let address = serve(
        FLEET_LIMITS,
        None,
        Slow {
            delay: Duration::ZERO,
        },
    )
    .await;
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(b"GET /.well-known/jwks.json HTTP/1.1\r\nHost: controller\r\n\r\n")
        .await
        .unwrap();

    let mut response = Vec::new();
    bounded(stream.read_to_end(&mut response)).await.ok();
    assert!(
        !response.starts_with(b"HTTP/"),
        "{}",
        String::from_utf8_lossy(&response)
    );
}

#[tokio::test]
async fn a_connection_that_never_sends_anything_is_closed() {
    let mut limits = FLEET_LIMITS;
    limits.first_request = Duration::from_millis(200);
    let address = serve(
        limits,
        None,
        Slow {
            delay: Duration::ZERO,
        },
    )
    .await;

    let stream = TcpStream::connect(address).await.unwrap();

    bounded(until_closed(stream)).await;
}

#[tokio::test]
async fn a_connection_that_never_makes_a_request_is_closed() {
    let mut limits = FLEET_LIMITS;
    limits.first_request = Duration::from_millis(200);
    let telemetry = Telemetry::new().unwrap();
    let (address, _) = serve_measured(
        limits,
        None,
        Slow {
            delay: Duration::ZERO,
        },
        &telemetry.limits(),
    )
    .await;
    let mut stream = TcpStream::connect(address).await.unwrap();

    // A valid HTTP/2 preface and SETTINGS frame, then no request.
    stream.write_all(PREFACE).await.unwrap();

    bounded(until_closed(stream)).await;
    assert_eq!(
        telemetry.hits("fleet", Limit::FirstRequest, Outcome::TimedOut),
        1
    );
    assert_eq!(
        telemetry.hits("fleet", Limit::IdleConnection, Outcome::TimedOut),
        0
    );
}

#[tokio::test]
async fn a_connection_idle_after_its_last_request_is_closed() {
    let mut limits = FLEET_LIMITS;
    // Far past the test's bound, so only the idle close can end the connection.
    limits.first_request = Duration::from_secs(60);
    limits.idle_connection = Duration::from_millis(200);
    let telemetry = Telemetry::new().unwrap();
    let (address, connections) = serve_measured(
        limits,
        None,
        Slow {
            delay: Duration::ZERO,
        },
        &telemetry.limits(),
    )
    .await;
    let mut client = client(address).await;
    bounded(client.get_login_configuration(LoginConfigurationRequest {}))
        .await
        .unwrap();
    assert_eq!(connections.open_count(), 1);

    bounded(async {
        while connections.open_count() > 0 {
            time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert_eq!(
        telemetry.hits("fleet", Limit::IdleConnection, Outcome::TimedOut),
        1
    );
    assert_eq!(
        telemetry.hits("fleet", Limit::FirstRequest, Outcome::TimedOut),
        0
    );
}

#[tokio::test]
async fn a_response_the_client_never_accepts_does_not_keep_its_connection_busy() {
    let pki = pki();
    let mut limits = FLEET_LIMITS;
    // Far past the test's bound, so only the idle close can end the connection.
    limits.first_request = Duration::from_secs(60);
    limits.idle_connection = Duration::from_millis(200);
    let (address, connections) = serve_mtls(limits, &pki).await;
    // A device that grants no HTTP/2 flow-control window, so the server can
    // never send it a response body. It still answers keepalive PINGs.
    let channel = tls_endpoint(address, &pki, true)
        .initial_stream_window_size(0)
        .connect()
        .await
        .unwrap();
    let mut stalled = FleetAgentClient::new(channel);
    let call = tokio::spawn(async move {
        stalled
            .get_login_configuration(LoginConfigurationRequest {})
            .await
    });
    bounded(async {
        while connections.open_count() == 0 {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    bounded(async {
        while connections.open_count() > 0 {
            time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let response = bounded(call).await.unwrap();
    assert!(response.is_err(), "the stalled response was delivered");
}

#[tokio::test]
async fn a_stalled_connect_response_frees_its_connection_when_the_session_ends() {
    let pki = pki();
    let mut limits = FLEET_LIMITS;
    // Far past the test's bound, so only the idle close can end the connection.
    limits.first_request = Duration::from_secs(60);
    limits.idle_connection = Duration::from_millis(200);
    let (address, connections) = serve_mtls(limits, &pki).await;
    // A device that grants no flow-control window: the session's messages can
    // never be sent, so hyper keeps the response body after the session ends.
    let channel = tls_endpoint(address, &pki, true)
        .initial_stream_window_size(0)
        .connect()
        .await
        .unwrap();
    let (_outbound, receiver) = mpsc::channel::<AgentMessage>(1);
    let _stream = bounded(FleetAgentClient::new(channel).connect(ReceiverStream::new(receiver)))
        .await
        .expect("open the stream");
    assert_eq!(connections.open_count(), 1);

    bounded(async {
        while connections.open_count() > 0 {
            time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn an_open_stream_keeps_its_connection_from_going_idle() {
    let pki = pki();
    let mut limits = FLEET_LIMITS;
    limits.idle_connection = Duration::from_millis(200);
    // Messages arrive further apart than the idle limit.
    let (address, _) = serve_mtls_with(
        limits,
        &pki,
        Slow {
            delay: Duration::from_millis(500),
        },
    )
    .await;
    let (_outbound, receiver) = mpsc::channel::<AgentMessage>(1);
    let mut stream = bounded(
        tls_client(address, &pki, true)
            .await
            .connect(ReceiverStream::new(receiver)),
    )
    .await
    .expect("open the stream")
    .into_inner();

    for message in 0..2 {
        let received = bounded(stream.message())
            .await
            .unwrap_or_else(|error| panic!("stream ended at message {message}: {error}"));
        assert!(received.is_some(), "stream closed at message {message}");
    }
}

/// A HEADERS frame opening a gRPC request for the fleet `method` on
/// `stream_id`. With `end_stream` the request ends with an empty body; without
/// it, the server waits for a body that this client never sends.
fn grpc_request_headers(stream_id: u32, method: &str, end_stream: bool) -> Vec<u8> {
    use agentdesktop_proto::fleet::fleet_agent_server::SERVICE_NAME;

    let path = format!("/{SERVICE_NAME}/{method}");
    assert!(path.len() < 127, "the path needs a one-byte HPACK length");
    // HPACK: `:method: POST` and `:scheme: http` from the static table, then
    // `:path`, `content-type` and `te` as literals without indexing.
    let mut block = vec![0x83, 0x86, 0x04, path.len() as u8];
    block.extend_from_slice(path.as_bytes());
    block.extend_from_slice(&[0x0f, 0x10, 16]);
    block.extend_from_slice(b"application/grpc");
    block.extend_from_slice(&[0x00, 2]);
    block.extend_from_slice(b"te");
    block.push(8);
    block.extend_from_slice(b"trailers");

    let mut frame = (block.len() as u32).to_be_bytes()[1..].to_vec();
    // Type HEADERS; flags END_HEADERS, plus END_STREAM.
    frame.extend_from_slice(&[0x1, if end_stream { 0x5 } else { 0x4 }]);
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(&block);
    frame
}

/// Reads frames from `stream` until a HEADERS frame arrives on `stream_id`.
async fn until_response_headers(stream: &mut TcpStream, stream_id: u32) {
    loop {
        let mut header = [0_u8; 9];
        stream.read_exact(&mut header).await.unwrap();
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]);
        let mut payload = vec![0_u8; length as usize];
        stream.read_exact(&mut payload).await.unwrap();
        let frame_stream =
            u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
        if header[3] == 0x1 && frame_stream == stream_id {
            return;
        }
    }
}

#[tokio::test]
async fn a_request_without_a_body_does_not_keep_its_connection_from_eviction() {
    let mut limits = FLEET_LIMITS;
    limits.configured.max_connections = 1;
    // Far past the test's bound, so only eviction can close the connection.
    limits.first_request = Duration::from_secs(60);
    let address = serve(
        limits,
        None,
        Slow {
            delay: Duration::ZERO,
        },
    )
    .await;
    let mut anonymous = TcpStream::connect(address).await.unwrap();
    anonymous.write_all(PREFACE).await.unwrap();
    // A request whose body never comes: tonic waits for it until the request
    // timeout, before any handler runs.
    anonymous
        .write_all(&grpc_request_headers(1, "GetLoginConfiguration", false))
        .await
        .unwrap();
    // A request that ends at once. Its response shows the server has started
    // both.
    anonymous
        .write_all(&grpc_request_headers(3, "GetLoginConfiguration", true))
        .await
        .unwrap();
    bounded(until_response_headers(&mut anonymous, 3)).await;

    let newcomer = TcpStream::connect(address).await.unwrap();

    bounded(until_closed(anonymous)).await;
    assert!(stays_open(newcomer).await, "the new connection was refused");
}

/// The HTTP/2 client preface and an empty SETTINGS frame.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

/// An HTTP/2 PING frame: length 8, type 6, no flags, stream 0, then its payload.
const PING: &[u8] = &[0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

/// Batches of PINGs sent before a flood gives up on the server stalling.
const FLOOD_BATCHES: usize = 1000;

/// Sends the HTTP/2 preface, then PINGs without reading the server's replies,
/// until a write stalls or fails. The unread replies fill the server's send
/// buffer, and HTTP/2 stops reading until it can write them.
async fn flood_pings(stream: &mut TcpStream) {
    stream.write_all(PREFACE).await.unwrap();
    let pings = PING.repeat(4096);
    for _ in 0..FLOOD_BATCHES {
        match time::timeout(Duration::from_millis(500), stream.write_all(&pings)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return,
        }
    }
    panic!("the server read every PING without stalling or closing the connection");
}

/// Connects with a small receive buffer, so the server's unread replies fill
/// its send buffer quickly.
async fn connect_small_window(address: SocketAddr) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.connect(address).await.unwrap()
}

/// Waits until at most `count` connections are open.
async fn until_open_at_most(connections: &Connections, count: usize) {
    while connections.open_count() > count {
        time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn a_connection_that_floods_pings_without_reading_is_closed() {
    let mut limits = FLEET_LIMITS;
    // Long enough that the server has stopped reading when it passes.
    limits.first_request = Duration::from_secs(2);
    let (address, connections) = serve_tracked(
        limits,
        None,
        Slow {
            delay: Duration::ZERO,
        },
    )
    .await;
    let mut stream = connect_small_window(address).await;

    flood_pings(&mut stream).await;

    bounded(until_open_at_most(&connections, 0)).await;
}

#[tokio::test]
async fn an_evicted_connection_that_floods_pings_is_closed() {
    let mut limits = FLEET_LIMITS;
    limits.configured.max_connections = 1;
    // Far past the test's bound, so only eviction can end the flooding connection.
    limits.first_request = Duration::from_secs(60);
    let (address, connections) = serve_tracked(
        limits,
        None,
        Slow {
            delay: Duration::ZERO,
        },
    )
    .await;
    let mut flooder = connect_small_window(address).await;
    flood_pings(&mut flooder).await;

    // At the cap, the new connection evicts the flooder, which has made no
    // request. The server answers its preface once it is admitted.
    let mut newcomer = TcpStream::connect(address).await.unwrap();
    newcomer.write_all(PREFACE).await.unwrap();
    let mut settings = [0_u8; 9];
    bounded(newcomer.read_exact(&mut settings))
        .await
        .expect("the new connection was refused");

    bounded(until_open_at_most(&connections, 1)).await;
    assert!(stays_open(newcomer).await, "the new connection was closed");
}

/// The RPCs in `fleet.proto`'s `FleetAgent` service, by name, with whether
/// each one's response is a stream.
fn fleet_rpcs(proto: &str) -> std::collections::BTreeMap<&str, bool> {
    let (_, service) = proto
        .split_once("service FleetAgent {")
        .expect("fleet.proto declares service FleetAgent");
    let (service, _) = service
        .split_once('}')
        .expect("service FleetAgent is closed");
    service
        .lines()
        .filter_map(|line| line.trim().strip_prefix("rpc "))
        .map(|rpc| {
            let (name, signature) = rpc.split_once('(').unwrap_or((rpc, ""));
            let streams_response = signature
                .split_once("returns")
                .is_some_and(|(_, response)| {
                    let response = response.trim_start().trim_start_matches('(');
                    response.trim_start().starts_with("stream ")
                });
            (name.trim(), streams_response)
        })
        .collect()
}

#[test]
fn every_fleet_rpc_has_a_limit_class() {
    let rpcs = fleet_rpcs(include_str!("../../../proto/proto/fleet.proto"));
    let classified: std::collections::BTreeSet<&str> =
        RPC_CLASSES.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        classified.len(),
        RPC_CLASSES.len(),
        "RPC_CLASSES lists an RPC twice"
    );

    let in_proto: std::collections::BTreeSet<&str> = rpcs.keys().copied().collect();
    let unclassified: Vec<_> = in_proto.difference(&classified).collect();
    let not_in_proto: Vec<_> = classified.difference(&in_proto).collect();
    assert!(
        unclassified.is_empty() && not_in_proto.is_empty(),
        "every FleetAgent RPC needs a class in RPC_CLASSES (fleet_limits.rs), which sets its \
         message limit and how long it keeps its connection busy; an Enrollment RPC's handler \
         must also take an EnrollmentLimiter permit. Not classified: {unclassified:?}. \
         Classified but not in fleet.proto: {not_in_proto:?}"
    );

    let misclassified: Vec<_> = RPC_CLASSES
        .iter()
        .filter(|(name, class)| rpcs[name] != (*class == RpcClass::Connect))
        .map(|(name, _)| name)
        .collect();
    assert!(
        misclassified.is_empty(),
        "an RPC whose response is a stream must be classed Connect, and no other RPC may be: \
         only a Connect RPC keeps its connection busy after its handler returns, so a stream \
         classed otherwise can be closed as idle while it is open, and a unary RPC classed \
         Connect stays busy while its client leaves the response unread. A Connect RPC's \
         handler must also hold its session's release, as DeviceStream does. Misclassified: \
         {misclassified:?}"
    );
}

#[test]
fn fleet_paths_are_classified_by_the_table() {
    use agentdesktop_proto::fleet::fleet_agent_server::SERVICE_NAME;

    for (name, class) in RPC_CLASSES {
        assert_eq!(
            rpc_class(&format!("/{SERVICE_NAME}/{name}")),
            Some(*class),
            "{name}"
        );
    }
    assert_eq!(rpc_class(&format!("/{SERVICE_NAME}/Unknown")), None);
    assert_eq!(rpc_class("/other.Service/EnrollDevice"), None);
    assert!(super::is_enrollment(&format!(
        "/{SERVICE_NAME}/EnrollDevice"
    )));
    assert!(super::is_connect(&format!("/{SERVICE_NAME}/Connect")));
    assert!(!super::is_enrollment(&format!("/{SERVICE_NAME}/Connect")));
}

#[test]
fn a_repeated_warning_is_logged_once_per_interval_with_its_count() {
    let warning = super::ThrottledWarning::new();
    let start = tokio::time::Instant::now();

    assert_eq!(warning.event(start), Some(1));
    assert_eq!(warning.event(start + Duration::from_secs(1)), None);
    assert_eq!(warning.event(start + Duration::from_secs(9)), None);
    assert_eq!(warning.event(start + Duration::from_secs(10)), Some(3));
    assert_eq!(warning.event(start + Duration::from_secs(11)), None);
}

#[test]
fn limits_out_of_range_are_refused_where_they_are_built() {
    use agentdesktop_core::config::ControllerFleetLimitsConfig;
    use tokio::sync::Semaphore;

    let zero_refill = ControllerFleetLimitsConfig {
        device_message_refill: Duration::ZERO,
        ..ControllerFleetLimitsConfig::DEFAULT
    };
    let error = FleetLimits::from_config(&zero_refill).expect_err("zero refill");
    assert!(
        error
            .to_string()
            .contains("fleetListener.limits.deviceMessageRefill"),
        "{error}"
    );

    // Above this, building the enrollment limiter's semaphore would panic.
    let in_flight = |enrollment_in_flight| ControllerFleetLimitsConfig {
        enrollment_in_flight,
        ..ControllerFleetLimitsConfig::DEFAULT
    };
    FleetLimits::from_config(&in_flight(Semaphore::MAX_PERMITS)).expect("most slots");
    let error = FleetLimits::from_config(&in_flight(Semaphore::MAX_PERMITS + 1))
        .expect_err("more slots than a semaphore holds");
    assert!(
        error
            .to_string()
            .contains("fleetListener.limits.enrollmentInFlight"),
        "{error}"
    );
}

mod enrollment {
    use crate::metrics::{Limit, LimitMetrics, Outcome, Telemetry};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use tokio::time::Instant;

    use super::super::{
        EnrollmentLimiter, FLEET_LIMITS, FleetLimits, PEERS_PER_GENERATION, address_key,
    };
    use super::Duration;

    fn limits(in_flight: usize, burst: u32) -> FleetLimits {
        let mut limits = FLEET_LIMITS;
        limits.configured.enrollment_in_flight = in_flight;
        limits.configured.enrollment_burst = burst;
        limits.configured.enrollment_refill = Duration::from_secs(10);
        limits
    }

    fn peer(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    #[test]
    fn a_peer_gets_its_burst_then_one_request_per_refill() {
        let limiter = EnrollmentLimiter::new(&limits(64, 3), &LimitMetrics::disabled());
        let start = Instant::now();

        for _ in 0..3 {
            assert!(limiter.take(peer(1), start));
        }
        assert!(!limiter.take(peer(1), start), "burst exceeded");
        assert!(
            !limiter.take(peer(1), start + Duration::from_secs(9)),
            "refilled early"
        );
        assert!(limiter.take(peer(1), start + Duration::from_secs(10)));
        assert!(!limiter.take(peer(1), start + Duration::from_secs(10)));
    }

    #[test]
    fn peers_have_separate_budgets() {
        let limiter = EnrollmentLimiter::new(&limits(64, 1), &LimitMetrics::disabled());
        let now = Instant::now();

        assert!(limiter.take(peer(1), now));
        assert!(!limiter.take(peer(1), now));
        assert!(limiter.take(peer(2), now));
    }

    #[test]
    fn a_full_bucket_is_never_overfilled() {
        let limiter = EnrollmentLimiter::new(&limits(64, 2), &LimitMetrics::disabled());
        let start = Instant::now();

        assert!(limiter.take(peer(1), start));
        // A long idle period refills only up to the burst.
        let later = start + Duration::from_secs(3600);
        assert!(limiter.take(peer(1), later));
        assert!(limiter.take(peer(1), later));
        assert!(!limiter.take(peer(1), later));
    }

    #[tokio::test]
    async fn requests_in_progress_are_capped_until_one_finishes() {
        let telemetry = Telemetry::new().unwrap();
        let limiter = EnrollmentLimiter::new(&limits(2, 60), &telemetry.limits());
        let address = |last| Some(SocketAddr::new(peer(last), 4000));

        let first = limiter.admit(address(1)).expect("first request");
        let _second = limiter.admit(address(2)).expect("second request");
        let error = limiter
            .admit(address(3))
            .expect_err("third request admitted");
        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            telemetry.hits("fleet", Limit::EnrollmentInFlight, Outcome::Rejected),
            1
        );
        assert_eq!(
            telemetry.hits("fleet", Limit::EnrollmentRate, Outcome::Rejected),
            0
        );

        drop(first);
        let _third = limiter
            .admit(address(3))
            .expect("admitted after one finished");
    }

    #[tokio::test]
    async fn a_rate_limited_peer_is_rejected_with_resource_exhausted() {
        let telemetry = Telemetry::new().unwrap();
        let limiter = EnrollmentLimiter::new(&limits(64, 1), &telemetry.limits());
        let address = Some(SocketAddr::new(peer(1), 4000));

        let _first = limiter.admit(address).expect("first request");
        assert_eq!(
            telemetry.hits("fleet", Limit::EnrollmentRate, Outcome::Rejected),
            0
        );
        let error = limiter.admit(address).expect_err("second request admitted");

        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            telemetry.hits("fleet", Limit::EnrollmentRate, Outcome::Rejected),
            1
        );
        assert_eq!(
            telemetry.hits("fleet", Limit::EnrollmentInFlight, Outcome::Rejected),
            0
        );
    }

    #[tokio::test]
    async fn enrolling_spends_the_address_budget() {
        let limiter = EnrollmentLimiter::new(&limits(64, 1), &LimitMetrics::disabled());
        let address = Some(SocketAddr::new(peer(1), 4000));
        let _configuration = limiter.admit(address).expect("login configuration");

        let error = limiter
            .admit_enrollment(address)
            .await
            .expect_err("an enrollment over the address budget was admitted");

        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
    }

    fn one_slot(completion_wait: Duration) -> FleetLimits {
        FleetLimits {
            enrollment_completion_wait: completion_wait,
            ..limits(1, 60)
        }
    }

    #[tokio::test]
    async fn enrolling_waits_for_a_slot() {
        let limiter =
            EnrollmentLimiter::new(&one_slot(Duration::from_secs(5)), &LimitMetrics::disabled());
        let other = limiter.admit(None).expect("other request");
        let waiting = tokio::spawn({
            let limiter = limiter.clone();
            async move { limiter.admit_enrollment(None).await.map(drop) }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished(), "enrollment did not wait");

        drop(other);

        waiting
            .await
            .unwrap()
            .expect("enrollment admitted once a slot freed");
    }

    #[tokio::test]
    async fn enrolling_gives_up_after_the_wait() {
        let telemetry = Telemetry::new().unwrap();
        let limiter =
            EnrollmentLimiter::new(&one_slot(Duration::from_millis(50)), &telemetry.limits());
        let _other = limiter.admit(None).expect("other request");

        let error = limiter.admit_enrollment(None).await.expect_err("admitted");

        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            telemetry.hits("fleet", Limit::EnrollmentInFlight, Outcome::Rejected),
            1
        );
    }

    #[tokio::test]
    async fn requests_without_a_peer_address_still_count_against_the_cap() {
        let limiter = EnrollmentLimiter::new(&limits(1, 60), &LimitMetrics::disabled());

        let _first = limiter.admit(None).expect("first request");
        assert!(limiter.admit(None).is_err());
    }

    fn numbered(index: usize) -> IpAddr {
        let [a, b, c, d] = u32::try_from(index).unwrap().to_be_bytes();
        IpAddr::V4(Ipv4Addr::new(10 | a, b, c, d))
    }

    #[test]
    fn the_peer_table_stays_bounded_while_addresses_keep_changing() {
        let limiter = EnrollmentLimiter::new(&limits(64, 1), &LimitMetrics::disabled());
        let now = Instant::now();

        for index in 0..5 * PEERS_PER_GENERATION {
            assert!(limiter.take(numbered(index), now));
        }

        assert!(limiter.peers.lock().unwrap().len() <= 2 * PEERS_PER_GENERATION);
    }

    #[test]
    fn a_peer_seen_recently_keeps_its_spent_budget_when_the_table_turns_over() {
        let limiter = EnrollmentLimiter::new(&limits(64, 1), &LimitMetrics::disabled());
        let now = Instant::now();
        assert!(limiter.take(peer(1), now));

        // Fill a generation so peer 1 moves to the previous one.
        for index in 0..PEERS_PER_GENERATION {
            assert!(limiter.take(numbered(index), now));
        }

        assert!(!limiter.take(peer(1), now), "the spent budget was reset");
    }

    fn v6(address: &str) -> IpAddr {
        address.parse::<Ipv6Addr>().unwrap().into()
    }

    #[test]
    fn addresses_in_one_ipv6_64_share_a_budget() {
        let limiter = EnrollmentLimiter::new(&limits(64, 1), &LimitMetrics::disabled());
        let now = Instant::now();

        assert!(limiter.take(v6("2001:db8:1:2::1"), now));
        assert!(!limiter.take(v6("2001:db8:1:2:ffff::9"), now));
        assert!(limiter.take(v6("2001:db8:1:3::1"), now), "another /64");
    }

    #[test]
    fn ipv4_mapped_addresses_count_as_ipv4() {
        assert_eq!(address_key(v6("::ffff:192.0.2.1")), peer(1));
        assert_eq!(address_key(peer(1)), peer(1));
        assert_eq!(address_key(v6("2001:db8::1")), v6("2001:db8::"));
    }
}

mod device_streams {
    use crate::metrics::{Limit, LimitMetrics, Outcome, Telemetry};
    use tokio::{
        sync::mpsc,
        time::{self, Instant},
    };
    use tokio_stream::wrappers::ReceiverStream;
    use tonic::{Code, Request, Status};

    use super::super::{DeviceStream, DeviceStreams, FLEET_LIMITS, FleetLimits, StreamEvent};
    use super::Duration;

    /// A stream from a device that sends nothing.
    type Silent = DeviceStream<tokio_stream::Pending<Result<(), Status>>>;

    fn streams() -> DeviceStreams {
        DeviceStreams::new(&FLEET_LIMITS, &LimitMetrics::disabled())
    }

    /// Limits that give each device `burst` messages, refilled at one per `refill`.
    fn message_budget(burst: u32, refill: Duration) -> FleetLimits {
        let mut limits = FLEET_LIMITS;
        limits.configured.device_message_burst = burst;
        limits.configured.device_message_refill = refill;
        limits
    }

    /// Opens a stream from `device_id` whose device sends `inbound`.
    fn open<S>(streams: &DeviceStreams, device_id: &str, inbound: S) -> DeviceStream<S> {
        streams
            .admit_open(device_id)
            .expect("open admitted")
            .open(Request::new(inbound))
    }

    fn open_silent(streams: &DeviceStreams, device_id: &str) -> Silent {
        open(streams, device_id, tokio_stream::pending())
    }

    /// Whether a newer stream from the device has replaced `stream`.
    async fn superseded(stream: &mut Silent) -> bool {
        match time::timeout(Duration::from_secs(1), stream.next()).await {
            Ok(StreamEvent::Superseded) => true,
            Err(_) => false,
            Ok(event) => panic!("a silent device's stream yielded {event:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_newer_stream_from_the_same_device_replaces_the_older_one() {
        let streams = streams();
        let mut older = open_silent(&streams, "device-a");
        let mut other_device = open_silent(&streams, "device-b");

        let mut newer = open_silent(&streams, "device-a");

        assert!(superseded(&mut older).await);
        assert!(
            superseded(&mut older).await,
            "a replaced stream stays replaced"
        );
        assert!(!superseded(&mut other_device).await);
        assert!(!superseded(&mut newer).await);
    }

    #[tokio::test(start_paused = true)]
    async fn removing_a_device_ends_its_stream() {
        let streams = streams();
        let mut removed = open_silent(&streams, "device-a");
        let mut other_device = open_silent(&streams, "device-b");

        streams.remove("device-a");
        streams.remove("device-c");

        for _ in 0..2 {
            let event = time::timeout(Duration::from_secs(1), removed.next())
                .await
                .expect("the removed device's stream ends");
            assert!(matches!(event, StreamEvent::Removed), "{event:?}");
        }
        assert!(!superseded(&mut other_device).await);
        // A stream opened afterwards is not affected.
        let mut later = open_silent(&streams, "device-a");
        assert!(!superseded(&mut later).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_replaced_stream_closing_keeps_the_newer_registration() {
        let streams = streams();
        let older = open_silent(&streams, "device-a");
        let mut newer = open_silent(&streams, "device-a");

        drop(older);
        let _newest = open_silent(&streams, "device-a");

        // The newer stream was still registered, so the newest one replaced it.
        assert!(superseded(&mut newer).await);
    }

    #[test]
    fn a_closed_stream_is_unregistered() {
        let streams = streams();
        drop(open_silent(&streams, "device-a"));

        assert!(
            streams.devices.lock().unwrap()["device-a"]
                .current
                .is_none(),
            "the closed stream is still registered"
        );
    }

    #[tokio::test]
    async fn a_stream_ends_or_fails_with_the_device_request_stream() {
        let streams = streams();
        let inbound = tokio_stream::iter([Ok(()), Err(Status::internal("reset"))]);
        let mut stream = open(&streams, "device-a", inbound);

        let message = stream.next().await;
        assert!(matches!(message, StreamEvent::Message(())), "{message:?}");
        let failed = stream.next().await;
        assert!(
            matches!(&failed, StreamEvent::Failed(status) if status.code() == Code::Internal),
            "{failed:?}"
        );
        let ended = stream.next().await;
        assert!(matches!(ended, StreamEvent::Ended), "{ended:?}");
    }

    #[tokio::test]
    async fn a_stream_that_exceeds_the_message_size_limit_counts_only_that_failure() {
        let telemetry = Telemetry::new().unwrap();
        let streams = DeviceStreams::new(&FLEET_LIMITS, &telemetry.limits());
        let count = || telemetry.hits("fleet", Limit::MaxMessageBytes, Outcome::Rejected);

        // Any other failure of the request stream is not a size limit.
        let mut stream = open(
            &streams,
            "device-a",
            tokio_stream::iter([Err::<(), _>(Status::internal("reset"))]),
        );
        let failed = stream.next::<()>().await;
        assert!(matches!(failed, StreamEvent::Failed(_)), "{failed:?}");
        assert_eq!(count(), 0);

        // Decoding gives a message over the size limit `OUT_OF_RANGE`.
        let mut stream = open(
            &streams,
            "device-b",
            tokio_stream::iter([Err::<(), _>(Status::out_of_range("too large"))]),
        );
        let failed = stream.next::<()>().await;
        assert!(
            matches!(&failed, StreamEvent::Failed(status) if status.code() == Code::OutOfRange),
            "{failed:?}"
        );
        assert_eq!(count(), 1);
    }

    #[test]
    fn a_device_gets_its_message_burst_then_the_refill_rate() {
        let streams = DeviceStreams::new(
            &message_budget(3, Duration::from_secs(1)),
            &LimitMetrics::disabled(),
        );
        let stream = open_silent(&streams, "device-a");
        let budget = &stream.registration;
        let start = Instant::now();
        let second = Duration::from_secs(1);

        assert_eq!(budget.spend_message(start), None);
        assert_eq!(budget.spend_message(start), None);
        assert_eq!(
            budget.spend_message(start),
            Some(start + second),
            "the burst is spent"
        );
        assert_eq!(
            budget.spend_message(start + second),
            Some(start + 2 * second),
            "one message per refill"
        );
    }

    #[test]
    fn a_message_read_before_the_budget_refills_delays_the_next_one() {
        let streams = DeviceStreams::new(
            &message_budget(1, Duration::from_secs(1)),
            &LimitMetrics::disabled(),
        );
        let stream = open_silent(&streams, "device-a");
        let budget = &stream.registration;
        let start = Instant::now();

        assert_eq!(
            budget.spend_message(start),
            Some(start + Duration::from_secs(1))
        );

        assert_eq!(
            budget.spend_message(start),
            Some(start + Duration::from_secs(2))
        );
    }

    #[test]
    fn an_absurdly_long_refill_caps_the_wait() {
        let streams =
            DeviceStreams::new(&message_budget(1, Duration::MAX), &LimitMetrics::disabled());
        let stream = open_silent(&streams, "device-a");
        let start = Instant::now();

        assert_eq!(
            stream.registration.spend_message(start),
            Some(start + super::super::LONGEST_WAIT)
        );
    }

    #[test]
    fn reconnecting_does_not_reset_the_message_budget() {
        let streams = DeviceStreams::new(
            &message_budget(2, Duration::from_secs(3600)),
            &LimitMetrics::disabled(),
        );
        let now = Instant::now();
        let first = open_silent(&streams, "device-a");
        assert_eq!(first.registration.spend_message(now), None);
        assert!(
            first.registration.spend_message(now).is_some(),
            "the burst is spent"
        );
        drop(first);

        let second = open_silent(&streams, "device-a");

        assert!(
            second.registration.spend_message(now).is_some(),
            "a new stream got a fresh budget"
        );
    }

    /// Limits that store `burst` telemetry events per device, refilled at one
    /// per `refill`.
    fn telemetry_budget(burst: u32, refill: Duration) -> FleetLimits {
        FLEET_LIMITS.with_telemetry_rate_limit(Some(
            agentdesktop_core::config::ControllerTelemetryRateLimit { burst, refill },
        ))
    }

    #[test]
    fn telemetry_is_not_limited_by_default() {
        let telemetry = Telemetry::new().unwrap();
        let streams = DeviceStreams::new(&FLEET_LIMITS, &telemetry.limits());
        let stream = open_silent(&streams, "device-a");
        let now = Instant::now();

        assert!((0..10_000).all(|_| stream.registration.admit_telemetry(now)));
        assert_eq!(
            telemetry.hits("fleet", Limit::DeviceTelemetryRate, Outcome::Dropped),
            0
        );
    }

    #[test]
    fn telemetry_past_the_burst_is_dropped_until_the_budget_refills() {
        let telemetry = Telemetry::new().unwrap();
        let streams = DeviceStreams::new(
            &telemetry_budget(2, Duration::from_secs(1)),
            &telemetry.limits(),
        );
        let stream = open_silent(&streams, "device-a");
        let other = open_silent(&streams, "device-b");
        let budget = &stream.registration;
        let start = Instant::now();
        let second = Duration::from_secs(1);

        assert!(budget.admit_telemetry(start));
        assert!(budget.admit_telemetry(start));
        assert!(!budget.admit_telemetry(start), "the burst is spent");
        assert!(!budget.admit_telemetry(start + second / 2));
        assert!(
            other.registration.admit_telemetry(start),
            "other devices have their own budget"
        );

        assert!(budget.admit_telemetry(start + second), "one event refilled");
        assert!(!budget.admit_telemetry(start + second));
        assert!(budget.admit_telemetry(start + 10 * second));
        assert!(
            budget.admit_telemetry(start + 10 * second),
            "the budget refills up to the burst"
        );
        assert!(!budget.admit_telemetry(start + 10 * second));
        assert_eq!(
            telemetry.hits("fleet", Limit::DeviceTelemetryRate, Outcome::Dropped),
            4
        );
    }

    #[test]
    fn reconnecting_does_not_reset_the_telemetry_budget() {
        let streams = DeviceStreams::new(
            &telemetry_budget(1, Duration::from_secs(3600)),
            &LimitMetrics::disabled(),
        );
        let now = Instant::now();
        let first = open_silent(&streams, "device-a");
        assert!(first.registration.admit_telemetry(now));
        drop(first);

        let second = open_silent(&streams, "device-a");

        assert!(
            !second.registration.admit_telemetry(now),
            "a new stream got a fresh telemetry budget"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn messages_past_the_burst_are_read_at_the_refill_rate() {
        let telemetry = Telemetry::new().unwrap();
        let streams = DeviceStreams::new(
            &message_budget(2, Duration::from_secs(1)),
            &telemetry.limits(),
        );
        let inbound = tokio_stream::iter([1, 2, 3, 4].map(Ok::<_, Status>));
        let mut stream = open(&streams, "device-a", inbound);
        let start = Instant::now();

        // Every message is sent at once, so the two past the burst were held
        // back until the budget refilled.
        for (message, read_after, held_back) in [(1, 0, 0), (2, 0, 0), (3, 1, 1), (4, 2, 2)] {
            let read = stream.next().await;
            assert!(
                matches!(read, StreamEvent::Message(read) if read == message),
                "{read:?}"
            );
            assert_eq!(start.elapsed().as_secs(), read_after, "message {message}");
            assert_eq!(
                telemetry.hits("fleet", Limit::DeviceMessageRate, Outcome::Throttled),
                held_back,
                "message {message}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_cancelled_while_it_waits_for_the_budget_counts_once() {
        let telemetry = Telemetry::new().unwrap();
        let streams = DeviceStreams::new(
            &message_budget(1, Duration::from_secs(1)),
            &telemetry.limits(),
        );
        let inbound = tokio_stream::iter([1, 2].map(Ok::<_, Status>));
        let mut stream = open(&streams, "device-a", inbound);
        assert!(matches!(stream.next().await, StreamEvent::Message(1)));

        // As the session's `select!` does when another event comes first.
        let cancelled = time::timeout(Duration::from_millis(500), stream.next()).await;
        assert!(
            cancelled.is_err(),
            "read before the budget refilled: {cancelled:?}"
        );
        let read = stream.next().await;

        assert!(matches!(read, StreamEvent::Message(2)), "{read:?}");
        assert_eq!(
            telemetry.hits("fleet", Limit::DeviceMessageRate, Outcome::Throttled),
            1
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_device_that_spends_its_budget_and_pauses_is_not_held_back() {
        let telemetry = Telemetry::new().unwrap();
        let streams = DeviceStreams::new(
            &message_budget(1, Duration::from_secs(1)),
            &telemetry.limits(),
        );
        let (device, inbound) = mpsc::channel(1);
        let mut stream = open(&streams, "device-a", ReceiverStream::new(inbound));
        device.send(Ok::<_, Status>(1)).await.unwrap();
        assert!(matches!(stream.next().await, StreamEvent::Message(1)));

        // The budget refills after 1 s, but the next message comes at 5 s.
        tokio::spawn(async move {
            time::sleep(Duration::from_secs(5)).await;
            device.send(Ok(2)).await.unwrap();
        });
        let start = Instant::now();
        let read = stream.next().await;

        assert!(matches!(read, StreamEvent::Message(2)), "{read:?}");
        assert_eq!(start.elapsed().as_secs(), 5);
        assert_eq!(
            telemetry.hits("fleet", Limit::DeviceMessageRate, Outcome::Throttled),
            0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_device_within_its_refill_rate_is_not_held_back() {
        let telemetry = Telemetry::new().unwrap();
        let streams = DeviceStreams::new(
            &message_budget(1, Duration::from_secs(1)),
            &telemetry.limits(),
        );
        let (device, inbound) = mpsc::channel(1);
        let mut stream = open(&streams, "device-a", ReceiverStream::new(inbound));

        // A burst of 1 spends the whole budget on every message, but each
        // comes after the refill.
        for message in 1..=3 {
            device.send(Ok::<_, Status>(message)).await.unwrap();
            let read = stream.next().await;
            assert!(
                matches!(read, StreamEvent::Message(read) if read == message),
                "{read:?}"
            );
            time::sleep(Duration::from_secs(2)).await;
        }

        assert_eq!(
            telemetry.hits("fleet", Limit::DeviceMessageRate, Outcome::Throttled),
            0
        );
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_a_message_does_not_spend_the_budget() {
        let streams = DeviceStreams::new(
            &message_budget(1, Duration::from_secs(3600)),
            &LimitMetrics::disabled(),
        );
        let (device, inbound) = mpsc::channel(1);
        let mut stream = open(&streams, "device-a", ReceiverStream::new(inbound));
        let waited = time::timeout(Duration::from_secs(1), stream.next()).await;
        assert!(waited.is_err(), "read a message from a silent device");

        let start = Instant::now();
        device.send(Ok::<_, Status>(())).await.unwrap();
        let read = stream.next().await;

        assert!(matches!(read, StreamEvent::Message(())), "{read:?}");
        assert_eq!(start.elapsed(), Duration::ZERO, "the wait spent the budget");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_waiting_for_its_budget_is_still_replaced() {
        let streams = DeviceStreams::new(
            &message_budget(1, Duration::from_secs(3600)),
            &LimitMetrics::disabled(),
        );
        let inbound = tokio_stream::iter([1, 2].map(Ok::<_, Status>));
        let mut stream = open(&streams, "device-a", inbound);
        let first = stream.next().await;
        assert!(matches!(first, StreamEvent::Message(1)), "{first:?}");
        let start = Instant::now();

        // The second message waits an hour for the budget; a newer stream
        // opens after a minute.
        let newer = async {
            time::sleep(Duration::from_secs(60)).await;
            open_silent(&streams, "device-a")
        };
        let (event, _newer) = tokio::join!(stream.next(), newer);

        assert!(matches!(event, StreamEvent::Superseded), "{event:?}");
        assert_eq!(start.elapsed(), Duration::from_secs(60));
    }

    #[test]
    fn a_device_that_opens_streams_too_often_is_refused() {
        let mut limits = FLEET_LIMITS;
        limits.stream_open_burst = 2;
        let telemetry = Telemetry::new().unwrap();
        let streams = DeviceStreams::new(&limits, &telemetry.limits());

        streams.admit_open("device-a").expect("first open");
        streams.admit_open("device-a").expect("second open");
        assert_eq!(
            telemetry.hits("fleet", Limit::StreamOpenRate, Outcome::Rejected),
            0
        );
        let Err(error) = streams.admit_open("device-a") else {
            panic!("third open admitted");
        };

        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            telemetry.hits("fleet", Limit::StreamOpenRate, Outcome::Rejected),
            1
        );
        streams
            .admit_open("device-b")
            .expect("another device is unaffected");
    }

    #[tokio::test(start_paused = true)]
    async fn a_device_that_renews_too_often_is_refused() {
        let mut limits = FLEET_LIMITS;
        limits.renewal_burst = 2;
        let telemetry = Telemetry::new().unwrap();
        let streams = DeviceStreams::new(&limits, &telemetry.limits());

        streams.admit_renewal("device-a").expect("first renewal");
        streams.admit_renewal("device-a").expect("second renewal");
        let error = streams
            .admit_renewal("device-a")
            .expect_err("third renewal admitted");
        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            telemetry.hits("fleet", Limit::RenewalRate, Outcome::Rejected),
            1
        );
        streams
            .admit_renewal("device-b")
            .expect("another device is unaffected");
        streams
            .admit_open("device-a")
            .expect("renewals do not spend the stream budget");

        time::advance(limits.renewal_refill).await;
        streams
            .admit_renewal("device-a")
            .expect("the budget refills");
    }
}

/// The controller's own fleet service behind the fleet limits, with its
/// identity provider on a local port.
mod fleet_service {
    use crate::metrics::{Limit, Outcome, Telemetry};
    use std::{
        net::SocketAddr,
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use agentdesktop_proto::fleet::{
        AgentMessage, ControllerMessage, DaemonConfig, EnrollDeviceRequest,
        LoginConfigurationRequest, enroll_device_request::Credential,
        fleet_agent_server::FleetAgent,
    };
    use axum::{
        http::{StatusCode, Uri},
        response::{IntoResponse, Response},
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;
    use tokio::{sync::mpsc, time};
    use tokio_stream::wrappers::ReceiverStream;
    use tonic::{Code, Request, Status, Streaming};

    use super::{
        super::{Connections, FLEET_LIMITS, FleetLimits},
        DEVICE_ID, Pki, bounded, pki, serve_mtls_measured, serve_mtls_with, tls_client,
        until_open_at_most,
    };
    use crate::{
        assignments::Selector,
        daemon_config::{Assignment, DaemonConfigSet, DaemonConfigStore},
        database::Database,
        oidc::OidcProvider,
        service::FleetAgentService,
    };

    /// The user the identity provider signs in, who enrolled `DEVICE_ID`.
    const SUBJECT: &str = "user";

    /// The `authorization` header a device sends. The identity provider
    /// accepts any access token.
    const AUTHORIZATION: &str = "Bearer access-token";

    /// One enrollment slot, which `EnrollDevice` waits for only briefly.
    const ONE_ENROLLMENT_SLOT: FleetLimits = {
        let mut limits = FLEET_LIMITS;
        limits.configured.enrollment_in_flight = 1;
        limits.enrollment_completion_wait = Duration::from_millis(50);
        limits
    };

    /// An identity provider on a local port. It answers discovery, its key set
    /// and UserInfo (for `SUBJECT`) until `stall` is called; from then on it
    /// holds every request without answering.
    struct IdentityProvider {
        issuer: String,
        stalled: Arc<AtomicBool>,
        /// The path of each request held since `stall`.
        held: mpsc::UnboundedReceiver<String>,
    }

    impl IdentityProvider {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let issuer = format!("http://{}", listener.local_addr().unwrap());
            let stalled = Arc::new(AtomicBool::new(false));
            let (hold, held) = mpsc::unbounded_channel();
            let endpoints = Endpoints {
                issuer: issuer.clone(),
                stalled: stalled.clone(),
                hold,
            };
            let app = axum::Router::new().fallback(move |uri: Uri| endpoints.clone().answer(uri));
            tokio::spawn(async move { axum::serve(listener, app).await });
            Self {
                issuer,
                stalled,
                held,
            }
        }

        /// The controller's client of this provider, built as at startup.
        async fn client(&self) -> OidcProvider {
            OidcProvider::discover(
                self.issuer.clone(),
                "fleet".to_owned(),
                "http://127.0.0.1/callback".to_owned(),
                true,
            )
            .await
            .unwrap()
        }

        /// From now on, holds every request without answering.
        fn stall(&self) {
            self.stalled.store(true, Ordering::SeqCst);
        }

        /// Waits until a request is held, and returns its path.
        async fn held_request(&mut self) -> String {
            bounded(self.held.recv())
                .await
                .expect("the identity provider stopped")
        }
    }

    /// The identity provider's server.
    #[derive(Clone)]
    struct Endpoints {
        issuer: String,
        stalled: Arc<AtomicBool>,
        hold: mpsc::UnboundedSender<String>,
    }

    impl Endpoints {
        async fn answer(self, uri: Uri) -> Response {
            if self.stalled.load(Ordering::SeqCst) {
                let _ = self.hold.send(uri.path().to_owned());
                return std::future::pending().await;
            }
            let issuer = &self.issuer;
            let body = match uri.path() {
                "/.well-known/openid-configuration" => json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "userinfo_endpoint": format!("{issuer}/userinfo"),
                    "jwks_uri": format!("{issuer}/keys"),
                    "device_authorization_endpoint": format!("{issuer}/device"),
                }),
                "/keys" => json!({ "keys": [{ "kty": "oct", "kid": "current", "k": "a2V5" }] }),
                "/userinfo" => json!({ "sub": SUBJECT }),
                _ => return StatusCode::NOT_FOUND.into_response(),
            };
            axum::Json(body).into_response()
        }
    }

    /// The daemon configuration `Controller` sends each device.
    fn configuration() -> DaemonConfig {
        DaemonConfig {
            revision: 1,
            yaml: b"{}".to_vec(),
            sha256: Vec::new(),
        }
    }

    /// The controller's fleet service, signing users in with an
    /// `IdentityProvider`, with `DEVICE_ID` enrolled and a daemon configuration
    /// to send it.
    struct Controller {
        limits: FleetLimits,
        service: FleetAgentService,
        /// What the fleet service and its listener count.
        telemetry: Telemetry,
        idp: IdentityProvider,
        database: PathBuf,
        devices: Database,
    }

    impl Controller {
        async fn start(limits: FleetLimits) -> Self {
            Self::start_with(limits, DaemonConfigStore::new(Some(configuration()))).await
        }

        async fn start_with(limits: FleetLimits, daemon_config: DaemonConfigStore) -> Self {
            Self::start_with_gateway(limits, daemon_config, None).await
        }

        async fn start_with_gateway(
            limits: FleetLimits,
            daemon_config: DaemonConfigStore,
            gateway_jwt_issuer: Option<crate::gateway_jwt::GatewayJwtIssuer>,
        ) -> Self {
            let idp = IdentityProvider::start().await;
            let database = std::env::temp_dir().join(format!(
                "agentdesktop-fleet-service-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            let devices = Database::connect(&format!("sqlite://{}?mode=rwc", database.display()))
                .await
                .unwrap();
            devices
                .enroll_device(DEVICE_ID, "host", &idp.issuer, SUBJECT, None)
                .await
                .unwrap();
            let telemetry = Telemetry::new().unwrap();
            let service = FleetAgentService::new(
                Some(idp.client().await),
                devices.clone(),
                daemon_config,
                gateway_jwt_issuer,
                None,
                &limits,
                &telemetry.limits(),
            );
            Self {
                limits,
                service,
                telemetry,
                idp,
                database,
                devices,
            }
        }

        /// Serves the fleet service on the fleet listener, over TLS with
        /// `pki`'s device CA.
        async fn serve(&self, pki: &Pki) -> (SocketAddr, Connections) {
            serve_mtls_measured(
                self.limits,
                pki,
                self.service.clone(),
                &self.telemetry.limits(),
            )
            .await
        }

        /// How often the fleet listener's `limit` acted with `outcome`.
        fn hits(&self, limit: Limit, outcome: Outcome) -> u64 {
            self.telemetry.hits("fleet", limit, outcome)
        }

        fn enrollment(&self) -> Enrollment {
            Enrollment(self.service.clone())
        }

        fn service_database(&self) -> &Database {
            &self.devices
        }

        /// Removes `DEVICE_ID`'s row, so loading its principal fails.
        async fn forget_device(&self) {
            let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", self.database.display()))
                .await
                .unwrap();
            sqlx::query("DELETE FROM devices WHERE id = $1")
                .bind(DEVICE_ID)
                .execute(&pool)
                .await
                .unwrap();
            pool.close().await;
        }

        /// Replaces the identity provider claims stored for `DEVICE_ID`'s
        /// user, as a new sign-in would.
        async fn set_idp_claims(&self, claims: &str) {
            let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", self.database.display()))
                .await
                .unwrap();
            sqlx::query("UPDATE devices SET idp_claims_json = $1 WHERE id = $2")
                .bind(claims)
                .bind(DEVICE_ID)
                .execute(&pool)
                .await
                .unwrap();
            pool.close().await;
        }
    }

    impl Drop for Controller {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.database);
        }
    }

    /// Calls a fleet service's enrollment handlers.
    #[derive(Clone)]
    struct Enrollment(FleetAgentService);

    impl Enrollment {
        /// Reads the login configuration, which needs nothing from the
        /// identity provider.
        async fn login_configuration(self) -> Result<(), Status> {
            self.0
                .get_login_configuration(Request::new(LoginConfigurationRequest {}))
                .await
                .map(drop)
        }

        /// Enrolls a new device with an ID token signed by a key the controller
        /// has not seen, so it asks the identity provider for its keys again
        /// before anything else.
        async fn enroll(self) -> Result<(), Status> {
            let key = rcgen::KeyPair::generate().unwrap();
            let csr = rcgen::CertificateParams::new(Vec::<String>::new())
                .unwrap()
                .serialize_request(&key)
                .unwrap();
            let header = json!({ "alg": "RS256", "kid": "rotated" }).to_string();
            let mut request = Request::new(EnrollDeviceRequest {
                hostname: "host".to_owned(),
                certificate_signing_request_der: csr.der().to_vec(),
                credential: Some(Credential::IdToken(format!(
                    "{}.e30.c2ln",
                    URL_SAFE_NO_PAD.encode(header)
                ))),
            });
            request
                .metadata_mut()
                .insert("authorization", AUTHORIZATION.parse().unwrap());
            self.0.enroll_device(request).await.map(drop)
        }

        /// Asserts that every slot is taken: neither handler is admitted.
        async fn assert_full(self) {
            let read = self
                .clone()
                .login_configuration()
                .await
                .expect_err("the login configuration was read");
            assert_eq!(read.code(), Code::ResourceExhausted, "{read}");
            let enrolled = self.enroll().await.expect_err("a device enrolled");
            assert_eq!(enrolled.code(), Code::ResourceExhausted, "{enrolled}");
        }
    }

    /// A device's `Connect` session keeps its connection busy for as long as
    /// it lasts, through quiet spells longer than the idle limit, and frees it
    /// when it ends.
    #[tokio::test]
    async fn a_device_session_keeps_its_connection_busy_until_it_ends() {
        let mut limits = FLEET_LIMITS;
        limits.idle_connection = Duration::from_millis(200);
        let controller = Controller::start(limits).await;
        let pki = pki();
        let (address, connections) = controller.serve(&pki).await;
        let (outbound, mut session) = open_session(address, &pki).await;

        // Nothing is sent either way for several idle limits.
        let quiet = time::timeout(5 * limits.idle_connection, session.message()).await;
        assert!(quiet.is_err(), "the quiet session ended: {quiet:?}");
        assert_eq!(connections.open_count(), 1);

        // The device ends the session, so its connection goes idle and closes.
        drop(outbound);
        bounded(until_open_at_most(&connections, 0)).await;
    }

    /// The hello `DEVICE_ID` sends when its session opens.
    fn hello() -> AgentMessage {
        AgentMessage {
            message: Some(agentdesktop_proto::fleet::agent_message::Message::Hello(
                agentdesktop_proto::fleet::Hello {
                    device_id: DEVICE_ID.to_owned(),
                    hostname: "host".to_owned(),
                    ..Default::default()
                },
            )),
        }
    }

    /// Calls `Connect` as `DEVICE_ID` and sends its hello. The session lasts
    /// until the returned sender is dropped.
    async fn connect(
        address: SocketAddr,
        pki: &Pki,
    ) -> (
        mpsc::Sender<AgentMessage>,
        Result<Streaming<ControllerMessage>, Status>,
    ) {
        // The controller sends the configuration after the device's hello.
        connect_with(address, pki, Some(hello())).await
    }

    /// Calls `Connect` as `DEVICE_ID`, first sending `first`, if any.
    async fn connect_with(
        address: SocketAddr,
        pki: &Pki,
        first: Option<AgentMessage>,
    ) -> (
        mpsc::Sender<AgentMessage>,
        Result<Streaming<ControllerMessage>, Status>,
    ) {
        let (outbound, receiver) = mpsc::channel::<AgentMessage>(1);
        if let Some(first) = first {
            outbound.send(first).await.expect("queue the first message");
        }
        let mut request = Request::new(ReceiverStream::new(receiver));
        request
            .metadata_mut()
            .insert("authorization", AUTHORIZATION.parse().unwrap());
        let session = bounded(tls_client(address, pki, true).await.connect(request))
            .await
            .map(tonic::Response::into_inner);
        (outbound, session)
    }

    /// Opens a `Connect` session as `DEVICE_ID` and reads the configuration
    /// it starts with. The session lasts until the returned sender is dropped.
    async fn open_session(
        address: SocketAddr,
        pki: &Pki,
    ) -> (mpsc::Sender<AgentMessage>, Streaming<ControllerMessage>) {
        let (outbound, session) = connect(address, pki).await;
        let mut session = session.expect("open the session");
        let config = bounded(session.message())
            .await
            .expect("receive the configuration");
        assert!(
            config.is_some(),
            "the session ended before its configuration"
        );
        (outbound, session)
    }

    /// Configurations by name, under revision 1, assigned in order by the
    /// selectors; `default` goes to devices that match none.
    fn assigned(default: &str, assignments: &[(&str, &str, &str)]) -> DaemonConfigSet {
        use sha2::{Digest, Sha256};

        let config = |yaml: &str| DaemonConfig {
            revision: 1,
            yaml: yaml.as_bytes().to_vec(),
            sha256: Sha256::digest(yaml.as_bytes()).to_vec(),
        };
        DaemonConfigSet::new(
            config(default),
            assignments
                .iter()
                .map(|(name, selector, yaml)| Assignment {
                    name: (*name).to_owned(),
                    selector: Selector::compile(selector).unwrap(),
                    config: config(yaml),
                })
                .collect(),
        )
    }

    fn hello_with_labels(labels: &[(&str, &str)]) -> AgentMessage {
        let mut message = hello();
        if let Some(agentdesktop_proto::fleet::agent_message::Message::Hello(hello)) =
            &mut message.message
        {
            hello.labels = labels
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect();
        }
        message
    }

    /// The YAML of the next message, which must be a configuration.
    async fn next_configuration(session: &mut Streaming<ControllerMessage>) -> String {
        use agentdesktop_proto::fleet::controller_message::Message;

        let message = bounded(session.message())
            .await
            .expect("the session stays open")
            .expect("the session stays open");
        let Some(Message::DaemonConfig(config)) = message.message else {
            panic!("expected a configuration, got {:?}", message.message);
        };
        String::from_utf8(config.yaml).unwrap()
    }

    async fn nothing_sent(session: &mut Streaming<ControllerMessage>) -> bool {
        time::timeout(Duration::from_millis(300), session.message())
            .await
            .is_err()
    }

    async fn sent_name(controller: &Controller) -> Option<String> {
        controller
            .service_database()
            .get_device(DEVICE_ID)
            .await
            .unwrap()
            .unwrap()
            .device
            .daemon_config_name
    }

    /// When the device's principal cannot be loaded again, it keeps the
    /// configuration last assigned from one that could: never the one of the
    /// user it connected with, who may have signed out since.
    #[tokio::test]
    async fn a_failed_principal_reload_never_restores_the_user_the_device_connected_with() {
        const ENGINEERING: &str = r#""engineering" in user.claims.?groups.orValue([])"#;
        let store = DaemonConfigStore::with_set(Some(assigned(
            "default",
            &[("engineering", ENGINEERING, "eng")],
        )));
        let controller = Controller::start_with(FLEET_LIMITS, store).await;
        controller
            .set_idp_claims(r#"{"groups": ["engineering"]}"#)
            .await;
        let pki = pki();
        let (address, _) = controller.serve(&pki).await;
        let (_outbound, session) = connect_with(address, &pki, Some(hello())).await;
        let mut session = session.expect("open the session");
        assert_eq!(next_configuration(&mut session).await, "eng");

        controller.set_idp_claims("{}").await;
        controller.service.user_changed(DEVICE_ID);
        assert_eq!(next_configuration(&mut session).await, "default");

        controller.forget_device().await;
        controller.service.user_changed(DEVICE_ID);
        assert!(
            nothing_sent(&mut session).await,
            "assigned from the principal loaded at connect"
        );
    }

    /// The LLM gateway credential follows the policy of the configuration
    /// assigned to the device when it is issued, not the default's, nor the
    /// one last sent.
    #[tokio::test]
    async fn a_gateway_credential_follows_the_configuration_assigned_to_the_device() {
        const PILOT: &str = r#"device.labels.?ring.orValue("") == "pilot""#;
        const GATEWAY: &str = "llmGateway:\n  url: https://gateway.example.com\n  authentication:\n    type: controllerJwt\n    audience: gateway\n    allowedClientIds: [claude-code]\nprograms: {}\n";
        let store = DaemonConfigStore::with_set(Some(assigned(
            "programs: {}\n",
            &[("pilot", PILOT, GATEWAY)],
        )));
        let controller = Controller::start_with_gateway(
            FLEET_LIMITS,
            store.clone(),
            Some(crate::gateway_jwt::tests::test_issuer()),
        )
        .await;
        let pki = pki();
        let (address, _) = controller.serve(&pki).await;
        let credential = || async {
            let mut request = Request::new(super::LlmGatewayCredentialRequest {
                client_id: "claude-code".to_owned(),
                subscription: false,
            });
            request
                .metadata_mut()
                .insert("authorization", AUTHORIZATION.parse().unwrap());
            bounded(
                tls_client(address, &pki, true)
                    .await
                    .get_llm_gateway_credential(request),
            )
            .await
        };

        // Nothing sent yet: the default, which has no gateway.
        let error = credential().await.expect_err("no gateway in the default");
        assert_eq!(error.code(), tonic::Code::NotFound, "{error:?}");

        let (outbound, session) = connect_with(address, &pki, None).await;
        let mut session = session.expect("open the session");
        outbound
            .send(hello_with_labels(&[("ring", "pilot")]))
            .await
            .unwrap();
        assert_eq!(next_configuration(&mut session).await, GATEWAY);
        let issued = credential()
            .await
            .expect("a credential under the pilot's gateway");
        assert!(!issued.into_inner().credential.is_empty());

        // Back on the default.
        outbound.send(hello_with_labels(&[])).await.unwrap();
        assert_eq!(next_configuration(&mut session).await, "programs: {}\n");
        let error = credential().await.expect_err("no gateway in the default");
        assert_eq!(error.code(), tonic::Code::NotFound, "{error:?}");

        // On the pilot again, then the device goes away and the pilot no
        // longer selects it: the credential does not keep the pilot's policy.
        outbound
            .send(hello_with_labels(&[("ring", "pilot")]))
            .await
            .unwrap();
        assert_eq!(next_configuration(&mut session).await, GATEWAY);
        drop((outbound, session));
        assert!(store.publish_set(assigned(
            "programs: {}\n",
            &[(
                "pilot",
                r#"device.labels.?ring.orValue("") == "beta""#,
                GATEWAY
            )],
        )));
        let error = credential()
            .await
            .expect_err("no gateway in the configuration assigned now");
        assert_eq!(error.code(), tonic::Code::NotFound, "{error:?}");
    }

    /// A configuration change that adds a selector reading `user` assigns
    /// from the user signed in now, not from the one the device's facts were
    /// last loaded with.
    #[tokio::test]
    async fn a_configuration_change_that_reads_the_user_loads_the_user_again() {
        const ENGINEERING: &str = r#""engineering" in user.claims.?groups.orValue([])"#;
        let store = DaemonConfigStore::with_set(Some(assigned("default", &[])));
        let controller = Controller::start_with(FLEET_LIMITS, store.clone()).await;
        controller.set_idp_claims("{}").await;
        let pki = pki();
        let (address, _) = controller.serve(&pki).await;
        let (_outbound, session) = connect_with(address, &pki, Some(hello())).await;
        let mut session = session.expect("open the session");
        assert_eq!(next_configuration(&mut session).await, "default");

        // A sign-in this replica was not told about: no selector reads the
        // user yet, so nothing is reloaded until one does.
        controller
            .set_idp_claims(r#"{"groups": ["engineering"]}"#)
            .await;
        assert!(nothing_sent(&mut session).await);
        assert!(store.publish_set(assigned("default", &[("engineering", ENGINEERING, "eng")])));
        assert_eq!(next_configuration(&mut session).await, "eng");
    }

    /// A device gets nothing before its hello, then the configuration of the
    /// first assignment it matches; it gets another one only when its own
    /// changes, also when its user changes while it stays connected.
    #[tokio::test]
    async fn a_device_gets_the_configuration_assigned_to_it_after_its_hello() {
        const PILOT: &str = r#"device.labels.?ring.orValue("") == "pilot""#;
        const ENGINEERING: &str = r#""engineering" in user.claims.?groups.orValue([])"#;
        let store = DaemonConfigStore::with_set(Some(assigned(
            "default",
            &[
                ("pilot", PILOT, "pilot"),
                ("engineering", ENGINEERING, "eng"),
            ],
        )));
        let controller = Controller::start_with(FLEET_LIMITS, store.clone()).await;
        let pki = pki();
        let (address, _) = controller.serve(&pki).await;

        let (outbound, session) = connect_with(address, &pki, None).await;
        let mut session = session.expect("open the session");
        assert!(nothing_sent(&mut session).await, "sent before the hello");
        assert_eq!(sent_name(&controller).await, None);

        outbound
            .send(hello_with_labels(&[("ring", "pilot")]))
            .await
            .unwrap();
        assert_eq!(next_configuration(&mut session).await, "pilot");
        assert_eq!(sent_name(&controller).await.as_deref(), Some("pilot"));

        // Another assignment's configuration changes: nothing to send.
        assert!(store.publish_set(assigned(
            "default",
            &[
                ("pilot", PILOT, "pilot"),
                ("engineering", ENGINEERING, "eng 2")
            ],
        )));
        assert!(
            nothing_sent(&mut session).await,
            "resent an unchanged configuration"
        );

        // The device's own configuration changes.
        assert!(store.publish_set(assigned(
            "default",
            &[
                ("pilot", PILOT, "pilot 2"),
                ("engineering", ENGINEERING, "eng 2")
            ],
        )));
        assert_eq!(next_configuration(&mut session).await, "pilot 2");

        // A new hello without the label: the device falls to the default.
        outbound.send(hello_with_labels(&[])).await.unwrap();
        assert_eq!(next_configuration(&mut session).await, "default");
        assert_eq!(sent_name(&controller).await.as_deref(), Some("default"));

        // Its user joins the engineering group while it stays connected.
        controller
            .set_idp_claims(r#"{"groups": ["engineering"]}"#)
            .await;
        controller.service.user_changed(DEVICE_ID);
        assert_eq!(next_configuration(&mut session).await, "eng 2");
        assert_eq!(sent_name(&controller).await.as_deref(), Some("engineering"));

        // Another device's user changes: nothing to send.
        controller.service.user_changed("another-device");
        assert!(nothing_sent(&mut session).await);

        // The same document under another name only renames the assignment.
        assert!(store.publish_set(assigned(
            "default",
            &[("pilot", PILOT, "pilot 2"), ("eng", ENGINEERING, "eng 2")],
        )));
        assert!(nothing_sent(&mut session).await, "resent the same document");
        assert_eq!(sent_name(&controller).await.as_deref(), Some("eng"));

        // A new session gets its configuration again after its hello.
        drop(outbound);
        let (_outbound, session) = connect(address, &pki).await;
        let mut session = session.expect("open the session");
        assert_eq!(next_configuration(&mut session).await, "eng 2");
    }

    /// A device that opens a new `Connect` session closes its older one.
    #[tokio::test]
    async fn a_newer_session_from_the_same_device_closes_the_older_one() {
        let controller = Controller::start(FLEET_LIMITS).await;
        let pki = pki();
        let (address, _) = controller.serve(&pki).await;
        let (_older_device, mut older) = open_session(address, &pki).await;

        let (_newer_device, mut newer) = open_session(address, &pki).await;

        let closed = bounded(older.message())
            .await
            .expect_err("the older session stayed open");
        assert_eq!(closed.code(), Code::Aborted, "{closed}");
        let quiet = time::timeout(Duration::from_millis(200), newer.message()).await;
        assert!(quiet.is_err(), "the newer session ended: {quiet:?}");
    }

    #[tokio::test]
    #[ignore = "requires an empty PostgreSQL database; CI runs this separately"]
    async fn postgres_concurrent_save_rolls_out_to_a_second_replica() {
        use agentdesktop_core::config::ControllerAdminAccess;
        use agentdesktop_proto::fleet::controller_message::Message;
        use axum::{Router, body::Body, http};
        use http_body_util::BodyExt;
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;

        use crate::{application::spawn_database_daemon_config_poller, management};

        async fn save(router: Router, body: serde_json::Value) -> Response {
            router
                .oneshot(
                    http::Request::builder()
                        .method(http::Method::PUT)
                        .uri("/api/v1/daemon-config")
                        .header(http::header::HOST, "127.0.0.1:8080")
                        .header("sec-fetch-site", "same-origin")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap()
        }

        let url = std::env::var("AGENTDESKTOP_TEST_POSTGRES_URL")
            .expect("set AGENTDESKTOP_TEST_POSTGRES_URL to a fresh PostgreSQL test database");
        assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
        let writer_db = Database::connect(&url).await.unwrap();
        let follower_db = Database::connect(&url).await.unwrap();
        let writer = management::router(
            management::State::new(
                writer_db,
                DaemonConfigStore::new(None),
                management::DaemonConfigSource::Database,
                management::Settings {
                    fleet_listen: String::new(),
                    admin_listen: "127.0.0.1:8080".to_owned(),
                    oidc_enabled: false,
                    tls_enabled: false,
                    gateway_jwt_enabled: false,
                    usage_enabled: false,
                },
            ),
            &ControllerAdminAccess::Local,
            management::Extensions::default(),
        )
        .unwrap();
        let idp = IdentityProvider::start().await;
        follower_db
            .enroll_device(DEVICE_ID, "host", &idp.issuer, SUBJECT, None)
            .await
            .unwrap();
        let follower_store = DaemonConfigStore::new(None);
        spawn_database_daemon_config_poller(follower_db.clone(), follower_store.clone());
        let follower = FleetAgentService::new(
            Some(idp.client().await),
            follower_db,
            follower_store,
            None,
            None,
            &FLEET_LIMITS,
            &crate::metrics::LimitMetrics::disabled(),
        );
        let pki = pki();
        let (address, _) = serve_mtls_with(FLEET_LIMITS, &pki, follower).await;
        let (outbound, receiver) = mpsc::channel::<AgentMessage>(1);
        outbound.send(hello()).await.expect("queue the hello");
        let mut request = Request::new(ReceiverStream::new(receiver));
        request
            .metadata_mut()
            .insert("authorization", AUTHORIZATION.parse().unwrap());
        let mut session = bounded(tls_client(address, &pki, true).await.connect(request))
            .await
            .expect("connect daemon to the follower")
            .into_inner();

        let (first, second) = tokio::join!(
            save(
                writer.clone(),
                json!({"base_revision": 0, "yaml": "# first draft\nprograms: {}\n"}),
            ),
            save(
                writer.clone(),
                json!({"base_revision": 0, "yaml": "# second draft\nprograms: {}\n"}),
            ),
        );
        let (winner, loser) = if first.status() == StatusCode::OK {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(winner.status(), StatusCode::OK);
        assert_eq!(loser.status(), StatusCode::CONFLICT);
        let saved: serde_json::Value =
            serde_json::from_slice(&winner.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(saved["revision"], 1);
        assert_eq!(saved["controller_version"], agentdesktop_core::VERSION);

        let pushed = time::timeout(Duration::from_secs(10), session.message())
            .await
            .expect("the daemon should receive the new revision from the follower")
            .unwrap()
            .expect("the daemon stream should stay open");
        let Some(Message::DaemonConfig(config)) = pushed.message else {
            panic!("expected daemon config, got {:?}", pushed.message);
        };
        assert_eq!(config.revision, saved["revision"].as_u64().unwrap());
        assert_eq!(config.yaml, saved["yaml"].as_str().unwrap().as_bytes());
        let hash = Sha256::digest(&config.yaml);
        assert_eq!(config.sha256, hash.to_vec());
        let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(saved["sha256"], hex);

        // Assignments saved on one replica are applied by the other.
        let assigned = "# assigned\nprograms: {}\n";
        let response = save(
            writer,
            json!({
                "base_revision": 1,
                "yaml": saved["yaml"],
                "assignments": [{
                    "name": "one-device",
                    "match": format!("device.id == '{DEVICE_ID}'"),
                    "yaml": assigned,
                }],
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let pushed = time::timeout(Duration::from_secs(10), session.message())
            .await
            .expect("the daemon should receive its assigned configuration")
            .unwrap()
            .expect("the daemon stream should stay open");
        let Some(Message::DaemonConfig(config)) = pushed.message else {
            panic!("expected daemon config, got {:?}", pushed.message);
        };
        assert_eq!(config.revision, 2);
        assert_eq!(config.yaml, assigned.as_bytes());
    }

    /// A device that reopens `Connect` past its open budget is refused, and
    /// the fleet service counts it.
    #[tokio::test]
    async fn a_device_that_reopens_its_session_too_often_is_refused() {
        let mut limits = FLEET_LIMITS;
        limits.stream_open_burst = 1;
        let controller = Controller::start(limits).await;
        let pki = pki();
        let (address, _) = controller.serve(&pki).await;
        let (_device, _session) = open_session(address, &pki).await;
        assert_eq!(controller.hits(Limit::StreamOpenRate, Outcome::Rejected), 0);

        let (_outbound, session) = connect(address, &pki).await;
        let refused = session.expect_err("a second session opened");

        assert_eq!(refused.code(), Code::ResourceExhausted, "{refused}");
        assert_eq!(controller.hits(Limit::StreamOpenRate, Outcome::Rejected), 1);
    }

    /// `EnrollDevice` holds its in-flight slot while it waits on the identity
    /// provider, and frees it when it ends.
    #[tokio::test]
    async fn an_enrollment_holds_its_slot_while_it_runs() {
        let mut controller = Controller::start(ONE_ENROLLMENT_SLOT).await;
        controller.idp.stall();
        let running = tokio::spawn(controller.enrollment().enroll());
        assert_eq!(controller.idp.held_request().await, "/keys");

        controller.enrollment().assert_full().await;
        assert_eq!(
            controller.hits(Limit::EnrollmentInFlight, Outcome::Rejected),
            2
        );

        running.abort();
        let _ = running.await;
        controller
            .enrollment()
            .login_configuration()
            .await
            .expect("the slot was not freed");
    }
}
