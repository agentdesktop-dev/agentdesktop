//! Outbound requests of a boxed program under `daemon.containment.egress:
//! gateway`: a `CONNECT` or a proxy-form request on a launch listener is
//! handed to the egress gateway, which decides and logs. Nothing in this
//! module opens a connection to a request's target.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::*;

/// The connector the relay's client is built on (native roots, HTTP or
/// HTTPS); a gateway connection is dialled with it directly because the
/// request line of a `CONNECT` or a proxy-form request names the target, not
/// the gateway.
pub(super) type GatewayConnector = hyper_rustls::HttpsConnector<HttpConnector>;

/// What a listener's connections share for requests they send on.
#[derive(Clone)]
pub(super) struct Outbound {
    /// The client of the model and git routes.
    pub client: ProxyClient,
    /// The same connector, for connections to the egress gateway.
    pub connector: GatewayConnector,
    /// Open tunnels on this listener.
    pub tunnels: Arc<AtomicUsize>,
}

/// Open tunnels on every listener of this process.
static DAEMON_TUNNELS: AtomicUsize = AtomicUsize::new(0);

/// One open tunnel's place under both bounds; freed on drop.
struct TunnelSlot {
    listener: Arc<AtomicUsize>,
}

impl TunnelSlot {
    fn take(listener: &Arc<AtomicUsize>) -> Option<Self> {
        if listener.fetch_add(1, Ordering::SeqCst) >= MAX_EGRESS_TUNNELS {
            listener.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        if DAEMON_TUNNELS.fetch_add(1, Ordering::SeqCst) >= MAX_EGRESS_TUNNELS_DAEMON {
            DAEMON_TUNNELS.fetch_sub(1, Ordering::SeqCst);
            listener.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self {
            listener: listener.clone(),
        })
    }
}

impl Drop for TunnelSlot {
    fn drop(&mut self) {
        DAEMON_TUNNELS.fetch_sub(1, Ordering::SeqCst);
        self.listener.fetch_sub(1, Ordering::SeqCst);
    }
}

fn not_supported() -> ProxyError {
    ProxyError::new(
        StatusCode::FORBIDDEN,
        "egress_not_supported",
        "agentdesktop proxy: egress tunnels are not supported; outbound access is limited to the configured git routes",
    )
}

fn reserved_name() -> ProxyError {
    ProxyError::new(
        StatusCode::FORBIDDEN,
        "egress_refused",
        "agentdesktop proxy: names under .invalid are not reachable through the egress gateway",
    )
}

fn bad_target() -> ProxyError {
    ProxyError::new(
        StatusCode::BAD_REQUEST,
        "egress_bad_target",
        "agentdesktop proxy: the request does not name a host and port outside this listener",
    )
}

fn unreachable(detail: impl std::fmt::Display) -> ProxyError {
    ProxyError::new(
        StatusCode::BAD_GATEWAY,
        "egress_gateway_unreachable",
        format!("agentdesktop proxy: the egress gateway cannot be reached: {detail}"),
    )
}

fn denied() -> ProxyError {
    ProxyError::new(
        StatusCode::BAD_GATEWAY,
        "egress_gateway_denied",
        "agentdesktop proxy: the egress gateway rejected the gateway credential",
    )
}

/// The gateway credential of the session's program, obtained as the
/// `/sandbox` route obtains it, and the cache entry it came from.
struct Credential {
    value: String,
    from_cache: bool,
    cache_key: Option<(String, String)>,
}

async fn credential(
    state: &AppState,
    cache: &Arc<CredentialCache>,
    client_id: &str,
) -> Result<Credential, ProxyError> {
    let effective = effective_config(state)?;
    let gateway = effective_gateway(&effective)?;
    if gateway.authentication.is_none() {
        return Err(ProxyError::new(
            StatusCode::FORBIDDEN,
            "egress_gateway_denied",
            "agentdesktop proxy: egress: gateway needs llmGateway.authentication",
        ));
    }
    let cache_key = credential_cache_key(state, gateway, client_id, false);
    let found = gateway_credential(
        state,
        cache,
        &effective,
        client_id,
        false,
        true,
        cache_key.as_ref(),
    )
    .await?;
    Ok(Credential {
        value: found.credential,
        from_cache: found.from_cache,
        cache_key,
    })
}

fn bearer(credential: &str) -> Result<HeaderValue, ProxyError> {
    let mut value = HeaderValue::from_str(&format!("Bearer {credential}")).map_err(|_| {
        ProxyError::new(
            StatusCode::BAD_GATEWAY,
            "egress_gateway_error",
            "agentdesktop proxy: invalid gateway credential header",
        )
    })?;
    value.set_sensitive(true);
    Ok(value)
}

/// A new HTTP/1.1 connection to the egress gateway.
async fn dial(
    connector: &GatewayConnector,
    gateway: &EgressGateway,
) -> Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>, ProxyError> {
    let uri: Uri = gateway
        .proxy
        .as_str()
        .parse()
        .map_err(|_| unreachable("its address is not a URI"))?;
    let mut connector = connector.clone();
    let stream = tokio::time::timeout(
        EGRESS_HEAD_TIMEOUT,
        tower_service::Service::call(&mut connector, uri),
    )
    .await
    .map_err(|_| unreachable("the connection timed out"))?
    .map_err(unreachable)?;
    let (sender, connection) = hyper::client::conn::http1::handshake(stream)
        .await
        .map_err(unreachable)?;
    tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(%error, "egress gateway connection closed");
        }
    });
    Ok(sender)
}

/// Sends `request` on a new gateway connection and waits for the head.
async fn send(
    connector: &GatewayConnector,
    gateway: &EgressGateway,
    request: Request<Full<Bytes>>,
) -> Result<Response<Incoming>, ProxyError> {
    let mut sender = dial(connector, gateway).await?;
    tokio::time::timeout(EGRESS_HEAD_TIMEOUT, sender.send_request(request))
        .await
        .map_err(|_| unreachable("no answer in time"))?
        .map_err(unreachable)
}

/// Whether the gateway rejected the credential, and what to do about it:
/// `Ok(true)` = the cached credential was dropped, try once more.
///
/// The answer to a `CONNECT` is always the gateway's own, so a `401` there
/// is a rejection like a `407`. The answer to a proxy-form request may be the
/// destination's: only a `407` is the gateway's then, and a `401` goes back
/// to the box untouched (a destination must not be able to make the relay
/// drop the credential the model route shares).
fn credential_rejected(
    status: StatusCode,
    connect: bool,
    used: &Credential,
    cache: &CredentialCache,
    retried: bool,
) -> Result<bool, ProxyError> {
    let rejected = status == StatusCode::PROXY_AUTHENTICATION_REQUIRED
        || (connect && status == StatusCode::UNAUTHORIZED);
    if !rejected {
        return Ok(false);
    }
    match &used.cache_key {
        Some((key, _)) if used.from_cache && !retried => {
            cache.invalidate_if(key, &used.value);
            Ok(true)
        }
        _ => Err(denied()),
    }
}

/// Whether `host` (as written in a request target) is `localhost` or an IP
/// literal for a loopback, link-local or unspecified address, in IPv4, IPv6
/// or IPv4-mapped form, with or without a trailing dot. A host that is
/// numeric but not a dotted quad (`127.1`, `2130706433`, `0x7f000001`,
/// `0177.0.0.1`) counts as local too: resolvers read such forms as IPv4
/// addresses, and which one they mean is not worth guessing.
pub(super) fn names_local_address(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    if name == "localhost" || name.ends_with(".localhost") {
        return true;
    }
    let local_v4 =
        |ip: std::net::Ipv4Addr| ip.is_loopback() || ip.is_link_local() || ip.is_unspecified();
    // Every label decimal digits or `0x` hex: an IPv4 address in some form.
    let numeric = name.split('.').any(|label| !label.is_empty())
        && name.split('.').all(|label| {
            let digits = label.strip_prefix("0x").unwrap_or(label);
            digits.bytes().all(|byte| byte.is_ascii_hexdigit())
                && (label.starts_with("0x") || digits.bytes().all(|byte| byte.is_ascii_digit()))
        });
    if numeric && name.parse::<std::net::Ipv4Addr>().is_err() {
        return true;
    }
    match name.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => local_v4(ip),
        Ok(std::net::IpAddr::V6(ip)) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || (ip.segments()[0] & 0xffc0) == 0xfe80
                || ip.to_ipv4_mapped().is_some_and(local_v4)
        }
        Err(_) => false,
    }
}

/// A `CONNECT`, or a proxy-form request for a host other than the listener,
/// on a launch listener.
pub(super) async fn handle(
    mut request: Request<Incoming>,
    outbound: &Outbound,
    state: &AppState,
    config: &ProxyConfig,
    cache: &Arc<CredentialCache>,
    tunnel_slot: &PendingTunnel,
    log: &mut RequestLog,
) -> Result<Response<ProxyBody>, ProxyError> {
    let connect = request.method() == Method::CONNECT;
    // Without credentials a client may have put in the target: they are not
    // logged and such a target is not forwarded (below).
    let host = request.uri().authority().map_or_else(
        || "-".to_owned(),
        |authority| {
            let text = authority.as_str();
            text.rsplit_once('@')
                .map_or(text, |(_, host)| host)
                .to_owned()
        },
    );
    let mut entry = SandboxRequest::new(request.method(), "/");
    entry.host = Some(host.clone());
    entry.decision = Some("refuse");
    log.sandbox = Some(entry);

    let Some(binding) = &config.bound else {
        return Err(not_supported());
    };
    // Read-only lookup for a refused request: the line still says whose
    // request it was, and the session is not kept alive by it.
    let refuse =
        |log: &mut RequestLog, refusal: ProxyError| -> Result<Response<ProxyBody>, ProxyError> {
            let Some(session) = config
                .sessions
                .list(now_unix())
                .into_iter()
                .find(|session| *session.id == *binding.session)
            else {
                return Err(ProxyError::session_invalid());
            };
            if let Some(sandbox) = log.sandbox.as_mut() {
                sandbox.session = Some(session.id);
                sandbox.client_id = Some(session.client_id);
            }
            Err(refusal)
        };
    // A name under `.invalid` is the relay's own (an ssh leg is reached only
    // by a `CONNECT` on a listener that has legs): it never resolves, so
    // handing it to the gateway could only leak the name.
    if request
        .uri()
        .host()
        .is_some_and(crate::launch::ssh::is_relay_reserved_host)
    {
        return refuse(log, reserved_name());
    }
    // No credential on the request: the listener is the session's. Only a
    // request that can go out keeps the session alive; one that is refused
    // for the policy must not, or a box could hold its session open forever.
    let Some(gateway) = &config.egress else {
        return refuse(log, not_supported());
    };
    let session = config
        .sessions
        .touch(&binding.session, now_unix())
        .ok_or_else(ProxyError::session_invalid)?;
    if let Some(sandbox) = log.sandbox.as_mut() {
        sandbox.session = Some(session.id.clone());
        sandbox.client_id = Some(session.client_id.clone());
    }
    let named = request
        .uri()
        .authority()
        .filter(|authority| !authority.host().is_empty())
        .filter(|authority| !authority.as_str().contains('@'))
        .filter(|authority| !host_is_box_alias(authority.as_str(), &config.box_aliases));
    let well_formed = match named {
        Some(authority) if connect => authority.port_u16().is_some(),
        Some(_) => request.uri().scheme_str() == Some("http"),
        None => false,
    };
    if !well_formed {
        return Err(bad_target());
    }
    // A second line behind the gateway: with a route that lists no hosts the
    // gateway would hand these to services on its own host. The relay does
    // not resolve names, so a name that resolves there is the gateway's to
    // refuse.
    if names_local_address(request.uri().host().unwrap_or_default()) {
        return Err(ProxyError::new(
            StatusCode::FORBIDDEN,
            "egress_refused",
            "agentdesktop proxy: loopback, link-local and unspecified addresses are not reachable through the egress gateway",
        ));
    }

    if connect {
        let Some(slot) = TunnelSlot::take(&outbound.tunnels) else {
            return Err(ProxyError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "egress_tunnels_exhausted",
                "agentdesktop proxy: too many open outbound connections; close some and retry",
            ));
        };
        let mut retried = false;
        let response = loop {
            let used = credential(state, cache, &session.client_id).await?;
            let chained = Request::builder()
                .method(Method::CONNECT)
                .uri(request.uri().clone())
                .header(HOST, host.as_str())
                .header("proxy-authorization", bearer(&used.value)?)
                .header("x-agentdesktop-session", session.id.as_str())
                .header("x-agentdesktop-program", session.client_id.as_str())
                .body(Full::new(Bytes::new()))
                .map_err(|_| bad_target())?;
            if let Some(sandbox) = log.sandbox.as_mut() {
                sandbox.decision = Some("gateway");
            }
            let response = send(&outbound.connector, gateway, chained).await?;
            if credential_rejected(response.status(), true, &used, cache, retried)? {
                retried = true;
                continue;
            }
            break response;
        };
        let status = response.status();
        if matches!(status, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN) {
            return Err(ProxyError::new(
                StatusCode::FORBIDDEN,
                "egress_refused",
                format!(
                    "agentdesktop proxy: the egress gateway refused {}",
                    request.uri().host().unwrap_or(&host)
                ),
            ));
        }
        if !status.is_success() {
            return Err(ProxyError::new(
                StatusCode::BAD_GATEWAY,
                "egress_gateway_error",
                format!("agentdesktop proxy: the egress gateway answered {status}"),
            ));
        }
        let tunnel = run_egress_tunnel(
            hyper::upgrade::on(&mut request),
            hyper::upgrade::on(response),
            TunnelRecord {
                sessions: config.sessions.clone(),
                session,
                host,
                started: std::time::Instant::now(),
                from_box: AtomicU64::new(0),
                to_box: AtomicU64::new(0),
                opened: false,
            },
            slot,
        );
        *tunnel_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::pin(tunnel));
        return Ok(Response::new(
            Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed(),
        ));
    }

    // Proxy-form: buffered so it can be sent once more with a fresh
    // credential.
    let (parts, body) = request.into_parts();
    let body = http_body_util::Limited::new(body, MAX_REQUEST_BODY)
        .collect()
        .await
        .map_err(|error| {
            if error
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                ProxyError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body_too_large",
                    format!("agentdesktop proxy: request body exceeds {MAX_REQUEST_BODY} bytes"),
                )
            } else {
                ProxyError::new(
                    StatusCode::BAD_REQUEST,
                    "body_invalid",
                    "agentdesktop proxy: could not read the request body",
                )
            }
        })?
        .to_bytes();
    if let Some(sandbox) = log.sandbox.as_mut() {
        sandbox.bytes_in = body.len();
    }
    // The gateway passes request headers on to the origin, a third party:
    // nothing that identifies the session or the device goes with them.
    let mut headers = parts.headers;
    strip_hop_headers(&mut headers);
    let internal: Vec<_> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("x-agentdesktop-"))
        .cloned()
        .collect();
    for name in internal {
        headers.remove(name);
    }
    // The target decides where the request goes; the gateway must not see
    // another name in `Host` than the one it routes by.
    headers.insert(
        HOST,
        HeaderValue::from_str(&host).map_err(|_| bad_target())?,
    );
    let mut retried = false;
    let response = loop {
        let used = credential(state, cache, &session.client_id).await?;
        let mut chained = Request::new(Full::new(body.clone()));
        *chained.method_mut() = parts.method.clone();
        *chained.uri_mut() = parts.uri.clone();
        *chained.headers_mut() = headers.clone();
        chained
            .headers_mut()
            .insert("proxy-authorization", bearer(&used.value)?);
        if let Some(sandbox) = log.sandbox.as_mut() {
            sandbox.decision = Some("gateway");
        }
        let response = send(&outbound.connector, gateway, chained).await?;
        if credential_rejected(response.status(), false, &used, cache, retried)? {
            retried = true;
            continue;
        }
        break response;
    };
    let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if let Some(sandbox) = log.sandbox.as_mut() {
        sandbox.revoked = Some(revoked.clone());
    }
    let mut response = response;
    strip_hop_headers(response.headers_mut());
    let sessions = config.sessions.clone();
    Ok(response.map(|body| {
        RevocableBody {
            inner: body.boxed(),
            sessions,
            session_id: session.id,
            check: Box::pin(tokio::time::sleep(REVOCATION_POLL)),
            revoked,
        }
        .boxed()
    }))
}

/// Copies one direction of a tunnel, counting what was delivered.
async fn pump(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    delivered: &AtomicU64,
) -> std::io::Result<()> {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = from.read(&mut buffer).await?;
        if read == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buffer[..read]).await?;
        delivered.fetch_add(read as u64, Ordering::Relaxed);
    }
}

/// What the `egress tunnel closed` line reports. The line is written when
/// this is dropped, so a tunnel that is cancelled (its listener closes with
/// the launch) is logged like one that ends by itself.
struct TunnelRecord {
    sessions: SessionRegistry,
    session: sessions::SessionRef,
    host: String,
    started: std::time::Instant,
    from_box: AtomicU64,
    to_box: AtomicU64,
    /// Both upgrades completed: there was a tunnel to close.
    opened: bool,
}

impl Drop for TunnelRecord {
    fn drop(&mut self) {
        if !self.opened {
            return;
        }
        // A tunnel that ends because its session ended is `revoked`, whether
        // the tunnel noticed first or its listener did.
        let reason = if self.sessions.live(&self.session.id, now_unix()) {
            "closed"
        } else {
            "revoked"
        };
        tracing::info!(
            session = %self.session.id,
            client_id = %self.session.client_id,
            host = %self.host,
            bytes_from_box = self.from_box.load(Ordering::Relaxed),
            bytes_to_box = self.to_box.load(Ordering::Relaxed),
            duration_ms = self.started.elapsed().as_millis() as u64,
            reason,
            "egress tunnel closed"
        );
    }
}

/// Passes bytes between the box and the gateway until one side closes or the
/// session ends. The gateway credential's expiry does not end it: the
/// credential authenticated the opening, the session is what closes it.
async fn run_egress_tunnel(
    inbound: hyper::upgrade::OnUpgrade,
    outbound: hyper::upgrade::OnUpgrade,
    mut record: TunnelRecord,
    _slot: TunnelSlot,
) {
    let (inbound, outbound) = match tokio::try_join!(inbound, outbound) {
        Ok(streams) => streams,
        Err(error) => {
            tracing::debug!(%error, "egress tunnel upgrade did not complete");
            return;
        }
    };
    record.opened = true;
    let record = record;
    let (box_read, box_write) = tokio::io::split(TokioIo::new(inbound));
    let (gateway_read, gateway_write) = tokio::io::split(TokioIo::new(outbound));
    let relay = async {
        tokio::try_join!(
            pump(box_read, gateway_write, &record.from_box),
            pump(gateway_read, box_write, &record.to_box),
        )
    };
    let ended = async {
        loop {
            tokio::time::sleep(REVOCATION_POLL).await;
            if !record.sessions.live(&record.session.id, now_unix()) {
                return;
            }
        }
    };
    tokio::select! {
        _ = relay => {}
        () = ended => {}
    }
}

/// Whether the peer of a connection accepted at `local` may use a launch
/// listener: its socket belongs to `uid`. Fails closed when the owner cannot
/// be read.
pub(super) fn peer_allowed(peer: SocketAddr, local: SocketAddr, uid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        tcp_peer_uid(&read("/proc/net/tcp"), &read("/proc/net/tcp6"), peer, local) == Some(uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (peer, local, uid);
        false
    }
}
