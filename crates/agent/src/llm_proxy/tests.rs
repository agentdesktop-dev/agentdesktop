use super::peer::{BoxIdentity, PeerLookup, PeerRule, TcpRow, tcp_owner_pid};
use super::routes::ROUTES;
use super::*;
use crate::{enrollment::EnrollmentState, secret_store::SecretStore};
use agentdesktop_core::{
    config::parse_daemon,
    model::{DaemonInfo, DaemonScope, Discovery},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::StreamBody;
use hyper::body::Frame;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::wrappers::ReceiverStream;

// Covers the real socket path, credential replacement/rotation, opaque bytes,
// header forwarding, and delivery before the upstream response is complete.
#[test]
fn bearer_scheme_is_case_insensitive() {
    for value in ["Bearer tok", "bearer tok", "BEARER tok", "tok"] {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        assert_eq!(
            bearer_or_header(&headers, "x-llm-token").as_deref(),
            Some("tok"),
            "{value}"
        );
    }
    let mut headers = HeaderMap::new();
    headers.insert("x-llm-token", HeaderValue::from_static("bearer gho_x"));
    assert_eq!(
        bearer_or_header(&headers, "x-llm-token").as_deref(),
        Some("gho_x")
    );
}

#[tokio::test]
async fn streams_opaque_requests_with_current_credentials() {
    tokio::time::timeout(Duration::from_secs(15), async {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = upstream.local_addr().unwrap();
            let (release_tx, release_rx) = oneshot::channel();
            let release = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
            let upstream_task = tokio::spawn(async move {
                let (socket, _) = upstream.accept().await.unwrap();
                hyper::server::conn::http1::Builder::new().serve_connection(
                    TokioIo::new(socket), service_fn(move |request: Request<Incoming>| {
                        let release = release.clone();
                        async move {
                            assert_eq!(request.uri(), "/gateway/v1/messages?value=%2F");
                            assert_eq!(request.headers()[HOST], address.to_string());
                            assert!(!request.headers().contains_key("x-api-key"));
                            assert!(!request.headers().contains_key("x-hop"));
                            assert!(!request.headers().contains_key(PAIRING_HEADER));
                            assert_eq!(request.headers()["x-llm-token"], "ghu_test");
                            assert_eq!(request.headers()["anthropic-version"], "2023-06-01");
                            let gate = release.lock().await.take();
                            assert_eq!(request.headers()[AUTHORIZATION],
                                if gate.is_some() { "Bearer first" } else { "Bearer second" });
                            assert_eq!(request.into_body().collect().await.unwrap().to_bytes(),
                                Bytes::from_static(b"\xffnot-json\x00"));
                            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                            tokio::spawn(async move {
                                tx.send(Ok(Frame::data(Bytes::from_static(b"data: first\n\n")))).await.unwrap();
                                if let Some(gate) = gate { gate.await.unwrap(); }
                                let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"data: last\n\n")))).await;
                            });
                            Ok::<_, Infallible>(Response::builder()
                                .header("content-type", "text/event-stream")
                                .header("connection", "x-upstream-hop")
                                .header("x-upstream-hop", "remove")
                                .body(StreamBody::new(ReceiverStream::new(rx))).unwrap())
                        }
                    })
                ).await.unwrap();
            });
            let dir = tempfile::tempdir().unwrap();
            let store = SecretStore::new(dir.path()).unwrap();
            let account = URL_SAFE_NO_PAD.encode(Sha256::digest(b"https://issuer.example/\0proxy-test"));
            let save_token = |token: &str| store.set("dev.agentdesktop.gateway-oidc", &account,
                &serde_json::json!({"accessToken": token, "refreshToken": null,
                    "expiresAtUnixSeconds": 4_000_000_000u64,
                    "tokenEndpoint": "https://issuer.example/token"}).to_string()).unwrap();
            save_token("first");
            store.set("dev.agentdesktop.github-oauth", "github-test", &serde_json::json!({
                "accessToken": "ghu_test", "expiresAt": 4_000_000_000u64,
                "refreshToken": null, "refreshExpiresAt": 0,
            }).to_string()).unwrap();
            let config = parse_daemon(&format!("llmGateway:\n  url: http://{address}/gateway\n  githubOAuth:\n    clientId: github-test\n  authentication:\n    type: oidc\n    issuer: https://issuer.example/\n    clientId: proxy-test\n")).unwrap();
            let (_, discovery) = watch::channel(Arc::new(Discovery { agents: vec![], model_runtimes: vec![] }));
            let state = AppState {
                controller_status: None,
                config,
                daemon_info: DaemonInfo { version: "test".into(), scope: DaemonScope::User,
                    config_path: String::new(), state_directory: String::new(),
                    inventory_interval: Duration::from_secs(60), controller: None, llm_proxy: None,
                    usage_receiver: None, containment: None },
                discovery, enrollment: EnrollmentState::new(false), state_dir: dir.path().to_owned(),
                oidc_callback_listen: None, telemetry: None, logout: None, usage: None,
                programs: None,
                violation_ledger: None,
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_address = listener.local_addr().unwrap();
            let proxy = tokio::spawn(serve(listener, state, default_config()));
            let client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
            let mut release_tx = Some(release_tx);
            for _ in 0..2 {
                let request = Request::builder().method(Method::POST)
                    .uri(format!("http://{proxy_address}/v1/messages?value=%2F"))
                    .header(AUTHORIZATION, "Bearer must-not-forward")
                    .header("x-api-key", "must-not-forward")
                    .header("x-llm-token", "must-not-forward")
                    .header(PAIRING_HEADER, PAIRING)
                    .header(CONNECTION, "x-hop").header("x-hop", "remove")
                    .header("anthropic-version", "2023-06-01")
                    .body(Full::new(Bytes::from_static(b"\xffnot-json\x00"))).unwrap();
                let response = client.request(request).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()["content-type"], "text/event-stream");
                assert!(!response.headers().contains_key("x-upstream-hop"));
                let mut body = response.into_body();
                let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
                if let Some(release) = release_tx.take() {
                    assert_eq!(first, "data: first\n\n");
                    release.send(()).unwrap();
                }
                let rest = body.collect().await.unwrap().to_bytes();
                assert_eq!([first.as_ref(), rest.as_ref()].concat(), b"data: first\n\ndata: last\n\n");
                save_token("second");
            }
            proxy.abort();
            let _ = proxy.await;
            drop(client);
            upstream_task.abort();
        }).await.unwrap();
}

// source: request. The client's own credential is what reaches the gateway
// in x-llm-token, and the daemon contributes only the gateway identity.
// This is the VS Code Copilot shape: Copilot has already exchanged its
// GitHub session for a provider token and sends it in Authorization.
#[tokio::test]
async fn forwards_the_client_credential_when_source_is_request() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        // The Bearer prefix is stripped here and re-added by the
                        // gateway, so the token travels bare.
                        assert_eq!(request.headers()["x-llm-token"], "tid=from-client");
                        assert_eq!(request.headers()[AUTHORIZATION], "Bearer identity");
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }),
                )
                .await
                .unwrap();
        });
        let (dir, state) = request_source_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_address}/chat/completions"))
            .header(PAIRING_HEADER, PAIRING)
            .header(AUTHORIZATION, "Bearer tid=from-client")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn codex_subscription_separates_credentials_and_preserves_responses_request() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        assert_eq!(request.uri(), "/backend-api/codex/responses?test=1");
                        assert_eq!(request.headers()[AUTHORIZATION], "Bearer identity");
                        assert_eq!(
                            request.headers()["x-llm-token"],
                            "chatgpt-subscription-token"
                        );
                        assert_eq!(request.headers()["chatgpt-account-id"], "test-account");
                        assert!(!request.headers().contains_key(PAIRING_HEADER));
                        assert_eq!(
                            request.into_body().collect().await.unwrap().to_bytes(),
                            "{\"model\":\"gpt-5.4\"}"
                        );
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header(CONTENT_TYPE, "text/event-stream")
                                .body(Full::new(Bytes::from_static(
                                    b"data: subscription-response\n\n",
                                )))
                                .unwrap(),
                        )
                    }),
                )
                .await
                .unwrap();
        });
        let (dir, mut state) = request_source_state(address).await;
        let gateway = state.config.llm_gateway.as_mut().unwrap();
        gateway.github_oauth = None;
        gateway.proxy_url = Some(
            format!("http://{address}/backend-api/codex")
                .parse()
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        for (pairing, credential, expected) in [
            (
                "wrong-pairing",
                Some("chatgpt-subscription-token"),
                StatusCode::FORBIDDEN,
            ),
            (PAIRING, None, StatusCode::UNAUTHORIZED),
            (PAIRING, Some(PAIRING), StatusCode::UNAUTHORIZED),
            (PAIRING, Some("chatgpt-subscription-token"), StatusCode::OK),
        ] {
            let mut request = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_address}/codex/responses?test=1"))
                .header(PAIRING_HEADER, pairing)
                .header("chatgpt-account-id", "test-account");
            if let Some(credential) = credential {
                request = request.header(AUTHORIZATION, format!("Bearer {credential}"));
            }
            let response = client
                .request(
                    request
                        .body(Full::new(Bytes::from_static(b"{\"model\":\"gpt-5.4\"}")))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            if expected == StatusCode::OK {
                assert_eq!(response.headers()[CONTENT_TYPE], "text/event-stream");
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    "data: subscription-response\n\n"
                );
            }
        }
        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// Without a client credential the gateway would swap in an empty
// Authorization and the provider would fail in a way that looks like a
// gateway fault, so the proxy refuses instead of forwarding.
#[tokio::test]
async fn rejects_a_request_with_no_client_credential() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let (dir, state) = request_source_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_address}/chat/completions"))
            .header(PAIRING_HEADER, PAIRING)
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        // The default route is paired too: without the header it is refused
        // before any credential work.
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_address}/chat/completions"))
            .header(AUTHORIZATION, "Bearer tid=from-client")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(request).await.unwrap()).await,
            (StatusCode::FORBIDDEN, "pairing_invalid".to_owned())
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

const PAIRING: &str = "pairing-secret-value-0123456789abcdef";

fn default_config() -> ProxyConfig {
    ProxyConfig {
        default_client_id: "vscode".into(),
        pairing: Arc::from(PAIRING),
        sessions: SessionRegistry::default(),
        git: None,
        egress_upstream: None,
        box_aliases: Arc::from(Vec::new()),
        bound: None,
        egress: None,
        ssh_legs: None,
    }
}

async fn error_code(response: Response<Incoming>) -> (StatusCode, String) {
    let status = response.status();
    assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    (status, json["error"]["code"].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn refuses_non_loopback_hosts_and_options_with_json_errors() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (dir, state) = request_source_state(upstream.local_addr().unwrap()).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let rebound = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/copilot-cli/v1/chat/completions"
            ))
            .header(HOST, "attacker.example")
            .header(PAIRING_HEADER, "pairing-secret-value-0123456789abcdef")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(rebound).await.unwrap()).await,
            (StatusCode::FORBIDDEN, "host_not_allowed".to_owned())
        );
        let options = Request::builder()
            .method(Method::OPTIONS)
            .uri(format!(
                "http://{proxy_address}/copilot-cli/v1/chat/completions"
            ))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            error_code(client.request(options).await.unwrap()).await,
            (
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed".to_owned()
            )
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

// A prefixed route needs the pairing value, strips its prefix, sends only the
// gateway identity (no client credential leaks through), and is refused with a
// JSON error without the pairing.
#[tokio::test]
async fn prefixed_gateway_route_requires_pairing_and_strips_the_prefix() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        assert_eq!(request.uri(), "/v1/chat/completions?stream=true");
                        assert_eq!(request.headers()[AUTHORIZATION], "Bearer identity");
                        assert!(!request.headers().contains_key("x-llm-token"));
                        assert!(!request.headers().contains_key(PAIRING_HEADER));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }),
                )
                .await
                .unwrap();
        });
        let (dir, state) = request_source_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state.clone(), default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let unpaired = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/copilot-cli/v1/chat/completions"
            ))
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(unpaired).await.unwrap()).await,
            (StatusCode::FORBIDDEN, "pairing_invalid".to_owned())
        );
        // The pairing is only accepted in its own header, never as the bearer.
        let as_bearer = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/copilot-cli/v1/chat/completions"
            ))
            .header(AUTHORIZATION, format!("Bearer {PAIRING}"))
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(as_bearer).await.unwrap()).await,
            (StatusCode::FORBIDDEN, "pairing_invalid".to_owned())
        );
        let wrong = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/copilot-cli/v1/chat/completions"
            ))
            .header(PAIRING_HEADER, "pairing-secret-value-0123456789abcdeX")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(wrong).await.unwrap()).await,
            (StatusCode::FORBIDDEN, "pairing_invalid".to_owned())
        );
        let paired = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/copilot-cli/v1/chat/completions?stream=true"
            ))
            .header(PAIRING_HEADER, PAIRING)
            .header(AUTHORIZATION, "Bearer a-real-key-by-mistake")
            .header("x-llm-token", "must-not-forward")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = client.request(paired).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        proxy.abort();
        let _ = proxy.await;
        // A '..' segment cannot escape the upstream base the route pins.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_address}/copilot-cli/../admin"))
            .header(PAIRING_HEADER, PAIRING)
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(request).await.unwrap()).await,
            (StatusCode::BAD_REQUEST, "path_invalid".to_owned())
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// The pass-through route moves the client's token to x-llm-token, keeps the
// gateway identity in Authorization, forwards to proxyUrl, and refuses a
// request without a client token. The pairing must come in its own header
// here, because Authorization carries the client token.
#[tokio::test]
async fn passthrough_route_moves_the_client_token_and_uses_proxy_url() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        assert_eq!(request.uri(), "/copilot-proxy/chat/completions");
                        assert_eq!(request.headers()["x-llm-token"], "tid=from-client");
                        assert_eq!(request.headers()[AUTHORIZATION], "Bearer identity");
                        assert!(!request.headers().contains_key(PAIRING_HEADER));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }),
                )
                .await
                .unwrap();
        });
        let (dir, mut state) = request_source_state(address).await;
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        // Without proxyUrl the pass-through route is unavailable rather than
        // sending x-llm-token to the plain LLM route.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state.clone(), default_config()));
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/vscode-copilot-passthrough/chat/completions"
            ))
            .header(PAIRING_HEADER, PAIRING)
            .header(AUTHORIZATION, "Bearer tid=from-client")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(request).await.unwrap()).await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "agentdesktop_unavailable".to_owned()
            )
        );
        proxy.abort();
        let _ = proxy.await;
        state.config.llm_gateway.as_mut().unwrap().proxy_url =
            Some(format!("http://{address}/copilot-proxy").parse().unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let no_token = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/vscode-copilot-passthrough/chat/completions"
            ))
            .header(PAIRING_HEADER, "pairing-secret-value-0123456789abcdef")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(no_token).await.unwrap()).await,
            (
                StatusCode::UNAUTHORIZED,
                "client_credential_missing".to_owned()
            )
        );
        // The pairing in Authorization is not a client token: refused, never forwarded.
        let pairing_as_token = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/vscode-copilot-passthrough/chat/completions"
            ))
            .header(PAIRING_HEADER, PAIRING)
            .header(AUTHORIZATION, format!("Bearer {PAIRING}"))
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(pairing_as_token).await.unwrap()).await,
            (
                StatusCode::UNAUTHORIZED,
                "client_credential_missing".to_owned()
            )
        );
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/vscode-copilot-passthrough/chat/completions"
            ))
            .header(PAIRING_HEADER, "pairing-secret-value-0123456789abcdef")
            .header(AUTHORIZATION, "Bearer tid=from-client")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[test]
fn route_matching_prefers_the_longer_prefix_and_strips_it() {
    let (route, rest) = match_route("/vscode-copilot-passthrough/chat/completions").unwrap();
    assert_eq!(route.identity, RouteIdentity::Fixed("vscode-copilot"));
    assert_eq!(route.credential, RouteCredential::Passthrough);
    assert_eq!(rest, "/chat/completions");
    let (route, rest) = match_route("/vscode-copilot/v1/chat/completions").unwrap();
    assert_eq!(route.credential, RouteCredential::Gateway);
    assert_eq!(rest, "/v1/chat/completions");
    assert_eq!(match_route("/copilot-cli").unwrap().1, "/");
    assert!(match_route("/copilot-client/v1").is_none());
    assert!(match_route("/v1/chat/completions").is_none());
    let (route, rest) = match_route("/sandbox/v1/messages").unwrap();
    assert_eq!(route.identity, RouteIdentity::Session);
    assert_eq!(rest, "/v1/messages");
    assert_eq!(match_route("/sandbox").unwrap().1, "/");
    assert!(match_route("/sandboxx/v1/messages").is_none());
    assert!(match_route("/sandbox-x/v1/messages").is_none());
}

#[test]
fn host_check_accepts_loopback_forms_only() {
    let mut headers = HeaderMap::new();
    let accepted = [
        "127.0.0.1:18095",
        "localhost:18095",
        "[::1]:18095",
        "localhost",
        "127.0.0.1",
        "127.0.0.2:1",
        "Localhost:18095",
        "LOCALHOST",
        "localhost.:18095",
        "[::1]",
        "::1",
    ];
    for ok in accepted {
        headers.insert(HOST, HeaderValue::from_static(ok));
        assert!(host_is_loopback(&headers), "{ok}");
    }
    let refused = [
        "attacker.example",
        "127.0.0.1.attacker.example:18095",
        "10.0.0.5:18095",
        "",
        "[::1",
        "[fe80::1]:18095",
        "localhost.attacker.example",
        "127.0.0.1:18095:1",
    ];
    for bad in refused {
        headers.insert(HOST, HeaderValue::from_static(bad));
        assert!(!host_is_loopback(&headers), "{bad}");
    }
    headers.remove(HOST);
    assert!(!host_is_loopback(&headers));
}

#[test]
fn pairing_is_created_once_and_reused() {
    let dir = tempfile::tempdir().unwrap();
    let first = load_or_create_pairing(dir.path()).unwrap();
    let second = load_or_create_pairing(dir.path()).unwrap();
    assert_eq!(first, second);
    assert!(first.len() >= 43);
    let metadata = std::fs::metadata(dir.path().join(PAIRING_FILE)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }
    let _ = metadata;
}

#[test]
fn pairing_file_is_regenerated_only_when_unusable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(PAIRING_FILE);
    // Too short: replaced.
    std::fs::write(&path, b"short").unwrap();
    let regenerated = load_or_create_pairing(dir.path()).unwrap();
    assert!(regenerated.len() >= 43);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), *regenerated);
    // Not text: replaced.
    std::fs::write(&path, [0xff, 0xfe, 0x00, 0x01]).unwrap();
    let again = load_or_create_pairing(dir.path()).unwrap();
    assert_ne!(again, regenerated);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), *again);
    // Any other read error is an error, and the value on disk is untouched.
    let other = tempfile::tempdir().unwrap();
    std::fs::create_dir(other.path().join(PAIRING_FILE)).unwrap();
    let error = load_or_create_pairing(other.path()).unwrap_err();
    assert!(format!("{error:#}").contains("read "), "{error:#}");
    assert!(other.path().join(PAIRING_FILE).is_dir());
    // An existing value that cannot be read (permissions) is kept as is.
    #[cfg(unix)]
    if !nix_is_root() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let error = load_or_create_pairing(dir.path()).unwrap_err();
        assert!(format!("{error:#}").contains("read "), "{error:#}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(*load_or_create_pairing(dir.path()).unwrap(), *again);
    }
    // A state directory that cannot be created is an error, not a pairing.
    let blocked = tempfile::tempdir().unwrap();
    let file = blocked.path().join("state");
    std::fs::write(&file, b"x").unwrap();
    assert!(load_or_create_pairing(&file.join("nested")).is_err());
}

#[cfg(unix)]
fn nix_is_root() -> bool {
    std::fs::metadata("/proc/self")
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.uid() == 0
        })
        .unwrap_or(false)
}

#[test]
fn route_table_maps_each_prefix_to_its_identity_mode_and_upstream() {
    let expected = [
        (
            "/codex/responses",
            RouteIdentity::Fixed("codex"),
            RouteCredential::Passthrough,
            Upstream::ProxyUrl,
        ),
        (
            "/copilot-cli/v1/x",
            RouteIdentity::Fixed("copilot-cli"),
            RouteCredential::Gateway,
            Upstream::Url,
        ),
        (
            "/vscode-copilot/v1/x",
            RouteIdentity::Fixed("vscode-copilot"),
            RouteCredential::Gateway,
            Upstream::Url,
        ),
        (
            "/vscode-copilot-passthrough/chat/completions",
            RouteIdentity::Fixed("vscode-copilot"),
            RouteCredential::Passthrough,
            Upstream::ProxyUrl,
        ),
        (
            "/vscode-copilot-capi/PAIRING/responses",
            RouteIdentity::Fixed("vscode-copilot"),
            RouteCredential::Passthrough,
            Upstream::ProxyUrl,
        ),
        (
            "/sandbox/v1/messages",
            RouteIdentity::Session,
            RouteCredential::Gateway,
            Upstream::Url,
        ),
    ];
    for (path, identity, credential, upstream) in expected {
        let (route, _) = match_route(path).unwrap_or_else(|| panic!("{path}"));
        assert_eq!(route.identity, identity, "{path}");
        assert_eq!(route.credential, credential, "{path}");
        assert_eq!(route.upstream, upstream, "{path}");
    }
    let (sandbox, _) = match_route("/sandbox/v1/messages").unwrap();
    assert!(!sandbox.pairing_in_path);
    assert!(!sandbox.tunnels_upgrades);
    assert!(!sandbox.credential_less_ping);
    assert_eq!(ROUTES.len(), 6);
    assert_eq!(CAPI_ROUTE, "/vscode-copilot-capi");
}

#[test]
fn path_guard_catches_encoded_traversal_and_near_miss_routes() {
    for escaping in [
        "/copilot-cli/../admin",
        "/copilot-cli/%2e%2e/admin",
        "/copilot-cli/%2E%2E/admin",
        "/copilot-cli/%2e%2e%2fadmin",
        "/copilot-cli/..%5cadmin",
        "/copilot-cli/%zz",
        "/copilot-cli/%+f",
        "/copilot-cli/%2",
    ] {
        assert!(path_escapes_base(escaping), "{escaping}");
    }
    for fine in [
        "/copilot-cli/v1/chat/completions",
        "/v1/messages",
        "/copilot-cli/a.b/c%20d",
        "/copilot-cli/caf%e9",
        "/copilot-cli/%2e%2ex",
    ] {
        assert!(!path_escapes_base(fine), "{fine}");
    }
    for near in [
        "/copilot-cli2/v1",
        "/Copilot-cli/v1",
        "//copilot-cli/v1",
        "/vscode-copilotx/v1",
    ] {
        assert!(
            match_route(near).is_none() && resembles_route(near),
            "{near}"
        );
    }
    for other in ["/v1/chat/completions", "/chat/completions", "/models"] {
        assert!(!resembles_route(other), "{other}");
    }
}

// The pairing is checked before any configuration is read: an unpaired
// caller gets 403 even when the applied configuration is unreadable, and a
// paired caller gets a generic message without file detail.
#[tokio::test]
async fn pairing_is_checked_before_configuration_is_read() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("remote-config.yaml"),
            "llmGateway: [not: an: object",
        )
        .unwrap();
        let config = parse_daemon(
            "controller:\n  address: https://127.0.0.1:1\n  caCertificatePath: ca.pem\n",
        )
        .unwrap();
        let (_, discovery) = watch::channel(Arc::new(Discovery {
            agents: vec![],
            model_runtimes: vec![],
        }));
        let state = AppState {
            controller_status: None,
            config,
            daemon_info: DaemonInfo {
                version: "test".into(),
                scope: DaemonScope::User,
                config_path: String::new(),
                state_directory: String::new(),
                inventory_interval: Duration::from_secs(60),
                controller: None,
                llm_proxy: None,
                usage_receiver: None,
                containment: None,
            },
            discovery,
            enrollment: EnrollmentState::new(true),
            state_dir: dir.path().to_owned(),
            oidc_callback_listen: None,
            telemetry: None,
            logout: None,
            usage: None,
            programs: None,
            violation_ledger: None,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let unpaired = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/copilot-cli/v1/chat/completions"
            ))
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(unpaired).await.unwrap()).await,
            (StatusCode::FORBIDDEN, "pairing_invalid".to_owned())
        );
        // The path checks are pure string checks and run before the
        // configuration is read: a paired caller with a bad path gets the
        // path error, not the configuration error.
        for (bad_path, code) in [
            ("/copilot-cli/../admin", "path_invalid"),
            ("/Copilot-cli/v1/chat/completions", "route_unknown"),
        ] {
            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_address}{bad_path}"))
                .header(PAIRING_HEADER, PAIRING)
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap();
            let (_, got) = error_code(client.request(request).await.unwrap()).await;
            assert_eq!(got, code, "{bad_path}");
        }
        let paired = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/copilot-cli/v1/chat/completions"
            ))
            .header(PAIRING_HEADER, PAIRING)
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = client.request(paired).await.unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let message = json["error"]["message"].as_str().unwrap();
        assert!(
            !message.contains("remote-config") && !message.contains(dir.path().to_str().unwrap()),
            "{message}"
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

// The retry applies only to a credential served from the cache. OIDC
// credentials are never cached, so a 401 from the gateway is returned as is
// after a single attempt, with the buffered body delivered once. The cached
// path is covered by `cached_credential_is_used_and_dropped_on_401` below.
#[tokio::test]
async fn uncached_credentials_are_not_retried_on_401() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = attempts.clone();
        let upstream_task = tokio::spawn(async move {
            loop {
                let (socket, _) = upstream.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |request: Request<Incoming>| {
                                let seen = seen.clone();
                                async move {
                                    let n = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    assert_eq!(request.headers()[AUTHORIZATION], "Bearer identity");
                                    let body =
                                        request.into_body().collect().await.unwrap().to_bytes();
                                    assert_eq!(body, "{\"n\":1}");
                                    // One attempt per client request: the first
                                    // is answered 401, the second 200.
                                    let status = if n == 1 {
                                        StatusCode::OK
                                    } else {
                                        StatusCode::UNAUTHORIZED
                                    };
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .body(Full::new(Bytes::from_static(b"upstream")))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        let (dir, state) = request_source_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = || {
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_address}/chat/completions"))
                .header(PAIRING_HEADER, PAIRING)
                .header(AUTHORIZATION, "Bearer tid=from-client")
                .body(Full::new(Bytes::from_static(b"{\"n\":1}")))
                .unwrap()
        };
        let response = client.request(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        let response = client.request(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// A pre-seeded cache stands in for a controller: the proxy sends the cached
// credential; when the gateway accepts it the entry stays; when the gateway
// rejects it the entry is dropped and the request is retried, which here
// needs a controller that does not exist, so the client gets
// `agentdesktop_credential` and the gateway saw the body exactly once.
#[tokio::test]
async fn cached_credential_is_used_and_dropped_on_401() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        type Seen = Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;
        let seen: Seen = Arc::default();
        let record = seen.clone();
        let upstream_task = tokio::spawn(async move {
            loop {
                let (socket, _) = upstream.accept().await.unwrap();
                let record = record.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |request: Request<Incoming>| {
                                let record = record.clone();
                                async move {
                                    let authorization = request
                                        .headers()
                                        .get(AUTHORIZATION)
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("")
                                        .to_owned();
                                    let body = request
                                        .into_body()
                                        .collect()
                                        .await
                                        .unwrap()
                                        .to_bytes()
                                        .to_vec();
                                    let status = if authorization == "Bearer good" {
                                        StatusCode::OK
                                    } else {
                                        StatusCode::UNAUTHORIZED
                                    };
                                    record.lock().unwrap().push((authorization, body));
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .body(Full::new(Bytes::from_static(b"{}")))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        let (dir, state) = controller_jwt_state(address, false).await;
        let cache = Arc::new(CredentialCache::default());
        let key = format!("copilot-cli\u{0}http://{address}/\u{0}agentgateway");
        let issued = |value: &str| agentdesktop_core::model::LlmGatewayCredential {
            credential: value.to_owned(),
            expires_at_unix_seconds: now_unix() + 600,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve_with_cache(
            listener,
            state,
            default_config(),
            cache.clone(),
        ));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = |body: &'static [u8]| {
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{proxy_address}/copilot-cli/v1/chat/completions"
                ))
                .header(PAIRING_HEADER, PAIRING)
                .body(Full::new(Bytes::from_static(body)))
                .unwrap()
        };
        // Accepted: served from the cache, entry kept.
        cache.insert(&key, "device-test", &issued("good"));
        let response = client.request(request(b"{\"n\":1}")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(cache.get(&key, "device-test").as_deref(), Some("good"));
        // Rejected: entry dropped, one retry that needs a controller.
        cache.insert(&key, "device-test", &issued("stale"));
        let (status, code) = error_code(client.request(request(b"{\"n\":2}")).await.unwrap()).await;
        assert_eq!(code, "agentdesktop_credential", "{status}");
        assert_eq!(cache.get(&key, "device-test"), None);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                ("Bearer good".to_owned(), b"{\"n\":1}".to_vec()),
                ("Bearer stale".to_owned(), b"{\"n\":2}".to_vec()),
            ],
            "each body reaches the gateway exactly once per attempt"
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// With a client token forwarded (prefix-less route, githubOAuth source
// request) a 401 is returned as is: no retry, and the cached gateway
// credential is kept.
#[tokio::test]
async fn client_token_401_is_not_retried_and_keeps_the_cached_credential() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = attempts.clone();
        let upstream_task = tokio::spawn(async move {
            loop {
                let (socket, _) = upstream.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |request: Request<Incoming>| {
                                let seen = seen.clone();
                                async move {
                                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    assert_eq!(request.headers()[AUTHORIZATION], "Bearer cached");
                                    assert_eq!(request.headers()["x-llm-token"], "tid=bad");
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::UNAUTHORIZED)
                                            .body(Full::new(Bytes::from_static(b"{}")))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        let (dir, state) = controller_jwt_state(address, true).await;
        let cache = Arc::new(CredentialCache::default());
        let key = format!("vscode\u{0}http://{address}/\u{0}agentgateway");
        cache.insert(
            &key,
            "device-test",
            &agentdesktop_core::model::LlmGatewayCredential {
                credential: "cached".to_owned(),
                expires_at_unix_seconds: now_unix() + 600,
            },
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve_with_cache(
            listener,
            state,
            default_config(),
            cache.clone(),
        ));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_address}/chat/completions"))
            .header(PAIRING_HEADER, PAIRING)
            .header(AUTHORIZATION, "Bearer tid=bad")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(cache.get(&key, "device-test").as_deref(), Some("cached"));
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// Controller-JWT state with an identity.json but no controller configured:
// the device id is readable for the cache key, a fetch fails at once
// ("requires a controller"), so no timeout is involved.
async fn controller_jwt_state(
    address: std::net::SocketAddr,
    client_token: bool,
) -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("identity.json"),
        serde_json::json!({
            "deviceId": "device-test",
            "clientCertificatePem": "",
            "clientCertificateExpiresAtUnixSeconds": 4_000_000_000u64,
            "oauthTokenEndpoint": "https://controller.example/token",
            "oauthClientId": "device",
        })
        .to_string(),
    )
    .unwrap();
    let github = if client_token {
        "  githubOAuth:\n    source: request\n"
    } else {
        ""
    };
    let config = parse_daemon(&format!(
            "llmGateway:\n  url: http://{address}\n{github}  authentication:\n    type: controllerJwt\n    audience: agentgateway\n    allowedClientIds: [copilot-cli, vscode]\n"
        )).unwrap();
    let (_, discovery) = watch::channel(Arc::new(Discovery {
        agents: vec![],
        model_runtimes: vec![],
    }));
    let state = AppState {
        controller_status: None,
        config,
        daemon_info: DaemonInfo {
            version: "test".into(),
            scope: DaemonScope::User,
            config_path: String::new(),
            state_directory: String::new(),
            inventory_interval: Duration::from_secs(60),
            controller: None,
            llm_proxy: None,
            usage_receiver: None,
            containment: None,
        },
        discovery,
        enrollment: EnrollmentState::new(false),
        state_dir: dir.path().to_owned(),
        oidc_callback_listen: None,
        telemetry: None,
        logout: None,
        usage: None,
        programs: None,
        violation_ledger: None,
    };
    (dir, state)
}

#[tokio::test]
async fn refuses_a_body_over_the_cap_with_a_json_error() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (dir, state) = request_source_state(upstream.local_addr().unwrap()).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_address}/chat/completions"))
            .header(PAIRING_HEADER, PAIRING)
            .header(AUTHORIZATION, "Bearer tid=from-client")
            .body(Full::new(Bytes::from(vec![b'x'; MAX_REQUEST_BODY + 1])))
            .unwrap();
        assert_eq!(
            error_code(client.request(request).await.unwrap()).await,
            (StatusCode::PAYLOAD_TOO_LARGE, "body_too_large".to_owned())
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

async fn request_source_state(address: std::net::SocketAddr) -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let store = SecretStore::new(dir.path()).unwrap();
    let account = URL_SAFE_NO_PAD.encode(Sha256::digest(b"https://issuer.example/\0proxy-test"));
    store
        .set(
            "dev.agentdesktop.gateway-oidc",
            &account,
            &serde_json::json!({"accessToken": "identity", "refreshToken": null,
                "expiresAtUnixSeconds": 4_000_000_000u64,
                "tokenEndpoint": "https://issuer.example/token"})
            .to_string(),
        )
        .unwrap();
    let config = parse_daemon(&format!(
            "llmGateway:\n  url: http://{address}\n  githubOAuth:\n    source: request\n  authentication:\n    type: oidc\n    issuer: https://issuer.example/\n    clientId: proxy-test\n"
        )).unwrap();
    let (_, discovery) = watch::channel(Arc::new(Discovery {
        agents: vec![],
        model_runtimes: vec![],
    }));
    let state = AppState {
        controller_status: None,
        config,
        daemon_info: DaemonInfo {
            version: "test".into(),
            scope: DaemonScope::User,
            config_path: String::new(),
            state_directory: String::new(),
            inventory_interval: Duration::from_secs(60),
            controller: None,
            llm_proxy: None,
            usage_receiver: None,
            containment: None,
        },
        discovery,
        enrollment: EnrollmentState::new(false),
        state_dir: dir.path().to_owned(),
        oidc_callback_listen: None,
        telemetry: None,
        logout: None,
        usage: None,
        programs: None,
        violation_ledger: None,
    };
    (dir, state)
}

// --- vscode-copilot-capi: path pairing, /_ping and the WebSocket tunnel.

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// `request_source_state` (OIDC identity "identity", `githubOAuth: source:
/// request`) with `llmGateway.proxyUrl` pointed at `upstream`, matching
/// the CAPI route's Passthrough/ProxyUrl shape used by most tests below.
async fn capi_state(upstream: std::net::SocketAddr) -> (tempfile::TempDir, AppState) {
    let (dir, mut state) = request_source_state(upstream).await;
    state.config.llm_gateway.as_mut().unwrap().proxy_url =
        Some(format!("http://{upstream}").parse().unwrap());
    (dir, state)
}

/// Controller-JWT state (cacheable credential, unlike OIDC) with
/// `llmGateway.proxyUrl` pointed at `upstream`, for the credential-expiry
/// tunnel test, which needs a credential it can seed into the cache with a
/// controlled deadline.
async fn capi_controller_jwt_state(
    upstream: std::net::SocketAddr,
) -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("identity.json"),
        serde_json::json!({
            "deviceId": "device-test",
            "clientCertificatePem": "",
            "clientCertificateExpiresAtUnixSeconds": 4_000_000_000u64,
            "oauthTokenEndpoint": "https://controller.example/token",
            "oauthClientId": "device",
        })
        .to_string(),
    )
    .unwrap();
    let config = parse_daemon(&format!(
            "llmGateway:\n  url: http://{upstream}\n  proxyUrl: http://{upstream}\n  authentication:\n    type: controllerJwt\n    audience: agentgateway\n    allowedClientIds: [vscode-copilot]\n"
        ))
        .unwrap();
    let (_, discovery) = watch::channel(Arc::new(Discovery {
        agents: vec![],
        model_runtimes: vec![],
    }));
    let state = AppState {
        controller_status: None,
        config,
        daemon_info: DaemonInfo {
            version: "test".into(),
            scope: DaemonScope::User,
            config_path: String::new(),
            state_directory: String::new(),
            inventory_interval: Duration::from_secs(60),
            controller: None,
            llm_proxy: None,
            usage_receiver: None,
            containment: None,
        },
        discovery,
        enrollment: EnrollmentState::new(false),
        state_dir: dir.path().to_owned(),
        oidc_callback_listen: None,
        telemetry: None,
        logout: None,
        usage: None,
        programs: None,
        violation_ledger: None,
    };
    (dir, state)
}

/// Whether no connection reached `listener` within a short window: proof
/// that a refused request was never forwarded upstream.
async fn no_connection_arrives(listener: &TcpListener) -> bool {
    tokio::time::timeout(Duration::from_millis(200), listener.accept())
        .await
        .is_err()
}

/// Reads a raw HTTP/1.1 request head (request line + headers, byte at a
/// time up to the blank line) from a hand-rolled test upstream: good
/// enough for a WebSocket upgrade request, which has no body. Header
/// names are folded to lowercase for case-insensitive lookup.
async fn read_http_head(
    stream: &mut TcpStream,
) -> (String, String, std::collections::HashMap<String, String>) {
    let mut buffer = Vec::new();
    let mut byte = [0u8; 1];
    while !buffer.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        buffer.push(byte[0]);
    }
    let text = String::from_utf8(buffer).unwrap();
    let mut lines = text.split("\r\n");
    let mut parts = lines.next().unwrap().split_whitespace();
    let method = parts.next().unwrap().to_owned();
    let path = parts.next().unwrap().to_owned();
    let mut headers = std::collections::HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    (method, path, headers)
}

/// RFC 6455's fixed GUID: concatenated with the client's
/// `Sec-WebSocket-Key` and SHA-1'd (then base64'd) to produce
/// `Sec-WebSocket-Accept`.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn ws_accept(key: &str) -> String {
    use base64::engine::general_purpose::STANDARD;
    use sha1::{Digest, Sha1};
    STANDARD.encode(Sha1::digest(format!("{key}{WS_GUID}").as_bytes()))
}

/// Encodes a single, unfragmented text frame (opcode `0x1`). Client
/// frames must be masked (`mask: true`, a fixed key: the test payloads
/// are not attacker-controlled), server frames must not be.
fn ws_frame(payload: &[u8], mask: bool) -> Vec<u8> {
    let mut frame = vec![0x81u8];
    let mask_bit = if mask { 0x80 } else { 0x00 };
    let len = payload.len();
    if len < 126 {
        frame.push(mask_bit | len as u8);
    } else {
        frame.push(mask_bit | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    }
    if mask {
        let key = [0x11u8, 0x22, 0x33, 0x44];
        frame.extend_from_slice(&key);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    } else {
        frame.extend_from_slice(payload);
    }
    frame
}

/// Reads exactly one, unfragmented, non-huge frame and returns its opcode
/// and unmasked payload.
async fn ws_read_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await.unwrap();
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let mut len = (header[1] & 0x7f) as usize;
    if len == 126 {
        let mut extended = [0u8; 2];
        stream.read_exact(&mut extended).await.unwrap();
        len = u16::from_be_bytes(extended) as usize;
    }
    let mask_key = if masked {
        let mut key = [0u8; 4];
        stream.read_exact(&mut key).await.unwrap();
        Some(key)
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await.unwrap();
    if let Some(key) = mask_key {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= key[index % 4];
        }
    }
    (opcode, payload)
}

/// A fixed, valid `Sec-WebSocket-Key` (the RFC 6455 example key): its
/// `Sec-WebSocket-Accept` is computed by `ws_accept`, never hand-checked
/// against a literal.
const SEC_WEBSOCKET_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

fn upgrade_request(uri: String) -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(CONNECTION, "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", SEC_WEBSOCKET_KEY)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

#[tokio::test]
async fn capi_route_accepts_and_strips_path_pairing_never_forwarding_it() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        // The pairing segment must never reach the upstream path.
                        assert_eq!(request.uri(), "/chat/completions");
                        assert!(!request.headers().contains_key(PAIRING_HEADER));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }),
                )
                .await
                .unwrap();
        });
        let (dir, state) = capi_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{CAPI_ROUTE}/{PAIRING}/chat/completions"
            ))
            .header(AUTHORIZATION, "Bearer tid=from-client")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "path pairing must be accepted on {CAPI_ROUTE}"
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capi_route_rejects_missing_empty_or_wrong_pairing_segment_even_with_a_valid_header() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        // Dropped rather than accepted from: today none of these four
        // paths are rejected before forwarding (path-pairing extraction
        // does not exist yet), so leaving the listener up would have
        // every case hang until the gateway timeout instead of failing
        // fast with a clean (if wrong) status.
        drop(upstream);
        let (dir, state) = capi_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        for path in [
            CAPI_ROUTE.to_owned(),                                  // no segment at all
            format!("{CAPI_ROUTE}/"),                               // no segment at all
            format!("{CAPI_ROUTE}//chat/completions"),              // empty segment
            format!("{CAPI_ROUTE}/wrong-pairing/chat/completions"), // wrong segment
        ] {
            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_address}{path}"))
                // A valid header must not substitute for the path segment
                // on this route: the header is ignored here.
                .header(PAIRING_HEADER, PAIRING)
                .header(AUTHORIZATION, "Bearer tid=from-client")
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap();
            assert_eq!(
                error_code(client.request(request).await.unwrap()).await,
                (StatusCode::FORBIDDEN, "pairing_invalid".to_owned()),
                "{path}"
            );
        }
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capi_route_rejects_a_double_dot_segment_after_the_pairing() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let (dir, state) = capi_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{CAPI_ROUTE}/{PAIRING}/../admin"
            ))
            .header(AUTHORIZATION, "Bearer tid=from-client")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            error_code(client.request(request).await.unwrap()).await,
            (StatusCode::BAD_REQUEST, "path_invalid".to_owned())
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capi_route_moves_the_client_token_to_x_llm_token() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        assert_eq!(request.uri(), "/chat/completions");
                        assert_eq!(request.headers()["x-llm-token"], "tid=from-client");
                        assert_eq!(request.headers()[AUTHORIZATION], "Bearer identity");
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }),
                )
                .await
                .unwrap();
        });
        let (dir, state) = capi_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{CAPI_ROUTE}/{PAIRING}/chat/completions"
            ))
            .header(AUTHORIZATION, "Bearer tid=from-client")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capi_route_ping_without_credential_is_forwarded_without_x_llm_token() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        assert_eq!(request.uri(), "/_ping");
                        assert!(!request.headers().contains_key("x-llm-token"));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }),
                )
                .await
                .unwrap();
        });
        let (dir, state) = capi_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "http://{proxy_address}{CAPI_ROUTE}/{PAIRING}/_ping"
            ))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capi_route_ping_post_without_credential_is_401() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let (dir, state) = capi_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{CAPI_ROUTE}/{PAIRING}/_ping"
            ))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            error_code(client.request(request).await.unwrap()).await,
            (
                StatusCode::UNAUTHORIZED,
                "client_credential_missing".to_owned()
            )
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capi_route_ping_without_pairing_is_403() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let (dir, state) = capi_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{proxy_address}{CAPI_ROUTE}/wrong/_ping"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            error_code(client.request(request).await.unwrap()).await,
            (StatusCode::FORBIDDEN, "pairing_invalid".to_owned())
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capi_route_upgrade_without_pairing_is_403_and_not_forwarded() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let (dir, state) = capi_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let request = upgrade_request(format!(
            "http://{proxy_address}{CAPI_ROUTE}/wrong/responses"
        ));
        assert_eq!(
            error_code(client.request(request).await.unwrap()).await,
            (StatusCode::FORBIDDEN, "pairing_invalid".to_owned())
        );
        assert!(
            no_connection_arrives(&upstream).await,
            "an upgrade refused for its pairing must not be forwarded upstream"
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn upgrade_on_another_route_is_400_but_other_upgrade_tokens_still_forward() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            loop {
                let (socket, _) = match upstream.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(|_request: Request<Incoming>| async move {
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                    b"ok",
                                ))))
                            }),
                        )
                        .await;
                });
            }
        });
        let (dir, state) = request_source_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        // Only /vscode-copilot-capi tunnels an upgrade; on any other
        // route Upgrade: websocket is refused outright.
        let websocket_upgrade = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{proxy_address}/copilot-cli/v1/models"))
            .header(PAIRING_HEADER, PAIRING)
            .header(AUTHORIZATION, "Bearer tid=from-client")
            .header(CONNECTION, "upgrade")
            .header("upgrade", "websocket")
            .body(Full::new(Bytes::new()))
            .unwrap();
        // Checked as a plain status first (not via the shared
        // `error_code` helper, which assumes a JSON error body): today
        // this request is not refused at all and is forwarded as an
        // ordinary request, so the response has no content-type header
        // for `error_code` to read.
        let response = client.request(websocket_upgrade).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "an Upgrade: websocket request on a non-CAPI route must be refused, not forwarded"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["code"], "upgrade_not_supported");
        // Only the websocket token is refused; another Upgrade token on
        // the same route is stripped (as a hop-by-hop header) and
        // forwarded as an ordinary request, as before this feature.
        let other_upgrade = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{proxy_address}/copilot-cli/v1/models"))
            .header(PAIRING_HEADER, PAIRING)
            .header(AUTHORIZATION, "Bearer tid=from-client")
            .header(CONNECTION, "upgrade")
            .header("upgrade", "h2c")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = client.request(other_upgrade).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a non-websocket Upgrade token must still be forwarded"
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capi_route_non_101_upstream_response_passes_through() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(|_request: Request<Incoming>| async move {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::BAD_GATEWAY)
                                .body(Full::new(Bytes::from_static(b"nope")))
                                .unwrap(),
                        )
                    }),
                )
                .await
                .unwrap();
        });
        let (dir, state) = capi_state(address).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, default_config()));
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let mut request = upgrade_request(format!(
            "http://{proxy_address}{CAPI_ROUTE}/{PAIRING}/responses"
        ));
        request
            .headers_mut()
            .insert(AUTHORIZATION, "Bearer tid=from-client".parse().unwrap());
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, Bytes::from_static(b"nope"));
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn capi_route_websocket_tunnel_relays_the_101_and_one_frame_each_way_with_gateway_credentials()
 {
    tokio::time::timeout(Duration::from_secs(15), async {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = upstream.local_addr().unwrap();
            let upstream_task = tokio::spawn(async move {
                let (mut socket, _) = upstream.accept().await.unwrap();
                let (method, path, headers) = read_http_head(&mut socket).await;
                assert_eq!(method, "GET");
                assert_eq!(path, "/responses");
                assert_eq!(
                    headers.get("authorization").map(String::as_str),
                    Some("Bearer identity"),
                    "the gateway identity must reach the upstream on the handshake"
                );
                assert_eq!(
                    headers.get("x-llm-token").map(String::as_str),
                    Some("tid=from-client"),
                    "the client's own token must reach the upstream on the handshake"
                );
                let accept =
                    ws_accept(headers.get("sec-websocket-key").map(String::as_str).unwrap_or(""));
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                let (opcode, payload) = ws_read_frame(&mut socket).await;
                assert_eq!(opcode, 0x1);
                assert_eq!(payload, b"hello from vs code");
                socket
                    .write_all(&ws_frame(b"hello from github", false))
                    .await
                    .unwrap();
            });
            let (dir, state) = capi_state(address).await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_address = listener.local_addr().unwrap();
            let proxy = tokio::spawn(serve(listener, state, default_config()));
            let client: Client<HttpConnector, Full<Bytes>> =
                Client::builder(TokioExecutor::new()).build_http();
            let mut request = upgrade_request(format!(
                "http://{proxy_address}{CAPI_ROUTE}/{PAIRING}/responses"
            ));
            request
                .headers_mut()
                .insert(AUTHORIZATION, "Bearer tid=from-client".parse().unwrap());
            let response = client.request(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
            assert_eq!(response.headers()["upgrade"], "websocket");
            assert!(
                response.headers()["connection"]
                    .to_str()
                    .unwrap()
                    .eq_ignore_ascii_case("upgrade")
            );
            assert_eq!(
                response.headers()["sec-websocket-accept"],
                ws_accept(SEC_WEBSOCKET_KEY)
            );
            let upgraded = hyper::upgrade::on(response).await.unwrap();
            let mut io = TokioIo::new(upgraded);
            io.write_all(&ws_frame(b"hello from vs code", true))
                .await
                .unwrap();
            let mut header = [0u8; 2];
            io.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0] & 0x0f, 0x1, "expected a text frame back");
            let len = (header[1] & 0x7f) as usize;
            assert!(header[1] & 0x80 == 0, "a server frame must not be masked");
            let mut payload = vec![0u8; len];
            io.read_exact(&mut payload).await.unwrap();
            assert_eq!(payload, b"hello from github");
            proxy.abort();
            let _ = proxy.await;
            drop(client);
            upstream_task.abort();
            drop(dir);
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn dropping_the_proxy_closes_an_open_capi_tunnel() {
    tokio::time::timeout(Duration::from_secs(15), async {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = upstream.local_addr().unwrap();
            let upstream_task = tokio::spawn(async move {
                let (mut socket, _) = upstream.accept().await.unwrap();
                let (_, _, headers) = read_http_head(&mut socket).await;
                let accept =
                    ws_accept(headers.get("sec-websocket-key").map(String::as_str).unwrap_or(""));
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                // Held open until the client side sees it close.
                let mut buffer = [0u8; 1];
                let _ = socket.read(&mut buffer).await;
            });
            let (dir, state) = capi_state(address).await;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_address = listener.local_addr().unwrap();
            let proxy = tokio::spawn(serve(listener, state, default_config()));
            let client: Client<HttpConnector, Full<Bytes>> =
                Client::builder(TokioExecutor::new()).build_http();
            let mut request = upgrade_request(format!(
                "http://{proxy_address}{CAPI_ROUTE}/{PAIRING}/responses"
            ));
            request
                .headers_mut()
                .insert(AUTHORIZATION, "Bearer tid=from-client".parse().unwrap());
            let response = client.request(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
            let upgraded = hyper::upgrade::on(response).await.unwrap();
            let mut io = TokioIo::new(upgraded);
            proxy.abort();
            let _ = proxy.await;
            // The tunnel task is owned by the connection's JoinSet: dropping
            // the server must close it, and the client sees EOF.
            let mut buffer = [0u8; 1];
            let read = tokio::time::timeout(Duration::from_secs(5), io.read(&mut buffer))
                .await
                .expect("dropping the proxy must close the open tunnel promptly")
                .unwrap();
            assert_eq!(read, 0, "expected EOF once the tunnel closes");
            upstream_task.abort();
            drop(client);
            drop(dir);
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn capi_tunnel_closes_when_the_cached_credential_expires() {
    tokio::time::timeout(Duration::from_secs(15), async {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = upstream.local_addr().unwrap();
            let upstream_task = tokio::spawn(async move {
                let (mut socket, _) = upstream.accept().await.unwrap();
                let (_, _, headers) = read_http_head(&mut socket).await;
                let accept =
                    ws_accept(headers.get("sec-websocket-key").map(String::as_str).unwrap_or(""));
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                let mut buffer = [0u8; 1];
                let _ = socket.read(&mut buffer).await;
            });
            let (dir, state) = capi_controller_jwt_state(address).await;
            let cache = Arc::new(CredentialCache::default());
            let key = format!("vscode-copilot\u{0}http://{address}/\u{0}agentgateway");
            cache.insert(
				&key,
				"device-test",
				&agentdesktop_core::model::LlmGatewayCredential {
					credential: "short-lived".to_owned(),
					expires_at_unix_seconds: now_unix() + 600,
				},
			);
			cache.expire_at_for_test(&key, Deadline {
				monotonic: std::time::Instant::now() + Duration::from_millis(300),
				unix: now_unix() + 60,
			});
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_address = listener.local_addr().unwrap();
            let proxy = tokio::spawn(serve_with_cache(
                listener,
                state,
                default_config(),
                cache,
            ));
            let client: Client<HttpConnector, Full<Bytes>> =
                Client::builder(TokioExecutor::new()).build_http();
            let mut request = upgrade_request(format!(
                "http://{proxy_address}{CAPI_ROUTE}/{PAIRING}/responses"
            ));
            request
                .headers_mut()
                .insert(AUTHORIZATION, "Bearer tid=from-client".parse().unwrap());
            let response = client.request(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
            let upgraded = hyper::upgrade::on(response).await.unwrap();
            let mut io = TokioIo::new(upgraded);
            // Once the cached credential's deadline passes, the tunnel closes
            // on its own, with the proxy still running.
            let mut buffer = [0u8; 1];
            let read = tokio::time::timeout(Duration::from_secs(5), io.read(&mut buffer))
                .await
                .expect("the tunnel must close once its credential expires")
                .unwrap();
            assert_eq!(read, 0, "expected EOF once the tunnel closes");
            proxy.abort();
            let _ = proxy.await;
            upstream_task.abort();
            drop(client);
            drop(dir);
        })
        .await
        .unwrap();
}

// --- /sandbox route, per-session pairing and the sandbox request log.

const SESSION_TTL: Duration = Duration::from_secs(3600);

fn new_session(sessions: &SessionRegistry, client_id: &str) -> sessions::Session {
    sessions
        .register(client_id, "test session", SESSION_TTL, now_unix())
        .unwrap_or_else(|error| panic!("register a session: {error:?}"))
}

fn http_client() -> Client<HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build_http()
}

/// A POST to `path_and_query` on the proxy, carrying `pairing` in the pairing header.
fn post_with(
    proxy: std::net::SocketAddr,
    path_and_query: &str,
    pairing: Option<&str>,
    body: &'static [u8],
) -> Request<Full<Bytes>> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{proxy}{path_and_query}"));
    if let Some(pairing) = pairing {
        builder = builder.header(PAIRING_HEADER, pairing);
    }
    builder.body(Full::new(Bytes::from_static(body))).unwrap()
}

/// Status, code and message of a refusal.
async fn refusal(response: Response<Incoming>) -> (StatusCode, String, String) {
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    (
        status,
        json["error"]["code"].as_str().unwrap().to_owned(),
        json["error"]["message"].as_str().unwrap().to_owned(),
    )
}

#[derive(Clone)]
struct Upstreamed {
    uri: String,
    headers: HeaderMap,
    body: Bytes,
}

type SeenRequests = Arc<std::sync::Mutex<Vec<Upstreamed>>>;

/// An upstream that answers every request with 200 "ok" and records it.
async fn recording_upstream() -> (
    std::net::SocketAddr,
    SeenRequests,
    tokio::task::JoinHandle<()>,
) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = upstream.local_addr().unwrap();
    let seen: SeenRequests = Arc::default();
    let record = seen.clone();
    let task = tokio::spawn(async move {
        loop {
            let (socket, _) = upstream.accept().await.unwrap();
            let record = record.clone();
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(socket),
                        service_fn(move |request: Request<Incoming>| {
                            let record = record.clone();
                            async move {
                                let (parts, body) = request.into_parts();
                                let body = body.collect().await.unwrap().to_bytes();
                                record.lock().unwrap().push(Upstreamed {
                                    uri: parts.uri.to_string(),
                                    headers: parts.headers,
                                    body,
                                });
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                    b"ok",
                                ))))
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    (address, seen, task)
}

/// An upstream that answers with the scripted statuses in order (200 "ok"
/// once the script runs out) and counts the requests it saw.
async fn scripted_upstream(
    script: Vec<u16>,
) -> (
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = upstream.local_addr().unwrap();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    let task = tokio::spawn(async move {
        loop {
            let (socket, _) = upstream.accept().await.unwrap();
            let counter = counter.clone();
            let script = script.clone();
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(socket),
                        service_fn(move |request: Request<Incoming>| {
                            let counter = counter.clone();
                            let script = script.clone();
                            async move {
                                let _ = request.into_body().collect().await;
                                let index =
                                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                let status = script.get(index).copied().unwrap_or(200);
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .body(Full::new(Bytes::from_static(b"ok")))
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    (address, hits, task)
}

/// Sends raw request bytes over a fresh TCP connection (hyper's client
/// cannot send CONNECT or absolute-form request targets) and returns the
/// response status plus the full response text once the Content-Length
/// body arrived.
async fn raw_http(proxy: std::net::SocketAddr, request: String) -> (u16, String) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buffer = Vec::new();
    loop {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await.unwrap();
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&buffer);
        if let Some(header_end) = text.find("\r\n\r\n") {
            let length = text[..header_end]
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if buffer.len() >= header_end + 4 + length {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&buffer).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {text:?}"));
    (status, text)
}

/// The `error.code` of a raw refusal (the JSON body after the headers).
fn raw_error_code(text: &str) -> String {
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
    let json: serde_json::Value =
        serde_json::from_str(body).unwrap_or_else(|_| panic!("no JSON body in {text:?}"));
    json["error"]["code"].as_str().unwrap_or("").to_owned()
}

// The sandbox route is the copilot-cli shape with a session pairing: prefix
// stripped, every client credential and the pairing removed, the gateway
// identity added, other headers kept, and nothing forwarded when refused.
#[tokio::test]
async fn sandbox_route_accepts_a_session_pairing_and_forwards_with_the_gateway_identity() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (address, seen, upstream_task) = recording_upstream().await;
        let (dir, state) = request_source_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();

        // Refusals first: nothing may reach the gateway.
        let unpaired = post_with(proxy_address, "/sandbox/v1/messages", None, b"{}");
        let (status, code, message) = refusal(client.request(unpaired).await.unwrap()).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "pairing_invalid")
        );
        assert_eq!(
            message,
            "agentdesktop proxy: session pairing missing, expired or revoked; start a new session"
        );
        let wrong = format!("{}X", &session.pairing[..session.pairing.len() - 1]);
        let wrong = post_with(proxy_address, "/sandbox/v1/messages", Some(&wrong), b"{}");
        assert_eq!(
            refusal(client.request(wrong).await.unwrap()).await.1,
            "pairing_invalid"
        );
        // The pairing is only accepted in its own header, never as the bearer.
        let as_bearer = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_address}/sandbox/v1/messages"))
            .header(AUTHORIZATION, format!("Bearer {}", session.pairing))
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            refusal(client.request(as_bearer).await.unwrap()).await.1,
            "pairing_invalid"
        );
        let escape = post_with(
            proxy_address,
            "/sandbox/../admin",
            Some(&session.pairing),
            b"{}",
        );
        assert_eq!(
            refusal(client.request(escape).await.unwrap()).await.1,
            "path_invalid"
        );
        let browser = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_address}/sandbox/v1/messages"))
            .header(PAIRING_HEADER, &*session.pairing)
            .header(ORIGIN, "https://evil.example")
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            refusal(client.request(browser).await.unwrap()).await.1,
            "browser_not_allowed"
        );
        let options = Request::builder()
            .method(Method::OPTIONS)
            .uri(format!("http://{proxy_address}/sandbox/v1/messages"))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            refusal(client.request(options).await.unwrap()).await.1,
            "method_not_allowed"
        );
        assert!(
            seen.lock().unwrap().is_empty(),
            "a refused request was forwarded"
        );

        // The device routes keep their message.
        let device_unpaired = post_with(proxy_address, "/copilot-cli/v1/x", None, b"{}");
        let (_, _, message) = refusal(client.request(device_unpaired).await.unwrap()).await;
        assert!(
            message.contains("pairing value missing or wrong"),
            "{message}"
        );

        // The accepted request.
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/sandbox/v1/messages?beta=true"
            ))
            .header(PAIRING_HEADER, &*session.pairing)
            .header(AUTHORIZATION, "Bearer a-real-key-by-mistake")
            .header("x-api-key", "placeholder")
            .header("api-key", "placeholder")
            .header("x-llm-token", "must-not-forward")
            .header("anthropic-version", "2023-06-01")
            .body(Full::new(Bytes::from_static(b"{\"n\":1}")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "ok"
        );
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            let forwarded = &seen[0];
            assert_eq!(forwarded.uri, "/v1/messages?beta=true");
            assert_eq!(forwarded.body, Bytes::from_static(b"{\"n\":1}"));
            assert_eq!(forwarded.headers[AUTHORIZATION], "Bearer identity");
            assert_eq!(forwarded.headers["anthropic-version"], "2023-06-01");
            assert_eq!(forwarded.headers[HOST], address.to_string());
            for removed in ["x-api-key", "api-key", "x-llm-token", PAIRING_HEADER] {
                assert!(!forwarded.headers.contains_key(removed), "{removed}");
            }
        }
        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

// The device pairing never opens the sandbox route (the box must not be able
// to turn a device-pairing file into a session).
#[tokio::test]
async fn sandbox_route_refuses_the_device_pairing() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (address, seen, upstream_task) = recording_upstream().await;
        let (dir, state) = request_source_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();
        let request = post_with(proxy_address, "/sandbox/v1/messages", Some(PAIRING), b"{}");
        assert_eq!(
            refusal(client.request(request).await.unwrap()).await.1,
            "pairing_invalid"
        );
        assert!(seen.lock().unwrap().is_empty());
        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

// A session pairing is a bearer for /sandbox only: it never equals the
// device pairing, so every other route (and the prefix-less one) refuses it.
#[tokio::test]
async fn session_pairing_is_refused_on_every_other_route() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (address, seen, upstream_task) = recording_upstream().await;
        let (dir, state) = capi_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();
        let capi = format!("/vscode-copilot-capi/{}/responses", session.pairing);
        for path in [
            "/copilot-cli/v1/messages",
            "/vscode-copilot/v1/messages",
            "/vscode-copilot-passthrough/chat/completions",
            "/v1/messages",
            capi.as_str(),
        ] {
            let request = post_with(proxy_address, path, Some(&session.pairing), b"{}");
            let (status, code, _) = refusal(client.request(request).await.unwrap()).await;
            assert_eq!(
                (status, code.as_str()),
                (StatusCode::FORBIDDEN, "pairing_invalid"),
                "{path}"
            );
        }
        assert!(seen.lock().unwrap().is_empty());
        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_and_revoked_sessions_are_refused() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (address, seen, upstream_task) = recording_upstream().await;
        let (dir, state) = request_source_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        // Registered an hour ago with a one-minute idle timeout.
        let expired = sessions
            .register(
                "claude-code",
                "old",
                Duration::from_secs(60),
                now_unix() - 3600,
            )
            .ok()
            .unwrap();
        let revoked = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();
        let request = post_with(
            proxy_address,
            "/sandbox/v1/messages",
            Some(&expired.pairing),
            b"{}",
        );
        let (status, code, _) = refusal(client.request(request).await.unwrap()).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "pairing_invalid")
        );

        let request = post_with(
            proxy_address,
            "/sandbox/v1/messages",
            Some(&revoked.pairing),
            b"{}",
        );
        assert_eq!(
            client.request(request).await.unwrap().status(),
            StatusCode::OK
        );
        assert!(sessions.revoke(&revoked.id));
        let request = post_with(
            proxy_address,
            "/sandbox/v1/messages",
            Some(&revoked.pairing),
            b"{}",
        );
        let (status, code, _) = refusal(client.request(request).await.unwrap()).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "pairing_invalid")
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "only the live request is forwarded"
        );
        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

// A first segment that merely starts like the sandbox prefix is a mistyped
// client file, not the prefix-less route. The device pairing gets the route
// error; a session pairing is not the device pairing and gets the pairing error.
#[tokio::test]
async fn sandbox_lookalike_prefixes_are_unknown_routes_or_refused() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (address, seen, upstream_task) = recording_upstream().await;
        let (dir, state) = request_source_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();
        for path in [
            "/sandboxx/v1/messages",
            "/sandbox2/v1/messages",
            "/Sandbox/v1/messages",
        ] {
            let request = post_with(proxy_address, path, Some(PAIRING), b"{}");
            let (status, code, message) = refusal(client.request(request).await.unwrap()).await;
            assert_eq!(
                (status, code.as_str()),
                (StatusCode::NOT_FOUND, "route_unknown"),
                "{path}"
            );
            assert!(message.contains("/sandbox"), "{message}");
            let request = post_with(proxy_address, path, Some(&session.pairing), b"{}");
            let (status, code, _) = refusal(client.request(request).await.unwrap()).await;
            assert_eq!(
                (status, code.as_str()),
                (StatusCode::FORBIDDEN, "pairing_invalid"),
                "{path}"
            );
        }
        assert!(seen.lock().unwrap().is_empty());
        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[test]
fn sandbox_lookalikes_resemble_a_route() {
    for path in ["/sandboxx/v1", "/sandbox2/v1", "/Sandbox/v1", "/sandbox-x"] {
        assert!(resembles_route(path), "{path}");
    }
    assert!(match_route("/sandbox/v1/messages").is_some());
}

// The identity is the session's client id, so credentials are cached per
// client id and shared by every session of that id.
#[tokio::test]
async fn sandbox_sessions_use_their_client_id_and_share_the_cached_credential() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (address, seen, upstream_task) = recording_upstream().await;
        let (dir, state) = controller_jwt_state(address, false).await;
        let cache = Arc::new(CredentialCache::default());
        let issued = |value: &str| agentdesktop_core::model::LlmGatewayCredential {
            credential: value.to_owned(),
            expires_at_unix_seconds: now_unix() + 600,
        };
        for (client_id, jwt) in [("claude-code", "jwt-claude"), ("my_tool", "jwt-tool")] {
            cache.insert(
                &format!("{client_id}\u{0}http://{address}/\u{0}agentgateway"),
                "device-test",
                &issued(jwt),
            );
        }
        let config = default_config();
        let sessions = config.sessions.clone();
        let first = new_session(&sessions, "claude-code");
        let second = new_session(&sessions, "claude-code");
        let other = new_session(&sessions, "my_tool");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve_with_cache(listener, state, config, cache));
        let client = http_client();
        for session in [&first, &second, &other] {
            let request = post_with(
                proxy_address,
                "/sandbox/v1/messages",
                Some(&session.pairing),
                b"{}",
            );
            assert_eq!(
                client.request(request).await.unwrap().status(),
                StatusCode::OK
            );
        }
        let authorizations: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.headers[AUTHORIZATION].to_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            authorizations,
            ["Bearer jwt-claude", "Bearer jwt-claude", "Bearer jwt-tool"]
        );
        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

// Like `cached_credential_is_used_and_dropped_on_401`, on the sandbox route.
#[tokio::test]
async fn sandbox_route_retries_once_on_401_and_drops_the_rejected_cached_credential() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        type Seen = Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>;
        let seen: Seen = Arc::default();
        let record = seen.clone();
        let upstream_task = tokio::spawn(async move {
            loop {
                let (socket, _) = upstream.accept().await.unwrap();
                let record = record.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |request: Request<Incoming>| {
                                let record = record.clone();
                                async move {
                                    let authorization = request
                                        .headers()
                                        .get(AUTHORIZATION)
                                        .and_then(|v| v.to_str().ok())
                                        .unwrap_or("")
                                        .to_owned();
                                    let body = request
                                        .into_body()
                                        .collect()
                                        .await
                                        .unwrap()
                                        .to_bytes()
                                        .to_vec();
                                    let status = if authorization == "Bearer good" {
                                        StatusCode::OK
                                    } else {
                                        StatusCode::UNAUTHORIZED
                                    };
                                    record.lock().unwrap().push((authorization, body));
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .body(Full::new(Bytes::from_static(b"{}")))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        let (dir, state) = controller_jwt_state(address, false).await;
        let cache = Arc::new(CredentialCache::default());
        let key = format!("claude-code\u{0}http://{address}/\u{0}agentgateway");
        let issued = |value: &str| agentdesktop_core::model::LlmGatewayCredential {
            credential: value.to_owned(),
            expires_at_unix_seconds: now_unix() + 600,
        };
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve_with_cache(listener, state, config, cache.clone()));
        let client = http_client();
        let request = |body: &'static [u8]| {
            post_with(
                proxy_address,
                "/sandbox/v1/messages",
                Some(&session.pairing),
                body,
            )
        };
        cache.insert(&key, "device-test", &issued("good"));
        let response = client.request(request(b"{\"n\":1}")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(cache.get(&key, "device-test").as_deref(), Some("good"));
        // Rejected: entry dropped, one retry that needs a controller.
        cache.insert(&key, "device-test", &issued("stale"));
        let (status, code, _) = refusal(client.request(request(b"{\"n\":2}")).await.unwrap()).await;
        assert_eq!(code, "agentdesktop_credential", "{status}");
        assert_eq!(cache.get(&key, "device-test"), None);
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![
                ("Bearer good".to_owned(), b"{\"n\":1}".to_vec()),
                ("Bearer stale".to_owned(), b"{\"n\":2}".to_vec()),
            ],
            "each body reaches the gateway exactly once per attempt"
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// AC 5: revoking a session leaves the response it is already receiving
// intact; the next request is refused.
#[tokio::test]
async fn revoking_a_session_does_not_cut_a_response_in_flight() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let release = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| {
                        let release = release.clone();
                        async move {
                            let _ = request.into_body().collect().await;
                            let gate = release.lock().await.take();
                            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                            tokio::spawn(async move {
                                tx.send(Ok(Frame::data(Bytes::from_static(b"first "))))
                                    .await
                                    .unwrap();
                                if let Some(gate) = gate {
                                    gate.await.unwrap();
                                }
                                let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"last")))).await;
                            });
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .header("content-type", "text/event-stream")
                                    .body(StreamBody::new(ReceiverStream::new(rx)))
                                    .unwrap(),
                            )
                        }
                    }),
                )
                .await;
        });
        let (dir, state) = request_source_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();
        let request = post_with(
            proxy_address,
            "/sandbox/v1/messages",
            Some(&session.pairing),
            b"{}",
        );
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, "first ");
        assert!(sessions.revoke(&session.id));
        release_tx.send(()).unwrap();
        let rest = body.collect().await.unwrap().to_bytes();
        assert_eq!(rest, "last");
        let request = post_with(
            proxy_address,
            "/sandbox/v1/messages",
            Some(&session.pairing),
            b"{}",
        );
        assert_eq!(
            refusal(client.request(request).await.unwrap()).await.1,
            "pairing_invalid"
        );
        proxy.abort();
        let _ = proxy.await;
        drop(client);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// --- AC 3: the sandbox request log.

#[derive(Clone, Default)]
struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

struct LogWriter(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> LogWriter {
        LogWriter(self.0.clone())
    }
}

const SANDBOX_LOG_MESSAGE: &str = "LLM proxy sandbox request";

impl LogCapture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    fn sandbox_lines(&self) -> Vec<String> {
        self.text()
            .lines()
            .filter(|line| line.contains(SANDBOX_LOG_MESSAGE))
            .map(str::to_owned)
            .collect()
    }

    /// Waits (up to 5 s) until at least `count` sandbox lines were emitted;
    /// the line of a streamed response appears when its body ends.
    async fn wait_for_lines(&self, count: usize) -> Vec<String> {
        for _ in 0..100 {
            let lines = self.sandbox_lines();
            if lines.len() >= count {
                return lines;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let lines = self.sandbox_lines();
        assert!(
            lines.len() >= count,
            "expected {count} sandbox log lines, got {lines:?}"
        );
        lines
    }
}

fn capture_logs() -> (LogCapture, tracing::subscriber::DefaultGuard) {
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    (capture, tracing::subscriber::set_default(subscriber))
}

/// The value of `key=value` in a formatted event line, without quotes.
fn log_field(line: &str, key: &str) -> String {
    let marker = format!(" {key}=");
    let start = line
        .find(&marker)
        .unwrap_or_else(|| panic!("no field {key} in {line}"))
        + marker.len();
    line[start..]
        .split(' ')
        .next()
        .unwrap()
        .trim_matches('"')
        .to_owned()
}

/// hyper never polls a body past its declared end, so a `Content-Length`
/// response and an empty one (204) finish through `Drop`: still `complete`.
#[tokio::test]
async fn sandbox_request_log_records_sized_and_empty_responses_as_complete() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        let path = request.uri().path().to_owned();
                        let _ = request.into_body().collect().await;
                        let response = if path.ends_with("/v1/models") {
                            Response::builder()
                                .status(StatusCode::NO_CONTENT)
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        } else {
                            Response::builder()
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                                .unwrap()
                        };
                        Ok::<_, Infallible>(response)
                    }),
                )
                .await;
        });
        let (dir, state) = request_source_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();

        let sized = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_address}/sandbox/v1/messages"))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        let response = client.request(sized).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "{\"ok\":true}"
        );
        let lines = logs.wait_for_lines(1).await;
        assert_eq!(log_field(&lines[0], "status"), "200");
        assert_eq!(log_field(&lines[0], "bytes_out"), "11");
        assert_eq!(log_field(&lines[0], "outcome"), "complete", "{}", lines[0]);

        let empty = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{proxy_address}/sandbox/v1/models"))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = client.request(empty).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let lines = logs.wait_for_lines(2).await;
        assert_eq!(log_field(&lines[1], "status"), "204");
        assert_eq!(log_field(&lines[1], "bytes_out"), "0");
        assert_eq!(log_field(&lines[1], "outcome"), "complete", "{}", lines[1]);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(logs.sandbox_lines().len(), 2, "one event per request");

        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sandbox_request_log_records_a_streamed_200_once_when_the_body_ends() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        let _ = request.into_body().collect().await;
                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                        tokio::spawn(async move {
                            tx.send(Ok(Frame::data(Bytes::from_static(b"hello"))))
                                .await
                                .unwrap();
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(b"world!"))))
                                .await;
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("content-type", "text/event-stream")
                                .body(StreamBody::new(ReceiverStream::new(rx)))
                                .unwrap(),
                        )
                    }),
                )
                .await;
        });
        let (dir, state) = request_source_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}/sandbox/v1/messages?beta=true"
            ))
            .header(PAIRING_HEADER, &*session.pairing)
            .header(AUTHORIZATION, "Bearer real-key-by-mistake")
            .header("x-api-key", "placeholder-key")
            .body(Full::new(Bytes::from_static(b"{\"n\":1}")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "helloworld!"
        );
        let lines = logs.wait_for_lines(1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let lines_later = logs.sandbox_lines();
        assert_eq!(
            lines_later.len(),
            1,
            "exactly one event per request: {lines_later:?}"
        );
        let line = &lines[0];
        assert!(line.contains("INFO"), "{line}");
        assert_eq!(log_field(line, "session"), session.id);
        assert_eq!(log_field(line, "client_id"), "claude-code");
        assert_eq!(log_field(line, "method"), "POST");
        assert_eq!(log_field(line, "path"), "/v1/messages");
        assert_eq!(log_field(line, "status"), "200");
        assert_eq!(log_field(line, "code"), "-");
        assert_eq!(log_field(line, "bytes_in"), "7");
        assert_eq!(log_field(line, "bytes_out"), "11");
        assert_eq!(log_field(line, "outcome"), "complete");
        log_field(line, "duration_ms").parse::<u64>().unwrap();
        // Never headers, bodies, queries or pairings.
        let everything = logs.text();
        for secret in [
            &*session.pairing,
            PAIRING,
            "beta=true",
            "real-key-by-mistake",
            "placeholder-key",
            "{\"n\":1}",
        ] {
            assert!(!everything.contains(secret), "log leaks {secret}");
        }
        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sandbox_request_log_records_refusals_and_fixed_routes_log_nothing() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let (address, _seen, upstream_task) = recording_upstream().await;
        let (dir, state) = request_source_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();

        // No session matches: session and client_id are "-".
        let wrong = post_with(
            proxy_address,
            "/sandbox/v1/messages?x=1",
            Some(PAIRING),
            b"{}",
        );
        assert_eq!(
            client.request(wrong).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let lines = logs.wait_for_lines(1).await;
        let line = &lines[0];
        assert_eq!(log_field(line, "session"), "-");
        assert_eq!(log_field(line, "client_id"), "-");
        assert_eq!(log_field(line, "method"), "POST");
        assert_eq!(log_field(line, "path"), "/v1/messages");
        assert_eq!(log_field(line, "status"), "403");
        assert_eq!(log_field(line, "code"), "pairing_invalid");
        assert_eq!(log_field(line, "bytes_in"), "0");

        // Refusals before the pairing check are logged too (the path split
        // moved above the Host/Origin/OPTIONS checks).
        let rebound = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{proxy_address}/sandbox/v1/messages"))
            .header(HOST, "attacker.example")
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert_eq!(
            client.request(rebound).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let options = Request::builder()
            .method(Method::OPTIONS)
            .uri(format!("http://{proxy_address}/sandbox/v1/messages"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(
            client.request(options).await.unwrap().status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        // A matched session is recorded on later refusals.
        let escape = post_with(
            proxy_address,
            "/sandbox/../admin",
            Some(&session.pairing),
            b"{}",
        );
        assert_eq!(
            client.request(escape).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
        // The fixed routes emit nothing new.
        let fixed = post_with(proxy_address, "/copilot-cli/v1/messages", None, b"{}");
        assert_eq!(
            client.request(fixed).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let lines = logs.wait_for_lines(4).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let lines_later = logs.sandbox_lines();
        assert_eq!(lines_later.len(), 4, "{lines_later:?}");
        assert_eq!(log_field(&lines[1], "session"), "-");
        assert_eq!(log_field(&lines[1], "status"), "403");
        assert_eq!(log_field(&lines[1], "code"), "host_not_allowed");
        assert_eq!(log_field(&lines[1], "path"), "/v1/messages");
        assert_eq!(log_field(&lines[2], "session"), "-");
        assert_eq!(log_field(&lines[2], "status"), "405");
        assert_eq!(log_field(&lines[2], "code"), "method_not_allowed");
        assert_eq!(log_field(&lines[2], "method"), "OPTIONS");
        assert_eq!(log_field(&lines[3], "session"), session.id);
        assert_eq!(log_field(&lines[3], "client_id"), "claude-code");
        assert_eq!(log_field(&lines[3], "status"), "400");
        assert_eq!(log_field(&lines[3], "code"), "path_invalid");
        assert_eq!(log_field(&lines[3], "path"), "/../admin");
        let everything = logs.text();
        assert!(!everything.contains(&*session.pairing));
        assert!(!everything.contains("x=1"));
        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sandbox_request_log_marks_a_dropped_response_as_aborted() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        let _ = request.into_body().collect().await;
                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                        tokio::spawn(async move {
                            if tx
                                .send(Ok(Frame::data(Bytes::from_static(b"hello"))))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            // The stream goes on for seconds unless the proxy
                            // drops it when the client is gone.
                            for _ in 0..100 {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                if tx
                                    .send(Ok(Frame::data(Bytes::from_static(b"."))))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("content-type", "text/event-stream")
                                .body(StreamBody::new(ReceiverStream::new(rx)))
                                .unwrap(),
                        )
                    }),
                )
                .await;
        });
        let (dir, state) = request_source_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();
        let request = post_with(
            proxy_address,
            "/sandbox/v1/messages",
            Some(&session.pairing),
            b"{}",
        );
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, "hello");
        // The client goes away after the first chunk.
        drop(body);
        drop(client);
        let lines = logs.wait_for_lines(1).await;
        let line = &lines[0];
        assert_eq!(log_field(line, "session"), session.id);
        assert_eq!(log_field(line, "status"), "200");
        assert_eq!(log_field(line, "outcome"), "aborted");
        assert!(
            log_field(line, "bytes_out").parse::<u64>().unwrap() >= 5,
            "{line}"
        );
        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sandbox_request_canceled_before_upstream_headers_still_logs() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |request: Request<Incoming>| async move {
                        let _ = request.into_body().collect().await;
                        // Never respond: the client will be aborted first.
                        tokio::time::sleep(Duration::from_secs(600)).await;
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"{}")))
                                .unwrap(),
                        )
                    }),
                )
                .await;
        });
        let (dir, state) = request_source_state(address).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();

        // Client drops before the upstream responds: the handler future
        // is dropped and RequestLog's Drop emits with outcome=canceled.
        let canceled = tokio::spawn({
            let client = client.clone();
            let pairing = session.pairing.clone();
            async move {
                let request =
                    post_with(proxy_address, "/sandbox/v1/messages", Some(&pairing), b"{}");
                let _ = client.request(request).await;
            }
        });
        // Give the request time to reach the proxy and upstream.
        tokio::time::sleep(Duration::from_millis(100)).await;
        canceled.abort();
        let lines = logs.wait_for_lines(1).await;
        let line = &lines[0];
        assert_eq!(log_field(line, "session"), session.id);
        assert_eq!(log_field(line, "client_id"), "claude-code");
        assert_eq!(log_field(line, "method"), "POST");
        assert_eq!(log_field(line, "path"), "/v1/messages");
        assert_eq!(log_field(line, "status"), "0");
        assert_eq!(log_field(line, "outcome"), "canceled");
        assert_eq!(log_field(line, "bytes_out"), "0");
        // Wait a bit to ensure no duplicate line is emitted.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let lines_later = logs.sandbox_lines();
        assert_eq!(
            lines_later.len(),
            1,
            "canceled request should log exactly once"
        );

        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

// When deviceAuthorization: false and no stored token exists, a sandbox
// request with a valid pairing returns 401 (not 502) because the sandbox
// route transforms the config to non-interactive before credential
// acquisition. Without the transform, discovery would attempt to contact
// the unreachable issuer and return 502. This test verifies mod.rs:1386.
#[tokio::test]
async fn sandbox_route_returns_401_when_oidc_device_authorization_is_false_and_no_stored_token() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir().unwrap();
        // No stored token (unlike request_source_state which stores one).
        // Use an unreachable loopback HTTPS address.
        let unreachable_issuer = "https://127.0.0.1:1/";
        let config = parse_daemon(&format!(
            "llmGateway:\n  url: http://127.0.0.1:9999\n  authentication:\n    type: oidc\n    issuer: {unreachable_issuer}\n    clientId: test-client\n    deviceAuthorization: false\n    allowInsecure: true\n"
        )).unwrap();
        let (_, discovery) = watch::channel(Arc::new(Discovery {
            agents: vec![],
            model_runtimes: vec![],
        }));
        let state = AppState {
            controller_status: None,
            config,
            daemon_info: DaemonInfo {
                version: "test".into(),
                scope: DaemonScope::User,
                config_path: String::new(),
                state_directory: String::new(),
                inventory_interval: Duration::from_secs(60),
                controller: None,
                llm_proxy: None,
                usage_receiver: None,
                containment: None,
            },
            discovery,
            enrollment: EnrollmentState::new(false),
            state_dir: dir.path().to_owned(),
            oidc_callback_listen: None,
            telemetry: None,
            logout: None,
            usage: None,
            programs: None,
            violation_ledger: None,
        };
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();

        let request = post_with(
            proxy_address,
            "/sandbox/v1/messages",
            Some(&session.pairing),
            b"{}",
        );
        let response = client.request(request).await.unwrap();
        let (status, code, _) = refusal(response).await;
        // Must be 401 (sign-in required), not 502 (bad gateway/discovery error).
        assert_eq!(status, StatusCode::UNAUTHORIZED, "non-interactive acquisition returns 401");
        assert_eq!(code, "agentdesktop_credential", "the error is credential-related");

        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}
// PR 4 tests: forward proxy, git relay, deny default

#[test]
fn git_endpoint_classification_fetch_discovery() {
    let result = classify_git_endpoint("/repo.git/info/refs", Some("service=git-upload-pack"));
    assert_eq!(result, Some(GitEndpoint::FetchDiscovery));
}

#[test]
fn git_endpoint_classification_push_discovery() {
    let result = classify_git_endpoint("/repo.git/info/refs", Some("service=git-receive-pack"));
    assert_eq!(result, Some(GitEndpoint::PushDiscovery));
}

#[test]
fn git_endpoint_classification_fetch_rpc() {
    let result = classify_git_endpoint("/repo.git/git-upload-pack", None);
    assert_eq!(result, Some(GitEndpoint::FetchRpc));
}

#[test]
fn git_endpoint_classification_push_rpc() {
    let result = classify_git_endpoint("/repo.git/git-receive-pack", None);
    assert_eq!(result, Some(GitEndpoint::PushRpc));
}

#[test]
fn git_endpoint_classification_dumb_protocol_refused() {
    let result = classify_git_endpoint("/repo.git/info/refs", None);
    assert_eq!(result, None);
}

#[test]
fn git_endpoint_classification_objects_refused() {
    let result = classify_git_endpoint("/repo.git/objects/ab/cd1234", None);
    assert_eq!(result, None);
}

#[test]
fn pkt_line_err_discovery_format() {
    let response = pkt_line_err("push not allowed", false);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/x-git-upload-pack-advertisement"
    );
}

#[test]
fn pkt_line_err_rpc_format() {
    let response = pkt_line_err("host not allowed", true);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/x-git-upload-pack-result"
    );
}

#[tokio::test]
async fn git_route_requires_pairing() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let _session = new_session(&sessions, "test-client");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();

        // Request without pairing header should fail
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "http://{}/git/github.com/org/repo.git/info/refs?service=git-upload-pack",
                proxy_address
            ))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let (_, code, _) = refusal(response).await;
        assert_eq!(code, "pairing_invalid");

        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn git_route_host_not_allowed() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "test-client");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();

        let mut request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "http://{}/git/evil.com/repo.git/info/refs?service=git-upload-pack",
                proxy_address
            ))
            .body(Full::new(Bytes::new()))
            .unwrap();
        request.headers_mut().insert(
            PAIRING_HEADER,
            HeaderValue::from_str(&session.pairing).unwrap(),
        );

        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let (_, code, _) = refusal(response).await;
        assert_eq!(code, "git_host_not_allowed");

        proxy.abort();
        let _ = proxy.await;
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn git_leg_chains_to_the_egress_upstream() {
    tokio::time::timeout(Duration::from_secs(10), async {
        // The stub plays the central L7 egress endpoint (AC 2).
        let (upstream_address, seen, upstream_task) = recording_upstream().await;
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let mut config = default_config();
        config.git = Some(agentdesktop_core::config::GitConfig {
            allow: vec!["https://github.com/Org/".to_owned()],
            push_allow: vec![],
            credentials: vec![agentdesktop_core::config::GitCredentialEntry {
                url_prefix: "https://github.com/".to_owned(),
                username: "git-user".to_owned(),
                secret: "git-pat".to_owned(),
            }],
            ssh: None,
        });
        config.egress_upstream =
            Some(url::Url::parse(&format!("http://{upstream_address}/")).unwrap());
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "test-client");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();

        let mut request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "http://{proxy_address}/git/github.com/Org/MixedCase.git/info/refs?service=git-upload-pack"
            ))
            .body(Full::new(Bytes::new()))
            .unwrap();
        request.headers_mut().insert(
            PAIRING_HEADER,
            HeaderValue::from_str(&session.pairing).unwrap(),
        );
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let seen = std::mem::take(&mut *seen.lock().unwrap());
        assert_eq!(seen.len(), 1);
        // Path case preserved, no /git prefix, no destination host in the path.
        assert_eq!(
            seen[0].uri,
            "/Org/MixedCase.git/info/refs?service=git-upload-pack"
        );
        // Host = the egress host, not the destination.
        assert_eq!(
            seen[0].headers[HOST],
            upstream_address.to_string().as_str()
        );
        // Authorization carries ONLY the git credential: no gateway-hop
        // auth header in v1 (AC 2, F-B deferral).
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("git-user:git-pat")
        );
        let authorization: Vec<_> = seen[0].headers.get_all(AUTHORIZATION).iter().collect();
        assert_eq!(authorization, [&HeaderValue::from_str(&expected).unwrap()]);
        assert!(!seen[0].headers.contains_key(PAIRING_HEADER));
        assert!(!seen[0].headers.contains_key("proxy-authorization"));

        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn git_leg_retries_503_exactly_once() {
    tokio::time::timeout(Duration::from_secs(10), async {
        // Statuses the stub egress upstream answers with, in order: the
        // first request is retried once to a 200; the second request
        // gets two 503s and the second one surfaces to the box.
        let (upstream_address, hits, upstream_task) =
            scripted_upstream(vec![503, 200, 503, 503]).await;
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let mut config = default_config();
        config.git = Some(agentdesktop_core::config::GitConfig {
            allow: vec!["https://github.com/org/".to_owned()],
            push_allow: vec![],
            credentials: vec![],
            ssh: None,
        });
        config.egress_upstream =
            Some(url::Url::parse(&format!("http://{upstream_address}/")).unwrap());
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "test-client");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();

        let fetch = |pairing: String| {
            move || {
                let mut request = Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "http://{proxy_address}/git/github.com/org/repo.git/info/refs?service=git-upload-pack"
                    ))
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                request
                    .headers_mut()
                    .insert(PAIRING_HEADER, HeaderValue::from_str(&pairing).unwrap());
                request
            }
        };
        let request = fetch(session.pairing.to_string());

        // First fetch: 503 then 200 — the retry is invisible to the box.
        let response = client.request(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Second fetch: 503 twice — retried exactly once, then surfaced.
        let response = client.request(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 4);

        proxy.abort();
        let _ = proxy.await;
        upstream_task.abort();
        drop(client);
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_requires_pairing_in_proxy_authorization() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let config = default_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));

        // CONNECT without Proxy-Authorization fails as pairing_invalid
        // (raw socket: hyper's client cannot send CONNECT).
        let (status, text) = raw_http(
            proxy_address,
            "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n".to_owned(),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "pairing_invalid");

        // A value that is not a registered session pairing fails the
        // same way.
        let bogus = base64::engine::general_purpose::STANDARD.encode("not-a-pairing:");
        let (status, text) = raw_http(
            proxy_address,
            format!(
                "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\nProxy-Authorization: Basic {bogus}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "pairing_invalid");

        proxy.abort();
        let _ = proxy.await;
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_always_refused_egress_not_supported() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "test-client");

        // Encode pairing as Basic auth (pairing:)
        let pairing_auth = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:", session.pairing));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));

        // A paired CONNECT gets 403 egress_not_supported via the
        // ProxyError envelope — never a tunnel (raw socket: hyper's
        // client cannot send CONNECT).
        let (status, text) = raw_http(
            proxy_address,
            format!(
                "CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\nProxy-Authorization: Basic {pairing_auth}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "egress_not_supported");

        proxy.abort();
        let _ = proxy.await;
        drop(dir);
    })
    .await
    .unwrap();
}

/// A box on a proxy-gateway engine addresses the listener by its box alias,
/// in origin form and, because its HTTP client uses the gateway as its
/// proxy, in proxy form. Both reach the session-paired routes and nothing
/// else; every other proxy-form target stays refused.
#[tokio::test]
async fn box_alias_serves_session_routes_only() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let alias = format!("10.0.2.2:{}", proxy_address.port());
        let mut config = default_config();
        config.box_aliases = Arc::from(vec![alias.clone()]);
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "test-client");
        let pairing_auth = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:", session.pairing));
        let proxy = tokio::spawn(serve(listener, state, config));

        // Past the Host gate: an unpaired request on the sandbox route fails
        // on the session pairing, not on the host, in both request forms.
        for target in ["/sandbox/v1/messages".to_owned(), format!("http://{alias}/sandbox/v1/messages")] {
            let (status, text) = raw_http(
                proxy_address,
                format!("POST {target} HTTP/1.1\r\nHost: {alias}\r\nContent-Length: 0\r\n\r\n"),
            )
            .await;
            assert_eq!(status, 403, "{target}: {text}");
            assert_eq!(raw_error_code(&text), "pairing_invalid", "{target}");
        }

        // The alias opens no device-paired route, even with the device pairing.
        for target in ["/v1/messages".to_owned(), format!("http://{alias}/v1/messages")] {
            let (status, text) = raw_http(
                proxy_address,
                format!(
                    "POST {target} HTTP/1.1\r\nHost: {alias}\r\n{PAIRING_HEADER}: {PAIRING}\r\nContent-Length: 0\r\n\r\n"
                ),
            )
            .await;
            assert_eq!(status, 403, "{target}: {text}");
            assert_eq!(raw_error_code(&text), "host_not_allowed", "{target}");
        }

        // The same address on another port, another scheme, and any other
        // host are forward-proxy requests: refused as before.
        for target in [
            "http://10.0.2.2:1/sandbox/v1/messages".to_owned(),
            format!("https://{alias}/sandbox/v1/messages"),
            "http://example.com/sandbox/v1/messages".to_owned(),
        ] {
            let (status, text) = raw_http(
                proxy_address,
                format!(
                    "GET {target} HTTP/1.1\r\nHost: {alias}\r\nProxy-Authorization: Basic {pairing_auth}\r\n\r\n"
                ),
            )
            .await;
            assert_eq!(status, 403, "{target}: {text}");
            assert_eq!(raw_error_code(&text), "egress_not_supported", "{target}");
        }

        proxy.abort();
        let _ = proxy.await;
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn absolute_form_always_refused_like_connect() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "test-client");
        let pairing_auth = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:", session.pairing));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));

        // Absolute-form (the plain-proxy request target) carries the
        // pairing like CONNECT and is always refused the same way.
        let (status, text) = raw_http(
            proxy_address,
            format!(
                "GET http://example.com/file HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic {pairing_auth}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "egress_not_supported");

        // Unpaired absolute-form: pairing_invalid.
        let (status, text) = raw_http(
            proxy_address,
            "GET http://example.com/file HTTP/1.1\r\nHost: example.com\r\n\r\n".to_owned(),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "pairing_invalid");

        proxy.abort();
        let _ = proxy.await;
        drop(dir);
    })
    .await
    .unwrap();
}

#[test]
fn egress_default_is_deny() {
    use agentdesktop_core::config::ContainmentEgress;
    assert_eq!(ContainmentEgress::default(), ContainmentEgress::Deny);
}

#[test]
fn validate_containment_egress_upstream_url() {
    use agentdesktop_core::config::{
        ContainmentStartupConfig, EgressUpstreamConfig, validate_containment_startup,
    };
    use std::path::PathBuf;
    use std::str::FromStr;
    use url::Url;

    let mut cfg = ContainmentStartupConfig {
        wsl: None,
        executor: PathBuf::from("C:\\wxc\\wxc-exec.exe"),
        egress: Default::default(),
        engine: Default::default(),
        egress_proxy: None,
        egress_upstream: Some(EgressUpstreamConfig {
            url: Url::from_str("https://gateway.example.com/forward").unwrap(),
            authentication: None,
        }),
        git: None,
    };

    // Valid URL should pass
    assert!(validate_containment_startup(&cfg, true).is_ok());

    // URL with credentials should fail
    cfg.egress_upstream = Some(EgressUpstreamConfig {
        url: Url::from_str("https://user:pass@gateway.example.com/forward").unwrap(),
        authentication: None,
    });
    assert!(validate_containment_startup(&cfg, true).is_err());

    // URL with query should fail
    cfg.egress_upstream = Some(EgressUpstreamConfig {
        url: Url::from_str("https://gateway.example.com/forward?key=value").unwrap(),
        authentication: None,
    });
    assert!(validate_containment_startup(&cfg, true).is_err());

    // URL without host should fail
    cfg.egress_upstream = Some(EgressUpstreamConfig {
        url: Url::from_str("file:///path").unwrap(),
        authentication: None,
    });
    assert!(validate_containment_startup(&cfg, true).is_err());
}

#[test]
fn validate_containment_git_urls_must_be_https() {
    use agentdesktop_core::config::{
        ContainmentStartupConfig, GitConfig, validate_containment_startup,
    };
    use std::path::PathBuf;

    let mut cfg = ContainmentStartupConfig {
        wsl: None,
        executor: PathBuf::from("C:\\wxc\\wxc-exec.exe"),
        egress: Default::default(),
        engine: Default::default(),
        egress_proxy: None,
        egress_upstream: None,
        git: Some(GitConfig {
            allow: vec!["https://github.com/org/".to_string()],
            push_allow: vec!["https://github.com/org/".to_string()],
            credentials: vec![],
            ssh: None,
        }),
    };

    // HTTPS URLs should pass
    assert!(validate_containment_startup(&cfg, true).is_ok());

    // HTTP URLs in allow should fail
    cfg.git = Some(GitConfig {
        allow: vec!["http://github.com/org/".to_string()],
        push_allow: vec![],
        credentials: vec![],
        ssh: None,
    });
    assert!(validate_containment_startup(&cfg, true).is_err());

    // SSH URLs in allow should fail
    cfg.git = Some(GitConfig {
        allow: vec!["git@github.com:org/repo.git".to_string()],
        push_allow: vec![],
        credentials: vec![],
        ssh: None,
    });
    assert!(validate_containment_startup(&cfg, true).is_err());

    // HTTP URLs in pushAllow should fail
    cfg.git = Some(GitConfig {
        allow: vec!["https://github.com/org/".to_string()],
        push_allow: vec!["http://github.com/org/".to_string()],
        credentials: vec![],
        ssh: None,
    });
    assert!(validate_containment_startup(&cfg, true).is_err());
}

/// A launch plan for the PR 4 gitconfig tests: fixed Windows paths, the
/// given paths existing, the given egress.
fn pr4_plan(
    egress: agentdesktop_core::config::ContainmentEgress,
    existing: &[&str],
) -> crate::launch::plan::LaunchPlan {
    let existing: Vec<String> = existing.iter().map(|path| (*path).to_owned()).collect();
    let exists = |path: &std::path::Path| {
        existing
            .iter()
            .any(|entry| std::path::Path::new(entry) == path)
    };
    let is_dir = |_: &std::path::Path| false;
    let input = crate::launch::LaunchInput {
        style: crate::launch::plan::PathStyle::Windows,
        host_proxy: None,
        launch_id: "0123456789abcdef".into(),
        executable: std::path::PathBuf::from(r"C:\Users\dev\.local\bin\claude.exe"),
        client_exe_dir: std::path::PathBuf::from(r"C:\lab\agentdesktop"),
        cwd: std::path::PathBuf::from(r"C:\ws"),
        args: vec![],
        home: std::path::PathBuf::from(r"C:\Users\dev"),
        state_dir: std::path::PathBuf::from(r"C:\Users\dev\state"),
        launch_dir: std::path::PathBuf::from(r"C:\Users\dev\state\launches\0123456789abcdef"),
        git_dir: None,
        program_files_claude: None,
        egress,
        relay_base_url: "http://127.0.0.1:4000/sandbox".into(),
        pairing: "test-pairing".into(),
        base_env: std::collections::BTreeMap::new(),
        ssh_enabled: false,
        exists: &exists,
        is_dir: &is_dir,
        console: crate::launch::plan::ConsolePlan::Window,
    };
    crate::launch::plan(&input, &crate::launch::profile::CLAUDE_CODE)
}

/// An upstream answering by path: `/org/hop<K>/...` redirects to
/// `hop<K+1>` until K reaches `target` (then 200 "ok"); with `escape`
/// the first redirect points outside the `/org/` prefix. Records paths.
async fn redirect_upstream(
    target: usize,
    escape: bool,
) -> (
    std::net::SocketAddr,
    Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = upstream.local_addr().unwrap();
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let record = seen.clone();
    let task = tokio::spawn(async move {
        loop {
            let (socket, _) = upstream.accept().await.unwrap();
            let record = record.clone();
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(socket),
                        service_fn(move |request: Request<Incoming>| {
                            let record = record.clone();
                            async move {
                                let path = request.uri().path().to_owned();
                                record.lock().unwrap().push(path.clone());
                                let hop: usize = path
                                    .split('/')
                                    .find_map(|segment| segment.strip_prefix("hop"))
                                    .and_then(|n| n.parse().ok())
                                    .unwrap_or(0);
                                let response = if hop < target {
                                    let location = if escape {
                                        "/elsewhere/repo.git/info/refs?service=git-upload-pack"
                                            .to_owned()
                                    } else {
                                        format!(
                                            "/org/hop{}/info/refs?service=git-upload-pack",
                                            hop + 1
                                        )
                                    };
                                    Response::builder()
                                        .status(StatusCode::FOUND)
                                        .header("location", location)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap()
                                } else {
                                    Response::new(Full::new(Bytes::from_static(b"ok")))
                                };
                                Ok::<_, Infallible>(response)
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    (address, seen, task)
}

/// A proxy whose git allowlist points at a local plain-HTTP stub: the
/// allow entry's scheme decides the connection scheme (production entries
/// are pinned to https by startup validation).
async fn git_proxy(
    allow: Vec<String>,
    egress_upstream: Option<url::Url>,
) -> (
    tempfile::TempDir,
    std::net::SocketAddr,
    SessionRegistry,
    sessions::Session,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
    let mut config = default_config();
    config.git = Some(agentdesktop_core::config::GitConfig {
        allow,
        push_allow: vec![],
        credentials: vec![],
        ssh: None,
    });
    config.egress_upstream = egress_upstream;
    let sessions = config.sessions.clone();
    let session = new_session(&sessions, "claude-code");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = listener.local_addr().unwrap();
    let proxy = tokio::spawn(serve(listener, state, config));
    (dir, proxy_address, sessions, session, proxy)
}

fn git_get(proxy: std::net::SocketAddr, path: &str, pairing: &str) -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::GET)
        .uri(format!("http://{proxy}{GIT_ROUTE}/{path}"))
        .header(PAIRING_HEADER, pairing)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

#[tokio::test]
async fn revocation_cuts_a_streaming_git_response() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(10), async {
        // The upstream sends the headers and a first pack chunk, then
        // holds the body open (a long transfer).
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let (hold_tx, mut hold_rx) = mpsc::channel::<()>(1);
        let upstream_task = tokio::spawn(async move {
            let (socket, _) = upstream.accept().await.unwrap();
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |_request: Request<Incoming>| {
                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
                        async move {
                            tokio::spawn(async move {
                                tx.send(Ok(Frame::data(Bytes::from_static(b"PACK-first"))))
                                    .await
                                    .unwrap();
                                // Never sends more; keeps the stream open.
                                std::future::pending::<()>().await;
                                drop(tx);
                            });
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .header("content-type", "application/x-git-upload-pack-result")
                                    .body(StreamBody::new(ReceiverStream::new(rx)))
                                    .unwrap(),
                            )
                        }
                    }),
                )
                .await;
            let _ = hold_rx.recv().await;
        });
        let (dir, proxy_address, sessions, session, proxy) =
            git_proxy(vec![format!("http://{upstream_address}/org/")], None).await;
        let client = http_client();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{GIT_ROUTE}/{upstream_address}/org/repo.git/git-upload-pack"
            ))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::from_static(b"0000")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, "PACK-first");
        assert!(sessions.revoke(&session.id));
        // The body ends (cleanly or with an error) instead of hanging.
        let _ = body.collect().await;
        let lines = logs.wait_for_lines(1).await;
        let line = lines.last().unwrap();
        assert_eq!(log_field(line, "outcome"), "canceled", "{line}");
        assert_eq!(log_field(line, "status"), "200", "{line}");
        proxy.abort();
        drop(hold_tx);
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// Credential injection tests
#[test]
fn credential_injection_longest_prefix_match() {
    use agentdesktop_core::config::GitCredentialEntry;

    let credentials = vec![
        GitCredentialEntry {
            url_prefix: "https://github.com/".to_string(),
            username: "user1".to_string(),
            secret: "secret1".to_string(),
        },
        GitCredentialEntry {
            url_prefix: "https://github.com/org/".to_string(),
            username: "user2".to_string(),
            secret: "secret2".to_string(),
        },
    ];

    let url = |text: &str| url::Url::parse(text).unwrap();
    // The more specific entry wins under its prefix ...
    let picked = select_git_credential(
        &credentials,
        &url("https://github.com/org/repo.git/info/refs"),
    );
    assert_eq!(picked.map(|entry| entry.username.as_str()), Some("user2"));
    // ... the broader one everywhere else on the host ...
    let picked = select_git_credential(
        &credentials,
        &url("https://github.com/other/repo.git/info/refs"),
    );
    assert_eq!(picked.map(|entry| entry.username.as_str()), Some("user1"));
    // ... a partial path element is not the longer prefix ...
    let picked = select_git_credential(
        &credentials,
        &url("https://github.com/organization/repo.git"),
    );
    assert_eq!(picked.map(|entry| entry.username.as_str()), Some("user1"));
    // ... and the order of the entries does not matter.
    let reversed: Vec<_> = credentials.iter().rev().cloned().collect();
    let picked = select_git_credential(&reversed, &url("https://github.com/org/repo.git"));
    assert_eq!(picked.map(|entry| entry.username.as_str()), Some("user2"));
}

#[test]
fn credential_injection_only_for_allowed_hosts() {
    use agentdesktop_core::config::{GitConfig, GitCredentialEntry};

    let git_config = GitConfig {
        allow: vec!["https://github.com/org/".to_string()],
        push_allow: vec![],
        credentials: vec![GitCredentialEntry {
            url_prefix: "https://github.com/".to_string(),
            username: "user".to_string(),
            secret: "secret".to_string(),
        }],
        ssh: None,
    };

    let url = |text: &str| url::Url::parse(text).unwrap();
    // Allowed destination: the (broader) credential entry applies.
    let picked = git_credential_for(
        &git_config,
        &url("https://github.com/org/repo.git/info/refs"),
    );
    assert_eq!(picked.map(|entry| entry.username.as_str()), Some("user"));
    // Same host, outside the allow prefix: the credential entry covers
    // it, but the allowlist gate comes first.
    assert!(
        git_credential_for(
            &git_config,
            &url("https://github.com/other/repo.git/info/refs")
        )
        .is_none()
    );
}

#[test]
fn credential_never_injected_for_non_allowed_host() {
    use agentdesktop_core::config::{GitConfig, GitCredentialEntry};

    let git_config = GitConfig {
        allow: vec!["https://allowed.example.com/".to_string()],
        push_allow: vec![],
        credentials: vec![GitCredentialEntry {
            url_prefix: "https://evil.example.com/".to_string(),
            username: "user".to_string(),
            secret: "secret".to_string(),
        }],
        ssh: None,
    };

    let url = |text: &str| url::Url::parse(text).unwrap();
    // The credential's own host is not allowlisted: never injected.
    assert!(
        git_credential_for(
            &git_config,
            &url("https://evil.example.com/repo.git/info/refs")
        )
        .is_none()
    );
    // The allowed host has no matching credential entry: nothing injected.
    assert!(
        git_credential_for(
            &git_config,
            &url("https://allowed.example.com/repo.git/info/refs")
        )
        .is_none()
    );
    // The same holds with an egress upstream configured: the gate is the
    // destination, not the leg (handle_git_request uses this selector on
    // both legs; git_leg_chains_to_the_egress_upstream pins the chained
    // header shape).
}

#[test]
fn git_credential_secret_never_serialized() {
    use agentdesktop_core::config::GitCredentialEntry;

    let entry = GitCredentialEntry {
        url_prefix: "https://github.com/".to_string(),
        username: "user".to_string(),
        secret: "supersecret".to_string(),
    };

    let json = serde_json::to_value(&entry).unwrap();
    assert!(
        json.get("secret").is_none(),
        "secret field must not be serialized"
    );
    assert_eq!(json.get("username").and_then(|v| v.as_str()), Some("user"));
}

// Gitconfig generation tests
#[test]
fn gitconfig_insteadof_rewrites_to_git_route() {
    let allow = vec![
        "https://github.com/org/".to_owned(),
        "https://git.example.com:8443/team".to_owned(),
    ];
    let contents = crate::launch::gitconfig_contents("pairing-x", 4000, &allow, &[], &[]);
    // One rewrite per allow entry, onto GIT_ROUTE on the loopback
    // listener; the authority is verbatim (port only when configured),
    // the value in git's quoted form.
    assert!(contents.contains(&format!(
        "[url \"http://127.0.0.1:4000{GIT_ROUTE}/github.com/org/\"]\n\tinsteadOf = \"https://github.com/org/\"\n"
    )), "{contents}");
    assert!(contents.contains(&format!(
        "[url \"http://127.0.0.1:4000{GIT_ROUTE}/git.example.com:8443/team\"]\n\tinsteadOf = \"https://git.example.com:8443/team\"\n"
    )), "{contents}");
    // ssh-form remotes of allowlisted hosts map to the refusal route.
    assert!(contents.contains(&format!(
        "[url \"http://127.0.0.1:4000{GIT_SSH_ROUTE}/github.com/\"]\n\tinsteadOf = ssh://github.com/\n\tinsteadOf = git@github.com:\n"
    )), "{contents}");
    // No allow entries: no rewrites at all.
    let empty = crate::launch::gitconfig_contents("pairing-x", 4000, &[], &[], &[]);
    assert!(!empty.contains("insteadOf"), "{empty}");
}

#[test]
fn gitconfig_pairing_scoped_to_loopback() {
    let pairing = "secret-session-pairing-value";
    let allow = vec!["https://github.com/org/".to_owned()];
    let contents = crate::launch::gitconfig_contents(pairing, 4123, &allow, &[], &[]);
    // The pairing appears exactly once, as the extraHeader of the
    // url-matched loopback section; never in a global http section
    // (which git would send to every remote).
    assert_eq!(contents.matches(pairing).count(), 1, "{contents}");
    let section = "[http \"http://127.0.0.1:4123/\"]\n";
    let start = contents.find(section).expect("loopback http section");
    let body = &contents[start + section.len()..];
    let body = &body[..body.find("\n[").unwrap_or(body.len())];
    assert!(
        body.contains(&format!("\textraHeader = {PAIRING_HEADER}: {pairing}\n")),
        "{contents}"
    );
    assert!(!contents.contains("[http]"), "{contents}");
}

#[test]
fn gitconfig_proxy_bypass() {
    let contents = crate::launch::gitconfig_contents(
        "p",
        4000,
        &["https://github.com/org/".to_owned()],
        &[],
        &[],
    );
    let section = "[http \"http://127.0.0.1:4000/\"]\n";
    let start = contents.find(section).expect("loopback http section");
    let body = &contents[start + section.len()..];
    let body = &body[..body.find("\n[").unwrap_or(body.len())];
    assert!(body.lines().any(|line| line == "\tproxy ="), "{contents}");
    // Url-scoped only: no global proxy override is written.
    assert_eq!(contents.matches("proxy =").count(), 1, "{contents}");
}

#[test]
fn gitconfig_credential_helper_emptied() {
    let contents = crate::launch::gitconfig_contents(
        "p",
        4000,
        &["https://github.com/org/".to_owned()],
        &[],
        &[],
    );
    // The empty helper entry is the first (and only) credential.helper
    // value, resetting Git for Windows' system `helper=manager`.
    let section = contents
        .find("[credential]\n\thelper =\n")
        .expect("empty credential.helper");
    assert_eq!(contents.matches("helper").count(), 1, "{contents}");
    assert!(
        contents.find("[url").is_none_or(|url| section < url),
        "{contents}"
    );
}

#[test]
fn gitconfig_identity_allowlist() {
    // The allowlist and which key is read with --get-all.
    assert_eq!(
        crate::launch::GIT_IDENTITY_KEYS,
        &[
            ("user.name", false),
            ("user.email", false),
            ("user.signingkey", false),
            ("commit.gpgsign", false),
            ("core.longpaths", false),
            ("safe.directory", true),
        ]
    );
    let identity = vec![
        ("user.name".to_owned(), vec!["Dev User".to_owned()]),
        ("user.email".to_owned(), vec!["dev@example.com".to_owned()]),
        ("commit.gpgsign".to_owned(), vec!["true".to_owned()]),
        (
            "safe.directory".to_owned(),
            vec!["C:/ws/a".to_owned(), "C:/ws/b".to_owned()],
        ),
    ];
    let contents = crate::launch::gitconfig_contents("p", 4000, &[], &identity, &[]);
    assert!(
        contents.contains("[user]\n\tname = \"Dev User\"\n"),
        "{contents}"
    );
    assert!(
        contents.contains("[user]\n\temail = \"dev@example.com\"\n"),
        "{contents}"
    );
    assert!(
        contents.contains("[commit]\n\tgpgsign = \"true\"\n"),
        "{contents}"
    );
    // Every value of the multi-valued key is kept.
    assert!(
        contents.contains("[safe]\n\tdirectory = \"C:/ws/a\"\n\tdirectory = \"C:/ws/b\"\n"),
        "{contents}"
    );
    // A value that could break out of its line is dropped, not written.
    let hostile = vec![(
        "user.name".to_owned(),
        vec!["x\n[alias]\n\tco = !evil".to_owned()],
    )];
    let contents = crate::launch::gitconfig_contents("p", 4000, &[], &hostile, &[]);
    assert!(!contents.contains("[alias]"), "{contents}");
}

#[test]
fn gitconfig_file_lifecycle() {
    let state_dir = tempfile::tempdir().unwrap();
    let launch_dir = state_dir.path().join("launches").join("0123456789abcdef");
    crate::launch::create_launch_dir(&launch_dir).unwrap();
    let path = crate::launch::generate_gitconfig(
        &launch_dir,
        "pairing-x",
        SocketAddr::from(([127, 0, 0, 1], 4000)),
        &["https://github.com/org/".to_owned()],
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(path, launch_dir.join("git_config"));
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("pairing-x")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // The sweep removes it secrets-first even when the box does not end
    // (the launch directory itself is kept for a live pid).
    std::fs::write(launch_dir.join("pid"), "1 2").unwrap();
    crate::launch::sweep(state_dir.path(), &|_, _| true, &|_, _| {}).unwrap();
    assert!(launch_dir.is_dir());
    assert!(
        !path.exists(),
        "git_config is in the secrets-first sweep list"
    );
}

#[test]
fn gitconfig_env_injection() {
    for egress in [
        agentdesktop_core::config::ContainmentEgress::Deny,
        agentdesktop_core::config::ContainmentEgress::Allow,
    ] {
        let plan = pr4_plan(egress, &[]);
        assert_eq!(
            plan.env.get("GIT_CONFIG_GLOBAL").map(String::as_str),
            Some(r"C:\Users\dev\state\launches\0123456789abcdef\git_config")
        );
        assert_eq!(
            plan.env.get("GIT_TERMINAL_PROMPT").map(String::as_str),
            Some("0")
        );
        // AC 2a (v5): no proxy environment variables.
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "no_proxy",
        ] {
            assert!(!plan.env.contains_key(key), "{key}");
        }
    }
}

#[test]
fn gitconfig_real_paths_denied() {
    // `~/.gitconfig` is always denied (parent $HOME always exists); never granted.
    // XDG config is only denied when its parent exists (MXC parent rule).
    for existing in [
        vec![],
        vec![
            r"C:\Users\dev\.gitconfig",
            r"C:\Users\dev\.config\git\config",
        ],
    ] {
        let plan = pr4_plan(
            agentdesktop_core::config::ContainmentEgress::Deny,
            &existing,
        );
        // `~/.gitconfig` is always denied.
        assert!(
            plan.denied
                .contains(&std::path::PathBuf::from(r"C:\Users\dev\.gitconfig")),
            "~/.gitconfig denied"
        );
        assert!(
            !plan
                .readonly
                .contains(&std::path::PathBuf::from(r"C:\Users\dev\.gitconfig")),
            "~/.gitconfig not granted"
        );
        // XDG config is not denied when parent doesn't exist (pr4_plan has
        // is_dir returning false, so `~/.config/git` never exists).
        assert!(
            !plan.denied.contains(&std::path::PathBuf::from(
                r"C:\Users\dev\.config\git\config"
            )),
            "XDG config not denied when parent absent"
        );
        assert!(
            !plan.readonly.contains(&std::path::PathBuf::from(
                r"C:\Users\dev\.config\git\config"
            )),
            "XDG config not granted"
        );
        // The generated file is granted read-only: exactly the file.
        let generated =
            std::path::PathBuf::from(r"C:\Users\dev\state\launches\0123456789abcdef\git_config");
        assert!(plan.readonly.contains(&generated));
        assert!(!plan.readonly.iter().any(|path| path
            == &std::path::PathBuf::from(r"C:\Users\dev\state\launches\0123456789abcdef")));
    }
}

// Redirect policy tests
#[tokio::test]
async fn redirect_follows_in_prefix_to_3_hops() {
    // Three in-prefix redirects are followed; the 4th request answers 200.
    tokio::time::timeout(Duration::from_secs(10), async {
        let (upstream, seen, upstream_task) = redirect_upstream(3, false).await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{upstream}/org/")], None).await;
        let client = http_client();
        let response = client
            .request(git_get(
                proxy_address,
                &format!("{upstream}/org/hop0/info/refs?service=git-upload-pack"),
                &session.pairing,
            ))
            .await
            .unwrap();
        assert!(
            !response.status().is_redirection(),
            "a 3xx is never relayed"
        );
        assert!(!response.headers().contains_key("location"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "ok"
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 4, "{seen:?}");
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn redirect_refuses_4th_hop() {
    // A 4th redirect is refused, not followed (4 upstream requests, no 5th).
    tokio::time::timeout(Duration::from_secs(10), async {
        let (upstream, seen, upstream_task) = redirect_upstream(4, false).await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{upstream}/org/")], None).await;
        let client = http_client();
        let response = client
            .request(git_get(
                proxy_address,
                &format!("{upstream}/org/hop0/info/refs?service=git-upload-pack"),
                &session.pairing,
            ))
            .await
            .unwrap();
        assert!(
            !response.status().is_redirection(),
            "a 3xx is never relayed"
        );
        assert!(!response.headers().contains_key("location"));
        let (status, code, _) = refusal(response).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "git_host_not_allowed")
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 4, "{seen:?}");
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn redirect_refuses_out_of_prefix() {
    // A redirect leaving the allow entry's prefix is refused, never followed.
    tokio::time::timeout(Duration::from_secs(10), async {
        let (upstream, seen, upstream_task) = redirect_upstream(1, true).await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{upstream}/org/")], None).await;
        let client = http_client();
        let response = client
            .request(git_get(
                proxy_address,
                &format!("{upstream}/org/hop0/info/refs?service=git-upload-pack"),
                &session.pairing,
            ))
            .await
            .unwrap();
        assert!(
            !response.status().is_redirection(),
            "a 3xx is never relayed"
        );
        assert!(!response.headers().contains_key("location"));
        let (status, code, _) = refusal(response).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "git_host_not_allowed")
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn redirect_never_relayed_to_box() {
    // One redirect: the box sees only the followed 200.
    tokio::time::timeout(Duration::from_secs(10), async {
        let (upstream, seen, upstream_task) = redirect_upstream(1, false).await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{upstream}/org/")], None).await;
        let client = http_client();
        let response = client
            .request(git_get(
                proxy_address,
                &format!("{upstream}/org/hop0/info/refs?service=git-upload-pack"),
                &session.pairing,
            ))
            .await
            .unwrap();
        assert!(
            !response.status().is_redirection(),
            "a 3xx is never relayed"
        );
        assert!(!response.headers().contains_key("location"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "ok"
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// Revocation tests
#[tokio::test]
async fn revocation_aborts_inflight_git_request() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(10), async {
        // An upstream that accepts and never answers: the git request is
        // in flight until revocation aborts it.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (socket, _) = upstream.accept().await.unwrap();
                held.push(socket);
            }
        });
        let (dir, proxy_address, sessions, session, proxy) =
            git_proxy(vec![format!("http://{upstream_address}/org/")], None).await;
        let client = http_client();
        let pending = tokio::spawn({
            let client = client.clone();
            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{proxy_address}{GIT_ROUTE}/{upstream_address}/org/repo.git/git-upload-pack"))
                .header(PAIRING_HEADER, &*session.pairing)
                .body(Full::new(Bytes::from_static(b"0000")))
                .unwrap();
            async move { client.request(request).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!pending.is_finished(), "the request is in flight");
        assert!(sessions.revoke(&session.id));
        let response = pending.await.unwrap();
        let (status, code, _) = refusal(response).await;
        assert_eq!((status, code.as_str()), (StatusCode::FORBIDDEN, "pairing_invalid"));
        let lines = logs.wait_for_lines(1).await;
        let line = lines.last().unwrap();
        assert_eq!(log_field(line, "outcome"), "canceled", "{line}");
        assert_eq!(log_field(line, "session"), session.id, "{line}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(logs.sandbox_lines().len(), 1, "exactly one line for the aborted request");
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// Log shape tests
#[tokio::test]
async fn git_request_log_has_host_and_decision() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(10), async {
        let client = http_client();
        // allow (direct leg) and refuse, on one proxy.
        let (direct, _seen, direct_task) = recording_upstream().await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{direct}/org/")], None).await;
        let path = format!("{direct}/org/repo.git/info/refs?service=git-upload-pack");
        let response = client
            .request(git_get(proxy_address, &path, &session.pairing))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let _ = response.into_body().collect().await;
        let lines = logs.wait_for_lines(1).await;
        assert_eq!(
            log_field(&lines[0], "host"),
            direct.to_string(),
            "{}",
            lines[0]
        );
        assert_eq!(log_field(&lines[0], "decision"), "allow", "{}", lines[0]);
        assert_eq!(log_field(&lines[0], "status"), "200", "{}", lines[0]);
        assert_eq!(log_field(&lines[0], "session"), session.id, "{}", lines[0]);
        assert_eq!(
            lines[0].matches(" session=").count(),
            1,
            "session id once: {}",
            lines[0]
        );
        let path = "evil.com/repo.git/info/refs?service=git-upload-pack";
        let response = client
            .request(git_get(proxy_address, path, &session.pairing))
            .await
            .unwrap();
        assert_eq!(refusal(response).await.1, "git_host_not_allowed");
        let lines = logs.wait_for_lines(2).await;
        assert_eq!(log_field(&lines[1], "host"), "evil.com", "{}", lines[1]);
        assert_eq!(log_field(&lines[1], "decision"), "refuse", "{}", lines[1]);
        assert_eq!(
            log_field(&lines[1], "code"),
            "git_host_not_allowed",
            "{}",
            lines[1]
        );
        // The query string never reaches the log.
        assert!(!lines[1].contains("service="), "{}", lines[1]);
        proxy.abort();
        direct_task.abort();
        drop(dir);

        // upstream (chained leg).
        let (egress, _seen, egress_task) = recording_upstream().await;
        let (dir, proxy_address, _sessions, session, proxy) = git_proxy(
            vec!["https://github.com/org/".to_owned()],
            Some(url::Url::parse(&format!("http://{egress}/")).unwrap()),
        )
        .await;
        let path = "github.com/org/repo.git/info/refs?service=git-upload-pack";
        let response = client
            .request(git_get(proxy_address, path, &session.pairing))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let _ = response.into_body().collect().await;
        let lines = logs.wait_for_lines(3).await;
        assert_eq!(log_field(&lines[2], "host"), "github.com", "{}", lines[2]);
        assert_eq!(log_field(&lines[2], "decision"), "upstream", "{}", lines[2]);
        proxy.abort();
        egress_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_request_log_has_host_and_decision() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(10), async {
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let config = default_config();
        let session = new_session(&config.sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("{}:", session.pairing));
        let (status, _) = raw_http(
            proxy_address,
            format!("CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 403);
        let lines = logs.wait_for_lines(1).await;
        let line = &lines[0];
        assert_eq!(log_field(line, "method"), "CONNECT", "{line}");
        assert_eq!(log_field(line, "host"), "github.com:443", "{line}");
        assert_eq!(log_field(line, "decision"), "refuse", "{line}");
        assert_eq!(log_field(line, "code"), "egress_not_supported", "{line}");
        assert_eq!(log_field(line, "session"), session.id, "{line}");
        // The pairing never reaches the log.
        assert!(!logs.text().contains(&*session.pairing));
        assert!(!logs.text().contains(&auth));
        proxy.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

/// PR 5 AC 6: the refusal route keeps serving ssh-form remotes of
/// `git.allow` hosts that are not ssh hosts, with the new message and no
/// stale PR reference, for fetch and push alike.
#[tokio::test]
async fn ssh_refusal_route_names_the_ssh_hosts_setting() {
    const NEW_MESSAGE: &str = "ERR ssh remotes are not enabled for this host; use the https remote or add the host to daemon.containment.git.ssh.hosts";
    tokio::time::timeout(Duration::from_secs(10), async {
        let client = http_client();
        let (direct, _seen, direct_task) = recording_upstream().await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{direct}/org/")], None).await;
        for service in ["git-upload-pack", "git-receive-pack"] {
            let ssh = Request::builder()
                .method(Method::GET)
                .uri(format!("http://{proxy_address}{GIT_SSH_ROUTE}/github.com/org/repo.git/info/refs?service={service}"))
                .header(PAIRING_HEADER, &*session.pairing)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let response = client.request(ssh).await.unwrap();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let body = String::from_utf8_lossy(&body);
            assert!(body.contains(NEW_MESSAGE), "{service}: {body}");
            assert!(!body.contains("PR 5"), "{service}: {body}");
        }
        proxy.abort();
        direct_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn log_outcome_values_unchanged() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(10), async {
        let client = http_client();
        let (direct, _seen, direct_task) = recording_upstream().await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{direct}/org/")], None).await;
        // allowed fetch, refused host, refused dumb protocol, refused push
        // (pkt-line ERR), ssh refusal route, CONNECT refusal.
        for path in [
            format!("{direct}/org/repo.git/info/refs?service=git-upload-pack"),
            "evil.com/repo.git/info/refs?service=git-upload-pack".to_owned(),
            format!("{direct}/org/repo.git/info/refs"),
            format!("{direct}/org/repo.git/info/refs?service=git-receive-pack"),
        ] {
            let response = client.request(git_get(proxy_address, &path, &session.pairing)).await.unwrap();
            let _ = response.into_body().collect().await;
        }
        let ssh = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{proxy_address}{GIT_SSH_ROUTE}/github.com/org/repo.git/info/refs?service=git-upload-pack"))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let response = client.request(ssh).await.unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("ERR ssh remotes are not enabled for this host; use the https remote or add the host to daemon.containment.git.ssh.hosts"));
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("{}:", session.pairing));
        raw_http(
            proxy_address,
            format!("CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"),
        )
        .await;
        let lines = logs.wait_for_lines(6).await;
        for line in &lines {
            let outcome = log_field(line, "outcome");
            assert!(["complete", "aborted", "canceled"].contains(&outcome.as_str()), "{line}");
            let decision = log_field(line, "decision");
            assert!(["allow", "refuse", "upstream"].contains(&decision.as_str()), "{line}");
        }
        proxy.abort();
        direct_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// Default flip warn test
#[tokio::test]
async fn explicit_egress_allow_warns_at_launch() {
    let (logs, _guard) = capture_logs();
    // The launch path calls this once per launch (start_launch); deny,
    // the default, is silent.
    crate::launch::warn_on_open_egress(agentdesktop_core::config::ContainmentEgress::Deny);
    assert!(!logs.text().contains("egress allow"), "{}", logs.text());
    crate::launch::warn_on_open_egress(agentdesktop_core::config::ContainmentEgress::Allow);
    let text = logs.text();
    let line = text
        .lines()
        .find(|line| line.contains("egress allow: the box has unrestricted outbound"))
        .unwrap_or_else(|| panic!("no warn line in {text}"));
    assert!(line.contains("WARN"), "{line}");
    assert_eq!(text.matches("egress allow:").count(), 1);
}

// Prefix edge cases from AC 5
#[test]
fn prefix_matching_exact_on_configured() {
    let url = |text: &str| url::Url::parse(text).unwrap();
    let prefix = "https://github.com/org/";
    assert!(git_prefix_matches(
        prefix,
        &url("https://github.com/org/repo.git/info/refs")
    ));
    // A partial path element is not a match ...
    assert!(!git_prefix_matches(
        prefix,
        &url("https://github.com/organization/repo.git")
    ));
    // ... nor is the prefix appearing deeper in the path (a repo segment).
    assert!(!git_prefix_matches(
        prefix,
        &url("https://github.com/other/org/repo.git")
    ));
    // Path matching is case-sensitive, like the gateway's PathPrefix.
    assert!(!git_prefix_matches(
        prefix,
        &url("https://github.com/Org/repo.git")
    ));
    // Another host never matches.
    assert!(!git_prefix_matches(
        prefix,
        &url("https://github.com.evil.example/org/repo.git")
    ));
}

#[test]
fn prefix_matching_case_insensitive_host() {
    let url = |text: &str| url::Url::parse(text).unwrap();
    assert!(git_prefix_matches(
        "https://GitHub.COM/org/",
        &url("https://github.com/org/repo.git")
    ));
    assert!(git_prefix_matches(
        "https://github.com/org/",
        &url("https://GITHUB.com/org/repo.git")
    ));
}

#[test]
fn prefix_matching_default_port_handled() {
    let url = |text: &str| url::Url::parse(text).unwrap();
    assert!(git_prefix_matches(
        "https://github.com:443/org/",
        &url("https://github.com/org/repo.git")
    ));
    assert!(git_prefix_matches(
        "https://github.com/org/",
        &url("https://github.com:443/org/repo.git")
    ));
    assert!(!git_prefix_matches(
        "https://github.com:8443/org/",
        &url("https://github.com/org/repo.git")
    ));
    assert!(!git_prefix_matches(
        "https://github.com/org/",
        &url("https://github.com:8443/org/repo.git")
    ));
    assert!(git_prefix_matches(
        "https://git.example.com:8443/team/",
        &url("https://git.example.com:8443/team/x.git")
    ));
}

#[test]
fn prefix_matching_trailing_slash_normalized() {
    let url = |text: &str| url::Url::parse(text).unwrap();
    for prefix in ["https://github.com/org", "https://github.com/org/"] {
        assert!(
            git_prefix_matches(prefix, &url("https://github.com/org/repo.git")),
            "{prefix}"
        );
        assert!(
            git_prefix_matches(prefix, &url("https://github.com/org")),
            "{prefix}"
        );
        assert!(
            git_prefix_matches(prefix, &url("https://github.com/org/")),
            "{prefix}"
        );
        assert!(
            !git_prefix_matches(prefix, &url("https://github.com/orgx/repo.git")),
            "{prefix}"
        );
    }
}
// Delta fix-round tests (2026-10-21)

// T1a (F1): a redirect may not change the allow entry's scheme.
#[test]
fn git_redirect_stays_in_requires_same_scheme() {
    let url = |text: &str| url::Url::parse(text).unwrap();
    assert!(!git_redirect_stays_in(
        "https://github.com/org/",
        &url("http://github.com:443/org/r.git/info/refs")
    ));
    assert!(!git_redirect_stays_in(
        "https://git.corp:8443/org/",
        &url("http://git.corp:8443/org/r")
    ));
    assert!(git_redirect_stays_in(
        "https://github.com/org/",
        &url("https://github.com/org/r.git/info/refs")
    ));
    assert!(!git_redirect_stays_in(
        "https://github.com/org/",
        &url("https://github.com/other/r.git")
    ));
}

// T1b (F1): a scheme-changing redirect is refused end to end, never
// followed (at 833e878c it was followed: 502 with the https hop attempted).
#[tokio::test]
async fn git_redirect_scheme_change_refused() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stub = upstream.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        let upstream_task = tokio::spawn(async move {
            loop {
                let (socket, _) = upstream.accept().await.unwrap();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(socket),
                            service_fn(move |_request: Request<Incoming>| {
                                let counter = counter.clone();
                                async move {
                                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::FOUND)
                                            .header(
                                                "location",
                                                format!("https://{stub}/org/r.git/info/refs?service=git-upload-pack"),
                                            )
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{stub}/org/")], None).await;
        let client = http_client();
        let response = client
            .request(git_get(
                proxy_address,
                &format!("{stub}/org/r.git/info/refs?service=git-upload-pack"),
                &session.pairing,
            ))
            .await
            .unwrap();
        let (status, code, _) = refusal(response).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "git_host_not_allowed")
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// T2a (F3, adv M3): a push to a fetch-only remote answers git's own
// pkt-line ERR envelope on both legs, and nothing reaches the upstream.
#[tokio::test]
async fn push_to_fetch_only_remote_answers_pkt_line_err() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (up, seen, upstream_task) = recording_upstream().await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{up}/org/")], None).await;
        let client = http_client();
        let line = format!("ERR push to {up} is not allowed by daemon.containment.git.pushAllow\n");
        let expected = format!("{:04x}{line}", line.len() + 4);
        // Discovery leg.
        let response = client
            .request(git_get(
                proxy_address,
                &format!("{up}/org/r.git/info/refs?service=git-receive-pack"),
                &session.pairing,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "application/x-git-receive-pack-advertisement"
        );
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            expected.as_bytes()
        );
        // RPC leg.
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{GIT_ROUTE}/{up}/org/r.git/git-receive-pack"
            ))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::from_static(b"0000")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "application/x-git-receive-pack-result"
        );
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            expected.as_bytes()
        );
        assert_eq!(seen.lock().unwrap().len(), 0);
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// T2b (F3): a pushAllow-listed remote's push RPC reaches the upstream.
#[tokio::test]
async fn push_allowed_remote_reaches_upstream() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (up, seen, upstream_task) = recording_upstream().await;
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let mut config = default_config();
        config.git = Some(agentdesktop_core::config::GitConfig {
            allow: vec![format!("http://{up}/org/")],
            push_allow: vec![format!("http://{up}/org/")],
            credentials: vec![],
            ssh: None,
        });
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "test-client");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{GIT_ROUTE}/{up}/org/r.git/git-receive-pack"
            ))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::from_static(b"0000")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen.len(),
            1,
            "{:?}",
            seen.iter().map(|s| &s.uri).collect::<Vec<_>>()
        );
        assert_eq!(seen[0].uri, "/org/r.git/git-receive-pack");
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// T3 (F2, adv M1): gitconfig values are written in git's quoted form, so
// Windows paths, `;` and `"` survive git's value parser.
#[test]
fn gitconfig_values_are_quoted() {
    let identity = vec![
        (
            "user.signingkey".to_owned(),
            vec![r"C:\Users\dev\.ssh\id.pub".to_owned()],
        ),
        ("user.name".to_owned(), vec!["Max ; Mustermann".to_owned()]),
        ("user.email".to_owned(), vec![r#"a"b@x"#.to_owned()]),
    ];
    let contents = crate::launch::gitconfig_contents("p", 4000, &[], &identity, &[]);
    assert!(
        contents.contains(r#"signingkey = "C:\\Users\\dev\\.ssh\\id.pub""#),
        "{contents}"
    );
    assert!(
        contents.contains(r#"name = "Max ; Mustermann""#),
        "{contents}"
    );
    assert!(contents.contains(r#"email = "a\"b@x""#), "{contents}");
}

// T4 (F4, adv minor 8): a host-only allow entry maps without a `//` path.
#[test]
fn gitconfig_host_only_entry_has_no_double_slash() {
    let allow = vec!["https://github.com".to_owned()];
    let contents = crate::launch::gitconfig_contents("p", 4000, &allow, &[], &[]);
    assert!(
        contents.contains(&format!(
            "[url \"http://127.0.0.1:4000{GIT_ROUTE}/github.com\"]\n\tinsteadOf = \"https://github.com\"\n"
        )),
        "{contents}"
    );
    assert!(
        !contents.contains(&format!("{GIT_ROUTE}/github.com/\"")),
        "{contents}"
    );
}

// T7 (M5b): the longest-prefix credential is selected per destination,
// end to end on the chained leg.
#[tokio::test]
async fn credential_selected_per_prefix_end_to_end() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (up, seen, upstream_task) = recording_upstream().await;
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let mut config = default_config();
        config.git = Some(agentdesktop_core::config::GitConfig {
            allow: vec![
                "https://github.com/org/".to_owned(),
                "https://github.com/team/".to_owned(),
            ],
            push_allow: vec![],
            credentials: vec![
                agentdesktop_core::config::GitCredentialEntry {
                    url_prefix: "https://github.com/org/".to_owned(),
                    username: "u1".to_owned(),
                    secret: "s1".to_owned(),
                },
                agentdesktop_core::config::GitCredentialEntry {
                    url_prefix: "https://github.com/org/deep/".to_owned(),
                    username: "u2".to_owned(),
                    secret: "s2".to_owned(),
                },
            ],
            ssh: None,
        });
        config.egress_upstream = Some(url::Url::parse(&format!("http://{up}/")).unwrap());
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "test-client");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();
        for path in [
            "github.com/team/r.git/info/refs?service=git-upload-pack",
            "github.com/org/r.git/info/refs?service=git-upload-pack",
            "github.com/org/deep/r.git/info/refs?service=git-upload-pack",
        ] {
            let response = client
                .request(git_get(proxy_address, path, &session.pairing))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 3);
        let basic = |user: &str, secret: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{secret}"))
            )
        };
        assert!(
            !seen[0].headers.contains_key(AUTHORIZATION),
            "no entry matches /team/"
        );
        assert_eq!(seen[1].headers[AUTHORIZATION], basic("u1", "s1").as_str());
        assert_eq!(seen[2].headers[AUTHORIZATION], basic("u2", "s2").as_str());
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// T8 (M7b): a redirect into ANOTHER allow entry's prefix is still
// refused — the gate is the matched entry, not the whole allowlist.
#[tokio::test]
async fn redirect_refuses_other_allow_entry() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (up, seen, upstream_task) = redirect_upstream(1, true).await;
        let (dir, proxy_address, _sessions, session, proxy) = git_proxy(
            vec![
                format!("http://{up}/org/"),
                format!("http://{up}/elsewhere/"),
            ],
            None,
        )
        .await;
        let client = http_client();
        let response = client
            .request(git_get(
                proxy_address,
                &format!("{up}/org/hop0/info/refs?service=git-upload-pack"),
                &session.pairing,
            ))
            .await
            .unwrap();
        let (status, code, _) = refusal(response).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "git_host_not_allowed")
        );
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// T9 (M14): an Authorization header the box sends is never forwarded.
#[tokio::test]
async fn box_authorization_never_forwarded() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (up, seen, upstream_task) = recording_upstream().await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{up}/org/")], None).await;
        let client = http_client();
        let mut request = git_get(
            proxy_address,
            &format!("{up}/org/r.git/info/refs?service=git-upload-pack"),
            &session.pairing,
        );
        request.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_static("Basic Ym94OmNyZWQ="),
        );
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert!(
            !seen[0].headers.contains_key(AUTHORIZATION),
            "{:?}",
            seen[0].headers
        );
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// T10 (M27): the loopback Host gate still guards the git route.
#[tokio::test]
async fn git_route_keeps_host_loopback_gate() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (up, seen, upstream_task) = recording_upstream().await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{up}/org/")], None).await;
        let client = http_client();
        let mut request = git_get(
            proxy_address,
            &format!("{up}/org/r.git/info/refs?service=git-upload-pack"),
            &session.pairing,
        );
        request
            .headers_mut()
            .insert(HOST, HeaderValue::from_static("evil.example"));
        let response = client.request(request).await.unwrap();
        let (status, code, _) = refusal(response).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "host_not_allowed")
        );
        assert_eq!(seen.lock().unwrap().len(), 0);
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// T11 (M28b): a git request body over the cap is refused before any
// upstream contact.
#[tokio::test]
async fn git_body_over_cap_refused() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (up, seen, upstream_task) = recording_upstream().await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{up}/org/")], None).await;
        let client = http_client();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{GIT_ROUTE}/{up}/org/r.git/git-upload-pack"
            ))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::from(vec![b'0'; MAX_REQUEST_BODY + 1])))
            .unwrap();
        let response = client.request(request).await.unwrap();
        let (status, code, _) = refusal(response).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::PAYLOAD_TOO_LARGE, "body_too_large")
        );
        assert_eq!(seen.lock().unwrap().len(), 0);
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// T12 (M23): DV-6 — a smart-HTTP path with the wrong method is refused.
#[tokio::test]
async fn git_wrong_method_refused() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (up, seen, upstream_task) = recording_upstream().await;
        let (dir, proxy_address, _sessions, session, proxy) =
            git_proxy(vec![format!("http://{up}/org/")], None).await;
        let client = http_client();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{GIT_ROUTE}/{up}/org/r.git/info/refs?service=git-upload-pack"
            ))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::from_static(b"0000")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        let (status, code, _) = refusal(response).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "git_host_not_allowed")
        );
        assert_eq!(seen.lock().unwrap().len(), 0);
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// T13 (F7, DV-7): a push RPC's 503 is never retried — it surfaces on the
// first answer and the upstream saw exactly one request.
#[tokio::test]
async fn push_rpc_503_is_not_retried() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (up, hits, upstream_task) = scripted_upstream(vec![503, 200]).await;
        let (dir, state) = request_source_state(SocketAddr::from(([127, 0, 0, 1], 0))).await;
        let mut config = default_config();
        config.git = Some(agentdesktop_core::config::GitConfig {
            allow: vec!["https://github.com/org/".to_owned()],
            push_allow: vec!["https://github.com/org/".to_owned()],
            credentials: vec![],
            ssh: None,
        });
        config.egress_upstream = Some(url::Url::parse(&format!("http://{up}/")).unwrap());
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "test-client");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let proxy = tokio::spawn(serve(listener, state, config));
        let client = http_client();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{GIT_ROUTE}/github.com/org/r.git/git-receive-pack"
            ))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(Full::new(Bytes::from_static(b"0000")))
            .unwrap();
        let response = client.request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// T14 (F6, adv minor 10): a session revoked while the request body is
// still being collected sends nothing upstream. This pins the revocation
// watch during body collect; the `biased` ordering itself is not
// observable from the current-thread test runtime.
/// A request body streamed from an mpsc channel (T14).
type ChannelBody = StreamBody<ReceiverStream<Result<Frame<Bytes>, Infallible>>>;

#[tokio::test]
async fn revocation_during_body_upload_sends_nothing_upstream() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(10), async {
        let (up, seen, upstream_task) = recording_upstream().await;
        let (dir, proxy_address, sessions, session, proxy) =
            git_proxy(vec![format!("http://{up}/org/")], None).await;
        let client: Client<HttpConnector, ChannelBody> =
            Client::builder(TokioExecutor::new()).build_http();
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(2);
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{proxy_address}{GIT_ROUTE}/{up}/org/r.git/git-upload-pack"
            ))
            .header(PAIRING_HEADER, &*session.pairing)
            .body(StreamBody::new(ReceiverStream::new(rx)))
            .unwrap();
        let pending = tokio::spawn({
            let client = client.clone();
            async move { client.request(request).await.unwrap() }
        });
        tx.send(Ok(Frame::data(Bytes::from_static(b"0032want "))))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(sessions.revoke(&session.id));
        let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"0000")))).await;
        drop(tx);
        let response = pending.await.unwrap();
        let (status, code, _) = refusal(response).await;
        assert_eq!(
            (status, code.as_str()),
            (StatusCode::FORBIDDEN, "pairing_invalid")
        );
        assert_eq!(
            seen.lock().unwrap().len(),
            0,
            "nothing reached the upstream"
        );
        let lines = logs.wait_for_lines(1).await;
        let line = lines.last().unwrap();
        assert_eq!(log_field(line, "outcome"), "canceled", "{line}");
        proxy.abort();
        upstream_task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// ===========================================================================
// Outbound traffic through the egress gateway (`egress: gateway`).
//
// The gateway is a plain-HTTP stand-in on loopback (`GatewayStub`); TLS to
// the gateway is a lab item. Credentials: the OIDC state answers "identity"
// as a freshly fetched credential; the controller-JWT state takes a seeded
// cache entry, which stands in for a cached credential.
// ===========================================================================

#[derive(Clone)]
enum StubReply {
    /// `HTTP/1.1 <status>` with an empty body; the connection stays open.
    Status(u16),
    /// `HTTP/1.1 <status>` with a body.
    Body(u16, &'static str),
    /// `200`, then echo every byte until either side closes.
    Tunnel,
    /// Accept, read the head, never answer.
    Silent,
}

struct GatewayStub {
    address: SocketAddr,
    /// Every request head received (request line and headers, CRLF-joined).
    heads: Arc<std::sync::Mutex<Vec<String>>>,
    connections: Arc<std::sync::atomic::AtomicUsize>,
    /// Tunnels that ended on the stub's side.
    tunnels_closed: Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for GatewayStub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl GatewayStub {
    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }

    fn requests(&self) -> usize {
        self.heads.lock().unwrap().len()
    }

    fn connections(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn tunnels_closed(&self) -> usize {
        self.tunnels_closed
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The values of the header `name` (any case) in request `index`.
    fn header_values(&self, index: usize, name: &str) -> Vec<String> {
        header_values(&self.heads()[index], name)
    }
}

fn header_values(head: &str, name: &str) -> Vec<String> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
        .collect()
}

fn header_names(head: &str) -> Vec<String> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(key, _)| key.trim().to_ascii_lowercase())
        .collect()
}

async fn read_head_bytes(stream: &mut TcpStream) -> Option<String> {
    let mut buffer = Vec::new();
    let mut byte = [0u8; 1];
    while !buffer.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(1) => buffer.push(byte[0]),
            _ => return None,
        }
    }
    String::from_utf8(buffer).ok()
}

/// Replies come from `script` in order; the last one repeats.
async fn gateway_stub(script: Vec<StubReply>) -> GatewayStub {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let heads: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let connections = Arc::new(AtomicUsize::new(0));
    let tunnels_closed = Arc::new(AtomicUsize::new(0));
    let counter = Arc::new(AtomicUsize::new(0));
    let task = {
        let heads = heads.clone();
        let connections = connections.clone();
        let tunnels_closed = tunnels_closed.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                connections.fetch_add(1, Ordering::SeqCst);
                let heads = heads.clone();
                let tunnels_closed = tunnels_closed.clone();
                let counter = counter.clone();
                let script = script.clone();
                tokio::spawn(async move {
                    while let Some(head) = read_head_bytes(&mut stream).await {
                        let length = header_values(&head, "content-length")
                            .first()
                            .and_then(|value| value.parse::<usize>().ok())
                            .unwrap_or(0);
                        let mut body = vec![0u8; length];
                        if stream.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        heads.lock().unwrap().push(head);
                        let index = counter.fetch_add(1, Ordering::SeqCst);
                        let reply = script
                            .get(index)
                            .or_else(|| script.last())
                            .cloned()
                            .unwrap_or(StubReply::Status(200));
                        match reply {
                            StubReply::Silent => {
                                std::future::pending::<()>().await;
                            }
                            StubReply::Status(status) => {
                                let text =
                                    format!("HTTP/1.1 {status} Stub\r\ncontent-length: 0\r\n\r\n");
                                if stream.write_all(text.as_bytes()).await.is_err() {
                                    return;
                                }
                            }
                            StubReply::Body(status, body) => {
                                let text = format!(
                                    "HTTP/1.1 {status} Stub\r\ncontent-length: {}\r\n\r\n{body}",
                                    body.len()
                                );
                                if stream.write_all(text.as_bytes()).await.is_err() {
                                    return;
                                }
                            }
                            StubReply::Tunnel => {
                                if stream
                                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                let (mut reader, mut writer) = stream.split();
                                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                                tunnels_closed.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                        }
                    }
                });
            }
        })
    };
    GatewayStub {
        address,
        heads,
        connections,
        tunnels_closed,
        task,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum RelayState {
    /// OIDC identity: the credential is "identity", fetched on every request.
    Oidc,
    /// Controller JWT: the credential is whatever the test seeds in the cache.
    ControllerJwt,
    /// `llmGateway` without `authentication`.
    NoAuthentication,
}

/// The model-gateway address the states below name; nothing listens there.
const MODEL_GATEWAY: &str = "127.0.0.1:9";

struct Relay {
    proxy: SocketAddr,
    alias: String,
    session: sessions::Session,
    sessions: SessionRegistry,
    cache: Arc<CredentialCache>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    _dir: tempfile::TempDir,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Relay {
    fn cache_key() -> String {
        format!("claude-code\u{0}http://{MODEL_GATEWAY}/\u{0}agentgateway")
    }

    fn seed(&self, credential: &str) {
        self.cache.insert(
            &Self::cache_key(),
            "device-test",
            &agentdesktop_core::model::LlmGatewayCredential {
                credential: credential.to_owned(),
                expires_at_unix_seconds: now_unix() + 600,
            },
        );
    }

    fn cached(&self) -> Option<String> {
        self.cache.get(&Self::cache_key(), "device-test")
    }
}

async fn relay_state(kind: RelayState, model: SocketAddr) -> (tempfile::TempDir, AppState) {
    match kind {
        RelayState::Oidc => request_source_state(model).await,
        RelayState::ControllerJwt => controller_jwt_state(model, false).await,
        RelayState::NoAuthentication => {
            let (dir, mut state) = request_source_state(model).await;
            state.config.llm_gateway.as_mut().unwrap().authentication = None;
            (dir, state)
        }
    }
}

/// A launch listener bound to one new `claude-code` session. `gateway` is
/// the stand-in for `egress: gateway`; `None` is a policy other than
/// `gateway`.
async fn bound_relay(
    kind: RelayState,
    gateway: Option<SocketAddr>,
    peer_uid: Option<u32>,
) -> Relay {
    bound_relay_with_model(kind, gateway, peer_uid, MODEL_GATEWAY.parse().unwrap()).await
}

async fn bound_relay_with_model(
    kind: RelayState,
    gateway: Option<SocketAddr>,
    peer_uid: Option<u32>,
    model: SocketAddr,
) -> Relay {
    let rule = match peer_uid {
        Some(uid) => PeerRule::Uid(uid),
        None => PeerRule::None,
    };
    bound_relay_with_rule(kind, gateway, rule, "10.0.2.2", model).await
}

/// A launch listener under `rule`, known to its box as `<alias_host>:<port>`.
async fn bound_relay_with_rule(
    kind: RelayState,
    gateway: Option<SocketAddr>,
    peer: PeerRule,
    alias_host: &str,
    model: SocketAddr,
) -> Relay {
    let (dir, state) = relay_state(kind, model).await;
    let mut config = default_config();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let alias = format!("{alias_host}:{}", proxy.port());
    let session = new_session(&config.sessions, "claude-code");
    config.box_aliases = Arc::from(vec![alias.clone()]);
    config.bound = Some(LaunchBinding {
        session: Arc::from(session.id.as_str()),
        peer,
    });
    config.egress = gateway.map(|address| EgressGateway {
        proxy: url::Url::parse(&format!("http://{address}/")).unwrap(),
    });
    let sessions = config.sessions.clone();
    let cache = Arc::new(CredentialCache::default());
    let task = tokio::spawn(serve_with_cache(listener, state, config, cache.clone()));
    Relay {
        proxy,
        alias,
        session,
        sessions,
        cache,
        task,
        _dir: dir,
    }
}

/// A CONNECT (or any request) sent on a fresh connection; the response head
/// is read, the stream is kept for the tunnel or the error body.
struct Exchange {
    status: u16,
    head: String,
    stream: TcpStream,
}

async fn exchange(proxy: SocketAddr, request: &str) -> Exchange {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let head = tokio::time::timeout(Duration::from_secs(8), read_head_bytes(&mut stream))
        .await
        .expect("no response head in time")
        .expect("the connection closed before a response head");
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {head:?}"));
    Exchange {
        status,
        head,
        stream,
    }
}

impl Exchange {
    /// Status, `error.code` and `error.message` of a JSON refusal.
    async fn error(mut self) -> (u16, String, String) {
        let length = header_values(&self.head, "content-length")
            .first()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or_else(|| panic!("a refusal has a Content-Length: {:?}", self.head));
        let mut body = vec![0u8; length];
        self.stream.read_exact(&mut body).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body)
            .unwrap_or_else(|_| panic!("no JSON body: {:?}", String::from_utf8_lossy(&body)));
        (
            self.status,
            json["error"]["code"].as_str().unwrap_or("").to_owned(),
            json["error"]["message"].as_str().unwrap_or("").to_owned(),
        )
    }
}

fn connect_request(target: &str, extra: &str) -> String {
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{extra}\r\n")
}

/// Writes `bytes` and expects them back, through a tunnel.
async fn echo_through(stream: &mut TcpStream, bytes: &[u8]) {
    stream.write_all(bytes).await.unwrap();
    let mut back = vec![0u8; bytes.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .expect("no echo in time")
        .unwrap();
    assert_eq!(back, bytes);
}

/// Whether the stream ends (EOF or reset) within `within`.
async fn closes_within(stream: &mut TcpStream, within: Duration) -> bool {
    let mut buffer = [0u8; 64];
    match tokio::time::timeout(within, stream.read(&mut buffer)).await {
        Ok(Ok(0)) | Ok(Err(_)) => true,
        Ok(Ok(_)) => false,
        Err(_) => false,
    }
}

async fn eventually(within: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + within;
    while std::time::Instant::now() < deadline {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    condition()
}

fn own_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

/// The listener a Linux box gets: the gateway address of its private network
/// under its own port, for the daemon user's connections.
#[cfg(target_os = "linux")]
fn linux_spec() -> ListenerSpec {
    ListenerSpec {
        alias: "10.0.2.2:0".parse().unwrap(),
        peer: PeerRule::Uid(own_uid()),
        ssh_legs: None,
    }
}

// --- tcp_peer_uid.

const PROC_TCP_HEAD: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

#[test]
fn tcp_peer_uid_finds_the_row_of_an_ipv4_peer() {
    let tcp = format!(
        "{PROC_TCP_HEAD}   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n   1: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1234        0 23456 1 0000000000000000 20 4 30 10 -1\n"
    );
    let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let listener: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    assert_eq!(
        tcp_peer_uid(&tcp, PROC_TCP_HEAD, peer, listener),
        Some(1234)
    );
    let unconnected: SocketAddr = "0.0.0.0:0".parse().unwrap();
    assert_eq!(
        tcp_peer_uid(&tcp, PROC_TCP_HEAD, listener, unconnected),
        Some(1000)
    );
}

#[test]
fn tcp_peer_uid_finds_the_row_of_an_ipv6_peer() {
    let tcp6 = format!(
        "{PROC_TCP_HEAD}   0: 00000000000000000000000001000000:2382 00000000000000000000000001000000:D2F2 01 00000000:00000000 00:00000000 00000000  1001        0 34567 1 0000000000000000 20 4 30 10 -1\n"
    );
    let peer: SocketAddr = "[::1]:9090".parse().unwrap();
    let listener: SocketAddr = "[::1]:54002".parse().unwrap();
    assert_eq!(
        tcp_peer_uid(PROC_TCP_HEAD, &tcp6, peer, listener),
        Some(1001)
    );
}

#[test]
fn tcp_peer_uid_is_none_without_a_matching_row() {
    let tcp = format!(
        "{PROC_TCP_HEAD}   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n"
    );
    // Another port, another address, the other family.
    for peer in ["127.0.0.1:8081", "127.0.0.2:8080", "[::1]:8080"] {
        assert_eq!(
            tcp_peer_uid(
                &tcp,
                PROC_TCP_HEAD,
                peer.parse().unwrap(),
                "0.0.0.0:0".parse().unwrap()
            ),
            None,
            "{peer}"
        );
    }
    // The remote column is not the peer.
    let remote = format!(
        "{PROC_TCP_HEAD}   0: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1234        0 23456 1 0000000000000000 20 4 30 10 -1\n"
    );
    assert_eq!(
        tcp_peer_uid(
            &remote,
            PROC_TCP_HEAD,
            "127.0.0.1:8080".parse().unwrap(),
            "127.0.0.1:50000".parse().unwrap()
        ),
        None
    );
}

#[test]
fn tcp_peer_uid_is_none_for_malformed_text() {
    let peer: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let unconnected: SocketAddr = "0.0.0.0:0".parse().unwrap();
    for text in [
        "",
        "garbage\nmore garbage\n",
        "   0: nothex:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000\n",
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  notauid 0 1\n",
        "   0: 0100007F:1F90\n",
    ] {
        assert_eq!(
            tcp_peer_uid(text, text, peer, unconnected),
            None,
            "{text:?}"
        );
    }
}

/// Linux reuses a source port towards different destinations: two rows can
/// share the peer address, and only the one whose remote is the listener is
/// the connection that was accepted.
#[test]
fn tcp_peer_uid_matches_the_remote_endpoint_of_rows_that_share_the_peer() {
    let foreign = "   0: 0100007F:C350 0100007F:270F 01 00000000:00000000 00:00000000 00000000  1001        0 11111 1 0000000000000000 20 4 30 10 -1\n";
    let own = "   1: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0000000000000000 20 4 30 10 -1\n";
    let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let listener: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    for tcp in [
        format!("{PROC_TCP_HEAD}{foreign}{own}"),
        format!("{PROC_TCP_HEAD}{own}{foreign}"),
    ] {
        assert_eq!(
            tcp_peer_uid(&tcp, PROC_TCP_HEAD, peer, listener),
            Some(1000),
            "{tcp}"
        );
        assert_eq!(
            tcp_peer_uid(&tcp, PROC_TCP_HEAD, peer, "127.0.0.1:9999".parse().unwrap()),
            Some(1001),
            "{tcp}"
        );
        // A listener no row is connected to: no owner.
        assert_eq!(
            tcp_peer_uid(&tcp, PROC_TCP_HEAD, peer, "127.0.0.1:8081".parse().unwrap()),
            None,
            "{tcp}"
        );
    }
}

/// An IPv6 socket that connected to an IPv4 listener has its row in `tcp6`
/// under IPv4-mapped addresses.
#[test]
fn tcp_peer_uid_finds_an_ipv4_mapped_row_in_tcp6() {
    let tcp6 = format!(
        "{PROC_TCP_HEAD}   0: 0000000000000000FFFF00000100007F:C350 0000000000000000FFFF00000100007F:1F90 01 00000000:00000000 00:00000000 00000000  1002        0 33333 1 0000000000000000 20 4 30 10 -1\n"
    );
    let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let listener: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    assert_eq!(
        tcp_peer_uid(PROC_TCP_HEAD, &tcp6, peer, listener),
        Some(1002)
    );
    assert_eq!(
        tcp_peer_uid(
            PROC_TCP_HEAD,
            &tcp6,
            peer,
            "127.0.0.1:8081".parse().unwrap()
        ),
        None
    );
}

/// The kernel's own table, for a loopback connection of this process: the
/// byte order and the columns are read as Linux prints them.
#[cfg(target_os = "linux")]
#[test]
fn tcp_peer_uid_finds_a_real_loopback_connection_of_this_process() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (accepted, peer) = listener.accept().unwrap();
    let local = accepted.local_addr().unwrap();
    assert_eq!(peer, client.local_addr().unwrap());
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let (tcp, tcp6) = (read("/proc/net/tcp"), read("/proc/net/tcp6"));
    assert_eq!(tcp_peer_uid(&tcp, &tcp6, peer, local), Some(own_uid()));
    // The accepted side's row has the roles the other way round.
    assert_eq!(tcp_peer_uid(&tcp, &tcp6, local, peer), Some(own_uid()));
    let elsewhere = SocketAddr::new(local.ip(), local.port().wrapping_add(1));
    assert_eq!(tcp_peer_uid(&tcp, &tcp6, peer, elsewhere), None);
}

// --- What a listener serves and refuses.

#[tokio::test]
async fn bound_listener_serves_its_session_and_refuses_another_sessions_pairing() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (upstream, seen, upstream_task) = recording_upstream().await;
        let relay = bound_relay_with_model(RelayState::Oidc, None, None, upstream).await;
        let other = new_session(&relay.sessions, "claude-code");

        let request = |pairing: &str| {
            format!(
                "POST /sandbox/v1/messages HTTP/1.1\r\nHost: {}\r\n{PAIRING_HEADER}: {pairing}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                relay.alias
            )
        };
        let (status, text) = raw_http(relay.proxy, request(&relay.session.pairing)).await;
        assert_eq!(status, 200, "{text}");
        assert_eq!(seen.lock().unwrap().len(), 1);

        let (status, text) = raw_http(relay.proxy, request(&other.pairing)).await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "pairing_invalid");
        assert_eq!(seen.lock().unwrap().len(), 1, "nothing was forwarded");
        upstream_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn bound_listener_refuses_a_loopback_host() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (upstream, seen, upstream_task) = recording_upstream().await;
        let relay = bound_relay_with_model(RelayState::Oidc, None, None, upstream).await;
        for host in [
            format!("127.0.0.1:{}", relay.proxy.port()),
            format!("localhost:{}", relay.proxy.port()),
        ] {
            let (status, text) = raw_http(
                relay.proxy,
                format!(
                    "POST /sandbox/v1/messages HTTP/1.1\r\nHost: {host}\r\n{PAIRING_HEADER}: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                    relay.session.pairing
                ),
            )
            .await;
            assert_eq!(status, 403, "{host}: {text}");
            assert_eq!(raw_error_code(&text), "host_not_allowed", "{host}");
        }
        assert!(seen.lock().unwrap().is_empty(), "nothing was forwarded");
        upstream_task.abort();
    })
    .await
    .unwrap();
}

/// A listener without `bound` refuses `CONNECT` as before this PR, whether
/// or not `egress` is set; the gateway is never contacted.
#[tokio::test]
async fn an_unbound_listener_refuses_connect_with_and_without_egress() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        for egress in [None, Some(stub.address)] {
            let (dir, state) = request_source_state(MODEL_GATEWAY.parse().unwrap()).await;
            let mut config = default_config();
            config.egress = egress.map(|address| EgressGateway {
                proxy: url::Url::parse(&format!("http://{address}/")).unwrap(),
            });
            let session = new_session(&config.sessions, "claude-code");
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = listener.local_addr().unwrap();
            let task = tokio::spawn(serve(listener, state, config));
            let auth =
                base64::engine::general_purpose::STANDARD.encode(format!("{}:", session.pairing));

            let reply = exchange(proxy, &connect_request("example.com:443", "")).await;
            let (status, code, _) = reply.error().await;
            assert_eq!(
                (status, code.as_str()),
                (403, "pairing_invalid"),
                "{egress:?}"
            );
            let reply = exchange(
                proxy,
                &connect_request(
                    "example.com:443",
                    &format!("Proxy-Authorization: Basic {auth}\r\n"),
                ),
            )
            .await;
            let (status, code, _) = reply.error().await;
            assert_eq!(
                (status, code.as_str()),
                (403, "egress_not_supported"),
                "{egress:?}"
            );
            task.abort();
            drop(dir);
        }
        assert_eq!(stub.connections(), 0, "nothing reached the gateway");
    })
    .await
    .unwrap();
}

/// Under a policy other than `gateway` a bound listener refuses `CONNECT`
/// and proxy-form requests for other hosts, without a pairing.
#[tokio::test]
async fn bound_listener_without_egress_refuses_connect_and_proxy_form_unpaired() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let relay = bound_relay(RelayState::Oidc, None, None).await;
        let reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        let (status, code, _) = reply.error().await;
        assert_eq!((status, code.as_str()), (403, "egress_not_supported"));

        let reply = exchange(
            relay.proxy,
            "GET http://example.com/file HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (status, code, _) = reply.error().await;
        assert_eq!((status, code.as_str()), (403, "egress_not_supported"));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_form_request_for_the_listeners_own_alias_is_still_served_as_origin_form() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (upstream, seen, upstream_task) = recording_upstream().await;
        let stub = gateway_stub(vec![StubReply::Status(200)]).await;
        let relay =
            bound_relay_with_model(RelayState::Oidc, Some(stub.address), None, upstream).await;
        let (status, text) = raw_http(
            relay.proxy,
            format!(
                "POST http://{alias}/sandbox/v1/messages HTTP/1.1\r\nHost: {alias}\r\n{PAIRING_HEADER}: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                relay.session.pairing,
                alias = relay.alias
            ),
        )
        .await;
        assert_eq!(status, 200, "{text}");
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(stub.connections(), 0, "the gateway saw nothing");
        upstream_task.abort();
    })
    .await
    .unwrap();
}

// --- A CONNECT through the gateway.

#[tokio::test]
async fn connect_is_chained_to_the_gateway_with_the_relays_identity_headers() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        // A listener standing in for the target: the relay must not dial it.
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        // Named, not addressed: a loopback literal as the target is refused
        // by the relay itself.
        let target_name = format!("target.test:{}", target.local_addr().unwrap().port());
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;

        let mut reply = exchange(
            relay.proxy,
            &connect_request(
                &target_name,
                "Proxy-Authorization: Basic Ym94OnNlY3JldA==\r\nProxy-Connection: keep-alive\r\nUser-Agent: boxed-curl/1\r\nX-Box-Marker: leak\r\nx-agentdesktop-pairing: box-pairing\r\nx-agentdesktop-session: forged\r\n",
            ),
        )
        .await;
        assert_eq!(reply.status, 200, "{}", reply.head);
        echo_through(&mut reply.stream, b"ping").await;
        echo_through(&mut reply.stream, b"pong").await;

        assert_eq!(stub.requests(), 1);
        let head = &stub.heads()[0];
        assert_eq!(
            head.split("\r\n").next().unwrap(),
            format!("CONNECT {target_name} HTTP/1.1"),
            "the target reaches the gateway unchanged"
        );
        assert_eq!(
            stub.header_values(0, "proxy-authorization"),
            vec!["Bearer identity".to_owned()]
        );
        assert_eq!(
            stub.header_values(0, "x-agentdesktop-session"),
            vec![relay.session.id.clone()]
        );
        assert_eq!(
            stub.header_values(0, "x-agentdesktop-program"),
            vec!["claude-code".to_owned()]
        );
        for leaked in [
            "x-box-marker",
            "user-agent",
            "proxy-connection",
            "x-agentdesktop-pairing",
        ] {
            assert!(
                stub.header_values(0, leaked).is_empty(),
                "{leaked} was forwarded: {head}"
            );
        }
        assert!(!head.contains("Ym94OnNlY3JldA=="), "{head}");
        assert!(!head.contains("box-pairing"), "{head}");
        assert!(!head.contains(&*relay.session.pairing), "{head}");

        // The relay never dialled the target itself.
        assert!(no_connection_arrives(&target).await);
    })
    .await
    .unwrap();
}

// --- What the gateway answers, and the credential cache.

#[tokio::test]
async fn gateway_404_and_403_are_a_refusal_without_retry_and_keep_the_cached_credential() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for status in [404u16, 403] {
            let stub = gateway_stub(vec![StubReply::Status(status)]).await;
            let relay = bound_relay(RelayState::ControllerJwt, Some(stub.address), None).await;
            relay.seed("good");
            let reply = exchange(relay.proxy, &connect_request("example.org:443", "")).await;
            let (code_status, code, message) = reply.error().await;
            assert_eq!(
                (code_status, code.as_str()),
                (403, "egress_refused"),
                "{status}"
            );
            assert_eq!(
                message, "agentdesktop proxy: the egress gateway refused example.org",
                "{status}"
            );
            assert_eq!(stub.requests(), 1, "{status}: no retry");
            assert_eq!(
                stub.header_values(0, "proxy-authorization"),
                vec!["Bearer good".to_owned()]
            );
            assert_eq!(relay.cached().as_deref(), Some("good"), "{status}");
        }
    })
    .await
    .unwrap();
}

/// A cached credential the gateway rejects is dropped and the request is
/// retried once with a fresh one; here a fresh one needs a controller that
/// does not exist, so the client gets the `/sandbox` route's credential
/// error and the gateway saw the rejected credential exactly once.
#[tokio::test]
async fn gateway_401_on_a_cached_credential_drops_it_and_retries_with_a_fresh_one() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for proxy_form in [false, true] {
            // A `401` to a proxy-form request may be the destination's; only
            // a `407` is the gateway's own there.
            let stub =
                gateway_stub(vec![StubReply::Status(if proxy_form { 407 } else { 401 })]).await;
            let relay = bound_relay(RelayState::ControllerJwt, Some(stub.address), None).await;
            relay.seed("stale");
            let (status, code) = if proxy_form {
                let (status, text) = raw_http(
                    relay.proxy,
                    "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                        .to_owned(),
                )
                .await;
                (status, raw_error_code(&text))
            } else {
                let (status, code, _) =
                    exchange(relay.proxy, &connect_request("example.com:443", ""))
                        .await
                        .error()
                        .await;
                (status, code)
            };
            assert_eq!(code, "agentdesktop_credential", "proxy_form={proxy_form} {status}");
            assert_eq!(stub.requests(), 1, "the rejected credential was sent once");
            assert_eq!(
                stub.header_values(0, "proxy-authorization"),
                vec!["Bearer stale".to_owned()]
            );
            assert_eq!(relay.cached(), None, "the rejected entry is dropped");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn gateway_401_and_407_on_a_fresh_credential_are_denied_without_retry() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for status in [401u16, 407] {
            let stub = gateway_stub(vec![StubReply::Status(status)]).await;
            let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
            let reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
            let (code_status, code, _) = reply.error().await;
            assert_eq!(
                (code_status, code.as_str()),
                (502, "egress_gateway_denied"),
                "CONNECT {status}"
            );
            let (code_status, text) = raw_http(
                relay.proxy,
                "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                    .to_owned(),
            )
            .await;
            if status == 407 {
                assert_eq!(code_status, 502, "proxy-form {status}: {text}");
                assert_eq!(raw_error_code(&text), "egress_gateway_denied");
            } else {
                // A `401` to a proxy-form request is passed through: it may
                // be the destination's answer.
                assert_eq!(code_status, 401, "proxy-form {status}: {text}");
            }
            assert_eq!(stub.requests(), 2, "{status}: one attempt per request");
        }
    })
    .await
    .unwrap();
}

// --- The gateway cannot be reached.

#[tokio::test]
async fn an_unreachable_gateway_is_502_egress_gateway_unreachable() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        let relay = bound_relay(RelayState::Oidc, Some(closed), None).await;
        let reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        let (status, code, _) = reply.error().await;
        assert_eq!((status, code.as_str()), (502, "egress_gateway_unreachable"));
        let (status, text) = raw_http(
            relay.proxy,
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                .to_owned(),
        )
        .await;
        assert_eq!(status, 502, "{text}");
        assert_eq!(raw_error_code(&text), "egress_gateway_unreachable");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_gateway_that_never_answers_is_unreachable_after_the_head_timeout() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let stub = gateway_stub(vec![StubReply::Silent]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let started = std::time::Instant::now();
        let reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        let (status, code, _) = reply.error().await;
        let waited = started.elapsed();
        assert_eq!((status, code.as_str()), (502, "egress_gateway_unreachable"));
        assert!(
            waited >= EGRESS_HEAD_TIMEOUT - Duration::from_millis(500),
            "answered after {waited:?}, before the head timeout"
        );
        assert!(
            waited < EGRESS_HEAD_TIMEOUT + Duration::from_secs(4),
            "answered after {waited:?}"
        );
        assert_eq!(stub.requests(), 1);
    })
    .await
    .unwrap();
}

// --- Bad targets.

#[tokio::test]
async fn connect_targets_without_a_port_or_host_or_for_the_alias_are_bad_targets() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        for target in [
            "example.com".to_owned(),
            ":443".to_owned(),
            relay.alias.clone(),
        ] {
            let reply = exchange(
                relay.proxy,
                &format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"),
            )
            .await;
            let (status, code, _) = reply.error().await;
            assert_eq!(
                (status, code.as_str()),
                (400, "egress_bad_target"),
                "{target}"
            );
        }
        assert_eq!(stub.connections(), 0, "nothing was sent to the gateway");
    })
    .await
    .unwrap();
}

// --- The session ends the tunnel.

#[tokio::test]
async fn revoking_the_session_closes_an_open_tunnel_on_both_ends() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let mut reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        assert_eq!(reply.status, 200, "{}", reply.head);
        echo_through(&mut reply.stream, b"before").await;

        assert!(relay.sessions.revoke(&relay.session.id));
        assert!(
            closes_within(&mut reply.stream, Duration::from_secs(1)).await,
            "the client end stays open after revocation"
        );
        assert!(
            eventually(Duration::from_secs(1), || stub.tunnels_closed() == 1).await,
            "the gateway end stays open after revocation"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connect_for_a_session_that_is_not_live_is_refused_and_sends_nothing() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        assert!(relay.sessions.revoke(&relay.session.id));
        let reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        let (status, code, _) = reply.error().await;
        assert_eq!((status, code.as_str()), (403, "pairing_invalid"));
        let (status, text) = raw_http(
            relay.proxy,
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                .to_owned(),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "pairing_invalid");
        assert_eq!(stub.connections(), 0, "nothing reached the gateway");
    })
    .await
    .unwrap();
}

// --- Proxy-form requests.

#[tokio::test]
async fn proxy_form_get_reaches_the_gateway_in_proxy_form_and_the_response_comes_back() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Body(200, "from the origin")]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let (status, text) = raw_http(
            relay.proxy,
            "GET http://example.com/some/path?x=1 HTTP/1.1\r\nHost: example.com\r\nAccept: text/plain\r\nConnection: close\r\n\r\n"
                .to_owned(),
        )
        .await;
        assert_eq!(status, 200, "{text}");
        assert!(text.ends_with("from the origin"), "{text}");
        assert_eq!(stub.requests(), 1);
        assert_eq!(
            stub.heads()[0].split("\r\n").next().unwrap(),
            "GET http://example.com/some/path?x=1 HTTP/1.1"
        );
        assert_eq!(
            stub.header_values(0, "proxy-authorization"),
            vec!["Bearer identity".to_owned()]
        );
        assert_eq!(stub.header_values(0, "accept"), vec!["text/plain".to_owned()]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn proxy_form_request_loses_the_boxs_credentials_and_identity_headers() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Status(204)]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let (status, text) = raw_http(
            relay.proxy,
            format!(
                "POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic Ym94OnNlY3JldA==\r\nProxy-Connection: keep-alive\r\nx-agentdesktop-pairing: {}\r\nx-agentdesktop-session: forged\r\nx-agentdesktop-program: forged\r\nX-Keep: yes\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                relay.session.pairing
            ),
        )
        .await;
        assert_eq!(status, 204, "{text}");
        assert_eq!(stub.requests(), 1);
        let head = &stub.heads()[0];
        assert_eq!(
            stub.header_values(0, "proxy-authorization"),
            vec!["Bearer identity".to_owned()],
            "{head}"
        );
        assert!(stub.header_values(0, "proxy-connection").is_empty(), "{head}");
        let identity: Vec<String> = header_names(head)
            .into_iter()
            .filter(|name| name.starts_with("x-agentdesktop-"))
            .collect();
        assert!(identity.is_empty(), "{identity:?} in {head}");
        assert!(!head.contains("forged"), "{head}");
        assert!(!head.contains("Ym94OnNlY3JldA=="), "{head}");
        assert!(!head.contains(&*relay.session.pairing), "{head}");
        assert_eq!(stub.header_values(0, "x-keep"), vec!["yes".to_owned()]);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_proxy_form_body_over_the_cap_is_413() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Status(200)]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let mut stream = TcpStream::connect(relay.proxy).await.unwrap();
        stream
            .write_all(
                format!(
                    "POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MAX_REQUEST_BODY + 1
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(&vec![b'x'; MAX_REQUEST_BODY + 1]).await.unwrap();
        let head = tokio::time::timeout(Duration::from_secs(8), read_head_bytes(&mut stream))
            .await
            .unwrap()
            .expect("a response");
        let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
        let reply = Exchange {
            status,
            head,
            stream,
        };
        let (status, code, _) = reply.error().await;
        assert_eq!((status, code.as_str()), (413, "body_too_large"));
    })
    .await
    .unwrap();
}

// --- The tunnel bound.

#[tokio::test]
async fn the_tunnel_bound_answers_429_and_frees_a_slot_when_one_closes() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let mut open = Vec::new();
        for n in 0..MAX_EGRESS_TUNNELS {
            let mut reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
            assert_eq!(reply.status, 200, "tunnel {n}: {}", reply.head);
            echo_through(&mut reply.stream, b"x").await;
            open.push(reply);
        }
        let reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        let (status, code, _) = reply.error().await;
        assert_eq!((status, code.as_str()), (429, "egress_tunnels_exhausted"));
        assert_eq!(
            stub.requests(),
            MAX_EGRESS_TUNNELS,
            "the refused CONNECT sent nothing"
        );

        drop(open.pop());
        let mut again = None;
        for _ in 0..50 {
            let reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
            if reply.status == 200 {
                again = Some(reply);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let mut again = again.expect("a slot frees when a tunnel closes");
        echo_through(&mut again.stream, b"y").await;
    })
    .await
    .unwrap();
}

// --- The request log.

#[tokio::test]
async fn request_log_of_a_chained_connect_says_gateway_and_of_a_refused_one_says_refuse() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let mut chained = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        assert_eq!(chained.status, 200);
        echo_through(&mut chained.stream, b"x").await;

        let refused = exchange(relay.proxy, &connect_request("example.com", "")).await;
        assert_eq!(refused.status, 400);

        let lines: Vec<String> = logs
            .wait_for_lines(2)
            .await
            .into_iter()
            .filter(|line| log_field(line, "method") == "CONNECT")
            .collect();
        let by_host = |host: &str| {
            lines
                .iter()
                .find(|line| log_field(line, "host") == host)
                .unwrap_or_else(|| panic!("no CONNECT line for {host} in {lines:?}"))
                .clone()
        };
        let line = by_host("example.com:443");
        assert_eq!(log_field(&line, "decision"), "gateway", "{line}");
        assert_eq!(log_field(&line, "session"), relay.session.id, "{line}");
        assert_eq!(log_field(&line, "client_id"), "claude-code", "{line}");
        let line = by_host("example.com");
        assert_eq!(log_field(&line, "decision"), "refuse", "{line}");
        assert_eq!(log_field(&line, "session"), relay.session.id, "{line}");
        assert!(!logs.text().contains("Bearer"), "no credential in the log");
    })
    .await
    .unwrap();
}

// --- Remaining refusals, and the idle timeout.

#[tokio::test]
async fn without_llm_gateway_authentication_connect_is_denied_and_sends_nothing() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay(RelayState::NoAuthentication, Some(stub.address), None).await;
        let reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        let (status, code, message) = reply.error().await;
        assert_eq!((status, code.as_str()), (403, "egress_gateway_denied"));
        assert_eq!(
            message,
            "agentdesktop proxy: egress: gateway needs llmGateway.authentication"
        );
        assert_eq!(stub.connections(), 0, "nothing reached the gateway");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_gateway_500_on_connect_is_502_egress_gateway_error() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Status(500)]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        let (status, code, message) = reply.error().await;
        assert_eq!((status, code.as_str()), (502, "egress_gateway_error"));
        assert!(message.contains("500"), "{message}");
        assert_eq!(stub.requests(), 1, "no retry");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_connect_restarts_the_bound_sessions_idle_timeout() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        // A session registered 300 s ago with a 3600 s timeout expires in 3300 s.
        let (dir, state) = request_source_state(MODEL_GATEWAY.parse().unwrap()).await;
        let mut config = default_config();
        let aged = config
            .sessions
            .register(
                "claude-code",
                "aged",
                SESSION_TTL,
                now_unix().saturating_sub(300),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        config.box_aliases = Arc::from(vec![format!("10.0.2.2:{}", proxy.port())]);
        config.bound = Some(LaunchBinding {
            session: Arc::from(aged.id.as_str()),
            peer: PeerRule::None,
        });
        config.egress = Some(EgressGateway {
            proxy: url::Url::parse(&format!("http://{}/", stub.address)).unwrap(),
        });
        let sessions = config.sessions.clone();
        let task = tokio::spawn(serve(listener, state, config));
        let expiry = |id: &str| {
            sessions
                .list(now_unix())
                .into_iter()
                .find(|info| info.id == id)
                .unwrap()
                .expires_at_unix_seconds
        };
        let before = expiry(&aged.id);
        let mut reply = exchange(proxy, &connect_request("example.com:443", "")).await;
        assert_eq!(reply.status, 200, "{}", reply.head);
        echo_through(&mut reply.stream, b"x").await;
        assert!(
            expiry(&aged.id) > before,
            "the CONNECT did not restart the idle timeout"
        );
        task.abort();
        drop(dir);
    })
    .await
    .unwrap();
}

// --- The peer check (Linux).

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_peer_check_serves_the_daemons_user_and_closes_any_other() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (upstream, seen, upstream_task) = recording_upstream().await;
        for (peer_uid, served) in [
            (Some(own_uid()), true),
            (Some(own_uid().wrapping_add(1)), false),
        ] {
            let relay =
                bound_relay_with_model(RelayState::Oidc, None, peer_uid, upstream).await;
            let before = seen.lock().unwrap().len();
            let mut stream = TcpStream::connect(relay.proxy).await.unwrap();
            let _ = stream
                .write_all(
                    format!(
                        "POST /sandbox/v1/messages HTTP/1.1\r\nHost: {}\r\n{PAIRING_HEADER}: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                        relay.alias, relay.session.pairing
                    )
                    .as_bytes(),
                )
                .await;
            let mut response = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
                .await
                .expect("the connection stays open");
            if served {
                assert!(
                    String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"),
                    "{:?}",
                    String::from_utf8_lossy(&response)
                );
                assert_eq!(seen.lock().unwrap().len(), before + 1);
            } else {
                assert!(
                    response.is_empty(),
                    "a foreign uid got a response: {:?}",
                    String::from_utf8_lossy(&response)
                );
                assert_eq!(seen.lock().unwrap().len(), before, "nothing was forwarded");
            }
        }
        upstream_task.abort();
    })
    .await
    .unwrap();
}

// --- Launch listeners, the daemon listener, the tunnel log line.

/// A listener opened for a launch serves its session's outbound
/// requests, passes the real peer check for this user, and is gone once the
/// session is revoked.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_launch_listener_serves_its_session_and_closes_when_the_session_is_revoked() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (_dir, state) = relay_state(RelayState::Oidc, MODEL_GATEWAY.parse().unwrap()).await;
        let config = default_config();
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listeners = LaunchListeners {
            state,
            config,
            cache: Arc::new(CredentialCache::default()),
        };
        let address = listeners.open(&session.id, linux_spec()).unwrap();
        assert!(address.ip().is_loopback());
        assert_ne!(address.port(), 0);

        // Bound to the session, no gateway configured: the refusal names the
        // policy, and needed no pairing.
        let (status, code, _) = exchange(address, &connect_request("example.com:443", ""))
            .await
            .error()
            .await;
        assert_eq!((status, code.as_str()), (403, "egress_not_supported"));
        // Its alias is its own port under the box's gateway address.
        let (status, text) = raw_http(
            address,
            format!(
                "POST /sandbox/v1/messages HTTP/1.1\r\nHost: 10.0.2.2:{}\r\n{PAIRING_HEADER}: wrong\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                address.port()
            ),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "pairing_invalid");

        assert!(sessions.revoke(&session.id));
        let mut closed = false;
        for _ in 0..50 {
            if TcpStream::connect(address).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(closed, "the listener is still accepting after the revocation");
    })
    .await
    .unwrap();
}

/// The daemon listener (no binding, no alias) does not answer under a
/// box's name for it.
#[tokio::test]
async fn the_daemon_listener_refuses_the_box_gateway_host() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (_dir, state) = relay_state(RelayState::Oidc, MODEL_GATEWAY.parse().unwrap()).await;
        let config = default_config();
        assert!(config.box_aliases.is_empty() && config.bound.is_none());
        let session = new_session(&config.sessions, "claude-code");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let task = tokio::spawn(serve(listener, state, config));
        let (status, text) = raw_http(
            proxy,
            format!(
                "POST /sandbox/v1/messages HTTP/1.1\r\nHost: 10.0.2.2:{}\r\n{PAIRING_HEADER}: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                proxy.port(),
                session.pairing
            ),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "host_not_allowed");
        task.abort();
    })
    .await
    .unwrap();
}

/// One line when a tunnel ends, with why it ended and what it carried.
#[tokio::test]
async fn a_tunnel_that_ends_is_logged_with_its_reason() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let closed_line = |reason: &'static str| {
            let logs = logs.clone();
            async move {
                for _ in 0..100 {
                    if let Some(line) = logs.text().lines().map(str::to_owned).find(|line| {
                        line.contains("egress tunnel closed") && log_field(line, "reason") == reason
                    }) {
                        return line;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                panic!("no `egress tunnel closed` line with reason {reason}");
            }
        };

        let mut first = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        assert_eq!(first.status, 200);
        echo_through(&mut first.stream, b"12345").await;
        drop(first);
        let line = closed_line("closed").await;
        assert_eq!(log_field(&line, "session"), relay.session.id, "{line}");
        assert_eq!(log_field(&line, "client_id"), "claude-code", "{line}");
        assert_eq!(log_field(&line, "host"), "example.com:443", "{line}");
        assert_eq!(log_field(&line, "bytes_from_box"), "5", "{line}");
        assert_eq!(log_field(&line, "bytes_to_box"), "5", "{line}");

        let mut second = exchange(relay.proxy, &connect_request("example.org:443", "")).await;
        assert_eq!(second.status, 200);
        echo_through(&mut second.stream, b"x").await;
        assert!(relay.sessions.revoke(&relay.session.id));
        let line = closed_line("revoked").await;
        assert_eq!(log_field(&line, "host"), "example.org:443", "{line}");
    })
    .await
    .unwrap();
}

/// A destination that answers `401` to a proxy-form request is not the
/// gateway rejecting the relay's credential: the answer goes back to the box
/// and the cached credential, which the model route shares, stays.
#[tokio::test]
async fn a_destinations_401_on_a_proxy_form_request_is_passed_through_and_keeps_the_credential() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Body(401, "sign in")]).await;
        let relay = bound_relay(RelayState::ControllerJwt, Some(stub.address), None).await;
        relay.seed("good");
        for _ in 0..3 {
            let (status, text) = raw_http(
                relay.proxy,
                "GET http://example.com/private HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                    .to_owned(),
            )
            .await;
            assert_eq!(status, 401, "{text}");
            assert!(text.ends_with("sign in"), "{text}");
        }
        assert_eq!(stub.requests(), 3, "one request each, no retry");
        assert_eq!(relay.cached().as_deref(), Some("good"));
    })
    .await
    .unwrap();
}

/// Credentials in a target are neither forwarded nor logged.
#[tokio::test]
async fn a_target_with_credentials_is_a_bad_target_and_is_not_logged() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let (status, code, _) = exchange(
            relay.proxy,
            "CONNECT user:hunter2@example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        )
        .await
        .error()
        .await;
        assert_eq!((status, code.as_str()), (400, "egress_bad_target"));
        let (status, text) = raw_http(
            relay.proxy,
            "GET http://user:hunter2@example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                .to_owned(),
        )
        .await;
        assert_eq!(status, 400, "{text}");
        assert_eq!(raw_error_code(&text), "egress_bad_target");
        assert_eq!(stub.connections(), 0, "nothing was sent to the gateway");
        let lines = logs.wait_for_lines(2).await;
        assert!(!logs.text().contains("hunter2"), "{}", logs.text());
        assert_eq!(log_field(&lines[0], "host"), "example.com:443", "{}", lines[0]);
    })
    .await
    .unwrap();
}

/// The gateway routes a proxy-form request by its target; `Host` says the
/// same, whatever the box wrote there.
#[tokio::test]
async fn a_proxy_form_request_carries_the_targets_host_not_the_boxs() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Body(200, "ok")]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        let (status, text) = raw_http(
            relay.proxy,
            "GET http://example.com:8080/x HTTP/1.1\r\nHost: forbidden.example\r\nConnection: close\r\n\r\n"
                .to_owned(),
        )
        .await;
        assert_eq!(status, 200, "{text}");
        assert_eq!(
            stub.header_values(0, "host"),
            vec!["example.com:8080".to_owned()]
        );
    })
    .await
    .unwrap();
}

/// A request that is refused for the policy does not keep its session alive.
#[tokio::test]
async fn a_connect_refused_without_a_gateway_does_not_restart_the_idle_timeout() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let relay = bound_relay(RelayState::Oidc, None, None).await;
        let expiry = || {
            relay
                .sessions
                .list(now_unix())
                .into_iter()
                .find(|info| info.id == relay.session.id)
                .unwrap()
                .expires_at_unix_seconds
        };
        let before = expiry();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let (status, code, _) = exchange(relay.proxy, &connect_request("example.com:443", ""))
            .await
            .error()
            .await;
        assert_eq!((status, code.as_str()), (403, "egress_not_supported"));
        assert_eq!(expiry(), before);
        // The refusal is still logged as this session's.
        let line = logs.wait_for_lines(1).await.remove(0);
        assert_eq!(log_field(&line, "session"), relay.session.id, "{line}");
        assert_eq!(log_field(&line, "client_id"), "claude-code", "{line}");
        assert_eq!(log_field(&line, "decision"), "refuse", "{line}");
    })
    .await
    .unwrap();
}

/// A tunnel on a launch listener is cut when the launch's session ends, and
/// the line that reports it is still written although the listener goes
/// first.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_tunnel_cut_with_its_launch_listener_is_still_logged_as_revoked() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let (_dir, state) = relay_state(RelayState::Oidc, MODEL_GATEWAY.parse().unwrap()).await;
        let mut config = default_config();
        config.egress = Some(EgressGateway {
            proxy: url::Url::parse(&format!("http://{}/", stub.address)).unwrap(),
        });
        let sessions = config.sessions.clone();
        let session = new_session(&sessions, "claude-code");
        let listeners = LaunchListeners {
            state,
            config,
            cache: Arc::new(CredentialCache::default()),
        };
        // With a gateway the listener checks its peers; this test is one of
        // the daemon user's own processes.
        let address = listeners.open(&session.id, linux_spec()).unwrap();
        let mut tunnel = exchange(address, &connect_request("example.com:443", "")).await;
        assert_eq!(tunnel.status, 200, "{}", tunnel.head);
        echo_through(&mut tunnel.stream, b"abc").await;

        assert!(sessions.revoke(&session.id));
        assert!(closes_within(&mut tunnel.stream, Duration::from_secs(1)).await);
        let mut line = None;
        for _ in 0..100 {
            line = logs
                .text()
                .lines()
                .map(str::to_owned)
                .find(|line| line.contains("egress tunnel closed"));
            if line.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let line = line.expect("no `egress tunnel closed` line after the revocation");
        assert_eq!(log_field(&line, "reason"), "revoked", "{line}");
        assert_eq!(log_field(&line, "session"), session.id, "{line}");
        assert_eq!(log_field(&line, "bytes_from_box"), "3", "{line}");
    })
    .await
    .unwrap();
}

/// Loopback, link-local and unspecified targets are refused by the relay
/// before anything is sent to the gateway; a private address is the
/// gateway's to decide.
#[tokio::test]
async fn local_address_targets_are_refused_before_the_gateway() {
    for (host, local) in [
        ("localhost", true),
        ("LOCALHOST.", true),
        ("api.localhost", true),
        ("127.0.0.1", true),
        ("127.8.9.1", true),
        ("0.0.0.0", true),
        ("169.254.169.254", true),
        ("[::1]", true),
        ("[::]", true),
        ("[fe80::1]", true),
        ("[::ffff:127.0.0.1]", true),
        ("127.0.0.1.", true),
        ("169.254.169.254.", true),
        ("127.1", true),
        ("127.0.1", true),
        ("2130706433", true),
        ("0x7f000001", true),
        ("0x7F.1", true),
        ("0177.0.0.1", true),
        ("127.000.000.001", true),
        ("10.1", true),
        ("10.0.0.1", false),
        ("10.0.0.1.", false),
        ("192.168.1.1", false),
        ("localhost.example.com", false),
        ("example.com", false),
        ("cafe.be", false),
        ("1password.com", false),
        ("0xdeadbeef.example.com", false),
        ("x.org", false),
    ] {
        assert_eq!(egress::names_local_address(host), local, "{host}");
    }
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        for target in ["localhost:8443", "127.0.0.1:15000", "[::1]:443", "169.254.169.254:80"] {
            let (status, code, _) = exchange(relay.proxy, &connect_request(target, ""))
                .await
                .error()
                .await;
            assert_eq!((status, code.as_str()), (403, "egress_refused"), "{target}");
        }
        let (status, text) = raw_http(
            relay.proxy,
            "GET http://localhost:15021/healthz/ready HTTP/1.1\r\nHost: localhost:15021\r\nConnection: close\r\n\r\n"
                .to_owned(),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "egress_refused");
        assert_eq!(stub.connections(), 0, "nothing was sent to the gateway");
        // A private address is not the relay's to refuse.
        let reply = exchange(relay.proxy, &connect_request("10.0.0.1:443", "")).await;
        assert_eq!(reply.status, 200, "{}", reply.head);
    })
    .await
    .unwrap();
}

// --- Launch listeners of a Windows host: the TCP table, the box identity,
// --- the loopback alias, the preface of the WSL forwarder.

/// A table row from endpoints, laid out as `MIB_TCPROW_OWNER_PID` holds it:
/// the address bytes in network order read as the machine's integer, the port
/// in network byte order in the low 16 bits.
fn tcp_row(local: &str, remote: &str, pid: u32) -> TcpRow {
    let local: std::net::SocketAddrV4 = local.parse().unwrap();
    let remote: std::net::SocketAddrV4 = remote.parse().unwrap();
    TcpRow {
        local_addr: u32::from_ne_bytes(local.ip().octets()),
        local_port: u32::from(local.port().to_be()),
        remote_addr: u32::from_ne_bytes(remote.ip().octets()),
        remote_port: u32::from(remote.port().to_be()),
        owning_pid: pid,
    }
}

#[test]
fn the_row_is_found_by_the_peer_and_the_listener_endpoints() {
    // 40001 is 0x9C41: its two bytes differ, so a port read in the wrong
    // byte order matches nothing.
    let rows = [
        tcp_row("127.0.0.1:40001", "127.0.0.1:50000", 111),
        tcp_row("127.0.0.1:40001", "127.0.0.1:9999", 222),
        tcp_row("127.0.0.1:40002", "127.0.0.1:9999", 333),
        tcp_row("10.1.2.3:40001", "127.0.0.1:9999", 444),
    ];
    let peer = "127.0.0.1:40001".parse().unwrap();
    let local = "127.0.0.1:9999".parse().unwrap();
    assert_eq!(tcp_owner_pid(&rows, peer, local), Some(222));
    assert_eq!(
        tcp_owner_pid(&rows, "127.0.0.1:40002".parse().unwrap(), local),
        Some(333)
    );
    assert_eq!(
        tcp_owner_pid(&rows, "10.1.2.3:40001".parse().unwrap(), local),
        Some(444)
    );
}

#[test]
fn the_row_is_not_found_for_the_reversed_endpoints_another_listener_or_an_empty_table() {
    let rows = [
        tcp_row("127.0.0.1:40001", "127.0.0.1:9999", 222),
        // The listener's side of the same connection.
        tcp_row("127.0.0.1:9999", "127.0.0.1:40001", 999),
    ];
    let peer: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let local: SocketAddr = "127.0.0.1:9999".parse().unwrap();
    // The positive control: the table does hold the connection.
    assert_eq!(tcp_owner_pid(&rows, peer, local), Some(222));
    assert_eq!(tcp_owner_pid(&rows[..1], local, peer), None, "reversed");
    assert_eq!(
        tcp_owner_pid(&rows, peer, "127.0.0.1:9998".parse().unwrap()),
        None,
        "another listener"
    );
    assert_eq!(
        tcp_owner_pid(&rows, "127.0.0.1:40003".parse().unwrap(), local),
        None,
        "another peer port"
    );
    assert_eq!(tcp_owner_pid(&[], peer, local), None, "empty table");
    // The table is the IPv4 one.
    assert_eq!(
        tcp_owner_pid(&rows, "[::1]:40001".parse().unwrap(), local),
        None
    );
}

/// What the owner of a connection is, for the rule under test.
struct FakePeers {
    owner: Option<u32>,
    sids: std::collections::HashMap<u32, String>,
    calls: std::sync::Mutex<Vec<(SocketAddr, SocketAddr)>>,
    /// When every process was created: long before any test connects.
    created: std::sync::Mutex<Option<std::time::SystemTime>>,
}

impl FakePeers {
    fn new(owner: Option<u32>, sids: &[(u32, &str)]) -> Arc<Self> {
        Arc::new(Self {
            owner,
            sids: sids
                .iter()
                .map(|(pid, sid)| (*pid, (*sid).to_owned()))
                .collect(),
            calls: std::sync::Mutex::default(),
            created: std::sync::Mutex::new(Some(std::time::UNIX_EPOCH)),
        })
    }

    fn calls(&self) -> Vec<(SocketAddr, SocketAddr)> {
        self.calls.lock().unwrap().clone()
    }
}

impl PeerLookup for FakePeers {
    fn owner_pid(&self, peer: SocketAddr, local: SocketAddr) -> Option<u32> {
        self.calls.lock().unwrap().push((peer, local));
        self.owner
    }

    fn app_container_sid(&self, pid: u32) -> Option<String> {
        self.sids.get(&pid).cloned()
    }

    fn created_at(&self, _pid: u32) -> Option<std::time::SystemTime> {
        *self.created.lock().unwrap()
    }
}

/// A held connection's owner may exit and its pid go to a later process of
/// the box: a process created after the accept is not the connection's
/// owner, whatever its SID.
#[test]
fn a_process_created_after_the_accept_does_not_own_the_connection() {
    let peers = FakePeers::new(Some(BOX_PID), &[(BOX_PID, BOX_SID)]);
    let identity = BoxIdentity::new(peers.clone(), Duration::from_secs(5));
    let peer: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let local: SocketAddr = "127.0.0.1:45000".parse().unwrap();
    let accepted = std::time::SystemTime::now();
    // The positive control: created before the accept, and at the same
    // instant.
    for created in [accepted - Duration::from_secs(1), accepted] {
        *peers.created.lock().unwrap() = Some(created);
        assert!(identity.owns(BOX_SID, peer, local, accepted));
    }
    *peers.created.lock().unwrap() = Some(accepted + Duration::from_millis(1));
    assert!(!identity.owns(BOX_SID, peer, local, accepted));
    *peers.created.lock().unwrap() = None;
    assert!(!identity.owns(BOX_SID, peer, local, accepted));
}

const BOX_SID: &str = "S-1-15-2-1-2-3-4-5-6-7";
const OTHER_SID: &str = "S-1-15-2-9-9-9-9-9-9-9";
const BOX_PID: u32 = 4711;

/// What `bytes` get back from the listener: everything it sends until it
/// closes the connection.
async fn answer_to(proxy: SocketAddr, bytes: &[u8], within: Duration) -> Vec<u8> {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let _ = stream.write_all(bytes).await;
    let mut response = Vec::new();
    let _ = tokio::time::timeout(within, stream.read_to_end(&mut response))
        .await
        .expect("the listener keeps the connection open");
    response
}

fn is_unserved(response: &[u8]) -> bool {
    response.is_empty()
}

fn connect_example() -> String {
    connect_request("example.com:443", "")
}

#[tokio::test]
async fn a_connection_of_the_box_is_served_under_the_app_container_rule() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let peers = FakePeers::new(Some(BOX_PID), &[(BOX_PID, BOX_SID)]);
        let identity = Arc::new(BoxIdentity::new(peers.clone(), Duration::from_secs(5)));
        identity.set_sid(BOX_SID.to_owned());
        let relay = bound_relay_with_rule(
            RelayState::Oidc,
            Some(stub.address),
            PeerRule::AppContainer(identity),
            "127.0.0.1",
            MODEL_GATEWAY.parse().unwrap(),
        )
        .await;
        let mut stream = TcpStream::connect(relay.proxy).await.unwrap();
        let client = stream.local_addr().unwrap();
        stream
            .write_all(connect_example().as_bytes())
            .await
            .unwrap();
        let head = tokio::time::timeout(Duration::from_secs(5), read_head_bytes(&mut stream))
            .await
            .expect("no response in time")
            .expect("the connection was closed");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        echo_through(&mut stream, b"abc").await;
        // The row asked for is the one whose local end is the client and
        // whose remote end is the listener.
        assert!(
            peers.calls().contains(&(client, relay.proxy)),
            "{:?}",
            peers.calls()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_connection_that_is_not_the_box_is_closed_without_a_response() {
    tokio::time::timeout(Duration::from_secs(30), async {
        type Case<'a> = (&'a str, Option<u32>, &'a [(u32, &'a str)]);
        let cases: [Case; 4] = [
            ("another SID", Some(BOX_PID), &[(BOX_PID, OTHER_SID)]),
            ("a process without an SID", Some(BOX_PID), &[]),
            ("no row in the table", None, &[(BOX_PID, BOX_SID)]),
            ("owner pid 0", Some(0), &[(0, BOX_SID), (BOX_PID, BOX_SID)]),
        ];
        for (name, owner, sids) in cases {
            let stub = gateway_stub(vec![StubReply::Tunnel]).await;
            let peers = FakePeers::new(owner, sids);
            let identity = Arc::new(BoxIdentity::new(peers, Duration::from_secs(5)));
            identity.set_sid(BOX_SID.to_owned());
            let relay = bound_relay_with_rule(
                RelayState::Oidc,
                Some(stub.address),
                PeerRule::AppContainer(identity),
                "127.0.0.1",
                MODEL_GATEWAY.parse().unwrap(),
            )
            .await;
            let response = answer_to(
                relay.proxy,
                connect_example().as_bytes(),
                Duration::from_secs(5),
            )
            .await;
            assert!(
                is_unserved(&response),
                "{name}: {:?}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(stub.connections(), 0, "{name}: nothing reached the gateway");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_connection_accepted_before_the_sid_is_known_is_served_once_it_is_set() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let peers = FakePeers::new(Some(BOX_PID), &[(BOX_PID, BOX_SID)]);
        let identity = Arc::new(BoxIdentity::new(peers, Duration::from_secs(8)));
        let relay = bound_relay_with_rule(
            RelayState::Oidc,
            Some(stub.address),
            PeerRule::AppContainer(identity.clone()),
            "127.0.0.1",
            MODEL_GATEWAY.parse().unwrap(),
        )
        .await;
        let mut stream = TcpStream::connect(relay.proxy).await.unwrap();
        stream
            .write_all(connect_example().as_bytes())
            .await
            .unwrap();
        // Held: nothing is answered and nothing is sent on while the SID is
        // unknown.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(stub.connections(), 0);
        identity.set_sid(BOX_SID.to_owned());
        let head = tokio::time::timeout(Duration::from_secs(5), read_head_bytes(&mut stream))
            .await
            .expect("the held connection was not served after the SID was set")
            .expect("the connection was closed");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_connection_is_closed_when_the_watch_passes_without_a_sid() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let peers = FakePeers::new(Some(BOX_PID), &[(BOX_PID, BOX_SID)]);
        let identity = Arc::new(BoxIdentity::new(peers, Duration::from_millis(500)));
        let relay = bound_relay_with_rule(
            RelayState::Oidc,
            Some(stub.address),
            PeerRule::AppContainer(identity),
            "127.0.0.1",
            MODEL_GATEWAY.parse().unwrap(),
        )
        .await;
        let started = std::time::Instant::now();
        let response = answer_to(
            relay.proxy,
            connect_example().as_bytes(),
            Duration::from_secs(5),
        )
        .await;
        assert!(
            is_unserved(&response),
            "{:?}",
            String::from_utf8_lossy(&response)
        );
        assert!(
            started.elapsed() >= Duration::from_millis(400),
            "closed before the watch time: {:?}",
            started.elapsed()
        );
        assert_eq!(stub.connections(), 0);
    })
    .await
    .unwrap();
}

/// Connections held before admission are capped per launch listener: the
/// one over the cap is closed at once, and room comes back once the held
/// ones are admitted.
#[tokio::test]
async fn connections_waiting_for_admission_beyond_the_cap_are_closed_at_once() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let peers = FakePeers::new(Some(BOX_PID), &[(BOX_PID, BOX_SID)]);
        // No SID yet: every connection is held for the whole watch.
        let identity = Arc::new(BoxIdentity::new(peers, Duration::from_secs(10)));
        let relay = bound_relay_with_rule(
            RelayState::Oidc,
            Some(stub.address),
            PeerRule::AppContainer(identity.clone()),
            "127.0.0.1",
            MODEL_GATEWAY.parse().unwrap(),
        )
        .await;
        let mut held = Vec::new();
        for _ in 0..MAX_UNADMITTED_CONNECTIONS {
            held.push(TcpStream::connect(relay.proxy).await.unwrap());
        }
        // The positive control: the last one within the cap is held.
        let last = held.last_mut().unwrap();
        assert!(!closes_within(last, Duration::from_millis(300)).await);

        let mut over = TcpStream::connect(relay.proxy).await.unwrap();
        assert!(
            closes_within(&mut over, Duration::from_secs(2)).await,
            "connection {} is held",
            MAX_UNADMITTED_CONNECTIONS + 1
        );

        // Once the held ones are admitted their room is free again; a
        // connection that comes before they are is still closed, so retry.
        identity.set_sid(BOX_SID.to_owned());
        let mut served = false;
        for _ in 0..50 {
            let mut stream = TcpStream::connect(relay.proxy).await.unwrap();
            let _ = stream.write_all(connect_example().as_bytes()).await;
            if let Ok(Some(head)) =
                tokio::time::timeout(Duration::from_secs(2), read_head_bytes(&mut stream)).await
            {
                assert!(head.starts_with("HTTP/1.1 200"), "{head}");
                served = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            served,
            "no room came back after the held connections were admitted"
        );
    })
    .await
    .unwrap();
}

// --- A launch listener under a loopback alias.

/// `<alias>` is the listener's own loopback address: a request for the
/// listener itself, in proxy form, is a request for its session routes.
#[tokio::test]
async fn a_loopback_alias_serves_proxy_form_requests_for_itself() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (upstream, seen, upstream_task) = recording_upstream().await;
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay_with_rule(
            RelayState::Oidc,
            Some(stub.address),
            PeerRule::None,
            "127.0.0.1",
            upstream,
        )
        .await;
        let alias = relay.alias.clone();

        let (status, text) = raw_http(
            relay.proxy,
            format!(
                "POST http://{alias}/sandbox/v1/messages HTTP/1.1\r\nHost: {alias}\r\n{PAIRING_HEADER}: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                relay.session.pairing
            ),
        )
        .await;
        assert_eq!(status, 200, "{text}");
        assert_eq!(seen.lock().unwrap().len(), 1);

        let (status, text) = raw_http(
            relay.proxy,
            format!(
                "POST http://{alias}/sandbox/v1/messages HTTP/1.1\r\nHost: {alias}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            ),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "pairing_invalid");

        // Another loopback port is somebody else's service: refused, and
        // never sent to the gateway.
        let (status, text) = raw_http(
            relay.proxy,
            format!(
                "GET http://127.0.0.1:1/sandbox/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:1\r\n{PAIRING_HEADER}: {}\r\nConnection: close\r\n\r\n",
                relay.session.pairing
            ),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "egress_refused");
        assert_eq!(stub.connections(), 0);
        upstream_task.abort();
    })
    .await
    .unwrap();
}

/// The launch listeners a Windows host opens, as the launch asks for them.
async fn listeners_for(
    upstream: SocketAddr,
) -> (LaunchListeners, sessions::Session, tempfile::TempDir) {
    let (dir, state) = relay_state(RelayState::Oidc, upstream).await;
    let config = default_config();
    let session = new_session(&config.sessions, "claude-code");
    (
        LaunchListeners {
            state,
            config,
            cache: Arc::new(CredentialCache::default()),
        },
        session,
        dir,
    )
}

async fn model_request_for(alias: &str, proxy: SocketAddr, pairing: &str) -> (u16, String) {
    raw_http(
        proxy,
        format!(
            "POST http://{alias}/sandbox/v1/messages HTTP/1.1\r\nHost: {alias}\r\n{PAIRING_HEADER}: {pairing}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )
    .await
}

#[tokio::test]
async fn an_opened_listener_is_known_by_the_alias_of_its_spec() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (upstream, _seen, upstream_task) = recording_upstream().await;
        // A native Windows box: the listener's own loopback address.
        let (listeners, session, _dir) = listeners_for(upstream).await;
        let address = listeners
            .open(
                &session.id,
                ListenerSpec {
                    alias: "127.0.0.1:0".parse().unwrap(),
                    peer: PeerRule::None,
                    ssh_legs: None,
                },
            )
            .unwrap();
        let alias = format!("127.0.0.1:{}", address.port());
        let (status, text) = model_request_for(&alias, address, &session.pairing).await;
        assert_eq!(status, 200, "{text}");

        // A WSL box: a name under a port the helper chose, not the
        // listener's own.
        let (listeners, session, _dir) = listeners_for(upstream).await;
        let address = listeners
            .open(
                &session.id,
                ListenerSpec {
                    alias: "10.0.2.2:41999".parse().unwrap(),
                    peer: PeerRule::None,
                    ssh_legs: None,
                },
            )
            .unwrap();
        let (status, text) = model_request_for("10.0.2.2:41999", address, &session.pairing).await;
        assert_eq!(status, 200, "{text}");
        upstream_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_opened_listener_applies_the_peer_rule_of_its_spec() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (upstream, seen, upstream_task) = recording_upstream().await;
        // The preface rule: a connection without the preface is closed.
        let (listeners, session, _dir) = listeners_for(upstream).await;
        let address = listeners
            .open(
                &session.id,
                ListenerSpec {
                    alias: "10.0.2.2:41998".parse().unwrap(),
                    peer: PeerRule::Preface,
                    ssh_legs: None,
                },
            )
            .unwrap();
        let response = answer_to(
            address,
            format!(
                "POST /sandbox/v1/messages HTTP/1.1\r\nHost: 10.0.2.2:41998\r\n{PAIRING_HEADER}: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                session.pairing
            )
            .as_bytes(),
            Duration::from_secs(5),
        )
        .await;
        assert!(is_unserved(&response), "{:?}", String::from_utf8_lossy(&response));
        assert!(seen.lock().unwrap().is_empty());

        // The app container rule: a box that is not the launch's is closed.
        let (listeners, session, _dir) = listeners_for(upstream).await;
        let identity = Arc::new(BoxIdentity::new(
            FakePeers::new(Some(BOX_PID), &[(BOX_PID, OTHER_SID)]),
            Duration::from_secs(5),
        ));
        identity.set_sid(BOX_SID.to_owned());
        let address = listeners
            .open(
                &session.id,
                ListenerSpec {
                    alias: "127.0.0.1:0".parse().unwrap(),
                    peer: PeerRule::AppContainer(identity),
                    ssh_legs: None,
                },
            )
            .unwrap();
        let alias = format!("127.0.0.1:{}", address.port());
        let response = answer_to(
            address,
            format!(
                "POST /sandbox/v1/messages HTTP/1.1\r\nHost: {alias}\r\n{PAIRING_HEADER}: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                session.pairing
            )
            .as_bytes(),
            Duration::from_secs(5),
        )
        .await;
        assert!(is_unserved(&response), "{:?}", String::from_utf8_lossy(&response));
        assert!(seen.lock().unwrap().is_empty());
        upstream_task.abort();
    })
    .await
    .unwrap();
}

// --- ssh legs through a Windows box's launch listener.

/// A launch listener with one ssh leg whose host is a stand-in for port 22
/// (it greets, then echoes), for a box whose connections carry `sid`.
struct LegRelay {
    proxy: SocketAddr,
    session: sessions::Session,
    sessions: SessionRegistry,
    dialled: Arc<std::sync::atomic::AtomicUsize>,
    _dir: tempfile::TempDir,
}

const STAND_IN_BANNER: &[u8] = b"SSH-2.0-stand-in\r\n";

async fn leg_relay(sid: &str) -> LegRelay {
    let (upstream, _seen, _upstream_task) = recording_upstream().await;
    let (listeners, session, dir) = listeners_for(upstream).await;
    let sessions = listeners.config.sessions.clone();
    let stand_in = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = stand_in.local_addr().unwrap().port();
    let dialled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = dialled.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = stand_in.accept().await.unwrap();
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = socket.write_all(STAND_IN_BANNER).await;
                let (mut read, mut write) = socket.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    let peers = FakePeers::new(Some(BOX_PID), &[(BOX_PID, sid)]);
    let identity = Arc::new(BoxIdentity::new(peers, Duration::from_secs(5)));
    identity.set_sid(BOX_SID.to_owned());
    let legs = crate::launch::ssh::RelaySshLegs::with_port(
        vec!["127.0.0.1".to_owned()],
        "00c0ffee00c0ffee".to_owned(),
        port,
    );
    let proxy = listeners
        .open(
            &session.id,
            ListenerSpec {
                alias: "127.0.0.1:0".parse().unwrap(),
                peer: PeerRule::AppContainer(identity),
                ssh_legs: Some(Arc::new(legs)),
            },
        )
        .unwrap();
    LegRelay {
        proxy,
        session,
        sessions,
        dialled,
        _dir: dir,
    }
}

impl LegRelay {
    fn dialled(&self) -> usize {
        self.dialled.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A stream through leg `index`, its `200` and the stand-in's banner read.
    async fn open_leg(&self, index: usize) -> TcpStream {
        let mut stream = TcpStream::connect(self.proxy).await.unwrap();
        let target = crate::launch::ssh::relay_leg_authority(index);
        stream
            .write_all(connect_request(&target, "").as_bytes())
            .await
            .unwrap();
        let head = tokio::time::timeout(Duration::from_secs(5), read_head_bytes(&mut stream))
            .await
            .expect("no response in time")
            .expect("the connection was closed");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let mut banner = vec![0u8; STAND_IN_BANNER.len()];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut banner))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(banner, STAND_IN_BANNER);
        stream
    }
}

#[tokio::test]
async fn a_leg_connect_from_the_box_is_pumped_to_the_ssh_host_and_logged_as_a_leg() {
    let (logs, _guard) = capture_logs();
    tokio::time::timeout(Duration::from_secs(15), async {
        let relay = leg_relay(BOX_SID).await;
        let mut stream = relay.open_leg(0).await;
        echo_through(&mut stream, b"\0\x01\r\n\xff binary").await;
        assert_eq!(relay.dialled(), 1);
        drop(stream);
        let line = loop {
            if let Some(line) = logs
                .text()
                .lines()
                .find(|line| line.contains("ssh leg connection"))
            {
                break line.to_owned();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(log_field(&line, "host"), "127.0.0.1", "{line}");
        assert_eq!(log_field(&line, "session"), relay.session.id, "{line}");
        assert_eq!(log_field(&line, "launch_id"), "00c0ffee00c0ffee", "{line}");
        // Not an egress request: no relay request line for it.
        assert!(
            !logs.text().contains("LLM proxy sandbox request"),
            "{}",
            logs.text()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_reserved_name_that_is_not_a_configured_leg_is_refused_and_a_lookalike_is_egress() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let relay = leg_relay(BOX_SID).await;
        for target in [
            "ssh-leg-1.agentdesktop.invalid:22",
            "ssh-leg-00.agentdesktop.invalid:22",
            "ssh-leg-+0.agentdesktop.invalid:22",
            "SSH-LEG-0.agentdesktop.invalid:22",
            "ssh-leg-0.agentdesktop.invalid:23",
            "ssh-leg-0.agentdesktop.invalid.:22",
            "ssh-leg-127.0.0.1.agentdesktop.invalid:22",
            "127.0.0.1.agentdesktop.invalid:22",
            "anything.invalid:22",
        ] {
            let (status, text) = raw_http(relay.proxy, connect_request(target, "")).await;
            assert_eq!(status, 403, "{target}: {text}");
            assert!(text.contains("ssh_leg_unknown"), "{target}: {text}");
        }
        // Not under `.invalid`: an ordinary egress target (refused here, as
        // the listener has no egress gateway), never a leg.
        for target in [
            "ssh-leg-0.agentdesktop.invalid.example.com:22",
            "127.0.0.1:22",
        ] {
            let (status, text) = raw_http(relay.proxy, connect_request(target, "")).await;
            assert_eq!(status, 403, "{target}: {text}");
            assert!(!text.contains("ssh_leg_unknown"), "{target}: {text}");
        }
        assert_eq!(relay.dialled(), 0, "no leg was dialled");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_proxy_form_request_for_a_leg_name_is_refused_and_no_leg_is_dialled() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let relay = leg_relay(BOX_SID).await;
        let target = crate::launch::ssh::relay_leg_authority(0);
        let (status, text) = raw_http(
            relay.proxy,
            format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "egress_refused", "{text}");
        assert_eq!(relay.dialled(), 0);
        // The leg itself is still served by its CONNECT.
        let _stream = relay.open_leg(0).await;
        assert_eq!(relay.dialled(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_names_on_a_listener_without_legs_are_refused_before_the_gateway() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = bound_relay(RelayState::Oidc, Some(stub.address), None).await;
        for target in [
            "ssh-leg-0.agentdesktop.invalid:22",
            "anything.invalid:443",
            "ANYTHING.INVALID.:443",
            "invalid:80",
        ] {
            let (status, code, _) = exchange(relay.proxy, &connect_request(target, ""))
                .await
                .error()
                .await;
            assert_eq!((status, code.as_str()), (403, "egress_refused"), "{target}");
        }
        let (status, text) = raw_http(
            relay.proxy,
            "GET http://ssh-leg-0.agentdesktop.invalid:22/ HTTP/1.1\r\nHost: ssh-leg-0.agentdesktop.invalid:22\r\nConnection: close\r\n\r\n"
                .to_owned(),
        )
        .await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "egress_refused");
        assert_eq!(stub.connections(), 0, "nothing was sent to the gateway");
        // A name outside `.invalid` still goes to the gateway.
        let reply = exchange(relay.proxy, &connect_request("invalid.example.com:443", "")).await;
        assert_eq!(reply.status, 200, "{}", reply.head);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_leg_connect_from_outside_the_box_is_closed_without_a_response() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let relay = leg_relay(OTHER_SID).await;
        let target = crate::launch::ssh::relay_leg_authority(0);
        let response = answer_to(
            relay.proxy,
            connect_request(&target, "").as_bytes(),
            Duration::from_secs(5),
        )
        .await;
        assert!(
            is_unserved(&response),
            "{:?}",
            String::from_utf8_lossy(&response)
        );
        assert_eq!(relay.dialled(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_leg_through_the_listener_has_the_leg_connection_budget() {
    use crate::launch::ssh::MAX_LEG_CONNECTIONS;
    tokio::time::timeout(Duration::from_secs(30), async {
        let relay = leg_relay(BOX_SID).await;
        let mut open = Vec::new();
        for index in 0..MAX_LEG_CONNECTIONS {
            open.push(relay.open_leg(0).await);
            assert_eq!(relay.dialled(), index + 1);
        }
        let target = crate::launch::ssh::relay_leg_authority(0);
        let (status, text) = raw_http(relay.proxy, connect_request(&target, "")).await;
        assert_eq!(status, 429, "{text}");
        assert!(text.contains("ssh_leg_over_cap"), "{text}");
        assert_eq!(relay.dialled(), MAX_LEG_CONNECTIONS);
        // A closed leg frees its place.
        drop(open.pop());
        let mut reopened = None;
        for _ in 0..100 {
            let mut stream = TcpStream::connect(relay.proxy).await.unwrap();
            stream
                .write_all(connect_request(&target, "").as_bytes())
                .await
                .unwrap();
            let head = read_head_bytes(&mut stream).await.unwrap_or_default();
            if head.starts_with("HTTP/1.1 200") {
                reopened = Some(stream);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(reopened.is_some(), "a place came free");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn revoking_the_session_ends_a_leg_through_the_listener() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let relay = leg_relay(BOX_SID).await;
        let mut stream = relay.open_leg(0).await;
        relay.sessions.revoke(&relay.session.id);
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut rest))
            .await
            .expect("the leg ends with its session")
            .ok();
        assert!(rest.is_empty(), "{rest:?}");
    })
    .await
    .unwrap();
}

// --- The session registry's read-only pairing check.

#[test]
fn matches_is_true_only_for_the_pairing_of_the_named_live_session() {
    let sessions = SessionRegistry::default();
    let now = now_unix();
    let first = sessions
        .register("claude-code", "first", SESSION_TTL, now)
        .unwrap();
    let second = sessions
        .register("claude-code", "second", SESSION_TTL, now)
        .unwrap();
    let short = sessions
        .register("claude-code", "short", Duration::from_secs(10), now)
        .unwrap();
    assert!(sessions.matches(&first.pairing, &first.id, now));
    assert!(sessions.matches(&second.pairing, &second.id, now));
    // Another live session's pairing, a wrong pairing, an unknown session.
    assert!(!sessions.matches(&second.pairing, &first.id, now));
    assert!(!sessions.matches("not-a-pairing", &first.id, now));
    assert!(!sessions.matches("", &first.id, now));
    assert!(!sessions.matches(&first.pairing, "ffffffffffffffff", now));
    // An expired session no longer matches.
    assert!(sessions.matches(&short.pairing, &short.id, now + 5));
    assert!(!sessions.matches(&short.pairing, &short.id, now + 11));
    // A revoked one neither.
    assert!(sessions.revoke(&first.id));
    assert!(!sessions.matches(&first.pairing, &first.id, now));
    assert!(sessions.matches(&second.pairing, &second.id, now));
}

#[test]
fn matches_does_not_restart_the_idle_timeout() {
    let sessions = SessionRegistry::default();
    let now = now_unix();
    let session = sessions
        .register("claude-code", "idle", SESSION_TTL, now)
        .unwrap();
    let expiry = || sessions.list(now)[0].expires_at_unix_seconds;
    let before = expiry();
    assert!(sessions.matches(&session.pairing, &session.id, now + 100));
    assert_eq!(expiry(), before);
}

// --- The preface of the WSL forwarder.

/// A launch listener for a WSL box: the Windows side of the forwarder.
async fn preface_relay(gateway: SocketAddr) -> Relay {
    bound_relay_with_rule(
        RelayState::Oidc,
        Some(gateway),
        PeerRule::Preface,
        "10.0.2.2",
        MODEL_GATEWAY.parse().unwrap(),
    )
    .await
}

fn preface_for(pairing: &str) -> String {
    format!("AGENTDESKTOP-WSL/1 {pairing}\r\n")
}

async fn read_exactly(stream: &mut TcpStream, count: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; count];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut bytes))
        .await
        .expect("no answer in time")
        .expect("the connection closed before the answer");
    bytes
}

#[tokio::test]
async fn a_correct_preface_is_answered_with_ok_and_then_the_connect_is_chained() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = preface_relay(stub.address).await;
        let mut stream = TcpStream::connect(relay.proxy).await.unwrap();
        stream
            .write_all(preface_for(&relay.session.pairing).as_bytes())
            .await
            .unwrap();
        assert_eq!(read_exactly(&mut stream, 4).await, b"OK\r\n");
        stream
            .write_all(connect_example().as_bytes())
            .await
            .unwrap();
        let head = tokio::time::timeout(Duration::from_secs(5), read_head_bytes(&mut stream))
            .await
            .expect("no response in time")
            .expect("the connection was closed");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        echo_through(&mut stream, b"through the tunnel").await;
        assert_eq!(stub.connections(), 1);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_preface_and_the_request_in_one_segment_lose_no_byte() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = preface_relay(stub.address).await;
        let mut stream = TcpStream::connect(relay.proxy).await.unwrap();
        let both = format!(
            "{}{}",
            preface_for(&relay.session.pairing),
            connect_example()
        );
        stream.write_all(both.as_bytes()).await.unwrap();
        // `OK` comes before any other byte, then the chained answer.
        assert_eq!(read_exactly(&mut stream, 4).await, b"OK\r\n");
        let head = tokio::time::timeout(Duration::from_secs(5), read_head_bytes(&mut stream))
            .await
            .expect("no response in time")
            .expect("the connection was closed");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        echo_through(&mut stream, b"x").await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_preface_that_is_wrong_gets_no_ok_and_nothing_reaches_the_gateway() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = preface_relay(stub.address).await;
        let other = new_session(&relay.sessions, "claude-code");
        let long_pairing = "a".repeat(PREFACE_MAX_BYTES + 72);
        let cases: Vec<(&str, String)> = vec![
            ("no preface", connect_example()),
            (
                "a wrong pairing",
                format!("{}{}", preface_for("not-the-pairing"), connect_example()),
            ),
            (
                "another session's pairing",
                format!("{}{}", preface_for(&other.pairing), connect_example()),
            ),
            (
                "more than 128 bytes",
                format!("{}{}", preface_for(&long_pairing), connect_example()),
            ),
            (
                "128 bytes without a line end",
                "AGENTDESKTOP-WSL/1 ".to_owned() + &"b".repeat(PREFACE_MAX_BYTES * 2),
            ),
            (
                "another version",
                format!(
                    "AGENTDESKTOP-WSL/2 {}\r\n{}",
                    relay.session.pairing,
                    connect_example()
                ),
            ),
        ];
        // The positive control: the same listener serves the right preface.
        let mut stream = TcpStream::connect(relay.proxy).await.unwrap();
        stream
            .write_all(preface_for(&relay.session.pairing).as_bytes())
            .await
            .unwrap();
        assert_eq!(read_exactly(&mut stream, 4).await, b"OK\r\n");
        drop(stream);

        for (name, bytes) in cases {
            let response = answer_to(relay.proxy, bytes.as_bytes(), Duration::from_secs(5)).await;
            assert!(
                is_unserved(&response),
                "{name}: {:?}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(stub.connections(), 0, "{name}: nothing reached the gateway");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_connection_that_sends_no_preface_in_time_is_closed_without_ok() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = preface_relay(stub.address).await;
        // The positive control: a prompt preface is answered.
        let mut prompt = TcpStream::connect(relay.proxy).await.unwrap();
        prompt
            .write_all(preface_for(&relay.session.pairing).as_bytes())
            .await
            .unwrap();
        assert_eq!(read_exactly(&mut prompt, 4).await, b"OK\r\n");

        let mut silent = TcpStream::connect(relay.proxy).await.unwrap();
        // Half a preface, then nothing.
        silent.write_all(b"AGENTDESKTOP-WSL/1 ").await.unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(PREFACE_TIMEOUT * 3, silent.read_to_end(&mut bytes))
            .await
            .expect("the listener kept a connection without a preface open")
            .ok();
        assert!(bytes.is_empty(), "{:?}", String::from_utf8_lossy(&bytes));
        assert_eq!(stub.connections(), 0);
    })
    .await
    .unwrap();
}

// --- Windows: nothing else takes a launch listener's port.

#[cfg(windows)]
#[test]
fn launch_listeners_are_bound_exclusively() {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        SO_EXCLUSIVEADDRUSE, SOCKET, SOL_SOCKET, getsockopt,
    };
    let listener = bind_launch_listener("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut value: i32 = 0;
    let mut length = std::mem::size_of::<i32>() as i32;
    // SAFETY: the socket is open for the call; the buffer is an `i32` and
    // `length` is its size.
    let result = unsafe {
        getsockopt(
            listener.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&mut value as *mut i32).cast::<u8>(),
            &mut length,
        )
    };
    assert_eq!(result, 0, "getsockopt failed");
    assert_eq!(value, 1, "SO_EXCLUSIVEADDRUSE is not set");
}

// --- The relay entry of a launch served through its channel.

/// The port the helper's forwarder has in the box's view.
const ENTRY_BOX_PORT: u16 = 41999;

fn entry_spec() -> ListenerSpec {
    ListenerSpec {
        alias: SocketAddr::from(([10, 0, 2, 2], ENTRY_BOX_PORT)),
        peer: PeerRule::Channel,
        ssh_legs: None,
    }
}

/// Serves every connection accepted on `listener` as a stream of `entry`.
fn serve_entry_on(
    listener: TcpListener,
    entry: Arc<RelayEntry>,
) -> tokio::task::JoinHandle<anyhow::Result<()>> {
    tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await?;
            let entry = entry.clone();
            connections.spawn(async move { entry.serve_connection(stream).await });
        }
    })
}

/// An entry for a new `claude-code` session, with a TCP front the tests
/// reach it by; `gateway` is the stand-in for `egress: gateway`.
async fn entry_relay(upstream: SocketAddr, gateway: Option<SocketAddr>) -> Relay {
    let (mut listeners, session, dir) = listeners_for(upstream).await;
    listeners.config.egress = gateway.map(|address| EgressGateway {
        proxy: url::Url::parse(&format!("http://{address}/")).unwrap(),
    });
    let entry = listeners.relay_entry(&session.id, entry_spec()).unwrap();
    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = front.local_addr().unwrap();
    let task = serve_entry_on(front, entry);
    Relay {
        proxy,
        alias: format!("10.0.2.2:{ENTRY_BOX_PORT}"),
        session,
        sessions: listeners.config.sessions.clone(),
        cache: listeners.cache.clone(),
        task,
        _dir: dir,
    }
}

fn entry_model_request(pairing: Option<&str>, host: &str) -> String {
    let header = pairing
        .map(|pairing| format!("{PAIRING_HEADER}: {pairing}\r\n"))
        .unwrap_or_default();
    format!(
        "POST /sandbox/v1/messages HTTP/1.1\r\nHost: {host}\r\n{header}Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    )
}

#[tokio::test]
async fn an_entry_under_deny_serves_a_model_request_with_the_pairing_and_refuses_it_without() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (upstream, seen, upstream_task) = recording_upstream().await;
        let relay = entry_relay(upstream, None).await;

        let (status, text) = raw_http(
            relay.proxy,
            entry_model_request(Some(&relay.session.pairing), &relay.alias),
        )
        .await;
        assert_eq!(status, 200, "{text}");
        assert_eq!(seen.lock().unwrap().len(), 1);

        let (status, text) = raw_http(relay.proxy, entry_model_request(None, &relay.alias)).await;
        assert_eq!(status, 403, "{text}");
        assert_eq!(raw_error_code(&text), "pairing_invalid");
        assert_eq!(seen.lock().unwrap().len(), 1, "nothing was forwarded");
        upstream_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_entry_refuses_connect_under_deny_with_egress_not_supported() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (upstream, _seen, upstream_task) = recording_upstream().await;
        let relay = entry_relay(upstream, None).await;
        let auth =
            base64::engine::general_purpose::STANDARD.encode(format!("{}:", relay.session.pairing));
        let (status, code, _) = exchange(
            relay.proxy,
            &connect_request(
                "github.com:443",
                &format!("Proxy-Authorization: Basic {auth}\r\n"),
            ),
        )
        .await
        .error()
        .await;
        assert_eq!((status, code.as_str()), (403, "egress_not_supported"));
        upstream_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_entry_refuses_a_host_that_is_not_its_alias() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (upstream, seen, upstream_task) = recording_upstream().await;
        let relay = entry_relay(upstream, None).await;
        // The positive control: the alias is served.
        let (status, text) = raw_http(
            relay.proxy,
            entry_model_request(Some(&relay.session.pairing), &relay.alias),
        )
        .await;
        assert_eq!(status, 200, "{text}");
        for host in [
            format!("127.0.0.1:{}", relay.proxy.port()),
            format!("10.0.2.2:{}", ENTRY_BOX_PORT + 1),
            "example.com".to_owned(),
        ] {
            let (status, text) = raw_http(
                relay.proxy,
                entry_model_request(Some(&relay.session.pairing), &host),
            )
            .await;
            assert_eq!(status, 403, "{host}: {text}");
            assert_eq!(raw_error_code(&text), "host_not_allowed", "{host}");
        }
        assert_eq!(seen.lock().unwrap().len(), 1, "nothing else was forwarded");
        upstream_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_entry_under_gateway_chains_connect_without_pairing_and_refuses_loopback_targets() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = entry_relay(MODEL_GATEWAY.parse().unwrap(), Some(stub.address)).await;

        let mut reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        assert_eq!(reply.status, 200, "{}", reply.head);
        echo_through(&mut reply.stream, b"through the entry").await;
        assert_eq!(stub.requests(), 1, "the CONNECT reached the stand-in");

        for target in [
            "localhost:8443",
            "127.0.0.1:15000",
            "[::1]:443",
            "169.254.169.254:80",
        ] {
            let (status, code, _) = exchange(relay.proxy, &connect_request(target, ""))
                .await
                .error()
                .await;
            assert_eq!((status, code.as_str()), (403, "egress_refused"), "{target}");
        }
        assert_eq!(
            stub.requests(),
            1,
            "a loopback target never reached the stand-in"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_entry_counts_its_tunnels_on_its_own_and_refuses_the_one_past_the_bound() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let relay = entry_relay(MODEL_GATEWAY.parse().unwrap(), Some(stub.address)).await;
        let mut open = Vec::new();
        for n in 0..MAX_EGRESS_TUNNELS {
            let mut reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
            assert_eq!(reply.status, 200, "tunnel {n}: {}", reply.head);
            echo_through(&mut reply.stream, b"x").await;
            open.push(reply);
        }
        let reply = exchange(relay.proxy, &connect_request("example.com:443", "")).await;
        let (status, code, _) = reply.error().await;
        assert_eq!((status, code.as_str()), (429, "egress_tunnels_exhausted"));
        assert_eq!(
            stub.requests(),
            MAX_EGRESS_TUNNELS,
            "the refused CONNECT sent nothing"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_second_entry_has_tunnels_of_its_own() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let stub = gateway_stub(vec![StubReply::Tunnel]).await;
        let (mut listeners, first_session, dir) =
            listeners_for(MODEL_GATEWAY.parse().unwrap()).await;
        listeners.config.egress = Some(EgressGateway {
            proxy: url::Url::parse(&format!("http://{}/", stub.address)).unwrap(),
        });
        let second_session = new_session(&listeners.config.sessions, "claude-code");
        let mut fronts = Vec::new();
        for session in [&first_session, &second_session] {
            let entry = listeners.relay_entry(&session.id, entry_spec()).unwrap();
            let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = front.local_addr().unwrap();
            fronts.push((proxy, serve_entry_on(front, entry)));
        }
        let mut open = Vec::new();
        for n in 0..MAX_EGRESS_TUNNELS {
            let reply = exchange(fronts[0].0, &connect_request("example.com:443", "")).await;
            assert_eq!(reply.status, 200, "tunnel {n}: {}", reply.head);
            open.push(reply);
        }
        let (status, code, _) = exchange(fronts[0].0, &connect_request("example.com:443", ""))
            .await
            .error()
            .await;
        assert_eq!((status, code.as_str()), (429, "egress_tunnels_exhausted"));
        // The other launch is not held up by the first one's tunnels.
        let reply = exchange(fronts[1].0, &connect_request("example.com:443", "")).await;
        assert_eq!(reply.status, 200, "{}", reply.head);
        drop(dir);
    })
    .await
    .unwrap();
}
