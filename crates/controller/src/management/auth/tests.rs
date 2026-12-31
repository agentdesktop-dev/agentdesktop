use super::providers::local::LocalAccess;
use super::*;
use crate::audit::{AuditLog, Outcome, RequestInfo};
use crate::database::Database;
use crate::management::http::is_loopback_host;
use agentdesktop_core::config::ControllerAdminAccess;
use axum::{
    body::Body,
    http::{HeaderValue, Request},
    routing::get,
};
use http_body_util::BodyExt;
use tower::ServiceExt;

#[test]
fn service_kind_does_not_replace_the_verified_subject() {
    use authentication::PrincipalKind;

    let mut principal = Principal::local();
    assert!(!principal.is_service());
    principal.kind = PrincipalKind::Human;
    assert!(!principal.is_service());
    principal.subject = "service-subject".into();
    principal.kind = PrincipalKind::Service {
        client_id: "inventory-client".into(),
    };
    assert!(principal.is_service());
    assert_eq!(principal.subject, "service-subject");
}

#[test]
fn local_claims_are_an_empty_json_object() {
    let principal = Principal::local();
    assert!(principal.claims.is_empty());
    assert_eq!(serde_json::to_value(principal.claims).unwrap(), json!({}));
}

#[test]
fn verbs_define_safety_and_named_permissions() {
    use authorization::Verb;

    for (verb, name, mutation) in [
        (Verb::Read, "read", false),
        (Verb::List, "list", false),
        (Verb::Create, "create", true),
        (Verb::Update, "update", true),
        (Verb::Delete, "delete", true),
    ] {
        let permission = format!("rbac.policy.{name}");
        let access = AccessRequest {
            verb,
            resource_class: "rbac.policy",
            resource: Some("policy-1"),
        };
        assert_eq!(access.verb, verb);
        assert_eq!(access.resource_class, "rbac.policy");
        assert_eq!(access.resource, Some("policy-1"));
        assert_eq!(access.permission(), permission);
        assert_eq!(access.verb.is_mutation(), mutation);
    }
}

fn authenticated_access() -> ControllerAdminAccess {
    serde_json::from_value(json!({
        "mode":"authenticated",
        "publicUrl":"https://admin.example",
        "transport":{"mode":"proxy"},
        "provider":{}
    }))
    .unwrap()
}

fn state(database: Database) -> super::super::State {
    state_with_source(database, super::super::DaemonConfigSource::None)
}

fn state_with_source(
    database: Database,
    source: super::super::DaemonConfigSource,
) -> super::super::State {
    let (audit, _) = AuditLog::in_memory(database.clone());
    super::super::State::new(
        database,
        crate::daemon_config::DaemonConfigStore::new(None),
        source,
        super::super::Settings {
            fleet_listen: "127.0.0.1:8443".into(),
            admin_listen: "127.0.0.1:8080".into(),
            oidc_enabled: false,
            tls_enabled: false,
            gateway_jwt_enabled: false,
            usage_enabled: false,
        },
    )
    .with_audit(audit)
}

/// Audit log on its own temporary database, streaming to memory.
struct TestAudit {
    log: AuditLog,
    lines: Arc<std::sync::Mutex<Vec<String>>>,
    path: std::path::PathBuf,
}

impl TestAudit {
    async fn new() -> Self {
        let (database, path) = database().await;
        let (log, lines) = AuditLog::in_memory(database);
        Self { log, lines, path }
    }

    fn events(&self) -> Vec<serde_json::Value> {
        stream_events(&self.lines)
    }
}

impl Drop for TestAudit {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn stream_events(lines: &std::sync::Mutex<Vec<String>>) -> Vec<serde_json::Value> {
    lines
        .lock()
        .unwrap()
        .iter()
        .map(|line| {
            assert!(line.ends_with('\n'));
            serde_json::from_str(line).unwrap()
        })
        .collect()
}

async fn database() -> (Database, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("local-admin-{}.db", uuid::Uuid::new_v4()));
    let database = Database::connect(&format!("sqlite://{}?mode=rwc", path.display()))
        .await
        .unwrap();
    (database, path)
}

#[tokio::test]
async fn handlers_own_operations_and_axum_selects_the_matching_handler() {
    use authorization::Verb;
    async fn read(auth: Context) -> Result<String, Error> {
        let access = AccessRequest {
            verb: Verb::Read,
            resource_class: "admin",
            resource: None,
        };
        auth.require(access).await?;
        Ok(access.permission())
    }
    async fn delete(auth: Context) -> Result<String, Error> {
        let access = AccessRequest {
            verb: Verb::Delete,
            resource_class: "devices",
            resource: None,
        };
        empty_mutation(&auth, access).await?;
        Ok(access.permission())
    }
    let audit = TestAudit::new().await;
    let auth = Auth::new(Arc::new(LocalAccess), audit.log.clone());
    let app = Router::new().route(
        "/device",
        auth.authenticate_api(get(read))
            .merge(auth.authenticate_api(axum::routing::delete(delete))),
    );
    for (method, verb) in [
        (Method::GET, Verb::Read),
        (Method::HEAD, Verb::Read),
        (Method::DELETE, Verb::Delete),
    ] {
        let response = request(app.clone(), "/device", method.clone(), HeaderMap::new()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        if method != Method::HEAD {
            assert_eq!(
                body.as_ref(),
                if verb == Verb::Read {
                    b"admin.read".as_slice()
                } else {
                    b"devices.delete".as_slice()
                }
            );
        } else {
            assert!(body.is_empty());
        }
    }
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::OPTIONS] {
        assert_eq!(
            request(app.clone(), "/device", method, HeaderMap::new())
                .await
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }
}

/// Authorizes and audits a change that does nothing, for tests of routing and
/// authorization.
async fn empty_mutation(auth: &Context, access: AccessRequest<'_>) -> Result<(), Error> {
    auth.mutate(access, |transaction| async {
        Ok((transaction, (), Outcome::Succeeded))
    })
    .await
    .map_err(|error| match error {
        MutateError::Refused(error) => error,
        MutateError::Failed(error) => panic!("empty mutation failed: {error:#}"),
    })
}

fn app(auth: &Auth) -> Router {
    crate::management::http::Policy::Local.apply(
        Router::new()
            .route(
                "/api/v1/test",
                auth.authenticate_api(get(|auth: Context| async move {
                    auth.require(AccessRequest {
                        verb: authorization::Verb::Read,
                        resource_class: "admin",
                        resource: None,
                    })
                    .await?;
                    Ok::<_, Error>("private")
                }))
                .merge(
                    auth.authenticate_api(axum::routing::delete(|auth: Context| async move {
                        let access = AccessRequest {
                            verb: authorization::Verb::Delete,
                            resource_class: "devices",
                            resource: None,
                        };
                        empty_mutation(&auth, access).await?;
                        Ok::<_, Error>(StatusCode::NO_CONTENT)
                    })),
                ),
            )
            .merge(auth.routes()),
    )
}

async fn request(app: Router, path: &str, method: Method, headers: HeaderMap) -> Response {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .unwrap();
    *request.headers_mut() = headers;
    app.oneshot(request).await.unwrap()
}

#[tokio::test]
async fn management_router_does_not_publish_the_gateway_jwks() {
    let (database, path) = database().await;
    let router = super::super::router(
        state(database),
        &ControllerAdminAccess::Local,
        super::super::Extensions::default(),
    )
    .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, "127.0.0.1:8080".parse().unwrap());
    let response = request(router, "/.well-known/jwks.json", Method::GET, headers).await;
    assert_ne!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/jwk-set+json")
    );
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn settings_include_controller_version() {
    let (database, path) = database().await;
    let router = super::super::router(
        state(database),
        &ControllerAdminAccess::Local,
        super::super::Extensions::default(),
    )
    .unwrap();
    let response = request(router, "/api/v1/settings", Method::GET, HeaderMap::new()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let settings: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        settings["version"],
        option_env!("AGENTDESKTOP_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(settings["fleet_listen"], "127.0.0.1:8443");
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn local_mode_keeps_ui_api_and_bootstrap_without_session_tables() {
    let (database, path) = database().await;
    let audit = TestAudit::new().await;
    let auth = Auth::new(Arc::new(LocalAccess), audit.log.clone());
    let response = request(app(&auth), "/auth/session", Method::GET, HeaderMap::new()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let info: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(info["mode"], "local");
    assert_eq!(info["authenticated"], true);
    assert_eq!(info["role"], "operator");
    assert_eq!(
        info["permissions"],
        json!(authorization::permission_names())
    );
    assert_eq!(
        request(app(&auth), "/api/v1/test", Method::GET, HeaderMap::new())
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        request(app(&auth), "/api/v1/test", Method::DELETE, HeaderMap::new())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(app(&auth), "/auth/activity", Method::POST, HeaderMap::new())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    for (action, method) in [("/auth/login", Method::GET), ("/auth/logout", Method::POST)] {
        assert_eq!(
            request(app(&auth), action, method, HeaderMap::new())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    let (sessions,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='admin_sessions'",
    )
    .fetch_one(database.pool())
    .await
    .unwrap();
    assert_eq!(sessions, 0);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn local_mode_rejects_rebinding_and_cross_site_mutations() {
    let audit = TestAudit::new().await;
    let auth = Auth::new(Arc::new(LocalAccess), audit.log.clone());
    // Every loopback address `adminListener.listen` accepts in local mode, not just .1.
    for host in [
        "localhost:8080",
        "LOCALHOST:8080",
        "127.0.0.1:8080",
        "127.12.34.56:8080",
        "127.255.255.254",
        "[::1]:8080",
    ] {
        assert!(is_loopback_host(host), "{host}");
    }
    for host in [
        "evil.example",
        "localhost.evil.example",
        "evil@localhost",
        "localhost/path",
        "128.0.0.1:8080",
        "10.0.0.1:8080",
        "[::ffff:127.0.0.1]:8080",
        "[::2]:8080",
        "",
    ] {
        assert!(!is_loopback_host(host), "{host}");
    }
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static("evil.example"));
    assert_eq!(
        request(app(&auth), "/api/v1/test", Method::GET, headers.clone())
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    headers.insert(header::HOST, HeaderValue::from_static("localhost:8080"));
    for origin in [
        "https://evil.example",
        "http://localhost:9999",
        "https://localhost:8080",
        "null",
    ] {
        headers.insert(header::ORIGIN, HeaderValue::from_static(origin));
        assert_eq!(
            request(app(&auth), "/api/v1/test", Method::DELETE, headers.clone())
                .await
                .status(),
            StatusCode::FORBIDDEN,
            "{origin}"
        );
        // Reads stay available; browsers do not expose cross-origin responses.
        assert_eq!(
            request(app(&auth), "/api/v1/test", Method::GET, headers.clone())
                .await
                .status(),
            StatusCode::OK,
            "{origin}"
        );
    }
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("http://localhost:8080"),
    );
    assert_eq!(
        request(app(&auth), "/api/v1/test", Method::DELETE, headers.clone())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    headers.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    assert_eq!(
        request(app(&auth), "/api/v1/test", Method::DELETE, headers)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let routes = Router::new().route(
        "/api/extension/policy",
        auth.authenticate_api(get(|auth: Context| async move {
            auth.require(AccessRequest {
                verb: authorization::Verb::Read,
                resource_class: "rbac.policy",
                resource: None,
            })
            .await?;
            Ok::<_, Error>("secret")
        })),
    );
    assert_eq!(
        request(
            routes,
            "/api/extension/policy",
            Method::GET,
            HeaderMap::new()
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_admin_listener_applies_its_configured_connection_limits() {
    use tokio::io::AsyncReadExt;
    let (database, path) = database().await;
    let router = super::super::router(
        state(database),
        &ControllerAdminAccess::Local,
        super::super::Extensions::default(),
    )
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let limits = agentdesktop_core::config::ControllerAdminLimitsConfig {
        max_connections: 2,
        connections_per_address: 2,
    };
    let server = tokio::spawn(async move {
        super::super::serve_router(
            listener,
            router,
            &ControllerAdminAccess::Local,
            limits,
            &crate::metrics::LimitMetrics::disabled(),
        )
        .await
    });
    let bounded = |future| tokio::time::timeout(std::time::Duration::from_secs(5), future);
    let mut first = bounded(tokio::net::TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();
    let mut second = bounded(tokio::net::TcpStream::connect(address))
        .await
        .unwrap()
        .unwrap();

    // A third connection, at a cap of two, closes one of the idle ones. Which
    // one depends on admission order, which this test does not control.
    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap()
        .get(format!("http://{address}/auth/session"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let (mut first_buffer, mut second_buffer) = ([0; 16], [0; 16]);
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::select! {
            read = first.read(&mut first_buffer) => read,
            read = second.read(&mut second_buffer) => read,
        }
    })
    .await
    .expect("no idle connection was closed at the cap");
    assert!(matches!(closed, Ok(0) | Err(_)));
    server.abort();
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn authenticated_configuration_is_rejected_without_a_provider() {
    let (database, path) = database().await;
    let error = match super::super::serve(
        state(database),
        agentdesktop_core::config::ControllerAdminListener {
            listen: "127.0.0.1:0".parse().unwrap(),
            access: authenticated_access(),
            limits: Default::default(),
        },
        super::super::Extensions::default(),
        &crate::metrics::LimitMetrics::disabled(),
    )
    .await
    {
        Ok(_) => panic!("a build without a provider must not enable remote authentication"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("requires a compiled-in authentication provider")
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn admin_read_covers_every_management_read_but_no_mutation() {
    use authorization::Verb;

    for (verb, resource_class, covered) in [
        (Verb::Read, "admin", true),
        (Verb::List, "devices", true),
        (Verb::Read, "devices", true),
        (Verb::Read, "daemon-config", true),
        (Verb::List, "daemon-config", true),
        (Verb::Read, "settings", true),
        (Verb::Read, "usage", true),
        (Verb::Read, "audit", true),
        (Verb::Delete, "devices", false),
        (Verb::Update, "daemon-config", false),
        // Reads outside the catalog, such as an extension's policy, are not covered.
        (Verb::Read, "rbac.policy", false),
        (Verb::List, "settings", false),
    ] {
        let access = AccessRequest {
            verb,
            resource_class,
            resource: Some("device-1"),
        };
        assert_eq!(
            access.covered_by_admin_read(),
            covered,
            "{}",
            access.permission()
        );
    }
}

/// Authenticates everyone and records each operation the handlers check.
struct RecordingProvider(Arc<std::sync::Mutex<Vec<String>>>);

#[async_trait]
impl Provider for RecordingProvider {
    fn routes(&self) -> Router {
        Router::new()
    }

    async fn authenticate(
        &self,
        _headers: &HeaderMap,
        _mode: RequestMode,
    ) -> Result<Option<Principal>, Error> {
        Ok(Some(Principal::local()))
    }

    async fn check(
        &self,
        _principal: &Principal,
        _headers: &HeaderMap,
        access: AccessRequest<'_>,
    ) -> Result<(), Error> {
        self.0.lock().unwrap().push(match access.resource {
            Some(resource) => format!("{} {resource}", access.permission()),
            None => access.permission(),
        });
        Ok(())
    }
}

#[tokio::test]
async fn management_routes_check_precise_operations() {
    let (database, path) = database().await;
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let router = super::super::router(
        state(database),
        &authenticated_access(),
        super::super::Extensions {
            authentication: Some(Arc::new(RecordingProvider(calls.clone()))),
            ..Default::default()
        },
    )
    .unwrap();
    for (method, path, expected) in [
        (Method::GET, "/api/v1/overview", "devices.list"),
        (Method::GET, "/api/v1/devices", "devices.list"),
        (
            Method::GET,
            "/api/v1/devices/device-1",
            "devices.read device-1",
        ),
        (
            Method::DELETE,
            "/api/v1/devices/device-1",
            "devices.delete device-1",
        ),
        (Method::GET, "/api/v1/daemon-config", "daemon-config.read"),
        (Method::PUT, "/api/v1/daemon-config", "daemon-config.update"),
        (
            Method::GET,
            "/api/v1/daemon-config/configs/pilot",
            "daemon-config.read pilot",
        ),
        (
            Method::PUT,
            "/api/v1/daemon-config/configs/default",
            "daemon-config.update default",
        ),
        (
            Method::GET,
            "/api/v1/daemon-config/revisions",
            "daemon-config.list",
        ),
        (
            Method::GET,
            "/api/v1/daemon-config/revisions/3",
            "daemon-config.read",
        ),
        (Method::GET, "/api/v1/settings", "settings.read"),
        (Method::GET, "/api/v1/usage", "usage.read"),
        (Method::GET, "/devices", "admin.read"),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        request(router.clone(), path, method.clone(), headers).await;
        assert_eq!(
            calls.lock().unwrap().drain(..).collect::<Vec<_>>(),
            [expected],
            "{method} {path}"
        );
    }
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn daemon_config_update_checks_permission_before_decoding_json() {
    let (database, path) = database().await;
    let router = super::super::router(
        state(database),
        &authenticated_access(),
        super::super::Extensions {
            authentication: Some(Arc::new(TokenProvider)),
            ..Default::default()
        },
    )
    .unwrap();
    let mut request = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/daemon-config")
        .header(header::AUTHORIZATION, "Bearer viewer")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from("{"))
        .unwrap();
    request
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static("admin.example"));
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
        "forbidden"
    );
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn database_mode_saves_valid_configs_and_reports_rejections() {
    let (database, path) = database().await;
    let router = super::super::router(
        state_with_source(database.clone(), super::super::DaemonConfigSource::Database),
        &ControllerAdminAccess::Local,
        super::super::Extensions::default(),
    )
    .unwrap();

    async fn put(router: Router, body: &str) -> Response {
        let mut request = Request::builder()
            .method(Method::PUT)
            .uri("/api/v1/daemon-config")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(body.to_owned()))
            .unwrap();
        request
            .headers_mut()
            .insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
        router.oneshot(request).await.unwrap()
    }

    let invalid = put(
        router.clone(),
        r#"{"base_revision":0,"yaml":"programs: [","message":"bad"}"#,
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(
            &invalid.into_body().collect().await.unwrap().to_bytes()
        )
        .unwrap()["error"],
        "invalid_daemon_config"
    );
    assert!(database.latest_daemon_config().await.unwrap().is_none());

    let saved = put(
        router.clone(),
        r#"{"base_revision":0,"yaml":"programs: {}\n","message":"Initial"}"#,
    )
    .await;
    assert_eq!(saved.status(), StatusCode::OK);
    let saved: serde_json::Value =
        serde_json::from_slice(&saved.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(saved["revision"], 1);
    assert_eq!(saved["changed"], true);
    assert_eq!(saved["author"]["kind"], "local");
    assert_eq!(saved["source"], "database");
    assert_eq!(saved["writable"], true);
    assert_eq!(saved["yaml"], "programs: {}\n");
    assert_eq!(saved["sha256"].as_str().unwrap().len(), 64);
    let audit = database.list_audit_events(None, 1).await.unwrap();
    assert_eq!(audit[0].event["action"], "daemon-config.update");
    assert_eq!(audit[0].event["outcome"], "succeeded");

    let mut history_request = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/daemon-config/revisions?limit=10")
        .body(Body::empty())
        .unwrap();
    history_request
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
    let history = router.clone().oneshot(history_request).await.unwrap();
    assert_eq!(history.status(), StatusCode::OK);
    let history: serde_json::Value =
        serde_json::from_slice(&history.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(history["revisions"][0]["revision"], 1);

    let mut revision_request = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/daemon-config/revisions/1")
        .body(Body::empty())
        .unwrap();
    revision_request
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
    let revision = router.clone().oneshot(revision_request).await.unwrap();
    assert_eq!(revision.status(), StatusCode::OK);
    let revision: serde_json::Value =
        serde_json::from_slice(&revision.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(revision["yaml"], "programs: {}\n");

    let unchanged = put(
        router.clone(),
        r#"{"base_revision":1,"yaml":"programs: {}\n"}"#,
    )
    .await;
    assert_eq!(unchanged.status(), StatusCode::OK);
    let unchanged: serde_json::Value =
        serde_json::from_slice(&unchanged.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(unchanged["revision"], 1);
    assert_eq!(unchanged["changed"], false);
    assert_eq!(
        database
            .list_daemon_config_revisions(None, 10)
            .await
            .unwrap()
            .len(),
        1
    );

    let stale = put(
        router.clone(),
        r#"{"base_revision":0,"yaml":"programs: {}\n"}"#,
    )
    .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);

    let too_large_yaml = "x".repeat(256 * 1024 + 1);
    let too_large = put(
        router,
        &serde_json::json!({"base_revision": 1, "yaml": too_large_yaml}).to_string(),
    )
    .await;
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        database
            .list_daemon_config_revisions(None, 10)
            .await
            .unwrap()
            .len(),
        1
    );

    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn database_mode_saves_assignments_and_single_configurations() {
    let (database, path) = database().await;
    let state = state_with_source(database.clone(), super::super::DaemonConfigSource::Database);
    let store = state.daemon_config.clone();
    let router = super::super::router(
        state,
        &ControllerAdminAccess::Local,
        super::super::Extensions::default(),
    )
    .unwrap();
    let call = async |method: Method, path: &str, body: serde_json::Value| {
        let request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/daemon-config{path}"))
            .header(header::HOST, "127.0.0.1:8080")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        )
    };
    let default = "programs: {}\n";
    let pilot = json!({
        "name": "pilot",
        "match": "device.bucket < 10",
        "yaml": "programs:\n  codex: {}\n",
    });

    // One invalid name, selector or document fails the whole save.
    for (field, value, detail) in [
        ("name", "default", "reserved"),
        ("match", "device.hostnme == 'x'", "hostnme"),
        ("yaml", "programs: [", r#"assignment "pilot""#),
    ] {
        let mut invalid = pilot.clone();
        invalid[field] = value.into();
        let (status, body) = call(
            Method::PUT,
            "",
            json!({"base_revision": 0, "yaml": default, "assignments": [invalid]}),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{field}");
        assert!(body["detail"].as_str().unwrap().contains(detail), "{body}");
    }
    assert!(database.latest_daemon_config().await.unwrap().is_none());

    let (status, saved) = call(
        Method::PUT,
        "",
        json!({"base_revision": 0, "yaml": default, "assignments": [pilot]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["assignments"], json!([pilot]));
    let set = store.current_set().expect("published");
    assert_eq!(set.revision(), 1);
    assert_eq!(set.assignments()[0].name, "pilot");
    assert_eq!(set.assignments()[0].config.revision, 1);

    // A client that does not send the assignments keeps them.
    let default = "programs:\n  claudeCode: {}\n";
    let (status, saved) = call(
        Method::PUT,
        "",
        json!({"base_revision": 1, "yaml": default}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved["revision"], 2);
    assert_eq!(saved["assignments"], json!([pilot]));

    // One configuration, audited under its name.
    let (_, read) = call(Method::GET, "/configs/pilot", json!(null)).await;
    assert_eq!(read["match"], pilot["match"]);
    assert_eq!(read["yaml"], pilot["yaml"]);
    assert_eq!(read["revision"], 2);
    let edit = json!({"base_revision": 2, "yaml": "programs: {}\n"});
    let (status, saved) = call(Method::PUT, "/configs/pilot", edit.clone()).await;
    assert_eq!(status, StatusCode::OK);
    // Only that one is returned: the caller may not be allowed to read others.
    assert_eq!(
        saved,
        json!({
            "name": "pilot",
            "match": pilot["match"],
            "yaml": "programs: {}\n",
            "revision": 3,
            "changed": true,
        })
    );
    let stored = database.latest_daemon_config().await.unwrap().unwrap();
    assert_eq!(stored.yaml, default);
    assert_eq!(stored.assignments[0].yaml, "programs: {}\n");
    let audit = database.list_audit_events(None, 1).await.unwrap();
    assert_eq!(audit[0].event["target"]["id"], "pilot");

    let (status, _) = call(Method::PUT, "/configs/pilot", edit).await;
    assert_eq!(status, StatusCode::CONFLICT);
    for method in [Method::GET, Method::PUT] {
        let (status, body) = call(
            method,
            "/configs/missing",
            json!({"base_revision": 3, "yaml": default}),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "config_not_found");
    }

    // `null` could mean to keep or to remove them, so it is refused.
    let (status, _) = call(
        Method::PUT,
        "",
        json!({"base_revision": 3, "yaml": default, "assignments": null}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // History keeps each set; an empty list removes the assignments.
    let (_, first) = call(Method::GET, "/revisions/1", json!(null)).await;
    assert_eq!(first["assignments"], json!([pilot]));
    let (_, saved) = call(
        Method::PUT,
        "",
        json!({"base_revision": 3, "yaml": default, "assignments": []}),
    )
    .await;
    assert_eq!(saved["revision"], 4);
    assert_eq!(saved["changed"], true);
    assert!(store.current_set().unwrap().assignments().is_empty());

    // The whole set is bounded, not only each document.
    let large = format!("# {}\n", "x".repeat(250 * 1024));
    let assignments: Vec<_> = (0..5)
        .map(|index| json!({"name": format!("n{index}"), "match": "true", "yaml": large}))
        .collect();
    let (status, _) = call(
        Method::PUT,
        "",
        json!({"base_revision": 4, "yaml": default, "assignments": assignments}),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // Also as JSON, where quotes take two bytes: a save by name cannot make a
    // set that no longer fits in one request.
    let quotes = format!("# {}\n{default}", "\"".repeat(254 * 1024));
    let mut assignments: Vec<_> = (0..4)
        .map(|index| json!({"name": format!("n{index}"), "match": "true", "yaml": quotes}))
        .collect();
    assignments[3]["yaml"] = default.into();
    let (status, _) = call(
        Method::PUT,
        "",
        json!({"base_revision": 4, "yaml": default, "assignments": assignments}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        Method::PUT,
        "/configs/n3",
        json!({"base_revision": 5, "yaml": quotes}),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn daemon_config_save_rolls_back_if_audit_completion_fails() {
    let (database, path) = database().await;
    sqlx::raw_sql(
        "CREATE TRIGGER refuse_completions BEFORE INSERT ON admin_audit_events
         BEGIN SELECT RAISE(ABORT, 'refused'); END",
    )
    .execute(database.pool())
    .await
    .unwrap();
    let router = super::super::router(
        state_with_source(database.clone(), super::super::DaemonConfigSource::Database),
        &ControllerAdminAccess::Local,
        super::super::Extensions::default(),
    )
    .unwrap();
    let request = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/daemon-config")
        .header(header::HOST, "127.0.0.1:8080")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(r#"{"base_revision":0,"yaml":"programs: {}\n"}"#))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(database.latest_daemon_config().await.unwrap().is_none());
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn concurrent_daemon_config_saves_are_audited_and_only_one_wins() {
    let (database, path) = database().await;
    let router = super::super::router(
        state_with_source(database.clone(), super::super::DaemonConfigSource::Database),
        &ControllerAdminAccess::Local,
        super::super::Extensions::default(),
    )
    .unwrap();
    let request = |yaml: &str| {
        Request::builder()
            .method(Method::PUT)
            .uri("/api/v1/daemon-config")
            .header(header::HOST, "127.0.0.1:8080")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(
                json!({"base_revision": 0, "yaml": yaml}).to_string(),
            ))
            .unwrap()
    };
    let (first, second) = tokio::join!(
        router.clone().oneshot(request("# first\nprograms: {}\n")),
        router.oneshot(request("# second\nprograms: {}\n"))
    );
    let statuses = [first.unwrap().status(), second.unwrap().status()];
    assert!(statuses.contains(&StatusCode::OK), "{statuses:?}");
    assert!(statuses.contains(&StatusCode::CONFLICT), "{statuses:?}");
    assert_eq!(
        database
            .list_daemon_config_revisions(None, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let audit = database.list_audit_events(None, 10).await.unwrap();
    assert_eq!(audit.len(), 2);
    assert!(
        audit
            .iter()
            .all(|row| row.event["action"] == "daemon-config.update")
    );
    assert!(audit.iter().any(|row| row.event["outcome"] == "succeeded"));
    assert!(audit.iter().any(|row| row.event["outcome"] == "failed"));
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn file_mode_remains_read_only_and_does_not_create_history() {
    let (database, path) = database().await;
    let router = super::super::router(
        state_with_source(database.clone(), super::super::DaemonConfigSource::File),
        &ControllerAdminAccess::Local,
        super::super::Extensions::default(),
    )
    .unwrap();

    let mut get_request = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/daemon-config")
        .body(Body::empty())
        .unwrap();
    get_request
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
    let response = router.clone().oneshot(get_request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(response["source"], "file");
    assert_eq!(response["writable"], false);

    let mut put_request = Request::builder()
        .method(Method::PUT)
        .uri("/api/v1/daemon-config")
        .body(Body::from("invalid JSON"))
        .unwrap();
    put_request
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
    let response = router.clone().oneshot(put_request).await.unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.headers()[header::ALLOW], "GET");

    let mut history_request = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/daemon-config/revisions")
        .body(Body::empty())
        .unwrap();
    history_request
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
    assert_eq!(
        router.oneshot(history_request).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    assert!(database.latest_daemon_config().await.unwrap().is_none());
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn local_configuration_is_rejected_with_a_provider() {
    let (database, path) = database().await;
    let error = match super::super::router(
        state(database),
        &ControllerAdminAccess::Local,
        super::super::Extensions {
            authentication: Some(Arc::new(TokenProvider)),
            ..Default::default()
        },
    ) {
        Ok(_) => panic!("a compiled-in provider must not run under the local policy"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("requires adminListener.access.mode authenticated")
    );
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn middleware_supplies_context_and_handlers_own_authorization() {
    async fn without_context(_auth: Context) -> StatusCode {
        panic!("a handler without authenticated context must not execute");
    }
    let audit = TestAudit::new().await;
    let auth = Auth::new(Arc::new(LocalAccess), audit.log.clone());
    let authenticated = Router::new().route(
        "/new-api",
        auth.authenticate_api(get(
            |auth: Context, extensions: axum::http::Extensions| async move {
                assert!(extensions.get::<Arc<Principal>>().is_none());
                assert_eq!(auth.principal().subject, Principal::local().subject);
                "authenticated"
            },
        )),
    );
    let response = request(authenticated, "/new-api", Method::GET, HeaderMap::new()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let unprotected = Router::new().route("/new-api", get(without_context));
    assert_eq!(
        request(unprotected, "/new-api", Method::GET, HeaderMap::new())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let unknown = Router::new().route(
        "/new-api",
        auth.authenticate_api(get(|auth: Context| async move {
            auth.require(AccessRequest {
                verb: authorization::Verb::Read,
                resource_class: "unknown",
                resource: None,
            })
            .await?;
            Ok::<_, Error>("private")
        })),
    );
    assert_eq!(
        request(unknown, "/new-api", Method::GET, HeaderMap::new())
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn request_context_shares_evidence_and_checks_borrowed_operation_and_resource() {
    let principal = Arc::new(Principal::local());
    let audit = TestAudit::new().await;
    let context = Context::new(
        Arc::new(LocalAccess),
        principal.clone(),
        HeaderMap::new(),
        audit.log.clone(),
        RequestInfo::new(&Method::GET, "/", &HeaderMap::new(), None),
    );
    let extracted = context.clone();
    assert!(Arc::ptr_eq(&context.principal, &extracted.principal));
    assert!(Arc::ptr_eq(&context.headers, &extracted.headers));
    assert!(Arc::ptr_eq(&extracted.principal, &principal));

    // Neither input has a static lifetime or is transferred into the provider.
    let resource_class = String::from("admin");
    let resource = String::from("device-123");
    extracted
        .require(AccessRequest {
            verb: authorization::Verb::Read,
            resource_class: &resource_class,
            resource: Some(&resource),
        })
        .await
        .unwrap();
    assert_eq!(resource_class, "admin");
    assert_eq!(resource, "device-123");
}

#[tokio::test]
async fn read_only_routes_explicitly_deny_writes() {
    let audit = TestAudit::new().await;
    let auth = Auth::new(Arc::new(LocalAccess), audit.log.clone());
    let router = Router::new().route(
        "/read-only",
        auth.authenticate_api(get(|| async { "data" })),
    );
    assert_eq!(
        request(router.clone(), "/read-only", Method::GET, HeaderMap::new())
            .await
            .status(),
        StatusCode::OK
    );
    let response = request(router, "/read-only", Method::POST, HeaderMap::new()).await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

/// Extension-style provider: a bearer token names the subject, and only "admin" may
/// delete devices.
struct TokenProvider;

#[async_trait]
impl Provider for TokenProvider {
    fn routes(&self) -> Router {
        Router::new().route("/auth/session", get(|| async { "session" }))
    }

    async fn authenticate(
        &self,
        headers: &HeaderMap,
        _mode: RequestMode,
    ) -> Result<Option<Principal>, Error> {
        let Some(value) = headers.get(header::AUTHORIZATION) else {
            return Ok(None);
        };
        let subject = value
            .to_str()
            .ok()
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or(Error(StatusCode::UNAUTHORIZED, "invalid_token"))?;
        Ok(Some(Principal {
            issuer: "https://id.example".into(),
            subject: subject.into(),
            kind: authentication::PrincipalKind::Human,
            claims: Default::default(),
            auth_time: None,
            claims_verified_at: 0,
        }))
    }

    async fn check(
        &self,
        principal: &Principal,
        _headers: &HeaderMap,
        access: AccessRequest<'_>,
    ) -> Result<(), Error> {
        if (access.verb.is_mutation() || access.resource_class == authorization::AUDIT)
            && principal.subject != "admin"
        {
            return Err(Error(StatusCode::FORBIDDEN, "forbidden"));
        }
        Ok(())
    }
}

fn bearer(subject: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {subject}")).unwrap(),
    );
    headers
}

#[tokio::test]
async fn extension_providers_authenticate_and_authorize_the_management_router() {
    let (database, path) = database().await;
    let router = super::super::router(
        state(database),
        &authenticated_access(),
        super::super::Extensions {
            authentication: Some(Arc::new(TokenProvider)),
            routes: vec![super::super::ProtectedRoutes {
                path: "/api/extension",
                methods: get(|auth: Context| async move {
                    auth.require(AccessRequest {
                        verb: authorization::Verb::Read,
                        resource_class: "extension",
                        resource: None,
                    })
                    .await?;
                    Ok::<_, Error>(auth.principal().subject.clone())
                }),
            }],
            assets: Some(|_| None),
        },
    )
    .unwrap();
    let response = request(router.clone(), "/devices", Method::GET, HeaderMap::new()).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/auth/login");
    assert_eq!(
        request(
            router.clone(),
            "/api/v1/devices",
            Method::GET,
            HeaderMap::new()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let mut invalid = HeaderMap::new();
    invalid.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic x"));
    assert_eq!(
        request(router.clone(), "/api/v1/devices", Method::GET, invalid)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let response = request(
        router.clone(),
        "/api/v1/devices",
        Method::GET,
        bearer("viewer"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        response
            .headers()
            .contains_key(header::STRICT_TRANSPORT_SECURITY)
    );
    let body = request(
        router.clone(),
        "/api/extension",
        Method::GET,
        bearer("viewer"),
    )
    .await
    .into_body()
    .collect()
    .await
    .unwrap()
    .to_bytes();
    assert_eq!(body.as_ref(), b"viewer");
    assert_eq!(
        request(
            router.clone(),
            "/api/v1/devices/device-1",
            Method::DELETE,
            bearer("viewer")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            router.clone(),
            "/api/v1/devices/device-1",
            Method::DELETE,
            bearer("admin")
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(router, "/auth/session", Method::GET, HeaderMap::new())
            .await
            .status(),
        StatusCode::OK
    );
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn direct_tls_transport_serves_the_authenticated_router_over_https_only() {
    let (database, path) = database().await;
    let directory = std::env::temp_dir().join(format!("admin-tls-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let certificate = directory.join("certificate.pem");
    let key = directory.join("key.pem");
    std::fs::write(&certificate, cert.pem()).unwrap();
    std::fs::write(&key, signing_key.serialize_pem()).unwrap();
    let ControllerAdminAccess::Authenticated(mut admin) = authenticated_access() else {
        unreachable!();
    };
    admin.transport = agentdesktop_core::config::ControllerAdminTransport::Tls { certificate, key };
    let access = ControllerAdminAccess::Authenticated(admin);
    let router = super::super::router(
        state(database),
        &access,
        super::super::Extensions {
            authentication: Some(Arc::new(TokenProvider)),
            ..Default::default()
        },
    )
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        super::super::serve_router(
            listener,
            router,
            &access,
            Default::default(),
            &crate::metrics::LimitMetrics::disabled(),
        )
        .await
    });
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(cert.pem().as_bytes()).unwrap())
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://{address}/api/v1/devices");
    let mut response = None;
    for _ in 0..50 {
        match client.get(&url).send().await {
            Ok(ok) => {
                response = Some(ok);
                break;
            }
            Err(error) if error.is_connect() => {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Err(error) => panic!("HTTPS probe failed: {error}"),
        }
    }
    let response = response.expect("admin TLS server did not start");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers()[header::STRICT_TRANSPORT_SECURITY],
        "max-age=31536000"
    );
    let response = client.get(&url).bearer_auth("viewer").send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The listener advertises ALPN, so HTTP/2 clients negotiate it.
    assert_eq!(response.version(), reqwest::Version::HTTP_2);
    assert!(
        client
            .get(format!("http://{address}/api/v1/devices"))
            .bearer_auth("viewer")
            .send()
            .await
            .map_or(true, |response| !response.status().is_success()),
        "plaintext must not reach the TLS listener"
    );
    server.abort();
    std::fs::remove_dir_all(directory).unwrap();
    std::fs::remove_file(path).unwrap();
}

fn audited_router(database: Database, audit: AuditLog) -> Router {
    super::super::router(
        state(database).with_audit(audit),
        &authenticated_access(),
        super::super::Extensions {
            authentication: Some(Arc::new(TokenProvider)),
            assets: Some(|_| None),
            ..Default::default()
        },
    )
    .unwrap()
}

async fn enroll(database: &Database, device_id: &str) {
    database
        .enroll_device(device_id, "host", "https://id.example", "owner", None)
        .await
        .unwrap();
}

async fn enrolled_database() -> (Database, std::path::PathBuf) {
    let (database, path) = database().await;
    enroll(&database, "device-1").await;
    (database, path)
}

async fn json_body(response: Response) -> serde_json::Value {
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

#[tokio::test]
async fn device_deletion_is_audited_with_actor_target_and_outcome() {
    let (database, path) = enrolled_database().await;
    let (audit, lines) = AuditLog::in_memory(database.clone());
    let router = audited_router(database.clone(), audit);
    let mut headers = bearer("admin");
    headers.insert(header::USER_AGENT, HeaderValue::from_static("audit-test"));
    let response = request(
        router.clone(),
        "/api/v1/devices/device-1",
        Method::DELETE,
        headers.clone(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(database.get_device("device-1").await.unwrap().is_none());

    let events = stream_events(&lines);
    let [attempted, completed] = &events[..] else {
        panic!("expected attempted and completed events: {events:?}");
    };
    for event in [attempted, completed] {
        assert_eq!(event["schema"], "agentdesktop.audit.v1");
        assert_eq!(event["actor"]["kind"], "human");
        assert_eq!(event["actor"]["issuer"], "https://id.example");
        assert_eq!(event["actor"]["subject"], "admin");
        assert_eq!(event["action"], "devices.delete");
        assert_eq!(
            event["target"],
            json!({ "class": "devices", "id": "device-1" })
        );
        assert_eq!(event["request"]["method"], "DELETE");
        assert_eq!(event["request"]["path"], "/api/v1/devices/device-1");
        assert_eq!(event["request"]["user_agent"], "audit-test");
        assert!(event["time"].as_str().unwrap().ends_with('Z'));
    }
    assert_eq!(attempted["request"]["id"], completed["request"]["id"]);
    assert_eq!(attempted["event"], "action.attempted");
    assert_eq!(attempted["outcome"], "authorized");
    assert_eq!(completed["event"], "action.completed");
    assert_eq!(completed["outcome"], "succeeded");
    // Completed in the delete's transaction, before the HTTP status is known.
    assert!(completed.get("status").is_none());
    // Streamed lines are numbered per stream, so the SIEM can spot a lost line.
    assert_eq!(attempted["stream"]["seq"], 1);
    assert_eq!(completed["stream"]["seq"], 2);
    assert_eq!(attempted["stream"]["id"], completed["stream"]["id"]);
    // Only the completion is stored; the attempt goes to the SIEM alone.
    assert!(attempted.get("seq").is_none());
    assert!(completed["seq"].is_i64());

    let response = request(router, "/api/v1/devices/device-1", Method::DELETE, headers).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let events = stream_events(&lines);
    let missing = events.last().unwrap();
    assert_eq!(missing["outcome"], "not_found");
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn denials_are_audited_and_the_action_does_not_run() {
    let (database, path) = enrolled_database().await;
    let (audit, lines) = AuditLog::in_memory(database.clone());
    let router = audited_router(database.clone(), audit);
    let response = request(
        router.clone(),
        "/api/v1/devices/device-1",
        Method::DELETE,
        bearer("viewer"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(database.get_device("device-1").await.unwrap().is_some());
    let response = request(router, "/api/v1/audit", Method::GET, bearer("viewer")).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let events = stream_events(&lines);
    let [delete, read] = &events[..] else {
        panic!("expected two denials: {events:?}");
    };
    for event in [delete, read] {
        assert_eq!(event["event"], "authorization.denied");
        assert_eq!(event["outcome"], "denied");
        assert_eq!(event["reason"], "forbidden");
        assert_eq!(event["actor"]["subject"], "viewer");
    }
    assert_eq!(delete["action"], "devices.delete");
    assert_eq!(delete["target"]["id"], "device-1");
    assert_eq!(read["action"], "audit.read");
    assert_eq!(read["target"], json!({ "class": "audit", "id": null }));

    // A target taken from the request is cut to a bounded length.
    let long = "d".repeat(20_000);
    let response = request(
        audited_router(database.clone(), AuditLog::in_memory(database.clone()).0),
        &format!("/api/v1/devices/{long}"),
        Method::DELETE,
        bearer("viewer"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let stored = database.list_audit_events(None, 1).await.unwrap();
    assert_eq!(stored[0].event["target"]["id"], long[..256]);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn mutations_fail_closed_when_the_audit_log_is_unavailable() {
    let (database, path) = enrolled_database().await;
    let router = audited_router(database.clone(), AuditLog::broken_stream(database.clone()));
    let response = request(
        router,
        "/api/v1/devices/device-1",
        Method::DELETE,
        bearer("admin"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json_body(response).await["error"], "audit_unavailable");
    assert!(database.get_device("device-1").await.unwrap().is_some());
    // The refusal still reaches the table, the sink that works.
    let rows = database.list_audit_events(None, 10).await.unwrap();
    let [refused] = &rows[..] else {
        panic!("expected the refusal: {rows:?}");
    };
    assert_eq!(refused.event["event"], "action.completed");
    assert_eq!(refused.event["outcome"], "failed");
    assert_eq!(refused.event["reason"], "audit_unavailable");
    assert_eq!(refused.event["target"]["id"], "device-1");

    let (audit, lines) = AuditLog::in_memory(database.clone());
    sqlx::raw_sql("DROP TABLE admin_audit_events")
        .execute(database.pool())
        .await
        .unwrap();
    let response = request(
        audited_router(database.clone(), audit),
        "/api/v1/devices/device-1",
        Method::DELETE,
        bearer("admin"),
    )
    .await;
    // The attempt reached the SIEM, but the completion could not be stored, so the
    // delete rolled back. The failure is streamed without a `seq`.
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(database.get_device("device-1").await.unwrap().is_some());
    let events = stream_events(&lines);
    let [attempted, failed] = &events[..] else {
        panic!("expected attempted and failed events: {events:?}");
    };
    assert_eq!(attempted["event"], "action.attempted");
    assert_eq!(failed["event"], "action.completed");
    assert_eq!(failed["outcome"], "failed");
    assert!(failed.get("seq").is_none(), "{failed}");
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn mutations_without_a_permission_check_are_flagged() {
    let audit = TestAudit::new().await;
    let auth = Auth::new(Arc::new(LocalAccess), audit.log.clone());
    let router = Router::new()
        .route(
            "/unchecked",
            auth.authenticate_api(axum::routing::post(|| async { "changed" })),
        )
        .route(
            "/read-only",
            auth.authenticate_api(get(|| async { "data" })),
        )
        .route(
            "/require-delete",
            auth.authenticate_api(axum::routing::delete(|auth: Context| async move {
                auth.require(AccessRequest {
                    verb: authorization::Verb::Delete,
                    resource_class: "devices",
                    resource: None,
                })
                .await
            })),
        );
    let response = request(router.clone(), "/unchecked", Method::POST, HeaderMap::new()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let events = audit.events();
    let [unchecked] = &events[..] else {
        panic!("expected one event: {events:?}");
    };
    assert_eq!(unchecked["event"], "action.completed");
    assert_eq!(unchecked["outcome"], "unaudited");
    assert_eq!(unchecked["action"], serde_json::Value::Null);
    assert_eq!(unchecked["status"], 200);
    assert_eq!(unchecked["actor"]["kind"], "local");
    assert_eq!(unchecked["request"]["path"], "/unchecked");

    let response = request(router.clone(), "/read-only", Method::POST, HeaderMap::new()).await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(audit.events().len(), 1);

    // `require` refuses mutating verbs: a mutation must go through `mutate`.
    let response = request(router, "/require-delete", Method::DELETE, HeaderMap::new()).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json_body(response).await["error"], "unaudited_mutation");
    let events = audit.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[1]["outcome"], "unaudited");
    assert_eq!(events[1]["status"], 500);
}

#[tokio::test]
async fn audit_api_pages_newest_first() {
    let (database, path) = database().await;
    let (audit, _) = AuditLog::in_memory(database.clone());
    let router = audited_router(database.clone(), audit);
    for device in ["a", "b", "c"] {
        let response = request(
            router.clone(),
            &format!("/api/v1/devices/{device}"),
            Method::DELETE,
            bearer("admin"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    let seqs = |page: &serde_json::Value| -> Vec<i64> {
        page["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["seq"].as_i64().unwrap())
            .collect()
    };
    let page = json_body(
        request(
            router.clone(),
            "/api/v1/audit?limit=2",
            Method::GET,
            bearer("admin"),
        )
        .await,
    )
    .await;
    // One stored completion per delete; attempts are not stored.
    assert_eq!(seqs(&page), [3, 2]);
    assert_eq!(page["next_before"], 2);
    assert_eq!(page["events"][0]["target"]["id"], "c");
    assert_eq!(page["events"][0]["schema"], "agentdesktop.audit.v1");
    let page = json_body(
        request(
            router.clone(),
            "/api/v1/audit?before=2&limit=2",
            Method::GET,
            bearer("admin"),
        )
        .await,
    )
    .await;
    assert_eq!(seqs(&page), [1]);
    assert_eq!(page["next_before"], serde_json::Value::Null);
    // Allowed reads, including of the audit log itself, are not recorded.
    let page =
        json_body(request(router, "/api/v1/audit", Method::GET, bearer("admin")).await).await;
    assert_eq!(seqs(&page), [3, 2, 1]);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn served_requests_record_the_peer_address() {
    let (database, path) = database().await;
    let (audit, lines) = AuditLog::in_memory(database.clone());
    let router = super::super::router(
        state(database).with_audit(audit),
        &ControllerAdminAccess::Local,
        super::super::Extensions::default(),
    )
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        super::super::serve_router(
            listener,
            router,
            &ControllerAdminAccess::Local,
            Default::default(),
            &crate::metrics::LimitMetrics::disabled(),
        )
        .await
    });
    let response = reqwest::Client::new()
        .delete(format!("http://{address}/api/v1/devices/missing"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let events = stream_events(&lines);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert!(
            event["request"]["peer"]
                .as_str()
                .unwrap()
                .starts_with("127.0.0.1:"),
            "{event}"
        );
        assert_eq!(event["actor"]["kind"], "local");
    }
    server.abort();
    std::fs::remove_file(path).unwrap();
}

/// A `DELETE /slow` route that waits `before`, then deletes a device through
/// `Context::mutate` after waiting `during` inside the change.
fn slow_delete(auth: &Auth, before: u64, during: u64) -> Router {
    Router::new().route(
        "/slow",
        auth.authenticate_api(axum::routing::delete(move |auth: Context| async move {
            tokio::time::sleep(std::time::Duration::from_millis(before)).await;
            let access = AccessRequest {
                verb: authorization::Verb::Delete,
                resource_class: "devices",
                resource: Some("device-1"),
            };
            auth.mutate(access, move |mut transaction| async move {
                tokio::time::sleep(std::time::Duration::from_millis(during)).await;
                let deleted = Database::delete_device(&mut transaction, "device-1").await?;
                assert!(deleted);
                Ok((transaction, (), Outcome::Succeeded))
            })
            .await
            .map_err(|_| Error(StatusCode::INTERNAL_SERVER_ERROR, "failed"))?;
            Ok::<_, Error>(StatusCode::NO_CONTENT)
        })),
    )
}

async fn wait_for_events(audit: &TestAudit, count: usize) -> Vec<serde_json::Value> {
    for _ in 0..200 {
        if audit.events().len() >= count {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    audit.events()
}

async fn abandon(router: Router) {
    let abandoned = tokio::time::timeout(
        std::time::Duration::from_millis(30),
        request(router, "/slow", Method::DELETE, HeaderMap::new()),
    )
    .await;
    assert!(abandoned.is_err(), "the client must give up first");
}

#[tokio::test]
async fn a_request_dropped_before_its_mutation_records_nothing() {
    let audit = TestAudit::new().await;
    enroll(audit.log.database(), "device-1").await;
    let auth = Auth::new(Arc::new(LocalAccess), audit.log.clone());
    abandon(slow_delete(&auth, 100, 0)).await;
    // Past the point where the handler would have mutated.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let events = audit.events();
    assert!(
        events.is_empty(),
        "no attempt without its change: {events:?}"
    );
    assert!(
        audit
            .log
            .database()
            .get_device("device-1")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn a_change_that_started_finishes_with_its_completion_after_the_client_goes_away() {
    let audit = TestAudit::new().await;
    enroll(audit.log.database(), "device-1").await;
    let auth = Auth::new(Arc::new(LocalAccess), audit.log.clone());
    abandon(slow_delete(&auth, 0, 100)).await;
    let events = wait_for_events(&audit, 2).await;
    let [_, completed] = &events[..] else {
        panic!("expected attempted and completed events: {events:?}");
    };
    assert_eq!(completed["outcome"], "succeeded");
    assert_eq!(completed["target"]["id"], "device-1");
    assert!(
        audit
            .log
            .database()
            .get_device("device-1")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_change_rolls_back_when_its_completion_cannot_be_stored() {
    let (database, path) = enrolled_database().await;
    let (audit, lines) = AuditLog::in_memory(database.clone());
    // The table refuses every completion, including the failed one recorded after
    // the rollback.
    sqlx::raw_sql(
        "CREATE TRIGGER refuse_completions BEFORE INSERT ON admin_audit_events
         BEGIN SELECT RAISE(ABORT, 'refused'); END",
    )
    .execute(database.pool())
    .await
    .unwrap();
    let response = request(
        audited_router(database.clone(), audit),
        "/api/v1/devices/device-1",
        Method::DELETE,
        bearer("admin"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(database.get_device("device-1").await.unwrap().is_some());
    assert!(
        database
            .list_audit_events(None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    // The failed completion could not be stored either, but still reached the SIEM.
    let events = stream_events(&lines);
    let [attempted, failed] = &events[..] else {
        panic!("expected attempted and failed events: {events:?}");
    };
    assert_eq!(attempted["event"], "action.attempted");
    assert_eq!(failed["outcome"], "failed");
    assert!(failed.get("seq").is_none(), "{failed}");
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn deleting_a_device_closes_its_connect_stream() {
    use crate::fleet_limits::{DeviceStreams, FleetLimits, StreamEvent};

    let (database, path) = database().await;
    let device_id = "7ca03414-bb20-4c80-98ef-7b0538b988ba";
    database
        .enroll_device(device_id, "host", "issuer", "subject", None)
        .await
        .unwrap();
    let streams = DeviceStreams::new(
        &FleetLimits::from_config(&Default::default()).unwrap(),
        &crate::metrics::LimitMetrics::disabled(),
    );
    let mut stream = streams
        .admit_open(device_id)
        .unwrap()
        .open(tonic::Request::new(tokio_stream::pending::<
            Result<(), tonic::Status>,
        >()));
    let router = super::super::router(
        state(database).with_device_streams(streams),
        &ControllerAdminAccess::Local,
        super::super::Extensions::default(),
    )
    .unwrap();

    let mut request = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/api/v1/devices/{device_id}"))
        .header("sec-fetch-site", "same-origin")
        .body(Body::empty())
        .unwrap();
    request
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static("127.0.0.1:8080"));
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let event = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .expect("the deleted device's stream ends");
    assert!(matches!(event, StreamEvent::Removed), "{event:?}");
    std::fs::remove_file(path).unwrap();
}
