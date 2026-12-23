//! Exercise the real session loop against isolated OAuth and gRPC services.
use super::*;
use agentdesktop_proto::fleet::{
    fleet_agent_server::{FleetAgent, FleetAgentServer},
    *,
};
use axum::{Form, Json, Router, http::StatusCode, routing::post};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::task::JoinHandle;

type Reply<T> = Result<tonic::Response<T>, tonic::Status>;

#[derive(Debug)]
enum Event {
    /// `token` is the request's `authorization` header, if any.
    Connected {
        token: Option<String>,
        device_id: String,
        labels: std::collections::BTreeMap<String, String>,
    },
    EnrollmentRequested,
    TokenDeviceRejected,
    TokenEnrollmentRequested,
    RenewalRequested {
        token: Option<String>,
    },
    CredentialRequested {
        token: Option<String>,
    },
    UserDetached,
}

/// How the controller treats a user's access tokens. The session starts with
/// `stale`; refreshes return `fresh-1`, `fresh-2`, ...
#[derive(Clone, Copy)]
enum UserTokens {
    /// Rejects `stale` when the stream opens, as the real controller rejects
    /// an expired or revoked token, and accepts refreshed tokens.
    Refreshable,
    /// Also rejects refreshed tokens when the stream opens: a revoked device.
    Revoked,
    /// Accepts `fresh-1`, then rejects its stream `after` Hello: a token
    /// that a mid-stream revalidation finds expired.
    FirstRefreshedExpires { after: Duration },
    /// Accepts every stream, then rejects it right after Hello.
    RejectedAfterOpen,
}

#[derive(Clone)]
struct Controller {
    events: mpsc::UnboundedSender<Event>,
    user_tokens: UserTokens,
    /// How `connect` rejects a token-enrolled device, which sends no access
    /// token; `None` accepts it.
    token_rejection: Option<tonic::Code>,
}

/// A device enrolled with an enrollment token.
#[derive(Clone, Copy)]
struct TokenDevice {
    /// How the controller rejects the device; `None` accepts it.
    rejection: Option<tonic::Code>,
    /// Whether the token file changed after the device enrolled.
    file_changed: bool,
    user: SignedIn,
}

/// Whether a user is signed in on a token-enrolled device. A signed-in
/// user's device also has a certificate due for renewal.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SignedIn {
    No,
    Yes,
    /// Signed in with an access token that is due for a refresh.
    WithExpiredAccessToken,
}

fn authorization<T>(request: &Request<T>) -> Option<String> {
    request
        .metadata()
        .get("authorization")
        .map(|value| value.to_str().unwrap().to_owned())
}

#[tonic::async_trait]
impl FleetAgent for Controller {
    async fn get_login_configuration(
        &self,
        _: Request<LoginConfigurationRequest>,
    ) -> Reply<LoginConfiguration> {
        let _ = self.events.send(Event::EnrollmentRequested);
        Err(tonic::Status::unavailable(
            "interactive enrollment is not part of this test",
        ))
    }
    async fn enroll_device(&self, request: Request<EnrollDeviceRequest>) -> Reply<EnrollResponse> {
        if let Some(enroll_device_request::Credential::EnrollmentToken(_)) =
            request.get_ref().credential
        {
            let _ = self.events.send(Event::TokenEnrollmentRequested);
            return Err(tonic::Status::unauthenticated("enrollment token rejected"));
        }
        Err(tonic::Status::unimplemented("not used"))
    }
    async fn renew_device_certificate(
        &self,
        request: Request<RenewDeviceCertificateRequest>,
    ) -> Reply<DeviceCertificateResponse> {
        let _ = self.events.send(Event::RenewalRequested {
            token: authorization(&request),
        });
        Err(tonic::Status::unavailable(
            "renewal is not part of this test",
        ))
    }
    async fn get_llm_gateway_credential(
        &self,
        request: Request<LlmGatewayCredentialRequest>,
    ) -> Reply<LlmGatewayCredentialResponse> {
        let _ = self.events.send(Event::CredentialRequested {
            token: authorization(&request),
        });
        Ok(tonic::Response::new(LlmGatewayCredentialResponse {
            credential: "credential".to_owned(),
            expires_at_unix_seconds: unix_time_seconds() + 600,
        }))
    }
    async fn get_device_usage(&self, _: Request<DeviceUsageRequest>) -> Reply<DeviceUsageResponse> {
        Err(tonic::Status::unimplemented("not used"))
    }
    async fn attach_user(&self, _: Request<AttachUserRequest>) -> Reply<AttachUserResponse> {
        Err(tonic::Status::unimplemented("not used"))
    }
    async fn detach_user(&self, _: Request<DetachUserRequest>) -> Reply<DetachUserResponse> {
        let _ = self.events.send(Event::UserDetached);
        Ok(tonic::Response::new(DetachUserResponse {}))
    }
    type ConnectStream = ReceiverStream<Result<ControllerMessage, tonic::Status>>;
    async fn connect(
        &self,
        request: Request<tonic::Streaming<AgentMessage>>,
    ) -> Reply<Self::ConnectStream> {
        let token = authorization(&request);
        // A token-enrolled device sends no access token.
        if token.is_none()
            && let Some(rejection) = self.token_rejection
        {
            let _ = self.events.send(Event::TokenDeviceRejected);
            return Err(tonic::Status::new(
                rejection,
                "device enrollment token is no longer accepted",
            ));
        }
        let refreshed = token
            .as_deref()
            .is_some_and(|token| token.starts_with("Bearer fresh-"));
        let rejected_after = match self.user_tokens {
            UserTokens::RejectedAfterOpen if token.is_some() => Some(Duration::ZERO),
            UserTokens::Revoked if refreshed => {
                return Err(tonic::Status::unauthenticated("device was revoked"));
            }
            UserTokens::FirstRefreshedExpires { after }
                if token.as_deref() == Some("Bearer fresh-1") =>
            {
                Some(after)
            }
            _ if token.as_deref() == Some("Bearer stale") => {
                return Err(tonic::Status::unauthenticated("OIDC access token rejected"));
            }
            _ => None,
        };
        let mut inbound = request.into_inner();
        let (sender, receiver) = mpsc::channel(4);
        let events = self.events.clone();
        tokio::spawn(async move {
            let hello = inbound.message().await.unwrap().unwrap();
            let Some(agent_message::Message::Hello(hello)) = hello.message else {
                panic!("expected hello")
            };
            if let Some(after) = rejected_after {
                time::sleep(after).await;
                sender
                    .send(Err(tonic::Status::unauthenticated(
                        "OIDC access token rejected",
                    )))
                    .await
                    .unwrap();
            } else {
                let _ = events.send(Event::Connected {
                    token,
                    device_id: hello.device_id,
                    labels: hello.labels.into_iter().collect(),
                });
                while inbound
                    .message()
                    .await
                    .is_ok_and(|message| message.is_some())
                {}
            }
            drop(sender);
        });
        Ok(tonic::Response::new(ReceiverStream::new(receiver)))
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    controller: ControllerConnectionConfig,
    events: mpsc::UnboundedReceiver<Event>,
    refreshes: Arc<AtomicUsize>,
    logout: mpsc::Sender<LogoutRequest>,
    /// The configuration the reconcile tick enforces; the session starts
    /// with one.
    current: watch::Receiver<Option<CurrentConfig>>,
    controller_status: ControllerConnectionState,
    tasks: Vec<JoinHandle<()>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
impl Fixture {
    async fn start(statuses: Vec<StatusCode>, user_tokens: UserTokens) -> Self {
        Self::launch(statuses, user_tokens, None).await
    }

    async fn start_token_enrolled(token_device: TokenDevice, statuses: Vec<StatusCode>) -> Self {
        Self::launch(statuses, UserTokens::Refreshable, Some(token_device)).await
    }

    async fn launch(
        statuses: Vec<StatusCode>,
        user_tokens: UserTokens,
        token_device: Option<TokenDevice>,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let refreshes = Arc::new(AtomicUsize::new(0));
        let calls = refreshes.clone();
        let token_app = Router::new().route("/token", post(move |Form(form): Form<std::collections::HashMap<String, String>>| {
            let calls = calls.clone(); let statuses = statuses.clone();
            async move {
                assert_eq!(form.get("grant_type").unwrap(), "refresh_token");
                assert_eq!(form.get("client_id").unwrap(), "test-client");
                let attempt = calls.fetch_add(1, Ordering::SeqCst);
                let status = statuses.get(attempt).copied().unwrap_or(StatusCode::OK);
                if status != StatusCode::OK {
                    return (status, Json(serde_json::json!({"error":"invalid_grant"})));
                }
                (status, Json(serde_json::json!({
                    "access_token":format!("fresh-{}", attempt+1), "refresh_token":format!("rotated-{}", attempt+1),
                    "token_type":"Bearer", "expires_in":3600
                })))
            }
        }));
        let oauth = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_endpoint = format!("http://{}/token", oauth.local_addr().unwrap());
        let oauth_task = tokio::spawn(async move {
            axum::serve(oauth, token_app).await.unwrap();
        });
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let path = directory.path();
        std::fs::write(path.join("ca.pem"), cert.cert.pem()).unwrap();
        let identity = Identity {
            device_id: "existing-device".to_owned(),
            client_certificate_pem: cert.cert.pem(),
            client_private_key_pem: cert.signing_key.serialize_pem(),
            client_certificate_expires_at_unix_seconds: unix_time_seconds() + 30 * 86400,
            enrollment: identity::Enrollment::UserSignIn,
            enrollment_token_sha256: None,
        };
        let enrollment_token_path = token_device.map(|_| path.join("enrollment-token"));
        let identity = match (&token_device, &enrollment_token_path) {
            (Some(token_device), Some(token_path)) => {
                std::fs::write(token_path, "signed-token").unwrap();
                let enrolled_with = crate::oidc::enrollment_token_file_sha256(token_path).unwrap();
                if token_device.file_changed {
                    std::fs::write(token_path, "rotated-token").unwrap();
                }
                Identity {
                    enrollment: identity::Enrollment::EnrollmentToken,
                    enrollment_token_sha256: Some(enrolled_with),
                    client_certificate_expires_at_unix_seconds: if token_device.user == SignedIn::No
                    {
                        identity.client_certificate_expires_at_unix_seconds
                    } else {
                        unix_time_seconds() + 3600
                    },
                    ..identity
                }
            }
            _ => identity,
        };
        let user_oauth = match token_device.map(|token_device| token_device.user) {
            None => Some(session::OAuthCredentials {
                access_token: "stale".to_owned(),
                refresh_token: "refresh-stale".to_owned(),
                // A server rejection must force refresh even before our local deadline.
                expires_at_unix_seconds: unix_time_seconds() + 3600,
            }),
            Some(SignedIn::No) => None,
            Some(SignedIn::Yes) => Some(session::OAuthCredentials {
                access_token: "user-access".to_owned(),
                refresh_token: "user-refresh".to_owned(),
                expires_at_unix_seconds: unix_time_seconds() + 3600,
            }),
            Some(SignedIn::WithExpiredAccessToken) => Some(session::OAuthCredentials {
                access_token: "user-access".to_owned(),
                refresh_token: "user-refresh".to_owned(),
                expires_at_unix_seconds: 0,
            }),
        };
        if let Some(oauth) = user_oauth {
            session::save(
                path,
                "existing-device",
                &Session {
                    id: "session".to_owned(),
                    oauth,
                    token_endpoint,
                    client_id: "test-client".to_owned(),
                },
            )
            .await
            .unwrap();
        }
        identity::save(&path.join("identity.json"), &identity).unwrap();
        let (events_sender, events) = mpsc::unbounded_channel();
        let controller = Controller {
            events: events_sender,
            user_tokens,
            token_rejection: match token_device {
                Some(token_device) => token_device.rejection,
                None => Some(tonic::Code::Unauthenticated),
            },
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(FleetAgentServer::new(controller))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let controller = ControllerConnectionConfig {
            address: format!("http://{address}"),
            ca_certificate_path: path.join("ca.pem"),
            heartbeat_interval: Duration::from_secs(30),
            device_authorization: false,
            enrollment_token_path,
            labels: [("ring".to_owned(), "pilot".to_owned())].into(),
        };
        let (logout_sender, mut logout) = mpsc::channel(1);
        let (current, current_receiver) = watch::channel(Some(CurrentConfig {
            revision: Some(1),
            config: Arc::default(),
        }));
        let controller_status = ControllerConnectionState::new();
        let state_dir = path.to_owned();
        let session_task = tokio::spawn({
            let controller = controller.clone();
            let controller_status = controller_status.clone();
            async move {
                let (inventory_sender, mut discovered) = watch::channel(Arc::new(AgentDiscovery {
                    agents: vec![],
                    model_runtimes: vec![],
                    programs: Vec::new(),
                }));
                let (telemetry_sender, mut telemetry) = mpsc::channel(1);
                let mut channels = ConfigChannels {
                    current,
                    tick_statuses: None,
                    limits: Default::default(),
                };
                let reconciler = super::tests::test_reconciler(&state_dir);
                let _keep_channels_open = (inventory_sender, telemetry_sender);
                run_session(
                    &controller,
                    &mut discovered,
                    &state_dir,
                    None,
                    false,
                    &reconciler,
                    &EnrollmentState::new(true),
                    &controller_status,
                    &mut telemetry,
                    &mut logout,
                    &mut channels,
                )
                .await
                .unwrap();
            }
        });
        Self {
            directory,
            controller,
            events,
            refreshes,
            logout: logout_sender,
            current: current_receiver,
            controller_status,
            tasks: vec![session_task, server_task, oauth_task],
        }
    }
    async fn next_event(&mut self) -> Event {
        time::timeout(Duration::from_secs(10), self.events.recv())
            .await
            .expect("session did not recover")
            .unwrap()
    }
    fn stored(&self) -> Identity {
        identity::load(&self.directory.path().join("identity.json"))
            .unwrap()
            .unwrap()
    }
    async fn stored_session(&self) -> Session {
        session::current(self.directory.path(), "existing-device", None)
            .await
            .unwrap()
            .unwrap()
    }
    fn signed_in(&self) -> bool {
        self.directory.path().join("session.json").exists()
    }
    async fn log_out(&self) -> Result<(), String> {
        let (completion, completed) = oneshot::channel();
        self.logout
            .send(LogoutRequest { completion })
            .await
            .unwrap();
        time::timeout(Duration::from_secs(10), completed)
            .await
            .expect("logout did not complete")
            .unwrap()
    }
    async fn llm_gateway_credential(&self) -> anyhow::Result<String> {
        super::llm_gateway_credential(&self.controller, self.directory.path(), "codex", false)
            .await
            .map(|credential| credential.credential)
    }
}

fn token_device(user: SignedIn) -> TokenDevice {
    TokenDevice {
        rejection: None,
        file_changed: false,
        user,
    }
}

#[tokio::test]
async fn rejected_access_token_refreshes_without_discarding_enrollment() {
    let mut fixture = Fixture::start(vec![], UserTokens::Refreshable).await;
    let event = fixture.next_event().await;
    assert!(
        matches!(event, Event::Connected { ref token, ref device_id, .. } if token.as_deref() == Some("Bearer fresh-1") && device_id == "existing-device"),
        "{event:?}"
    );
    assert_eq!(fixture.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(
        fixture.stored_session().await.oauth.refresh_token,
        "rotated-1"
    );
    assert_eq!(fixture.stored().device_id, "existing-device");
}

#[tokio::test]
async fn transient_refresh_failure_preserves_enrollment_until_recovery() {
    let mut fixture = Fixture::start(
        vec![StatusCode::SERVICE_UNAVAILABLE],
        UserTokens::Refreshable,
    )
    .await;
    let event = fixture.next_event().await;
    assert!(
        matches!(event, Event::Connected { ref token, ref device_id, .. } if token.as_deref() == Some("Bearer fresh-2") && device_id == "existing-device"),
        "{event:?}"
    );
    assert_eq!(fixture.refreshes.load(Ordering::SeqCst), 2);
    assert_eq!(
        fixture.stored_session().await.oauth.refresh_token,
        "rotated-2"
    );
}

#[tokio::test]
async fn rejected_refresh_token_still_requires_enrollment() {
    let mut fixture = Fixture::start(vec![StatusCode::BAD_REQUEST], UserTokens::Refreshable).await;
    assert!(matches!(
        fixture.next_event().await,
        Event::EnrollmentRequested
    ));
    assert_eq!(fixture.refreshes.load(Ordering::SeqCst), 1);
    assert!(!fixture.directory.path().join("identity.json").exists());
    assert!(!fixture.signed_in());
}

#[tokio::test]
async fn rejection_after_refresh_still_requires_enrollment() {
    let mut fixture = Fixture::start(vec![], UserTokens::Revoked).await;
    assert!(matches!(
        fixture.next_event().await,
        Event::EnrollmentRequested
    ));
    assert_eq!(
        fixture.refreshes.load(Ordering::SeqCst),
        1,
        "must not refresh forever when a device is revoked"
    );
    assert!(!fixture.directory.path().join("identity.json").exists());
}

#[tokio::test]
async fn rejection_right_after_a_refreshed_stream_opens_requires_enrollment() {
    let mut fixture = Fixture::start(
        vec![],
        UserTokens::FirstRefreshedExpires {
            after: Duration::ZERO,
        },
    )
    .await;
    let event = fixture.next_event().await;
    assert!(matches!(event, Event::EnrollmentRequested), "{event:?}");
    assert_eq!(fixture.refreshes.load(Ordering::SeqCst), 1);
    assert!(!fixture.directory.path().join("identity.json").exists());
}

#[tokio::test]
async fn controller_that_rejects_every_stream_after_open_does_not_cause_a_refresh_loop() {
    let mut fixture = Fixture::start(vec![], UserTokens::RejectedAfterOpen).await;
    let event = fixture.next_event().await;
    assert!(matches!(event, Event::EnrollmentRequested), "{event:?}");
    assert_eq!(
        fixture.refreshes.load(Ordering::SeqCst),
        1,
        "a rejection right after the stream opens must not reset token recovery"
    );
    assert!(!fixture.directory.path().join("identity.json").exists());
}

#[tokio::test]
async fn stable_stream_resets_recovery_for_the_next_token_expiry() {
    let mut fixture = Fixture::start(
        vec![],
        UserTokens::FirstRefreshedExpires {
            after: STABLE_STREAM * 2,
        },
    )
    .await;
    let event = fixture.next_event().await;
    assert!(
        matches!(event, Event::Connected { ref token, ref device_id, .. } if token.as_deref() == Some("Bearer fresh-2") && device_id == "existing-device"),
        "{event:?}"
    );
    assert_eq!(fixture.refreshes.load(Ordering::SeqCst), 2);
    assert_eq!(
        fixture.stored_session().await.oauth.refresh_token,
        "rotated-2"
    );
}

#[tokio::test]
async fn unknown_token_device_reenrolls_without_reconnecting() {
    let mut fixture = Fixture::start_token_enrolled(
        TokenDevice {
            rejection: Some(tonic::Code::Unauthenticated),
            ..token_device(SignedIn::No)
        },
        vec![],
    )
    .await;
    assert!(matches!(
        fixture.next_event().await,
        Event::TokenDeviceRejected
    ));
    let event = fixture.next_event().await;
    assert!(
        matches!(event, Event::TokenEnrollmentRequested),
        "a rejected token device must enroll again without reconnecting first: {event:?}"
    );
    assert_eq!(fixture.refreshes.load(Ordering::SeqCst), 0);
    assert!(!fixture.directory.path().join("identity.json").exists());
}

#[tokio::test]
async fn token_device_whose_token_is_no_longer_accepted_keeps_its_identity() {
    let mut fixture = Fixture::start_token_enrolled(
        TokenDevice {
            rejection: Some(tonic::Code::PermissionDenied),
            ..token_device(SignedIn::No)
        },
        vec![],
    )
    .await;
    for _ in 0..2 {
        let event = fixture.next_event().await;
        assert!(
            matches!(event, Event::TokenDeviceRejected),
            "the device must retry with the same identity: {event:?}"
        );
    }
    assert_eq!(fixture.stored().device_id, "existing-device");
}

#[tokio::test]
async fn token_device_reenrolls_when_its_rejected_token_was_replaced() {
    let mut fixture = Fixture::start_token_enrolled(
        TokenDevice {
            rejection: Some(tonic::Code::PermissionDenied),
            file_changed: true,
            ..token_device(SignedIn::No)
        },
        vec![],
    )
    .await;
    assert!(matches!(
        fixture.next_event().await,
        Event::TokenDeviceRejected
    ));
    let event = fixture.next_event().await;
    assert!(
        matches!(event, Event::TokenEnrollmentRequested),
        "a replaced token must be used to enroll again: {event:?}"
    );
    assert!(!fixture.directory.path().join("identity.json").exists());
}

#[tokio::test]
async fn token_device_authenticates_with_its_certificate_alone_while_a_user_is_signed_in() {
    let mut fixture = Fixture::start_token_enrolled(token_device(SignedIn::Yes), vec![]).await;
    let event = fixture.next_event().await;
    assert!(
        matches!(event, Event::RenewalRequested { token: None }),
        "certificate renewal carries no access token: {event:?}"
    );
    let event = fixture.next_event().await;
    assert!(
        matches!(event, Event::Connected { token: None, ref device_id, ref labels } if device_id == "existing-device" && labels.get("ring").map(String::as_str) == Some("pilot")),
        "the controller stream carries no access token, and the hello carries the labels: {event:?}"
    );

    assert_eq!(
        fixture.llm_gateway_credential().await.unwrap(),
        "credential"
    );
    let event = fixture.next_event().await;
    assert!(
        matches!(event, Event::CredentialRequested { ref token } if token.as_deref() == Some("Bearer user-access")),
        "the LLM gateway credential is the user's: {event:?}"
    );
    assert_eq!(fixture.refreshes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn logout_on_a_token_device_signs_the_user_out_and_keeps_the_device() {
    let mut fixture = Fixture::start_token_enrolled(token_device(SignedIn::Yes), vec![]).await;
    assert!(matches!(
        fixture.next_event().await,
        Event::RenewalRequested { .. }
    ));
    assert!(matches!(
        fixture.next_event().await,
        Event::Connected { .. }
    ));
    assert!(fixture.signed_in());

    fixture.log_out().await.unwrap();
    assert!(matches!(fixture.next_event().await, Event::UserDetached));
    assert!(!fixture.signed_in());
    assert_eq!(fixture.stored().device_id, "existing-device");
    assert!(
        fixture.current.borrow().is_some(),
        "the organization's configuration is still enforced"
    );
    assert!(
        fixture
            .controller_status
            .get()
            .await
            .last_seen_unix_seconds
            .is_some(),
        "the controller status is kept"
    );
    let reconnected = loop {
        match fixture.next_event().await {
            Event::RenewalRequested { .. } => {}
            event => break event,
        }
    };
    assert!(
        matches!(reconnected, Event::Connected { token: None, .. }),
        "the device keeps connecting: {reconnected:?}"
    );
}

#[tokio::test]
async fn token_device_whose_users_refresh_token_is_rejected_keeps_its_identity() {
    let mut fixture = Fixture::start_token_enrolled(
        token_device(SignedIn::WithExpiredAccessToken),
        vec![StatusCode::BAD_REQUEST],
    )
    .await;
    assert!(matches!(
        fixture.next_event().await,
        Event::RenewalRequested { .. }
    ));
    assert!(matches!(
        fixture.next_event().await,
        Event::Connected { token: None, .. }
    ));
    assert_eq!(
        fixture.refreshes.load(Ordering::SeqCst),
        0,
        "the session loop does not refresh the user's session"
    );

    let error = fixture.llm_gateway_credential().await.unwrap_err();
    assert!(session::has_ended(&error), "{error:#}");
    assert_eq!(fixture.refreshes.load(Ordering::SeqCst), 1);
    assert!(
        matches!(fixture.next_event().await, Event::UserDetached),
        "the controller is told that the user left"
    );
    assert!(!fixture.signed_in());
    assert_eq!(fixture.stored().device_id, "existing-device");
    assert!(fixture.current.borrow().is_some());
    assert!(fixture.controller_status.get().await.connected);
}
