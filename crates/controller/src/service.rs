use std::{ops::ControlFlow, pin::Pin, sync::Arc, time::Duration};

use agentdesktop_proto::fleet::{
    AgentMessage, AttachUserRequest, AttachUserResponse, ConfigStatus, ControllerMessage,
    DaemonConfig, DetachUserRequest, DetachUserResponse, DeviceCertificateResponse,
    DeviceUsageRequest, DeviceUsageResponse, EnrollDeviceRequest, EnrollResponse, Hello,
    LlmGatewayCredentialRequest, LlmGatewayCredentialResponse, LoginConfiguration,
    LoginConfigurationRequest, RenewDeviceCertificateRequest, TelemetryEvent, agent_message,
    controller_message, enroll_device_request::Credential, fleet_agent_server::FleetAgent,
    telemetry_event,
};
use futures_core::Stream;
use sha2::{Digest, Sha256};
use tokio::{
    sync::{broadcast, mpsc, watch},
    time,
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, transport::CertificateDer};
use tracing::{debug, error, info, warn};
use uuid::Uuid;
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

use agentdesktop_core::config::{LlmGatewayAuthentication, ProgramsConfig, TelemetryConfig};
use agentdesktop_usage::UsageError;

use crate::{
    assignments::DeviceFacts,
    audit::{Actor, AuditEvent, AuditLog, ChangeError, EventKind, Outcome, RequestInfo},
    daemon_config::{DaemonConfigSet, DaemonConfigStore},
    database::{Database, DevicePrincipal},
    device_ca::DeviceCertificateIssuer,
    enrollment_token::{EnrollmentToken, EnrollmentTokens},
    fleet_limits::{
        DeviceStream, DeviceStreams, EnrollmentLimiter, FleetLimits, StreamEvent, ThrottledWarning,
    },
    gateway_jwt::GatewayJwtIssuer,
    management::auth::authorization::DEVICES,
    metrics::{self, FleetMetrics, Limit, LimitMetrics, ListenerMetrics, Outcome as MetricOutcome},
    oidc::{CompletedEnrollment, EnrolledUser, EnrollmentCredential, OidcPrincipal, OidcProvider},
};

/// gRPC method paths, recorded as `request.path` in audit events.
const ENROLL_DEVICE_RPC: &str = "/agentdesktop.fleet.v1.FleetAgent/EnrollDevice";
const RENEW_DEVICE_CERTIFICATE_RPC: &str =
    "/agentdesktop.fleet.v1.FleetAgent/RenewDeviceCertificate";
/// The `action` of enrollment's attempted and completed audit events.
const ENROLL_DEVICE: &str = "devices.enroll";
/// The `action` of certificate renewal's attempted and completed audit events.
const RENEW_DEVICE_CERTIFICATE: &str = "devices.renew_certificate";

#[derive(Clone)]
pub struct FleetAgentService {
    oidc: Option<OidcProvider>,
    enrollment_tokens: Option<EnrollmentTokens>,
    database: Database,
    daemon_config: DaemonConfigStore,
    gateway_jwt_issuer: Option<GatewayJwtIssuer>,
    device_certificate_issuer: Option<DeviceCertificateIssuer>,
    usage_enabled: bool,
    fleet_metrics: FleetMetrics,
    enrollment: EnrollmentLimiter,
    device_streams: DeviceStreams,
    audit: AuditLog,
    /// IDs of devices whose user just signed in or out, so their open
    /// streams assign their configuration again.
    user_changes: broadcast::Sender<String>,
}

impl FleetAgentService {
    /// `limits` sets the enrollment and `Connect` limits; pass the ones from
    /// the controller configuration (`FleetLimits::from_config`), the same the
    /// fleet listener uses. The limits that act are counted in `metrics`.
    pub fn new(
        oidc: Option<OidcProvider>,
        database: Database,
        daemon_config: DaemonConfigStore,
        gateway_jwt_issuer: Option<GatewayJwtIssuer>,
        device_certificate_issuer: Option<DeviceCertificateIssuer>,
        limits: &FleetLimits,
        metrics: &LimitMetrics,
    ) -> Self {
        Self {
            oidc,
            enrollment_tokens: None,
            audit: AuditLog::new(database.clone()),
            database,
            daemon_config,
            gateway_jwt_issuer,
            device_certificate_issuer,
            usage_enabled: false,
            enrollment: EnrollmentLimiter::new(limits, metrics),
            device_streams: DeviceStreams::new(limits, metrics),
            fleet_metrics: FleetMetrics::disabled(),
            user_changes: broadcast::channel(USER_CHANGES_CAPACITY).0,
        }
    }

    /// Replaces the default stdout-streaming audit log.
    pub fn with_audit(mut self, audit: AuditLog) -> Self {
        self.audit = audit;
        self
    }

    /// Accepts operator-signed enrollment tokens in place of a user sign-in.
    pub fn with_enrollment_tokens(mut self, tokens: Option<EnrollmentTokens>) -> Self {
        self.enrollment_tokens = tokens;
        self
    }

    /// Reports stream and device-message activity to `fleet_metrics`.
    pub fn with_fleet_metrics(mut self, fleet_metrics: FleetMetrics) -> Self {
        self.fleet_metrics = fleet_metrics;
        self
    }

    /// Tells the device's open stream, if any, that its user changed, so it
    /// assigns the device's configuration again.
    pub(crate) fn user_changed(&self, device_id: &str) {
        let _ = self.user_changes.send(device_id.to_owned());
    }

    /// The registry of the devices' open `Connect` streams, to close a
    /// removed device's stream.
    pub(crate) fn device_streams(&self) -> DeviceStreams {
        self.device_streams.clone()
    }

    /// Tells devices that the controller collects gateway usage.
    pub fn with_usage_collection(mut self, enabled: bool) -> Self {
        self.usage_enabled = enabled;
        self
    }
}

fn subscription_is_configured_for_client(programs: &ProgramsConfig, client_id: &str) -> bool {
    programs.subscription_auth(client_id).is_some()
}

#[tonic::async_trait]
impl FleetAgent for FleetAgentService {
    type ConnectStream = Pin<Box<dyn Stream<Item = Result<ControllerMessage, Status>> + Send>>;

    async fn get_login_configuration(
        &self,
        request: Request<LoginConfigurationRequest>,
    ) -> Result<Response<LoginConfiguration>, Status> {
        let _admitted = self.enrollment.admit(request.remote_addr())?;
        let oidc = self
            .oidc
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("OIDC enrollment is disabled"))?;
        Ok(Response::new(oidc.login_configuration()))
    }

    async fn enroll_device(
        &self,
        request: Request<EnrollDeviceRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        let _admitted = self
            .enrollment
            .admit_enrollment(request.remote_addr())
            .await?;
        let info = grpc_request_info(&request, ENROLL_DEVICE_RPC);
        let (metadata, _, request) = request.into_parts();
        let csr_der = request.certificate_signing_request_der;
        // Parsing verifies the CSR signature, which proves the caller holds the key
        // that the ID token's nonce must be bound to.
        let csr = rcgen::CertificateSigningRequestParams::from_der(&csr_der.as_slice().into())
            .map_err(|error| invalid_csr(error.into()))?;
        let completed = match request.credential {
            Some(Credential::IdToken(id_token)) => {
                let oidc = self
                    .oidc
                    .as_ref()
                    .ok_or_else(|| Status::failed_precondition("OIDC enrollment is disabled"))?;
                let device_key_nonce = agentdesktop_proto::enrollment_nonce(
                    &rcgen::PublicKeyData::subject_public_key_info(&csr.public_key),
                );
                match oidc
                    .authenticate_enrollment(
                        request.hostname,
                        &id_token,
                        bearer_credential(&metadata)?,
                        &device_key_nonce,
                    )
                    .await
                {
                    Ok(completed) => completed,
                    Err(rejected) => {
                        // An unavailable identity provider rejected nothing; the
                        // agent retries with the same sign-in.
                        if let Some((verified, reason)) = rejected.verified.as_deref()
                            && !identity_provider_unavailable(&rejected.error)
                        {
                            self.record_enrollment_denied(verified, reason, &info).await;
                        }
                        return Err(invalid_enrollment(rejected.error));
                    }
                }
            }
            Some(Credential::EnrollmentToken(token)) => {
                self.authenticate_enrollment_token(request.hostname, &token)?
            }
            None => return Err(Status::invalid_argument("missing enrollment credential")),
        };
        self.issue_enrolled_device(&completed, &csr_der, info).await
    }

    async fn renew_device_certificate(
        &self,
        request: Request<RenewDeviceCertificateRequest>,
    ) -> Result<Response<DeviceCertificateResponse>, Status> {
        let info = grpc_request_info(&request, RENEW_DEVICE_CERTIFICATE_RPC);
        // Rate-limit renewals per device before checking the access token,
        // which calls the identity provider; each renewal is also audited.
        self.device_streams
            .admit_renewal(&peer_certificate_device_id(&request)?)?;
        let device_id = self.authenticate_device(&request).await?;
        self.renew_certificate(
            &device_id,
            &request.into_inner().certificate_signing_request_der,
            info,
        )
        .await
        .map(Response::new)
    }

    async fn get_llm_gateway_credential(
        &self,
        request: Request<LlmGatewayCredentialRequest>,
    ) -> Result<Response<LlmGatewayCredentialResponse>, Status> {
        let device_id = peer_certificate_device_id(&request)?;
        let principal = self
            .authenticate_device_identity(&device_id, request.metadata())
            .await?
            .principal;
        let (metadata, _, request) = request.into_parts();
        let LlmGatewayCredentialRequest {
            client_id,
            subscription,
        } = request;
        if !agentdesktop_core::config::valid_client_id(&client_id) {
            return Err(Status::invalid_argument("invalid client_id"));
        }
        let set = self
            .daemon_config
            .current_set()
            .ok_or_else(|| Status::failed_precondition("no daemon configuration is active"))?;
        // The policy of the configuration assigned to the device now, from
        // its last stored hello and the principal just loaded, so it follows
        // sign-outs and assignment changes made while the device had no
        // stream.
        let hello = self
            .database
            .device_hello(&device_id)
            .await
            .map_err(internal)?;
        let (_, daemon) = set.assign(&DeviceFacts::new(&device_id, &hello, &principal));
        let yaml = std::str::from_utf8(&daemon.yaml)
            .map_err(|_| Status::internal("daemon configuration is not UTF-8"))?;
        let config = agentdesktop_core::config::parse_daemon(yaml).map_err(internal)?;
        let gateway = config
            .llm_gateway
            .as_ref()
            .ok_or_else(|| Status::not_found("LLM gateway is not configured"))?;
        let (audience, allowed_client_ids) = match gateway.authentication.as_ref() {
            Some(LlmGatewayAuthentication::ControllerJwt {
                audience,
                allowed_client_ids,
            }) => (audience, allowed_client_ids),
            Some(LlmGatewayAuthentication::Oidc { .. }) | None => {
                return Err(Status::failed_precondition(
                    "LLM gateway does not use controller JWT authentication",
                ));
            }
        };
        if !allowed_client_ids.contains(&client_id) {
            warn!(
                device_id,
                client_id, "rejected disallowed LLM gateway client"
            );
            return Err(Status::permission_denied("client_id is not allowed"));
        }
        let subscription_requested = subscription;
        let subscription = subscription_requested
            && subscription_is_configured_for_client(&config.programs, &client_id);
        if subscription_requested && !subscription {
            warn!(
                device_id,
                client_id,
                "ignored subscription billing claim without subscription auth configuration"
            );
        }
        let issuer = self.gateway_jwt_issuer.as_ref().ok_or_else(|| {
            Status::failed_precondition("controller gateway JWT issuer is not configured")
        })?;
        let user = self.gateway_credential_user(principal, &metadata).await?;
        let (credential, expires_at_unix_seconds) = issuer
            .issue(
                &user.subject,
                &device_id,
                &client_id,
                audience,
                Some(&user.idp_claims),
                subscription,
            )
            .map_err(internal)?;
        info!(
            device_id,
            expires_at_unix_seconds,
            enrolled_by_issuer = user.issuer,
            client_id,
            subscription,
            "issued LLM gateway credential"
        );
        Ok(Response::new(LlmGatewayCredentialResponse {
            credential,
            expires_at_unix_seconds,
        }))
    }

    async fn get_device_usage(
        &self,
        request: Request<DeviceUsageRequest>,
    ) -> Result<Response<DeviceUsageResponse>, Status> {
        let device_id = self.authenticate_device(&request).await?;
        agentdesktop_usage::device_usage(
            &self.database.usage(),
            Some(&device_id),
            request.get_ref(),
            self.usage_enabled,
        )
        .await
        .map(Response::new)
        .map_err(|error| match error {
            UsageError::InvalidQuery(message) => Status::invalid_argument(message),
            UsageError::Storage(error) => internal(error),
        })
    }

    async fn attach_user(
        &self,
        request: Request<AttachUserRequest>,
    ) -> Result<Response<AttachUserResponse>, Status> {
        let certificate = peer_certificate(&request)?;
        let device_id = device_id_from_certificate(&certificate)?;
        let device_key_nonce = device_key_nonce_from_certificate(&certificate)?;
        let (metadata, _, request) = request.into_parts();
        self.attach_device_user(&device_id, &device_key_nonce, &request.id_token, &metadata)
            .await?;
        Ok(Response::new(AttachUserResponse {}))
    }

    async fn detach_user(
        &self,
        request: Request<DetachUserRequest>,
    ) -> Result<Response<DetachUserResponse>, Status> {
        // Deliberately the device certificate alone, without the user's
        // access token: the device is the principal here, and clearing its
        // user only removes access. The device also signs its user out when
        // their session has ended, when there is no token left to send.
        let device_id = peer_certificate_device_id(&request)?;
        self.detach_device_user(&device_id).await?;
        Ok(Response::new(DetachUserResponse {}))
    }

    async fn connect(
        &self,
        request: Request<tonic::Streaming<AgentMessage>>,
    ) -> Result<Response<Self::ConnectStream>, Status> {
        let device_id = peer_certificate_device_id(&request)?;
        // Rate-limit opens per device before checking the access token, which
        // calls the identity provider.
        let permit = self.device_streams.admit_open(&device_id)?;
        let AuthenticatedDevice { principal, oidc } = self
            .authenticate_device_identity(&device_id, request.metadata())
            .await?;
        let access = match oidc {
            Some(oidc) => Some((
                oidc.clone(),
                bearer_credential(request.metadata())?.to_owned(),
            )),
            None => None,
        };
        let (responses, receiver) = mpsc::channel(8);
        let session = ConnectSession {
            device_id,
            daemon_updates: self.daemon_config.subscribe(),
            stream: permit.open(request),
            responses,
            database: self.database.clone(),
            enrolled: principal,
            fleet_metrics: self.fleet_metrics.clone(),
            access,
            user_changes: self.user_changes.subscribe(),
            facts: None,
            sent: None,
            telemetry: None,
        };
        tokio::spawn(session.run());
        Ok(Response::new(Box::pin(
            self.fleet_metrics
                .track_stream(ReceiverStream::new(receiver)),
        )))
    }
}

/// How often an open `Connect` stream checks that its device is still enrolled
/// and, for a user-enrolled device, its access token again. Streams whose
/// assignment can depend on the user also reload the user then, to see a
/// sign-in handled by another controller replica.
const STREAM_RECHECK: Duration = Duration::from_secs(5 * 60);

/// Device user changes buffered for slow streams; a stream that falls behind
/// assigns its configuration again.
const USER_CHANGES_CAPACITY: usize = 256;

/// A device's `Connect` session, run by its own task. The task owns the
/// response stream: it ends when the device's request stream ends, the device
/// goes away, or the session closes the stream for cause. Configuration is
/// sent from the same task, so no other task keeps the response open.
struct ConnectSession {
    device_id: String,
    stream: DeviceStream,
    responses: mpsc::Sender<Result<ControllerMessage, Status>>,
    daemon_updates: watch::Receiver<Option<Arc<DaemonConfigSet>>>,
    database: Database,
    /// How the device enrolled, as loaded when the stream opened.
    enrolled: DevicePrincipal,
    fleet_metrics: FleetMetrics,
    /// The identity provider and the access token the stream opened with.
    /// `None` for a device enrolled with a token.
    access: Option<(OidcProvider, String)>,
    user_changes: broadcast::Receiver<String>,
    /// The device's last `Hello` and what selectors see of it; `None` until
    /// the `Hello` arrives. No configuration is sent before it.
    facts: Option<(Hello, DeviceFacts)>,
    /// Name, revision and SHA-256 of the configuration last sent.
    sent: Option<(String, u64, Vec<u8>)>,
    /// The telemetry the configuration last sent to the device collects;
    /// other telemetry events from the device are dropped. `None` until the
    /// controller sends a configuration: until then the device's local
    /// configuration decides what it collects.
    telemetry: Option<TelemetryConfig>,
}

/// A device that passed [`FleetAgentService::authenticate_device_identity`].
struct AuthenticatedDevice<'a> {
    principal: DevicePrincipal,
    /// The identity provider that checked the access token; `None` for a
    /// device enrolled with a token.
    oidc: Option<&'a OidcProvider>,
}

impl ConnectSession {
    async fn run(mut self) {
        // The configuration is assigned from the device's `Hello`, so nothing
        // is sent before it arrives; a change made in the meantime is seen
        // then.
        self.daemon_updates.borrow_and_update();
        let mut recheck = time::interval(STREAM_RECHECK);
        recheck.tick().await;
        let mut user_changes_open = true;
        loop {
            let next = tokio::select! {
                _ = self.responses.closed() => ControlFlow::Break(()),
                changed = self.daemon_updates.changed() => match changed {
                    // The user may have changed since the facts were loaded,
                    // and nothing reloaded them while no selector read it.
                    Ok(()) if self.assignment_reads_user() => self.reassign().await,
                    Ok(()) => self.send_assigned_config().await,
                    Err(_) => ControlFlow::Break(()),
                },
                _ = recheck.tick() => match self.recheck().await {
                    ControlFlow::Continue(()) if self.assignment_reads_user() => {
                        self.reassign().await
                    }
                    flow => flow,
                },
                changed = self.user_changes.recv(), if user_changes_open => match changed {
                    Ok(device_id) if device_id != self.device_id => ControlFlow::Continue(()),
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => self.reassign().await,
                    Err(broadcast::error::RecvError::Closed) => {
                        user_changes_open = false;
                        ControlFlow::Continue(())
                    }
                },
                // Waits while the device is over its message budget; the other
                // branches keep running.
                event = self.stream.next() => self.receive(event).await,
            };
            if next.is_break() {
                break;
            }
        }
    }

    fn assignment_reads_user(&self) -> bool {
        self.daemon_updates
            .borrow()
            .as_ref()
            .is_some_and(|set| set.reads_user())
    }

    /// Reloads the device's user and enrollment, then sends the device its
    /// configuration if its assignment changed. Nothing before the `Hello`.
    /// When the principal cannot be loaded, the device keeps what it was
    /// sent and the next recheck, user change or configuration change tries
    /// again.
    async fn reassign(&mut self) -> ControlFlow<()> {
        let Some((hello, _)) = &self.facts else {
            return ControlFlow::Continue(());
        };
        let Some(facts) = self.device_facts(hello).await else {
            return ControlFlow::Continue(());
        };
        self.facts = Some((hello.clone(), facts));
        self.send_assigned_config().await
    }

    /// What selectors see of the device. The principal is loaded again,
    /// since the device's user may have changed since the stream opened;
    /// none when it cannot be, so a user who signed out is never assigned
    /// from an older principal. Facts kept from an earlier load are only
    /// assigned from while no selector reads `user`: a configuration change
    /// to a set that reads it loads them again first.
    async fn device_facts(&self, hello: &Hello) -> Option<DeviceFacts> {
        match self.database.device_principal(&self.device_id).await {
            Ok(principal) => Some(DeviceFacts::new(&self.device_id, hello, &principal)),
            Err(error) => {
                warn!(%error, device_id = %self.device_id, "could not reload the device principal");
                None
            }
        }
    }

    /// Sends the device the configuration assigned to it, unless it was the
    /// last one sent, and records the assignment's name.
    async fn send_assigned_config(&mut self) -> ControlFlow<()> {
        let set = self.daemon_updates.borrow_and_update().clone();
        let (Some(set), Some((_, facts))) = (set, &self.facts) else {
            return ControlFlow::Continue(());
        };
        let (name, config) = set.assign(facts);
        let unchanged = |(sent_name, revision, sha256): &(String, u64, Vec<u8>)| {
            (*revision == config.revision && *sha256 == config.sha256)
                .then_some(sent_name.as_str() == name)
        };
        let resend = match self.sent.as_ref().and_then(unchanged) {
            Some(true) => return ControlFlow::Continue(()),
            // The same document under another name: only the name changed.
            Some(false) => false,
            None => true,
        };
        // Recorded first, so whoever sees the device's configuration change
        // also sees its name.
        if let Err(error) = self
            .database
            .set_device_daemon_config_name(&self.device_id, name)
            .await
        {
            warn!(%error, device_id = %self.device_id, "could not record the configuration sent to the device");
        }
        self.sent = Some((name.to_owned(), config.revision, config.sha256.clone()));
        if resend {
            self.send_config(config.clone())
        } else {
            ControlFlow::Continue(())
        }
    }

    /// Sends `config` to the device without waiting for room.
    fn send_config(&mut self, config: DaemonConfig) -> ControlFlow<()> {
        self.telemetry = Some(enabled_telemetry(&config));
        let message = ControllerMessage {
            message: Some(controller_message::Message::DaemonConfig(config)),
        };
        queue_response(
            &self.responses,
            message,
            &self.device_id,
            self.stream.metrics(),
        )
    }

    /// Closes the stream when the device was deleted (on another controller
    /// replica, which could not end it itself), then checks the access token
    /// again. The stream stays open while the database is unavailable.
    async fn recheck(&self) -> ControlFlow<()> {
        match self.database.device_exists(&self.device_id).await {
            Ok(true) => {}
            Ok(false) => {
                info!(device_id = %self.device_id, "closing stream of a removed device");
                return self.close(Status::unauthenticated(
                    "device was removed from the controller",
                ));
            }
            Err(error) => {
                warn!(error = format!("{error:#}"), device_id = %self.device_id, "could not check that a streaming device is still enrolled");
            }
        }
        self.recheck_access_token().await
    }

    /// Checks the stream's access token again, and closes the stream unless it
    /// still identifies the user who enrolled the device. The stream stays open
    /// while the identity provider is unavailable.
    async fn recheck_access_token(&self) -> ControlFlow<()> {
        let Some((oidc, access_token)) = &self.access else {
            return ControlFlow::Continue(());
        };
        match oidc.authenticate_access_token(access_token).await {
            Ok(principal) if oidc_principals_match(&principal, &self.enrolled) => {
                ControlFlow::Continue(())
            }
            Ok(_) => {
                warn!(device_id = %self.device_id, "closing stream after OIDC principal changed");
                self.close(Status::permission_denied("OIDC principal changed"))
            }
            Err(error) => {
                let status = access_token_status(&error);
                if status.code() == tonic::Code::Unavailable {
                    // Every open stream rechecks, so an outage would otherwise
                    // log a line per stream.
                    if let Some(retained) = RECHECK_UNAVAILABLE.event(time::Instant::now()) {
                        warn!(latest_error = %error, latest_device_id = %self.device_id, retained_since_last_warning = retained, "OIDC unavailable during stream revalidation; retaining streams");
                    }
                    return ControlFlow::Continue(());
                }
                warn!(%error, device_id = %self.device_id, "closing stream after OIDC access token revalidation failed");
                self.close(status)
            }
        }
    }

    async fn receive(&mut self, event: StreamEvent<AgentMessage>) -> ControlFlow<()> {
        match event {
            StreamEvent::Message(message) => self.store(message).await,
            StreamEvent::Superseded => {
                info!(device_id = %self.device_id, "closing stream replaced by a newer stream from the same device");
                self.close(Status::aborted(
                    "replaced by a newer stream from this device",
                ))
            }
            StreamEvent::Removed => {
                info!(device_id = %self.device_id, "closing stream of a removed device");
                self.close(Status::unauthenticated(
                    "device was removed from the controller",
                ))
            }
            StreamEvent::Ended => ControlFlow::Break(()),
            StreamEvent::Failed(error) => {
                warn!(%error, device_id = %self.device_id, "device stream failed");
                ControlFlow::Break(())
            }
        }
    }

    /// Stores a message from the device. A hello must pass [`check_hello`],
    /// and is followed by the device's configuration.
    async fn store(&mut self, message: AgentMessage) -> ControlFlow<()> {
        let hello = match &message.message {
            Some(agent_message::Message::Hello(hello)) => {
                if let Err(status) = check_hello(&self.device_id, hello) {
                    return self.close(status);
                }
                Some(hello.clone())
            }
            _ => None,
        };
        let message_type = message_type(&message);
        let stored = handle_agent_message(
            &self.database,
            &self.fleet_metrics,
            self.telemetry.as_ref(),
            || self.stream.admit_telemetry(),
            &self.device_id,
            message,
        )
        .await;
        self.fleet_metrics.message(
            message_type,
            stored.is_err().then_some(metrics::message::STORE_FAILED),
        );
        if let Err(error) = stored {
            error!(%error, device_id = %self.device_id, "failed to store device state");
            return ControlFlow::Break(());
        }
        if let Some(hello) = hello {
            // Without its principal the device cannot be assigned a
            // configuration; it reconnects and says hello again.
            let Some(facts) = self.device_facts(&hello).await else {
                return self.close(Status::unavailable(
                    "could not load the device's enrollment",
                ));
            };
            self.facts = Some((hello, facts));
            return self.send_assigned_config().await;
        }
        ControlFlow::Continue(())
    }

    /// Ends the stream with `status`, dropped if the device is not reading.
    fn close(&self, status: Status) -> ControlFlow<()> {
        let _ = self.responses.try_send(Err(status));
        ControlFlow::Break(())
    }
}

/// Queues `message` on a device's `Connect` stream without waiting for room,
/// and ends the session when the queue is full: a device that stopped reading
/// would otherwise hold the session forever.
fn queue_response(
    responses: &mpsc::Sender<Result<ControllerMessage, Status>>,
    message: ControllerMessage,
    device_id: &str,
    metrics: &ListenerMetrics,
) -> ControlFlow<()> {
    match responses.try_send(Ok(message)) {
        Ok(()) => ControlFlow::Continue(()),
        Err(mpsc::error::TrySendError::Full(_)) => {
            metrics.hit(Limit::ConnectResponseBuffer, MetricOutcome::Closed);
            warn!(
                device_id = %device_id,
                "closing stream after the device stopped reading it"
            );
            ControlFlow::Break(())
        }
        Err(mpsc::error::TrySendError::Closed(_)) => ControlFlow::Break(()),
    }
}

impl FleetAgentService {
    async fn authenticate_device<T>(&self, request: &Request<T>) -> Result<String, Status> {
        let device_id = peer_certificate_device_id(request)?;
        self.authenticate_device_identity(&device_id, request.metadata())
            .await?;
        Ok(device_id)
    }

    /// Authenticates `device_id`. A device enrolled with a token needs only
    /// its certificate. Any other device also needs the access token of the
    /// user who enrolled it.
    async fn authenticate_device_identity(
        &self,
        device_id: &str,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Result<AuthenticatedDevice<'_>, Status> {
        let enrolled = self.enrolled_principal(device_id).await?;
        if let Some(token) = &enrolled.enrollment_token {
            self.check_enrollment_token(device_id, token)?;
            return Ok(AuthenticatedDevice {
                principal: enrolled,
                oidc: None,
            });
        }
        let oidc = self.oidc.as_ref().ok_or_else(|| {
            Status::failed_precondition("OIDC access-token validation is disabled")
        })?;
        let access_principal = oidc
            .authenticate_access_token(bearer_credential(metadata)?)
            .await
            .map_err(invalid_access_token)?;
        authenticate_enrolled_user(&enrolled, &access_principal)?;
        Ok(AuthenticatedDevice {
            principal: enrolled,
            oidc: Some(oidc),
        })
    }

    /// Rejects a device whose enrollment token was revoked, or whose issuer is
    /// no longer configured.
    fn check_enrollment_token(
        &self,
        device_id: &str,
        token: &EnrollmentToken,
    ) -> Result<(), Status> {
        let accepted = self
            .enrollment_tokens
            .as_ref()
            .is_some_and(|tokens| tokens.accepts(token));
        if !accepted {
            // Revoked devices keep retrying, so warn about them in bulk.
            if let Some(retained) = TOKEN_NOT_ACCEPTED.event(time::Instant::now()) {
                warn!(
                    latest_device_id = device_id,
                    latest_token_issuer = token.issuer,
                    latest_token_id = token.id,
                    retained_since_last_warning = retained,
                    "device enrollment token is no longer accepted"
                );
            }
            // Not UNAUTHENTICATED: the device is known, so it keeps its
            // identity in case the token is accepted again.
            return Err(Status::permission_denied(
                "device enrollment token is no longer accepted",
            ));
        }
        Ok(())
    }

    /// Checks that `device_id` was enrolled with an enrollment token that is
    /// still accepted, which is what `AttachUser` and `DetachUser` require.
    /// It checks the device alone: no user's token is involved.
    async fn authenticate_token_enrolled_device(&self, device_id: &str) -> Result<(), Status> {
        let enrolled = self.enrolled_principal(device_id).await?;
        let token = enrolled.enrollment_token.as_ref().ok_or_else(|| {
            Status::failed_precondition("device was not enrolled with an enrollment token")
        })?;
        self.check_enrollment_token(device_id, token)
    }

    /// Signs in the user `id_token` and the bearer access token identify on
    /// the token-enrolled device `device_id`, replacing any user signed in
    /// before. `device_key_nonce` is
    /// [`agentdesktop_proto::enrollment_nonce`] of the device's key.
    async fn attach_device_user(
        &self,
        device_id: &str,
        device_key_nonce: &str,
        id_token: &str,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Result<(), Status> {
        self.authenticate_token_enrolled_device(device_id).await?;
        let oidc = self
            .oidc
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("OIDC sign-in is disabled"))?;
        let user = oidc
            .authenticate_user(id_token, bearer_credential(metadata)?, device_key_nonce)
            .await
            .map_err(|rejected| invalid_sign_in(rejected.error))?;
        self.database
            .set_device_user(device_id, Some(&user))
            .await
            .map_err(internal)?;
        self.user_changed(device_id);
        info!(
            device_id,
            user_issuer = %user.issuer,
            user_subject = %user.subject,
            "signed in user on device"
        );
        Ok(())
    }

    async fn detach_device_user(&self, device_id: &str) -> Result<(), Status> {
        self.authenticate_token_enrolled_device(device_id).await?;
        self.database
            .set_device_user(device_id, None)
            .await
            .map_err(internal)?;
        self.user_changed(device_id);
        info!(device_id, "signed out user on device");
        Ok(())
    }

    /// The user an LLM gateway credential for `principal`'s device is issued
    /// to: the device's user. A device enrolled with an enrollment token was
    /// authenticated by its certificate alone, so the credential, being the
    /// user's, also takes the access token of the user signed in on it.
    async fn gateway_credential_user(
        &self,
        principal: DevicePrincipal,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Result<EnrolledUser, Status> {
        let user = principal
            .user
            .ok_or_else(|| Status::failed_precondition("sign in to use the LLM gateway"))?;
        if principal.enrollment_token.is_some() {
            self.authenticate_signed_in_user(&user, metadata).await?;
        }
        Ok(user)
    }

    /// Checks that the bearer access token belongs to `user`, the user
    /// signed in on a token-enrolled device.
    async fn authenticate_signed_in_user(
        &self,
        user: &EnrolledUser,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Result<(), Status> {
        let oidc = self.oidc.as_ref().ok_or_else(|| {
            Status::failed_precondition("OIDC access-token validation is disabled")
        })?;
        let access_principal = oidc
            .authenticate_access_token(bearer_credential(metadata)?)
            .await
            .map_err(invalid_access_token)?;
        if access_principal.issuer != user.issuer || access_principal.subject != user.subject {
            return Err(Status::permission_denied(
                "access token principal does not match the user signed in on the device",
            ));
        }
        Ok(())
    }

    fn authenticate_enrollment_token(
        &self,
        hostname: String,
        token: &str,
    ) -> Result<CompletedEnrollment, Status> {
        let tokens = self
            .enrollment_tokens
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("enrollment tokens are disabled"))?;
        crate::oidc::validate_hostname(&hostname)
            .map_err(|_| Status::invalid_argument("invalid enrollment hostname"))?;
        let token = tokens.verify(token).map_err(|error| {
            warn!(error = %format!("{error:#}"), "enrollment token rejected");
            Status::unauthenticated("enrollment token rejected")
        })?;
        Ok(CompletedEnrollment {
            hostname,
            credential: EnrollmentCredential::Token(token),
        })
    }

    async fn enrolled_principal(&self, device_id: &str) -> Result<DevicePrincipal, Status> {
        self.database
            .device_principal(device_id)
            .await
            .map_err(|error| {
                warn!(%error, device_id, "certificate references an unknown device");
                Status::unauthenticated("unrecognized device certificate")
            })
    }

    async fn issue_enrolled_device(
        &self,
        completed: &CompletedEnrollment,
        csr_der: &[u8],
        info: RequestInfo,
    ) -> Result<Response<EnrollResponse>, Status> {
        let device_id = match &completed.credential {
            EnrollmentCredential::User(user) => {
                enrollment_device_id(&user.issuer, &user.subject, csr_der)
            }
            EnrollmentCredential::Token(token) => enrollment_device_id(
                &format!("enrollment-token:{}", token.issuer),
                &token.id,
                csr_der,
            ),
        };
        // A retry of an enrollment that already finished returns its receipt; the
        // enrollment was audited the first time.
        if let Some(response) = self
            .database
            .enrollment_receipt(&device_id)
            .await
            .map_err(internal)?
        {
            return Ok(Response::new(response));
        }
        let issuer = self.device_certificate_issuer.as_ref().ok_or_else(|| {
            Status::failed_precondition("device certificate issuance is disabled")
        })?;
        let issued_certificate = match issuer.issue(&device_id, csr_der) {
            Ok(issued) => issued,
            Err(error) => {
                self.record_enrollment_denied(completed, "invalid_certificate_request", &info)
                    .await;
                return Err(invalid_csr(error));
            }
        };
        let attempt = AuditEvent::new(
            EventKind::ActionAttempted,
            enrollment_actor(completed),
            Outcome::Authorized,
        )
        .action(ENROLL_DEVICE)
        .target(DEVICES, Some(&device_id))
        .target_name(&completed.hostname)
        .request(info);
        let issued = EnrollResponse {
            device_id: device_id.clone(),
            client_certificate_pem: issued_certificate.chain_pem,
            client_certificate_expires_at_unix_seconds: issued_certificate.expires_at_unix_seconds,
        };
        let enrollment = completed.clone();
        // Nothing is admitted until the attempt is streamed (fail closed). The device
        // and its completion record commit in one transaction, in their own task,
        // so a client that disconnects cannot separate them.
        let response = self
            .audit
            .mutate(attempt, move |mut transaction| async move {
                let stored =
                    Database::finish_enrollment(&mut transaction, &enrollment, &issued).await?;
                Ok((transaction, stored, Outcome::Succeeded))
            })
            .await
            .map_err(|error| audited_change_status(error, "device enrollment", &device_id))?;
        match &completed.credential {
            EnrollmentCredential::User(user) => info!(
                %device_id,
                hostname = %completed.hostname,
                enrolled_by_issuer = %user.issuer,
                enrolled_by_subject = %user.subject,
                "enrolled device"
            ),
            EnrollmentCredential::Token(token) => info!(
                %device_id,
                hostname = %completed.hostname,
                enrollment_token_issuer = %token.issuer,
                enrollment_token_id = %token.id,
                "enrolled device"
            ),
        }

        Ok(Response::new(response))
    }

    /// Records a refused enrollment of a verified user. Best effort: the
    /// enrollment is refused either way.
    async fn record_enrollment_denied(
        &self,
        enrollment: &CompletedEnrollment,
        reason: &'static str,
        info: &RequestInfo,
    ) {
        let denied = AuditEvent::new(
            EventKind::DeviceEnrollmentDenied,
            enrollment_actor(enrollment),
            Outcome::Denied,
        )
        .target(DEVICES, None)
        .target_name(&enrollment.hostname)
        .reason(reason)
        .request(info.clone());
        if let Err(error) = self.audit.record(denied).await {
            error!(
                error = format!("{error:#}"),
                reason, "failed to record denied device enrollment"
            );
        }
    }

    /// Issues a renewed certificate to an authenticated device, failing closed if
    /// the renewal cannot be audited. The certificate is signed first, which only
    /// validates the request: it reaches the device only after the renewal's
    /// completion is stored.
    async fn renew_certificate(
        &self,
        device_id: &str,
        csr_der: &[u8],
        info: RequestInfo,
    ) -> Result<DeviceCertificateResponse, Status> {
        let issuer = self.device_certificate_issuer.as_ref().ok_or_else(|| {
            Status::failed_precondition("device certificate issuance is disabled")
        })?;
        let issued = issuer.issue(device_id, csr_der).map_err(invalid_csr)?;
        let response = DeviceCertificateResponse {
            client_certificate_pem: issued.chain_pem,
            expires_at_unix_seconds: issued.expires_at_unix_seconds,
        };
        let attempt = AuditEvent::new(
            EventKind::ActionAttempted,
            Actor::device(device_id),
            Outcome::Authorized,
        )
        .action(RENEW_DEVICE_CERTIFICATE)
        .target(DEVICES, Some(device_id))
        .request(info);
        // Nothing changes in the database; the transaction stores the completion.
        let response = self
            .audit
            .mutate(attempt, move |transaction| async move {
                Ok((transaction, response, Outcome::Succeeded))
            })
            .await
            .map_err(|error| audited_change_status(error, "certificate renewal", device_id))?;
        info!(device_id, "renewed device certificate");
        Ok(response)
    }
}

/// The signed-in user, or the operator-signed token, that enrolled a device.
fn enrollment_actor(completed: &CompletedEnrollment) -> Actor {
    match &completed.credential {
        EnrollmentCredential::User(user) => {
            Actor::oidc_user(&user.issuer, &user.subject, &user.idp_claims)
        }
        EnrollmentCredential::Token(token) => Actor::enrollment_token(&token.issuer, &token.id),
    }
}

fn grpc_request_info<T>(request: &Request<T>, path: &'static str) -> RequestInfo {
    // Every gRPC call is an HTTP/2 POST to the method's path.
    RequestInfo::new(
        &axum::http::Method::POST,
        path,
        request.metadata().as_ref(),
        request.remote_addr(),
    )
}

/// The gRPC status of an audited change that made no change.
fn audited_change_status(error: ChangeError, change: &str, device_id: &str) -> Status {
    match error {
        ChangeError::AuditUnavailable(error) => {
            error!(
                error = format!("{error:#}"),
                device_id, "refusing {change} that could not be audited"
            );
            Status::unavailable("audit_unavailable")
        }
        ChangeError::Failed(error) => internal(error),
    }
}

fn enrollment_device_id(issuer: &str, subject: &str, csr_der: &[u8]) -> String {
    let mut hash = Sha256::new();
    for part in [issuer.as_bytes(), subject.as_bytes(), csr_der] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(bytes).to_string()
}

fn authenticate_enrolled_user(
    enrolled: &DevicePrincipal,
    access_principal: &OidcPrincipal,
) -> Result<(), Status> {
    if !oidc_principals_match(access_principal, enrolled) {
        return Err(Status::permission_denied(
            "access token principal does not match enrolled device user",
        ));
    }
    Ok(())
}

fn oidc_principals_match(authenticated: &OidcPrincipal, enrolled: &DevicePrincipal) -> bool {
    enrolled.user.as_ref().is_some_and(|user| {
        authenticated.issuer == user.issuer && authenticated.subject == user.subject
    })
}

fn peer_certificate_device_id<T>(request: &Request<T>) -> Result<String, Status> {
    device_id_from_certificate(&peer_certificate(request)?)
}

/// The client certificate the device presented.
fn peer_certificate<T>(request: &Request<T>) -> Result<CertificateDer<'static>, Status> {
    request
        .peer_certs()
        .and_then(|certificates| certificates.first().cloned())
        .ok_or_else(|| Status::unauthenticated("missing device certificate"))
}

/// [`agentdesktop_proto::enrollment_nonce`] of the key in a device certificate.
fn device_key_nonce_from_certificate(certificate_der: &[u8]) -> Result<String, Status> {
    let (_, certificate) = parse_x509_certificate(certificate_der)
        .map_err(|_| Status::unauthenticated("invalid device certificate"))?;
    Ok(agentdesktop_proto::enrollment_nonce(
        certificate.public_key().raw,
    ))
}

fn device_id_from_certificate(certificate_der: &[u8]) -> Result<String, Status> {
    const SUFFIX: &str = ".device.agentdesktop.invalid";
    let (_, certificate) = parse_x509_certificate(certificate_der)
        .map_err(|_| Status::unauthenticated("invalid device certificate"))?;
    let subject_alt_name = certificate
        .subject_alternative_name()
        .map_err(|_| Status::unauthenticated("invalid device certificate subject"))?
        .ok_or_else(|| Status::unauthenticated("device certificate has no subject identity"))?;
    let mut device_ids =
        subject_alt_name
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                GeneralName::DNSName(name) => name.strip_suffix(SUFFIX),
                _ => None,
            });
    let device_id = device_ids
        .next()
        .ok_or_else(|| Status::unauthenticated("device certificate has no device identity"))?;
    if device_ids.next().is_some() || Uuid::parse_str(device_id).is_err() {
        return Err(Status::unauthenticated(
            "device certificate has an invalid device identity",
        ));
    }
    Ok(device_id.to_owned())
}

/// Longest operating system and architecture names a hello may carry.
const MAX_HELLO_PLATFORM_BYTES: usize = 64;
/// Longest agent version a hello may carry.
const MAX_HELLO_VERSION_BYTES: usize = 128;
/// Longest configuration error stored from a device; longer ones are cut.
const MAX_CONFIG_ERROR_BYTES: usize = 4096;

/// A hello must name the device that the certificate identifies, its
/// hostname must be one enrollment accepts, its other fields short and free
/// of control characters, and its labels within the limits the daemon checks
/// its local file against.
fn check_hello(device_id: &str, hello: &Hello) -> Result<(), Status> {
    if hello.device_id != device_id {
        warn!(
            authenticated_device_id = device_id,
            claimed_device_id = %hello.device_id,
            "device certificate and hello identity do not match"
        );
        return Err(Status::permission_denied(
            "hello does not match the device certificate",
        ));
    }
    if crate::oidc::validate_hostname(&hello.hostname).is_err() {
        warn!(device_id, "device sent an invalid hostname");
        return Err(Status::invalid_argument("invalid hello hostname"));
    }
    for (field, value, limit) in [
        ("os", &hello.os, MAX_HELLO_PLATFORM_BYTES),
        (
            "architecture",
            &hello.architecture,
            MAX_HELLO_PLATFORM_BYTES,
        ),
        (
            "agent version",
            &hello.agent_version,
            MAX_HELLO_VERSION_BYTES,
        ),
    ] {
        if value.len() > limit || value.chars().any(char::is_control) {
            warn!(device_id, field, "device sent an invalid hello field");
            return Err(Status::invalid_argument(format!("invalid hello {field}")));
        }
    }
    if let Err(error) = agentdesktop_core::config::validate_device_labels(&hello.labels) {
        warn!(%error, device_id, "device sent invalid labels");
        return Err(Status::invalid_argument(format!(
            "invalid hello labels: {error}"
        )));
    }
    Ok(())
}

/// The `agentdesktop.device.message.type` attribute for a device message: a
/// constant, never anything the device sent.
fn message_type(message: &AgentMessage) -> &'static str {
    use metrics::message;
    match &message.message {
        Some(agent_message::Message::Hello(_)) => message::HELLO,
        Some(agent_message::Message::Heartbeat(_)) => message::HEARTBEAT,
        Some(agent_message::Message::Inventory(_)) => message::INVENTORY,
        Some(agent_message::Message::ConfigStatus(_)) => message::CONFIG_STATUS,
        Some(agent_message::Message::Telemetry(_)) => message::TELEMETRY,
        None => message::OTHER,
    }
}

/// Totals of an inventory report, for the log line.
#[derive(Default)]
struct ReportedInventory {
    discoveries: usize,
    mcp_servers: usize,
    skills: usize,
    model_runtimes: usize,
    models: usize,
}

impl ReportedInventory {
    fn add(
        &mut self,
        discoveries: &[agentdesktop_proto::fleet::Discovery],
        model_runtimes: &[agentdesktop_proto::fleet::ModelRuntime],
    ) {
        self.discoveries += discoveries.len();
        for discovery in discoveries {
            self.mcp_servers += discovery.mcp_servers.len();
            self.skills += discovery.skills.len();
        }
        self.model_runtimes += model_runtimes.len();
        self.models += model_runtimes
            .iter()
            .map(|runtime| runtime.models.len())
            .sum::<usize>();
    }
}

/// The telemetry a daemon configuration collects. A configuration is
/// validated before it is published, so one that does not parse collects none.
fn enabled_telemetry(config: &DaemonConfig) -> TelemetryConfig {
    std::str::from_utf8(&config.yaml)
        .ok()
        .and_then(|yaml| agentdesktop_core::config::parse_daemon(yaml).ok())
        .map(|config| config.telemetry)
        .unwrap_or_default()
}

/// Whether to store `event` under `telemetry`: an event of a type it does not
/// collect is dropped, and a tool input it does not collect is removed. Without
/// a controller configuration every event is stored.
fn accept_telemetry(telemetry: Option<&TelemetryConfig>, event: &mut TelemetryEvent) -> bool {
    let Some(telemetry) = telemetry else {
        return true;
    };
    match &mut event.event {
        Some(telemetry_event::Event::SessionNew(_)) => telemetry.collects_session_new(),
        Some(telemetry_event::Event::ToolUse(tool_use)) => {
            if !telemetry.includes_tool_input() {
                tool_use.input_json.clear();
            }
            telemetry.collects_tool_use()
        }
        None => false,
    }
}

async fn handle_agent_message(
    database: &Database,
    fleet_metrics: &FleetMetrics,
    telemetry: Option<&TelemetryConfig>,
    admit_telemetry: impl FnOnce() -> bool,
    device_id: &str,
    message: AgentMessage,
) -> anyhow::Result<()> {
    match message.message {
        Some(agent_message::Message::Hello(hello)) => {
            database.update_hello(device_id, &hello).await?;
            info!(device_id, hostname = %hello.hostname, "device connected");
        }
        Some(agent_message::Message::Heartbeat(heartbeat)) => {
            database
                .update_heartbeat(device_id, heartbeat.unix_time_seconds)
                .await?;
        }
        Some(agent_message::Message::Inventory(inventory)) => {
            // Counts what the agent reported. A stale program that reports no
            // entries keeps its stored ones, which these counts leave out.
            let mut reported = ReportedInventory::default();
            // An agent that predates `programs` sends only the flat lists.
            #[allow(deprecated)]
            if inventory.programs.is_empty() {
                reported.add(&inventory.discoveries, &inventory.model_runtimes);
            }
            for program in &inventory.programs {
                reported.add(&program.discoveries, &program.model_runtimes);
            }
            let stale = inventory
                .programs
                .iter()
                .filter(|program| program.state() == agentdesktop_proto::fleet::ScanState::Stale)
                .count();
            database.replace_inventory(device_id, &inventory).await?;
            info!(
                device_id,
                reported_discoveries = reported.discoveries,
                reported_mcp_servers = reported.mcp_servers,
                reported_skills = reported.skills,
                reported_model_runtimes = reported.model_runtimes,
                reported_models = reported.models,
                stale,
                "stored device inventory"
            );
        }
        Some(agent_message::Message::ConfigStatus(mut status)) => {
            if status.error.len() > MAX_CONFIG_ERROR_BYTES {
                let end = status.error.floor_char_boundary(MAX_CONFIG_ERROR_BYTES);
                status.error.truncate(end);
            }
            store_config_status(database, device_id, &status).await?;
            if status.error.is_empty() {
                info!(
                    device_id,
                    revision = status.revision,
                    "device applied configuration"
                );
            } else {
                warn!(
                    device_id,
                    revision = status.revision,
                    error = %status.error,
                    "device configuration failed"
                );
            }
        }
        Some(agent_message::Message::Telemetry(mut event)) => {
            if !accept_telemetry(telemetry, &mut event) {
                debug!(
                    device_id,
                    "dropped telemetry event the configuration does not collect"
                );
                return Ok(());
            }
            // Counted after the filter, so only events that would be stored
            // spend the device's telemetry budget.
            if !admit_telemetry() {
                return Ok(());
            }
            let event_type = database.insert_telemetry(device_id, &event).await?;
            fleet_metrics.telemetry_event(event_type);
            debug!(device_id, "stored telemetry event");
        }
        None => {}
    }
    Ok(())
}

/// Stores a device's configuration status. A per-program report the
/// controller rejects must not break the stream (the agent would reconnect,
/// receive the configuration again and send the same report), so the
/// device-wide status is stored and the last accepted program rows stay.
/// Database errors are returned as they are.
async fn store_config_status(
    database: &Database,
    device_id: &str,
    status: &ConfigStatus,
) -> anyhow::Result<()> {
    if let Err(error) = crate::database::validate_program_status(status) {
        warn!(
            device_id,
            error = %format!("{error:#}"),
            "rejected per-program configuration status; storing the device status and keeping the last accepted program status"
        );
        return database.update_device_config_state(device_id, status).await;
    }
    database.update_config_status(device_id, status).await
}

fn bearer_credential(metadata: &tonic::metadata::MetadataMap) -> Result<&str, Status> {
    let value = metadata
        .get("authorization")
        .ok_or_else(|| Status::unauthenticated("missing OIDC access token"))?
        .to_str()
        .map_err(|_| Status::unauthenticated("invalid OIDC access token"))?;
    value
        .strip_prefix("Bearer ")
        .ok_or_else(|| Status::unauthenticated("invalid OIDC access token"))
}

fn internal(err: anyhow::Error) -> Status {
    error!(error = %err, "controller state operation failed");
    Status::internal("controller state error")
}

fn invalid_enrollment(err: anyhow::Error) -> Status {
    warn!(error = %err, "OIDC enrollment failed");
    if identity_provider_unavailable(&err) {
        // The agent retries this with the same sign-in instead of starting over.
        return Status::unavailable("OIDC identity provider is unavailable");
    }
    Status::unauthenticated("OIDC enrollment failed")
}

fn invalid_sign_in(err: anyhow::Error) -> Status {
    warn!(error = %err, "OIDC sign-in failed");
    if identity_provider_unavailable(&err) {
        // The agent retries this with the same sign-in instead of starting over.
        return Status::unavailable("OIDC identity provider is unavailable");
    }
    Status::unauthenticated("OIDC sign-in failed")
}

fn invalid_csr(err: anyhow::Error) -> Status {
    warn!(error = %err, "device certificate request failed");
    Status::invalid_argument("invalid certificate signing request")
}

/// Stream rechecks that kept a stream open because the identity provider was
/// unavailable.
static RECHECK_UNAVAILABLE: ThrottledWarning = ThrottledWarning::new();

/// Requests from devices whose enrollment token is no longer accepted.
static TOKEN_NOT_ACCEPTED: ThrottledWarning = ThrottledWarning::new();

fn invalid_access_token(err: anyhow::Error) -> Status {
    warn!(error = %err, "OIDC access token rejected");
    access_token_status(&err)
}

/// The status for an access token that could not be checked: `UNAVAILABLE`
/// when the identity provider could not be used, `UNAUTHENTICATED`
/// otherwise.
fn access_token_status(err: &anyhow::Error) -> Status {
    if identity_provider_unavailable(err) {
        return Status::unavailable("OIDC access-token validation is unavailable");
    }
    Status::unauthenticated("OIDC access token rejected")
}

/// Whether `err` means the identity provider could not be used, rather than that
/// it rejected the credential: any failed request other than 401 or 403.
fn identity_provider_unavailable(err: &anyhow::Error) -> bool {
    if err
        .chain()
        .any(|cause| cause.is::<crate::oidc::IdentityProviderUnavailable>())
    {
        return true;
    }
    err.chain()
        .find_map(|cause| cause.downcast_ref::<reqwest::Error>())
        .is_some_and(|error| {
            !matches!(
                error.status(),
                Some(reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN)
            )
        })
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair};
    use tonic::Code;

    use std::ops::ControlFlow;

    use agentdesktop_proto::fleet::ControllerMessage;
    use tokio::sync::mpsc;

    use super::{
        ENROLL_DEVICE_RPC, FleetAgentService, RENEW_DEVICE_CERTIFICATE_RPC,
        authenticate_enrolled_user, check_hello, device_id_from_certificate,
        device_key_nonce_from_certificate, grpc_request_info, queue_response,
        subscription_is_configured_for_client,
    };
    use crate::{
        audit::AuditLog,
        daemon_config::DaemonConfigStore,
        database::Database,
        device_ca::DeviceCertificateIssuer,
        metrics::{Limit, Outcome, Telemetry},
        oidc::{CompletedEnrollment, EnrolledUser, EnrollmentCredential, OidcPrincipal},
    };

    async fn audit_database(name: &str) -> Database {
        let path = std::env::temp_dir().join(format!(
            "agentdesktop-{name}-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        Database::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .expect("connect database")
    }

    fn certificate_issuer() -> DeviceCertificateIssuer {
        use rcgen::{BasicConstraints, IsCa, KeyUsagePurpose};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        DeviceCertificateIssuer::from_pem(ca.pem(), &ca_key.serialize_pem()).unwrap()
    }

    fn certificate_request(key: &KeyPair) -> Vec<u8> {
        CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(key)
            .unwrap()
            .der()
            .to_vec()
    }

    fn signed_in_user() -> CompletedEnrollment {
        CompletedEnrollment {
            hostname: "dev-mac".into(),
            credential: EnrollmentCredential::User(EnrolledUser {
                issuer: "https://id.example".into(),
                subject: "user-1".into(),
                idp_claims: serde_json::Map::from_iter([(
                    "email".to_owned(),
                    "dev@example.com".into(),
                )]),
            }),
        }
    }

    fn rpc_info(path: &'static str) -> crate::audit::RequestInfo {
        grpc_request_info(&tonic::Request::new(()), path)
    }

    fn audited_service(
        database: &Database,
        oidc: Option<crate::oidc::OidcProvider>,
        audit: AuditLog,
    ) -> FleetAgentService {
        FleetAgentService::new(
            oidc,
            database.clone(),
            DaemonConfigStore::new(None),
            None,
            Some(certificate_issuer()),
            &crate::fleet_limits::FleetLimits::from_config(&Default::default())
                .expect("default limits"),
            &crate::metrics::LimitMetrics::disabled(),
        )
        .with_audit(audit)
    }

    fn streamed(lines: &std::sync::Mutex<Vec<String>>) -> Vec<serde_json::Value> {
        lines
            .lock()
            .unwrap()
            .iter()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn enrollment_rpc_is_audited() {
        use crate::oidc::tests::{authenticated_provider, id_token, user_claims};
        use agentdesktop_proto::fleet::{
            EnrollDeviceRequest, enroll_device_request::Credential, fleet_agent_server::FleetAgent,
        };

        let database = audit_database("audit-enroll-rpc").await;
        let (oidc, signing_key, _idp) = authenticated_provider().await;
        let (audit, lines) = AuditLog::in_memory(database.clone());
        let service = audited_service(&database, Some(oidc), audit);
        let device_key = KeyPair::generate().unwrap();
        let nonce = agentdesktop_proto::enrollment_nonce(
            &rcgen::PublicKeyData::subject_public_key_info(&device_key),
        );
        // One CSR for every attempt: the device ID depends on it.
        let csr = certificate_request(&device_key);
        let body = |nonce: &str| EnrollDeviceRequest {
            hostname: "workstation".to_owned(),
            certificate_signing_request_der: csr.clone(),
            credential: Some(Credential::IdToken(id_token(
                &signing_key,
                &user_claims(nonce),
            ))),
        };
        let request = |token: &str, body: EnrollDeviceRequest| {
            let mut request = tonic::Request::new(body);
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            request
        };

        // Verified user, sign-in bound to another key: a recorded denial.
        let status = service
            .enroll_device(request("access-token", body("other-key-nonce")))
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::Unauthenticated);
        // Unverified ID token: names nobody, so nothing is recorded.
        let mut unverified = body(&nonce);
        unverified.credential = Some(Credential::IdToken("invalid".to_owned()));
        service
            .enroll_device(request("access-token", unverified))
            .await
            .unwrap_err();
        // An unavailable identity provider rejected nothing: not a denial.
        let status = service
            .enroll_device(request("flaky", body(&nonce)))
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::Unavailable);
        let events = streamed(&lines);
        let [denied] = &events[..] else {
            panic!("expected one denial: {events:?}");
        };
        assert_eq!(denied["event"], "device.enrollment_denied");
        assert_eq!(denied["reason"], "nonce_mismatch");
        assert_eq!(denied["actor"]["subject"], "user-1");
        assert_eq!(
            denied["target"],
            serde_json::json!({ "class": "devices", "id": null, "name": "workstation" })
        );
        assert_eq!(denied["request"]["path"], ENROLL_DEVICE_RPC);

        let enrollment = body(&nonce);
        let enrolled = service
            .enroll_device(request("access-token", enrollment.clone()))
            .await
            .unwrap()
            .into_inner();
        let events = streamed(&lines);
        let [_, attempted, completed] = &events[..] else {
            panic!("expected attempted and completed events: {events:?}");
        };
        assert_eq!(attempted["event"], "action.attempted");
        assert_eq!(completed["event"], "action.completed");
        assert_eq!(completed["outcome"], "succeeded");
        assert_eq!(attempted["request"]["id"], completed["request"]["id"]);
        for event in [attempted, completed] {
            assert_eq!(event["action"], "devices.enroll");
            assert_eq!(event["actor"]["kind"], "human");
            assert_eq!(event["actor"]["subject"], "user-1");
            assert_eq!(event["target"]["id"], enrolled.device_id);
            assert_eq!(event["target"]["name"], "workstation");
        }

        // A retry is served from the enrollment receipt and records nothing new.
        service
            .enroll_device(request("access-token", enrollment))
            .await
            .unwrap();
        assert_eq!(streamed(&lines).len(), 3);
    }

    #[tokio::test]
    async fn token_enrollment_names_the_token_as_actor() {
        let database = audit_database("audit-enroll-token").await;
        let (audit, lines) = AuditLog::in_memory(database.clone());
        let service = audited_service(&database, None, audit);
        let completed = CompletedEnrollment {
            hostname: "kiosk".into(),
            credential: EnrollmentCredential::Token(crate::enrollment_token::EnrollmentToken {
                issuer: "ops".into(),
                id: "token-7".into(),
                claims: serde_json::Map::new(),
            }),
        };
        service
            .issue_enrolled_device(
                &completed,
                &certificate_request(&KeyPair::generate().unwrap()),
                rpc_info(ENROLL_DEVICE_RPC),
            )
            .await
            .unwrap();
        for event in streamed(&lines) {
            assert_eq!(
                event["actor"],
                serde_json::json!({
                    "kind": "enrollment_token", "issuer": "ops", "subject": "token-7",
                })
            );
        }
    }

    #[tokio::test]
    async fn enrollment_fails_closed_when_it_cannot_be_audited() {
        let database = audit_database("audit-enroll-closed").await;
        let service = audited_service(&database, None, AuditLog::broken_stream(database.clone()));
        let status = service
            .issue_enrolled_device(
                &signed_in_user(),
                &certificate_request(&KeyPair::generate().unwrap()),
                rpc_info(ENROLL_DEVICE_RPC),
            )
            .await
            .expect_err("an unaudited enrollment must be refused");
        assert_eq!(status.code(), Code::Unavailable);
        assert!(database.list_devices().await.unwrap().is_empty());
        assert_refusal_stored(&database, "devices.enroll").await;
    }

    /// The table, which still works, holds the refused action's closing record.
    async fn assert_refusal_stored(database: &Database, action: &str) {
        let rows = database.list_audit_events(None, 10).await.unwrap();
        let [refused] = &rows[..] else {
            panic!("expected the refusal: {rows:?}");
        };
        assert_eq!(refused.event["event"], "action.completed");
        assert_eq!(refused.event["action"], action);
        assert_eq!(refused.event["outcome"], "failed");
        assert_eq!(refused.event["reason"], "audit_unavailable");
    }

    #[tokio::test]
    async fn certificate_renewal_is_audited_with_the_device_as_actor() {
        let database = audit_database("audit-renew").await;
        let (audit, lines) = AuditLog::in_memory(database.clone());
        let service = audited_service(&database, None, audit);
        let device_id = "7ca03414-bb20-4c80-98ef-7b0538b988ba";
        let csr = certificate_request(&KeyPair::generate().unwrap());
        service
            .renew_certificate(device_id, &csr, rpc_info(RENEW_DEVICE_CERTIFICATE_RPC))
            .await
            .unwrap();
        let events = streamed(&lines);
        let [attempted, completed] = &events[..] else {
            panic!("expected attempted and completed events: {events:?}");
        };
        assert_eq!(attempted["event"], "action.attempted");
        assert_eq!(completed["event"], "action.completed");
        assert_eq!(completed["outcome"], "succeeded");
        for event in [attempted, completed] {
            assert_eq!(event["action"], "devices.renew_certificate");
            assert_eq!(event["actor"]["kind"], "device");
            assert_eq!(event["actor"]["subject"], device_id);
            assert_eq!(event["target"]["id"], device_id);
            assert_eq!(event["request"]["path"], RENEW_DEVICE_CERTIFICATE_RPC);
        }
    }

    #[test]
    fn telemetry_is_stored_only_as_the_configuration_collects_it() {
        use agentdesktop_proto::fleet::{DaemonConfig, SessionNewEvent, ToolUseEvent};

        use super::{TelemetryEvent, accept_telemetry, enabled_telemetry, telemetry_event};

        let config = |yaml: &str| {
            enabled_telemetry(&DaemonConfig {
                revision: 1,
                yaml: yaml.as_bytes().to_vec(),
                sha256: Vec::new(),
            })
        };
        let session = || TelemetryEvent {
            timestamp_unix_ms: 1,
            event: Some(telemetry_event::Event::SessionNew(SessionNewEvent {
                client_id: "claude-code".to_owned(),
                session_id: "session".to_owned(),
            })),
        };
        let tool_use = || TelemetryEvent {
            timestamp_unix_ms: 1,
            event: Some(telemetry_event::Event::ToolUse(ToolUseEvent {
                client_id: "claude-code".to_owned(),
                tool_name: "Bash".to_owned(),
                tool_use_id: String::new(),
                input_json: b"{}".to_vec(),
            })),
        };
        let input = |event: &TelemetryEvent| match &event.event {
            Some(telemetry_event::Event::ToolUse(tool_use)) => tool_use.input_json.clone(),
            _ => unreachable!(),
        };

        // Before the controller sends a configuration, the device's own
        // configuration decides.
        let mut event = tool_use();
        assert!(accept_telemetry(None, &mut event));
        assert_eq!(input(&event), b"{}");

        let none = super::TelemetryConfig::default();
        assert!(!accept_telemetry(Some(&none), &mut session()));
        assert!(!accept_telemetry(Some(&none), &mut tool_use()));
        assert!(!accept_telemetry(Some(&config("{}")), &mut tool_use()));
        assert!(!accept_telemetry(
            Some(&config("not: [valid")),
            &mut session()
        ));

        let sessions = config("telemetry:\n  events: [session.new]\n");
        assert!(accept_telemetry(Some(&sessions), &mut session()));
        assert!(!accept_telemetry(Some(&sessions), &mut tool_use()));

        let tools = config("telemetry:\n  events: [tool.use]\n");
        let mut event = tool_use();
        assert!(accept_telemetry(Some(&tools), &mut event));
        assert!(input(&event).is_empty(), "tool input is not collected");
        assert!(!accept_telemetry(Some(&tools), &mut session()));

        let inputs = config("telemetry:\n  events: [tool.use.input]\n");
        let mut event = tool_use();
        assert!(accept_telemetry(Some(&inputs), &mut event));
        assert_eq!(input(&event), b"{}");
    }

    #[tokio::test]
    async fn certificate_renewal_fails_closed_when_it_cannot_be_audited() {
        let database = audit_database("audit-renew-closed").await;
        let service = audited_service(&database, None, AuditLog::broken_stream(database.clone()));
        let csr = certificate_request(&KeyPair::generate().unwrap());
        let status = service
            .renew_certificate("device-1", &csr, rpc_info(RENEW_DEVICE_CERTIFICATE_RPC))
            .await
            .expect_err("an unaudited renewal must be refused");
        assert_eq!(status.code(), Code::Unavailable);
        assert_refusal_stored(&database, "devices.renew_certificate").await;
    }

    #[test]
    fn a_response_buffer_that_is_full_closes_the_stream_and_is_counted() {
        let telemetry = Telemetry::new().unwrap();
        let metrics = telemetry.limits().listener("fleet");
        let count = || telemetry.hits("fleet", Limit::ConnectResponseBuffer, Outcome::Closed);
        let (responses, mut receiver) = mpsc::channel(1);

        // Room left: the message is queued and nothing is counted.
        assert_eq!(
            queue_response(&responses, ControllerMessage::default(), "device", &metrics),
            ControlFlow::Continue(())
        );
        assert_eq!(count(), 0);

        // The device has not read the queued message, so the queue is full.
        assert_eq!(
            queue_response(&responses, ControllerMessage::default(), "device", &metrics),
            ControlFlow::Break(())
        );
        assert_eq!(count(), 1);

        // A stream the device already closed is not a full buffer.
        receiver.close();
        assert_eq!(
            queue_response(&responses, ControllerMessage::default(), "device", &metrics),
            ControlFlow::Break(())
        );
        assert_eq!(count(), 1);
    }

    #[tokio::test]
    async fn enrollment_rpc_is_user_bound_idempotent_and_durable() {
        use crate::oidc::tests::{authenticated_provider, id_token, user_claims};
        use agentdesktop_proto::fleet::{
            EnrollDeviceRequest, LoginConfigurationRequest, enroll_device_request::Credential,
            fleet_agent_server::FleetAgent,
        };
        use rcgen::{BasicConstraints, IsCa, KeyUsagePurpose};

        let path = std::env::temp_dir().join(format!(
            "agentdesktop-enrollment-{}-{}.db",
            std::process::id(),
            rand::random::<u64>(),
        ));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let database = Database::connect(&url).await.unwrap();
        let (oidc, signing_key, idp) = authenticated_provider().await;
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer =
            crate::device_ca::DeviceCertificateIssuer::from_pem(ca.pem(), &ca_key.serialize_pem())
                .unwrap();
        let service = FleetAgentService::new(
            Some(oidc.clone()),
            database.clone(),
            DaemonConfigStore::new(None),
            None,
            Some(issuer.clone()),
            &crate::fleet_limits::FleetLimits::from_config(&Default::default())
                .expect("default limits"),
            &crate::metrics::LimitMetrics::disabled(),
        );
        for _ in 0..1100 {
            service
                .get_login_configuration(tonic::Request::new(LoginConfigurationRequest {}))
                .await
                .unwrap();
        }
        let counts = || async {
            let (devices,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM devices")
                .fetch_one(database.pool())
                .await
                .unwrap();
            let (receipts,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM enrollment_receipts")
                .fetch_one(database.pool())
                .await
                .unwrap();
            (devices, receipts)
        };
        assert_eq!(
            counts().await,
            (0, 0),
            "configuration reads must allocate no enrollment state"
        );
        let device_key = KeyPair::generate().unwrap();
        let csr = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(&device_key)
            .unwrap();
        let key_nonce = |key: &KeyPair| {
            agentdesktop_proto::enrollment_nonce(&rcgen::PublicKeyData::subject_public_key_info(
                key,
            ))
        };
        let body = EnrollDeviceRequest {
            hostname: "workstation".to_owned(),
            certificate_signing_request_der: csr.der().as_ref().to_vec(),
            credential: Some(Credential::IdToken(id_token(
                &signing_key,
                &user_claims(&key_nonce(&device_key)),
            ))),
        };
        let request_with = |token: &str, body: EnrollDeviceRequest| {
            let mut request = tonic::Request::new(body);
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            request
        };
        let request = |body: EnrollDeviceRequest| request_with("access-token", body);
        assert_eq!(
            service
                .enroll_device(tonic::Request::new(body.clone()))
                .await
                .unwrap_err()
                .code(),
            Code::Unauthenticated,
        );
        let mut invalid = body.clone();
        invalid.credential = Some(Credential::IdToken("invalid".to_owned()));
        assert_eq!(
            service
                .enroll_device(request(invalid))
                .await
                .unwrap_err()
                .code(),
            Code::Unauthenticated
        );
        let mut invalid = body.clone();
        invalid.certificate_signing_request_der = vec![1, 2, 3];
        assert_eq!(
            service
                .enroll_device(request(invalid))
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        let mut other_key_sign_in = body.clone();
        other_key_sign_in.credential = Some(Credential::IdToken(id_token(
            &signing_key,
            &user_claims("other-key-nonce"),
        )));
        assert_eq!(
            service
                .enroll_device(request(other_key_sign_in))
                .await
                .unwrap_err()
                .code(),
            Code::Unauthenticated,
            "a sign-in bound to another key must not enroll this one"
        );
        assert_eq!(
            service
                .enroll_device(request_with("flaky", body.clone()))
                .await
                .unwrap_err()
                .code(),
            Code::Unavailable,
            "an IdP failure must be retryable instead of sending the user back to sign-in"
        );
        assert_eq!(counts().await, (0, 0));
        let response = service
            .enroll_device(request_with("flaky", body.clone()))
            .await
            .unwrap()
            .into_inner();
        let principal = database
            .device_principal(&response.device_id)
            .await
            .unwrap();
        let user = principal.user.unwrap();
        assert_eq!(user.issuer, "https://idp.example");
        assert_eq!(user.subject, "user-1");
        assert_eq!(counts().await, (1, 1));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let service = service.clone();
            let request = request(body.clone());
            tasks.spawn(async move { service.enroll_device(request).await.unwrap().into_inner() });
        }
        while let Some(result) = tasks.join_next().await {
            assert_eq!(result.unwrap(), response);
        }
        let reopened = Database::connect(&url).await.unwrap();
        let restarted = FleetAgentService::new(
            Some(oidc),
            reopened,
            DaemonConfigStore::new(None),
            None,
            Some(issuer),
            &crate::fleet_limits::FleetLimits::from_config(&Default::default())
                .expect("default limits"),
            &crate::metrics::LimitMetrics::disabled(),
        );
        assert_eq!(
            restarted
                .enroll_device(request(body.clone()))
                .await
                .unwrap()
                .into_inner(),
            response,
            "retry after controller restart must recover the original certificate",
        );
        let mut other_body = body;
        let other_key = KeyPair::generate().unwrap();
        let other_csr = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(&other_key)
            .unwrap();
        other_body.certificate_signing_request_der = other_csr.der().as_ref().to_vec();
        other_body.credential = Some(Credential::IdToken(id_token(
            &signing_key,
            &user_claims(&key_nonce(&other_key)),
        )));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let service = service.clone();
            let request = request(other_body.clone());
            tasks.spawn(async move { service.enroll_device(request).await.unwrap().into_inner() });
        }
        let first = tasks.join_next().await.unwrap().unwrap();
        assert_ne!(first.device_id, response.device_id);
        while let Some(result) = tasks.join_next().await {
            assert_eq!(
                result.unwrap(),
                first,
                "first-time concurrent enrollment must also deduplicate"
            );
        }
        assert_eq!(counts().await, (2, 2));
        assert!(
            Database::delete_device(
                &mut database.pool().acquire().await.unwrap(),
                &response.device_id
            )
            .await
            .unwrap()
        );
        assert!(
            database
                .enrollment_receipt(&response.device_id)
                .await
                .unwrap()
                .is_none(),
            "deleting a device must also remove its retry receipt",
        );
        assert_eq!(counts().await, (1, 1));
        idp.abort();
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn a_token_enrolls_a_device_that_then_needs_only_its_certificate() {
        use crate::enrollment_token::tests::Issuer;
        use agentdesktop_proto::fleet::{
            EnrollDeviceRequest, enroll_device_request::Credential, fleet_agent_server::FleetAgent,
        };
        use rcgen::{BasicConstraints, IsCa, KeyUsagePurpose};

        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("controller.db").display()
        );
        let database = Database::connect(&url).await.unwrap();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let certificates =
            crate::device_ca::DeviceCertificateIssuer::from_pem(ca.pem(), &ca_key.serialize_pem())
                .unwrap();
        let tokens = Issuer::new();
        let service = |revoked_ids: &[&str]| {
            FleetAgentService::new(
                None,
                database.clone(),
                DaemonConfigStore::new(None),
                None,
                Some(certificates.clone()),
                &crate::fleet_limits::FleetLimits::from_config(&Default::default())
                    .expect("default limits"),
                &crate::metrics::LimitMetrics::disabled(),
            )
            .with_enrollment_tokens(Some(tokens.tokens(revoked_ids)))
        };
        let enroll = |service: FleetAgentService, token: String| async move {
            let csr = CertificateParams::new(Vec::<String>::new())
                .unwrap()
                .serialize_request(&KeyPair::generate().unwrap())
                .unwrap();
            let request = EnrollDeviceRequest {
                hostname: "workstation".to_owned(),
                certificate_signing_request_der: csr.der().as_ref().to_vec(),
                credential: Some(Credential::EnrollmentToken(token)),
            };
            let response = service
                .enroll_device(tonic::Request::new(request.clone()))
                .await?
                .into_inner();
            let retried = service.enroll_device(tonic::Request::new(request)).await?;
            assert_eq!(retried.into_inner(), response, "a retry must be idempotent");
            Ok::<_, tonic::Status>(response.device_id)
        };
        let no_access_token = tonic::metadata::MetadataMap::new();

        let first = enroll(service(&[]), tokens.token("batch-1")).await.unwrap();
        let second = enroll(service(&[]), tokens.token("batch-1")).await.unwrap();
        assert_ne!(first, second, "one token enrolls many devices");
        let principal = service(&[])
            .authenticate_device_identity(&first, &no_access_token)
            .await
            .expect("the certificate alone authenticates the device")
            .principal;
        assert_eq!(principal.user, None);
        let token = principal.enrollment_token.unwrap();
        assert_eq!(
            (token.issuer.as_str(), token.id.as_str()),
            ("jamf", "batch-1")
        );
        assert_eq!(
            token.claims["jti"], "batch-1",
            "the token's claims are stored"
        );

        let revoked = service(&["batch-1"]);
        for device_id in [&first, &second] {
            let status = revoked
                .authenticate_device_identity(device_id, &no_access_token)
                .await
                .err()
                .expect("a device enrolled with a revoked token must be rejected");
            assert_eq!(status.code(), Code::PermissionDenied);
        }
        let status = enroll(revoked, tokens.token("batch-1")).await.unwrap_err();
        assert_eq!(status.code(), Code::Unauthenticated);

        let without_tokens = service(&[]).with_enrollment_tokens(None);
        let status = without_tokens
            .authenticate_device_identity(&first, &no_access_token)
            .await
            .err()
            .expect("token-enrolled devices need enrollment tokens to stay enabled");
        assert_eq!(status.code(), Code::PermissionDenied);
        let status = enroll(without_tokens, tokens.token("batch-1"))
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn a_user_signs_in_and_out_on_a_token_enrolled_device() {
        use crate::{
            enrollment_token::tests::Issuer,
            oidc::tests::{authenticated_provider, id_token, user_claims},
        };
        use agentdesktop_proto::fleet::{
            EnrollDeviceRequest, enroll_device_request::Credential, fleet_agent_server::FleetAgent,
        };
        use rcgen::{BasicConstraints, IsCa, KeyUsagePurpose};

        let directory = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            directory.path().join("controller.db").display()
        );
        let database = Database::connect(&url).await.unwrap();
        let (oidc, signing_key, idp) = authenticated_provider().await;
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let certificates =
            crate::device_ca::DeviceCertificateIssuer::from_pem(ca.pem(), &ca_key.serialize_pem())
                .unwrap();
        let tokens = Issuer::new();
        let service = |revoked_ids: &[&str]| {
            FleetAgentService::new(
                Some(oidc.clone()),
                database.clone(),
                DaemonConfigStore::new(None),
                None,
                Some(certificates.clone()),
                &crate::fleet_limits::FleetLimits::from_config(&Default::default())
                    .expect("default limits"),
                &crate::metrics::LimitMetrics::disabled(),
            )
            .with_enrollment_tokens(Some(tokens.tokens(revoked_ids)))
        };
        let bearer = |token: &str| {
            let mut metadata = tonic::metadata::MetadataMap::new();
            metadata.insert("authorization", format!("Bearer {token}").parse().unwrap());
            metadata
        };
        let no_access_token = tonic::metadata::MetadataMap::new();

        let device_key = KeyPair::generate().unwrap();
        let csr = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(&device_key)
            .unwrap();
        let enrolled = service(&[])
            .enroll_device(tonic::Request::new(EnrollDeviceRequest {
                hostname: "workstation".to_owned(),
                certificate_signing_request_der: csr.der().as_ref().to_vec(),
                credential: Some(Credential::EnrollmentToken(tokens.token("batch-1"))),
            }))
            .await
            .unwrap()
            .into_inner();
        let device_id = enrolled.device_id;
        let (_, certificate) =
            x509_parser::pem::parse_x509_pem(&enrolled.client_certificate_pem).unwrap();
        let nonce = device_key_nonce_from_certificate(&certificate.contents).unwrap();
        assert_eq!(
            nonce,
            agentdesktop_proto::enrollment_nonce(&rcgen::PublicKeyData::subject_public_key_info(
                &device_key
            )),
            "the agent derives the sign-in nonce from the device key"
        );
        let sign_in = id_token(&signing_key, &user_claims(&nonce));

        let service = service(&[]);
        let status = service
            .attach_device_user(&device_id, &nonce, &sign_in, &no_access_token)
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::Unauthenticated);
        let other_key_sign_in = id_token(&signing_key, &user_claims("other-key-nonce"));
        let status = service
            .attach_device_user(
                &device_id,
                &nonce,
                &other_key_sign_in,
                &bearer("access-token"),
            )
            .await
            .unwrap_err();
        assert_eq!(
            status.code(),
            Code::Unauthenticated,
            "a sign-in bound to another key must not sign in on this device"
        );
        let status = service
            .attach_device_user(&device_id, &nonce, &sign_in, &bearer("flaky"))
            .await
            .unwrap_err();
        assert_eq!(
            status.code(),
            Code::Unavailable,
            "an IdP failure must be retryable with the same sign-in"
        );
        assert_eq!(
            database.device_principal(&device_id).await.unwrap().user,
            None
        );

        service
            .attach_device_user(&device_id, &nonce, &sign_in, &bearer("access-token"))
            .await
            .unwrap();
        let principal = database.device_principal(&device_id).await.unwrap();
        let user = principal.user.expect("the user is signed in");
        assert_eq!(
            (user.issuer.as_str(), user.subject.as_str()),
            ("https://idp.example", "user-1")
        );
        assert!(
            principal.enrollment_token.is_some(),
            "signing in keeps the device's enrollment"
        );
        service
            .authenticate_device_identity(&device_id, &no_access_token)
            .await
            .expect("the certificate alone still authenticates the device");

        // Whom `GetLlmGatewayCredential` issues the device's credential to.
        let credential_user = |device_id: &str, metadata: tonic::metadata::MetadataMap| {
            let (service, database) = (service.clone(), database.clone());
            let device_id = device_id.to_owned();
            async move {
                let principal = database.device_principal(&device_id).await.unwrap();
                service.gateway_credential_user(principal, &metadata).await
            }
        };
        assert_eq!(
            credential_user(&device_id, bearer("access-token"))
                .await
                .expect("the signed-in user's access token is accepted"),
            user
        );
        let status = credential_user(&device_id, bearer("other-user"))
            .await
            .unwrap_err();
        assert_eq!(
            status.code(),
            Code::PermissionDenied,
            "another user's access token must not get the signed-in user's credential"
        );
        let status = credential_user(&device_id, no_access_token.clone())
            .await
            .unwrap_err();
        assert_eq!(
            status.code(),
            Code::Unauthenticated,
            "the device certificate alone must not get the signed-in user's credential"
        );

        service.detach_device_user(&device_id).await.unwrap();
        let principal = database.device_principal(&device_id).await.unwrap();
        assert_eq!(principal.user, None);
        assert!(principal.enrollment_token.is_some());
        let status = credential_user(&device_id, bearer("access-token"))
            .await
            .unwrap_err();
        assert_eq!(
            status.code(),
            Code::FailedPrecondition,
            "no credential without a signed-in user"
        );

        let revoked = service
            .clone()
            .with_enrollment_tokens(Some(tokens.tokens(&["batch-1"])));
        for status in [
            revoked
                .attach_device_user(&device_id, &nonce, &sign_in, &bearer("access-token"))
                .await
                .unwrap_err(),
            revoked.detach_device_user(&device_id).await.unwrap_err(),
        ] {
            assert_eq!(status.code(), Code::PermissionDenied);
        }

        // A device enrolled by a user sign-in belongs to that user.
        let user_device = Database::finish_enrollment(
            &mut database.pool().acquire().await.unwrap(),
            &crate::oidc::CompletedEnrollment {
                hostname: "laptop".to_owned(),
                credential: crate::oidc::EnrollmentCredential::User(user.clone()),
            },
            &agentdesktop_proto::fleet::EnrollResponse {
                device_id: "8f7d1a52-4f0b-4a43-9d0c-5a5f6c0e2b11".to_owned(),
                client_certificate_pem: b"certificate".to_vec(),
                client_certificate_expires_at_unix_seconds: 1,
            },
        )
        .await
        .unwrap()
        .device_id;
        for status in [
            service
                .attach_device_user(&user_device, &nonce, &sign_in, &bearer("access-token"))
                .await
                .unwrap_err(),
            service.detach_device_user(&user_device).await.unwrap_err(),
        ] {
            assert_eq!(status.code(), Code::FailedPrecondition);
        }
        assert_eq!(
            credential_user(&user_device, no_access_token.clone())
                .await
                .expect("the access token that authenticated the device is not checked again"),
            user
        );
        assert_eq!(
            database.device_principal(&user_device).await.unwrap().user,
            Some(user)
        );
        idp.abort();
    }

    #[test]
    fn jwks_refresh_cooldown_is_retryable() {
        let error = anyhow::Error::new(crate::oidc::IdentityProviderUnavailable(
            "OIDC JWKS refresh is rate limited",
        ))
        .context("validate enrollment");
        assert_eq!(super::invalid_enrollment(error).code(), Code::Unavailable);
        assert_eq!(
            super::invalid_enrollment(anyhow::anyhow!("OIDC nonce mismatch")).code(),
            Code::Unauthenticated
        );
    }

    #[test]
    fn enrollment_retry_identity_is_bound_to_principal_and_device_key() {
        let id = super::enrollment_device_id("issuer", "user", b"csr");
        assert_eq!(id, super::enrollment_device_id("issuer", "user", b"csr"));
        assert_ne!(id, super::enrollment_device_id("other", "user", b"csr"));
        assert_ne!(id, super::enrollment_device_id("issuer", "other", b"csr"));
        assert_ne!(id, super::enrollment_device_id("issuer", "user", b"other"));
        assert_ne!(
            super::enrollment_device_id("ab", "c", b"csr"),
            super::enrollment_device_id("a", "bc", b"csr"),
        );
    }

    #[test]
    fn subscription_billing_requires_server_configured_program_auth() {
        let config = agentdesktop_core::config::parse_daemon(
            "llmGateway:\n  url: https://gateway.example.com\n  authentication:\n    type: oidc\n    issuer: https://issuer.example.com\n    clientId: desktop\nprograms:\n  claudeCode:\n    auth: subscription\n",
        )
        .unwrap();
        assert!(subscription_is_configured_for_client(
            &config.programs,
            "claude-code"
        ));
        assert!(!subscription_is_configured_for_client(
            &config.programs,
            "claude-desktop"
        ));
        assert!(!subscription_is_configured_for_client(
            &config.programs,
            "codex"
        ));
        let codex = agentdesktop_core::config::parse_daemon(
            "llmGateway:\n  url: https://gateway.example.com\n  proxyUrl: https://gateway.example.com/codex\n  authentication:\n    type: controllerJwt\n    audience: gateway\n    allowedClientIds: [codex]\nprograms:\n  codex:\n    auth: subscription\n",
        )
        .unwrap();
        assert!(subscription_is_configured_for_client(
            &codex.programs,
            "codex"
        ));
        assert!(!subscription_is_configured_for_client(
            &codex.programs,
            "claude-code"
        ));
    }

    #[tokio::test]
    async fn enrollment_is_refused_before_any_work_when_the_limiter_is_full() {
        use agentdesktop_proto::fleet::{
            EnrollDeviceRequest, LoginConfigurationRequest, fleet_agent_server::FleetAgent,
        };
        use tonic::{Code, Request};

        use crate::fleet_limits::FleetLimits;

        let path = std::env::temp_dir().join(format!(
            "agentdesktop-enrollment-limit-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let database = Database::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .expect("connect database");
        let mut full = FleetLimits {
            enrollment_completion_wait: std::time::Duration::from_millis(10),
            ..FleetLimits::from_config(&Default::default()).expect("default limits")
        };
        full.configured.enrollment_in_flight = 0;
        let service = FleetAgentService::new(
            None,
            database,
            DaemonConfigStore::new(None),
            None,
            None,
            &full,
            &crate::metrics::LimitMetrics::disabled(),
        );

        // Without the limiter these fail later, with "OIDC enrollment is disabled".
        let configuration = service
            .get_login_configuration(Request::new(LoginConfigurationRequest {}))
            .await
            .expect_err("login configuration admitted");
        assert_eq!(
            configuration.code(),
            Code::ResourceExhausted,
            "{configuration}"
        );
        let enrollment = service
            .enroll_device(Request::new(EnrollDeviceRequest::default()))
            .await
            .expect_err("enrollment admitted");
        assert_eq!(enrollment.code(), Code::ResourceExhausted, "{enrollment}");
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn device_authentication_binds_oidc_issuer_and_subject() {
        let device_id = "7ca03414-bb20-4c80-98ef-7b0538b988ba";
        let path = std::env::temp_dir().join(format!(
            "agentdesktop-mtls-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let database = Database::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .expect("connect database");
        database
            .enroll_device(device_id, "host", "issuer", "subject", None)
            .await
            .expect("enroll device");
        let service = FleetAgentService::new(
            None,
            database,
            DaemonConfigStore::new(None),
            None,
            None,
            &crate::fleet_limits::FleetLimits::from_config(&Default::default())
                .expect("default limits"),
            &crate::metrics::LimitMetrics::disabled(),
        );
        let principal = |issuer: &str, subject: &str| OidcPrincipal {
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
        };
        let enrolled = service.enrolled_principal(device_id).await.unwrap();
        authenticate_enrolled_user(&enrolled, &principal("issuer", "subject"))
            .expect("the enrolled principal is accepted");

        for mismatched in [
            principal("issuer", "other-subject"),
            principal("other-issuer", "subject"),
            principal("other-issuer", "other-subject"),
        ] {
            let status = authenticate_enrolled_user(&enrolled, &mismatched)
                .expect_err("mismatched OIDC principal must fail");
            assert_eq!(status.code(), Code::PermissionDenied);
        }

        let status = service
            .enrolled_principal("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
            .await
            .err()
            .expect("unknown device certificate must fail");
        assert_eq!(status.code(), Code::Unauthenticated);
    }

    #[tokio::test]
    async fn legacy_device_without_enrolled_issuer_fails_closed() {
        let device_id = "7ca03414-bb20-4c80-98ef-7b0538b988ba";
        let path = std::env::temp_dir().join(format!(
            "agentdesktop-empty-issuer-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let database = Database::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .expect("connect database");
        database
            .enroll_device(device_id, "host", "", "subject", None)
            .await
            .expect("enroll legacy device");
        let service = FleetAgentService::new(
            None,
            database,
            DaemonConfigStore::new(None),
            None,
            None,
            &crate::fleet_limits::FleetLimits::from_config(&Default::default())
                .expect("default limits"),
            &crate::metrics::LimitMetrics::disabled(),
        );

        let enrolled = service.enrolled_principal(device_id).await.unwrap();
        let status = authenticate_enrolled_user(
            &enrolled,
            &OidcPrincipal {
                issuer: String::new(),
                subject: "subject".to_owned(),
            },
        )
        .expect_err("empty enrolled issuer must fail closed");
        assert_eq!(status.code(), Code::PermissionDenied);
    }

    #[test]
    fn extracts_controller_device_id_from_certificate_san() {
        let device_id = "7ca03414-bb20-4c80-98ef-7b0538b988ba";
        let key = KeyPair::generate().unwrap();
        let certificate =
            CertificateParams::new(vec![format!("{device_id}.device.agentdesktop.invalid")])
                .unwrap()
                .self_signed(&key)
                .unwrap();
        assert_eq!(
            device_id_from_certificate(certificate.der().as_ref()).unwrap(),
            device_id
        );
    }

    #[tokio::test]
    async fn a_rejected_program_report_keeps_the_device_status() {
        use agentdesktop_proto::fleet::{ConfigState, ConfigStatus, ProgramState, ProgramStatus};
        let path = std::env::temp_dir().join(format!(
            "agentdesktop-rejected-report-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let database = Database::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        database
            .enroll_device("device", "host", "issuer", "subject", None)
            .await
            .unwrap();
        let accepted = ConfigStatus {
            revision: 2,
            state: ConfigState::Applied.into(),
            error: String::new(),
            programs: vec![ProgramStatus {
                program: "claude-code".to_owned(),
                state: ProgramState::Applied.into(),
                detail: String::new(),
            }],
            programs_reported: true,
        };
        super::store_config_status(&database, "device", &accepted)
            .await
            .unwrap();
        let status = ConfigStatus {
            revision: 3,
            state: ConfigState::Failed.into(),
            error: "refusing to change VS Code settings".to_owned(),
            programs: vec![ProgramStatus {
                program: "Not Valid".to_owned(),
                state: ProgramState::Conflict.into(),
                detail: String::new(),
            }],
            programs_reported: true,
        };
        super::store_config_status(&database, "device", &status)
            .await
            .expect("a rejected program report does not fail the stream");
        let device = database.get_device("device").await.unwrap().unwrap();
        assert_eq!(device.device.config_revision, Some(3));
        assert_eq!(device.device.config_state, Some(2));
        assert_eq!(
            device
                .programs
                .iter()
                .map(|program| program.program.as_str())
                .collect::<Vec<_>>(),
            vec!["claude-code"],
            "the last accepted program rows stay"
        );
        assert_eq!(device.programs_reported, Some(true));
        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_long_configuration_error_is_cut() {
        use agentdesktop_proto::fleet::{AgentMessage, ConfigState, ConfigStatus, agent_message};

        use super::{FleetMetrics, MAX_CONFIG_ERROR_BYTES};
        let path = std::env::temp_dir().join(format!(
            "agentdesktop-long-config-error-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let database = Database::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        database
            .enroll_device("device", "host", "issuer", "subject", None)
            .await
            .unwrap();
        // A multi-byte character straddles the limit.
        let error = format!(
            "{}é{}",
            "e".repeat(MAX_CONFIG_ERROR_BYTES - 1),
            "e".repeat(1024)
        );
        let message = AgentMessage {
            message: Some(agent_message::Message::ConfigStatus(ConfigStatus {
                revision: 1,
                state: ConfigState::Failed.into(),
                error,
                ..Default::default()
            })),
        };
        super::handle_agent_message(
            &database,
            &FleetMetrics::disabled(),
            None,
            || true,
            "device",
            message,
        )
        .await
        .unwrap();
        let stored = database
            .get_device("device")
            .await
            .unwrap()
            .unwrap()
            .device
            .config_error
            .unwrap();
        assert_eq!(stored, "e".repeat(MAX_CONFIG_ERROR_BYTES - 1));
        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_hello_must_name_the_certificate_device_and_carry_valid_labels() {
        let hello = |device_id: &str, labels: &[(&str, &str)]| super::Hello {
            device_id: device_id.to_owned(),
            hostname: "host".to_owned(),
            labels: labels
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
            ..Default::default()
        };
        check_hello("device", &hello("device", &[])).expect("no labels");
        check_hello("device", &hello("device", &[("ring", "pilot")])).expect("valid labels");
        assert_eq!(
            check_hello("device", &hello("other", &[]))
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
        for labels in [&[("ring/pilot", "yes")][..], &[("ring", "pilot\nbeta")][..]] {
            assert_eq!(
                check_hello("device", &hello("device", labels))
                    .unwrap_err()
                    .code(),
                Code::InvalidArgument,
                "{labels:?}"
            );
        }
        for invalid in [
            super::Hello {
                hostname: String::new(),
                ..hello("device", &[])
            },
            super::Hello {
                hostname: "h".repeat(256),
                ..hello("device", &[])
            },
            super::Hello {
                hostname: "host\u{1b}[31m".to_owned(),
                ..hello("device", &[])
            },
            super::Hello {
                os: "x".repeat(65),
                ..hello("device", &[])
            },
            super::Hello {
                architecture: "arm64\n".to_owned(),
                ..hello("device", &[])
            },
            super::Hello {
                agent_version: "1".repeat(129),
                ..hello("device", &[])
            },
        ] {
            assert_eq!(
                check_hello("device", &invalid).unwrap_err().code(),
                Code::InvalidArgument,
                "{invalid:?}"
            );
        }
        check_hello(
            "device",
            &super::Hello {
                os: "macos".to_owned(),
                architecture: "aarch64".to_owned(),
                agent_version: "0.1.1".to_owned(),
                ..hello("device", &[])
            },
        )
        .expect("a daemon's hello");
        let too_many = (0..=agentdesktop_core::config::MAX_DEVICE_LABELS)
            .map(|index| (format!("key{index}"), "value".to_owned()))
            .collect::<Vec<_>>();
        let too_many = too_many
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            check_hello("device", &hello("device", &too_many))
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
    }
}
