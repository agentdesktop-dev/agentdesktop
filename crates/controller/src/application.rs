use std::{path::Path, sync::Arc, time::Duration};

use crate::{
    daemon_config::{self, DaemonConfigStore},
    database::{DaemonConfigAuthor, Database},
    device_ca::DeviceCertificateIssuer,
    enrollment_token::EnrollmentTokens,
    fleet_limits::FleetLimits,
    gateway_jwt::{self, GatewayJwtIssuer},
    http_listener::{HttpListener, HttpListenerLimits, HttpListenerTls},
    management::{self, DaemonConfigSource, Settings, State},
    metrics::{FleetMetrics, LimitMetrics, Telemetry},
    oidc::OidcProvider,
    service::FleetAgentService,
};
use agentdesktop_core::config::{ControllerConfig, ControllerMetricsListener};
use agentdesktop_usage::UsageIngest;
use anyhow::{Context, bail};
use tonic::{
    service::Routes,
    transport::{Certificate, Identity, ServerTlsConfig},
};
use tracing::{error, info, warn};

/// Runs the fleet, management and gateway listeners with application-owned extensions.
/// Shared by every controller executable: enrollment/gateway setup stays here,
/// while the caller supplies the concrete admin authentication/policy integration.
/// Authenticated admin mode without a provider is rejected before network setup.
pub async fn run(
    config: ControllerConfig,
    database: Database,
    extensions: management::Extensions,
) -> anyhow::Result<()> {
    // Before any TLS configuration is built: the fleet listener uses the
    // process-wide rustls provider.
    crate::install_rustls_provider();
    let audit = crate::audit::AuditLog::with_stream(database.clone(), config.audit.stream);
    // Fail before any network setup when the access mode has no provider.
    management::auth(&config.admin_listener.access, &extensions, audit.clone())?;
    // Out-of-range fleet limits fail here too, before any network setup.
    let limits = FleetLimits::from_config(&config.fleet_listener.limits)?
        .with_telemetry_rate_limit(config.telemetry.device_rate_limit);
    let metrics = Metrics::new(config.metrics_listener.as_ref())?;
    let tls = config.tls.files();
    let file_source = config
        .daemon_config
        .as_ref()
        .and_then(daemon_config::FileSource::new);
    let (daemon_config, daemon_config_source) = match &config.daemon_config {
        Some(_) if let Some(source) = &file_source => (
            DaemonConfigStore::with_set(Some(daemon_config::load_set(source)?)),
            DaemonConfigSource::File,
        ),
        Some(daemon) if let Some(database_config) = &daemon.database => (
            load_database_daemon_config(&database, database_config.seed_path.as_deref()).await?,
            DaemonConfigSource::Database,
        ),
        Some(_) => bail!("validated daemonConfig has no source"),
        None => (DaemonConfigStore::new(None), DaemonConfigSource::None),
    };
    if let Some(daemon) = &config.daemon_config {
        if let Some(source) = file_source {
            daemon_config::watch(source, daemon_config.clone())?;
        } else if daemon.database.is_some() {
            spawn_database_daemon_config_poller(database.clone(), daemon_config.clone());
        }
    }
    if metrics.telemetry.is_some() {
        metrics
            .fleet
            .spawn_refresh(database.clone(), daemon_config.clone());
    }
    let oidc = &config.oidc;
    if oidc.issuer.starts_with("http://") {
        tracing::warn!(issuer = %oidc.issuer, "allowing insecure OIDC issuer for development");
    }
    let oidc = OidcProvider::discover(
        oidc.issuer.clone(),
        oidc.client_id.clone(),
        oidc.redirect_uri.clone(),
        oidc.device_authorization,
    )
    .await
    .context("initialize OIDC enrollment")?;
    tracing::info!("OIDC enrollment enabled");
    let enrollment_tokens = config
        .enrollment_tokens
        .as_ref()
        .map(EnrollmentTokens::load)
        .transpose()
        .context("initialize enrollment tokens")?;
    if enrollment_tokens.is_some() {
        tracing::info!("token enrollment enabled");
    }
    let gateway_jwt_issuer = config
        .gateway_jwt
        .as_ref()
        .map(|gateway| {
            GatewayJwtIssuer::from_rsa_pem(
                &gateway.private_key,
                gateway.issuer.clone(),
                gateway.key_id.clone(),
                gateway.lifetime,
            )
        })
        .transpose()
        .context("initialize LLM gateway JWT issuer")?;
    if gateway_jwt_issuer.is_some() {
        tracing::info!("LLM gateway JWT issuance enabled");
    }
    let gateway_jwks = gateway_jwt_issuer.as_ref().map(GatewayJwtIssuer::jwks);
    let usage_token = config
        .usage
        .as_ref()
        .map(|usage| agentdesktop_usage::load_token(&usage.token_file))
        .transpose()
        .context("initialize usage collection")?;
    let usage_ingest = usage_token
        .as_deref()
        .map(|token| UsageIngest::service(database.usage(), token));
    if usage_ingest.is_some() {
        tracing::info!("usage collection enabled");
    }
    agentdesktop_usage::spawn_maintenance(database.usage());
    crate::telemetry_retention::spawn(database.clone(), config.telemetry.retention);
    let admin_state = State::new(
        database.clone(),
        daemon_config.clone(),
        daemon_config_source,
        Settings {
            fleet_listen: config.fleet_listener.listen.to_string(),
            admin_listen: config.admin_listener.listen.to_string(),
            oidc_enabled: true,
            tls_enabled: true,
            gateway_jwt_enabled: gateway_jwt_issuer.is_some(),
            usage_enabled: usage_ingest.is_some(),
        },
    )
    .with_audit(audit.clone());
    let ca_certificate =
        std::fs::read_to_string(&tls.client_ca_certificate).with_context(|| {
            format!(
                "read device CA certificate from {}",
                tls.client_ca_certificate.display()
            )
        })?;
    let ca_key = std::fs::read_to_string(&tls.client_ca_key)
        .with_context(|| format!("read device CA key from {}", tls.client_ca_key.display()))?;
    let device_certificate_issuer = DeviceCertificateIssuer::from_pem(ca_certificate, &ca_key)
        .context("initialize device certificate issuer")?;
    tracing::info!("device certificate issuance enabled");
    let service = FleetAgentService::new(
        Some(oidc),
        database,
        daemon_config,
        gateway_jwt_issuer,
        Some(device_certificate_issuer),
        &limits,
        &metrics.limits,
    )
    .with_audit(audit)
    .with_fleet_metrics(metrics.fleet.clone())
    .with_enrollment_tokens(enrollment_tokens)
    .with_usage_collection(usage_ingest.is_some());
    let admin_state = admin_state.with_device_streams(service.device_streams());

    let certificate = std::fs::read(&tls.certificate)
        .with_context(|| format!("read TLS certificate from {}", tls.certificate.display()))?;
    let key = std::fs::read(&tls.key)
        .with_context(|| format!("read TLS key from {}", tls.key.display()))?;
    let client_ca = std::fs::read(&tls.client_ca_certificate).with_context(|| {
        format!(
            "read fleet client CA certificate from {}",
            tls.client_ca_certificate.display()
        )
    })?;
    let tls_config = ServerTlsConfig::new()
        .identity(Identity::from_pem(certificate, key))
        .client_ca_root(Certificate::from_pem(client_ca))
        .client_auth_optional(true);
    let fleet_listen = config.fleet_listener.listen;
    let fleet_listener = limits.listener(fleet_listen, Some(tls_config), &metrics.limits)?;
    // Started only with gatewayJwt: the gateway listener serves its JWKS.
    let gateway_listener = gateway_jwks
        .map(|jwks| {
            let listener = &config.gateway_listener;
            let tls = listener.tls.then(|| HttpListenerTls {
                certificate: &tls.certificate,
                key: &tls.key,
            });
            let limits = HttpListenerLimits::new(
                listener.limits.max_connections,
                listener.limits.connections_per_address,
            );
            anyhow::Ok((
                HttpListener::bind("gateway", listener.listen, tls, limits, &metrics.limits)?,
                jwks,
            ))
        })
        .transpose()?;
    let metrics_listener = metrics.bind(config.metrics_listener.as_ref())?;

    tracing::info!(listen = %fleet_listen, "fleet controller listening");
    let fleet = async move {
        let mut routes = Routes::default();
        if let Some(usage_ingest) = usage_ingest {
            routes = routes.add_service(usage_ingest);
        }
        fleet_listener
            .serve(service, routes)
            .await
            .context("serve fleet gRPC API")
    };
    let admin = management::serve(
        admin_state,
        config.admin_listener,
        extensions,
        &metrics.limits,
    );
    let gateway = async move {
        match gateway_listener {
            Some((listener, jwks)) => listener.serve(gateway_jwt::routes(jwks)).await,
            None => std::future::pending().await,
        }
    };
    let metrics_listener = async move {
        match metrics_listener {
            Some((listener, telemetry)) => listener.serve(telemetry.router()).await,
            None => std::future::pending().await,
        }
    };
    tokio::try_join!(fleet, admin, gateway, metrics_listener)?;
    Ok(())
}

/// Seeds an empty revision table, then loads the latest revision.
///
/// A latest revision this build cannot validate (after a downgrade, or when a
/// validation rule gets stricter) does not stop the controller: the store
/// starts empty with `reload_error` set, connected devices keep their cached
/// configuration, and an operator can save a fixed revision from the UI.
async fn load_database_daemon_config(
    database: &Database,
    seed_path: Option<&Path>,
) -> anyhow::Result<DaemonConfigStore> {
    let latest = database.latest_daemon_config().await?;
    let latest = match (latest, seed_path) {
        (None, Some(path)) => {
            let seed = daemon_config::load(path, 1)?;
            let yaml =
                String::from_utf8(seed.yaml).context("daemon configuration seed is not UTF-8")?;
            let author = DaemonConfigAuthor {
                kind: "seed".to_owned(),
                issuer: String::new(),
                subject: "seed".to_owned(),
                client_id: None,
                display: Some("Initial seed".to_owned()),
            };
            let _ = database
                .insert_daemon_config_revision(0, &yaml, &[], &author, "")
                .await?;
            database.latest_daemon_config().await?
        }
        (Some(latest), Some(path)) => {
            let differs = std::fs::read(path)
                .map(|seed| seed != latest.yaml.as_bytes())
                .unwrap_or(true);
            if differs {
                warn!(
                    seed_path = %path.display(),
                    latest_revision = latest.summary.revision,
                    "ignoring daemon configuration seed that differs from the latest stored \
                     revision: the seed is only imported into an empty database; edit the \
                     configuration in the controller UI instead"
                );
            } else {
                info!(
                    seed_path = %path.display(),
                    latest_revision = latest.summary.revision,
                    "ignoring daemon configuration seed: the database already has revisions"
                );
            }
            Some(latest)
        }
        (latest, None) => latest,
    };

    let store = DaemonConfigStore::new(None);
    if let Some(revision) = latest {
        let number = revision.summary.revision;
        match daemon_config::from_database(revision) {
            Ok(set) => {
                store.publish_set(set);
            }
            Err(error) => {
                store.record_error(&error);
                error!(
                    revision = number,
                    error = %format!("{error:#}"),
                    "latest daemon configuration revision is invalid; not distributing \
                     configuration until a valid revision is saved"
                );
            }
        }
    }
    Ok(store)
}

/// Picks up revisions saved through other controller replicas that share the
/// database. Saves on this replica publish immediately.
pub(crate) fn spawn_database_daemon_config_poller(database: Database, store: DaemonConfigStore) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3));
        loop {
            interval.tick().await;
            let result = async {
                let Some(latest) = database.latest_daemon_config_revision().await? else {
                    return Ok::<_, anyhow::Error>(());
                };
                let current = match store.current() {
                    Some(config) => i64::try_from(config.revision)
                        .context("active daemon configuration revision is out of range")?,
                    None => 0,
                };
                if latest <= current {
                    store.clear_error();
                    return Ok(());
                }
                let revision = database
                    .daemon_config_revision(latest)
                    .await?
                    .context("latest daemon configuration revision is missing")?;
                if store.publish_set(daemon_config::from_database(revision)?) {
                    info!(
                        revision = latest,
                        "loaded daemon configuration revision from database"
                    );
                }
                Ok(())
            }
            .await;
            if let Err(error) = result
                && store.record_error(&error)
            {
                warn!(
                    error = %format!("{error:#}"),
                    "failed to poll daemon configuration revisions; retaining last good configuration"
                );
            }
        }
    });
}

/// The controller's metrics, recorded only when the metrics listener serves
/// them or an OTLP endpoint is set.
struct Metrics {
    telemetry: Option<Arc<Telemetry>>,
    /// The instruments for the listeners and the fleet service: no-ops without
    /// a metrics listener or an OTLP endpoint.
    limits: LimitMetrics,
    fleet: FleetMetrics,
}

impl Metrics {
    fn new(listener: Option<&ControllerMetricsListener>) -> anyhow::Result<Self> {
        let telemetry = Telemetry::from_env(listener.is_some())?.map(Arc::new);
        let limits = telemetry
            .as_ref()
            .map_or_else(LimitMetrics::disabled, |telemetry| telemetry.limits());
        let fleet = telemetry
            .as_ref()
            .map_or_else(FleetMetrics::disabled, |telemetry| telemetry.fleet());
        Ok(Self {
            telemetry,
            limits,
            fleet,
        })
    }

    /// Binds the metrics listener, which counts its own connections too.
    fn bind(
        &self,
        listener: Option<&ControllerMetricsListener>,
    ) -> anyhow::Result<Option<(HttpListener, Arc<Telemetry>)>> {
        listener
            .zip(self.telemetry.clone())
            .map(|(listener, telemetry)| {
                let limits = HttpListenerLimits::new(
                    listener.limits.max_connections,
                    listener.limits.connections_per_address,
                );
                anyhow::Ok((
                    HttpListener::bind("metrics", listener.listen, None, limits, &self.limits)?,
                    telemetry,
                ))
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    use crate::metrics::{FLEET_LISTENER, Limit, Outcome};
    use agentdesktop_core::config::{ControllerMetricsLimitsConfig, ControllerMetricsListener};

    #[tokio::test]
    async fn database_configuration_is_seeded_once_and_stays_empty_without_a_seed() {
        let directory = std::env::temp_dir().join(format!(
            "agentdesktop-config-seed-test-{}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).expect("create test directory");
        let database_path = directory.join("controller.db");
        let database = Database::connect(&format!("sqlite://{}?mode=rwc", database_path.display()))
            .await
            .expect("connect test database");

        assert!(
            load_database_daemon_config(&database, None)
                .await
                .expect("load empty database")
                .current()
                .is_none()
        );
        assert!(
            database
                .latest_daemon_config_revision()
                .await
                .expect("read empty revision table")
                .is_none()
        );

        let seed_path = directory.join("daemon.yaml");
        std::fs::write(&seed_path, "programs: {}\n").expect("write seed");
        let seeded = load_database_daemon_config(&database, Some(&seed_path))
            .await
            .expect("load seed")
            .current()
            .expect("seeded configuration");
        assert_eq!(seeded.revision, 1);

        std::fs::write(&seed_path, "invalid: [").expect("replace seed");
        let still_seeded = load_database_daemon_config(&database, Some(&seed_path))
            .await
            .expect("load existing configuration")
            .current()
            .expect("existing configuration");
        assert_eq!(still_seeded.sha256, seeded.sha256);
        assert_eq!(
            database
                .latest_daemon_config_revision()
                .await
                .expect("read seeded revision"),
            Some(1)
        );

        let author = DaemonConfigAuthor {
            kind: "local".to_owned(),
            issuer: String::new(),
            subject: "test".to_owned(),
            client_id: None,
            display: None,
        };
        database
            .insert_daemon_config_revision(1, "fieldFromANewerController: true\n", &[], &author, "")
            .await
            .expect("insert revision this build cannot validate")
            .expect("revision inserted");
        let degraded = load_database_daemon_config(&database, None)
            .await
            .expect("an invalid stored revision does not stop the controller");
        assert!(degraded.current().is_none());
        assert!(degraded.reload_error().is_some());

        // Another replica saves assignments: the poller serves the whole set,
        // and keeps it when a later revision has a selector it cannot load.
        spawn_database_daemon_config_poller(database.clone(), degraded.clone());
        let mut assignments = vec![crate::database::StoredAssignment {
            name: "pilot".to_owned(),
            selector: "device.bucket < 10".to_owned(),
            yaml: "programs: {}\n".to_owned(),
        }];
        let mut updates = degraded.subscribe();
        database
            .insert_daemon_config_revision(2, "programs: {}\n", &assignments, &author, "")
            .await
            .expect("insert assignments")
            .expect("revision inserted");
        tokio::time::timeout(Duration::from_secs(10), updates.changed())
            .await
            .expect("the poller loads the revision")
            .expect("store stays open");
        assignments[0].selector = "device.fieldFromANewerController".to_owned();
        database
            .insert_daemon_config_revision(3, "programs: {}\n", &assignments, &author, "")
            .await
            .expect("insert an unknown selector")
            .expect("revision inserted");
        tokio::time::timeout(Duration::from_secs(10), async {
            while degraded.reload_error().is_none() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("the poller reports the selector");
        let served = degraded.current_set().expect("last good set");
        assert_eq!(served.revision(), 3);
        assert_eq!(served.assignments()[0].name, "pilot");

        drop(database);
        std::fs::remove_dir_all(directory).expect("remove test directory");
    }

    #[test]
    fn without_a_metrics_listener_nothing_is_recorded_or_served() {
        let metrics = Metrics::new(None).unwrap();

        assert!(metrics.telemetry.is_none());
        assert!(metrics.bind(None).unwrap().is_none());
    }

    #[tokio::test]
    async fn the_metrics_listener_serves_what_the_limits_record() {
        let config = ControllerMetricsListener {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            limits: ControllerMetricsLimitsConfig::default(),
        };
        let metrics = Metrics::new(Some(&config)).unwrap();
        let (listener, telemetry) = metrics
            .bind(Some(&config))
            .unwrap()
            .expect("a metrics listener");
        let address = listener.local_address().unwrap();
        tokio::spawn(listener.serve(telemetry.router()));
        // Through the instruments `run` hands to the fleet listener and service.
        metrics
            .limits
            .listener(FLEET_LISTENER)
            .hit(Limit::RequestTimeout, Outcome::TimedOut);

        let body = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
            .get(format!("http://{address}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let sample = |name: &str, labels: &[&str]| -> &str {
            body.lines()
                .find(|line| {
                    line.starts_with(&format!("{name}{{"))
                        && labels.iter().all(|label| line.contains(label))
                })
                .unwrap_or_else(|| panic!("no {name} with {labels:?} in:\n{body}"))
        };

        assert!(
            sample(
                "agentdesktop_limit_hits_total",
                &[
                    "agentdesktop_listener=\"fleet\"",
                    "agentdesktop_limit_name=\"request_timeout\"",
                ],
            )
            .ends_with(" 1")
        );
        // The scrape's own connection, counted by the metrics listener.
        assert!(
            sample(
                "agentdesktop_connections",
                &["agentdesktop_listener=\"metrics\""]
            )
            .ends_with(" 1")
        );
    }
}
