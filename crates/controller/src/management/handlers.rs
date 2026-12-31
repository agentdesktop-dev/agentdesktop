use std::time::SystemTime;

use agentdesktop_proto::fleet::ConfigState;
use agentdesktop_usage::{UsageError, UsageQuery, UsageReport};
use anyhow::Context as _;
use axum::{
    Json,
    body::to_bytes,
    extract::{Path, Query, Request, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use tracing::info;

use super::{
    Settings, State as ManagementState,
    auth::{
        Context, Error, MutateError, MutationPermit,
        authorization::{self, AccessRequest, Verb},
    },
};
use crate::{
    assignments::DEFAULT_NAME,
    audit::Outcome,
    daemon_config::{DaemonConfigSet, build_set},
    database::{
        DaemonConfigAuthor, DaemonConfigRevision, DaemonConfigRevisionSummary, Database,
        DeviceDetail, DeviceSummary, StoredAssignment, audit::AuditRow,
    },
    usage,
};

#[derive(Serialize)]
pub(super) struct Overview {
    total_devices: usize,
    online_devices: usize,
    offline_devices: usize,
    config_failures: usize,
    active_revision: Option<u64>,
    recent_devices: Vec<DeviceSummary>,
}

pub(super) async fn api_not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "not_found" })),
    )
}

pub(super) async fn overview(
    State(state): State<ManagementState>,
    auth: Context,
) -> Result<Json<Overview>, HandlerError> {
    auth.require(AccessRequest {
        verb: Verb::List,
        resource_class: authorization::DEVICES,
        resource: None,
    })
    .await?;
    let devices = state.database.list_devices().await?;
    let now = unix_time_seconds();
    let online_devices = devices
        .iter()
        .filter(|device| {
            device
                .last_seen_at
                .is_some_and(|last_seen| now - last_seen <= 90)
        })
        .count();
    let config_failures = devices
        .iter()
        .filter(|device| {
            device.config_state.is_some_and(|state| {
                state == i64::from(ConfigState::Failed as i32)
                    || state == i64::from(ConfigState::Rejected as i32)
            })
        })
        .count();
    Ok(Json(Overview {
        total_devices: devices.len(),
        online_devices,
        offline_devices: devices.len() - online_devices,
        config_failures,
        active_revision: state.daemon_config.current().map(|config| config.revision),
        recent_devices: devices.into_iter().take(5).collect(),
    }))
}

pub(super) async fn devices(
    State(state): State<ManagementState>,
    auth: Context,
) -> Result<Json<Vec<DeviceSummary>>, HandlerError> {
    auth.require(AccessRequest {
        verb: Verb::List,
        resource_class: authorization::DEVICES,
        resource: None,
    })
    .await?;
    Ok(Json(state.database.list_devices().await?))
}

pub(super) async fn device(
    State(state): State<ManagementState>,
    auth: Context,
    Path(device_id): Path<String>,
) -> Result<Json<DeviceDetail>, HandlerError> {
    auth.require(AccessRequest {
        verb: Verb::Read,
        resource_class: authorization::DEVICES,
        resource: Some(&device_id),
    })
    .await?;
    state
        .database
        .get_device(&device_id)
        .await?
        .map(Json)
        .ok_or(HandlerError::NotFound)
}

pub(super) async fn delete_device(
    State(state): State<ManagementState>,
    auth: Context,
    Path(device_id): Path<String>,
) -> Result<StatusCode, HandlerError> {
    let access = AccessRequest {
        verb: Verb::Delete,
        resource_class: authorization::DEVICES,
        resource: Some(&device_id),
    };
    let deleted = auth
        .mutate(access, {
            let device_id = device_id.clone();
            move |mut transaction| async move {
                let deleted = Database::delete_device(&mut transaction, &device_id).await?;
                let outcome = if deleted {
                    Outcome::Succeeded
                } else {
                    Outcome::NotFound
                };
                Ok((transaction, deleted, outcome))
            }
        })
        .await?;
    if !deleted {
        return Err(HandlerError::NotFound);
    }
    // The device can no longer authenticate, but a stream it opened before
    // would otherwise keep receiving configuration.
    if let Some(device_streams) = &state.device_streams {
        device_streams.remove(&device_id);
    }
    info!(%device_id, "deleted device from controller");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub(super) struct SettingsResponse {
    #[serde(flatten)]
    settings: Settings,
    version: &'static str,
}

pub(super) async fn settings(
    State(state): State<ManagementState>,
    auth: Context,
) -> Result<Json<SettingsResponse>, HandlerError> {
    auth.require(AccessRequest {
        verb: Verb::Read,
        resource_class: authorization::SETTINGS,
        resource: None,
    })
    .await?;
    Ok(Json(SettingsResponse {
        settings: state.settings,
        version: agentdesktop_core::VERSION,
    }))
}

pub(super) async fn usage_report(
    State(state): State<ManagementState>,
    auth: Context,
    Query(query): Query<UsageQuery>,
) -> Result<Json<UsageReport>, HandlerError> {
    auth.require(AccessRequest {
        verb: Verb::Read,
        resource_class: authorization::USAGE,
        resource: None,
    })
    .await?;
    let labels = usage::labels(&state.database).await?;
    Ok(Json(
        agentdesktop_usage::report(
            &state.database.usage(),
            &query,
            state.settings.usage_enabled,
            &labels,
        )
        .await?,
    ))
}

#[derive(Serialize)]
pub(super) struct ActiveDaemonConfig {
    controller_version: &'static str,
    /// The default configuration, for devices no assignment matches.
    config: Option<serde_json::Value>,
    yaml: Option<String>,
    /// The named configurations, in the order their selectors are tried.
    assignments: Vec<StoredAssignment>,
    revision: Option<u64>,
    sha256: Option<String>,
    source: Option<&'static str>,
    writable: bool,
    created_at: Option<i64>,
    author: Option<DaemonConfigAuthor>,
    message: Option<String>,
    /// Revision this controller replica is distributing to its devices. In
    /// database mode it can lag `revision` (the latest saved) when this
    /// replica could not load it; `reload_error` then says why.
    served_revision: Option<u64>,
    reload_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    changed: Option<bool>,
}

pub(super) async fn daemon_config(
    State(state): State<ManagementState>,
    auth: Context,
) -> Result<Json<ActiveDaemonConfig>, HandlerError> {
    auth.require(AccessRequest {
        verb: Verb::Read,
        resource_class: authorization::DAEMON_CONFIG,
        resource: None,
    })
    .await?;
    Ok(Json(active_daemon_config(&state).await?))
}

const MAX_DAEMON_CONFIG_BYTES: usize = 256 * 1024;
/// The most a revision may hold: its configurations and selectors together.
const MAX_DAEMON_CONFIG_SET_BYTES: usize = 1024 * 1024;
const MAX_DAEMON_CONFIG_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_DAEMON_CONFIG_MESSAGE_BYTES: usize = 1024;
/// The most a revision may take encoded as JSON, also when it is saved one
/// configuration at a time: the whole set has to fit in one request body to
/// stay editable, with room for the other fields and an escaped message.
const MAX_DAEMON_CONFIG_SET_JSON_BYTES: usize = MAX_DAEMON_CONFIG_BODY_BYTES - 16 * 1024;
const DEFAULT_REVISION_PAGE_SIZE: u32 = 50;
const MAX_REVISION_PAGE_SIZE: u32 = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateDaemonConfigRequest {
    base_revision: i64,
    yaml: String,
    /// Left out, the assignments of `base_revision` are kept, so a client
    /// that does not know them cannot remove them. `null` is refused: it
    /// could mean either to keep or to remove them.
    #[serde(default, deserialize_with = "not_null")]
    assignments: Option<Vec<StoredAssignment>>,
    #[serde(default)]
    message: Option<String>,
}

/// Reads an optional field that may be left out but not be `null`.
fn not_null<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateNamedDaemonConfigRequest {
    base_revision: i64,
    yaml: String,
    #[serde(default)]
    message: Option<String>,
}

/// A revision to save, complete and not yet validated.
struct NewRevision {
    base_revision: i64,
    yaml: String,
    assignments: Vec<StoredAssignment>,
    message: String,
}

/// Saves the default configuration and the assignments as one revision. It
/// can change any configuration, so it is checked as an operation on all of
/// them; [`update_named_daemon_config`] is checked for the one it names.
pub(super) async fn update_daemon_config(
    State(state): State<ManagementState>,
    auth: Context,
    request: Request,
) -> Result<Json<ActiveDaemonConfig>, HandlerError> {
    let permit = auth
        .authorize_mutation(AccessRequest {
            verb: Verb::Update,
            resource_class: authorization::DAEMON_CONFIG,
            resource: None,
        })
        .await?;
    let request: UpdateDaemonConfigRequest = read_update(&state, request).await?;
    let assignments = match request.assignments {
        Some(assignments) => assignments,
        None => base_revision(&state, request.base_revision)
            .await?
            .map_or_else(Vec::new, |base| base.assignments),
    };
    let revision = NewRevision {
        base_revision: request.base_revision,
        yaml: request.yaml,
        assignments,
        message: request.message.unwrap_or_default(),
    };
    let (revision, changed) = save_daemon_config(&state, &auth, permit, revision).await?;
    Ok(Json(active_database_daemon_config(
        &state,
        revision,
        Some(changed),
    )))
}

/// Replaces the document of one configuration, `default` or an assignment's,
/// and saves the result as a new revision. Names, selectors and their order
/// are changed with [`update_daemon_config`]. Returns only that configuration:
/// the caller may not be allowed to read the others.
pub(super) async fn update_named_daemon_config(
    State(state): State<ManagementState>,
    auth: Context,
    Path(name): Path<String>,
    request: Request,
) -> Result<Json<NamedDaemonConfig>, HandlerError> {
    let permit = auth
        .authorize_mutation(AccessRequest {
            verb: Verb::Update,
            resource_class: authorization::DAEMON_CONFIG,
            resource: Some(&name),
        })
        .await?;
    let request: UpdateNamedDaemonConfigRequest = read_update(&state, request).await?;
    let base = base_revision(&state, request.base_revision).await?;
    let (mut yaml, mut assignments) = base
        .map(|base| (base.yaml, base.assignments))
        .unwrap_or_default();
    if name == DEFAULT_NAME {
        yaml = request.yaml;
    } else {
        assignments
            .iter_mut()
            .find(|assignment| assignment.name == name)
            .ok_or(HandlerError::ConfigNotFound)?
            .yaml = request.yaml;
    }
    let revision = NewRevision {
        base_revision: request.base_revision,
        yaml,
        assignments,
        message: request.message.unwrap_or_default(),
    };
    let (saved, changed) = save_daemon_config(&state, &auth, permit, revision).await?;
    let revision = u64::try_from(saved.summary.revision)
        .context("daemon configuration revision is out of range")?;
    NamedDaemonConfig::select(name, revision, saved.yaml, saved.assignments, Some(changed))
        .map(Json)
}

/// Reads the body of an update, once the caller is allowed to make it.
async fn read_update<T: serde::de::DeserializeOwned>(
    state: &ManagementState,
    request: Request,
) -> Result<T, HandlerError> {
    if state.daemon_config_source != super::DaemonConfigSource::Database {
        return Err(HandlerError::ReadOnlySource);
    }
    let body = to_bytes(request.into_body(), MAX_DAEMON_CONFIG_BODY_BYTES)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "failed to read daemon configuration request body");
            HandlerError::TooLarge
        })?;
    serde_json::from_slice(&body).map_err(|_| HandlerError::BadRequest("invalid_request"))
}

/// The revision an edit started from. Revisions never change, so what it
/// holds stays right until the save, which fails unless it is still the
/// latest. `None` for the first save, or for a revision that does not exist.
async fn base_revision(
    state: &ManagementState,
    revision: i64,
) -> Result<Option<DaemonConfigRevision>, HandlerError> {
    Ok(state.database.daemon_config_revision(revision).await?)
}

async fn save_daemon_config(
    state: &ManagementState,
    auth: &Context,
    permit: MutationPermit<'_>,
    revision: NewRevision,
) -> Result<(DaemonConfigRevision, bool), HandlerError> {
    if revision.base_revision < 0 || revision.message.len() > MAX_DAEMON_CONFIG_MESSAGE_BYTES {
        return Err(HandlerError::BadRequest("invalid_request"));
    }
    let documents = || {
        std::iter::once(&revision.yaml).chain(revision.assignments.iter().map(|named| &named.yaml))
    };
    let selectors: usize = revision
        .assignments
        .iter()
        .map(|assignment| assignment.selector.len())
        .sum();
    if documents().any(|yaml| yaml.len() > MAX_DAEMON_CONFIG_BYTES)
        || documents().map(String::len).sum::<usize>() + selectors > MAX_DAEMON_CONFIG_SET_BYTES
    {
        return Err(HandlerError::TooLarge);
    }
    let encoded = serde_json::to_vec(&(&revision.yaml, &revision.assignments))?;
    if encoded.len() > MAX_DAEMON_CONFIG_SET_JSON_BYTES {
        return Err(HandlerError::TooLarge);
    }
    // Every configuration and selector, also the ones this save keeps: the
    // controller only serves a set it can load as a whole.
    build_set(0, revision.yaml.clone(), revision.assignments.clone())
        .map_err(|error| HandlerError::InvalidDaemonConfig(format!("{error:#}")))?;

    let author = principal_as_config_author(auth.principal());
    let (revision, changed) = permit
        .mutate(move |mut transaction| async move {
            let result = insert_daemon_config(revision, &author, &mut transaction).await;
            let outcome = if result.is_ok() {
                Outcome::Succeeded
            } else {
                Outcome::Failed
            };
            Ok((transaction, result, outcome))
        })
        .await??;
    if changed {
        state
            .daemon_config
            .publish_set(crate::daemon_config::from_database(revision.clone())?);
        info!(
            new_revision = revision.summary.revision,
            sha256 = %revision.summary.sha256,
            assignments = revision.assignments.len(),
            "daemon configuration saved"
        );
    }
    Ok((revision, changed))
}

async fn insert_daemon_config(
    revision: NewRevision,
    author: &DaemonConfigAuthor,
    transaction: &mut sqlx::AnyConnection,
) -> Result<(DaemonConfigRevision, bool), HandlerError> {
    let inserted = Database::insert_daemon_config_revision_in(
        transaction,
        revision.base_revision,
        &revision.yaml,
        &revision.assignments,
        author,
        &revision.message,
        true,
    )
    .await?;
    if let Some(inserted) = inserted {
        return Ok((inserted, true));
    }
    let latest = Database::latest_daemon_config_in(transaction).await?;
    let latest_revision = latest.as_ref().map_or(0, |row| row.summary.revision);
    if revision.base_revision == latest_revision
        && let Some(latest) = latest
        && latest.yaml == revision.yaml
        && latest.assignments == revision.assignments
    {
        return Ok((latest, false));
    }
    Err(HandlerError::RevisionConflict {
        revision: latest_revision,
    })
}

#[derive(Serialize)]
pub(super) struct NamedDaemonConfig {
    name: String,
    /// The selector that assigns it; `None` for the default configuration.
    #[serde(rename = "match")]
    selector: Option<String>,
    yaml: String,
    /// The revision to base an update on.
    revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    changed: Option<bool>,
}

impl NamedDaemonConfig {
    /// The configuration called `name` of a revision.
    fn select(
        name: String,
        revision: u64,
        default: String,
        assignments: Vec<StoredAssignment>,
        changed: Option<bool>,
    ) -> Result<Self, HandlerError> {
        let (selector, yaml) = if name == DEFAULT_NAME {
            (None, default)
        } else {
            assignments
                .into_iter()
                .find(|assignment| assignment.name == name)
                .map(|assignment| (Some(assignment.selector), assignment.yaml))
                .ok_or(HandlerError::ConfigNotFound)?
        };
        Ok(Self {
            name,
            selector,
            yaml,
            revision,
            changed,
        })
    }
}

pub(super) async fn named_daemon_config(
    State(state): State<ManagementState>,
    auth: Context,
    Path(name): Path<String>,
) -> Result<Json<NamedDaemonConfig>, HandlerError> {
    auth.require(AccessRequest {
        verb: Verb::Read,
        resource_class: authorization::DAEMON_CONFIG,
        resource: Some(&name),
    })
    .await?;
    let active = active_daemon_config(&state).await?;
    let (Some(revision), Some(default)) = (active.revision, active.yaml) else {
        return Err(HandlerError::ConfigNotFound);
    };
    NamedDaemonConfig::select(name, revision, default, active.assignments, None).map(Json)
}

/// The assignments a file-mode controller serves, as stored ones are returned.
fn served_assignments(set: &DaemonConfigSet) -> anyhow::Result<Vec<StoredAssignment>> {
    set.assignments()
        .iter()
        .map(|assignment| {
            Ok(StoredAssignment {
                name: assignment.name.clone(),
                selector: assignment.selector.source().to_owned(),
                yaml: String::from_utf8(assignment.config.yaml.clone())
                    .context("daemon config is not UTF-8")?,
            })
        })
        .collect()
}

#[derive(Deserialize)]
pub(super) struct RevisionListQuery {
    before: Option<u64>,
    limit: Option<u32>,
}

#[derive(Serialize)]
pub(super) struct DaemonConfigRevisionList {
    revisions: Vec<DaemonConfigRevisionSummary>,
}

pub(super) async fn daemon_config_revisions(
    State(state): State<ManagementState>,
    auth: Context,
    Query(query): Query<RevisionListQuery>,
) -> Result<Json<DaemonConfigRevisionList>, HandlerError> {
    auth.require(AccessRequest {
        verb: Verb::List,
        resource_class: authorization::DAEMON_CONFIG,
        resource: None,
    })
    .await?;
    if state.daemon_config_source != super::DaemonConfigSource::Database {
        return Err(HandlerError::HistoryUnavailable);
    }
    let before = query
        .before
        .map(i64::try_from)
        .transpose()
        .map_err(|_| HandlerError::BadRequest("invalid_request"))?;
    let limit = i64::from(
        query
            .limit
            .unwrap_or(DEFAULT_REVISION_PAGE_SIZE)
            .clamp(1, MAX_REVISION_PAGE_SIZE),
    );
    Ok(Json(DaemonConfigRevisionList {
        revisions: state
            .database
            .list_daemon_config_revisions(before, limit)
            .await?,
    }))
}

pub(super) async fn daemon_config_revision(
    State(state): State<ManagementState>,
    auth: Context,
    Path(revision): Path<u64>,
) -> Result<Json<DaemonConfigRevision>, HandlerError> {
    let revision_i64 =
        i64::try_from(revision).map_err(|_| HandlerError::BadRequest("invalid_request"))?;
    auth.require(AccessRequest {
        verb: Verb::Read,
        resource_class: authorization::DAEMON_CONFIG,
        resource: None,
    })
    .await?;
    if state.daemon_config_source != super::DaemonConfigSource::Database {
        return Err(HandlerError::HistoryUnavailable);
    }
    state
        .database
        .daemon_config_revision(revision_i64)
        .await?
        .map(Json)
        .ok_or(HandlerError::RevisionNotFound)
}

async fn active_daemon_config(state: &ManagementState) -> Result<ActiveDaemonConfig, HandlerError> {
    match state.daemon_config_source {
        super::DaemonConfigSource::Database => match state.database.latest_daemon_config().await? {
            Some(revision) => Ok(active_database_daemon_config(state, revision, None)),
            None => Ok(ActiveDaemonConfig {
                controller_version: agentdesktop_core::VERSION,
                config: None,
                yaml: None,
                assignments: Vec::new(),
                revision: None,
                sha256: None,
                source: Some("database"),
                writable: true,
                created_at: None,
                author: None,
                message: None,
                served_revision: None,
                reload_error: state.daemon_config.reload_error(),
                changed: None,
            }),
        },
        super::DaemonConfigSource::File => {
            let set = state.daemon_config.current_set();
            match set {
                Some(set) => {
                    let assignments = served_assignments(&set)?;
                    let active = set.default_config().clone();
                    let yaml =
                        String::from_utf8(active.yaml).context("daemon config is not UTF-8")?;
                    let config = agentdesktop_core::config::parse_daemon(&yaml)?;
                    Ok(ActiveDaemonConfig {
                        controller_version: agentdesktop_core::VERSION,
                        config: Some(serde_json::to_value(config)?),
                        yaml: Some(yaml),
                        assignments,
                        revision: Some(active.revision),
                        sha256: Some(hex(&active.sha256)),
                        source: Some("file"),
                        writable: false,
                        created_at: None,
                        author: None,
                        message: None,
                        served_revision: Some(active.revision),
                        reload_error: state.daemon_config.reload_error(),
                        changed: None,
                    })
                }
                None => Ok(ActiveDaemonConfig {
                    controller_version: agentdesktop_core::VERSION,
                    config: None,
                    yaml: None,
                    assignments: Vec::new(),
                    revision: None,
                    sha256: None,
                    source: Some("file"),
                    writable: false,
                    created_at: None,
                    author: None,
                    message: None,
                    served_revision: None,
                    reload_error: state.daemon_config.reload_error(),
                    changed: None,
                }),
            }
        }
        super::DaemonConfigSource::None => Ok(ActiveDaemonConfig {
            controller_version: agentdesktop_core::VERSION,
            config: None,
            yaml: None,
            assignments: Vec::new(),
            revision: None,
            sha256: None,
            source: None,
            writable: false,
            created_at: None,
            author: None,
            message: None,
            served_revision: None,
            reload_error: None,
            changed: None,
        }),
    }
}

/// Describes the latest saved revision alongside what this replica serves.
///
/// A latest revision this build cannot parse is still returned (with `config`
/// unset) so the editor can load and fix it.
fn active_database_daemon_config(
    state: &ManagementState,
    revision: DaemonConfigRevision,
    changed: Option<bool>,
) -> ActiveDaemonConfig {
    let config = agentdesktop_core::config::parse_daemon(&revision.yaml)
        .ok()
        .and_then(|config| serde_json::to_value(config).ok());
    ActiveDaemonConfig {
        controller_version: agentdesktop_core::VERSION,
        config,
        yaml: Some(revision.yaml),
        assignments: revision.assignments,
        revision: u64::try_from(revision.summary.revision).ok(),
        sha256: Some(revision.summary.sha256),
        source: Some("database"),
        writable: true,
        created_at: Some(revision.summary.created_at),
        author: Some(revision.summary.author),
        message: Some(revision.summary.message),
        served_revision: state.daemon_config.current().map(|config| config.revision),
        reload_error: state.daemon_config.reload_error(),
        changed,
    }
}

fn principal_as_config_author(
    principal: &super::auth::authentication::Principal,
) -> DaemonConfigAuthor {
    use super::auth::authentication::PrincipalKind;

    let (kind, client_id) = match &principal.kind {
        PrincipalKind::Local => ("local", None),
        PrincipalKind::Human => ("human", None),
        PrincipalKind::Service { client_id } => ("service", Some(client_id.clone())),
    };
    let display = ["email", "preferred_username", "name"]
        .into_iter()
        .find_map(|claim| {
            principal
                .claims
                .get(claim)?
                .as_str()
                .filter(|value| !value.is_empty())
        })
        .map(str::to_owned);
    DaemonConfigAuthor {
        kind: kind.to_owned(),
        issuer: principal.issuer.clone(),
        subject: principal.subject.clone(),
        client_id,
        display,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

const AUDIT_PAGE_DEFAULT: i64 = 100;
const AUDIT_PAGE_MAX: i64 = 200;

#[derive(Deserialize)]
pub(super) struct AuditQuery {
    /// Return events with a smaller `seq` than this, for paging back in time.
    before: Option<i64>,
    limit: Option<i64>,
}

#[derive(Serialize)]
pub(super) struct AuditPage {
    events: Vec<AuditRow>,
    /// Pass as `before` to fetch the next older page; `null` on the last page.
    next_before: Option<i64>,
}

pub(super) async fn audit_events(
    State(state): State<ManagementState>,
    auth: Context,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditPage>, HandlerError> {
    auth.require(AccessRequest {
        verb: Verb::Read,
        resource_class: authorization::AUDIT,
        resource: None,
    })
    .await?;
    let limit = query
        .limit
        .unwrap_or(AUDIT_PAGE_DEFAULT)
        .clamp(1, AUDIT_PAGE_MAX);
    // One extra row says whether an older page exists; `seq` may have gaps.
    let mut rows = state
        .database
        .list_audit_events(query.before, limit + 1)
        .await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let next_before = rows.last().filter(|_| more).map(|row| row.seq);
    Ok(Json(AuditPage {
        events: rows,
        next_before,
    }))
}

fn unix_time_seconds() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .try_into()
        .unwrap_or(i64::MAX)
}

pub(super) enum HandlerError {
    Auth(Error),
    Internal(anyhow::Error),
    NotFound,
    BadRequest(&'static str),
    ReadOnlySource,
    HistoryUnavailable,
    RevisionNotFound,
    ConfigNotFound,
    RevisionConflict { revision: i64 },
    TooLarge,
    InvalidDaemonConfig(String),
}

impl From<Error> for HandlerError {
    fn from(error: Error) -> Self {
        Self::Auth(error)
    }
}
impl From<anyhow::Error> for HandlerError {
    fn from(error: anyhow::Error) -> Self {
        Self::Internal(error)
    }
}
impl From<serde_json::Error> for HandlerError {
    fn from(error: serde_json::Error) -> Self {
        Self::Internal(error.into())
    }
}

impl From<MutateError> for HandlerError {
    fn from(error: MutateError) -> Self {
        match error {
            MutateError::Refused(error) => Self::Auth(error),
            MutateError::Failed(error) => Self::Internal(error),
        }
    }
}

impl From<UsageError> for HandlerError {
    fn from(error: UsageError) -> Self {
        match error {
            UsageError::InvalidQuery(message) => Self::BadRequest(message),
            UsageError::Storage(error) => Self::Internal(error),
        }
    }
}

impl IntoResponse for HandlerError {
    fn into_response(self) -> Response {
        match self {
            Self::Auth(error) => error.into_response(),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "device not found" })),
            )
                .into_response(),
            Self::BadRequest(message) => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": message })),
            )
                .into_response(),
            Self::ReadOnlySource => {
                let mut response = (
                    StatusCode::METHOD_NOT_ALLOWED,
                    Json(serde_json::json!({ "error": "read_only_source" })),
                )
                    .into_response();
                response
                    .headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("GET"));
                response
            }
            Self::HistoryUnavailable => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "history_unavailable" })),
            )
                .into_response(),
            Self::RevisionNotFound => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "revision_not_found" })),
            )
                .into_response(),
            Self::ConfigNotFound => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "config_not_found" })),
            )
                .into_response(),
            Self::RevisionConflict { revision } => (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": "revision_conflict",
                    "revision": revision
                })),
            )
                .into_response(),
            Self::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({ "error": "too_large" })),
            )
                .into_response(),
            Self::InvalidDaemonConfig(detail) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": "invalid_daemon_config",
                    "detail": detail
                })),
            )
                .into_response(),
            Self::Internal(error) => {
                tracing::error!(%error, "admin API operation failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": "controller state error" })),
                )
                    .into_response()
            }
        }
    }
}
