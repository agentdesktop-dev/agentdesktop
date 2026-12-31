use anyhow::Context;
use sqlx::{
    AnyPool,
    any::AnyPoolOptions,
    migrate::{Migration, Migrator},
};
use std::{collections::BTreeMap, path::PathBuf};

use agentdesktop_core::model::{LocalModel, McpServer, ModelRuntime, Skill};
use agentdesktop_proto::fleet::{
    ConfigStatus, Discovery, Hello, Inventory, ModelRuntime as ProtoModelRuntime, ProgramState,
    ScanState, TelemetryEvent, telemetry_event,
};
use agentdesktop_usage::UsageStore;

use crate::{
    enrollment_token::EnrollmentToken,
    oidc::{CompletedEnrollment, EnrolledUser, EnrollmentCredential},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod audit;

#[derive(Clone)]
pub struct Database {
    pool: AnyPool,
}

pub struct DevicePrincipal {
    pub user: Option<EnrolledUser>,
    pub enrollment_token: Option<EnrollmentToken>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DaemonConfigAuthor {
    pub kind: String,
    pub issuer: String,
    pub subject: String,
    pub client_id: Option<String>,
    pub display: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DaemonConfigRevisionSummary {
    pub revision: i64,
    pub sha256: String,
    pub created_at: i64,
    pub author: DaemonConfigAuthor,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DaemonConfigRevision {
    #[serde(flatten)]
    pub summary: DaemonConfigRevisionSummary,
    /// The default configuration, for devices no assignment matches.
    pub yaml: String,
    /// The named configurations, in the order their selectors are tried.
    pub assignments: Vec<StoredAssignment>,
}

/// A named configuration of a revision and the CEL selector that assigns it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAssignment {
    pub name: String,
    #[serde(rename = "match")]
    pub selector: String,
    pub yaml: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DeviceSummary {
    pub id: String,
    pub hostname: String,
    pub os: String,
    pub architecture: String,
    pub agent_version: String,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    pub enrolled_by_issuer: String,
    pub enrolled_by_subject: String,
    /// Readable name of the user who enrolled the device (their email, else
    /// their preferred username, else their name), when the identity provider
    /// supplied one. Only this derived value is returned, never the raw claims.
    /// On a device enrolled with an enrollment token, the `enrolled_by_*`
    /// fields name the user signed in on it, if any.
    pub enrolled_by_name: Option<String>,
    /// Issuer of the enrollment token the device enrolled with, if any.
    pub enrollment_token_issuer: Option<String>,
    /// ID (`jti`) of the enrollment token the device enrolled with, if any.
    pub enrollment_token_id: Option<String>,
    /// Every claim of the enrollment token the device enrolled with, as
    /// verified at enrollment. `None` for a device enrolled without a token,
    /// or before the controller kept the claims.
    pub enrollment_token_claims: Option<serde_json::Map<String, serde_json::Value>>,
    /// Labels the device reported in its last hello (`controller.labels` in
    /// its local configuration file). As trustworthy as that file.
    pub labels: BTreeMap<String, String>,
    /// Name of the daemon configuration last sent to the device: the
    /// assignment it matched, or `default`. `None` until one is sent.
    pub daemon_config_name: Option<String>,
    pub config_revision: Option<i64>,
    pub config_state: Option<i64>,
    pub config_error: Option<String>,
    pub config_updated_at: Option<i64>,
    pub discovery_count: i64,
    pub installed_tools: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    id: String,
    hostname: String,
    os: String,
    architecture: String,
    agent_version: String,
    created_at: i64,
    last_seen_at: Option<i64>,
    enrolled_by_issuer: String,
    enrolled_by_subject: String,
    idp_claims_json: Option<String>,
    enrollment_token_issuer: Option<String>,
    enrollment_token_id: Option<String>,
    enrollment_token_claims_json: Option<String>,
    labels_json: Option<String>,
    daemon_config_name: Option<String>,
    config_revision: Option<i64>,
    config_state: Option<i64>,
    config_error: Option<String>,
    config_updated_at: Option<i64>,
    discovery_count: i64,
}

#[derive(sqlx::FromRow)]
struct DaemonConfigRevisionRow {
    revision: i64,
    yaml: String,
    assignments_json: String,
    sha256: String,
    created_at: i64,
    author_kind: String,
    author_issuer: String,
    author_subject: String,
    author_client_id: Option<String>,
    author_display: Option<String>,
    message: String,
}

impl TryFrom<DaemonConfigRevisionRow> for DaemonConfigRevision {
    type Error = anyhow::Error;

    fn try_from(row: DaemonConfigRevisionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            assignments: serde_json::from_str(&row.assignments_json)
                .context("decode daemon configuration assignments")?,
            summary: DaemonConfigRevisionSummary {
                revision: row.revision,
                sha256: row.sha256,
                created_at: row.created_at,
                author: DaemonConfigAuthor {
                    kind: row.author_kind,
                    issuer: row.author_issuer,
                    subject: row.author_subject,
                    client_id: row.author_client_id,
                    display: row.author_display,
                },
                message: row.message,
            },
            yaml: row.yaml,
        })
    }
}

#[derive(sqlx::FromRow)]
struct DaemonConfigRevisionSummaryRow {
    revision: i64,
    sha256: String,
    created_at: i64,
    author_kind: String,
    author_issuer: String,
    author_subject: String,
    author_client_id: Option<String>,
    author_display: Option<String>,
    message: String,
}

impl From<DaemonConfigRevisionSummaryRow> for DaemonConfigRevisionSummary {
    fn from(row: DaemonConfigRevisionSummaryRow) -> Self {
        Self {
            revision: row.revision,
            sha256: row.sha256,
            created_at: row.created_at,
            author: DaemonConfigAuthor {
                kind: row.author_kind,
                issuer: row.author_issuer,
                subject: row.author_subject,
                client_id: row.author_client_id,
                display: row.author_display,
            },
            message: row.message,
        }
    }
}

impl From<DeviceRow> for DeviceSummary {
    fn from(row: DeviceRow) -> Self {
        Self {
            id: row.id,
            hostname: row.hostname,
            os: row.os,
            architecture: row.architecture,
            agent_version: row.agent_version,
            created_at: row.created_at,
            last_seen_at: row.last_seen_at,
            enrolled_by_issuer: row.enrolled_by_issuer,
            enrolled_by_subject: row.enrolled_by_subject,
            enrolled_by_name: row.idp_claims_json.as_deref().and_then(readable_name),
            enrollment_token_issuer: row.enrollment_token_issuer,
            enrollment_token_id: row.enrollment_token_id,
            enrollment_token_claims: row
                .enrollment_token_claims_json
                .as_deref()
                .and_then(|claims| serde_json::from_str(claims).ok()),
            labels: row
                .labels_json
                .as_deref()
                .and_then(|labels| serde_json::from_str(labels).ok())
                .unwrap_or_default(),
            daemon_config_name: row.daemon_config_name,
            config_revision: row.config_revision,
            config_state: row.config_state,
            config_error: row.config_error,
            config_updated_at: row.config_updated_at,
            discovery_count: row.discovery_count,
            installed_tools: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DeviceDiscovery {
    pub kind: String,
    pub version: String,
    pub path: String,
    pub mcp_servers: Vec<McpServer>,
    pub skills: Vec<Skill>,
}

/// How the latest discovery of one program went on a device, as of the
/// device's last inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct ProgramScanRecord {
    /// The program's id, which is the `kind` of its discoveries and model
    /// runtimes.
    pub program: String,
    /// `found`, `not_found` or `stale`.
    pub state: String,
    /// When the program's part of the inventory was last known to be
    /// current, in seconds since the Unix epoch. For a stale program, when
    /// its discovery last finished on the device (or, when the agent has
    /// not finished one since it started, when the controller last received
    /// a finished one); for any other program, when the controller received
    /// the inventory that reported it. `None` if never known.
    pub last_scanned_at: Option<i64>,
    /// For a stale program, why its latest discovery did not finish, as the
    /// agent reported it; empty otherwise.
    pub reason: String,
}

pub(crate) const DISCOVERY_STALE: &str = "stale";

#[derive(sqlx::FromRow)]
struct DeviceDiscoveryRow {
    kind: String,
    version: String,
    path: String,
    mcp_servers_json: String,
    skills_json: String,
}

impl TryFrom<DeviceDiscoveryRow> for DeviceDiscovery {
    type Error = anyhow::Error;

    fn try_from(row: DeviceDiscoveryRow) -> Result<Self, Self::Error> {
        Ok(Self {
            kind: row.kind,
            version: row.version,
            path: row.path,
            mcp_servers: serde_json::from_str(&row.mcp_servers_json)
                .context("decode discovered MCP servers")?,
            skills: serde_json::from_str(&row.skills_json).context("decode discovered skills")?,
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DeviceDetail {
    #[serde(flatten)]
    pub device: DeviceSummary,
    pub discoveries: Vec<DeviceDiscovery>,
    pub model_runtimes: Vec<ModelRuntime>,
    /// Programs whose part of `discoveries` and `model_runtimes` is from an
    /// earlier scan, because their latest discovery did not finish.
    /// How the latest discovery of each program the device's agent scans
    /// went; empty for an agent that does not report it. A program with
    /// entries above that is not listed here is not scanned by the agent.
    pub discovery_programs: Vec<ProgramScanRecord>,
    pub recent_events: Vec<TelemetryEventRecord>,
    /// Per-program configuration status, in the order the agent reported it.
    pub programs: Vec<ProgramStatusRecord>,
    /// `None` when this device has no configuration status at all; `Some(_)`
    /// once one has been reported, reflecting the reporting agent's
    /// `ConfigStatus.programs_reported`.
    pub programs_reported: Option<bool>,
}

/// Largest tool input stored with a `tool.use` event. A larger input is left
/// out and the event marked with `toolInputOmitted`.
pub(crate) const MAX_STORED_TOOL_INPUT_BYTES: usize = 64 * 1024;

/// Bounds on what an agent reports per program, as for telemetry fields.
pub(crate) fn validate_program_status(status: &ConfigStatus) -> anyhow::Result<()> {
    anyhow::ensure!(
        status.programs.len() <= 32,
        "too many programs in configuration status"
    );
    let mut seen = std::collections::BTreeSet::new();
    for program in &status.programs {
        anyhow::ensure!(
            !program.program.is_empty()
                && program.program.len() <= 64
                && program
                    .program
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
            "invalid program in configuration status"
        );
        anyhow::ensure!(
            seen.insert(program.program.as_str()),
            "duplicate program in configuration status"
        );
        anyhow::ensure!(
            program.detail.len() <= 2048,
            "program detail too long in configuration status"
        );
    }
    Ok(())
}

/// Bounds on the per-program discovery an agent reports with its inventory,
/// as for program status.
pub(crate) fn validate_program_scans(inventory: &Inventory) -> anyhow::Result<()> {
    anyhow::ensure!(
        inventory.programs.len() <= 32,
        "too many programs in inventory"
    );
    let mut seen = std::collections::BTreeSet::new();
    for program in &inventory.programs {
        anyhow::ensure!(
            !program.program.is_empty()
                && program.program.len() <= 64
                && program
                    .program
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
            "invalid program in inventory"
        );
        anyhow::ensure!(
            seen.insert(program.program.as_str()),
            "duplicate program in inventory"
        );
        anyhow::ensure!(
            discovery_state_name(program.state).is_some(),
            "invalid discovery state in inventory"
        );
        anyhow::ensure!(
            program.reason.len() <= 512,
            "program discovery reason too long in inventory"
        );
    }
    Ok(())
}

/// The stored name of a reported discovery state; `None` for one that is not
/// valid in a report.
fn discovery_state_name(state: i32) -> Option<&'static str> {
    match ScanState::try_from(state).ok()? {
        ScanState::Found => Some("found"),
        ScanState::NotFound => Some("not_found"),
        ScanState::Stale => Some(DISCOVERY_STALE),
        ScanState::Unspecified => None,
    }
}

/// The per-program discovery to store for `inventory`, received at `now`.
/// `previous` is what the device's last inventory stored, which gives a stale
/// program that the agent has not finished since it started the time its
/// stored entries were last current.
fn program_discovery_records(
    inventory: &Inventory,
    previous: &[ProgramScanRecord],
    now: i64,
) -> Vec<ProgramScanRecord> {
    inventory
        .programs
        .iter()
        .map(|program| {
            let state = discovery_state_name(program.state).unwrap_or(DISCOVERY_STALE);
            let last_scanned_at = if state != DISCOVERY_STALE {
                Some(now)
            } else if program.last_scanned_unix_seconds != 0 {
                Some(i64::try_from(program.last_scanned_unix_seconds).unwrap_or(i64::MAX))
            } else {
                previous
                    .iter()
                    .find(|record| record.program == program.program)
                    .and_then(|record| record.last_scanned_at)
            };
            ProgramScanRecord {
                program: program.program.clone(),
                state: state.to_owned(),
                last_scanned_at,
                reason: if state == DISCOVERY_STALE {
                    program.reason.clone()
                } else {
                    String::new()
                },
            }
        })
        .collect()
}

/// Programs whose stored entries an inventory leaves in place: stale ones that
/// report no entries, because the agent has no finished scan of them since it
/// started.
fn kept_programs(inventory: &Inventory) -> std::collections::BTreeSet<&str> {
    inventory
        .programs
        .iter()
        .filter(|program| {
            program.state() == ScanState::Stale
                && program.discoveries.is_empty()
                && program.model_runtimes.is_empty()
        })
        .map(|program| program.program.as_str())
        .collect()
}

async fn insert_discovery(
    transaction: &mut sqlx::Transaction<'_, sqlx::Any>,
    device_id: &str,
    program: Option<&str>,
    discovery: &Discovery,
) -> anyhow::Result<()> {
    let mcp_servers: Vec<McpServer> = discovery
        .mcp_servers
        .iter()
        .map(|server| McpServer {
            name: server.name.clone(),
            transport: server.transport.clone(),
            command: (!server.command.is_empty()).then(|| server.command.clone()),
            url: (!server.url.is_empty()).then(|| server.url.clone()),
            enabled: server.enabled,
            source: PathBuf::from(&server.source),
        })
        .collect();
    let skills: Vec<Skill> = discovery
        .skills
        .iter()
        .map(|skill| {
            let front_matter = serde_json::from_slice(&skill.front_matter_json)
                .context("decode reported skill front matter")?;
            Ok(Skill {
                path: PathBuf::from(&skill.path),
                front_matter,
            })
        })
        .collect::<anyhow::Result<_>>()?;
    let mcp_servers_json =
        serde_json::to_string(&mcp_servers).context("encode discovered MCP servers")?;
    let skills_json = serde_json::to_string(&skills).context("encode discovered skills")?;
    sqlx::query(
        "INSERT INTO discoveries
            (device_id, kind, version, path, mcp_servers_json, skills_json, program)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(device_id)
    .bind(&discovery.kind)
    .bind(&discovery.version)
    .bind(&discovery.path)
    .bind(mcp_servers_json)
    .bind(skills_json)
    .bind(program)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn insert_model_runtime(
    transaction: &mut sqlx::Transaction<'_, sqlx::Any>,
    device_id: &str,
    program: Option<&str>,
    runtime: &ProtoModelRuntime,
) -> anyhow::Result<()> {
    let models = runtime
        .models
        .iter()
        .map(|model| LocalModel {
            name: model.name.clone(),
        })
        .collect::<Vec<_>>();
    let models_json = serde_json::to_string(&models).context("encode discovered local models")?;
    sqlx::query(
        "INSERT INTO model_runtimes (device_id, kind, models_json, program)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(device_id)
    .bind(&runtime.kind)
    .bind(models_json)
    .bind(program)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// The stored name of a program state; values this controller does not know
/// are `unspecified`.
fn program_state_name(state: i64) -> &'static str {
    match i32::try_from(state)
        .ok()
        .and_then(|state| ProgramState::try_from(state).ok())
    {
        Some(ProgramState::Applied) => "applied",
        Some(ProgramState::Unchanged) => "unchanged",
        Some(ProgramState::Removed) => "removed",
        Some(ProgramState::Conflict) => "conflict",
        Some(ProgramState::Inactive) => "inactive",
        Some(ProgramState::Blocked) => "blocked",
        Some(ProgramState::OptedOut) => "opted_out",
        Some(ProgramState::Failed) => "failed",
        Some(ProgramState::Unspecified) | None => "unspecified",
    }
}

#[derive(sqlx::FromRow)]
struct ProgramStatusRow {
    program: String,
    state: i64,
    detail: String,
    revision: i64,
    updated_at: i64,
}

/// One managed program's stored configuration status. `revision` is the
/// controller revision the report answered; it does not change across hot
/// reloads of the same revision.
#[derive(Clone, Debug, Serialize)]
pub struct ProgramStatusRecord {
    pub program: String,
    /// `applied`, `unchanged`, `removed`, `conflict`, `inactive`, `blocked`,
    /// `failed`, or `unspecified` for a state this controller does not know.
    pub state: String,
    pub detail: String,
    pub revision: i64,
    pub updated_at: i64,
}

#[derive(sqlx::FromRow)]
struct ModelRuntimeRow {
    kind: String,
    models_json: String,
}

impl TryFrom<ModelRuntimeRow> for ModelRuntime {
    type Error = anyhow::Error;

    fn try_from(row: ModelRuntimeRow) -> Result<Self, Self::Error> {
        Ok(Self {
            kind: row.kind,
            models: serde_json::from_str(&row.models_json)
                .context("decode discovered local models")?,
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct TelemetryEventRecord {
    pub id: String,
    pub timestamp_unix_ms: i64,
    pub event_type: String,
    pub payload: serde_json::Value,
}

#[derive(sqlx::FromRow)]
struct TelemetryEventRow {
    id: String,
    timestamp_unix_ms: i64,
    event_type: String,
    payload_json: String,
}

impl TryFrom<TelemetryEventRow> for TelemetryEventRecord {
    type Error = anyhow::Error;

    fn try_from(row: TelemetryEventRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            timestamp_unix_ms: row.timestamp_unix_ms,
            event_type: row.event_type,
            payload: serde_json::from_str(&row.payload_json).context("decode telemetry payload")?,
        })
    }
}

/// The readable name of an enrolled user from their stored identity claims: the
/// first non-empty of `email`, `preferred_username` and `name`. Shared by the
/// device list and the usage labels so both name a user the same way.
pub(crate) fn readable_name(idp_claims: &str) -> Option<String> {
    let claims: serde_json::Value = serde_json::from_str(idp_claims).ok()?;
    ["email", "preferred_username", "name"]
        .into_iter()
        .find_map(|claim| {
            claims
                .get(claim)?
                .as_str()
                .filter(|value| !value.is_empty())
        })
        .map(str::to_owned)
}

/// Every file in `migrations/`. Most run on every database; see [`migrator`].
static MIGRATIONS: Migrator = sqlx::migrate!();

/// Database-specific migration files end in `_sqlite` or `_postgres` (e.g.
/// `0007_admin_audit_sqlite.sql` and `0007_admin_audit_postgres.sql`, with the same
/// version) and run only on that database. All other files run on both.
fn migrator(url: &str) -> anyhow::Result<Migrator> {
    let backend = if url.starts_with("postgres") {
        "postgres"
    } else if url.starts_with("sqlite") {
        "sqlite"
    } else {
        anyhow::bail!("unsupported database URL; expected sqlite: or postgres:");
    };
    let applies = |migration: &&Migration| match ["sqlite", "postgres"]
        .into_iter()
        .find(|only| migration.description.ends_with(&format!(" {only}")))
    {
        Some(only) => only == backend,
        None => true,
    };
    Ok(Migrator::with_migrations(
        MIGRATIONS.iter().filter(applies).cloned().collect(),
    ))
}

impl Database {
    pub async fn connect(url: &str) -> anyhow::Result<Self> {
        let migrator = migrator(url)?;
        sqlx::any::install_default_drivers();
        let pool = AnyPoolOptions::new()
            .max_connections(10)
            .connect(url)
            .await
            .with_context(|| format!("connect to database {url}"))?;
        migrator
            .run(&pool)
            .await
            .context("run database migrations")?;
        Ok(Self { pool })
    }

    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }

    /// The usage tables of this database.
    pub fn usage(&self) -> UsageStore {
        UsageStore::new(self.pool.clone())
    }

    pub async fn latest_daemon_config(&self) -> anyhow::Result<Option<DaemonConfigRevision>> {
        let mut connection = self.pool.acquire().await?;
        Self::latest_daemon_config_in(&mut connection).await
    }

    pub async fn latest_daemon_config_in(
        connection: &mut sqlx::AnyConnection,
    ) -> anyhow::Result<Option<DaemonConfigRevision>> {
        let row: Option<DaemonConfigRevisionRow> = sqlx::query_as(
            "SELECT revision, yaml, assignments_json, sha256, created_at, author_kind, author_issuer,
                    author_subject, author_client_id, author_display, message
             FROM daemon_config_revisions ORDER BY revision DESC LIMIT 1",
        )
        .fetch_optional(connection)
        .await
        .context("load latest daemon configuration revision")?;
        row.map(TryInto::try_into).transpose()
    }

    pub async fn latest_daemon_config_revision(&self) -> anyhow::Result<Option<i64>> {
        sqlx::query_scalar("SELECT MAX(revision) FROM daemon_config_revisions")
            .fetch_one(&self.pool)
            .await
            .context("load latest daemon configuration revision number")
    }

    pub async fn daemon_config_revision(
        &self,
        revision: i64,
    ) -> anyhow::Result<Option<DaemonConfigRevision>> {
        let row: Option<DaemonConfigRevisionRow> = sqlx::query_as(
            "SELECT revision, yaml, assignments_json, sha256, created_at, author_kind, author_issuer,
                    author_subject, author_client_id, author_display, message
             FROM daemon_config_revisions WHERE revision = $1",
        )
        .bind(revision)
        .fetch_optional(&self.pool)
        .await
        .context("load daemon configuration revision")?;
        row.map(TryInto::try_into).transpose()
    }

    pub async fn list_daemon_config_revisions(
        &self,
        before: Option<i64>,
        limit: i64,
    ) -> anyhow::Result<Vec<DaemonConfigRevisionSummary>> {
        let rows: Vec<DaemonConfigRevisionSummaryRow> = sqlx::query_as(
            "SELECT revision, sha256, created_at, author_kind, author_issuer,
                    author_subject, author_client_id, author_display, message
             FROM daemon_config_revisions
             WHERE $1 IS NULL OR revision < $1
             ORDER BY revision DESC LIMIT $2",
        )
        .bind(before)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .context("list daemon configuration revisions")?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Inserts the next revision only if `base_revision` is still current.
    /// Returns `None` when another writer changed the latest revision first.
    pub async fn insert_daemon_config_revision(
        &self,
        base_revision: i64,
        yaml: &str,
        assignments: &[StoredAssignment],
        author: &DaemonConfigAuthor,
        message: &str,
    ) -> anyhow::Result<Option<DaemonConfigRevision>> {
        let mut connection = self.pool.acquire().await?;
        Self::insert_daemon_config_revision_in(
            &mut connection,
            base_revision,
            yaml,
            assignments,
            author,
            message,
            false,
        )
        .await
    }

    pub async fn insert_daemon_config_revision_in(
        connection: &mut sqlx::AnyConnection,
        base_revision: i64,
        yaml: &str,
        assignments: &[StoredAssignment],
        author: &DaemonConfigAuthor,
        message: &str,
        skip_unchanged: bool,
    ) -> anyhow::Result<Option<DaemonConfigRevision>> {
        let next_revision = base_revision
            .checked_add(1)
            .context("daemon configuration revision overflow")?;
        let assignments_json = serde_json::to_string(assignments)
            .context("encode daemon configuration assignments")?;
        let created_at = unix_time_seconds();
        let sha256 = Sha256::digest(yaml.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let result = sqlx::query(
            "INSERT INTO daemon_config_revisions (
                 revision, yaml, sha256, created_at, author_kind, author_issuer,
                 author_subject, author_client_id, author_display, message, assignments_json
             )
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $13
             WHERE COALESCE((SELECT MAX(revision) FROM daemon_config_revisions), 0) = $11
               AND ($12 = 0 OR NOT EXISTS (
                   SELECT 1 FROM daemon_config_revisions
                   WHERE revision = $11 AND yaml = $2 AND assignments_json = $13
               ))
             ON CONFLICT(revision) DO NOTHING",
        )
        .bind(next_revision)
        .bind(yaml)
        .bind(&sha256)
        .bind(created_at)
        .bind(&author.kind)
        .bind(&author.issuer)
        .bind(&author.subject)
        .bind(&author.client_id)
        .bind(&author.display)
        .bind(message)
        .bind(base_revision)
        .bind(i64::from(skip_unchanged))
        .bind(&assignments_json)
        .execute(connection)
        .await
        .context("insert daemon configuration revision")?;
        if result.rows_affected() == 0 {
            return Ok(None);
        }
        Ok(Some(DaemonConfigRevision {
            summary: DaemonConfigRevisionSummary {
                revision: next_revision,
                sha256,
                created_at,
                author: author.clone(),
                message: message.to_owned(),
            },
            yaml: yaml.to_owned(),
            assignments: assignments.to_vec(),
        }))
    }

    pub async fn enroll_device(
        &self,
        device_id: &str,
        hostname: &str,
        enrolled_by_issuer: &str,
        enrolled_by_subject: &str,
        idp_claims: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> anyhow::Result<()> {
        let idp_claims_json = idp_claims
            .map(serde_json::to_string)
            .transpose()
            .context("encode verified IdP claims")?;
        let mut transaction = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO devices
                (id, hostname, created_at, last_seen_at, enrolled_by_issuer,
                 enrolled_by_subject, idp_claims_json)
             VALUES ($1, $2, $3, $3, $4, $5, $6)",
        )
        .bind(device_id)
        .bind(hostname)
        .bind(unix_time_seconds())
        .bind(enrolled_by_issuer)
        .bind(enrolled_by_subject)
        .bind(idp_claims_json)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    pub async fn enrollment_receipt(
        &self,
        device_id: &str,
    ) -> anyhow::Result<Option<agentdesktop_proto::fleet::EnrollResponse>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT response_json FROM enrollment_receipts WHERE device_id = $1")
                .bind(device_id)
                .fetch_optional(&self.pool)
                .await
                .context("load device enrollment receipt")?;
        row.map(|(json,)| decode_enrollment_receipt(&json))
            .transpose()
    }

    /// Commits the device and its retry receipt together. Concurrent enrollments
    /// for the same principal/key return the first committed certificate.
    /// Runs in the caller's transaction, which also records the enrollment's
    /// audit completion (see `AuditLog::mutate`).
    pub async fn finish_enrollment(
        transaction: &mut sqlx::AnyConnection,
        completed: &CompletedEnrollment,
        response: &agentdesktop_proto::fleet::EnrollResponse,
    ) -> anyhow::Result<agentdesktop_proto::fleet::EnrollResponse> {
        let (user, token) = match &completed.credential {
            EnrollmentCredential::User(user) => (Some(user), None),
            EnrollmentCredential::Token(token) => (None, Some(token)),
        };
        let idp_claims = user
            .map(|user| serde_json::to_string(&user.idp_claims))
            .transpose()
            .context("encode verified IdP claims")?;
        let token_claims = token
            .map(|token| serde_json::to_string(&token.claims))
            .transpose()
            .context("encode verified enrollment token claims")?;
        let receipt = serde_json::to_string(&(
            &response.device_id,
            &response.client_certificate_pem,
            response.client_certificate_expires_at_unix_seconds,
        ))
        .context("encode device enrollment receipt")?;
        sqlx::query(
            "INSERT INTO devices
                (id, hostname, created_at, last_seen_at, enrolled_by_issuer,
                 enrolled_by_subject, idp_claims_json, enrollment_token_issuer,
                 enrollment_token_id, enrollment_token_claims_json)
             VALUES ($1, $2, $3, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&response.device_id)
        .bind(&completed.hostname)
        .bind(unix_time_seconds())
        .bind(user.map_or("", |user| &user.issuer))
        .bind(user.map_or("", |user| &user.subject))
        .bind(idp_claims)
        .bind(token.map(|token| token.issuer.as_str()))
        .bind(token.map(|token| token.id.as_str()))
        .bind(token_claims)
        .execute(&mut *transaction)
        .await?;
        sqlx::query(
            "INSERT INTO enrollment_receipts (device_id, response_json)
             VALUES ($1, $2) ON CONFLICT (device_id) DO NOTHING",
        )
        .bind(&response.device_id)
        .bind(receipt)
        .execute(&mut *transaction)
        .await?;
        let (receipt,): (String,) =
            sqlx::query_as("SELECT response_json FROM enrollment_receipts WHERE device_id = $1")
                .bind(&response.device_id)
                .fetch_one(&mut *transaction)
                .await?;
        decode_enrollment_receipt(&receipt)
    }

    /// Whether `device_id` is enrolled: `false` once it has been deleted.
    pub async fn device_exists(&self, device_id: &str) -> anyhow::Result<bool> {
        let found: Option<i32> = sqlx::query_scalar("SELECT 1 FROM devices WHERE id = $1")
            .bind(device_id)
            .fetch_optional(&self.pool)
            .await
            .context("look up device")?;
        Ok(found.is_some())
    }

    pub async fn device_principal(&self, device_id: &str) -> anyhow::Result<DevicePrincipal> {
        type Row = (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let (issuer, subject, idp_claims_json, token_issuer, token_id, token_claims_json): Row =
            sqlx::query_as(
                "SELECT enrolled_by_issuer, enrolled_by_subject, idp_claims_json,
                        enrollment_token_issuer, enrollment_token_id,
                        enrollment_token_claims_json
                 FROM devices WHERE id = $1",
            )
            .bind(device_id)
            .fetch_one(&self.pool)
            .await
            .context("load device enrollment principal")?;
        let user = if issuer.is_empty() || subject.is_empty() {
            None
        } else {
            let idp_claims = idp_claims_json
                .map(|claims| serde_json::from_str(&claims).context("decode verified IdP claims"))
                .transpose()?
                .unwrap_or_default();
            Some(EnrolledUser {
                issuer,
                subject,
                idp_claims,
            })
        };
        let enrollment_token = match token_issuer.zip(token_id) {
            Some((issuer, id)) => Some(EnrollmentToken {
                issuer,
                id,
                claims: token_claims_json
                    .map(|claims| {
                        serde_json::from_str(&claims)
                            .context("decode verified enrollment token claims")
                    })
                    .transpose()?
                    .unwrap_or_default(),
            }),
            None => None,
        };
        Ok(DevicePrincipal {
            user,
            enrollment_token,
        })
    }

    /// Records the name of the daemon configuration just sent to the device,
    /// for display only.
    pub async fn set_device_daemon_config_name(
        &self,
        device_id: &str,
        name: &str,
    ) -> anyhow::Result<()> {
        sqlx::query("UPDATE devices SET daemon_config_name = $2 WHERE id = $1")
            .bind(device_id)
            .bind(name)
            .execute(&self.pool)
            .await
            .context("record the daemon configuration sent to the device")?;
        Ok(())
    }

    /// The device's last `Hello` as stored: its hostname, OS, architecture,
    /// agent version and labels. Empty fields until the device says hello,
    /// apart from the hostname it enrolled with.
    pub async fn device_hello(&self, device_id: &str) -> anyhow::Result<Hello> {
        let (hostname, os, architecture, agent_version, labels_json): (
            String,
            String,
            String,
            String,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT hostname, os, architecture, agent_version, labels_json
             FROM devices WHERE id = $1",
        )
        .bind(device_id)
        .fetch_one(&self.pool)
        .await
        .context("load the device's last hello")?;
        let labels = labels_json
            .map(|labels| serde_json::from_str(&labels).context("decode device labels"))
            .transpose()?
            .unwrap_or_default();
        Ok(Hello {
            device_id: device_id.to_owned(),
            hostname,
            os,
            architecture,
            agent_version,
            labels,
        })
    }

    /// Sets the user signed in on a device that was enrolled with an
    /// enrollment token, or clears it with `None`.
    pub async fn set_device_user(
        &self,
        device_id: &str,
        user: Option<&EnrolledUser>,
    ) -> anyhow::Result<()> {
        let idp_claims = user
            .map(|user| serde_json::to_string(&user.idp_claims))
            .transpose()
            .context("encode verified IdP claims")?;
        let updated = sqlx::query(
            "UPDATE devices
             SET enrolled_by_issuer = $2, enrolled_by_subject = $3, idp_claims_json = $4
             WHERE id = $1 AND enrollment_token_issuer IS NOT NULL",
        )
        .bind(device_id)
        .bind(user.map_or("", |user| &user.issuer))
        .bind(user.map_or("", |user| &user.subject))
        .bind(idp_claims)
        .execute(&self.pool)
        .await
        .context("update device user")?;
        if updated.rows_affected() == 0 {
            anyhow::bail!("device {device_id} was not enrolled with an enrollment token");
        }
        Ok(())
    }

    pub async fn list_devices(&self) -> anyhow::Result<Vec<DeviceSummary>> {
        let rows: Vec<DeviceRow> = sqlx::query_as(
            "SELECT d.id, d.hostname, d.os, d.architecture, d.agent_version,
                    d.created_at, d.last_seen_at, d.enrolled_by_issuer,
                    d.enrolled_by_subject, d.idp_claims_json, d.enrollment_token_issuer,
                    d.enrollment_token_id, d.enrollment_token_claims_json, d.labels_json, d.daemon_config_name, cs.revision AS config_revision,
                    cs.state AS config_state, cs.error AS config_error,
                    cs.updated_at AS config_updated_at, COUNT(x.kind) AS discovery_count
             FROM devices d
             LEFT JOIN device_config_status cs ON cs.device_id = d.id
             LEFT JOIN discoveries x ON x.device_id = d.id
             GROUP BY d.id, d.hostname, d.os, d.architecture, d.agent_version,
                      d.created_at, d.last_seen_at, d.enrolled_by_issuer,
                      d.enrolled_by_subject, d.idp_claims_json, d.enrollment_token_issuer,
                      d.enrollment_token_id, d.enrollment_token_claims_json, d.labels_json, d.daemon_config_name, cs.revision, cs.state,
                      cs.error, cs.updated_at
             ORDER BY d.last_seen_at DESC, d.hostname ASC",
        )
        .fetch_all(&self.pool)
        .await
        .context("list devices")?;
        let mut devices: Vec<DeviceSummary> = rows.into_iter().map(Into::into).collect();
        let discovered_tools: Vec<(String, String)> =
            sqlx::query_as("SELECT device_id, kind FROM discoveries ORDER BY device_id, kind")
                .fetch_all(&self.pool)
                .await
                .context("list installed developer tools")?;
        let mut tools_by_device: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (device_id, kind) in discovered_tools {
            tools_by_device.entry(device_id).or_default().push(kind);
        }
        for device in &mut devices {
            device.installed_tools = tools_by_device.remove(&device.id).unwrap_or_default();
        }
        Ok(devices)
    }

    pub async fn get_device(&self, device_id: &str) -> anyhow::Result<Option<DeviceDetail>> {
        let device: Option<DeviceRow> = sqlx::query_as(
            "SELECT d.id, d.hostname, d.os, d.architecture, d.agent_version,
                    d.created_at, d.last_seen_at, d.enrolled_by_issuer,
                    d.enrolled_by_subject, d.idp_claims_json, d.enrollment_token_issuer,
                    d.enrollment_token_id, d.enrollment_token_claims_json, d.labels_json, d.daemon_config_name, cs.revision AS config_revision,
                    cs.state AS config_state, cs.error AS config_error,
                    cs.updated_at AS config_updated_at, COUNT(x.kind) AS discovery_count
             FROM devices d
             LEFT JOIN device_config_status cs ON cs.device_id = d.id
             LEFT JOIN discoveries x ON x.device_id = d.id
             WHERE d.id = $1
             GROUP BY d.id, d.hostname, d.os, d.architecture, d.agent_version,
                      d.created_at, d.last_seen_at, d.enrolled_by_issuer,
                      d.enrolled_by_subject, d.idp_claims_json, d.enrollment_token_issuer,
                      d.enrollment_token_id, d.enrollment_token_claims_json, d.labels_json, d.daemon_config_name, cs.revision, cs.state,
                      cs.error, cs.updated_at",
        )
        .bind(device_id)
        .fetch_optional(&self.pool)
        .await
        .context("load device")?;
        let Some(device) = device else {
            return Ok(None);
        };
        let rows: Vec<DeviceDiscoveryRow> = sqlx::query_as(
            "SELECT kind, version, path, mcp_servers_json, skills_json FROM discoveries
             WHERE device_id = $1 ORDER BY kind ASC, path ASC",
        )
        .bind(device_id)
        .fetch_all(&self.pool)
        .await
        .context("load device discoveries")?;
        let discoveries: Vec<DeviceDiscovery> = rows
            .into_iter()
            .map(DeviceDiscovery::try_from)
            .collect::<anyhow::Result<_>>()?;
        let rows: Vec<ModelRuntimeRow> = sqlx::query_as(
            "SELECT kind, models_json FROM model_runtimes
             WHERE device_id = $1 ORDER BY kind ASC",
        )
        .bind(device_id)
        .fetch_all(&self.pool)
        .await
        .context("load discovered model runtimes")?;
        let model_runtimes = rows
            .into_iter()
            .map(ModelRuntime::try_from)
            .collect::<anyhow::Result<_>>()?;
        let discovery_programs_json: Option<String> =
            sqlx::query_scalar("SELECT discovery_programs_json FROM devices WHERE id = $1")
                .bind(device_id)
                .fetch_one(&self.pool)
                .await
                .context("load program discovery")?;
        let discovery_programs = discovery_programs_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .context("decode program discovery")?
            .unwrap_or_default();
        let mut device: DeviceSummary = device.into();
        device.installed_tools = discoveries
            .iter()
            .map(|discovery: &DeviceDiscovery| discovery.kind.clone())
            .collect();
        let recent_events = self.recent_telemetry(device_id, 50).await?;
        let programs_reported: Option<i64> = sqlx::query_scalar(
            "SELECT programs_reported FROM device_config_status WHERE device_id = $1",
        )
        .bind(device_id)
        .fetch_optional(&self.pool)
        .await
        .context("load configuration status reporting")?;
        let rows: Vec<ProgramStatusRow> = sqlx::query_as(
            "SELECT program, state, detail, revision, updated_at FROM device_program_status
             WHERE device_id = $1 ORDER BY position ASC",
        )
        .bind(device_id)
        .fetch_all(&self.pool)
        .await
        .context("load program configuration status")?;
        let programs = rows
            .into_iter()
            .map(|row| ProgramStatusRecord {
                program: row.program,
                state: program_state_name(row.state).to_owned(),
                detail: row.detail,
                revision: row.revision,
                updated_at: row.updated_at,
            })
            .collect();
        Ok(Some(DeviceDetail {
            device,
            discoveries,
            model_runtimes,
            discovery_programs,
            recent_events,
            programs,
            programs_reported: programs_reported.map(|reported| reported != 0),
        }))
    }

    /// Closes the connection pool; later queries fail. Lets tests simulate the
    /// database going away.
    #[cfg(test)]
    pub(crate) async fn close(&self) {
        self.pool.close().await;
    }

    /// Counts the MCP servers and skills reported across all devices.
    pub async fn inventory_totals(&self) -> anyhow::Result<(usize, usize)> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT mcp_servers_json, skills_json FROM discoveries")
                .fetch_all(&self.pool)
                .await
                .context("load inventory for metrics")?;
        let count = |json: &str| {
            serde_json::from_str::<Vec<serde::de::IgnoredAny>>(json)
                .map(|items| items.len())
                .context("count reported inventory")
        };
        let (mut mcp_servers, mut skills) = (0, 0);
        for (mcp_servers_json, skills_json) in &rows {
            mcp_servers += count(mcp_servers_json)?;
            skills += count(skills_json)?;
        }
        Ok((mcp_servers, skills))
    }

    /// Counts the devices whose last inventory reported a program whose
    /// discovery did not finish.
    pub async fn stale_discovery_devices(&self) -> anyhow::Result<usize> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT discovery_programs_json FROM devices
             WHERE discovery_programs_json IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await
        .context("load program discovery for metrics")?;
        let mut count = 0;
        for json in &rows {
            let programs: Vec<ProgramScanRecord> =
                serde_json::from_str(json).context("decode program discovery")?;
            if programs
                .iter()
                .any(|program| program.state == DISCOVERY_STALE)
            {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Runs in the caller's transaction, which also records the deletion's audit
    /// completion (see `Context::mutate`).
    pub async fn delete_device(
        connection: &mut sqlx::AnyConnection,
        device_id: &str,
    ) -> anyhow::Result<bool> {
        let result = sqlx::query("DELETE FROM devices WHERE id = $1")
            .bind(device_id)
            .execute(connection)
            .await
            .context("delete device")?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn update_hello(&self, device_id: &str, hello: &Hello) -> anyhow::Result<()> {
        // Sorted, so the same labels are always stored the same way.
        let labels = (!hello.labels.is_empty())
            .then(|| serde_json::to_string(&hello.labels.iter().collect::<BTreeMap<_, _>>()))
            .transpose()?;
        sqlx::query(
            "UPDATE devices
             SET hostname = $2, os = $3, architecture = $4, agent_version = $5,
                 last_seen_at = $6, labels_json = $7
             WHERE id = $1",
        )
        .bind(device_id)
        .bind(&hello.hostname)
        .bind(&hello.os)
        .bind(&hello.architecture)
        .bind(&hello.agent_version)
        .bind(unix_time_seconds())
        .bind(labels)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn update_heartbeat(&self, device_id: &str, timestamp: u64) -> anyhow::Result<()> {
        sqlx::query("UPDATE devices SET last_seen_at = $2 WHERE id = $1")
            .bind(device_id)
            .bind(i64::try_from(timestamp).unwrap_or(i64::MAX))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Stores a device's inventory. Each program in `programs` owns what it
    /// reports: its stored entries are replaced with those, except a stale
    /// program that reports none, which keeps its stored entries. Entries of
    /// programs the report does not list are removed. A report without
    /// `programs` (from an agent that predates it) replaces every entry with
    /// its flat lists.
    pub async fn replace_inventory(
        &self,
        device_id: &str,
        inventory: &Inventory,
    ) -> anyhow::Result<()> {
        validate_program_scans(inventory)?;
        let mut transaction = self.pool.begin().await?;
        let previous: Option<Option<String>> =
            sqlx::query_scalar("SELECT discovery_programs_json FROM devices WHERE id = $1")
                .bind(device_id)
                .fetch_optional(&mut *transaction)
                .await
                .context("load program discovery")?;
        // An unreadable earlier record only loses the stale programs' times.
        let previous: Vec<ProgramScanRecord> = previous
            .flatten()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();
        let records = program_discovery_records(inventory, &previous, unix_time_seconds());
        let records = (!records.is_empty())
            .then(|| serde_json::to_string(&records))
            .transpose()
            .context("encode program discovery")?;
        sqlx::query("UPDATE devices SET discovery_programs_json = $2 WHERE id = $1")
            .bind(device_id)
            .bind(records)
            .execute(&mut *transaction)
            .await?;
        // Remove every stored entry except those of the kept programs.
        let kept = kept_programs(inventory);
        let stored: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT program FROM discoveries WHERE device_id = $1
             UNION SELECT program FROM model_runtimes WHERE device_id = $1",
        )
        .bind(device_id)
        .fetch_all(&mut *transaction)
        .await
        .context("load stored inventory programs")?;
        for program in stored {
            let deletes = match &program {
                Some(program) if kept.contains(program.as_str()) => continue,
                Some(_) => [
                    "DELETE FROM discoveries WHERE device_id = $1 AND program = $2",
                    "DELETE FROM model_runtimes WHERE device_id = $1 AND program = $2",
                ],
                None => [
                    "DELETE FROM discoveries WHERE device_id = $1 AND program IS NULL",
                    "DELETE FROM model_runtimes WHERE device_id = $1 AND program IS NULL",
                ],
            };
            for delete in deletes {
                let mut query = sqlx::query(delete).bind(device_id);
                if program.is_some() {
                    query = query.bind(program.clone());
                }
                query.execute(&mut *transaction).await?;
            }
        }
        #[allow(deprecated)]
        let entries: Vec<(Option<&str>, &[Discovery], &[ProtoModelRuntime])> =
            if inventory.programs.is_empty() {
                vec![(None, &inventory.discoveries, &inventory.model_runtimes)]
            } else {
                inventory
                    .programs
                    .iter()
                    .map(|program| {
                        (
                            Some(program.program.as_str()),
                            program.discoveries.as_slice(),
                            program.model_runtimes.as_slice(),
                        )
                    })
                    .collect()
            };
        for (program, discoveries, model_runtimes) in entries {
            for discovery in discoveries {
                insert_discovery(&mut transaction, device_id, program, discovery).await?;
            }
            for runtime in model_runtimes {
                insert_model_runtime(&mut transaction, device_id, program, runtime).await?;
            }
        }
        transaction.commit().await?;
        Ok(())
    }

    /// Stores only the device-wide status (revision, state, error) and keeps
    /// the program rows and `programs_reported` of the last accepted report.
    pub async fn update_device_config_state(
        &self,
        device_id: &str,
        status: &ConfigStatus,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO device_config_status
                (device_id, revision, state, error, updated_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (device_id) DO UPDATE SET
                revision = excluded.revision,
                state = excluded.state,
                error = excluded.error,
                updated_at = excluded.updated_at",
        )
        .bind(device_id)
        .bind(i64::try_from(status.revision).unwrap_or(i64::MAX))
        .bind(i64::from(status.state))
        .bind(&status.error)
        .bind(unix_time_seconds())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn update_config_status(
        &self,
        device_id: &str,
        status: &ConfigStatus,
    ) -> anyhow::Result<()> {
        validate_program_status(status)?;
        let now = unix_time_seconds();
        let revision = i64::try_from(status.revision).unwrap_or(i64::MAX);
        let mut transaction = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO device_config_status
                (device_id, revision, state, error, updated_at, programs_reported)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (device_id) DO UPDATE SET
                revision = excluded.revision,
                state = excluded.state,
                error = excluded.error,
                updated_at = excluded.updated_at,
                programs_reported = excluded.programs_reported",
        )
        .bind(device_id)
        .bind(revision)
        .bind(i64::from(status.state))
        .bind(&status.error)
        .bind(now)
        .bind(i64::from(status.programs_reported))
        .execute(&mut *transaction)
        .await?;
        // The report replaces the previous one: a program missing from it is
        // gone from the table.
        sqlx::query("DELETE FROM device_program_status WHERE device_id = $1")
            .bind(device_id)
            .execute(&mut *transaction)
            .await?;
        for (position, program) in status.programs.iter().enumerate() {
            sqlx::query(
                "INSERT INTO device_program_status
                    (device_id, program, position, revision, state, detail, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(device_id)
            .bind(&program.program)
            .bind(i64::try_from(position).unwrap_or(i64::MAX))
            .bind(revision)
            .bind(i64::from(program.state))
            .bind(&program.detail)
            .bind(now)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        Ok(())
    }

    pub async fn insert_telemetry(
        &self,
        device_id: &str,
        telemetry: &TelemetryEvent,
    ) -> anyhow::Result<&'static str> {
        self.insert_telemetry_received_at(device_id, telemetry, unix_time_seconds())
            .await
    }

    /// Stores `telemetry` as received at `received_at` (Unix seconds).
    async fn insert_telemetry_received_at(
        &self,
        device_id: &str,
        telemetry: &TelemetryEvent,
        received_at: i64,
    ) -> anyhow::Result<&'static str> {
        let (event_type, payload) =
            match telemetry.event.as_ref().context("telemetry has no event")? {
                telemetry_event::Event::SessionNew(event) => {
                    if event.client_id.is_empty() || event.client_id.len() > 64 {
                        anyhow::bail!("invalid telemetry client ID");
                    }
                    if event.session_id.is_empty() || event.session_id.len() > 256 {
                        anyhow::bail!("invalid telemetry session ID");
                    }
                    (
                        "session.new",
                        serde_json::json!({
                            "clientId": event.client_id,
                            "sessionId": event.session_id,
                        }),
                    )
                }
                telemetry_event::Event::ToolUse(event) => {
                    if event.client_id.is_empty() || event.client_id.len() > 64 {
                        anyhow::bail!("invalid telemetry client ID");
                    }
                    if event.tool_name.is_empty() || event.tool_name.len() > 128 {
                        anyhow::bail!("invalid telemetry tool name");
                    }
                    if event.tool_use_id.len() > 256 {
                        anyhow::bail!("invalid telemetry tool use ID");
                    }
                    if event.input_json.len() > 256 * 1024 {
                        anyhow::bail!("telemetry tool input is too large");
                    }
                    let omit_input = event.input_json.len() > MAX_STORED_TOOL_INPUT_BYTES;
                    let tool_input = (!event.input_json.is_empty() && !omit_input)
                        .then(|| {
                            serde_json::from_slice(&event.input_json)
                                .context("decode telemetry tool input")
                        })
                        .transpose()?;
                    let mut payload = serde_json::json!({
                        "clientId": event.client_id,
                        "toolName": event.tool_name,
                        "toolUseId": (!event.tool_use_id.is_empty()).then_some(&event.tool_use_id),
                    });
                    if let Some(tool_input) = tool_input {
                        payload["toolInput"] = tool_input;
                    }
                    if omit_input {
                        payload["toolInputOmitted"] = true.into();
                    }
                    ("tool.use", payload)
                }
            };
        sqlx::query(
            "INSERT INTO telemetry_events
                (id, device_id, timestamp_unix_ms, event_type, payload_json, received_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(device_id)
        .bind(i64::try_from(telemetry.timestamp_unix_ms).unwrap_or(i64::MAX))
        .bind(event_type)
        .bind(serde_json::to_string(&payload).context("encode telemetry payload")?)
        .bind(received_at)
        .execute(&self.pool)
        .await
        .context("store telemetry event")?;
        Ok(event_type)
    }

    /// Deletes the telemetry events the controller stored before `before`
    /// (Unix seconds), at most `batch` rows per statement so that expiring a
    /// large backlog does not hold one long transaction. Returns how many
    /// events were deleted.
    pub(crate) async fn delete_telemetry_received_before(
        &self,
        before: i64,
        batch: i64,
    ) -> anyhow::Result<u64> {
        let mut deleted = 0;
        loop {
            let rows = sqlx::query(
                "DELETE FROM telemetry_events
                 WHERE id IN (
                     SELECT id FROM telemetry_events WHERE received_at < $1 LIMIT $2
                 )",
            )
            .bind(before)
            .bind(batch)
            .execute(&self.pool)
            .await
            .context("delete expired telemetry events")?
            .rows_affected();
            deleted += rows;
            // A partial batch was the last one.
            if rows == 0 || rows < u64::try_from(batch).unwrap_or(u64::MAX) {
                return Ok(deleted);
            }
        }
    }

    async fn recent_telemetry(
        &self,
        device_id: &str,
        limit: i64,
    ) -> anyhow::Result<Vec<TelemetryEventRecord>> {
        let rows: Vec<TelemetryEventRow> = sqlx::query_as(
            "SELECT id, timestamp_unix_ms, event_type, payload_json
             FROM telemetry_events
             WHERE device_id = $1
             ORDER BY timestamp_unix_ms DESC
             LIMIT $2",
        )
        .bind(device_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .context("load recent telemetry")?;
        rows.into_iter()
            .map(TelemetryEventRecord::try_from)
            .collect()
    }
}

fn decode_enrollment_receipt(
    json: &str,
) -> anyhow::Result<agentdesktop_proto::fleet::EnrollResponse> {
    let (device_id, client_certificate_pem, client_certificate_expires_at_unix_seconds) =
        serde_json::from_str::<(String, Vec<u8>, u64)>(json)
            .context("decode device enrollment receipt")?;
    Ok(agentdesktop_proto::fleet::EnrollResponse {
        device_id,
        client_certificate_pem,
        client_certificate_expires_at_unix_seconds,
    })
}

fn unix_time_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .try_into()
        .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, path::PathBuf};

    use agentdesktop_proto::fleet::{
        ConfigState, ConfigStatus, Discovery, Inventory, LocalModel, McpServer, ModelRuntime,
        ProgramScan, ProgramState, ProgramStatus, ScanState, Skill, TelemetryEvent, ToolUseEvent,
        telemetry_event,
    };

    use super::{DaemonConfigAuthor, Database, StoredAssignment, readable_name};

    #[test]
    fn each_database_runs_shared_and_its_own_migrations_once_per_version() {
        for (url, own, other) in [
            (
                "sqlite://controller.db",
                "admin audit sqlite",
                "admin audit postgres",
            ),
            (
                "postgres://localhost/controller",
                "admin audit postgres",
                "admin audit sqlite",
            ),
        ] {
            let migrator = super::migrator(url).unwrap();
            let descriptions: Vec<_> = migrator.iter().map(|m| m.description.as_ref()).collect();
            assert!(descriptions.contains(&"controller"), "{url}");
            assert!(descriptions.contains(&own), "{url}");
            assert!(!descriptions.contains(&other), "{url}");
            let mut versions: Vec<_> = migrator.iter().map(|m| m.version).collect();
            let count = versions.len();
            versions.dedup();
            assert_eq!(
                versions.len(),
                count,
                "{url} has two migrations with one version"
            );
        }
        assert!(super::migrator("mysql://localhost/controller").is_err());
    }

    fn program(program: &str, state: ScanState) -> ProgramScan {
        ProgramScan {
            program: program.to_owned(),
            state: state.into(),
            ..Default::default()
        }
    }

    /// A program whose scan found `discoveries`.
    fn found_program(program: &str, discoveries: Vec<Discovery>) -> ProgramScan {
        ProgramScan {
            discoveries,
            ..self::program(program, ScanState::Found)
        }
    }

    fn stale(program: &str, last_scanned_unix_seconds: u64, reason: &str) -> ProgramScan {
        ProgramScan {
            last_scanned_unix_seconds,
            reason: reason.to_owned(),
            ..self::program(program, ScanState::Stale)
        }
    }

    fn found(kind: &str, version: &str) -> Discovery {
        Discovery {
            kind: kind.to_owned(),
            version: version.to_owned(),
            path: format!("/bin/{kind}"),
            ..Default::default()
        }
    }

    #[test]
    fn program_discovery_is_bounded_like_program_status() {
        let inventory = |programs: Vec<ProgramScan>| Inventory {
            programs,
            ..Default::default()
        };
        assert!(
            super::validate_program_scans(&inventory(vec![
                stale("claude-code", 0, "timed out after 60s"),
                program("codex", ScanState::Found),
                program("grok", ScanState::NotFound),
            ]))
            .is_ok()
        );
        for invalid in [
            vec![program("", ScanState::Found)],
            vec![program("Cursor", ScanState::Found)],
            vec![program("cursor", ScanState::Unspecified)],
            vec![ProgramScan {
                state: 7,
                ..program("cursor", ScanState::Found)
            }],
            vec![stale("cursor", 0, &"x".repeat(513))],
            vec![
                program("cursor", ScanState::Found),
                program("cursor", ScanState::Found),
            ],
            vec![program("cursor", ScanState::Found); 33],
        ] {
            assert!(super::validate_program_scans(&inventory(invalid)).is_err());
        }
    }

    async fn stored(
        database: &Database,
    ) -> (Vec<(String, String)>, Vec<String>, super::DeviceDetail) {
        let device = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        let discoveries = device
            .discoveries
            .iter()
            .map(|discovery| (discovery.kind.clone(), discovery.version.clone()))
            .collect();
        let runtimes = device
            .model_runtimes
            .iter()
            .map(|runtime| runtime.kind.clone())
            .collect();
        (discoveries, runtimes, device)
    }

    fn pair(kind: &str, version: &str) -> (String, String) {
        (kind.to_owned(), version.to_owned())
    }

    #[tokio::test]
    async fn replaces_the_inventory_program_by_program() {
        let (database, path) = test_database("program-discovery").await;
        let ollama = ProgramScan {
            model_runtimes: vec![ModelRuntime {
                kind: "ollama".to_owned(),
                models: vec![LocalModel {
                    name: "qwen3:8b".to_owned(),
                }],
            }],
            ..program("ollama", ScanState::Found)
        };
        let report = |programs: Vec<ProgramScan>| Inventory {
            programs,
            ..Default::default()
        };
        database
            .replace_inventory(
                "device",
                &report(vec![
                    found_program("codex", vec![found("codex", "1")]),
                    found_program("cursor", vec![found("cursor", "1")]),
                    found_program("grok", vec![found("grok", "1")]),
                    ollama,
                ]),
            )
            .await
            .unwrap();
        let (discoveries, runtimes, device) = stored(&database).await;
        assert_eq!(
            discoveries,
            [pair("codex", "1"), pair("cursor", "1"), pair("grok", "1")]
        );
        assert_eq!(runtimes, ["ollama"]);
        let first_seen = device.discovery_programs[1]
            .last_scanned_at
            .expect("received");
        assert_eq!(database.stale_discovery_devices().await.unwrap(), 0);

        // After an agent restart: Cursor's and Ollama's scans do not finish
        // and the agent has no earlier one, so they report no entries; Codex
        // is gone; and Grok is not scanned by this agent at all.
        database
            .replace_inventory(
                "device",
                &report(vec![
                    program("codex", ScanState::NotFound),
                    stale("cursor", 0, "timed out after 60s"),
                    stale("ollama", 0, "still running from an earlier scan"),
                ]),
            )
            .await
            .unwrap();
        let (discoveries, runtimes, device) = stored(&database).await;
        // The stale programs keep their stored entries and when they were
        // last current; Codex's and Grok's are removed.
        assert_eq!(discoveries, [pair("cursor", "1")]);
        assert_eq!(runtimes, ["ollama"]);
        assert_eq!(
            device.discovery_programs,
            [
                super::ProgramScanRecord {
                    program: "codex".to_owned(),
                    state: "not_found".to_owned(),
                    last_scanned_at: device.discovery_programs[0].last_scanned_at,
                    reason: String::new(),
                },
                super::ProgramScanRecord {
                    program: "cursor".to_owned(),
                    state: "stale".to_owned(),
                    last_scanned_at: Some(first_seen),
                    reason: "timed out after 60s".to_owned(),
                },
                super::ProgramScanRecord {
                    program: "ollama".to_owned(),
                    state: "stale".to_owned(),
                    last_scanned_at: Some(first_seen),
                    reason: "still running from an earlier scan".to_owned(),
                },
            ]
        );
        assert_eq!(database.stale_discovery_devices().await.unwrap(), 1);

        // A stale program that reports entries from the agent's last finished
        // scan has them stored, with the agent's time.
        database
            .replace_inventory(
                "device",
                &report(vec![
                    program("codex", ScanState::NotFound),
                    ProgramScan {
                        discoveries: vec![found("cursor", "2")],
                        ..stale("cursor", 1_700_000_000, "timed out after 60s")
                    },
                    program("ollama", ScanState::NotFound),
                ]),
            )
            .await
            .unwrap();
        let (discoveries, runtimes, device) = stored(&database).await;
        assert_eq!(discoveries, [pair("cursor", "2")]);
        assert!(runtimes.is_empty());
        assert_eq!(
            device.discovery_programs[1].last_scanned_at,
            Some(1_700_000_000)
        );

        // A stale program never seen before has no time.
        database
            .replace_inventory(
                "device",
                &report(vec![stale("pi", 0, "timed out after 60s")]),
            )
            .await
            .unwrap();
        let (discoveries, _, device) = stored(&database).await;
        assert!(discoveries.is_empty());
        assert_eq!(device.discovery_programs[0].last_scanned_at, None);

        // Every scan finished: nothing is stale.
        database
            .replace_inventory("device", &report(vec![program("pi", ScanState::NotFound)]))
            .await
            .unwrap();
        assert_eq!(database.stale_discovery_devices().await.unwrap(), 0);

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    /// An agent that predates per-program scans sends only the flat lists,
    /// which replace everything stored.
    #[tokio::test]
    #[allow(deprecated)]
    async fn a_report_without_programs_replaces_every_entry() {
        let (database, path) = test_database("flat-inventory").await;
        database
            .replace_inventory(
                "device",
                &Inventory {
                    programs: vec![
                        stale("cursor", 0, "timed out after 60s"),
                        found_program("codex", vec![found("codex", "1")]),
                    ],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        database
            .replace_inventory(
                "device",
                &Inventory {
                    discoveries: vec![found("grok", "1")],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let (discoveries, _, device) = stored(&database).await;
        assert_eq!(discoveries, [pair("grok", "1")]);
        assert!(device.discovery_programs.is_empty());
        // The flat report's entries belong to no program, so the next
        // per-program report replaces them.
        database
            .replace_inventory(
                "device",
                &Inventory {
                    programs: vec![stale("grok", 0, "timed out after 60s")],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let (discoveries, _, _) = stored(&database).await;
        assert!(discoveries.is_empty());

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn persists_device_inventory_and_telemetry() {
        let path = std::env::temp_dir().join(format!(
            "agentdesktop-inventory-test-{}.db",
            std::process::id()
        ));
        let database = Database::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .expect("connect test database");
        let idp_claims = serde_json::Map::from_iter([
            ("sub".to_owned(), serde_json::json!("subject")),
            ("email".to_owned(), serde_json::json!("john@example.com")),
        ]);
        database
            .enroll_device("device", "host", "issuer", "subject", Some(&idp_claims))
            .await
            .expect("enroll device");
        let front_matter = BTreeMap::from([
            ("name", serde_json::json!("llm-research")),
            ("description", serde_json::json!("Compare gateways")),
        ]);
        database
            .replace_inventory(
                "device",
                &Inventory {
                    discoveries: vec![Discovery {
                        kind: "codex".to_owned(),
                        version: "1.0.0".to_owned(),
                        path: "/bin/codex".to_owned(),
                        mcp_servers: vec![McpServer {
                            name: "docs".to_owned(),
                            transport: "http".to_owned(),
                            url: "https://example.com/mcp".to_owned(),
                            enabled: true,
                            source: "/home/user/.codex/config.toml".to_owned(),
                            ..Default::default()
                        }],
                        skills: vec![Skill {
                            path: "/home/user/.codex/skills/llm-research/SKILL.md".to_owned(),
                            front_matter_json: serde_json::to_vec(&front_matter).unwrap(),
                        }],
                    }],
                    model_runtimes: vec![ModelRuntime {
                        kind: "ollama".to_owned(),
                        models: vec![LocalModel {
                            name: "qwen3:8b".to_owned(),
                        }],
                    }],
                    programs: Vec::new(),
                },
            )
            .await
            .expect("store inventory");
        database
            .insert_telemetry(
                "device",
                &TelemetryEvent {
                    timestamp_unix_ms: 1_700_000_000_000,
                    event: Some(telemetry_event::Event::ToolUse(ToolUseEvent {
                        client_id: "claude-code".to_owned(),
                        tool_name: "Bash".to_owned(),
                        tool_use_id: "tool-1".to_owned(),
                        input_json: serde_json::to_vec(&serde_json::json!({
                            "command": "cargo test"
                        }))
                        .unwrap(),
                    })),
                },
            )
            .await
            .expect("store telemetry");

        let device = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(device.discoveries[0].mcp_servers[0].name, "docs");
        assert_eq!(
            device.discoveries[0].skills[0].path,
            PathBuf::from("/home/user/.codex/skills/llm-research/SKILL.md")
        );
        assert_eq!(
            device.discoveries[0].skills[0].front_matter["name"],
            "llm-research"
        );
        assert_eq!(device.model_runtimes[0].kind, "ollama");
        assert_eq!(device.model_runtimes[0].models[0].name, "qwen3:8b");
        assert_eq!(device.recent_events.len(), 1);
        assert_eq!(device.recent_events[0].event_type, "tool.use");
        assert_eq!(device.recent_events[0].payload["toolName"], "Bash");
        let principal = database
            .device_principal("device")
            .await
            .expect("load device principal");
        assert_eq!(
            principal.user.unwrap().idp_claims["email"],
            "john@example.com"
        );

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_deleted_device_no_longer_exists() {
        let (database, path) = test_database("device-exists").await;
        assert!(database.device_exists("device").await.unwrap());
        assert!(!database.device_exists("other").await.unwrap());
        let mut transaction = database.pool.begin().await.unwrap();
        assert!(
            Database::delete_device(&mut transaction, "device")
                .await
                .unwrap()
        );
        transaction.commit().await.unwrap();
        assert!(!database.device_exists("device").await.unwrap());
        drop(database);
        let _ = std::fs::remove_file(path);
    }

    fn tool_use(timestamp_unix_ms: u64, input_json: Vec<u8>) -> TelemetryEvent {
        TelemetryEvent {
            timestamp_unix_ms,
            event: Some(telemetry_event::Event::ToolUse(ToolUseEvent {
                client_id: "claude-code".to_owned(),
                tool_name: "Bash".to_owned(),
                tool_use_id: String::new(),
                input_json,
            })),
        }
    }

    /// The device-reported times of `device_id`'s stored telemetry, oldest first.
    async fn telemetry_times(database: &Database, device_id: &str) -> Vec<i64> {
        sqlx::query_scalar(
            "SELECT timestamp_unix_ms FROM telemetry_events
             WHERE device_id = $1 ORDER BY timestamp_unix_ms",
        )
        .bind(device_id)
        .fetch_all(&database.pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn expiring_telemetry_deletes_only_events_received_before_the_cutoff() {
        let (database, path) = test_database("telemetry-expiry").await;
        // Received long ago, but dated in the future by the device.
        database
            .insert_telemetry_received_at("device", &tool_use(u64::MAX / 2, Vec::new()), 100)
            .await
            .unwrap();
        for received_at in [200, 300, 400, 500] {
            let timestamp = u64::try_from(received_at).unwrap();
            database
                .insert_telemetry_received_at(
                    "device",
                    &tool_use(timestamp, Vec::new()),
                    received_at,
                )
                .await
                .unwrap();
        }
        database
            .insert_telemetry_received_at("device", &tool_use(1000, Vec::new()), 1000)
            .await
            .unwrap();
        database
            .insert_telemetry("device", &tool_use(2000, Vec::new()))
            .await
            .unwrap();

        // In batches of two, so the last batch is partial.
        let deleted = database
            .delete_telemetry_received_before(1000, 2)
            .await
            .unwrap();

        assert_eq!(deleted, 5);
        assert_eq!(telemetry_times(&database, "device").await, [1000, 2000]);
        assert_eq!(
            database
                .delete_telemetry_received_before(1000, 2)
                .await
                .unwrap(),
            0
        );
        drop(database);
        let _ = std::fs::remove_file(path);
    }

    /// Runs against a PostgreSQL database named by `AGENTDESKTOP_TEST_POSTGRES_URL`,
    /// e.g. `postgres://postgres:test@127.0.0.1/postgres`.
    #[tokio::test]
    #[ignore = "needs AGENTDESKTOP_TEST_POSTGRES_URL"]
    async fn postgres_expires_telemetry_in_batches() {
        let url = std::env::var("AGENTDESKTOP_TEST_POSTGRES_URL")
            .expect("AGENTDESKTOP_TEST_POSTGRES_URL names a PostgreSQL database");
        let database = Database::connect(&url).await.unwrap();
        let device_id = uuid::Uuid::new_v4().to_string();
        database
            .enroll_device(&device_id, "host", "issuer", &device_id, None)
            .await
            .unwrap();
        for received_at in [100, 200, 300, 1000] {
            let timestamp = u64::try_from(received_at).unwrap();
            database
                .insert_telemetry_received_at(
                    &device_id,
                    &tool_use(timestamp, Vec::new()),
                    received_at,
                )
                .await
                .unwrap();
        }

        let deleted = database
            .delete_telemetry_received_before(1000, 2)
            .await
            .unwrap();

        assert!(deleted >= 3, "{deleted}");
        assert_eq!(telemetry_times(&database, &device_id).await, [1000]);
    }

    #[tokio::test]
    async fn telemetry_leaves_out_a_large_tool_input() {
        let (database, path) = test_database("telemetry-large-input").await;
        let large = serde_json::to_vec(&serde_json::json!({
            "command": "x".repeat(super::MAX_STORED_TOOL_INPUT_BYTES)
        }))
        .unwrap();
        database
            .insert_telemetry("device", &tool_use(1, large))
            .await
            .unwrap();
        let events = database.recent_telemetry("device", 10).await.unwrap();
        assert!(events[0].payload.get("toolInput").is_none());
        assert_eq!(events[0].payload["toolInputOmitted"], true);
        assert_eq!(events[0].payload["toolName"], "Bash");
        drop(database);
        let _ = std::fs::remove_file(path);
    }

    // --- Per-program configuration status -----------------------------------

    async fn test_database(name: &str) -> (Database, PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "agentdesktop-program-status-{name}-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let database = Database::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .expect("connect test database");
        database
            .enroll_device("device", "host", "issuer", "subject", None)
            .await
            .expect("enroll device");
        (database, path)
    }

    #[tokio::test]
    async fn daemon_config_revisions_are_conditional_and_append_only() {
        let (database, path) = test_database("daemon-config-revisions").await;
        let author = DaemonConfigAuthor {
            kind: "human".to_owned(),
            issuer: "https://idp.example".to_owned(),
            subject: "admin-1".to_owned(),
            client_id: None,
            display: Some("admin@example.com".to_owned()),
        };
        let first = database
            .insert_daemon_config_revision(
                0,
                "programs: {}\n",
                &[],
                &author,
                "Initial configuration",
            )
            .await
            .expect("insert initial revision")
            .expect("initial revision inserted");
        assert_eq!(first.summary.revision, 1);
        assert_eq!(
            first.summary.sha256,
            "1293e6277fd6f4b0db8d0b1630d758cb93e23df817c9fd3f2877b5f2639e18b1"
        );
        assert_eq!(
            first.summary.author.display.as_deref(),
            Some("admin@example.com")
        );

        assert!(
            database
                .insert_daemon_config_revision(0, "programs: {}\n", &[], &author, "")
                .await
                .expect("stale revision check")
                .is_none()
        );
        let second = database
            .insert_daemon_config_revision(
                1,
                "programs:\n  claudeCode: {}\n",
                &[],
                &author,
                "Enable",
            )
            .await
            .expect("insert second revision")
            .expect("second revision inserted");
        assert_eq!(second.summary.revision, 2);

        let history = database
            .list_daemon_config_revisions(None, 10)
            .await
            .expect("list history");
        assert_eq!(
            history
                .iter()
                .map(|revision| revision.revision)
                .collect::<Vec<_>>(),
            [2, 1]
        );
        assert!(
            database
                .daemon_config_revision(1)
                .await
                .expect("read old revision")
                .is_some()
        );

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_daemon_config_revision_keeps_its_assignments_in_order() {
        let (database, path) = test_database("daemon-config-assignments").await;
        let author = DaemonConfigAuthor {
            kind: "local".to_owned(),
            issuer: String::new(),
            subject: "test".to_owned(),
            client_id: None,
            display: None,
        };
        let assignment = |name: &str| StoredAssignment {
            name: name.to_owned(),
            selector: "device.bucket < 10".to_owned(),
            yaml: "programs: {}\n".to_owned(),
        };
        let yaml = "programs: {}\n";
        let mut assignments = vec![assignment("b"), assignment("a")];
        database
            .insert_daemon_config_revision(0, yaml, &assignments, &author, "")
            .await
            .unwrap()
            .expect("inserted");
        let latest = database.latest_daemon_config().await.unwrap().unwrap();
        assert_eq!(latest.assignments, assignments);

        // Only an identical set is unchanged: the order matters.
        let mut connection = database.pool().acquire().await.unwrap();
        for (expected, reorder) in [(None, false), (Some(2), true)] {
            if reorder {
                assignments.reverse();
            }
            let inserted = Database::insert_daemon_config_revision_in(
                &mut connection,
                1,
                yaml,
                &assignments,
                &author,
                "",
                true,
            )
            .await
            .unwrap();
            assert_eq!(inserted.map(|row| row.summary.revision), expected);
        }
        drop(connection);
        let first = database.daemon_config_revision(1).await.unwrap().unwrap();
        assert_eq!(first.assignments[0].name, "b");

        // A revision stored before the column existed has no assignments.
        sqlx::query(
            "INSERT INTO daemon_config_revisions (
                 revision, yaml, sha256, created_at, author_kind, author_issuer, author_subject
             ) VALUES (3, 'programs: {}', '', 0, 'local', '', 'test')",
        )
        .execute(database.pool())
        .await
        .unwrap();
        let latest = database.latest_daemon_config().await.unwrap().unwrap();
        assert!(latest.assignments.is_empty());

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn concurrent_daemon_config_saves_from_one_base_have_one_winner() {
        let (database, path) = test_database("daemon-config-concurrent").await;
        let author = DaemonConfigAuthor {
            kind: "human".to_owned(),
            issuer: "https://idp.example".to_owned(),
            subject: "admin-1".to_owned(),
            client_id: None,
            display: None,
        };
        database
            .insert_daemon_config_revision(0, "programs: {}\n", &[], &author, "")
            .await
            .expect("seed first revision")
            .expect("first revision inserted");

        let (left, right) = tokio::join!(
            database.insert_daemon_config_revision(
                1,
                "programs:\n  claudeCode: {}\n",
                &[],
                &author,
                "left"
            ),
            database.insert_daemon_config_revision(
                1,
                "programs:\n  codex: {}\n",
                &[],
                &author,
                "right"
            )
        );
        let left = left.expect("left save");
        let right = right.expect("right save");
        assert_eq!(
            usize::from(left.is_some()) + usize::from(right.is_some()),
            1
        );
        assert_eq!(
            database
                .list_daemon_config_revisions(None, 10)
                .await
                .unwrap()
                .len(),
            2
        );

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn readable_name_prefers_email_then_username_then_name() {
        let all = r#"{"email":"a@x.io","preferred_username":"alex","name":"Alex A"}"#;
        assert_eq!(readable_name(all).as_deref(), Some("a@x.io"));
        let no_email = r#"{"preferred_username":"alex","name":"Alex A"}"#;
        assert_eq!(readable_name(no_email).as_deref(), Some("alex"));
        assert_eq!(
            readable_name(r#"{"name":"Alex A"}"#).as_deref(),
            Some("Alex A")
        );
    }

    #[test]
    fn readable_name_skips_empty_and_non_string_claims_and_bad_json() {
        // An empty email must fall through to the next claim, not win.
        let empty_email = r#"{"email":"","preferred_username":"alex"}"#;
        assert_eq!(readable_name(empty_email).as_deref(), Some("alex"));
        // A non-string claim is ignored rather than rendered.
        assert_eq!(
            readable_name(r#"{"email":42,"name":"Alex"}"#).as_deref(),
            Some("Alex")
        );
        assert_eq!(readable_name(r#"{"email":["a@x.io"]}"#), None);
        assert_eq!(readable_name("{}"), None);
        assert_eq!(readable_name("not json"), None);
        assert_eq!(readable_name(""), None);
    }

    #[tokio::test]
    async fn the_device_list_and_detail_name_who_enrolled_the_device() {
        let (database, path) = test_database("owner-name").await;
        let claims = serde_json::Map::from_iter([
            ("sub".to_owned(), serde_json::json!("subject-2")),
            ("email".to_owned(), serde_json::json!("alex@example.com")),
            ("groups".to_owned(), serde_json::json!(["admins"])),
        ]);
        database
            .enroll_device("owned", "owned-host", "issuer", "subject-2", Some(&claims))
            .await
            .expect("enroll a device with claims");

        let devices = database.list_devices().await.expect("list devices");
        let owned = devices
            .iter()
            .find(|d| d.id == "owned")
            .expect("owned device");
        assert_eq!(owned.enrolled_by_name.as_deref(), Some("alex@example.com"));
        // The device enrolled with no claims shows no owner, not an error.
        let unowned = devices
            .iter()
            .find(|d| d.id == "device")
            .expect("unowned device");
        assert_eq!(unowned.enrolled_by_name, None);

        let detail = database
            .get_device("owned")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(
            detail.device.enrolled_by_name.as_deref(),
            Some("alex@example.com")
        );

        // Only the derived name is returned: the raw claims (groups, sub, ...) never are.
        let json = serde_json::to_string(&devices).expect("serialize");
        assert!(json.contains("alex@example.com"));
        assert!(
            !json.contains("admins"),
            "raw claims must not reach the API: {json}"
        );
        assert!(!json.contains("idp_claims"), "claims column leaked: {json}");

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn the_device_list_and_detail_show_the_labels_of_the_last_hello() {
        let (database, path) = test_database("labels").await;
        let hello = |labels: &[(&str, &str)]| agentdesktop_proto::fleet::Hello {
            device_id: "device".to_owned(),
            hostname: "host".to_owned(),
            os: "macos".to_owned(),
            architecture: "aarch64".to_owned(),
            agent_version: "1.0.0".to_owned(),
            labels: labels
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        };
        fn labels(device: &super::DeviceSummary) -> Vec<(&str, &str)> {
            device
                .labels
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect()
        }

        let devices = database.list_devices().await.expect("list devices");
        assert!(devices[0].labels.is_empty(), "no hello yet");

        database
            .update_hello(
                "device",
                &hello(&[("ring", "pilot"), ("department", "Engineering")]),
            )
            .await
            .expect("store hello");
        let devices = database.list_devices().await.expect("list devices");
        assert_eq!(
            labels(&devices[0]),
            [("department", "Engineering"), ("ring", "pilot")]
        );
        let detail = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(
            labels(&detail.device),
            [("department", "Engineering"), ("ring", "pilot")]
        );
        let json = serde_json::to_value(&detail).expect("serialize");
        assert_eq!(
            json["labels"],
            serde_json::json!({ "department": "Engineering", "ring": "pilot" })
        );
        let stored = database.device_hello("device").await.expect("load hello");
        assert_eq!(
            stored,
            hello(&[("ring", "pilot"), ("department", "Engineering")])
        );

        // A daemon that predates labels, or whose labels were removed, sends none.
        database
            .update_hello("device", &hello(&[]))
            .await
            .expect("store hello");
        let detail = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        assert!(detail.device.labels.is_empty());
        assert_eq!(
            database.device_hello("device").await.expect("load hello"),
            hello(&[])
        );

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn the_device_list_and_detail_name_the_configuration_last_sent() {
        let (database, path) = test_database("daemon-config-name").await;
        let devices = database.list_devices().await.expect("list devices");
        assert_eq!(devices[0].daemon_config_name, None, "nothing sent yet");

        for name in ["pilot", "default"] {
            database
                .set_device_daemon_config_name("device", name)
                .await
                .expect("record the name");
            let devices = database.list_devices().await.expect("list devices");
            assert_eq!(devices[0].daemon_config_name.as_deref(), Some(name));
            let detail = database
                .get_device("device")
                .await
                .expect("load device")
                .expect("device exists");
            let json = serde_json::to_value(&detail).expect("serialize");
            assert_eq!(json["daemon_config_name"], name);
        }
        // An unknown device is not an error: it may have been deleted.
        database
            .set_device_daemon_config_name("deleted", "pilot")
            .await
            .expect("record the name of a deleted device");

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn the_device_list_and_detail_name_the_enrollment_token() {
        use crate::{
            enrollment_token::EnrollmentToken,
            oidc::{CompletedEnrollment, EnrollmentCredential},
        };

        let (database, path) = test_database("enrollment-token").await;
        let claims = crate::enrollment_token::tests::claims(serde_json::json!({
            "iss": "jamf",
            "jti": "batch-1",
            "department": "Engineering",
        }));
        Database::finish_enrollment(
            &mut database.pool().acquire().await.unwrap(),
            &CompletedEnrollment {
                hostname: "kiosk".to_owned(),
                credential: EnrollmentCredential::Token(EnrollmentToken {
                    issuer: "jamf".to_owned(),
                    id: "batch-1".to_owned(),
                    claims: claims.clone(),
                }),
            },
            &agentdesktop_proto::fleet::EnrollResponse {
                device_id: "token-device".to_owned(),
                client_certificate_pem: b"certificate".to_vec(),
                client_certificate_expires_at_unix_seconds: 1,
            },
        )
        .await
        .expect("enroll a device with a token");

        let devices = database.list_devices().await.expect("list devices");
        let token_device = devices
            .iter()
            .find(|d| d.id == "token-device")
            .expect("token-enrolled device");
        assert_eq!(
            token_device.enrollment_token_issuer.as_deref(),
            Some("jamf")
        );
        assert_eq!(token_device.enrollment_token_id.as_deref(), Some("batch-1"));
        let user_device = devices
            .iter()
            .find(|d| d.id == "device")
            .expect("user-enrolled device");
        assert_eq!(user_device.enrollment_token_issuer, None);
        assert_eq!(user_device.enrollment_token_id, None);
        assert_eq!(user_device.enrollment_token_claims, None);

        let detail = database
            .get_device("token-device")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(
            detail.device.enrollment_token_issuer.as_deref(),
            Some("jamf")
        );
        assert_eq!(
            detail.device.enrollment_token_id.as_deref(),
            Some("batch-1")
        );
        assert_eq!(
            detail.device.enrollment_token_claims.as_ref(),
            Some(&claims)
        );
        let json = serde_json::to_value(&detail).expect("serialize");
        assert_eq!(json["enrollment_token_claims"]["department"], "Engineering");

        let principal = database
            .device_principal("token-device")
            .await
            .expect("load principal");
        assert_eq!(principal.enrollment_token.expect("token").claims, claims);

        // A device enrolled before the claims were kept has none.
        sqlx::query(
            "UPDATE devices SET enrollment_token_claims_json = NULL WHERE id = 'token-device'",
        )
        .execute(database.pool())
        .await
        .expect("clear the claims");
        let principal = database
            .device_principal("token-device")
            .await
            .expect("load principal");
        assert!(principal.enrollment_token.expect("token").claims.is_empty());

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn the_device_list_tells_a_signed_in_user_from_who_enrolled_the_device() {
        let (database, path) = test_database("token-user").await;
        sqlx::query("UPDATE devices SET enrollment_token_issuer = 'operator' WHERE id = 'device'")
            .execute(database.pool())
            .await
            .expect("mark the device as enrolled with a token");
        let user = crate::oidc::EnrolledUser {
            issuer: "issuer".to_owned(),
            subject: "subject-3".to_owned(),
            idp_claims: serde_json::Map::from_iter([(
                "email".to_owned(),
                serde_json::json!("sam@example.com"),
            )]),
        };
        database
            .set_device_user("device", Some(&user))
            .await
            .expect("sign in a user");

        let devices = database.list_devices().await.expect("list devices");
        assert_eq!(
            devices[0].enrollment_token_issuer.as_deref(),
            Some("operator")
        );
        assert_eq!(
            devices[0].enrolled_by_name.as_deref(),
            Some("sam@example.com")
        );

        database
            .set_device_user("device", None)
            .await
            .expect("sign the user out");
        let detail = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(
            detail.device.enrollment_token_issuer.as_deref(),
            Some("operator")
        );
        assert_eq!(detail.device.enrolled_by_name, None);

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_device_with_unreadable_stored_claims_still_lists() {
        let (database, path) = test_database("bad-claims").await;
        sqlx::query("UPDATE devices SET idp_claims_json = 'not json' WHERE id = 'device'")
            .execute(database.pool())
            .await
            .expect("corrupt the stored claims");
        let devices = database.list_devices().await.expect("list must not fail");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].enrolled_by_name, None);

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    fn program_status(program: &str, state: ProgramState, detail: &str) -> ProgramStatus {
        ProgramStatus {
            program: program.to_owned(),
            state: state.into(),
            detail: detail.to_owned(),
        }
    }

    fn config_status(programs: Vec<ProgramStatus>, programs_reported: bool) -> ConfigStatus {
        ConfigStatus {
            revision: 1,
            state: ConfigState::Applied.into(),
            error: String::new(),
            programs,
            programs_reported,
        }
    }

    #[tokio::test]
    async fn program_status_rows_are_stored_replaced_and_ordered_by_position() {
        let (database, path) = test_database("stores-and-replaces").await;

        database
            .update_config_status(
                "device",
                &config_status(
                    vec![
                        program_status(
                            "vscode",
                            ProgramState::Conflict,
                            "conflict at settings.json",
                        ),
                        program_status("claude-code", ProgramState::Applied, ""),
                    ],
                    true,
                ),
            )
            .await
            .expect("store the first report");
        let device = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(
            device
                .programs
                .iter()
                .map(|program| program.program.as_str())
                .collect::<Vec<_>>(),
            vec!["vscode", "claude-code"],
            "rows come back ordered by position, the order they were reported in"
        );

        // A program missing from the next report is deleted, not left stale.
        database
            .update_config_status(
                "device",
                &config_status(
                    vec![program_status("claude-code", ProgramState::Unchanged, "")],
                    true,
                ),
            )
            .await
            .expect("store the second report");
        let device = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(
            device
                .programs
                .iter()
                .map(|program| program.program.as_str())
                .collect::<Vec<_>>(),
            vec!["claude-code"],
            "vscode was replaced away, not appended to"
        );

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn an_opted_out_program_reads_back_by_name() {
        let (database, path) = test_database("opted-out").await;

        database
            .update_config_status(
                "device",
                &config_status(
                    vec![program_status("codex", ProgramState::OptedOut, "")],
                    true,
                ),
            )
            .await
            .expect("store the report");
        let device = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(device.programs[0].state, "opted_out");

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn programs_reported_is_none_without_a_status_and_the_stored_flag_once_one_exists() {
        let (database, path) = test_database("programs-reported").await;

        let device = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(
            device.programs_reported, None,
            "no configuration status has been reported yet"
        );

        database
            .update_config_status("device", &config_status(Vec::new(), false))
            .await
            .expect("store a status without per-program reporting");
        let device = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(
            device.programs_reported,
            Some(false),
            "an old agent's status carries no programs"
        );

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn update_config_status_rejects_out_of_bounds_program_status() {
        let (database, path) = test_database("bounds-rejected").await;

        let too_many = (0..33)
            .map(|index| program_status(&format!("program-{index}"), ProgramState::Applied, ""))
            .collect();
        assert!(
            database
                .update_config_status("device", &config_status(too_many, true))
                .await
                .is_err(),
            "more than 32 programs must be rejected"
        );

        assert!(
            database
                .update_config_status(
                    "device",
                    &config_status(
                        vec![program_status("Not-Valid", ProgramState::Applied, "")],
                        true
                    ),
                )
                .await
                .is_err(),
            "a program outside [a-z0-9-] must be rejected"
        );

        assert!(
            database
                .update_config_status(
                    "device",
                    &config_status(
                        vec![program_status(&"a".repeat(65), ProgramState::Applied, "")],
                        true
                    ),
                )
                .await
                .is_err(),
            "a program longer than 64 bytes must be rejected"
        );

        assert!(
            database
                .update_config_status(
                    "device",
                    &config_status(
                        vec![program_status(
                            "claude-code",
                            ProgramState::Applied,
                            &"x".repeat(2049)
                        )],
                        true
                    ),
                )
                .await
                .is_err(),
            "a detail longer than 2048 bytes must be rejected"
        );

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn unknown_program_state_round_trips_as_unspecified() {
        let (database, path) = test_database("unknown-state").await;

        let mut status = program_status("claude-code", ProgramState::Applied, "");
        status.state = 99; // Not a defined ProgramState value.
        database
            .update_config_status("device", &config_status(vec![status], true))
            .await
            .expect("store a status with a future/unknown state");

        let device = database
            .get_device("device")
            .await
            .expect("load device")
            .expect("device exists");
        assert_eq!(device.programs[0].state, "unspecified");

        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn program_status_rows_cascade_on_device_delete() {
        let (database, path) = test_database("cascade-delete").await;
        database
            .update_config_status(
                "device",
                &config_status(
                    vec![program_status("claude-code", ProgramState::Applied, "")],
                    true,
                ),
            )
            .await
            .expect("store a report");

        let count_rows = || async {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM device_program_status WHERE device_id = $1",
            )
            .bind("device")
            .fetch_one(&database.pool)
            .await
            .expect("count device_program_status rows")
        };
        assert_eq!(count_rows().await, 1);

        assert!(
            Database::delete_device(&mut database.pool().acquire().await.unwrap(), "device")
                .await
                .expect("delete device")
        );
        assert_eq!(
            count_rows().await,
            0,
            "device_program_status cascades on device delete"
        );

        drop(database);
        let _ = std::fs::remove_file(path);
    }
}
