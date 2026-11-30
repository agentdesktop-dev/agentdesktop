//! Append-only storage for controller audit events.
//!
//! The controller has no code that updates or deletes audit rows, and triggers
//! from the `0007_admin_audit_*` migrations reject `UPDATE` and `DELETE` (and
//! `TRUNCATE` on PostgreSQL, and on SQLite an insert that would replace a row),
//! so a bug, a manual query or an SQL injection elsewhere cannot edit the
//! history. The table owner can still drop the
//! triggers; the copy streamed to the SIEM is the tamper-resistant record.
//!
//! `seq` orders events for the Audit page and its API. It is unique and
//! increasing but may have gaps (PostgreSQL identity values are not reused after
//! a failed insert), so it says nothing about missing events. Gap detection is
//! the SIEM's job, using the stream counter in `crate::audit`.

use anyhow::Context;

use super::Database;

/// A stored event; it serializes as the event with its `seq` added, as the
/// audit API serves it.
#[derive(Clone, Debug, serde::Serialize)]
pub struct AuditRow {
    pub seq: i64,
    #[serde(flatten)]
    pub event: serde_json::Map<String, serde_json::Value>,
}

impl Database {
    /// Appends one event and returns its `seq`, which the database assigns. When
    /// the event records a change, pass that change's transaction so the two
    /// commit together.
    pub async fn append_audit_event(
        connection: &mut sqlx::AnyConnection,
        id: &str,
        event_json: &str,
    ) -> anyhow::Result<i64> {
        sqlx::query_scalar(
            "INSERT INTO admin_audit_events (id, event_json) VALUES ($1, $2) RETURNING seq",
        )
        .bind(id)
        .bind(event_json)
        .fetch_one(connection)
        .await
        .context("append admin audit event")
    }

    /// Newest events first, strictly older than `before` when given.
    ///
    /// On PostgreSQL, `seq` is assigned at insert, not at commit, so a
    /// transaction can commit an event below `seq`s that are already visible. A
    /// traversal whose `before` has moved past that `seq` skips the event; it
    /// shows up when the listing is read again from the start. SQLite has one
    /// writer at a time, so it does not happen there.
    pub async fn list_audit_events(
        &self,
        before: Option<i64>,
        limit: i64,
    ) -> anyhow::Result<Vec<AuditRow>> {
        let rows: Vec<(i64, String)> = sqlx::query_as(
            "SELECT seq, event_json FROM admin_audit_events
             WHERE seq < $1 ORDER BY seq DESC LIMIT $2",
        )
        .bind(before.unwrap_or(i64::MAX))
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .context("list admin audit events")?;
        rows.into_iter()
            .map(|(seq, event_json)| {
                let event =
                    serde_json::from_str(&event_json).context("parse stored admin audit event")?;
                Ok(AuditRow { seq, event })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use crate::database::Database;

    async fn database() -> (Database, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("audit-log-{}.db", uuid::Uuid::new_v4()));
        let database = Database::connect(&format!("sqlite://{}?mode=rwc", path.display()))
            .await
            .unwrap();
        (database, path)
    }

    async fn append(database: &Database, id: &str, event_json: &str) -> i64 {
        Database::append_audit_event(
            &mut database.pool().acquire().await.unwrap(),
            id,
            event_json,
        )
        .await
        .unwrap()
    }

    async fn stored_seqs(database: &Database) -> Vec<i64> {
        sqlx::query_scalar("SELECT seq FROM admin_audit_events ORDER BY seq")
            .fetch_all(database.pool())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn appends_number_events_in_order_and_list_newest_first() {
        let (database, path) = database().await;
        assert_eq!(append(&database, "a", r#"{"n":1}"#).await, 1);
        assert_eq!(append(&database, "b", r#"{"n":2}"#).await, 2);
        let listed = database.list_audit_events(None, 10).await.unwrap();
        assert_eq!(listed.iter().map(|row| row.seq).collect::<Vec<_>>(), [2, 1]);
        let older = database.list_audit_events(Some(2), 10).await.unwrap();
        assert_eq!(older.len(), 1);
        assert_eq!(older[0].event["n"], 1);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn rows_cannot_be_updated_deleted_or_replaced() {
        let (database, path) = database().await;
        append(&database, "a", r#"{"n":1}"#).await;
        for statement in [
            "UPDATE admin_audit_events SET event_json = '{\"n\":2}'",
            "DELETE FROM admin_audit_events",
            // Replacing by `seq`, then by `id`.
            "INSERT OR REPLACE INTO admin_audit_events (seq, id, event_json)
             VALUES (1, 'other', '{\"n\":2}')",
            "INSERT OR REPLACE INTO admin_audit_events (id, event_json) VALUES ('a', '{\"n\":2}')",
        ] {
            let error = sqlx::query(statement)
                .execute(database.pool())
                .await
                .unwrap_err();
            assert!(error.to_string().contains("append-only"), "{error}");
        }
        let listed = database.list_audit_events(None, 10).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].event["n"], 1);
        std::fs::remove_file(path).unwrap();
    }

    /// Runs against a PostgreSQL database named by `AGENTDESKTOP_TEST_POSTGRES_URL`,
    /// e.g. `postgres://postgres:test@127.0.0.1/postgres`.
    #[tokio::test]
    #[ignore = "needs AGENTDESKTOP_TEST_POSTGRES_URL"]
    async fn postgres_log_is_append_only() {
        let url = std::env::var("AGENTDESKTOP_TEST_POSTGRES_URL")
            .expect("AGENTDESKTOP_TEST_POSTGRES_URL names a PostgreSQL database");
        let database = Database::connect(&url).await.unwrap();
        let before = stored_seqs(&database).await;
        let seq = append(&database, &uuid::Uuid::new_v4().to_string(), r#"{"n":1}"#).await;
        assert!(before.iter().all(|&earlier| earlier < seq));
        for statement in [
            "UPDATE admin_audit_events SET event_json = '{}'",
            "DELETE FROM admin_audit_events",
            "TRUNCATE admin_audit_events",
        ] {
            let error = sqlx::query(statement)
                .execute(database.pool())
                .await
                .unwrap_err();
            assert!(error.to_string().contains("append-only"), "{error}");
        }

        // A change and its completion commit together, or not at all.
        use crate::audit::{Actor, AuditEvent, AuditLog, ChangeError, EventKind, Outcome};
        let (audit, _) = AuditLog::in_memory(database.clone());
        let device_id = uuid::Uuid::new_v4().to_string();
        let attempt = || {
            AuditEvent::new(
                EventKind::ActionAttempted,
                Actor::device(&device_id),
                Outcome::Authorized,
            )
        };
        let count = || async { stored_seqs(&database).await.len() };
        let stored = count().await;
        let id = device_id.clone();
        audit
            .mutate(attempt(), move |mut transaction| async move {
                sqlx::query("INSERT INTO devices (id, hostname, created_at) VALUES ($1, 'h', 0)")
                    .bind(id)
                    .execute(&mut *transaction)
                    .await?;
                Ok((transaction, (), Outcome::Succeeded))
            })
            .await
            .unwrap();
        assert_eq!(count().await, stored + 1);
        assert!(database.get_device(&device_id).await.unwrap().is_some());
        let rolled_back: Result<(), ChangeError> = audit
            .mutate(attempt(), |mut transaction| async move {
                sqlx::query("DELETE FROM devices WHERE hostname = 'h'")
                    .execute(&mut *transaction)
                    .await?;
                anyhow::bail!("change failed after deleting")
            })
            .await;
        assert!(matches!(rolled_back, Err(ChangeError::Failed(_))));
        assert!(database.get_device(&device_id).await.unwrap().is_some());
        // Only the failed completion, recorded on its own.
        assert_eq!(count().await, stored + 2);
    }
}
