//! Deletes telemetry events older than `telemetry.retention`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::{info, warn};

use crate::database::Database;

/// How often expired events are deleted.
const INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Rows deleted per statement.
const BATCH: i64 = 10_000;

/// Deletes the telemetry events stored more than `retention` ago, at startup
/// and then every hour. Does nothing when `retention` is `None`: events are
/// kept forever.
pub(crate) fn spawn(database: Database, retention: Option<Duration>) {
    let Some(retention) = retention else {
        return;
    };
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            match expire(&database, retention, SystemTime::now()).await {
                Ok(0) => {}
                Ok(deleted) => info!(deleted, "deleted telemetry events past telemetry.retention"),
                Err(error) => {
                    warn!(error = %format!("{error:#}"), "telemetry retention cleanup failed");
                }
            }
        }
    });
}

/// Deletes the telemetry events stored more than `retention` before `now`.
async fn expire(database: &Database, retention: Duration, now: SystemTime) -> anyhow::Result<u64> {
    let Some(cutoff) = now
        .checked_sub(retention)
        .and_then(|cutoff| cutoff.duration_since(UNIX_EPOCH).ok())
    else {
        // The retention reaches back before 1970: nothing is that old.
        return Ok(0);
    };
    let cutoff = i64::try_from(cutoff.as_secs()).unwrap_or(i64::MAX);
    database
        .delete_telemetry_received_before(cutoff, BATCH)
        .await
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use agentdesktop_proto::fleet::{SessionNewEvent, TelemetryEvent, telemetry_event};

    use crate::database::Database;

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    async fn database_with_an_event(name: &str) -> (Database, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "agentdesktop-telemetry-retention-{name}-{}-{}.db",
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
        database
            .insert_telemetry(
                "device",
                &TelemetryEvent {
                    timestamp_unix_ms: 1,
                    event: Some(telemetry_event::Event::SessionNew(SessionNewEvent {
                        client_id: "claude-code".to_owned(),
                        session_id: "session".to_owned(),
                    })),
                },
            )
            .await
            .unwrap();
        (database, path)
    }

    async fn stored(database: &Database) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM telemetry_events")
            .fetch_one(database.pool())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn an_event_is_deleted_only_once_it_is_older_than_the_retention() {
        let (database, path) = database_with_an_event("expire").await;
        let now = SystemTime::now();

        assert_eq!(super::expire(&database, DAY, now).await.unwrap(), 0);
        assert_eq!(
            super::expire(&database, Duration::MAX, now).await.unwrap(),
            0,
            "a retention longer than the epoch keeps everything"
        );
        assert_eq!(stored(&database).await, 1);

        assert_eq!(
            super::expire(&database, DAY, now + 2 * DAY).await.unwrap(),
            1
        );
        assert_eq!(stored(&database).await, 0);
        drop(database);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn the_task_deletes_expired_events_only_when_retention_is_set() {
        let (database, path) = database_with_an_event("task").await;
        // The event was stored at least a second ago once this passes.
        tokio::time::sleep(Duration::from_millis(1100)).await;

        super::spawn(database.clone(), None);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(stored(&database).await, 1, "kept without a retention");

        super::spawn(database.clone(), Some(Duration::from_millis(1)));
        let mut waited = Duration::ZERO;
        while stored(&database).await != 0 {
            assert!(
                waited < Duration::from_secs(10),
                "the event was not deleted"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
            waited += Duration::from_millis(50);
        }
        drop(database);
        let _ = std::fs::remove_file(path);
    }
}
