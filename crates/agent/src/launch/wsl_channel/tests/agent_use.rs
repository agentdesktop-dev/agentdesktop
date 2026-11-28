//! What the daemon logs of the distro's ssh agent use that the helper
//! reports: it is the helper's word, marked as such, in one line, and the
//! helper cannot dress it up as anything else.

use super::*;
use crate::launch::ssh::test_support::{capture_logs, field, fields};

const MARKER: &str = "as its helper reports";

/// Sends `report`, then `started` and waits for its answer: the daemon
/// handles reports in order, so what it logs for `report` is logged by then.
async fn reported(
    report: serde_json::Value,
) -> (
    crate::launch::ssh::test_support::LogCapture,
    Served,
    tracing::subscriber::DefaultGuard,
) {
    let (logs, guard) = capture_logs();
    let mut s = served(1 << 16).await;
    s.raw.send(&wire::report(&report)).await;
    s.raw.send(&wire::report(&started_report())).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    (logs, s, guard)
}

fn agent_use(op: &str, key: &str, decision: &str) -> serde_json::Value {
    serde_json::json!({"agentUse": {"op": op, "key": key, "decision": decision}})
}

fn the_line(logs: &crate::launch::ssh::test_support::LogCapture) -> String {
    let lines = logs.lines_with(MARKER);
    assert_eq!(lines.len(), 1, "{lines:?}");
    lines.into_iter().next().unwrap()
}

#[tokio::test(start_paused = true)]
async fn an_agent_use_report_is_logged_with_source_distro_and_what_the_helper_reported() {
    let (logs, _s, _guard) = reported(agent_use("sign_request", "SHA256:abc123", "allow")).await;
    let line = the_line(&logs);
    assert_eq!(field(&line, "source").as_deref(), Some("distro"), "{line}");
    assert_eq!(field(&line, "launch_id").as_deref(), Some(LAUNCH), "{line}");
    assert_eq!(
        field(&line, "key").as_deref(),
        Some("SHA256:abc123"),
        "{line}"
    );
    assert_eq!(field(&line, "decision").as_deref(), Some("allow"), "{line}");
    let op = field(&line, "op_name").or_else(|| field(&line, "op"));
    assert_eq!(op.as_deref(), Some("sign_request"), "{line}");
}

#[tokio::test(start_paused = true)]
async fn an_agent_use_report_is_cleaned_of_control_characters_and_stays_one_line() {
    let hostile = agent_use(
        "sign\nrequest\u{1b}[2J",
        "SHA256:ab\r\ncd\0ef\u{7f}\u{85}gh",
        "al\tlow\n2026-01-01T00:00:00Z  INFO forged line",
    );
    let (logs, _s, _guard) = reported(hostile).await;
    let text = logs.text();
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "a control character reached the log: {text:?}"
    );
    // Every line of the log starts like an event (a timestamp): the
    // hostile text did not start a line of its own.
    for line in text.lines().filter(|line| !line.is_empty()) {
        assert!(
            line.starts_with(|c: char| c.is_ascii_digit()),
            "a line that is no event: {line:?}"
        );
    }
    assert_eq!(logs.lines_with(MARKER).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_helper_cannot_make_the_daemon_log_a_distro_sign_as_a_windows_one() {
    let forged = serde_json::json!({"agentUse": {
        "op": "sign_request",
        "key": "SHA256:abc source=windows session=other launch_id=ffffffffffffffff",
        "decision": "allow",
        "source": "windows",
        "session": "other",
        "launch_id": "ffffffffffffffff",
        "op_name": "sign_request",
    }});
    let (logs, _s, _guard) = reported(forged).await;
    let line = the_line(&logs);
    assert_eq!(field(&line, "source").as_deref(), Some("distro"), "{line}");
    assert_eq!(field(&line, "launch_id").as_deref(), Some(LAUNCH), "{line}");
    let parsed = fields(&line);
    assert!(
        !parsed
            .iter()
            .any(|(name, value)| name == "session" && value == "other"),
        "{line}"
    );
    assert!(
        !parsed.iter().any(|(_, value)| value == "windows"),
        "{line}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_agent_use_report_is_not_answered() {
    let mut s = served(1 << 16).await;
    s.raw
        .send(&wire::report(&agent_use(
            "request_identities",
            "-",
            "allow",
        )))
        .await;
    let answered = s.raw.until(SECOND, |got| got.frame_type == 7).await;
    assert!(answered.is_none(), "{answered:?}");
}

#[tokio::test(start_paused = true)]
async fn malformed_agent_use_reports_do_not_end_the_channel() {
    let mut s = served(1 << 16).await;
    for report in [
        serde_json::json!({"agentUse": 5}),
        serde_json::json!({"agentUse": null}),
        serde_json::json!({"agentUse": []}),
        serde_json::json!({"agentUse": {"op": {"nested": true}}}),
        agent_use(&"x".repeat(15_000), "-", "allow"),
    ] {
        s.raw.send(&wire::report(&report)).await;
    }
    s.raw.send(&wire::report(&started_report())).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    assert!(!s.end.is_finished(), "the channel ended");
}
