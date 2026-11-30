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

#[tokio::test(start_paused = true)]
async fn a_sign_after_twenty_lists_in_the_same_second_is_still_logged() {
    let (logs, guard) = capture_logs();
    let mut s = served(1 << 16).await;
    let mut burst = Vec::new();
    for _ in 0..25 {
        burst.extend(wire::report(&agent_use("request_identities", "-", "allow")));
    }
    burst.extend(wire::report(&agent_use(
        "sign_request",
        "SHA256:signed",
        "allow",
    )));
    burst.extend(wire::report(&started_report()));
    s.raw.send(&burst).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    let signs: Vec<String> = logs
        .lines_with(MARKER)
        .into_iter()
        .filter(|line| field(line, "op_name").as_deref() == Some("sign_request"))
        .collect();
    assert_eq!(signs.len(), 1, "{}", logs.text());
    assert_eq!(field(&signs[0], "key").as_deref(), Some("SHA256:signed"));
    drop(guard);
}

#[tokio::test(start_paused = true)]
async fn reports_not_logged_are_counted_when_the_channel_ends() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 16).await;
    let mut burst = Vec::new();
    for _ in 0..25 {
        burst.extend(wire::report(&agent_use("request_identities", "-", "allow")));
    }
    burst.extend(wire::report(&started_report()));
    s.raw.send(&burst).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    drop(s.raw);
    tokio::time::timeout(5 * SECOND, s.end)
        .await
        .expect("the channel did not end")
        .unwrap();
    let skipped = logs.lines_with("reports not logged");
    assert_eq!(skipped.len(), 1, "{}", logs.text());
    assert_eq!(field(&skipped[0], "skipped").as_deref(), Some("5"));
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_agent_use_reports_does_not_crowd_out_the_end_of_the_launch() {
    let mut s = served(1 << 20).await;
    let mut burst = Vec::new();
    for _ in 0..200 {
        burst.extend(wire::report(&agent_use("request_identities", "-", "allow")));
    }
    for _ in 0..100 {
        burst.extend(wire::report(&agent_use(
            "sign_request",
            "SHA256:x",
            "allow",
        )));
    }
    burst.extend(wire::report(&ended_report(7)));
    s.raw.send(&burst).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    let ended = s.host.ended.lock().unwrap();
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].exit_code, Some(7));
}

#[tokio::test(start_paused = true)]
async fn a_coalesced_report_is_logged_with_its_count_and_a_bad_count_is_malformed() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 16).await;
    let mut coalesced = agent_use("request_identities", "-", "allow");
    coalesced["agentUse"]["count"] = serde_json::json!(12);
    let mut bad = agent_use("request_identities", "-", "upstream_unreachable");
    bad["agentUse"]["count"] = serde_json::json!("many");
    let mut zero = agent_use("request_identities", "-", "upstream_unreachable");
    zero["agentUse"]["count"] = serde_json::json!(0);
    let mut burst = wire::report(&coalesced);
    burst.extend(wire::report(&bad));
    burst.extend(wire::report(&zero));
    burst.extend(wire::report(&started_report()));
    s.raw.send(&burst).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    let line = the_line(&logs);
    assert_eq!(field(&line, "count").as_deref(), Some("12"), "{line}");
}

#[tokio::test(start_paused = true)]
async fn signs_past_the_bound_of_a_second_are_counted_by_key_and_written_at_the_end() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 20).await;
    // Fewer at once than the daemon keeps waiting, a few times over.
    for round in 0..5 {
        let mut burst = Vec::new();
        for n in 0..30 {
            let key = if (round * 30 + n) % 2 == 0 {
                "SHA256:even"
            } else {
                "SHA256:odd"
            };
            burst.extend(wire::report(&agent_use("sign_request", key, "allow")));
        }
        burst.extend(wire::report(&serde_json::json!({"unknown": round})));
        s.raw.send(&burst).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    s.raw.send(&wire::report(&started_report())).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    let one_by_one = logs
        .lines_with(MARKER)
        .into_iter()
        .filter(|line| !line.contains("counted"))
        .count();
    assert_eq!(one_by_one, 100, "{}", logs.text());
    drop(s.raw);
    tokio::time::timeout(5 * SECOND, s.end)
        .await
        .unwrap()
        .unwrap();
    let counted: u64 = logs
        .lines_with("as its helper reports, counted")
        .iter()
        .map(|line| field(line, "count").unwrap().parse::<u64>().unwrap())
        .sum();
    assert_eq!(counted, 50, "{}", logs.text());
}

#[tokio::test(start_paused = true)]
async fn an_agent_use_report_larger_than_a_kilobyte_is_dropped_and_counted() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 16).await;
    let mut burst = wire::report(&agent_use("sign_request", &"k".repeat(2000), "allow"));
    burst.extend(wire::report(&started_report()));
    s.raw.send(&burst).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    assert!(logs.lines_with(MARKER).is_empty(), "{}", logs.text());
    assert_eq!(
        logs.lines_with("reports dropped").len(),
        1,
        "{}",
        logs.text()
    );
}

#[tokio::test(start_paused = true)]
async fn a_refusal_is_logged_as_the_helpers_own_and_not_as_the_distro_agents() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 16).await;
    let mut refusal = agent_use("refused:27", "-", "refuse");
    refusal["agentUse"]["count"] = serde_json::json!(3);
    let mut burst = wire::report(&refusal);
    burst.extend(wire::report(&started_report()));
    s.raw.send(&burst).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    let line = the_line(&logs);
    assert_eq!(field(&line, "source").as_deref(), Some("helper"), "{line}");
    assert_eq!(
        field(&line, "op_name").as_deref(),
        Some("refused:27"),
        "{line}"
    );
    assert_eq!(
        field(&line, "decision").as_deref(),
        Some("refuse"),
        "{line}"
    );
    assert_eq!(field(&line, "count").as_deref(), Some("3"), "{line}");
}

#[tokio::test(start_paused = true)]
async fn sign_counts_stay_bounded_whatever_decisions_a_helper_sends() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 20).await;
    let total = 1100u64;
    let mut sent = 0;
    while sent < total {
        let mut burst = Vec::new();
        for n in sent..(sent + 30).min(total) {
            burst.extend(wire::report(&agent_use(
                "sign_request",
                &format!("SHA256:k{n}"),
                &format!("decision-{n}"),
            )));
        }
        sent = (sent + 30).min(total);
        s.raw.send(&burst).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    s.raw.send(&wire::report(&started_report())).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    drop(s.raw);
    tokio::time::timeout(5 * SECOND, s.end)
        .await
        .unwrap()
        .unwrap();
    let counted = logs.lines_with("as its helper reports, counted");
    assert!(counted.len() <= 257, "{} counted lines", counted.len());
    let singles = logs
        .lines_with(MARKER)
        .into_iter()
        .filter(|line| !line.contains("counted"))
        .count() as u64;
    let summed: u64 = counted
        .iter()
        .map(|line| field(line, "count").unwrap().parse::<u64>().unwrap())
        .sum();
    assert_eq!(singles + summed, total, "{}", logs.text());
    // Only known outcomes are kept apart.
    assert!(
        counted.iter().all(|line| matches!(
            field(line, "decision").as_deref(),
            Some("allow" | "agent_refused" | "upstream_unreachable" | "canceled" | "other")
        )),
        "{counted:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_distro_sign_open_when_the_channel_ends_is_logged_as_canceled() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 16).await;
    let mut burst = wire::report(&agent_use("sign_request", "SHA256:open", "started"));
    burst.extend(wire::report(&agent_use(
        "sign_request",
        "SHA256:done",
        "started",
    )));
    burst.extend(wire::report(&agent_use(
        "sign_request",
        "SHA256:done",
        "allow",
    )));
    burst.extend(wire::report(&started_report()));
    s.raw.send(&burst).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    // The session is revoked.
    s.host
        .live
        .store(false, std::sync::atomic::Ordering::SeqCst);
    tokio::time::timeout(5 * SECOND, s.end)
        .await
        .unwrap()
        .unwrap();
    let open = logs.lines_with("open when the channel ended");
    assert_eq!(open.len(), 1, "{}", logs.text());
    assert_eq!(field(&open[0], "key").as_deref(), Some("SHA256:open"));
    assert_eq!(field(&open[0], "decision").as_deref(), Some("canceled"));
    // A start is not a line of its own.
    assert_eq!(
        logs.lines_with(MARKER)
            .iter()
            .filter(|line| field(line, "decision").as_deref() == Some("started"))
            .count(),
        0
    );
}

#[tokio::test(start_paused = true)]
async fn the_bound_on_sign_lines_holds_per_second_of_the_clock() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 20).await;
    let burst = |from: u32| {
        let mut bytes = Vec::new();
        for n in from..from + 30 {
            bytes.extend(wire::report(&agent_use(
                "sign_request",
                &format!("SHA256:{n}"),
                "allow",
            )));
        }
        bytes
    };
    // 90 signs late in one second, 90 early in the next: each second stays
    // within its bound, so all are logged one by one.
    tokio::time::sleep(Duration::from_millis(900)).await;
    for round in 0..3 {
        s.raw.send(&burst(round * 30)).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    for round in 3..6 {
        s.raw.send(&burst(round * 30)).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    s.raw.send(&wire::report(&started_report())).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    let singles = logs
        .lines_with(MARKER)
        .into_iter()
        .filter(|line| !line.contains("counted"))
        .count();
    assert_eq!(singles, 180, "{}", logs.text());
}

#[tokio::test(start_paused = true)]
async fn a_refusal_is_named_and_a_notice_is_the_helpers_own() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 16).await;
    let mut burst = wire::report(&agent_use("refused:17", "-", "refuse"));
    burst.extend(wire::report(&agent_use(
        "request_identities",
        "-",
        "no_allowed_key",
    )));
    burst.extend(wire::report(&started_report()));
    s.raw.send(&burst).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    let lines = logs.lines_with(MARKER);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(field(&lines[0], "op_name").as_deref(), Some("refused:17"));
    assert_eq!(field(&lines[0], "request").as_deref(), Some("add_identity"));
    assert_eq!(field(&lines[1], "source").as_deref(), Some("helper"));
}

#[tokio::test(start_paused = true)]
async fn requests_refused_for_the_rate_are_logged_as_the_helpers_with_a_count() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 16).await;
    let mut limited = agent_use("sign_request", "-", "rate_limited");
    limited["agentUse"]["count"] = serde_json::json!(7);
    let mut burst = wire::report(&limited);
    burst.extend(wire::report(&started_report()));
    s.raw.send(&burst).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    let line = the_line(&logs);
    assert_eq!(field(&line, "source").as_deref(), Some("helper"), "{line}");
    assert_eq!(
        field(&line, "decision").as_deref(),
        Some("rate_limited"),
        "{line}"
    );
    assert_eq!(field(&line, "count").as_deref(), Some("7"), "{line}");
}

#[tokio::test(start_paused = true)]
async fn the_session_bind_refusal_is_named_as_on_every_other_launch() {
    let (logs, _s, _guard) = reported(agent_use(
        "refused:27",
        "session-bind@openssh.com",
        "refuse",
    ))
    .await;
    let line = the_line(&logs);
    assert_eq!(
        field(&line, "request").as_deref(),
        Some("extension:session-bind@openssh.com"),
        "{line}"
    );
    assert_eq!(field(&line, "key").as_deref(), Some("-"), "{line}");
    assert_eq!(field(&line, "source").as_deref(), Some("helper"), "{line}");
}

/// Signs started for more keys than are kept one by one share a bucket; an
/// outcome for a key that never started, or one named `other`, does not
/// take it down.
#[tokio::test(start_paused = true)]
async fn an_outcome_of_a_key_never_started_leaves_the_shared_bucket_alone() {
    let (logs, _guard) = capture_logs();
    let mut s = served(1 << 20).await;
    let keys = SIGNS_COUNTED_KEYS + 3;
    let mut sent = 0;
    while sent < keys {
        let mut burst = Vec::new();
        for n in sent..(sent + 30).min(keys) {
            burst.extend(wire::report(&agent_use(
                "sign_request",
                &format!("SHA256:k{n}"),
                "started",
            )));
        }
        sent = (sent + 30).min(keys);
        s.raw.send(&burst).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut burst = wire::report(&agent_use("sign_request", "SHA256:never", "allow"));
    burst.extend(wire::report(&agent_use("sign_request", "other", "allow")));
    burst.extend(wire::report(&agent_use("sign_request", "other", "started")));
    burst.extend(wire::report(&agent_use("sign_request", "other", "allow")));
    burst.extend(wire::report(&started_report()));
    s.raw.send(&burst).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    drop(s.raw);
    tokio::time::timeout(5 * SECOND, s.end)
        .await
        .unwrap()
        .unwrap();
    let open = logs.lines_with("open when the channel ended");
    let summed: u64 = open
        .iter()
        .map(|line| field(line, "count").unwrap().parse::<u64>().unwrap())
        .sum();
    // Every key started and never done is still open at the end.
    assert_eq!(summed, keys as u64, "{}", logs.text());
    let other = open
        .iter()
        .find(|line| field(line, "key").as_deref() == Some("other"))
        .expect("the shared bucket");
    assert_eq!(field(other, "count").as_deref(), Some("3"), "{other}");
}
