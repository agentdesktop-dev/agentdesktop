//! The merged agent of a box in a WSL distro: the Windows agent and the
//! distro's agent behind one socket. The two upstreams are scripted agents;
//! the owner's liveness and the reports of distro agent use are fakes. Time
//! is tokio's paused time wherever an agent can be slow, so no test waits
//! for the real five seconds.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

use super::merged::*;
use super::test_support::*;
use super::*;

const SECOND: Duration = Duration::from_secs(1);

fn policy(keys: &[&str]) -> AgentPolicy {
    AgentPolicy::from_config_keys(&keys.iter().map(|key| (*key).to_owned()).collect::<Vec<_>>())
}

#[derive(Default)]
struct Reports(Mutex<Vec<DistroAgentUse>>);

impl Reports {
    fn all(&self) -> Vec<DistroAgentUse> {
        self.0.lock().unwrap().clone()
    }
}

impl AgentUseReporter for Reports {
    fn distro_request(&self, used: DistroAgentUse) {
        self.0.lock().unwrap().push(used);
    }
}

/// A Windows agent, a distro agent, and the merge of the two under `keys`.
struct Rig {
    windows: Arc<FakeAgent>,
    distro: Arc<FakeAgent>,
    reports: Arc<Reports>,
    merged: MergedUpstream,
}

fn rig(keys: &[&str], windows: &[(Vec<u8>, &str)], distro: &[(Vec<u8>, &str)]) -> Rig {
    let windows = FakeAgent::new("windows", windows);
    let distro = FakeAgent::new("distro", distro);
    let reports = Arc::new(Reports::default());
    let merged = MergedUpstream::new(
        windows.clone(),
        Some(distro.clone()),
        policy(keys),
        reports.clone(),
    );
    Rig {
        windows,
        distro,
        reports,
        merged,
    }
}

impl Rig {
    async fn list_frame(&self) -> Vec<u8> {
        self.merged
            .round_trip(&list_request())
            .await
            .expect("a list request is always answered")
    }

    /// The keys of the merged list, in order.
    async fn list(&self) -> Vec<Vec<u8>> {
        let reply = self.list_frame().await;
        parse_identities(&reply)
            .unwrap_or_else(|| panic!("not a clean identities answer: {reply:?}"))
            .into_iter()
            .map(|(blob, _)| blob)
            .collect()
    }

    /// Who signed, or `None` for a refusal (FAILURE, or an error, which the
    /// broker answers with FAILURE).
    async fn sign(&self, blob: &[u8]) -> Option<String> {
        let Ok(reply) = self.merged.round_trip(&sign_request(blob)).await else {
            return None;
        };
        if reply == FAILURE {
            return None;
        }
        let tag = signature_tag(&reply)
            .unwrap_or_else(|| panic!("neither FAILURE nor a signature: {reply:?}"));
        Some(String::from_utf8(tag).unwrap())
    }
}

/// A refusal: `FAILURE`, or an error, which the broker turns into one.
fn refused(reply: &Result<Vec<u8>>) -> bool {
    match reply {
        Ok(bytes) => bytes.as_slice() == FAILURE,
        Err(_) => true,
    }
}

// --- What is listed and who signs

#[tokio::test(start_paused = true)]
async fn keys_only_in_the_windows_agent_are_listed_and_signed_there() {
    let r = rig(&["*"], &[(key(1), "w")], &[]);
    assert_eq!(r.list().await, vec![key(1)]);
    assert_eq!(r.sign(&key(1)).await.as_deref(), Some("windows"));
    assert_eq!(r.merged.source_of(&key(1)), Some(KeySource::Windows));
}

#[tokio::test(start_paused = true)]
async fn keys_only_in_the_distro_agent_are_listed_and_signed_there() {
    let r = rig(&["*"], &[], &[(key(2), "d")]);
    assert_eq!(r.list().await, vec![key(2)]);
    assert_eq!(r.sign(&key(2)).await.as_deref(), Some("distro"));
    assert_eq!(r.merged.source_of(&key(2)), Some(KeySource::Distro));
}

#[tokio::test(start_paused = true)]
async fn a_key_in_both_agents_is_listed_once_and_signed_by_the_windows_agent_only() {
    let r = rig(&["*"], &[(key(1), "w"), (key(3), "w")], &[(key(3), "d")]);
    assert_eq!(r.list().await, vec![key(1), key(3)]);
    assert_eq!(r.sign(&key(3)).await.as_deref(), Some("windows"));
    assert_eq!(r.merged.source_of(&key(3)), Some(KeySource::Windows));
    assert!(
        r.distro.signed().is_empty(),
        "the distro agent was asked to sign"
    );
}

#[tokio::test(start_paused = true)]
async fn the_list_names_the_windows_keys_first_then_the_distro_keys() {
    let r = rig(
        &["*"],
        &[(key(4), "w"), (key(1), "w")],
        &[(key(3), "d"), (key(2), "d")],
    );
    assert_eq!(r.list().await, vec![key(4), key(1), key(3), key(2)]);
}

#[tokio::test(start_paused = true)]
async fn the_comment_of_a_listed_key_is_the_one_its_agent_gave() {
    let r = rig(
        &["*"],
        &[(key(1), "from windows")],
        &[(key(2), "from the distro")],
    );
    let reply = r.list_frame().await;
    let listed = parse_identities(&reply).unwrap();
    assert_eq!(
        listed,
        vec![
            (key(1), "from windows".to_owned()),
            (key(2), "from the distro".to_owned())
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_distro_key_outside_the_policy_is_not_listed_and_never_reaches_the_distro_agent_to_sign()
{
    let allowed = fingerprint(&key(2));
    let r = rig(
        &[allowed.as_str()],
        &[],
        &[(key(2), "allowed"), (key(3), "not allowed")],
    );
    assert_eq!(r.list().await, vec![key(2)]);
    assert_eq!(r.sign(&key(3)).await, None);
    assert_eq!(r.merged.source_of(&key(3)), None);
    assert!(
        r.distro.signed().is_empty(),
        "the distro agent saw a sign request"
    );
    assert_eq!(r.sign(&key(2)).await.as_deref(), Some("distro"));
    assert_eq!(r.distro.signed(), vec![key(2)]);
}

#[tokio::test(start_paused = true)]
async fn under_the_wildcard_every_key_of_both_agents_is_listed() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d"), (key(3), "d")]);
    assert_eq!(r.list().await, vec![key(1), key(2), key(3)]);
}

#[tokio::test(start_paused = true)]
async fn under_an_empty_policy_no_distro_key_is_listed_or_signed() {
    let r = rig(&[], &[], &[(key(2), "d")]);
    assert!(r.list().await.is_empty());
    assert_eq!(r.sign(&key(2)).await, None);
    assert!(r.distro.signed().is_empty());
}

// --- Agents that are not there

#[tokio::test(start_paused = true)]
async fn an_agent_that_is_down_lists_nothing_and_the_other_agents_keys_are_listed() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    r.windows.set(Behavior::Down);
    assert_eq!(r.list().await, vec![key(2)]);
    r.windows.set(Behavior::Up);
    r.distro.set(Behavior::Down);
    let fresh = MergedUpstream::new(
        r.windows.clone(),
        Some(r.distro.clone()),
        policy(&["*"]),
        r.reports.clone(),
    );
    let reply = fresh.round_trip(&list_request()).await.unwrap();
    let keys: Vec<Vec<u8>> = parse_identities(&reply)
        .unwrap()
        .into_iter()
        .map(|(blob, _)| blob)
        .collect();
    assert_eq!(keys, vec![key(1)]);
}

#[tokio::test(start_paused = true)]
async fn both_agents_down_give_an_empty_list_and_not_an_error() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    r.windows.set(Behavior::Down);
    r.distro.set(Behavior::Down);
    let reply = r.list_frame().await;
    assert_eq!(reply, frame(&identities_payload(&[])));
    assert_eq!(r.sign(&key(1)).await, None);
}

#[tokio::test(start_paused = true)]
async fn without_a_distro_agent_the_windows_keys_are_listed_and_nothing_is_reported() {
    let windows = FakeAgent::new("windows", &[(key(1), "w")]);
    let reports = Arc::new(Reports::default());
    let merged = MergedUpstream::new(windows, None, policy(&["*"]), reports.clone());
    let reply = merged.round_trip(&list_request()).await.unwrap();
    assert_eq!(
        parse_identities(&reply).unwrap(),
        vec![(key(1), "w".to_owned())]
    );
    assert!(reports.all().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_locked_agent_lists_nothing() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    r.distro.set(Behavior::Locked);
    assert_eq!(r.list().await, vec![key(1)]);
}

#[tokio::test(start_paused = true)]
async fn a_distro_agent_that_is_slower_than_five_seconds_is_left_out_and_the_windows_keys_are_listed()
 {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    r.distro.set(Behavior::Slow(30 * SECOND));
    let started = tokio::time::Instant::now();
    assert_eq!(r.list().await, vec![key(1)]);
    let waited = started.elapsed();
    assert!(waited >= MERGE_AGENT_TIMEOUT, "{waited:?}");
    assert!(waited <= MERGE_AGENT_TIMEOUT + SECOND, "{waited:?}");
}

#[tokio::test(start_paused = true)]
async fn a_windows_agent_that_is_slower_than_five_seconds_is_left_out_and_the_distro_keys_are_listed()
 {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    r.windows.set(Behavior::Hang);
    let started = tokio::time::Instant::now();
    assert_eq!(r.list().await, vec![key(2)]);
    assert!(started.elapsed() <= MERGE_AGENT_TIMEOUT + SECOND);
}

#[tokio::test(start_paused = true)]
async fn two_agents_that_never_answer_give_an_empty_list_after_five_seconds_not_ten() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    r.windows.set(Behavior::Hang);
    r.distro.set(Behavior::Hang);
    let started = tokio::time::Instant::now();
    assert!(r.list().await.is_empty());
    let waited = started.elapsed();
    assert!(waited >= MERGE_AGENT_TIMEOUT, "{waited:?}");
    assert!(waited <= MERGE_AGENT_TIMEOUT + SECOND, "{waited:?}");
}

#[tokio::test(start_paused = true)]
async fn both_agents_are_asked_at_once() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    r.windows.set(Behavior::Slow(3 * SECOND));
    r.distro.set(Behavior::Slow(3 * SECOND));
    let started = tokio::time::Instant::now();
    assert_eq!(r.list().await, vec![key(1), key(2)]);
    assert!(
        started.elapsed() < 4 * SECOND,
        "the agents were asked one after the other: {:?}",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn an_agent_that_answers_inside_the_limit_is_listed() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    r.distro.set(Behavior::Slow(
        MERGE_AGENT_TIMEOUT - Duration::from_millis(100),
    ));
    assert_eq!(r.list().await, vec![key(1), key(2)]);
}

#[test]
fn the_limit_for_each_agent_is_five_seconds() {
    assert_eq!(MERGE_AGENT_TIMEOUT, Duration::from_secs(5));
}

// --- Re-encoding and bad answers

/// A list answer for one key with bytes after the last key.
fn answer_with_trailing_bytes(blob: &[u8]) -> Vec<u8> {
    let mut payload = identities_payload(&[(blob.to_vec(), "w".to_owned())]);
    payload.extend_from_slice(b"TRAILING-BYTES-OF-THE-UPSTREAM");
    frame(&payload)
}

#[tokio::test(start_paused = true)]
async fn the_merged_list_is_always_re_encoded_and_never_an_upstreams_bytes_passed_on() {
    let first = fingerprint(&key(1));
    for keys in [vec!["*"], vec![first.as_str()]] {
        let r = rig(&keys, &[(key(1), "w")], &[]);
        r.windows
            .set(Behavior::Raw(answer_with_trailing_bytes(&key(1))));
        let reply = r.list_frame().await;
        let text = String::from_utf8_lossy(&reply).into_owned();
        assert!(!text.contains("TRAILING"), "{keys:?}: {text}");
        assert_eq!(
            reply,
            frame(&identities_payload(&[(key(1), "w".to_owned())])),
            "{keys:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_answer_of_the_wrong_message_type_counts_as_a_failure() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    r.windows.set(Behavior::WrongType);
    assert_eq!(r.list().await, vec![key(2)]);
    r.windows.set(Behavior::Up);
    r.distro.set(Behavior::WrongType);
    let fresh = MergedUpstream::new(
        r.windows.clone(),
        Some(r.distro.clone()),
        policy(&["*"]),
        r.reports.clone(),
    );
    let reply = fresh.round_trip(&list_request()).await.unwrap();
    assert_eq!(parse_identities(&reply).unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn malformed_answers_count_as_failures_and_never_panic() {
    let one_key = identities_payload(&[(key(1), "w".to_owned())]);
    let mut count_too_high = one_key.clone();
    count_too_high[1..5].copy_from_slice(&3u32.to_be_bytes());
    let mut huge_count = vec![SSH_AGENT_IDENTITIES_ANSWER];
    huge_count.extend_from_slice(&u32::MAX.to_be_bytes());
    let mut length_mismatch = frame(&one_key);
    length_mismatch[3] += 1;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("three bytes", vec![0, 0, 0]),
        ("zero length", vec![0, 0, 0, 0]),
        ("over the cap", {
            let mut bytes = ((MAX_AGENT_MESSAGE + 1) as u32).to_be_bytes().to_vec();
            bytes.push(SSH_AGENT_IDENTITIES_ANSWER);
            bytes
        }),
        ("length that does not match", length_mismatch),
        ("key count the payload cannot hold", frame(&count_too_high)),
        ("key count of four billion", frame(&huge_count)),
        ("truncated key", {
            let mut payload = one_key.clone();
            payload.truncate(payload.len() - 3);
            frame(&payload)
        }),
        ("garbage", vec![0xff; 64]),
    ];
    for (name, bytes) in cases {
        for windows_is_bad in [true, false] {
            let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
            let (bad, good_key) = if windows_is_bad {
                (&r.windows, key(2))
            } else {
                (&r.distro, key(1))
            };
            bad.set(Behavior::Raw(bytes.clone()));
            assert_eq!(
                r.list().await,
                vec![good_key],
                "{name} (windows bad: {windows_is_bad})"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_merged_list_names_at_most_the_key_limit_and_maps_only_what_it_names() {
    // Distinct ed25519 blobs beyond the seven of `key`.
    let blob = |n: u16| {
        let mut bytes = [0u8; 32];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        let mut blob = string(b"ssh-ed25519");
        blob.extend(string(&bytes));
        blob
    };
    let windows: Vec<(Vec<u8>, &str)> = (0..200).map(|n| (blob(n), "w")).collect();
    let distro: Vec<(Vec<u8>, &str)> = (200..400).map(|n| (blob(n), "d")).collect();
    let r = rig(&["*"], &windows, &distro);
    let listed = r.list().await;
    assert_eq!(listed.len(), MAX_MERGED_KEYS);
    assert_eq!(listed[0], blob(0));
    assert_eq!(
        listed[MAX_MERGED_KEYS - 1],
        blob(MAX_MERGED_KEYS as u16 - 1)
    );
    let left_out = blob(MAX_MERGED_KEYS as u16);
    assert_eq!(r.merged.source_of(&left_out), None);
    assert_eq!(r.sign(&left_out).await, None);
    assert!(r.distro.signed().is_empty());
}

// --- Sign requests

#[tokio::test(start_paused = true)]
async fn a_sign_request_for_a_key_never_listed_is_refused_and_reaches_no_agent() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    assert_eq!(r.sign(&key(5)).await, None);
    assert!(r.windows.signed().is_empty());
    assert!(r.distro.signed().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_sign_request_before_any_list_lists_both_agents_first_and_then_signs_where_the_key_is() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    assert_eq!(r.sign(&key(2)).await.as_deref(), Some("distro"));
    let ops = |agent: &FakeAgent| -> Vec<u8> {
        agent.requests().iter().map(|payload| payload[0]).collect()
    };
    assert_eq!(
        ops(&r.windows),
        vec![SSH_AGENTC_REQUEST_IDENTITIES],
        "the Windows agent was listed, not asked to sign"
    );
    assert_eq!(
        ops(&r.distro),
        vec![SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST]
    );
}

#[tokio::test(start_paused = true)]
async fn a_sign_the_agent_fails_or_answers_with_the_wrong_type_is_refused() {
    for behavior in [
        Behavior::Locked,
        Behavior::Down,
        Behavior::WrongType,
        Behavior::Raw(vec![0, 0, 0, 1, SSH_AGENT_IDENTITIES_ANSWER]),
        Behavior::Raw(vec![0, 0, 0]),
    ] {
        let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
        assert_eq!(r.list().await.len(), 2);
        r.windows.set(behavior.clone());
        r.distro.set(behavior);
        assert_eq!(r.sign(&key(1)).await, None);
        assert_eq!(r.sign(&key(2)).await, None);
    }
}

#[tokio::test(start_paused = true)]
async fn the_map_from_key_to_agent_is_kept_for_the_connection_it_was_listed_on() {
    let allowed = fingerprint(&key(3));
    let r = rig(
        &[allowed.as_str()],
        &[(key(1), "w"), (key(3), "w")],
        &[(key(3), "d"), (key(2), "d")],
    );
    assert_eq!(r.merged.source_of(&key(1)), None, "nothing listed yet");
    // Windows keys are filtered by the daemon, so key 1 stays listed here.
    r.list().await;
    assert_eq!(r.merged.source_of(&key(1)), Some(KeySource::Windows));
    assert_eq!(r.merged.source_of(&key(3)), Some(KeySource::Windows));
    assert_eq!(r.merged.source_of(&key(2)), None, "not allowed");
    let other = MergedUpstream::new(
        r.windows.clone(),
        Some(r.distro.clone()),
        policy(&["*"]),
        r.reports.clone(),
    );
    assert_eq!(
        other.source_of(&key(1)),
        None,
        "another connection has its own map"
    );
}

#[tokio::test(start_paused = true)]
async fn a_sign_request_that_does_not_parse_is_refused_without_asking_an_agent() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    for payload in [
        vec![SSH_AGENTC_SIGN_REQUEST],
        vec![SSH_AGENTC_SIGN_REQUEST, 0, 0, 0, 9, 1, 2],
        vec![SSH_AGENTC_SIGN_REQUEST, 0xff, 0xff, 0xff, 0xff],
    ] {
        let reply = r.merged.round_trip(&frame(&payload)).await;
        assert!(refused(&reply), "{payload:?}: {reply:?}");
    }
    assert_eq!(r.windows.calls() + r.distro.calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn requests_other_than_list_and_sign_are_refused_and_reach_no_agent() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    for op in [
        SSH_AGENTC_ADD_IDENTITY,
        SSH_AGENTC_REMOVE_IDENTITY,
        SSH_AGENTC_REMOVE_ALL_IDENTITIES,
        SSH_AGENTC_LOCK,
        SSH_AGENTC_UNLOCK,
        SSH_AGENTC_EXTENSION,
        0,
        99,
    ] {
        let reply = r.merged.round_trip(&frame(&[op, 0, 0, 0, 0])).await;
        assert!(refused(&reply), "op {op}: {reply:?}");
    }
    assert_eq!(r.windows.calls() + r.distro.calls(), 0);
}

// --- What is reported to the daemon

#[tokio::test(start_paused = true)]
async fn a_list_sent_to_the_distro_agent_is_reported_with_no_key() {
    let r = rig(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    r.list().await;
    assert_eq!(
        r.reports.all(),
        vec![DistroAgentUse {
            op: "request_identities".into(),
            key: "-".into(),
            decision: "allow".into(),
        }]
    );
}

#[tokio::test(start_paused = true)]
async fn a_sign_sent_to_the_distro_agent_is_reported_with_the_fingerprint_of_the_key() {
    let r = rig(&["*"], &[], &[(key(2), "d")]);
    r.list().await;
    r.sign(&key(2)).await;
    let reports = r.reports.all();
    assert_eq!(
        reports.last().unwrap(),
        &DistroAgentUse {
            op: "sign_request".into(),
            key: fingerprint(&key(2)),
            decision: "allow".into(),
        }
    );
    assert_eq!(reports.len(), 2, "one for the list, one for the sign");
}

#[tokio::test(start_paused = true)]
async fn a_failing_distro_agent_is_reported_as_unreachable() {
    for behavior in [Behavior::Down, Behavior::Hang, Behavior::WrongType] {
        let r = rig(&["*"], &[], &[(key(2), "d")]);
        r.distro.set(behavior);
        r.list().await;
        let reports = r.reports.all();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].decision, "upstream_unreachable");
    }
}

#[tokio::test(start_paused = true)]
async fn nothing_is_reported_for_the_windows_agent_or_for_a_request_the_distro_never_saw() {
    let allowed = fingerprint(&key(2));
    let r = rig(
        &[allowed.as_str()],
        &[(key(1), "w"), (key(3), "w")],
        &[(key(2), "d"), (key(4), "not allowed")],
    );
    r.list().await;
    let after_list = r.reports.all().len();
    assert_eq!(after_list, 1, "the list went to the distro agent");
    // A sign for a Windows key and one for a key the policy does not allow.
    r.sign(&key(1)).await;
    r.sign(&key(4)).await;
    assert_eq!(r.reports.all().len(), after_list);
}

// --- Whole connections: the broker with the merge behind it

struct Flag(Arc<AtomicBool>);

impl Liveness for Flag {
    fn live(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct FixedConnector {
    agent: Arc<FakeAgent>,
    connects: AtomicUsize,
}

impl AgentConnector for FixedConnector {
    fn connect(&self) -> Arc<dyn AgentUpstream> {
        self.connects.fetch_add(1, Ordering::SeqCst);
        self.agent.clone()
    }
}

struct Conn {
    ctx: Arc<BoxAgentContext>,
    windows: Arc<FakeAgent>,
    distro: Arc<FakeAgent>,
    connector: Arc<FixedConnector>,
    live: Arc<AtomicBool>,
    reports: Arc<Reports>,
}

fn conn(keys: &[&str], windows: &[(Vec<u8>, &str)], distro: &[(Vec<u8>, &str)]) -> Conn {
    conn_as(keys, windows, distro, unsafe { libc::geteuid() })
}

fn conn_as(
    keys: &[&str],
    windows: &[(Vec<u8>, &str)],
    distro: &[(Vec<u8>, &str)],
    uid: u32,
) -> Conn {
    let windows = FakeAgent::new("windows", windows);
    let distro = FakeAgent::new("distro", distro);
    let live = Arc::new(AtomicBool::new(true));
    let reports = Arc::new(Reports::default());
    let connector = Arc::new(FixedConnector {
        agent: windows.clone(),
        connects: AtomicUsize::new(0),
    });
    let ctx = Arc::new(BoxAgentContext {
        policy: policy(keys),
        windows: connector.clone(),
        distro: Some(distro.clone()),
        liveness: Arc::new(Flag(live.clone())),
        reporter: reports.clone(),
        launch_id: "0123456789abcdef".to_owned(),
        uid,
    });
    Conn {
        ctx,
        windows,
        distro,
        connector,
        live,
        reports,
    }
}

async fn read_frame(client: &mut (impl AsyncReadExt + Unpin)) -> Option<Vec<u8>> {
    let mut header = [0u8; 4];
    client.read_exact(&mut header).await.ok()?;
    let mut out = header.to_vec();
    out.resize(4 + u32::from_be_bytes(header) as usize, 0);
    client.read_exact(&mut out[4..]).await.ok()?;
    Some(out)
}

/// Runs one connection of `c` on a duplex and `script` on the other end.
async fn on_connection<F, Fut, T>(c: &Conn, script: F) -> (Result<()>, T)
where
    F: FnOnce(DuplexStream) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let (client, server) = duplex(1 << 20);
    tokio::time::timeout(30 * SECOND, async {
        tokio::join!(serve_box_agent_connection(server, &c.ctx), script(client))
    })
    .await
    .expect("the connection and the box finish")
}

/// Sends each request and reads one frame for it; then half-closes.
async fn exchange(c: &Conn, requests: Vec<Vec<u8>>) -> Vec<Option<Vec<u8>>> {
    let (_result, replies) = on_connection(c, |mut client| async move {
        let mut replies = Vec::new();
        for request in requests {
            if client.write_all(&request).await.is_err() {
                replies.push(None);
                continue;
            }
            replies.push(read_frame(&mut client).await);
        }
        let _ = client.shutdown().await;
        replies
    })
    .await;
    replies
}

#[tokio::test(start_paused = true)]
async fn add_remove_lock_unlock_and_extension_requests_are_refused_locally_and_reach_no_agent() {
    let c = conn(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    let mut session_bind = vec![SSH_AGENTC_EXTENSION];
    session_bind.extend(string(b"session-bind@openssh.com"));
    session_bind.extend(string(&key(1)));
    let requests: Vec<Vec<u8>> = [
        SSH_AGENTC_ADD_IDENTITY,
        SSH_AGENTC_REMOVE_IDENTITY,
        SSH_AGENTC_REMOVE_ALL_IDENTITIES,
        SSH_AGENTC_ADD_SMARTCARD_KEY,
        SSH_AGENTC_REMOVE_SMARTCARD_KEY,
        SSH_AGENTC_LOCK,
        SSH_AGENTC_UNLOCK,
        SSH_AGENTC_ADD_ID_CONSTRAINED,
        SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED,
        SSH_AGENTC_EXTENSION,
        0,
        99,
    ]
    .iter()
    .map(|op| frame(&[*op, 0, 0, 0, 0]))
    .chain([frame(&session_bind)])
    .collect();
    let count = requests.len();
    let mut all = requests;
    // The connection stays usable after each refusal.
    all.push(list_request());
    let replies = exchange(&c, all).await;
    for (n, reply) in replies[..count].iter().enumerate() {
        assert_eq!(reply.as_deref(), Some(&FAILURE[..]), "request {n}");
    }
    let listed = parse_identities(replies[count].as_ref().unwrap()).unwrap();
    assert_eq!(listed.len(), 2);
    // Only the final list reached the agents.
    assert_eq!(c.windows.requests().len(), 1);
    assert_eq!(c.distro.requests().len(), 1);
    assert!(c.windows.signed().is_empty() && c.distro.signed().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_frame_the_box_makes_too_long_or_empty_or_cuts_short_closes_the_connection_and_reaches_no_agent()
 {
    let too_long = ((MAX_AGENT_MESSAGE + 1) as u32).to_be_bytes().to_vec();
    let empty = vec![0, 0, 0, 0];
    let mut cut_short = 100u32.to_be_bytes().to_vec();
    cut_short.extend_from_slice(&[SSH_AGENTC_REQUEST_IDENTITIES; 10]);
    let half_header = vec![0, 0];
    for (name, bytes) in [
        ("too long", too_long),
        ("empty", empty),
        ("cut short", cut_short),
        ("half a header", half_header),
    ] {
        let c = conn(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
        let (result, trailing) = on_connection(&c, |mut client| async move {
            let _ = client.write_all(&bytes).await;
            let _ = client.shutdown().await;
            let mut trailing = Vec::new();
            let _ = client.read_to_end(&mut trailing).await;
            trailing
        })
        .await;
        assert!(trailing.is_empty(), "{name}: {trailing:?}");
        let _ = result;
        assert_eq!(c.windows.calls() + c.distro.calls(), 0, "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_list_of_a_connection_under_the_wildcard_is_the_merged_set_re_encoded() {
    let c = conn(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    c.windows
        .set(Behavior::Raw(answer_with_trailing_bytes(&key(1))));
    let replies = exchange(&c, vec![list_request()]).await;
    assert_eq!(
        replies[0].as_deref(),
        Some(
            &frame(&identities_payload(&[
                (key(1), "w".to_owned()),
                (key(2), "d".to_owned())
            ]))[..]
        )
    );
}

#[tokio::test(start_paused = true)]
async fn through_a_connection_a_distro_key_outside_the_policy_is_not_listed_and_its_sign_is_refused()
 {
    let allowed = fingerprint(&key(2));
    let c = conn(
        &[allowed.as_str()],
        &[],
        &[(key(2), "allowed"), (key(3), "not allowed")],
    );
    let replies = exchange(&c, vec![list_request(), sign_request(&key(3))]).await;
    let listed = parse_identities(replies[0].as_ref().unwrap()).unwrap();
    assert_eq!(listed, vec![(key(2), "allowed".to_owned())]);
    assert_eq!(replies[1].as_deref(), Some(&FAILURE[..]));
    assert!(c.distro.signed().is_empty());
}

#[tokio::test(start_paused = true)]
async fn through_a_connection_a_key_in_both_agents_is_signed_by_windows_only() {
    let c = conn(&["*"], &[(key(3), "w")], &[(key(3), "d")]);
    let replies = exchange(&c, vec![list_request(), sign_request(&key(3))]).await;
    assert_eq!(
        signature_tag(replies[1].as_ref().unwrap()).as_deref(),
        Some(&b"windows"[..])
    );
    assert!(c.distro.signed().is_empty());
    assert_eq!(c.windows.signed(), vec![key(3)]);
}

#[tokio::test(start_paused = true)]
async fn a_sign_request_for_a_key_never_listed_is_refused_through_a_connection_too() {
    let c = conn(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    let replies = exchange(&c, vec![sign_request(&key(6))]).await;
    assert_eq!(replies[0].as_deref(), Some(&FAILURE[..]));
    assert!(c.windows.signed().is_empty() && c.distro.signed().is_empty());
}

/// A refusal from the merged agent may be the helper's own (a key never
/// listed, an agent down), so the helper does not log it as an agent's.
#[tokio::test(start_paused = true)]
async fn a_refused_sign_through_a_connection_is_logged_as_a_failure_not_as_an_agents_refusal() {
    let (logs, _guard) = crate::launch::ssh::test_support::capture_logs();
    let c = conn(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    c.windows.set(Behavior::Locked);
    let replies = exchange(
        &c,
        vec![sign_request(&key(6)), list_request(), sign_request(&key(1))],
    )
    .await;
    assert_eq!(replies[0].as_deref(), Some(&FAILURE[..]));
    assert_eq!(replies[2].as_deref(), Some(&FAILURE[..]));
    let signs: Vec<String> = logs
        .lines_with("ssh agent request")
        .into_iter()
        .filter(|line| {
            crate::launch::ssh::test_support::field(line, "op_name").as_deref()
                == Some("sign_request")
        })
        .collect();
    assert_eq!(signs.len(), 2, "{}", logs.text());
    assert!(
        signs.iter().all(|line| {
            crate::launch::ssh::test_support::field(line, "decision").as_deref() == Some("failure")
        }),
        "{signs:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn once_the_channel_is_not_live_a_sign_request_gets_no_signature_and_reaches_no_agent() {
    let c = conn(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    let live = c.live.clone();
    let (_result, replies) = on_connection(&c, |mut client| async move {
        client.write_all(&list_request()).await.unwrap();
        let first = read_frame(&mut client).await;
        live.store(false, Ordering::SeqCst);
        let _ = client.write_all(&sign_request(&key(1))).await;
        let second = read_frame(&mut client).await;
        (first, second)
    })
    .await;
    assert!(parse_identities(replies.0.as_ref().unwrap()).is_some());
    assert!(
        replies.1.is_none() || replies.1.as_deref() == Some(&FAILURE[..]),
        "{:?}",
        replies.1
    );
    assert!(c.windows.signed().is_empty() && c.distro.signed().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_closes_within_a_poll_and_a_second_of_the_channel_ending() {
    let c = conn(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    let live = c.live.clone();
    let (_result, waited) = on_connection(&c, |mut client| async move {
        let mut byte = [0u8; 1];
        let ended_at = tokio::time::Instant::now();
        live.store(false, Ordering::SeqCst);
        let closed = tokio::time::timeout(5 * SECOND, client.read(&mut byte)).await;
        assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "{closed:?}");
        ended_at.elapsed()
    })
    .await;
    assert!(
        waited <= crate::llm_proxy::REVOCATION_POLL + SECOND,
        "{waited:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn each_box_connection_gets_a_windows_upstream_of_its_own() {
    let c = conn(&["*"], &[(key(1), "w")], &[]);
    for _ in 0..3 {
        exchange(&c, vec![list_request()]).await;
    }
    assert_eq!(c.connector.connects.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn the_distro_agent_use_of_a_connection_is_reported_and_the_windows_use_is_not() {
    let c = conn(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    exchange(
        &c,
        vec![list_request(), sign_request(&key(1)), sign_request(&key(2))],
    )
    .await;
    let ops: Vec<String> = c.reports.all().into_iter().map(|used| used.op).collect();
    assert_eq!(ops, vec!["request_identities", "sign_request"]);
}

// --- The socket: peer uid and connection cap

fn own_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// A listener of the box's agent in a new directory.
fn socket(
    c: &Conn,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    tokio::task::JoinHandle<()>,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.sock");
    let listener = unix::bind_private(&path).unwrap();
    let task = tokio::spawn(serve_box_agent(listener, c.ctx.clone()));
    (dir, path, task)
}

async fn unix_round_trip(stream: &mut tokio::net::UnixStream, request: &[u8]) -> Option<Vec<u8>> {
    stream.write_all(request).await.ok()?;
    tokio::time::timeout(10 * SECOND, read_frame(stream))
        .await
        .ok()
        .flatten()
}

#[tokio::test]
async fn a_connection_of_the_sockets_uid_is_served() {
    let c = conn(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    let (_dir, path, task) = socket(&c);
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let reply = unix_round_trip(&mut stream, &list_request())
        .await
        .expect("an answer");
    assert_eq!(parse_identities(&reply).unwrap().len(), 2);
    task.abort();
}

#[tokio::test]
async fn a_peer_of_another_uid_is_closed_without_being_read_or_served() {
    let c = conn_as(&["*"], &[(key(1), "w")], &[(key(2), "d")], own_uid() + 1);
    let (_dir, path, task) = socket(&c);
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let _ = stream.write_all(&list_request()).await;
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(10 * SECOND, stream.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "the connection was not closed");
    assert!(rest.is_empty(), "{rest:?}");
    assert_eq!(c.windows.calls() + c.distro.calls(), 0);
    assert_eq!(c.connector.connects.load(Ordering::SeqCst), 0);
    task.abort();
}

#[tokio::test]
async fn the_ninth_connection_is_closed_at_once_and_a_freed_slot_is_used_again() {
    let c = conn(&["*"], &[(key(1), "w")], &[]);
    let (_dir, path, task) = socket(&c);
    let mut held = Vec::new();
    for n in 0..MAX_AGENT_CONNECTIONS {
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        // Served, so it holds its slot.
        assert!(
            unix_round_trip(&mut stream, &list_request())
                .await
                .is_some(),
            "connection {n}"
        );
        held.push(stream);
    }
    let mut ninth = tokio::net::UnixStream::connect(&path).await.unwrap();
    let _ = ninth.write_all(&list_request()).await;
    let mut rest = Vec::new();
    let closed = tokio::time::timeout(10 * SECOND, ninth.read_to_end(&mut rest)).await;
    assert!(closed.is_ok() && rest.is_empty(), "{closed:?} {rest:?}");

    drop(held.pop());
    let mut served = false;
    for _ in 0..200 {
        let mut again = tokio::net::UnixStream::connect(&path).await.unwrap();
        if unix_round_trip(&mut again, &list_request()).await.is_some() {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(served, "a freed slot was never used");
    task.abort();
}

// --- Reports that wait, notices, and requests left open at the end

/// Records reports; a sign's report is accepted only once the gate opens.
struct Gated {
    gate: tokio::sync::Semaphore,
    reports: Reports,
    notices: Mutex<Vec<MergeNotice>>,
    refusals: Mutex<Vec<(String, String)>>,
}

#[async_trait::async_trait]
impl AgentUseReporter for Gated {
    fn distro_request(&self, used: DistroAgentUse) {
        self.reports.distro_request(used);
    }

    async fn distro_sign(&self, used: DistroAgentUse) {
        self.gate.acquire().await.unwrap().forget();
        self.reports.distro_request(used);
    }

    fn notice(&self, notice: MergeNotice) {
        self.notices.lock().unwrap().push(notice);
    }

    fn refused(&self, op: &str, key: &str) {
        self.refusals
            .lock()
            .unwrap()
            .push((op.to_owned(), key.to_owned()));
    }

    fn connection_refused(&self, why: &str) {
        self.refusals
            .lock()
            .unwrap()
            .push(("connection".to_owned(), why.to_owned()));
    }

    fn rate_limited(&self, op: &str) {
        self.refusals
            .lock()
            .unwrap()
            .push((op.to_owned(), "rate_limited".to_owned()));
    }
}

fn gated() -> Arc<Gated> {
    Arc::new(Gated {
        gate: tokio::sync::Semaphore::new(0),
        reports: Reports::default(),
        notices: Mutex::new(Vec::new()),
        refusals: Mutex::new(Vec::new()),
    })
}

#[tokio::test(start_paused = true)]
async fn a_distro_sign_is_answered_only_once_its_report_is_accepted() {
    let windows = FakeAgent::new("windows", &[]);
    let distro = FakeAgent::new("distro", &[(key(2), "d")]);
    let reporter = gated();
    let merged = Arc::new(MergedUpstream::new(
        windows,
        Some(distro.clone()),
        policy(&["*"]),
        reporter.clone(),
    ));
    merged.round_trip(&list_request()).await.unwrap();
    let signing = {
        let merged = merged.clone();
        tokio::spawn(async move { merged.round_trip(&sign_request(&key(2))).await })
    };
    tokio::time::sleep(10 * SECOND).await;
    assert!(
        !signing.is_finished(),
        "answered before the report was accepted"
    );
    assert_eq!(distro.signed(), vec![key(2)]);
    reporter.gate.add_permits(1);
    let reply = signing.await.unwrap().unwrap();
    assert_eq!(signature_tag(&reply).as_deref(), Some(&b"distro"[..]));
    let reports = reporter.reports.all();
    assert_eq!(reports.last().unwrap().op, "sign_request");
    assert_eq!(reports.last().unwrap().decision, "allow");
}

#[tokio::test(start_paused = true)]
async fn an_empty_merged_list_is_a_notice_naming_the_agents_asked() {
    for (distro, asked) in [(true, true), (false, false)] {
        let reporter = gated();
        let merged = MergedUpstream::new(
            FakeAgent::new("windows", &[(key(1), "w")]),
            distro.then(|| FakeAgent::new("distro", &[]) as Arc<dyn AgentUpstream>),
            policy(&[]),
            reporter.clone(),
        );
        // The Windows key is not filtered here; with none at all the list
        // is empty.
        let empty = MergedUpstream::new(
            FakeAgent::new("windows", &[]),
            distro.then(|| FakeAgent::new("distro", &[(key(2), "d")]) as Arc<dyn AgentUpstream>),
            policy(&[]),
            reporter.clone(),
        );
        merged.round_trip(&list_request()).await.unwrap();
        assert!(reporter.notices.lock().unwrap().is_empty());
        empty.round_trip(&list_request()).await.unwrap();
        assert_eq!(
            *reporter.notices.lock().unwrap(),
            vec![MergeNotice::NoAllowedKey {
                distro_asked: asked
            }]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_list_cut_at_the_limit_is_a_notice_with_the_counts() {
    let blob = |n: u16| {
        let mut bytes = [0u8; 32];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        let mut blob = string(b"ssh-ed25519");
        blob.extend(string(&bytes));
        blob
    };
    let windows: Vec<(Vec<u8>, &str)> = (0..200).map(|n| (blob(n), "w")).collect();
    let distro: Vec<(Vec<u8>, &str)> = (200..400).map(|n| (blob(n), "d")).collect();
    let reporter = gated();
    let merged = MergedUpstream::new(
        FakeAgent::new("windows", &windows),
        Some(FakeAgent::new("distro", &distro)),
        policy(&["*"]),
        reporter.clone(),
    );
    merged.round_trip(&list_request()).await.unwrap();
    assert_eq!(
        *reporter.notices.lock().unwrap(),
        vec![MergeNotice::ListCut {
            listed: MAX_MERGED_KEYS,
            left_out: 400 - MAX_MERGED_KEYS
        }]
    );
}

#[tokio::test]
async fn a_distro_sign_still_open_when_the_socket_stops_is_reported_before_it_returns() {
    let c = conn(&["*"], &[], &[(key(2), "d")]);
    let (_dir, path, task) = socket(&c);
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    assert!(
        unix_round_trip(&mut stream, &list_request())
            .await
            .is_some()
    );
    c.distro.set(Behavior::Hang);
    stream.write_all(&sign_request(&key(2))).await.unwrap();
    for _ in 0..500 {
        if !c.distro.signed().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(c.distro.signed(), vec![key(2)]);
    c.live.store(false, Ordering::SeqCst);
    tokio::time::timeout(10 * SECOND, task)
        .await
        .expect("the socket did not stop")
        .unwrap();
    let reports = c.reports.all();
    let last = reports.last().unwrap();
    assert_eq!(
        (last.op.as_str(), last.decision.as_str()),
        ("sign_request", "canceled")
    );
    assert_eq!(last.key, fingerprint(&key(2)));
}

/// The peer uid every connection is said to have: another than the
/// socket's.
fn another_uid(_: &tokio::net::UnixStream) -> Option<u32> {
    Some(own_uid().wrapping_add(1))
}

#[tokio::test]
async fn a_connection_whose_peer_is_another_uid_is_closed_unread() {
    let c = conn(&["*"], &[(key(1), "w")], &[(key(2), "d")]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.sock");
    let listener = unix::bind_private(&path).unwrap();
    let task = tokio::spawn(serve_box_agent_with(listener, c.ctx.clone(), another_uid));
    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    let _ = stream.write_all(&list_request()).await;
    let mut rest = Vec::new();
    let ended = tokio::time::timeout(10 * SECOND, stream.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "the connection was not closed");
    assert!(rest.is_empty(), "{rest:?}");
    assert_eq!(c.windows.calls() + c.distro.calls(), 0);
    assert_eq!(c.connector.connects.load(Ordering::SeqCst), 0);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_sign_the_distro_agent_refuses_is_reported_as_refused_by_the_agent() {
    let r = rig(&["*"], &[], &[(key(2), "d")]);
    r.list().await;
    r.distro.set(Behavior::Locked);
    assert_eq!(r.sign(&key(2)).await, None);
    let last = r.reports.all().pop().unwrap();
    assert_eq!(
        (last.op.as_str(), last.decision.as_str()),
        ("sign_request", "agent_refused")
    );
    r.distro.set(Behavior::Down);
    assert_eq!(r.sign(&key(2)).await, None);
    assert_eq!(
        r.reports.all().pop().unwrap().decision,
        "upstream_unreachable"
    );
}

#[tokio::test(start_paused = true)]
async fn a_sign_canceled_while_its_report_waits_for_room_is_reported_as_canceled() {
    let reporter = gated();
    let distro = FakeAgent::new("distro", &[(key(2), "d")]);
    let merged = Arc::new(MergedUpstream::new(
        FakeAgent::new("windows", &[]),
        Some(distro.clone()),
        policy(&["*"]),
        reporter.clone(),
    ));
    merged.round_trip(&list_request()).await.unwrap();
    let signing = {
        let merged = merged.clone();
        tokio::spawn(async move { merged.round_trip(&sign_request(&key(2))).await })
    };
    tokio::time::sleep(SECOND).await;
    assert_eq!(distro.signed(), vec![key(2)]);
    signing.abort();
    let _ = signing.await;
    let last = reporter.reports.all().pop().expect("nothing reported");
    assert_eq!(
        (last.op.as_str(), last.decision.as_str(), last.key.as_str()),
        ("sign_request", "canceled", fingerprint(&key(2)).as_str())
    );
}

#[tokio::test(start_paused = true)]
async fn refusals_in_the_helper_are_reported_and_reach_no_agent() {
    let reporter = gated();
    let windows = FakeAgent::new("windows", &[(key(1), "w")]);
    let ctx = BoxAgentContext {
        policy: policy(&[&fingerprint(&key(1))]),
        windows: Arc::new(FixedConnector {
            agent: windows.clone(),
            connects: AtomicUsize::new(0),
        }),
        distro: None,
        liveness: Arc::new(Flag(Arc::new(AtomicBool::new(true)))),
        reporter: reporter.clone(),
        launch_id: "0123456789abcdef".to_owned(),
        uid: own_uid(),
    };
    let (client, server) = duplex(1 << 16);
    let script = async move {
        let mut client = client;
        let mut extension = vec![SSH_AGENTC_EXTENSION];
        extension.extend(string(b"session-bind@openssh.com"));
        for request in [
            frame(&extension),
            sign_request(&key(5)),
            sign_request(&key(3)),
        ] {
            client.write_all(&request).await.unwrap();
            assert_eq!(read_frame(&mut client).await.as_deref(), Some(&FAILURE[..]));
        }
    };
    let _ = tokio::join!(serve_box_agent_connection(server, &ctx), script);
    let refusals = reporter.refusals.lock().unwrap().clone();
    assert_eq!(
        refusals,
        vec![
            (
                "refused:27".to_owned(),
                "session-bind@openssh.com".to_owned()
            ),
            ("sign_request".to_owned(), fingerprint(&key(5))),
            ("sign_request".to_owned(), fingerprint(&key(3))),
        ]
    );
    assert!(windows.signed().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_connections_of_a_launch_share_one_rate_of_requests() {
    let reporter = gated();
    let windows = FakeAgent::new("windows", &[(key(1), "w")]);
    let ctx = BoxAgentContext {
        policy: policy(&["*"]),
        windows: Arc::new(FixedConnector {
            agent: windows.clone(),
            connects: AtomicUsize::new(0),
        }),
        distro: None,
        liveness: Arc::new(Flag(Arc::new(AtomicBool::new(true)))),
        reporter: reporter.clone(),
        launch_id: "0123456789abcdef".to_owned(),
        uid: own_uid(),
    };
    let rate = Arc::new(RequestRate::new());
    let mut served = 0;
    for _ in 0..2 {
        let (client, server) = duplex(1 << 16);
        let script = async move {
            let mut client = client;
            let mut served = 0;
            client.write_all(&list_request()).await.unwrap();
            read_frame(&mut client).await.unwrap();
            for _ in 0..15 {
                client.write_all(&sign_request(&key(1))).await.unwrap();
                if read_frame(&mut client).await.unwrap() != FAILURE {
                    served += 1;
                }
            }
            served
        };
        let (_, count) = tokio::join!(
            serve_box_agent_connection_rated(server, &ctx, rate.clone()),
            script
        );
        served += count;
    }
    assert_eq!(served, SIGN_BURST as usize);
    assert_eq!(windows.signed().len(), SIGN_BURST as usize);
    let limited: Vec<_> = reporter
        .refusals
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, what)| what == "rate_limited")
        .cloned()
        .collect();
    assert_eq!(limited.len(), 10);
    assert!(limited.iter().all(|(op, _)| op == "sign_request"));
}

// --- The Windows agent behind a channel stream, and the channel as the helper holds it

mod channel {
    use super::*;
    use crate::channel::wire::LAUNCH;
    use crate::channel::{Ending, GoawayReason, Mux, Role, StreamKind};

    /// The two ends of a channel, the daemon's `HELLO` seen by the helper.
    async fn ends() -> (Arc<Mux>, Arc<Mux>) {
        let (a, b) = duplex(1 << 20);
        let helper = Arc::new(Mux::start(a, Role::Helper, LAUNCH));
        let daemon = Arc::new(Mux::start(b, Role::Daemon, LAUNCH));
        tokio::time::timeout(5 * SECOND, helper.ready())
            .await
            .expect("no HELLO")
            .expect("the channel ended");
        (helper, daemon)
    }

    /// The daemon's side, played by the test: every `agent` stream is
    /// answered by `agent`, one frame per request; counts the streams.
    fn serve_agent_streams(daemon: Arc<Mux>, agent: Arc<FakeAgent>) -> Arc<AtomicUsize> {
        let streams = Arc::new(AtomicUsize::new(0));
        let count = streams.clone();
        tokio::spawn(async move {
            while let Some((kind, mut stream)) = daemon.accept().await {
                assert_eq!(kind, StreamKind::Agent);
                count.fetch_add(1, Ordering::SeqCst);
                let agent = agent.clone();
                tokio::spawn(async move {
                    while let Some(request) = read_frame(&mut stream).await {
                        let Ok(reply) = agent.round_trip(&request).await else {
                            return;
                        };
                        if stream.write_all(&reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        streams
    }

    struct CountingOpener {
        channel: HelperChannel,
        opened: AtomicUsize,
    }

    impl StreamOpener for CountingOpener {
        fn open_agent_stream(&self) -> Result<Box<dyn AgentIo>> {
            self.opened.fetch_add(1, Ordering::SeqCst);
            self.channel.open_agent_stream()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_channel_agent_carries_each_request_and_reply_as_one_frame_on_one_stream() {
        let (helper, daemon) = ends().await;
        let agent = FakeAgent::new("windows", &[(key(1), "w")]);
        let streams = serve_agent_streams(daemon, agent.clone());
        let opener = Arc::new(CountingOpener {
            channel: HelperChannel::new(helper),
            opened: AtomicUsize::new(0),
        });
        let upstream = ChannelAgentConnector::new(opener.clone()).connect();

        let listed = upstream.round_trip(&list_request()).await.unwrap();
        assert_eq!(
            parse_identities(&listed).unwrap(),
            vec![(key(1), "w".to_owned())]
        );
        let signed = upstream.round_trip(&sign_request(&key(1))).await.unwrap();
        assert_eq!(signature_tag(&signed).as_deref(), Some(&b"windows"[..]));

        assert_eq!(opener.opened.load(Ordering::SeqCst), 1, "one stream");
        assert_eq!(streams.load(Ordering::SeqCst), 1);
        assert_eq!(agent.requests().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn two_channel_agents_use_two_streams() {
        let (helper, daemon) = ends().await;
        let agent = FakeAgent::new("windows", &[(key(1), "w")]);
        let streams = serve_agent_streams(daemon, agent);
        let opener: Arc<dyn StreamOpener> = Arc::new(HelperChannel::new(helper));
        let connector = ChannelAgentConnector::new(opener);
        for _ in 0..2 {
            connector
                .connect()
                .round_trip(&list_request())
                .await
                .unwrap();
        }
        assert_eq!(streams.load(Ordering::SeqCst), 2);
    }

    /// The daemon's side answers every request with `reply`, verbatim.
    fn answering_with(daemon: Arc<Mux>, reply: Vec<u8>) {
        tokio::spawn(async move {
            while let Some((_, mut stream)) = daemon.accept().await {
                let reply = reply.clone();
                tokio::spawn(async move {
                    if read_frame(&mut stream).await.is_some() {
                        let _ = stream.write_all(&reply).await;
                        std::future::pending::<()>().await;
                    }
                });
            }
        });
    }

    #[tokio::test(start_paused = true)]
    async fn a_reply_with_an_impossible_length_is_an_error_and_not_a_panic() {
        for (name, reply) in [
            ("four billion", u32::MAX.to_be_bytes().to_vec()),
            (
                "over the cap",
                ((MAX_AGENT_MESSAGE + 1) as u32).to_be_bytes().to_vec(),
            ),
            ("zero", vec![0, 0, 0, 0]),
        ] {
            let (helper, daemon) = ends().await;
            answering_with(daemon, reply);
            let opener: Arc<dyn StreamOpener> = Arc::new(HelperChannel::new(helper));
            let upstream = ChannelAgentConnector::new(opener).connect();
            let result = tokio::time::timeout(10 * SECOND, upstream.round_trip(&list_request()))
                .await
                .unwrap_or_else(|_| panic!("{name}: the round trip did not end"));
            assert!(result.is_err(), "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_ends_before_the_reply_is_an_error() {
        let (helper, daemon) = ends().await;
        tokio::spawn(async move {
            while let Some((_, mut stream)) = daemon.accept().await {
                let _ = read_frame(&mut stream).await;
                drop(stream);
            }
        });
        let opener: Arc<dyn StreamOpener> = Arc::new(HelperChannel::new(helper));
        let upstream = ChannelAgentConnector::new(opener).connect();
        let result = tokio::time::timeout(10 * SECOND, upstream.round_trip(&list_request()))
            .await
            .expect("the round trip did not end");
        assert!(result.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_a_channel_agent_ends_its_stream() {
        let (helper, daemon) = ends().await;
        let (seen_end_tx, seen_end_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Some((_, mut stream)) = daemon.accept().await {
                let _ = read_frame(&mut stream).await;
                let _ = stream.write_all(&frame(&identities_payload(&[]))).await;
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest).await;
                let _ = seen_end_tx.send(());
            }
        });
        let opener: Arc<dyn StreamOpener> = Arc::new(HelperChannel::new(helper));
        let upstream = ChannelAgentConnector::new(opener).connect();
        upstream.round_trip(&list_request()).await.unwrap();
        drop(upstream);
        tokio::time::timeout(5 * SECOND, seen_end_rx)
            .await
            .expect("the daemon's end of the stream never ended")
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_stream_a_helper_channel_opens_is_of_kind_agent() {
        let (helper, daemon) = ends().await;
        let channel = HelperChannel::new(helper);
        let _stream = channel.open_agent_stream().expect("a stream");
        let (kind, _stream) = tokio::time::timeout(5 * SECOND, daemon.accept())
            .await
            .expect("no stream")
            .expect("the channel ended");
        assert_eq!(kind, StreamKind::Agent);
    }

    #[tokio::test(start_paused = true)]
    async fn a_helper_channel_is_live_until_it_has_seen_a_goaway() {
        let (helper, daemon) = ends().await;
        let channel = HelperChannel::new(helper.clone());
        assert!(channel.live());
        daemon.goaway(GoawayReason::Revoked);
        let ending = tokio::time::timeout(5 * SECOND, helper.closed())
            .await
            .expect("the channel did not end");
        assert_eq!(ending, Ending::GoAway(GoawayReason::Revoked));
        assert!(!channel.live());
        assert!(channel.open_agent_stream().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_helper_channel_is_not_live_after_its_pipe_ended() {
        let (helper, daemon) = ends().await;
        let channel = HelperChannel::new(helper.clone());
        daemon.close();
        tokio::time::timeout(5 * SECOND, helper.closed())
            .await
            .expect("the channel did not end");
        assert!(!channel.live());
    }

    #[tokio::test(start_paused = true)]
    async fn a_distro_request_is_reported_to_the_daemon_as_agent_use_without_an_answer_owed() {
        let (helper, daemon) = ends().await;
        let channel = HelperChannel::new(helper);
        channel.distro_request(DistroAgentUse {
            op: "sign_request".into(),
            key: "SHA256:abc".into(),
            decision: "allow".into(),
        });
        let report = tokio::time::timeout(5 * SECOND, daemon.next_report())
            .await
            .expect("no report")
            .expect("the channel ended");
        assert_eq!(
            report,
            serde_json::json!({"agentUse": {
                "op": "sign_request", "key": "SHA256:abc", "decision": "allow"
            }})
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_report_on_a_channel_that_ended_is_dropped_without_a_panic() {
        let (helper, daemon) = ends().await;
        let channel = HelperChannel::new(helper.clone());
        daemon.close();
        tokio::time::timeout(5 * SECOND, helper.closed())
            .await
            .expect("the channel did not end");
        channel.distro_request(DistroAgentUse {
            op: "request_identities".into(),
            key: "-".into(),
            decision: "allow".into(),
        });
    }

    /// A helper end whose peer is the test, raw: the daemon's `HELLO` is
    /// sent, then nothing is read until the test reads.
    async fn helper_with_raw_peer(capacity: usize) -> (Arc<Mux>, crate::channel::wire::Raw) {
        use crate::channel::wire;
        let (a, b) = duplex(capacity);
        let helper = Arc::new(Mux::start(a, Role::Helper, LAUNCH));
        let mut raw = wire::Raw { io: b };
        raw.send(&wire::hello_daemon()).await;
        tokio::time::timeout(5 * SECOND, helper.ready())
            .await
            .expect("no HELLO")
            .expect("the channel ended");
        (helper, raw)
    }

    #[tokio::test(start_paused = true)]
    async fn a_flood_of_agent_use_never_takes_the_place_of_the_end_report() {
        let (helper, mut raw) = helper_with_raw_peer(512).await;
        let channel = HelperChannel::new(helper.clone());
        for n in 0..200 {
            channel.distro_request(DistroAgentUse {
                op: if n % 2 == 0 {
                    "request_identities"
                } else {
                    "sign_request"
                }
                .into(),
                key: "-".into(),
                decision: "allow".into(),
            });
        }
        helper
            .report(serde_json::json!({"ended": {"exitCode": 0, "integrityDrift": false}}))
            .expect("the end report was refused");
        let seen = raw
            .until(10 * SECOND, |got| {
                got.frame_type == 6 && got.json().get("ended").is_some()
            })
            .await;
        assert!(seen.is_some(), "the end report never came");
    }

    #[tokio::test(start_paused = true)]
    async fn a_sign_report_waits_for_room_and_is_not_lost() {
        let (helper, mut raw) = helper_with_raw_peer(512).await;
        let channel = Arc::new(HelperChannel::new(helper.clone()));
        let used = |n: usize| DistroAgentUse {
            op: "sign_request".into(),
            key: format!("SHA256:key{n}"),
            decision: "allow".into(),
        };
        let mut signs = Vec::new();
        for n in 0..40 {
            let channel = channel.clone();
            let used = used(n);
            signs.push(tokio::spawn(async move { channel.distro_sign(used).await }));
        }
        tokio::time::sleep(SECOND).await;
        assert!(
            signs.iter().any(|sign| !sign.is_finished()),
            "every report was taken although nothing was read"
        );
        let seen = raw
            .until(10 * SECOND, |got| {
                got.frame_type == 6 && got.json()["agentUse"]["key"] == "SHA256:key39"
            })
            .await
            .expect("the last sign report never came");
        let reported = seen
            .iter()
            .filter(|got| got.frame_type == 6 && got.json()["agentUse"]["op"] == "sign_request")
            .count();
        assert_eq!(reported, 40);
        for sign in signs {
            sign.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn lists_are_reported_once_a_second_with_a_count_and_the_rest_at_the_end() {
        let (helper, daemon) = ends().await;
        let channel = HelperChannel::new(helper);
        let list = || DistroAgentUse {
            op: "request_identities".into(),
            key: "-".into(),
            decision: "allow".into(),
        };
        for _ in 0..20 {
            channel.distro_request(list());
        }
        let first = tokio::time::timeout(5 * SECOND, daemon.next_report())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first["agentUse"]["count"], 1);
        tokio::time::sleep(100 * Duration::from_millis(1)).await;
        assert!(
            daemon.queued_report().is_none(),
            "more than one list report"
        );
        channel.flush_lists().await;
        let rest = tokio::time::timeout(5 * SECOND, daemon.next_report())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rest["agentUse"]["count"], 19);
        assert_eq!(rest["agentUse"]["decision"], "allow");
    }

    #[tokio::test(start_paused = true)]
    async fn a_notice_is_shown_once_per_launch() {
        let (helper, _daemon) = ends().await;
        let channel = HelperChannel::new(helper);
        let empty = MergeNotice::NoAllowedKey {
            distro_asked: false,
        };
        let line = channel.notice_line(empty).expect("the first notice");
        assert!(line.contains("SSH_AUTH_SOCK"), "{line}");
        assert!(!line.contains('\n'));
        assert_eq!(channel.notice_line(empty), None);
        let cut = MergeNotice::ListCut {
            listed: 256,
            left_out: 3,
        };
        assert!(channel.notice_line(cut).unwrap().contains("3 left out"));
        assert_eq!(channel.notice_line(cut), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_cancelled_midway_leaves_no_late_reply_for_the_next_one() {
        let (helper, daemon) = ends().await;
        let (late_tx, late_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            // The first stream answers only after the request was given up.
            let (_, mut first) = daemon.accept().await.unwrap();
            let _ = read_frame(&mut first).await;
            let _ = late_rx.await;
            let _ = first
                .write_all(&frame(&identities_payload(&[(key(6), "late".to_owned())])))
                .await;
            // The next stream answers at once.
            let (_, mut second) = daemon.accept().await.unwrap();
            let _ = read_frame(&mut second).await;
            let _ = second
                .write_all(&frame(&identities_payload(&[(key(1), "w".to_owned())])))
                .await;
            std::future::pending::<()>().await;
        });
        let opener: Arc<dyn StreamOpener> = Arc::new(HelperChannel::new(helper));
        let upstream = ChannelAgentConnector::new(opener).connect();
        let cancelled =
            tokio::time::timeout(MERGE_AGENT_TIMEOUT, upstream.round_trip(&list_request())).await;
        assert!(cancelled.is_err());
        let _ = late_tx.send(());
        let reply = upstream.round_trip(&list_request()).await.unwrap();
        assert_eq!(
            parse_identities(&reply).unwrap(),
            vec![(key(1), "w".to_owned())]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn refusals_are_counted_and_sent_once_a_second_and_the_rest_at_the_end() {
        let (helper, daemon) = ends().await;
        let channel = HelperChannel::new(helper);
        for _ in 0..20 {
            channel.refused("refused:27", "-");
        }
        channel.connection_refused("over_cap");
        let first = tokio::time::timeout(5 * SECOND, daemon.next_report())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            first,
            serde_json::json!({"agentUse": {
                "op": "refused:27", "key": "-", "decision": "refuse", "count": 1
            }})
        );
        let connection = tokio::time::timeout(5 * SECOND, daemon.next_report())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(connection["agentUse"]["op"], "connection");
        assert_eq!(connection["agentUse"]["decision"], "over_cap");
        channel.flush_lists().await;
        let rest = tokio::time::timeout(5 * SECOND, daemon.next_report())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rest["agentUse"]["count"], 19);
    }

    #[tokio::test(start_paused = true)]
    async fn once_quiet_a_notice_goes_to_the_daemon_and_not_to_the_terminal() {
        let (helper, daemon) = ends().await;
        let channel = HelperChannel::new(helper);
        channel.quiet();
        channel.notice(MergeNotice::NoAllowedKey { distro_asked: true });
        let report = tokio::time::timeout(5 * SECOND, daemon.next_report())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(report["agentUse"]["decision"], "no_allowed_key");
        // Once per launch.
        channel.notice(MergeNotice::NoAllowedKey { distro_asked: true });
        tokio::time::sleep(SECOND).await;
        assert!(daemon.queued_report().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_goaway_wakes_a_report_that_waits_for_room() {
        let (helper, mut raw) = helper_with_raw_peer(512).await;
        let channel = Arc::new(HelperChannel::new(helper.clone()));
        // The peer reads nothing: the pipe fills, the writer blocks, and
        // then the queue stays full.
        let mut n = 0;
        for _ in 0..20 {
            while helper
                .try_report_usage(serde_json::json!({"agentUse": {
                    "op": "sign_request", "key": format!("SHA256:{n}"), "decision": "allow"
                }}))
                .is_ok()
            {
                n += 1;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let waiting = {
            let channel = channel.clone();
            tokio::spawn(async move {
                channel
                    .distro_sign(DistroAgentUse {
                        op: "sign_request".into(),
                        key: "SHA256:last".into(),
                        decision: "allow".into(),
                    })
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished());
        raw.send(&crate::channel::wire::goaway("revoked")).await;
        tokio::time::timeout(Duration::from_millis(100), waiting)
            .await
            .expect("the waiting report was not woken by the GOAWAY")
            .unwrap();
        assert_eq!(channel.unsent(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn reports_that_found_no_room_or_no_channel_are_counted_as_not_sent() {
        let (helper, daemon) = ends().await;
        let channel = HelperChannel::new(helper.clone());
        for _ in 0..5 {
            channel.distro_request(DistroAgentUse {
                op: "request_identities".into(),
                key: "-".into(),
                decision: "allow".into(),
            });
        }
        daemon.close();
        tokio::time::timeout(5 * SECOND, helper.closed())
            .await
            .unwrap();
        channel.distro_request(DistroAgentUse {
            op: "sign_request".into(),
            key: "SHA256:k".into(),
            decision: "canceled".into(),
        });
        channel.flush_lists().await;
        channel.count_unflushed();
        // One sign, and the four lists counted after the first was sent.
        assert_eq!(channel.unsent(), 5);
    }
}

// --- The distro agent of the launching shell

#[tokio::test]
async fn the_distro_agent_is_the_socket_the_launching_shell_named() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut connection, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                if read_frame(&mut connection).await.is_some() {
                    let _ = connection
                        .write_all(&frame(&identities_payload(&[(key(2), "d".to_owned())])))
                        .await;
                }
            });
        }
    });
    let agent = distro_agent(Some(&path)).expect("an agent for a socket");
    let reply = agent.round_trip(&list_request()).await.unwrap();
    assert_eq!(parse_identities(&reply).unwrap().len(), 1);
    // A fresh connection per request: a second one works too.
    assert!(agent.round_trip(&list_request()).await.is_ok());
}

#[test]
fn no_socket_means_no_distro_agent() {
    assert!(distro_agent(None).is_none());
    assert!(distro_agent(Some(std::path::Path::new(""))).is_none());
}
