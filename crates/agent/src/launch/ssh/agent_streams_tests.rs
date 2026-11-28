//! The daemon's end of the ssh agent streams of a WSL launch, driven over a
//! served channel by a helper written by hand: the key policy of the
//! configuration whatever the helper asks, the budget of eight streams, the
//! end of the streams with the session, and the log lines.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use agentdesktop_core::model::{WslLaunchEnded, WslLaunchStarted};

use super::agent_streams::*;
use super::test_support::*;
use super::*;
use crate::channel::wire::{self, LAUNCH, Raw};
use crate::channel::{Stream, StreamKind};
use crate::launch::wsl_channel::{ChannelEnd, ChannelHost, StreamServer, serve_channel};
use crate::llm_proxy::REVOCATION_POLL;

const SECOND: Duration = Duration::from_secs(1);
const SESSION: &str = "fedcba9876543210";
const AGENT: u8 = 2;
const RELAY: u8 = 1;

struct Flag(Arc<AtomicBool>);

impl Liveness for Flag {
    fn live(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct Host(Arc<AtomicBool>);

impl ChannelHost for Host {
    fn started(&self, _: WslLaunchStarted) {}
    fn ended(&self, _: WslLaunchEnded) {}
    fn session_live(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    fn lost(&self) {}
}

/// Stands in for the relay entry: counts its streams and holds them.
#[derive(Default)]
struct RelayStub(AtomicUsize);

impl StreamServer for RelayStub {
    fn serve(&self, _kind: StreamKind, stream: Stream) {
        self.0.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let _held = stream;
            std::future::pending::<()>().await;
        });
    }
}

struct Rig {
    raw: Raw,
    windows: Arc<FakeAgent>,
    live: Arc<AtomicBool>,
    relay: Arc<RelayStub>,
    end: tokio::task::JoinHandle<ChannelEnd>,
    // Keeps the daemon from stopping.
    _stop: tokio::sync::oneshot::Sender<()>,
}

/// A served channel whose agent streams go to a Windows agent holding
/// `windows`, under `keys`; without `hosts` the launch has no ssh setup.
async fn rig(keys: &[&str], windows: &[(Vec<u8>, &str)], hosts: bool) -> Rig {
    let windows = FakeAgent::new("windows", windows);
    let live = Arc::new(AtomicBool::new(true));
    let relay = Arc::new(RelayStub::default());
    let keys: Vec<String> = keys.iter().map(|key| (*key).to_owned()).collect();
    let agent = hosts.then(|| {
        Arc::new(AgentStreams::new(
            &keys,
            windows.clone(),
            Arc::new(Flag(live.clone())),
            SESSION.to_owned(),
            LAUNCH.to_owned(),
        ))
    });
    let streams = Arc::new(SshChannelStreams::new(relay.clone(), agent));
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let (stop, stopping) = tokio::sync::oneshot::channel();
    let end = tokio::spawn(serve_channel(
        ours,
        LAUNCH,
        Arc::new(Host(live.clone())),
        streams,
        stopping,
    ));
    let mut raw = Raw { io: theirs };
    raw.send(&wire::hello_helper()).await;
    let hello = raw.frame(5 * SECOND).await.expect("the daemon's HELLO");
    assert_eq!(hello.frame_type, 0);
    Rig {
        raw,
        windows,
        live,
        relay,
        end,
        _stop: stop,
    }
}

/// What came back on a stream.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Data(Vec<u8>),
    /// Reset or ended, with the frame type.
    Gone(u8),
    Silent,
}

impl Rig {
    async fn open(&mut self, id: u32) {
        self.raw.send(&wire::open(id, AGENT)).await;
    }

    async fn send(&mut self, id: u32, request: &[u8]) {
        self.raw.send(&wire::data(id, request)).await;
    }

    /// The next thing the daemon says on stream `id`.
    async fn answer(&mut self, id: u32) -> Answer {
        let seen = self
            .raw
            .until(5 * SECOND, |got| {
                got.stream == id && matches!(got.frame_type, 2 | 4 | 5)
            })
            .await;
        match seen.and_then(|mut frames| frames.pop()) {
            Some(got) if got.frame_type == 2 => Answer::Data(got.payload),
            Some(got) => Answer::Gone(got.frame_type),
            None => Answer::Silent,
        }
    }

    /// One request and its answer on a new stream.
    async fn ask(&mut self, id: u32, request: &[u8]) -> Answer {
        self.open(id).await;
        self.send(id, request).await;
        self.answer(id).await
    }
}

fn keys_of(answer: &Answer) -> Vec<Vec<u8>> {
    let Answer::Data(reply) = answer else {
        panic!("no answer: {answer:?}");
    };
    parse_identities(reply)
        .unwrap_or_else(|| panic!("not a clean list: {reply:?}"))
        .into_iter()
        .map(|(blob, _)| blob)
        .collect()
}

// --- The key policy of the configuration, whatever the helper asks

#[tokio::test(start_paused = true)]
async fn the_list_on_an_agent_stream_holds_only_the_keys_the_configuration_allows() {
    let allowed = fingerprint(&key(2));
    let mut r = rig(
        &[allowed.as_str()],
        &[(key(1), "a"), (key(2), "b"), (key(3), "c")],
        true,
    )
    .await;
    let answer = r.ask(1, &list_request()).await;
    assert_eq!(keys_of(&answer), vec![key(2)]);
}

#[tokio::test(start_paused = true)]
async fn under_the_wildcard_the_whole_windows_list_passes() {
    let mut r = rig(&["*"], &[(key(1), "a"), (key(2), "b")], true).await;
    let answer = r.ask(1, &list_request()).await;
    assert_eq!(keys_of(&answer), vec![key(1), key(2)]);
}

#[tokio::test(start_paused = true)]
async fn with_no_configured_keys_the_list_is_empty_and_no_sign_reaches_the_windows_agent() {
    let mut r = rig(&[], &[(key(1), "a")], true).await;
    let answer = r.ask(1, &list_request()).await;
    assert!(keys_of(&answer).is_empty());
    r.send(1, &sign_request(&key(1))).await;
    assert_eq!(r.answer(1).await, Answer::Data(FAILURE.to_vec()));
    assert!(r.windows.signed().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_sign_for_a_key_outside_the_configuration_is_refused_and_never_reaches_the_windows_agent()
{
    let allowed = fingerprint(&key(2));
    let mut r = rig(&[allowed.as_str()], &[(key(1), "a"), (key(2), "b")], true).await;
    let answer = r.ask(1, &sign_request(&key(1))).await;
    assert_eq!(answer, Answer::Data(FAILURE.to_vec()));
    assert!(r.windows.signed().is_empty());
    // The key it does allow is signed.
    r.send(1, &sign_request(&key(2))).await;
    let Answer::Data(reply) = r.answer(1).await else {
        panic!("no answer");
    };
    assert_eq!(signature_tag(&reply).as_deref(), Some(&b"windows"[..]));
    assert_eq!(r.windows.signed(), vec![key(2)]);
}

#[tokio::test(start_paused = true)]
async fn add_remove_lock_unlock_and_extension_requests_are_refused_and_never_reach_the_windows_agent()
 {
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.open(1).await;
    for op in [
        SSH_AGENTC_ADD_IDENTITY,
        SSH_AGENTC_REMOVE_IDENTITY,
        SSH_AGENTC_REMOVE_ALL_IDENTITIES,
        SSH_AGENTC_LOCK,
        SSH_AGENTC_UNLOCK,
        SSH_AGENTC_EXTENSION,
        SSH_AGENTC_ADD_ID_CONSTRAINED,
    ] {
        r.send(1, &frame(&[op, 0, 0, 0, 0])).await;
        assert_eq!(r.answer(1).await, Answer::Data(FAILURE.to_vec()), "op {op}");
    }
    assert_eq!(r.windows.calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_frame_from_the_helper_that_is_too_long_or_empty_ends_the_stream_and_reaches_no_agent() {
    for (name, bytes) in [
        (
            "too long",
            ((MAX_AGENT_MESSAGE + 1) as u32).to_be_bytes().to_vec(),
        ),
        ("empty", vec![0, 0, 0, 0]),
    ] {
        let mut r = rig(&["*"], &[(key(1), "a")], true).await;
        // The stream is served until the broken frame comes.
        let served = r.ask(1, &list_request()).await;
        assert_eq!(keys_of(&served), vec![key(1)], "{name}");
        r.send(1, &bytes).await;
        let answer = r.answer(1).await;
        assert!(matches!(answer, Answer::Gone(_)), "{name}: {answer:?}");
        assert_eq!(
            r.windows.calls(),
            1,
            "{name}: only the list reached the agent"
        );
    }
}

// --- The budget

#[tokio::test(start_paused = true)]
async fn the_ninth_concurrent_agent_stream_is_refused_and_a_closed_one_frees_its_place() {
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    for n in 0..AGENT_STREAMS_PER_LAUNCH as u32 {
        let answer = r.ask(1 + 2 * n, &list_request()).await;
        assert_eq!(keys_of(&answer), vec![key(1)], "stream {n}");
    }
    let ninth = 1 + 2 * AGENT_STREAMS_PER_LAUNCH as u32;
    let answer = r.ask(ninth, &list_request()).await;
    assert!(matches!(answer, Answer::Gone(_)), "{answer:?}");
    let asked = r.windows.calls();
    assert_eq!(
        asked, AGENT_STREAMS_PER_LAUNCH,
        "the refused stream asked nothing"
    );

    // The first stream's helper ends its side: the place is free again.
    r.raw.send(&wire::fin(1)).await;
    let gone = r.answer(1).await;
    assert!(matches!(gone, Answer::Gone(_)), "{gone:?}");
    let answer = r.ask(ninth + 2, &list_request()).await;
    assert_eq!(keys_of(&answer), vec![key(1)]);
}

#[test]
fn a_launch_has_eight_agent_streams() {
    assert_eq!(AGENT_STREAMS_PER_LAUNCH, 8);
}

// --- The end of the launch

#[tokio::test(start_paused = true)]
async fn a_revoked_session_resets_open_agent_streams_within_a_poll_and_a_second() {
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    let answer = r.ask(1, &list_request()).await;
    assert_eq!(keys_of(&answer), vec![key(1)]);
    r.live.store(false, Ordering::SeqCst);
    let revoked_at = tokio::time::Instant::now();
    let frames = r
        .raw
        .until(5 * SECOND, |got| got.frame_type == 8)
        .await
        .expect("no GOAWAY");
    assert!(
        revoked_at.elapsed() <= REVOCATION_POLL + SECOND,
        "{:?}",
        revoked_at.elapsed()
    );
    assert!(
        frames
            .iter()
            .any(|got| got.frame_type == 5 && got.stream == 1 && got.payload == [3]),
        "{frames:?}"
    );
    assert_eq!(r.end.await.unwrap(), ChannelEnd::Revoked);
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_flight_when_the_session_is_revoked_gets_no_answer() {
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.windows.set(Behavior::Hang);
    r.open(1).await;
    r.send(1, &sign_request(&key(1))).await;
    // Let the request reach the agent.
    for _ in 0..50 {
        if r.windows.calls() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(r.windows.calls(), 1, "the sign never reached the agent");
    r.live.store(false, Ordering::SeqCst);
    let frames = r
        .raw
        .until(5 * SECOND, |got| got.frame_type == 8)
        .await
        .expect("no GOAWAY");
    assert!(
        frames
            .iter()
            .all(|got| !(got.frame_type == 2 && got.stream == 1)),
        "an answer left after the revoke: {frames:?}"
    );
    assert_eq!(r.windows.calls(), 1);
}

// --- Launches without ssh, and the relay

#[tokio::test(start_paused = true)]
async fn a_launch_without_ssh_hosts_refuses_every_agent_stream() {
    let mut r = rig(&["*"], &[(key(1), "a")], false).await;
    let answer = r.ask(1, &list_request()).await;
    assert!(matches!(answer, Answer::Gone(_)), "{answer:?}");
    assert_eq!(r.windows.calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn relay_streams_still_go_to_the_relay_and_never_to_the_agent() {
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.raw.send(&wire::open(1, RELAY)).await;
    r.raw.send(&wire::data(1, b"GET / HTTP/1.1\r\n\r\n")).await;
    for _ in 0..50 {
        if r.relay.0.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(r.relay.0.load(Ordering::SeqCst), 1);
    assert_eq!(r.windows.calls(), 0);
}

// --- What the log says

#[tokio::test(start_paused = true)]
async fn a_windows_sign_is_logged_with_the_session_in_the_shape_of_a_native_one() {
    let (logs, _guard) = capture_logs();
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    let answer = r.ask(1, &sign_request(&key(1))).await;
    assert!(matches!(answer, Answer::Data(_)));
    let lines = logs.lines_with(" op_name=");
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert_eq!(field(line, "session").as_deref(), Some(SESSION), "{line}");
    assert_eq!(field(line, "launch_id").as_deref(), Some(LAUNCH), "{line}");
    assert_eq!(
        field(line, "op_name").as_deref(),
        Some("sign_request"),
        "{line}"
    );
    assert_eq!(field(line, "decision").as_deref(), Some("allow"), "{line}");
    assert_eq!(
        field(line, "key").as_deref(),
        Some(fingerprint(&key(1)).as_str()),
        "{line}"
    );
    assert!(field(line, "source").is_none(), "{line}");
    assert!(!logs.text().contains(SIGN_PAYLOAD_MARKER));
}

// --- Streams the helper gives up on, and refusals in numbers

#[tokio::test(start_paused = true)]
async fn a_stream_the_helper_resets_while_its_request_waits_frees_its_place_at_once() {
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.windows.set(Behavior::Hang);
    for n in 0..AGENT_STREAMS_PER_LAUNCH as u32 {
        r.open(1 + 2 * n).await;
        r.send(1 + 2 * n, &sign_request(&key(1))).await;
    }
    for _ in 0..100 {
        if r.windows.calls() == AGENT_STREAMS_PER_LAUNCH {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(r.windows.calls(), AGENT_STREAMS_PER_LAUNCH);
    // The agent answers again; the helper gives up on the first stream.
    r.windows.set(Behavior::Up);
    r.raw.send(&wire::rst(1, 5)).await;
    let reset_at = tokio::time::Instant::now();
    // The place comes free within a poll; a stream opened before that is
    // refused, so the helper's next one is tried.
    let mut id = 1 + 2 * AGENT_STREAMS_PER_LAUNCH as u32;
    let answer = loop {
        let answer = r.ask(id, &list_request()).await;
        if matches!(answer, Answer::Data(_)) || reset_at.elapsed() > SECOND {
            break answer;
        }
        id += 2;
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(keys_of(&answer), vec![key(1)]);
    assert!(
        reset_at.elapsed() <= SECOND,
        "the place came free only after {:?}",
        reset_at.elapsed()
    );
}

fn refusal_lines(logs: &LogCapture) -> Vec<String> {
    logs.lines_with("ssh agent stream refused")
}

#[tokio::test(start_paused = true)]
async fn streams_refused_over_the_budget_are_logged_once_a_second_with_a_count() {
    let (logs, _guard) = capture_logs();
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    for n in 0..AGENT_STREAMS_PER_LAUNCH as u32 {
        let answer = r.ask(1 + 2 * n, &list_request()).await;
        assert_eq!(keys_of(&answer), vec![key(1)]);
    }
    let first = 1 + 2 * AGENT_STREAMS_PER_LAUNCH as u32;
    let mut burst = Vec::new();
    // Fewer than the channel's own stream limit, so every one reaches the
    // launch's agent streams.
    for n in 0..150u32 {
        burst.extend(wire::open(first + 2 * n, AGENT));
    }
    r.raw.send(&burst).await;
    let last = first + 2 * 149;
    let seen = r
        .raw
        .until(5 * SECOND, |got| got.frame_type == 5 && got.stream == last)
        .await;
    assert!(seen.is_some(), "the refusals were not all answered");
    assert_eq!(refusal_lines(&logs).len(), 1, "{}", logs.text());

    tokio::time::sleep(Duration::from_millis(1100)).await;
    r.raw.send(&wire::open(last + 2, AGENT)).await;
    let gone = r.answer(last + 2).await;
    assert!(matches!(gone, Answer::Gone(_)), "{gone:?}");
    let lines = refusal_lines(&logs);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(field(&lines[1], "not_logged").as_deref(), Some("149"));
}

#[tokio::test(start_paused = true)]
async fn agent_streams_of_a_launch_without_ssh_hosts_are_refused_with_few_log_lines() {
    let (logs, _guard) = capture_logs();
    let mut r = rig(&["*"], &[(key(1), "a")], false).await;
    let mut burst = Vec::new();
    for n in 0..100u32 {
        burst.extend(wire::open(1 + 2 * n, AGENT));
    }
    r.raw.send(&burst).await;
    let seen = r
        .raw
        .until(5 * SECOND, |got| got.frame_type == 5 && got.stream == 199)
        .await;
    assert!(seen.is_some());
    assert_eq!(refusal_lines(&logs).len(), 1, "{}", logs.text());
    assert_eq!(r.windows.calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_windows_sign_in_flight_when_the_session_is_revoked_is_logged_as_canceled() {
    let (logs, _guard) = capture_logs();
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.windows.set(Behavior::Hang);
    r.open(1).await;
    r.send(1, &sign_request(&key(1))).await;
    for _ in 0..50 {
        if r.windows.calls() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    r.live.store(false, Ordering::SeqCst);
    r.raw
        .until(5 * SECOND, |got| got.frame_type == 8)
        .await
        .expect("no GOAWAY");
    tokio::time::sleep(SECOND).await;
    let canceled: Vec<String> = logs
        .lines_with(" op_name=")
        .into_iter()
        .filter(|line| field(line, "op_name").as_deref() == Some("sign_request"))
        .collect();
    assert_eq!(canceled.len(), 1, "{}", logs.text());
    assert_eq!(field(&canceled[0], "outcome").as_deref(), Some("canceled"));
}

#[tokio::test(start_paused = true)]
async fn lists_of_a_launch_are_written_once_a_second_with_their_count() {
    let (logs, _guard) = capture_logs();
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.open(1).await;
    for _ in 0..30 {
        r.send(1, &list_request()).await;
        assert_eq!(keys_of(&r.answer(1).await), vec![key(1)]);
    }
    // A second stream counts into the same lines.
    let answer = r.ask(3, &list_request()).await;
    assert_eq!(keys_of(&answer), vec![key(1)]);
    let lists = |logs: &LogCapture| -> Vec<String> {
        logs.lines_with(" op_name=")
            .into_iter()
            .filter(|line| field(line, "op_name").as_deref() == Some("request_identities"))
            .collect()
    };
    assert_eq!(lists(&logs).len(), 1, "{}", logs.text());
    assert_eq!(field(&lists(&logs)[0], "count").as_deref(), Some("1"));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let answer = r.ask(5, &list_request()).await;
    assert_eq!(keys_of(&answer), vec![key(1)]);
    let lines = lists(&logs);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(field(&lines[1], "count").as_deref(), Some("31"));
    assert_eq!(field(&lines[1], "session").as_deref(), Some(SESSION));
    assert_eq!(field(&lines[1], "decision").as_deref(), Some("allow"));
}

#[tokio::test(start_paused = true)]
async fn counted_lists_and_refusals_are_written_when_the_launch_ends() {
    let (logs, _guard) = capture_logs();
    {
        let lines = AgentLines::new(SESSION, LAUNCH);
        for _ in 0..10 {
            lines.emit(
                SSH_AGENTC_REQUEST_IDENTITIES,
                "request_identities",
                "upstream_unreachable",
                "-",
                tokio::time::Instant::now(),
                "complete",
            );
        }
    }
    let written: Vec<String> = logs.lines_with("op_name=request_identities");
    assert_eq!(written.len(), 2, "{written:?}");
    assert_eq!(field(&written[1], "count").as_deref(), Some("9"));

    {
        let refused = RefusedStreams::new(LAUNCH.to_owned());
        for id in 0..5 {
            refused.refused(id, "test");
        }
    }
    let ended = logs.lines_with("not logged one by one");
    assert_eq!(ended.len(), 1, "{}", logs.text());
    assert_eq!(field(&ended[0], "not_logged").as_deref(), Some("4"));
}

#[tokio::test(start_paused = true)]
async fn refusals_are_passed_on_when_asked_for() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = {
        let seen = seen.clone();
        Arc::new(move |op_name: &str, key: &str, _decision: &str| {
            seen.lock()
                .unwrap()
                .push((op_name.to_owned(), key.to_owned()));
        })
    };
    let lines = AgentLines::new(SESSION, LAUNCH).with_refusals(sink);
    let now = tokio::time::Instant::now();
    lines.emit(
        SSH_AGENTC_EXTENSION,
        "refused:27",
        "refuse",
        "-",
        now,
        "complete",
    );
    lines.emit(
        SSH_AGENTC_SIGN_REQUEST,
        "sign_request",
        "refuse",
        "SHA256:k",
        now,
        "complete",
    );
    lines.emit(
        SSH_AGENTC_SIGN_REQUEST,
        "sign_request",
        "allow",
        "SHA256:k",
        now,
        "complete",
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            ("refused:27".to_owned(), "-".to_owned()),
            ("sign_request".to_owned(), "SHA256:k".to_owned())
        ]
    );
}

#[tokio::test]
async fn a_leg_dropped_while_it_pumps_is_logged_as_canceled() {
    let (logs, _guard) = capture_logs();
    let host = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = host.local_addr().unwrap().port();
    let _held = tokio::spawn(async move {
        let (socket, _) = host.accept().await.unwrap();
        let _socket = socket;
        std::future::pending::<()>().await;
    });
    let sessions = crate::llm_proxy::sessions::SessionRegistry::default();
    let session = sessions
        .register(
            "claude-code",
            "leg test",
            crate::llm_proxy::sessions::DEFAULT_IDLE_TTL,
            now_unix(),
        )
        .unwrap();
    let (box_side, _ours) = tokio::io::duplex(1024);
    let budget = ConnectionBudget::new(1);
    let leg = serve_leg_connection(
        box_side,
        budget.try_acquire().unwrap(),
        "127.0.0.1",
        port,
        &sessions,
        &session.id,
        LAUNCH,
    );
    // The pump runs; then its owner goes away (the relay entry of an ended
    // session drops its legs).
    let _ = tokio::time::timeout(Duration::from_millis(300), leg).await;
    let line = logs
        .lines_with("ssh leg connection")
        .pop()
        .expect("no leg line");
    assert_eq!(
        field(&line, "outcome").as_deref(),
        Some("canceled"),
        "{line}"
    );
    assert!(budget.try_acquire().is_some(), "the place was not freed");
}

#[tokio::test(start_paused = true)]
async fn refusals_are_named_and_session_bind_is_counted() {
    let (logs, _guard) = capture_logs();
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.open(1).await;
    let mut session_bind = vec![SSH_AGENTC_EXTENSION];
    session_bind.extend(string(b"session-bind@openssh.com"));
    session_bind.extend(string(&key(1)));
    let mut other_extension = vec![SSH_AGENTC_EXTENSION];
    other_extension.extend(string(b"query"));
    for request in [
        frame(&[SSH_AGENTC_ADD_IDENTITY, 0, 0, 0, 0]),
        frame(&[SSH_AGENTC_LOCK, 0, 0, 0, 0]),
        frame(&other_extension),
    ]
    .into_iter()
    .chain(std::iter::repeat_n(frame(&session_bind), 10))
    {
        r.send(1, &request).await;
        assert_eq!(r.answer(1).await, Answer::Data(FAILURE.to_vec()));
    }
    let refused = logs.lines_with(" op_name=refused:");
    let named: Vec<(String, String)> = refused
        .iter()
        .map(|line| {
            (
                field(line, "op_name").unwrap(),
                field(line, "request").unwrap(),
            )
        })
        .collect();
    assert_eq!(
        named,
        vec![
            ("refused:17".to_owned(), "add_identity".to_owned()),
            ("refused:22".to_owned(), "lock".to_owned()),
            ("refused:27".to_owned(), "extension".to_owned()),
            (
                "refused:27".to_owned(),
                "extension:session-bind@openssh.com".to_owned()
            ),
        ],
        "{}",
        logs.text()
    );
    assert_eq!(field(&refused[3], "count").as_deref(), Some("1"));
    assert_eq!(r.windows.calls(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_sign_the_windows_agent_refuses_is_logged_as_refused_by_the_agent() {
    let (logs, _guard) = capture_logs();
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.windows.set(Behavior::Locked);
    let answer = r.ask(1, &sign_request(&key(1))).await;
    assert_eq!(answer, Answer::Data(FAILURE.to_vec()));
    let line = logs
        .lines_with(" op_name=sign_request")
        .pop()
        .expect("no sign line");
    assert_eq!(
        field(&line, "decision").as_deref(),
        Some("agent_refused"),
        "{line}"
    );
}

#[tokio::test]
async fn a_native_leg_to_a_closed_port_is_logged_as_failed() {
    let (logs, _guard) = capture_logs();
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let sessions = crate::llm_proxy::sessions::SessionRegistry::default();
    let (box_side, _ours) = tokio::io::duplex(1024);
    let budget = ConnectionBudget::new(1);
    tokio::time::timeout(
        Duration::from_secs(15),
        serve_leg_connection(
            box_side,
            budget.try_acquire().unwrap(),
            "127.0.0.1",
            port,
            &sessions,
            SESSION,
            LAUNCH,
        ),
    )
    .await
    .expect("the dial did not end");
    let line = logs
        .lines_with("ssh leg connection")
        .pop()
        .expect("no leg line");
    assert_eq!(field(&line, "outcome").as_deref(), Some("failed"), "{line}");
    assert!(
        field(&line, "reason").is_some_and(|reason| !reason.is_empty()),
        "{line}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn the_native_agent_socket_counts_lists_across_its_connections() {
    use tokio::io::AsyncWriteExt;
    let (logs, _guard) = capture_logs();
    let dir = tempfile::tempdir().unwrap();
    // The user's agent behind a socket.
    let agent_path = dir.path().join("user-agent.sock");
    let agent = FakeAgent::new("user", &[(key(1), "u")]);
    let agent_listener = tokio::net::UnixListener::bind(&agent_path).unwrap();
    tokio::spawn(async move {
        while let Ok((mut connection, _)) = agent_listener.accept().await {
            let agent = agent.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                let mut header = [0u8; 4];
                while connection.read_exact(&mut header).await.is_ok() {
                    let mut request = header.to_vec();
                    request.resize(4 + u32::from_be_bytes(header) as usize, 0);
                    if connection.read_exact(&mut request[4..]).await.is_err() {
                        return;
                    }
                    let reply = agent.round_trip(&request).await.unwrap();
                    if connection.write_all(&reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let sessions = crate::llm_proxy::sessions::SessionRegistry::default();
    let session = sessions
        .register(
            "claude-code",
            "native socket test",
            crate::llm_proxy::sessions::DEFAULT_IDLE_TTL,
            now_unix(),
        )
        .unwrap();
    let box_path = dir.path().join("agent.sock");
    let listener = unix::bind_private(&box_path).unwrap();
    unix::start_agent_socket_server(
        listener,
        Some(agent_path),
        AgentPolicy::from_config_keys(&["*".to_owned()]),
        sessions.clone(),
        session.id.clone(),
        LAUNCH.to_owned(),
        Arc::new(now_unix),
    )
    .unwrap();
    async fn lists_on_a_connection(path: &std::path::Path, n: usize) {
        use tokio::io::AsyncReadExt;
        let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
        for _ in 0..n {
            stream.write_all(&list_request()).await.unwrap();
            let mut header = [0u8; 4];
            stream.read_exact(&mut header).await.unwrap();
            let mut rest = vec![0u8; u32::from_be_bytes(header) as usize];
            stream.read_exact(&mut rest).await.unwrap();
        }
    }
    let lists = |logs: &LogCapture| logs.lines_with("op_name=request_identities");
    tokio::time::timeout(Duration::from_secs(15), async {
        lists_on_a_connection(&box_path, 5).await;
        lists_on_a_connection(&box_path, 5).await;
    })
    .await
    .unwrap();
    assert_eq!(
        lists(&logs).len(),
        1,
        "one line for both connections: {}",
        logs.text()
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    tokio::time::timeout(Duration::from_secs(15), lists_on_a_connection(&box_path, 1))
        .await
        .unwrap();
    let lines = lists(&logs);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(field(&lines[1], "count").as_deref(), Some("10"));
    sessions.revoke(&session.id);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_dialled_leg_that_is_never_served_is_logged_as_canceled() {
    let (logs, _guard) = capture_logs();
    let host = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = host.local_addr().unwrap().port();
    let legs = RelaySshLegs::with_port(vec!["127.0.0.1".to_owned()], LAUNCH.to_owned(), port);
    let dialed = tokio::time::timeout(Duration::from_secs(15), legs.dial(0, SESSION))
        .await
        .unwrap()
        .expect("the dial failed");
    assert!(logs.lines_with("ssh leg connection").is_empty());
    // The box went away before its tunnel was set up.
    drop(dialed);
    let line = logs
        .lines_with("ssh leg connection")
        .pop()
        .expect("no leg line");
    assert_eq!(
        field(&line, "outcome").as_deref(),
        Some("canceled"),
        "{line}"
    );
    drop(host);
}

// --- The rate of agent requests of a launch

fn lines_with_decision(logs: &LogCapture, op_name: &str, decision: &str) -> Vec<String> {
    logs.lines_with(" op_name=")
        .into_iter()
        .filter(|line| {
            field(line, "op_name").as_deref() == Some(op_name)
                && field(line, "decision").as_deref() == Some(decision)
        })
        .collect()
}

/// The daemon's limit on a launch's agent streams, scaled from the box's.
fn daemon_limit(box_limit: f64) -> usize {
    (box_limit * HELPER_STREAM_RATE_FACTOR) as usize
}

#[tokio::test(start_paused = true)]
async fn signs_past_the_burst_are_refused_at_once_counted_and_refilled_after_a_second() {
    let (logs, _guard) = capture_logs();
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.open(1).await;
    let burst = daemon_limit(SIGN_BURST);
    let mut served = 0;
    let mut refused = 0;
    for _ in 0..burst + 5 {
        r.send(1, &sign_request(&key(1))).await;
        match r.answer(1).await {
            Answer::Data(reply) if reply == FAILURE.to_vec() => refused += 1,
            Answer::Data(_) => served += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((served, refused), (burst, 5));
    assert_eq!(
        r.windows.signed().len(),
        burst,
        "a refused sign reached the agent"
    );
    // Every served sign has its own line; the refusals one counted line.
    assert_eq!(
        lines_with_decision(&logs, "sign_request", "allow").len(),
        burst
    );
    let limited = lines_with_decision(&logs, "sign_request", "rate_limited");
    assert_eq!(limited.len(), 1, "{}", logs.text());
    assert_eq!(field(&limited[0], "count").as_deref(), Some("1"));
    assert_eq!(field(&limited[0], "session").as_deref(), Some(SESSION));

    // A second later, a second's worth more.
    tokio::time::sleep(SECOND).await;
    let per_second = daemon_limit(SIGNS_PER_SECOND);
    let mut again = 0;
    for _ in 0..per_second + 2 {
        r.send(1, &sign_request(&key(1))).await;
        if let Answer::Data(reply) = r.answer(1).await
            && reply != FAILURE.to_vec()
        {
            again += 1;
        }
    }
    assert_eq!(again, per_second);
    let limited = lines_with_decision(&logs, "sign_request", "rate_limited");
    assert_eq!(limited.len(), 2, "{}", logs.text());
    // The four counted in the first second and the first of this one.
    assert_eq!(field(&limited[1], "count").as_deref(), Some("5"));
}

#[tokio::test(start_paused = true)]
async fn lists_and_other_requests_share_their_own_limit() {
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.open(1).await;
    let burst = daemon_limit(OTHER_REQUEST_BURST);
    let mut listed = 0;
    for _ in 0..burst + 5 {
        r.send(1, &list_request()).await;
        if let Answer::Data(reply) = r.answer(1).await
            && reply != FAILURE.to_vec()
        {
            listed += 1;
        }
    }
    assert_eq!(listed, burst);
    // Signs have a limit of their own.
    r.send(1, &sign_request(&key(1))).await;
    let Answer::Data(reply) = r.answer(1).await else {
        panic!("no answer")
    };
    assert_ne!(reply, FAILURE.to_vec());
}

/// A helper sends the daemon at most what its own limit lets through, and
/// for a sign also a list to find the agent; all of it is served.
#[tokio::test(start_paused = true)]
async fn the_most_an_honest_helper_sends_is_never_limited() {
    let (logs, _guard) = capture_logs();
    let mut r = rig(&["*"], &[(key(1), "a")], true).await;
    r.open(1).await;
    for second in 0..3 {
        let (signs, others) = if second == 0 {
            (SIGN_BURST as usize, OTHER_REQUEST_BURST as usize)
        } else {
            (
                SIGNS_PER_SECOND as usize,
                OTHER_REQUESTS_PER_SECOND as usize,
            )
        };
        for _ in 0..others + signs {
            r.send(1, &list_request()).await;
            let Answer::Data(reply) = r.answer(1).await else {
                panic!("no answer")
            };
            assert_ne!(reply, FAILURE.to_vec(), "a list was limited");
        }
        for _ in 0..signs {
            r.send(1, &sign_request(&key(1))).await;
            let Answer::Data(reply) = r.answer(1).await else {
                panic!("no answer")
            };
            assert_ne!(reply, FAILURE.to_vec(), "a sign was limited");
        }
        tokio::time::sleep(SECOND).await;
    }
    assert!(
        lines_with_decision(&logs, "sign_request", "rate_limited").is_empty()
            && lines_with_decision(&logs, "request_identities", "rate_limited").is_empty(),
        "{}",
        logs.text()
    );
}

#[tokio::test(start_paused = true)]
async fn each_launch_has_a_limit_of_its_own() {
    let mut first = rig(&["*"], &[(key(1), "a")], true).await;
    let mut second = rig(&["*"], &[(key(1), "a")], true).await;
    let burst = daemon_limit(SIGN_BURST);
    for r in [&mut first, &mut second] {
        r.open(1).await;
        for _ in 0..burst {
            r.send(1, &sign_request(&key(1))).await;
            let Answer::Data(reply) = r.answer(1).await else {
                panic!("no answer")
            };
            assert_ne!(reply, FAILURE.to_vec());
        }
    }
    assert_eq!(first.windows.signed().len(), burst);
    assert_eq!(second.windows.signed().len(), burst);
}
