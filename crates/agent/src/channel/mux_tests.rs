//! The multiplexer: the rules that depend on order (checked against a peer
//! written by hand), flow control, the end of a stream, and many streams
//! over a small pipe.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::wire::{self, LAUNCH, Raw};
use super::*;

const SECOND: Duration = Duration::from_secs(1);

/// A multiplexer of `role` with the test as its peer.
fn with_raw(role: Role) -> (Mux, Raw) {
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    (Mux::start(ours, role, LAUNCH), Raw { io: theirs })
}

/// A daemon-side multiplexer whose peer has said `HELLO`.
async fn daemon_after_hello() -> (Mux, Raw) {
    let (mux, mut raw) = with_raw(Role::Daemon);
    raw.send(&wire::hello_helper()).await;
    (mux, raw)
}

/// A helper-side multiplexer whose peer has said `HELLO`.
async fn helper_after_hello() -> (Mux, Raw) {
    let (mux, mut raw) = with_raw(Role::Helper);
    raw.send(&wire::hello_daemon()).await;
    mux.ready().await.expect("the daemon's HELLO arrived");
    (mux, raw)
}

fn joined(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.iter().flatten().copied().collect()
}

/// The two ends joined by a pipe of `capacity` bytes.
fn pair(capacity: usize) -> (Mux, Mux) {
    let (a, b) = tokio::io::duplex(capacity);
    (
        Mux::start(a, Role::Helper, LAUNCH),
        Mux::start(b, Role::Daemon, LAUNCH),
    )
}

// --- Rules that depend on order: each ends the channel for its own rule.

/// The daemon's multiplexer ends with `rule` after the peer sends `frames`
/// (behind its `HELLO`), and says `GOAWAY protocol`.
async fn daemon_ends_with(rule: Rule, frames: Vec<Vec<u8>>) {
    let (mux, mut raw) = daemon_after_hello().await;
    raw.send(&joined(&frames)).await;
    let ending = tokio::time::timeout(5 * SECOND, mux.closed())
        .await
        .expect("the channel did not end");
    assert_eq!(ending, Ending::Protocol(rule));
    let goaway = raw
        .until(5 * SECOND, |got| got.frame_type == 8)
        .await
        .expect("no GOAWAY")
        .pop()
        .unwrap();
    assert_eq!(goaway.json()["reason"], "protocol");
}

/// The positive control of the tests below: the frames before the broken
/// one are fine.
#[tokio::test(start_paused = true)]
async fn a_peer_that_follows_the_rules_is_admitted_and_not_ended() {
    let (mux, mut raw) = daemon_after_hello().await;
    raw.send(&joined(&[
        wire::open(1, 1),
        wire::data(1, b"hello"),
        wire::fin(1),
        wire::open(3, 2),
    ]))
    .await;
    let (kind, stream) = mux.accept().await.expect("a stream");
    assert_eq!((kind, stream.id()), (StreamKind::Relay, 1));
    let (kind, stream) = mux.accept().await.expect("another stream");
    assert_eq!((kind, stream.id()), (StreamKind::Agent, 3));
    assert!(tokio::time::timeout(SECOND, mux.closed()).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn an_even_stream_id_from_the_helper_ends_the_channel() {
    daemon_ends_with(Rule::StreamId, vec![wire::open(2, 1)]).await;
}

#[tokio::test(start_paused = true)]
async fn a_stream_id_not_above_the_last_ends_the_channel() {
    daemon_ends_with(Rule::StreamId, vec![wire::open(5, 1), wire::open(3, 1)]).await;
}

#[tokio::test(start_paused = true)]
async fn the_same_stream_id_twice_ends_the_channel() {
    daemon_ends_with(Rule::StreamId, vec![wire::open(3, 1), wire::open(3, 1)]).await;
}

#[tokio::test(start_paused = true)]
async fn open_from_the_daemon_ends_the_helpers_channel() {
    let (mux, mut raw) = with_raw(Role::Helper);
    raw.send(&joined(&[wire::hello_daemon(), wire::open(2, 1)]))
        .await;
    let ending = tokio::time::timeout(5 * SECOND, mux.closed())
        .await
        .unwrap();
    assert_eq!(ending, Ending::Protocol(Rule::StreamId));
}

#[tokio::test(start_paused = true)]
async fn a_frame_other_than_open_for_an_id_never_opened_ends_the_channel() {
    for frame in [
        wire::data(7, b"x"),
        wire::window(7, 1),
        wire::fin(7),
        wire::rst(7, 5),
    ] {
        daemon_ends_with(Rule::StreamId, vec![wire::open(1, 1), frame]).await;
    }
}

#[tokio::test(start_paused = true)]
async fn data_past_the_credit_ends_the_channel() {
    // Eight frames of 16 KiB are the credit; nobody reads, so none returns.
    let chunk = vec![7u8; MAX_PAYLOAD];
    let mut frames = vec![wire::open(1, 1)];
    frames.extend((0..9).map(|_| wire::data(1, &chunk)));
    daemon_ends_with(Rule::Credit, frames).await;
}

#[tokio::test(start_paused = true)]
async fn data_up_to_the_credit_is_accepted() {
    let (mux, mut raw) = daemon_after_hello().await;
    let chunk = vec![7u8; MAX_PAYLOAD];
    let mut frames = vec![wire::open(1, 1)];
    frames.extend((0..8).map(|_| wire::data(1, &chunk)));
    raw.send(&joined(&frames)).await;
    let (_, stream) = mux.accept().await.expect("the stream");
    tokio::time::sleep(SECOND).await;
    assert_eq!(stream.stats().received, INITIAL_CREDIT);
    assert!(tokio::time::timeout(SECOND, mux.closed()).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_window_that_lifts_the_credit_above_the_limit_ends_the_channel() {
    daemon_ends_with(Rule::Credit, vec![wire::open(1, 1), wire::window(1, 1)]).await;
}

#[tokio::test(start_paused = true)]
async fn data_after_the_senders_fin_ends_the_channel() {
    daemon_ends_with(
        Rule::AfterFin,
        vec![wire::open(1, 1), wire::fin(1), wire::data(1, b"x")],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_second_fin_ends_the_channel() {
    daemon_ends_with(
        Rule::AfterFin,
        vec![wire::open(1, 1), wire::fin(1), wire::fin(1)],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_frame_before_hello_ends_the_channel() {
    let (mux, mut raw) = with_raw(Role::Daemon);
    raw.send(&wire::open(1, 1)).await;
    let ending = tokio::time::timeout(5 * SECOND, mux.closed())
        .await
        .unwrap();
    assert_eq!(ending, Ending::Protocol(Rule::Order));
}

#[tokio::test(start_paused = true)]
async fn a_frame_before_hello_gets_no_goaway_and_the_pipe_closes_without_a_byte() {
    // Nothing goes before the daemon's HELLO, which would tell the helper
    // the channel works: it sees the pipe end and builds no box.
    let (mux, mut raw) = with_raw(Role::Daemon);
    raw.send(&wire::open(1, 1)).await;
    let mut sent = Vec::new();
    tokio::time::timeout(5 * SECOND, raw.io.read_to_end(&mut sent))
        .await
        .expect("the pipe stayed open")
        .unwrap();
    assert!(sent.is_empty(), "{sent:?}");
    assert_eq!(mux.closed().await, Ending::Protocol(Rule::Order));
}

#[tokio::test(start_paused = true)]
async fn a_second_hello_ends_the_channel() {
    daemon_ends_with(Rule::Order, vec![wire::hello_helper()]).await;
}

#[tokio::test(start_paused = true)]
async fn a_hello_of_another_version_ends_the_channel() {
    let (mux, mut raw) = with_raw(Role::Daemon);
    raw.send(&wire::raw(
        0,
        0,
        0,
        br#"{"version":2,"launchId":"0123456789abcdef"}"#,
    ))
    .await;
    let ending = tokio::time::timeout(5 * SECOND, mux.closed())
        .await
        .unwrap();
    assert_eq!(ending, Ending::Protocol(Rule::Hello));
}

#[tokio::test(start_paused = true)]
async fn a_hello_for_another_launch_ends_the_channel() {
    let (mux, mut raw) = with_raw(Role::Daemon);
    raw.send(&wire::raw(
        0,
        0,
        0,
        br#"{"version":1,"launchId":"fedcba9876543210"}"#,
    ))
    .await;
    let ending = tokio::time::timeout(5 * SECOND, mux.closed())
        .await
        .unwrap();
    assert_eq!(ending, Ending::Protocol(Rule::Hello));
}

#[tokio::test(start_paused = true)]
async fn a_daemon_hello_of_another_version_ends_the_helpers_channel() {
    let (mux, mut raw) = with_raw(Role::Helper);
    raw.send(&wire::raw(0, 0, 0, br#"{"version":2}"#)).await;
    let ending = tokio::time::timeout(5 * SECOND, mux.closed())
        .await
        .unwrap();
    assert_eq!(ending, Ending::Protocol(Rule::Hello));
}

#[tokio::test(start_paused = true)]
async fn input_that_ends_inside_a_frame_ends_the_channel() {
    let (mux, mut raw) = daemon_after_hello().await;
    raw.send(&wire::data(1, b"abcdef")[..8]).await;
    drop(raw);
    let ending = tokio::time::timeout(5 * SECOND, mux.closed())
        .await
        .unwrap();
    assert_eq!(ending, Ending::Protocol(Rule::Truncated));
}

#[tokio::test(start_paused = true)]
async fn input_that_ends_between_frames_is_an_end_of_file() {
    let (mux, raw) = daemon_after_hello().await;
    drop(raw);
    let ending = tokio::time::timeout(5 * SECOND, mux.closed())
        .await
        .unwrap();
    assert_eq!(ending, Ending::Eof);
}

#[tokio::test(start_paused = true)]
async fn a_rule_of_the_codec_ends_the_channel_through_the_multiplexer_too() {
    daemon_ends_with(Rule::Length, vec![vec![0, 0, 0x40, 0x01, 2, 0, 0, 0, 0, 1]]).await;
}

// --- What is not an error.

#[tokio::test(start_paused = true)]
async fn an_open_of_an_unknown_kind_is_answered_with_rst_refused_and_the_channel_goes_on() {
    let (mux, mut raw) = daemon_after_hello().await;
    raw.send(&joined(&[wire::open(1, 9), wire::open(3, 1)]))
        .await;
    let (kind, stream) = mux.accept().await.expect("the next stream is admitted");
    assert_eq!((kind, stream.id()), (StreamKind::Relay, 3));
    let rst = raw
        .until(5 * SECOND, |got| got.frame_type == 5)
        .await
        .expect("no RST")
        .pop()
        .unwrap();
    assert_eq!((rst.stream, rst.payload), (1, vec![1]));
    assert!(tokio::time::timeout(SECOND, mux.closed()).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn frames_that_cross_an_rst_are_dropped_without_error() {
    let (mux, mut raw) = daemon_after_hello().await;
    raw.send(&joined(&[
        wire::open(1, 1),
        wire::rst(1, 5),
        wire::data(1, b"late"),
        wire::window(1, 4096),
        wire::fin(1),
        wire::open(3, 1),
    ]))
    .await;
    // The stream that was reset may or may not be handed out; the next one is.
    let mut seen = Vec::new();
    while let Some((_, stream)) = mux.accept().await {
        seen.push(stream.id());
        if stream.id() == 3 {
            break;
        }
    }
    assert_eq!(seen.last(), Some(&3), "{seen:?}");
    assert!(tokio::time::timeout(SECOND, mux.closed()).await.is_err());
}

// --- Limits.

#[tokio::test(start_paused = true)]
async fn the_193rd_open_is_answered_with_rst_limit_and_the_earlier_ones_are_admitted() {
    let (mux, mut raw) = daemon_after_hello().await;
    let opens: Vec<Vec<u8>> = (0..=MAX_STREAMS as u32)
        .map(|n| wire::open(2 * n + 1, 1))
        .collect();
    raw.send(&joined(&opens)).await;
    let rst = raw
        .until(5 * SECOND, |got| got.frame_type == 5)
        .await
        .expect("no RST")
        .pop()
        .unwrap();
    assert_eq!(rst.stream, 2 * MAX_STREAMS as u32 + 1);
    assert_eq!(rst.payload, vec![2], "reason limit");
    let mut held = Vec::new();
    for n in 0..MAX_STREAMS {
        let (_, stream) = mux.accept().await.expect("an admitted stream");
        assert_eq!(stream.id(), 2 * n as u32 + 1);
        held.push(stream);
    }
    assert_eq!(mux.open_streams(), MAX_STREAMS);
}

#[tokio::test(start_paused = true)]
async fn a_stream_that_ended_frees_its_place_under_the_limit() {
    let (mux, mut raw) = daemon_after_hello().await;
    let opens: Vec<Vec<u8>> = (0..MAX_STREAMS as u32)
        .map(|n| wire::open(2 * n + 1, 1))
        .collect();
    raw.send(&joined(&opens)).await;
    raw.send(&wire::rst(1, 5)).await;
    raw.send(&wire::open(2 * MAX_STREAMS as u32 + 1, 1)).await;
    // The streams are kept, so that only the RST made room.
    let mut held = Vec::new();
    for _ in 0..=MAX_STREAMS {
        held.push(mux.accept().await.expect("a stream").1);
    }
    assert_eq!(held.last().unwrap().id(), 2 * MAX_STREAMS as u32 + 1);
}

#[tokio::test(start_paused = true)]
async fn a_reset_stream_still_held_by_its_server_keeps_its_place_under_the_limit() {
    let (mux, mut raw) = daemon_after_hello().await;
    let opens: Vec<Vec<u8>> = (0..MAX_STREAMS as u32)
        .map(|n| wire::open(2 * n + 1, 1))
        .collect();
    raw.send(&joined(&opens)).await;
    let mut held = Vec::new();
    for _ in 0..MAX_STREAMS {
        held.push(mux.accept().await.expect("a stream").1);
    }
    let resets: Vec<Vec<u8>> = (0..MAX_STREAMS as u32)
        .map(|n| wire::rst(2 * n + 1, 5))
        .collect();
    raw.send(&joined(&resets)).await;
    let next = 2 * MAX_STREAMS as u32 + 1;
    raw.send(&wire::open(next, 1)).await;
    let rst = raw
        .until(5 * SECOND, |got| got.frame_type == 5)
        .await
        .expect("no RST")
        .pop()
        .unwrap();
    assert_eq!((rst.stream, rst.payload), (next, vec![2]), "reason limit");

    // Once the servers let go, the places are free.
    drop(held);
    raw.send(&wire::open(next + 2, 1)).await;
    let (_, admitted) = tokio::time::timeout(5 * SECOND, mux.accept())
        .await
        .expect("no stream admitted")
        .unwrap();
    assert_eq!(admitted.id(), next + 2);
}

#[tokio::test(start_paused = true)]
async fn the_helper_refuses_to_open_once_the_highest_id_is_used() {
    let (ours, mut daemon) = tokio::io::duplex(1 << 20);
    let mux = Mux::start_with(ours, Role::Helper, LAUNCH, 0xFFFF_FFFD);
    daemon.write_all(&wire::hello_daemon()).await.unwrap();
    mux.ready().await.unwrap();
    assert_eq!(mux.open(StreamKind::Relay).unwrap().id(), 0xFFFF_FFFD);
    assert_eq!(mux.open(StreamKind::Relay).unwrap().id(), 0xFFFF_FFFF);
    assert!(mux.open(StreamKind::Relay).is_err(), "no id is left");
}

// --- Hello, open, reports.

#[tokio::test(start_paused = true)]
async fn the_helpers_first_frame_is_hello_with_the_version_and_the_launch_id() {
    let (_mux, mut raw) = with_raw(Role::Helper);
    let first = raw.frame(5 * SECOND).await.expect("a frame");
    assert_eq!(first.frame_type, 0);
    assert_eq!(first.stream, 0);
    assert_eq!(
        first.json(),
        serde_json::json!({"version": 1, "launchId": LAUNCH})
    );
}

#[tokio::test(start_paused = true)]
async fn the_daemons_first_frame_is_hello_with_the_version() {
    let (_mux, mut raw) = with_raw(Role::Daemon);
    raw.send(&wire::hello_helper()).await;
    let first = raw.frame(5 * SECOND).await.expect("a frame");
    assert_eq!(first.frame_type, 0);
    assert_eq!(first.json(), serde_json::json!({"version": 1}));
}

#[tokio::test(start_paused = true)]
async fn the_helper_is_ready_only_after_the_daemons_hello() {
    let (mux, mut raw) = with_raw(Role::Helper);
    assert!(
        tokio::time::timeout(SECOND, mux.ready()).await.is_err(),
        "ready without a HELLO"
    );
    raw.send(&wire::hello_daemon()).await;
    tokio::time::timeout(SECOND, mux.ready())
        .await
        .expect("ready after the HELLO")
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn streams_are_opened_with_odd_ids_in_ascending_order_and_the_kind() {
    let (mux, mut raw) = helper_after_hello().await;
    let _a = mux.open(StreamKind::Relay).unwrap();
    let _b = mux.open(StreamKind::Agent).unwrap();
    let _c = mux.open(StreamKind::Relay).unwrap();
    let mut opens = Vec::new();
    let mut first = true;
    while opens.len() < 3 {
        let got = raw.frame(5 * SECOND).await.expect("an OPEN");
        if first {
            assert_eq!(got.frame_type, 0, "HELLO comes before any OPEN");
            first = false;
        }
        if got.frame_type == 1 {
            opens.push((got.stream, got.payload[0]));
        }
    }
    assert_eq!(opens, vec![(1, 1), (3, 2), (5, 1)]);
}

#[tokio::test(start_paused = true)]
async fn data_follows_open_at_once_and_is_cut_into_frames_of_at_most_16_kib() {
    let (mux, mut raw) = helper_after_hello().await;
    let mut stream = mux.open(StreamKind::Relay).unwrap();
    stream.write_all(&vec![1u8; 100_000]).await.unwrap();
    let mut total = 0;
    let mut order = Vec::new();
    while total < 100_000 {
        let got = raw.frame(5 * SECOND).await.expect("a frame");
        if got.frame_type == 0 {
            // The helper's own HELLO, read before the stream's frames.
            continue;
        }
        order.push(got.frame_type);
        if got.frame_type == 2 {
            assert!(got.payload.len() <= MAX_PAYLOAD);
            total += got.payload.len();
        }
    }
    assert_eq!(order.first(), Some(&1), "OPEN first: {order:?}");
    assert!(order[1..].iter().all(|kind| *kind == 2), "{order:?}");
}

#[tokio::test(start_paused = true)]
async fn a_report_goes_out_as_a_report_frame_and_the_daemon_hands_it_on() {
    let (helper, daemon) = pair(1 << 16);
    helper.ready().await.unwrap();
    helper
        .report(serde_json::json!({"started": {"cwd": "/work"}}))
        .unwrap();
    let report = tokio::time::timeout(5 * SECOND, daemon.next_report())
        .await
        .unwrap()
        .expect("a report");
    assert_eq!(report, serde_json::json!({"started": {"cwd": "/work"}}));
}

#[tokio::test(start_paused = true)]
async fn the_daemons_ack_reaches_the_helper() {
    let (helper, daemon) = pair(1 << 16);
    helper.ready().await.unwrap();
    helper.report(serde_json::json!({"ended": {}})).unwrap();
    daemon.next_report().await.unwrap();
    daemon.ack(serde_json::json!({"ok": true}));
    let ack = tokio::time::timeout(5 * SECOND, helper.next_ack())
        .await
        .unwrap()
        .expect("an ack");
    assert_eq!(ack, serde_json::json!({"ok": true}));
}

#[tokio::test(start_paused = true)]
async fn goaway_reaches_the_helper_with_its_reason_and_the_channel_closes() {
    let (helper, daemon) = pair(1 << 16);
    helper.ready().await.unwrap();
    daemon.goaway(GoawayReason::Revoked);
    let ending = tokio::time::timeout(5 * SECOND, helper.closed())
        .await
        .unwrap();
    assert_eq!(ending, Ending::GoAway(GoawayReason::Revoked));
    assert!(
        helper.open(StreamKind::Relay).is_err(),
        "no stream after the end"
    );
}

// --- Flow control.

#[tokio::test(start_paused = true)]
async fn the_sender_stops_at_the_credit_until_a_window_arrives() {
    let (mux, mut raw) = helper_after_hello().await;
    let mut stream = mux.open(StreamKind::Relay).unwrap();
    let probe = stream.probe();
    let written = Arc::new(AtomicUsize::new(0));
    let counter = written.clone();
    tokio::spawn(async move {
        let chunk = vec![5u8; 10_000];
        while let Ok(n) = stream.write(&chunk).await {
            counter.fetch_add(n, Ordering::SeqCst);
        }
    });
    let mut seen = 0;
    while let Some(got) = raw.frame(2 * SECOND).await {
        if got.frame_type == 2 {
            seen += got.payload.len();
        }
    }
    assert_eq!(seen, INITIAL_CREDIT, "bytes on the wire without a window");
    assert_eq!(
        written.load(Ordering::SeqCst),
        INITIAL_CREDIT,
        "bytes taken"
    );
    assert_eq!(probe.stats().send_credit, 0);
    assert!(probe.stats().queued <= INITIAL_CREDIT);

    raw.send(&wire::window(1, 20_000)).await;
    let mut more = 0;
    while let Some(got) = raw.frame(2 * SECOND).await {
        if got.frame_type == 2 {
            more += got.payload.len();
        }
    }
    assert_eq!(more, 20_000);
}

#[tokio::test(start_paused = true)]
async fn credit_comes_back_in_one_window_per_32_kib_the_consumer_took() {
    let (mux, mut raw) = daemon_after_hello().await;
    let chunk = vec![3u8; MAX_PAYLOAD];
    raw.send(&joined(&[
        wire::open(1, 1),
        wire::data(1, &chunk),
        wire::data(1, &chunk),
    ]))
    .await;
    let (_, mut stream) = mux.accept().await.unwrap();
    // 16 KiB taken: not enough for a window.
    let mut buffer = vec![0u8; MAX_PAYLOAD];
    stream.read_exact(&mut buffer).await.unwrap();
    let early = raw
        .until(SECOND, |got| got.frame_type == 3 && got.stream == 1)
        .await;
    assert!(early.is_none(), "a window after 16 KiB: {early:?}");
    stream.read_exact(&mut buffer).await.unwrap();
    let window = raw
        .until(5 * SECOND, |got| got.frame_type == 3 && got.stream == 1)
        .await
        .expect("no window after 32 KiB")
        .pop()
        .unwrap();
    assert_eq!(
        window.payload,
        (2 * MAX_PAYLOAD as u32).to_be_bytes().to_vec()
    );
}

#[tokio::test(start_paused = true)]
async fn a_fin_queued_behind_200_kib_arrives_after_the_data() {
    let (mux, mut raw) = helper_after_hello().await;
    let mut stream = mux.open(StreamKind::Relay).unwrap();
    tokio::spawn(async move {
        stream.write_all(&vec![9u8; 200 * 1024]).await.unwrap();
        stream.shutdown().await.unwrap();
        // Kept open until the test is over.
        std::future::pending::<()>().await;
    });
    let mut data = 0;
    let mut fin_after = None;
    while let Some(got) = raw.frame(5 * SECOND).await {
        match got.frame_type {
            2 => {
                data += got.payload.len();
                // The daemon side gives the credit back as it reads.
                raw.send(&wire::window(1, got.payload.len() as u32)).await;
            }
            4 => {
                fin_after = Some(data);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(fin_after, Some(200 * 1024), "FIN overtook the data");
}

// --- Streams end (through a pair of multiplexers).

async fn connected(helper: &Mux, daemon: &Mux) -> (Stream, Stream) {
    helper.ready().await.unwrap();
    let opened = helper.open(StreamKind::Relay).unwrap();
    let (_, accepted) = tokio::time::timeout(5 * SECOND, daemon.accept())
        .await
        .unwrap()
        .expect("the daemon admits the stream");
    (opened, accepted)
}

#[tokio::test(start_paused = true)]
async fn a_fin_after_the_request_leaves_the_response_open_and_all_of_it_arrives() {
    let (helper, daemon) = pair(1 << 16);
    let (mut client, mut server) = connected(&helper, &daemon).await;
    client.write_all(b"request").await.unwrap();
    client.shutdown().await.unwrap();

    let mut request = Vec::new();
    server.read_to_end(&mut request).await.unwrap();
    assert_eq!(request, b"request");
    let response: Vec<u8> = (0..300_000u32).map(|n| n as u8).collect();
    let to_send = response.clone();
    tokio::spawn(async move {
        server.write_all(&to_send).await.unwrap();
        server.shutdown().await.unwrap();
        std::future::pending::<()>().await;
    });
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, response);
}

#[tokio::test(start_paused = true)]
async fn a_fin_behind_200_kib_ends_the_read_only_after_all_of_it() {
    let (helper, daemon) = pair(1 << 16);
    let (mut client, mut server) = connected(&helper, &daemon).await;
    let expected: Vec<u8> = (0..200 * 1024u32).map(|n| (n % 251) as u8).collect();
    let to_send = expected.clone();
    tokio::spawn(async move {
        client.write_all(&to_send).await.unwrap();
        client.shutdown().await.unwrap();
        std::future::pending::<()>().await;
    });
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), expected.len());
    assert!(got == expected, "bytes differ");
}

#[tokio::test(start_paused = true)]
async fn a_fin_from_the_daemon_ends_the_read_on_the_helper_within_100_ms() {
    let (helper, daemon) = pair(1 << 16);
    let (mut client, mut server) = connected(&helper, &daemon).await;
    server.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_millis(100), client.read_to_end(&mut rest))
        .await
        .expect("the read did not end")
        .unwrap();
    assert!(rest.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_dropped_stream_resets_the_other_end_and_drops_what_was_queued() {
    let (helper, daemon) = pair(1 << 16);
    let (mut client, mut server) = connected(&helper, &daemon).await;
    client.write_all(&vec![1u8; 50_000]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(client);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut got = Vec::new();
    let error = server
        .read_to_end(&mut got)
        .await
        .expect_err("a reset is not an end of file");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    assert_eq!(server.reset_reason(), Some(RstReason::Cancelled as u8));
    assert_eq!(server.stats().received, 0, "queued data is dropped");
    assert!(server.write_all(b"x").await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_stream_dropped_on_the_daemon_resets_the_helper_end() {
    let (helper, daemon) = pair(1 << 16);
    let (mut client, server) = connected(&helper, &daemon).await;
    drop(server);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut got = Vec::new();
    assert!(client.read_to_end(&mut got).await.is_err());
    assert!(client.write_all(b"x").await.is_err());
}

#[tokio::test(start_paused = true)]
async fn data_for_a_stream_shut_down_and_dropped_returns_its_credit_and_the_others_flow() {
    let (mux, mut raw) = daemon_after_hello().await;
    raw.send(&joined(&[wire::open(1, 1), wire::open(3, 1)]))
        .await;
    let (_, mut gone) = mux.accept().await.unwrap();
    let (_, mut other) = mux.accept().await.unwrap();
    gone.shutdown().await.unwrap();
    drop(gone);
    // 300 KiB for the dropped stream: more than its credit, so the peer
    // can send it all only if the credit comes back.
    let chunk = vec![5u8; MAX_PAYLOAD];
    let mut credit = INITIAL_CREDIT;
    let mut sent = 0;
    while sent < 300 * 1024 {
        while credit < chunk.len() {
            let window = raw
                .until(5 * SECOND, |got| got.frame_type == 3 && got.stream == 1)
                .await
                .expect("the credit of the dropped stream did not come back")
                .pop()
                .unwrap();
            credit += u32::from_be_bytes(window.payload[..4].try_into().unwrap()) as usize;
        }
        raw.send(&wire::data(1, &chunk)).await;
        credit -= chunk.len();
        sent += chunk.len();
    }
    raw.send(&wire::data(3, b"still here")).await;
    let mut got = [0u8; 10];
    tokio::time::timeout(5 * SECOND, other.read_exact(&mut got))
        .await
        .expect("the other stream did not flow")
        .unwrap();
    assert_eq!(&got, b"still here");
    assert!(tokio::time::timeout(SECOND, mux.closed()).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn revoking_resets_every_open_stream_and_then_says_goaway_revoked() {
    let (daemon, mut raw) = daemon_after_hello().await;
    raw.send(&joined(&[wire::open(1, 1), wire::open(3, 2)]))
        .await;
    let _a = daemon.accept().await.unwrap();
    let _b = daemon.accept().await.unwrap();
    daemon.revoke();
    let frames = raw
        .until(5 * SECOND, |got| got.frame_type == 8)
        .await
        .expect("no GOAWAY");
    let resets: Vec<(u32, u8)> = frames
        .iter()
        .filter(|got| got.frame_type == 5)
        .map(|got| (got.stream, got.payload[0]))
        .collect();
    assert_eq!(resets.len(), 2, "{frames:?}");
    assert!(
        resets.contains(&(1, 3)) && resets.contains(&(3, 3)),
        "{resets:?}"
    );
    assert_eq!(frames.last().unwrap().json()["reason"], "revoked");
}

#[tokio::test(start_paused = true)]
async fn a_revoke_closes_the_daemons_side_within_a_second_when_the_peer_reads_nothing() {
    // A pipe of 64 bytes that nobody reads from: the writer is blocked.
    let (ours, mut theirs) = tokio::io::duplex(64);
    let daemon = Mux::start(ours, Role::Daemon, LAUNCH);
    theirs.write_all(&wire::hello_helper()).await.unwrap();
    theirs.write_all(&wire::open(1, 1)).await.unwrap();
    let (_, mut stream) = daemon.accept().await.unwrap();
    tokio::spawn(async move {
        let _ = stream.write_all(&vec![1u8; 100_000]).await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    daemon.revoke();
    let ending = tokio::time::timeout(SECOND, daemon.closed()).await;
    assert!(
        ending.is_ok(),
        "the channel was still open a second after the revoke"
    );
    drop(theirs);
}

// --- Many streams over a small pipe.

/// The byte at `position` of the sequence a stream and direction carry.
fn byte_at(seed: u64, position: u64) -> u8 {
    ((position.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed.wrapping_mul(0xD6E8_FEB8_6659_FD93))
        >> 56) as u8
}

fn fill(seed: u64, from: usize, out: &mut [u8]) {
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = byte_at(seed, (from + at) as u64);
    }
}

const PER_STREAM: usize = 1 << 20;

/// Sends `PER_STREAM` bytes of the sequence `send_seed` and reads as many of
/// `receive_seed`, checking each byte; then ends the stream's write side.
async fn exchange(stream: Stream, send_seed: u64, receive_seed: u64) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = tokio::spawn(async move {
        let mut chunk = vec![0u8; 7001];
        let mut sent = 0;
        while sent < PER_STREAM {
            let size = chunk.len().min(PER_STREAM - sent);
            fill(send_seed, sent, &mut chunk[..size]);
            writer.write_all(&chunk[..size]).await.unwrap();
            sent += size;
        }
        writer.shutdown().await.unwrap();
        writer
    });
    let mut received = 0;
    let mut buffer = vec![0u8; 9001];
    let mut expected = vec![0u8; 9001];
    loop {
        let n = reader.read(&mut buffer).await.unwrap();
        if n == 0 {
            break;
        }
        fill(receive_seed, received, &mut expected[..n]);
        assert!(buffer[..n] == expected[..n], "bytes differ at {received}");
        received += n;
    }
    assert_eq!(received, PER_STREAM);
    let _keep = write.await.unwrap();
}

fn seeds(id: u32) -> (u64, u64) {
    (u64::from(id) * 2 + 1, u64::from(id) * 2 + 2)
}

/// 160 `relay` and 8 `agent` streams from the helper, each exchanging
/// `PER_STREAM` bytes both ways with the daemon's matching stream.
async fn run_streams(helper: &Mux, daemon: Arc<Mux>) -> Vec<tokio::task::JoinHandle<()>> {
    helper.ready().await.unwrap();
    let mut tasks = Vec::new();
    for n in 0..168 {
        let kind = if n < 160 {
            StreamKind::Relay
        } else {
            StreamKind::Agent
        };
        let stream = helper.open(kind).unwrap();
        let (send, receive) = seeds(stream.id());
        tasks.push(tokio::spawn(exchange(stream, send, receive)));
    }
    tasks.push(tokio::spawn(async move {
        let mut served = Vec::new();
        for _ in 0..168 {
            let Some((_, stream)) = daemon.accept().await else {
                break;
            };
            let (send, receive) = seeds(stream.id());
            // The daemon sends what the helper receives, and the reverse.
            served.push(tokio::spawn(exchange(stream, receive, send)));
        }
        assert_eq!(served.len(), 168, "the daemon admitted every stream");
        for task in served {
            task.await.unwrap();
        }
    }));
    tasks
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_streams_exchange_a_megabyte_each_both_ways_over_a_pipe_of_300_kb() {
    let (helper, daemon) = pair(300_000);
    let tasks = run_streams(&helper, Arc::new(daemon)).await;
    let all = async {
        for task in tasks {
            task.await.unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(60), all)
        .await
        .expect("the streams did not complete in 60 s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_is_never_read_does_not_hold_the_others_and_stays_within_its_credit() {
    let (helper, daemon) = pair(300_000);
    let daemon = Arc::new(daemon);
    helper.ready().await.unwrap();
    // The stuck stream is the first one opened; its writer tries 1 MiB.
    let stuck = helper.open(StreamKind::Relay).unwrap();
    let stuck_id = stuck.id();
    let stuck_helper_side = stuck.probe();
    let taken = Arc::new(AtomicUsize::new(0));
    let counter = taken.clone();
    let mut stuck = stuck;
    tokio::spawn(async move {
        let chunk = vec![4u8; 10_000];
        let mut offered = 0;
        while offered < PER_STREAM {
            match stuck.write(&chunk).await {
                Ok(n) => {
                    counter.fetch_add(n, Ordering::SeqCst);
                    offered += n;
                }
                Err(_) => break,
            }
        }
        std::future::pending::<()>().await;
    });
    // The daemon holds its end without reading it; the others are served.
    let mut tasks = Vec::new();
    let mut held = Vec::new();
    for n in 0..167 {
        let kind = if n < 159 {
            StreamKind::Relay
        } else {
            StreamKind::Agent
        };
        let stream = helper.open(kind).unwrap();
        let (send, receive) = seeds(stream.id());
        tasks.push(tokio::spawn(exchange(stream, send, receive)));
    }
    let serving = {
        let daemon = daemon.clone();
        tokio::spawn(async move {
            let mut served = Vec::new();
            let mut probe = None;
            for _ in 0..168 {
                let (_, stream) = daemon.accept().await.unwrap();
                if stream.id() == stuck_id {
                    probe = Some(stream.probe());
                    held.push(stream);
                    continue;
                }
                let (send, receive) = seeds(stream.id());
                served.push(tokio::spawn(exchange(stream, receive, send)));
            }
            for task in served {
                task.await.unwrap();
            }
            (probe.expect("the stuck stream was admitted"), held)
        })
    };
    let others = async {
        for task in tasks {
            task.await.unwrap();
        }
        serving.await.unwrap()
    };
    let (daemon_side, _held) = tokio::time::timeout(Duration::from_secs(60), others)
        .await
        .expect("the other streams were held up by the stuck one");

    // Let the stuck stream settle: all its credit's worth has arrived, and
    // as nobody read it none can come back.
    let settled = async {
        while daemon_side.stats().received < INITIAL_CREDIT {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), settled)
        .await
        .expect("the stuck stream's data did not arrive");
    assert_eq!(
        taken.load(Ordering::SeqCst),
        INITIAL_CREDIT,
        "the stuck writer was handed more or less than the credit"
    );
    let sender = stuck_helper_side.stats();
    assert!(sender.queued <= INITIAL_CREDIT, "{sender:?}");
    assert_eq!(sender.send_credit, 0, "credit came back unread: {sender:?}");
    let receiver = daemon_side.stats();
    assert!(receiver.received <= INITIAL_CREDIT, "{receiver:?}");
    assert!(
        helper.buffered_bytes() <= INITIAL_CREDIT,
        "helper buffers {}",
        helper.buffered_bytes()
    );
    assert!(
        daemon.buffered_bytes() <= INITIAL_CREDIT,
        "daemon buffers {}",
        daemon.buffered_bytes()
    );
}

// --- Throughput (run by hand: `cargo test --release -- --ignored throughput`).

/// Bytes one stream carries in the throughput runs.
const BULK: usize = 256 << 20;

/// Pushes [`BULK`] bytes from the daemon to the helper on one stream (the
/// direction of a download), the helper reading at full speed with `read`
/// bytes at a time, and returns MiB/s.
async fn bulk_rate<IO1, IO2>(helper_io: IO1, daemon_io: IO2, read: usize) -> f64
where
    IO1: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    IO2: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
{
    let helper = Mux::start(helper_io, Role::Helper, LAUNCH);
    let daemon = Mux::start(daemon_io, Role::Daemon, LAUNCH);
    helper.ready().await.expect("HELLO");
    let mut ours = helper.open(StreamKind::Relay).expect("open");
    ours.write_all(b"go").await.unwrap();
    let (_, mut theirs) = daemon.accept().await.expect("accepted");
    let mut go = [0u8; 2];
    theirs.read_exact(&mut go).await.unwrap();
    let started = std::time::Instant::now();
    let sending = tokio::spawn(async move {
        let chunk = vec![7u8; 64 * 1024];
        let mut sent = 0;
        while sent < BULK {
            theirs.write_all(&chunk).await.unwrap();
            sent += chunk.len();
        }
        theirs.shutdown().await.unwrap();
        theirs
    });
    let mut buffer = vec![0u8; read];
    let mut got = 0;
    loop {
        let n = ours.read(&mut buffer).await.unwrap();
        if n == 0 {
            break;
        }
        got += n;
    }
    let elapsed = started.elapsed();
    assert_eq!(got, BULK);
    drop(sending.await.unwrap());
    (BULK as f64 / f64::from(1 << 20)) / elapsed.as_secs_f64()
}

/// A pipe pair of the operating system, one per direction, as one duplex.
#[cfg(unix)]
fn os_pipes() -> (
    impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
) {
    use tokio::net::unix::pipe;
    let (a_tx, b_rx) = pipe::pipe().expect("pipe");
    let (b_tx, a_rx) = pipe::pipe().expect("pipe");
    (tokio::io::join(a_rx, a_tx), tokio::io::join(b_rx, b_tx))
}

/// One direction of a pipe with a delay: what is read from `from` is
/// written to `to` `delay` later. The delay is kept on a thread of its own:
/// the runtime's timer only has millisecond steps.
async fn delay_line<R, W>(mut from: R, mut to: W, delay: Duration, piece: usize)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel::<(std::time::Instant, Vec<u8>)>();
    let runtime = tokio::runtime::Handle::current();
    let writing = std::thread::spawn(move || {
        while let Ok((due, bytes)) = rx.recv() {
            let now = std::time::Instant::now();
            if due > now {
                std::thread::sleep(due - now);
            }
            if runtime.block_on(to.write_all(&bytes)).is_err() {
                return;
            }
        }
        let _ = runtime.block_on(to.shutdown());
    });
    let mut buffer = vec![0u8; piece];
    loop {
        match from.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let due = std::time::Instant::now() + delay;
                if tx.send((due, buffer[..n].to_vec())).is_err() {
                    break;
                }
            }
        }
    }
    drop(tx);
    let _ = tokio::task::spawn_blocking(move || writing.join()).await;
}

/// Two ends joined by pipes of `capacity` bytes with `round_trip` between
/// them. The delay lines read at most `capacity` at once, so what is in
/// flight is bounded by the credit, not by them.
fn delayed_pair(
    round_trip: Duration,
    capacity: usize,
) -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
    let (a, a_far) = tokio::io::duplex(capacity);
    let (b, b_far) = tokio::io::duplex(capacity);
    let (a_read, a_write) = tokio::io::split(a_far);
    let (b_read, b_write) = tokio::io::split(b_far);
    tokio::spawn(delay_line(a_read, b_write, round_trip / 2, capacity));
    tokio::spawn(delay_line(b_read, a_write, round_trip / 2, capacity));
    (a, b)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a benchmark: prints MiB/s"]
async fn throughput_of_one_stream() {
    for round_trip_ms in [1.2f64, 2.3, 5.0] {
        let (a, b) = delayed_pair(Duration::from_secs_f64(round_trip_ms / 1000.0), 64 * 1024);
        let rate = bulk_rate(a, b, 8 * 1024).await;
        println!("round trip of {round_trip_ms} ms, reads of 8 KiB: {rate:.1} MiB/s");
    }
    for read in [8 * 1024, 64 * 1024] {
        let (a, b) = tokio::io::duplex(300_000);
        let rate = bulk_rate(a, b, read).await;
        println!(
            "duplex of 300 KB, reads of {} KiB: {rate:.1} MiB/s",
            read / 1024
        );
        #[cfg(unix)]
        {
            let (a, b) = os_pipes();
            let rate = bulk_rate(a, b, read).await;
            println!("OS pipes, reads of {} KiB: {rate:.1} MiB/s", read / 1024);
        }
    }
}
