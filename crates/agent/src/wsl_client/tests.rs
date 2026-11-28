//! The client's pump and its order of grant and pipe, on fake handles.

use std::io::{Read, Write};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agentdesktop_core::config::ContainmentEgress;
use agentdesktop_core::model::WslLaunchGrant;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::*;

/// A stdin whose input the test supplies; it ends when the sender is
/// dropped.
struct FakeStdin {
    chunks: Receiver<Vec<u8>>,
    held: Vec<u8>,
}

impl Read for FakeStdin {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.held.is_empty() {
            match self.chunks.recv() {
                Ok(chunk) => self.held = chunk,
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.held.len());
        out[..n].copy_from_slice(&self.held[..n]);
        self.held.drain(..n);
        Ok(n)
    }
}

fn stdin() -> (Sender<Vec<u8>>, FakeStdin) {
    let (tx, rx) = mpsc::channel();
    (
        tx,
        FakeStdin {
            chunks: rx,
            held: Vec::new(),
        },
    )
}

type Log = Arc<Mutex<Vec<String>>>;

/// A stdout that records what is written and when, relative to the other
/// events of the test.
#[derive(Clone)]
struct FakeStdout {
    bytes: Arc<Mutex<Vec<u8>>>,
    log: Log,
}

impl FakeStdout {
    fn new(log: &Log) -> Self {
        Self {
            bytes: Arc::default(),
            log: log.clone(),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        self.bytes.lock().unwrap().clone()
    }

    async fn has(&self, count: usize) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if self.bytes.lock().unwrap().len() >= count {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }
}

impl Write for FakeStdout {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut bytes = self.bytes.lock().unwrap();
        let first_line = bytes.is_empty();
        bytes.extend_from_slice(buf);
        self.log
            .lock()
            .unwrap()
            .push(if first_line && buf.contains(&b'\n') {
                "grant-line".to_owned()
            } else {
                "stdout".to_owned()
            });
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A stdout whose write never returns.
struct BlockedStdout;

impl Write for BlockedStdout {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        loop {
            std::thread::park();
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn pipe() -> (DuplexStream, DuplexStream) {
    tokio::io::duplex(1 << 20)
}

fn pattern(count: usize) -> Vec<u8> {
    (0..count).map(|n| (n % 256) as u8).collect()
}

async fn within<T>(seconds: u64, future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(seconds), future)
        .await
        .expect("did not finish in time")
}

// --- The pump.

#[tokio::test]
async fn all_256_byte_values_pass_in_both_directions() {
    let log = Log::default();
    let out = FakeStdout::new(&log);
    let (tx, input) = stdin();
    let (client, mut daemon) = pipe();
    let pumping = tokio::spawn(pump(input, out.clone(), client));

    let bytes = pattern(256 * 40);
    daemon.write_all(&bytes).await.unwrap();
    assert!(
        out.has(bytes.len()).await,
        "stdout got {}",
        out.bytes().len()
    );
    assert_eq!(out.bytes(), bytes, "daemon to stdout");

    tx.send(bytes.clone()).unwrap();
    let mut got = vec![0u8; bytes.len()];
    within(5, daemon.read_exact(&mut got)).await.unwrap();
    assert_eq!(got, bytes, "stdin to daemon");

    drop(tx);
    assert_eq!(within(5, pumping).await.unwrap(), 0);
}

#[tokio::test]
async fn stdin_ending_with_nothing_written_ends_the_client_within_a_second() {
    let log = Log::default();
    let (tx, input) = stdin();
    let (client, mut daemon) = pipe();
    let started = Instant::now();
    let pumping = tokio::spawn(pump(input, FakeStdout::new(&log), client));
    drop(tx);
    assert_eq!(within(1, pumping).await.unwrap(), 0);
    assert!(started.elapsed() < Duration::from_secs(1));
    // The pipe is closed behind it.
    let mut rest = Vec::new();
    within(2, daemon.read_to_end(&mut rest)).await.unwrap();
    assert!(rest.is_empty());
}

#[tokio::test]
async fn stdin_ending_ends_the_client_within_a_second_while_a_stdout_write_is_blocked() {
    let (tx, input) = stdin();
    let (client, mut daemon) = pipe();
    let pumping = tokio::spawn(pump(input, BlockedStdout, client));
    // The stdout thread is stuck in its first write.
    daemon.write_all(&pattern(5000)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(tx);
    assert_eq!(within(1, pumping).await.unwrap(), 0);
}

#[tokio::test]
async fn what_stdin_already_delivered_reaches_the_pipe_before_it_closes() {
    let log = Log::default();
    let (tx, input) = stdin();
    let (client, mut daemon) = pipe();
    let pumping = tokio::spawn(pump(input, FakeStdout::new(&log), client));
    let bytes = pattern(100_000);
    for chunk in bytes.chunks(10_000) {
        tx.send(chunk.to_vec()).unwrap();
    }
    drop(tx);
    let mut got = Vec::new();
    within(5, daemon.read_to_end(&mut got)).await.unwrap();
    assert_eq!(got, bytes);
    assert_eq!(within(5, pumping).await.unwrap(), 0);
}

#[tokio::test]
async fn the_pipe_ending_writes_what_was_read_to_stdout_and_exits_3() {
    let log = Log::default();
    let out = FakeStdout::new(&log);
    let (_tx, input) = stdin();
    let (client, mut daemon) = pipe();
    let pumping = tokio::spawn(pump(input, out.clone(), client));
    let bytes = pattern(5000);
    daemon.write_all(&bytes).await.unwrap();
    drop(daemon);
    assert_eq!(within(3, pumping).await.unwrap(), 3);
    assert_eq!(out.bytes(), bytes);
}

#[tokio::test]
async fn stdin_ending_while_the_pipe_takes_nothing_ends_the_client_within_the_grace() {
    let log = Log::default();
    let (tx, input) = stdin();
    // Nobody reads the daemon's end, and its buffer is small.
    let (client, _daemon) = tokio::io::duplex(1024);
    let pumping = tokio::spawn(pump(input, FakeStdout::new(&log), client));
    tx.send(pattern(200_000)).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    drop(tx);
    assert_eq!(within(3, pumping).await.unwrap(), 0);
    let waited = started.elapsed();
    assert!(
        waited < CLOSE_GRACE + Duration::from_millis(500),
        "{waited:?}"
    );
}

#[tokio::test]
async fn the_pipe_ending_while_stdin_never_ends_and_stdout_is_blocked_exits_3_within_the_grace() {
    let (_tx, input) = stdin();
    let (client, mut daemon) = pipe();
    let pumping = tokio::spawn(pump(input, BlockedStdout, client));
    daemon.write_all(&pattern(5000)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    drop(daemon);
    assert_eq!(within(3, pumping).await.unwrap(), 3);
    let waited = started.elapsed();
    assert!(
        waited < CLOSE_GRACE + Duration::from_millis(500),
        "{waited:?}"
    );
}

// --- The order of grant and pipe.

fn grant(channel: Option<u32>, relay: Option<&str>) -> WslLaunchGrant {
    WslLaunchGrant {
        launch_id: "0123456789abcdef".into(),
        session_id: "fedcba9876543210".into(),
        pairing: "pairing".into(),
        relay: relay.map(str::to_owned),
        channel,
        egress: ContainmentEgress::Deny,
        git_allow: Vec::new(),
        model: None,
        linux_executable: None,
        managed_only: false,
        executor: "/opt/mxc/lxc-exec".into(),
        program: "claude-code".into(),
        ssh_hosts: Vec::new(),
        ssh_keys: None,
        ssh_known_hosts: Vec::new(),
    }
}

fn the_line(out: &FakeStdout) -> serde_json::Value {
    let bytes = out.bytes();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.ends_with('\n'), "{text:?}");
    assert_eq!(text.matches('\n').count(), 1, "one line only: {text:?}");
    serde_json::from_str(text.trim()).unwrap()
}

#[tokio::test]
async fn the_grant_line_comes_after_the_pipe_is_open_and_before_the_first_channel_byte() {
    let log = Log::default();
    let out = FakeStdout::new(&log);
    let (tx, input) = stdin();
    let opened = log.clone();
    let (client, mut daemon) = pipe();
    // A channel byte is waiting before the client has printed anything.
    daemon.write_all(b"HELLO-BYTES").await.unwrap();
    let running = tokio::spawn(launch(
        || async { Ok(grant(Some(1), None)) },
        move |launch_id| async move {
            assert_eq!(launch_id, "0123456789abcdef");
            opened.lock().unwrap().push("pipe-open".to_owned());
            Ok(client)
        },
        input,
        out.clone(),
    ));
    let line_and_bytes = b"HELLO-BYTES".len();
    assert!(out.has(line_and_bytes + 1).await);
    let events = log.lock().unwrap().clone();
    assert_eq!(events[0], "pipe-open", "{events:?}");
    assert_eq!(events[1], "grant-line", "{events:?}");
    assert!(
        events[2..].iter().all(|event| event == "stdout"),
        "{events:?}"
    );
    let text = String::from_utf8(out.bytes()).unwrap();
    let (line, rest) = text.split_once('\n').expect("a grant line");
    let printed: WslLaunchGrant = serde_json::from_str(line).unwrap();
    assert_eq!(printed.launch_id, "0123456789abcdef");
    assert_eq!(printed.channel, Some(1));
    assert_eq!(rest, "HELLO-BYTES");
    drop(tx);
    assert_eq!(within(5, running).await.unwrap(), 0);
}

#[tokio::test]
async fn a_pipe_that_is_not_found_prints_an_error_line_and_no_grant_and_exits_1() {
    let log = Log::default();
    let out = FakeStdout::new(&log);
    let (tx, input) = stdin();
    let code = within(
        5,
        launch(
            || async { Ok(grant(Some(1), None)) },
            |_| async {
                Err::<DuplexStream, _>(std::io::Error::from(std::io::ErrorKind::NotFound))
            },
            input,
            out.clone(),
        ),
    )
    .await;
    assert_eq!(code, 1);
    let line = the_line(&out);
    assert!(line["error"]["message"].is_string(), "{line}");
    assert!(line.get("launchId").is_none(), "no grant: {line}");
    assert!(line.get("pairing").is_none(), "{line}");
    drop(tx);
}

#[tokio::test]
async fn a_grant_without_a_channel_prints_the_older_daemon_error_and_opens_no_pipe() {
    let log = Log::default();
    let out = FakeStdout::new(&log);
    let (tx, input) = stdin();
    let opened = Arc::new(Mutex::new(false));
    let flag = opened.clone();
    let code = within(
        5,
        launch(
            // An older daemon grants the old shape: a relay, no channel.
            || async { Ok(grant(None, Some("127.0.0.1:45123"))) },
            move |_| async move {
                *flag.lock().unwrap() = true;
                Ok::<_, std::io::Error>(pipe().0)
            },
            input,
            out.clone(),
        ),
    )
    .await;
    assert_eq!(code, 1);
    assert_eq!(
        the_line(&out),
        serde_json::json!({"error": {"status": 0, "message": OLD_DAEMON_MESSAGE}})
    );
    assert!(!*opened.lock().unwrap(), "the pipe was opened");
    drop(tx);
}

#[tokio::test]
async fn a_refused_request_prints_the_status_and_message_and_opens_no_pipe() {
    let log = Log::default();
    let out = FakeStdout::new(&log);
    let (tx, input) = stdin();
    let opened = Arc::new(Mutex::new(false));
    let flag = opened.clone();
    let code = within(
        5,
        launch(
            || async {
                Err(GrantFailure {
                    status: 409,
                    message: "this launch needs agentdesktop with channel 1".to_owned(),
                })
            },
            move |_| async move {
                *flag.lock().unwrap() = true;
                Ok::<_, std::io::Error>(pipe().0)
            },
            input,
            out.clone(),
        ),
    )
    .await;
    assert_eq!(code, 1);
    assert_eq!(
        the_line(&out),
        serde_json::json!({"error": {"status": 409, "message": "this launch needs agentdesktop with channel 1"}})
    );
    assert!(!*opened.lock().unwrap());
    drop(tx);
}

#[tokio::test]
async fn a_pipe_served_by_another_process_than_the_daemon_gets_no_byte_and_no_grant() {
    const DAEMON: u32 = 4242;
    for (daemon_pid, served_by, admitted) in [
        (Some(DAEMON), Ok(DAEMON), true),
        (Some(DAEMON), Ok(DAEMON + 1), false),
        (Some(DAEMON), Err(std::io::ErrorKind::NotFound), false),
        (None, Ok(DAEMON), false),
    ] {
        let log = Log::default();
        let out = FakeStdout::new(&log);
        let (tx, input) = stdin();
        let (client, mut server) = pipe();
        let running = tokio::spawn(launch(
            || async { Ok(grant(Some(1), None)) },
            move |_| {
                open_from_daemon(
                    || async { Ok(client) },
                    daemon_pid,
                    move |_: &DuplexStream| served_by.map_err(std::io::Error::from),
                )
            },
            input,
            out.clone(),
        ));
        let case = format!("{daemon_pid:?} {served_by:?}");
        if admitted {
            assert!(out.has(1).await, "{case}");
            let printed: WslLaunchGrant = serde_json::from_value(the_line(&out)).unwrap();
            assert_eq!(printed.channel, Some(1), "{case}");
            drop(tx);
            assert_eq!(within(5, running).await.unwrap(), 0, "{case}");
            continue;
        }
        assert_eq!(within(5, running).await.unwrap(), 1, "{case}");
        let line = the_line(&out);
        assert!(line["error"]["message"].is_string(), "{case}: {line}");
        assert!(line.get("pairing").is_none(), "{case}: {line}");
        // The process at the other end got nothing, and its pipe closed.
        let mut got = Vec::new();
        within(2, server.read_to_end(&mut got)).await.unwrap();
        assert!(got.is_empty(), "{case}: {got:?}");
        drop(tx);
    }
}

// --- Opening the pipe.

fn busy() -> std::io::Error {
    std::io::Error::from_raw_os_error(ERROR_PIPE_BUSY)
}

#[tokio::test(start_paused = true)]
async fn a_busy_pipe_is_tried_again_until_it_opens() {
    let attempts = Arc::new(Mutex::new(0));
    let counted = attempts.clone();
    let opened = open_with_retry(|| {
        let counted = counted.clone();
        async move {
            let mut attempts = counted.lock().unwrap();
            *attempts += 1;
            if *attempts < 3 {
                Err(busy())
            } else {
                Ok("pipe")
            }
        }
    })
    .await;
    assert_eq!(opened.unwrap(), "pipe");
    assert_eq!(*attempts.lock().unwrap(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_pipe_that_stays_busy_fails_after_five_seconds() {
    let started = tokio::time::Instant::now();
    let result = open_with_retry(|| async { Err::<(), _>(busy()) }).await;
    let error = result.unwrap_err();
    assert_eq!(error.raw_os_error(), Some(ERROR_PIPE_BUSY));
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(5) && waited < Duration::from_secs(7),
        "{waited:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_pipe_that_is_not_ours_is_not_tried_again() {
    let attempts = Arc::new(Mutex::new(0));
    let counted = attempts.clone();
    let result = open_with_retry(|| {
        let counted = counted.clone();
        async move {
            *counted.lock().unwrap() += 1;
            Err::<(), _>(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }
    })
    .await;
    assert_eq!(
        result.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(*attempts.lock().unwrap(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_name_missing_while_the_daemon_replaces_its_instance_is_tried_again() {
    let attempts = Arc::new(Mutex::new(0));
    let counted = attempts.clone();
    let opened = open_with_retry(|| {
        let counted = counted.clone();
        async move {
            let mut attempts = counted.lock().unwrap();
            *attempts += 1;
            match *attempts {
                1 => Err(busy()),
                2 => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
                _ => Ok("pipe"),
            }
        }
    })
    .await;
    assert_eq!(opened.unwrap(), "pipe");
}

#[tokio::test(start_paused = true)]
async fn a_pipe_that_stays_not_found_fails_after_five_seconds() {
    let started = tokio::time::Instant::now();
    let result = open_with_retry(|| async {
        Err::<(), _>(std::io::Error::from(std::io::ErrorKind::NotFound))
    })
    .await;
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::NotFound);
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(5) && waited < Duration::from_secs(7),
        "{waited:?}"
    );
}

// --- Throughput of the pump (run by hand with `--ignored`).

/// A pipe end whose reads return at most 4 KiB, as an overlapped named
/// pipe read does.
struct SmallReads(DuplexStream);

impl tokio::io::AsyncRead for SmallReads {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut small = [0u8; 4096];
        let mut piece = tokio::io::ReadBuf::new(&mut small[..buf.remaining().min(4096)]);
        let polled = std::pin::Pin::new(&mut self.0).poll_read(cx, &mut piece);
        if let std::task::Poll::Ready(Ok(())) = polled {
            buf.put_slice(piece.filled());
        }
        polled
    }
}

impl tokio::io::AsyncWrite for SmallReads {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// A stdout where every write call costs a fixed time, as a write into a
/// pipe with a small buffer waits for its reader once per call.
struct CostlyStdout {
    per_call: Duration,
    bytes: Arc<Mutex<usize>>,
}

impl Write for CostlyStdout {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::thread::sleep(self.per_call);
        *self.bytes.lock().unwrap() += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a benchmark: prints MiB/s"]
async fn throughput_of_the_pump_from_pipe_to_stdout() {
    const TOTAL: usize = 64 << 20;
    let (_tx, input) = stdin();
    let (client, mut daemon) = pipe();
    let bytes = Arc::new(Mutex::new(0));
    let out = CostlyStdout {
        per_call: Duration::from_micros(100),
        bytes: bytes.clone(),
    };
    let pumping = tokio::spawn(pump(input, out, SmallReads(client)));
    let started = Instant::now();
    let chunk = vec![1u8; 64 * 1024];
    let mut sent = 0;
    while sent < TOTAL {
        daemon.write_all(&chunk).await.unwrap();
        sent += chunk.len();
    }
    while *bytes.lock().unwrap() < TOTAL {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let rate = (TOTAL as f64 / f64::from(1 << 20)) / started.elapsed().as_secs_f64();
    println!("pipe to stdout, 4 KiB reads, 100 us per stdout write: {rate:.1} MiB/s");
    pumping.abort();
}

/// A writer that records each `write` call as one entry.
struct CountingWriter(Arc<Mutex<Vec<Vec<u8>>>>);

impl Write for CountingWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().push(data.to_vec());
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn chunks_that_wait_for_stdout_go_out_in_few_writes_complete_and_in_order() {
    // 100 reads of 4 KiB, all waiting before the writer thread starts.
    let piece = 4096;
    let count = 100;
    let data = pattern(piece * count);
    let (sender, receiver) = tokio::sync::mpsc::channel::<Vec<u8>>(count);
    for part in data.chunks(piece) {
        sender.blocking_send(part.to_vec()).unwrap();
    }
    drop(sender);

    let writes = Arc::new(Mutex::new(Vec::new()));
    write_stdout(CountingWriter(writes.clone()), receiver);

    let writes = writes.lock().unwrap();
    assert!(
        writes.len() <= data.len().div_ceil(CHUNK),
        "{} writes for {} chunks",
        writes.len(),
        count
    );
    assert!(writes.iter().all(|write| write.len() <= CHUNK));
    assert_eq!(writes.concat(), data);
}

#[test]
fn coalescing_stops_at_the_cap_and_keeps_the_rest_for_the_next_write() {
    let mut waiting: std::collections::VecDeque<Vec<u8>> =
        (0..5u8).map(|n| vec![n; CHUNK / 2 + 1]).collect();
    let first = coalesce(vec![9; 10], || waiting.pop_front());
    // 10 + two chunks of CHUNK / 2 + 1 passes the cap; no third is taken.
    assert_eq!(first.len(), 10 + 2 * (CHUNK / 2 + 1));
    assert_eq!(waiting.len(), 3);
    assert_eq!(&first[..10], &[9; 10]);
    assert_eq!(first[10], 0);
    assert_eq!(*first.last().unwrap(), 1);
}
