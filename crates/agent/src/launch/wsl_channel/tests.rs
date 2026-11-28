//! The daemon's side of the channel: the pipe's name and admission, and the
//! ways a served channel ends. The peer is a helper written by hand.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentdesktop_core::model::{WslLaunchEnded, WslLaunchStarted};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::channel::wire::{self, LAUNCH, Raw};
use crate::llm_proxy::REVOCATION_POLL;

const SECOND: Duration = Duration::from_secs(1);

// --- The pipe's name and descriptor.

#[test]
fn the_pipe_is_named_after_the_launch_id() {
    assert_eq!(
        channel_pipe_name("0123456789abcdef"),
        r"\\.\pipe\agentdesktop-wsl-0123456789abcdef"
    );
}

#[test]
fn the_pipe_descriptor_is_the_user_mode_one_with_no_app_container_ace() {
    let sid = "S-1-5-21-1111-2222-3333-1001";
    let sddl = channel_pipe_sddl(sid);
    assert_eq!(sddl, super::super::user_mode_pipe_sddl(sid));
    assert!(!sddl.contains("S-1-15-2"), "an AppContainer ACE: {sddl}");
}

// --- Admission, against a pipe with a script.

/// `ERROR_NO_DATA`: a client connected and closed before `connect`.
const NO_DATA: i32 = 232;
/// `ERROR_PIPE_NOT_CONNECTED`: what a read pending on an instance gets when
/// the instance is disconnected.
const NOT_CONNECTED: i32 = 233;
/// `ERROR_BROKEN_PIPE`.
const BROKEN_PIPE: i32 = 109;
/// `ERROR_ACCESS_DENIED`: the name exists (first-instance flag).
const ACCESS_DENIED: i32 = 5;

enum Step {
    /// A client with this pid connects.
    Pid(u32),
    /// A client with this pid connects and writes before it is checked.
    PidWrites(u32),
    /// A client connects whose pid cannot be read.
    NoPid,
    /// `connect` fails with this Windows error.
    Fails(i32),
    /// No client comes.
    Never,
}

/// What clients do on the pipe's name, whichever instance serves it.
type Script = Arc<Mutex<VecDeque<Step>>>;

fn script(steps: Vec<Step>) -> Script {
    Arc::new(Mutex::new(steps.into()))
}

/// One instance. Like the runtime's pipe, it starts a read as soon as a
/// client connects, and keeps that read's outcome (the client's bytes, or
/// the error a `disconnect` gives it) for the instance's next reader.
struct FakePipe {
    tag: String,
    script: Script,
    current: Option<u32>,
    pid_unreadable: bool,
    connected_before: bool,
    peer_wrote: bool,
    /// What the first read on this instance returns before any new byte.
    pending_read: Option<Result<Vec<u8>, i32>>,
    disconnect_fails: bool,
    log: Arc<Mutex<Vec<String>>>,
}

impl FakePipe {
    fn new(tag: &str, script: &Script, log: &Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            tag: tag.to_owned(),
            script: script.clone(),
            current: None,
            pid_unreadable: false,
            connected_before: false,
            peer_wrote: false,
            pending_read: None,
            disconnect_fails: false,
            log: log.clone(),
        }
    }

    fn note(&self, event: &str) {
        self.log
            .lock()
            .unwrap()
            .push(format!("{}:{event}", self.tag));
    }

    /// A client connected: the read starts at once.
    fn connected(&mut self, pid: Option<u32>, writes: bool) {
        self.connected_before = true;
        self.current = pid;
        self.pid_unreadable = pid.is_none();
        self.peer_wrote = writes;
        if writes {
            self.pending_read = Some(Ok(b"foreign".to_vec()));
        }
    }
}

impl Drop for FakePipe {
    fn drop(&mut self) {
        if let Ok(mut log) = self.log.lock() {
            log.push(format!("{}:drop", self.tag));
        }
    }
}

#[async_trait::async_trait]
impl PipeServer for FakePipe {
    async fn connect(&mut self) -> std::io::Result<()> {
        self.note("connect");
        let step = self.script.lock().unwrap().pop_front();
        match step {
            Some(Step::Pid(pid)) => {
                self.connected(Some(pid), false);
                Ok(())
            }
            Some(Step::PidWrites(pid)) => {
                self.connected(Some(pid), true);
                Ok(())
            }
            Some(Step::NoPid) => {
                self.connected(None, false);
                Ok(())
            }
            Some(Step::Fails(code)) => Err(std::io::Error::from_raw_os_error(code)),
            Some(Step::Never) | None => std::future::pending().await,
        }
    }

    fn client_pid(&self) -> std::io::Result<u32> {
        match (self.current, self.pid_unreadable) {
            (Some(pid), false) => Ok(pid),
            _ => Err(std::io::Error::other("no pid")),
        }
    }

    fn disconnect(&mut self) -> std::io::Result<()> {
        self.note("disconnect");
        if self.current.is_some() || self.pid_unreadable {
            // The read started for this client ends with an error, unless
            // it already holds the client's bytes.
            if !self.peer_wrote {
                self.pending_read = Some(Err(NOT_CONNECTED));
            }
        }
        self.current = None;
        self.pid_unreadable = false;
        if self.disconnect_fails {
            Err(std::io::Error::other("disconnect failed"))
        } else {
            Ok(())
        }
    }
}

const CLIENT: u32 = 4242;
const OTHER: u32 = 4343;

fn log() -> Arc<Mutex<Vec<String>>> {
    Arc::default()
}

/// Binds new instances b, c, d, .. on the same script.
fn rebinder(
    script: &Script,
    log: &Arc<Mutex<Vec<String>>>,
) -> impl FnMut() -> std::io::Result<FakePipe> + Send + use<> {
    let script = script.clone();
    let log = log.clone();
    let mut next = 0u32;
    move || {
        let tag = match char::from_u32(u32::from(b'b') + next).filter(char::is_ascii_lowercase) {
            Some(letter) => letter.to_string(),
            None => format!("i{next}"),
        };
        next += 1;
        Ok(FakePipe::new(&tag, &script, &log))
    }
}

/// The admitted instance is clean: the client's first read finds nothing
/// left by an earlier connection.
fn assert_clean(admitted: &FakePipe) {
    assert!(
        !admitted.connected_before || admitted.pending_read.is_none(),
        "the admitted instance holds {:?} from an earlier connection",
        admitted.pending_read
    );
    assert_eq!(admitted.current, Some(CLIENT));
}

#[tokio::test(start_paused = true)]
async fn the_launchs_client_is_admitted_on_the_first_connection() {
    let log = log();
    let script = script(vec![Step::Pid(CLIENT)]);
    let pipe = FakePipe::new("a", &script, &log);
    let admitted = admit_client(pipe, CLIENT, rebinder(&script, &log))
        .await
        .expect("admitted");
    assert_eq!(admitted.tag, "a");
    assert_clean(&admitted);
    let seen = log.lock().unwrap().clone();
    assert_eq!(seen, vec!["a:connect"]);
}

#[tokio::test(start_paused = true)]
async fn another_process_is_disconnected_and_a_new_instance_admits_the_client() {
    let log = log();
    let script = script(vec![Step::Pid(OTHER), Step::Pid(CLIENT)]);
    let pipe = FakePipe::new("a", &script, &log);
    let started = tokio::time::Instant::now();
    let admitted = admit_client(pipe, CLIENT, rebinder(&script, &log))
        .await
        .expect("admitted");
    assert!(started.elapsed() < SECOND, "{:?}", started.elapsed());
    assert_eq!(admitted.tag, "b");
    assert_clean(&admitted);
    let seen = log.lock().unwrap().clone();
    // The refused instance is disconnected before it goes, so its peer gets
    // nothing, and the new one is bound only after.
    assert_eq!(
        seen,
        vec!["a:connect", "a:disconnect", "a:drop", "b:connect"]
    );
}

#[tokio::test(start_paused = true)]
async fn several_other_processes_in_a_row_are_refused_and_the_client_is_admitted() {
    let log = log();
    let mut steps: Vec<Step> = (0..20).map(|_| Step::Pid(OTHER)).collect();
    steps.push(Step::Pid(CLIENT));
    let script = script(steps);
    let pipe = FakePipe::new("a", &script, &log);
    let admitted = admit_client(pipe, CLIENT, rebinder(&script, &log))
        .await
        .expect("admitted");
    assert_clean(&admitted);
    let seen = log.lock().unwrap().clone();
    assert_eq!(
        seen.iter().filter(|e| e.ends_with(":disconnect")).count(),
        20
    );
}

#[tokio::test(start_paused = true)]
async fn what_a_refused_process_wrote_never_reaches_the_admitted_connection() {
    let log = log();
    let script = script(vec![Step::PidWrites(OTHER), Step::Pid(CLIENT)]);
    let pipe = FakePipe::new("a", &script, &log);
    let admitted = admit_client(pipe, CLIENT, rebinder(&script, &log))
        .await
        .expect("admitted");
    assert_clean(&admitted);
}

#[tokio::test(start_paused = true)]
async fn connect_errors_between_clients_are_tried_again_on_a_new_instance() {
    for code in [NO_DATA, NOT_CONNECTED, BROKEN_PIPE] {
        let log = log();
        let script = script(vec![
            Step::Pid(OTHER),
            Step::Fails(code),
            Step::Fails(code),
            Step::Pid(CLIENT),
        ]);
        let pipe = FakePipe::new("a", &script, &log);
        let admitted = admit_client(pipe, CLIENT, rebinder(&script, &log))
            .await
            .unwrap_or_else(|error| panic!("error {code}: {error:?}"));
        assert_clean(&admitted);
    }
}

#[tokio::test(start_paused = true)]
async fn a_client_whose_pid_cannot_be_read_is_refused_like_another_process() {
    let log = log();
    let script = script(vec![Step::NoPid, Step::Pid(CLIENT)]);
    let pipe = FakePipe::new("a", &script, &log);
    let admitted = admit_client(pipe, CLIENT, rebinder(&script, &log))
        .await
        .expect("admitted");
    assert_clean(&admitted);
    assert!(log.lock().unwrap().contains(&"a:disconnect".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn no_connection_within_ten_seconds_is_a_timeout() {
    let log = log();
    let script = script(vec![Step::Never]);
    let pipe = FakePipe::new("a", &script, &log);
    let started = tokio::time::Instant::now();
    let result = admit_client(pipe, CLIENT, rebinder(&script, &log)).await;
    assert_eq!(result.err(), Some(AdmitError::Timeout));
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(10) && waited < Duration::from_secs(11),
        "{waited:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_squatter_that_keeps_connecting_does_not_extend_the_wait() {
    let log = log();
    let mut steps: Vec<Step> = (0..50).map(|_| Step::Pid(OTHER)).collect();
    steps.push(Step::Never);
    let script = script(steps);
    let pipe = FakePipe::new("a", &script, &log);
    let started = tokio::time::Instant::now();
    let result = admit_client(pipe, CLIENT, rebinder(&script, &log)).await;
    assert_eq!(result.err(), Some(AdmitError::Timeout));
    assert!(started.elapsed() < Duration::from_secs(11));
}

#[tokio::test(start_paused = true)]
async fn a_connect_that_keeps_failing_does_not_extend_the_wait() {
    let log = log();
    let steps: Vec<Step> = (0..1000).map(|_| Step::Fails(NO_DATA)).collect();
    let script = script(steps);
    let pipe = FakePipe::new("a", &script, &log);
    let started = tokio::time::Instant::now();
    let result = admit_client(pipe, CLIENT, rebinder(&script, &log)).await;
    assert_eq!(result.err(), Some(AdmitError::Timeout));
    assert!(started.elapsed() < Duration::from_secs(11));
}

#[tokio::test(start_paused = true)]
async fn a_failing_disconnect_still_ends_in_a_new_instance_and_the_wait_goes_on() {
    let log = log();
    let script = script(vec![Step::Pid(OTHER), Step::Pid(CLIENT)]);
    let mut pipe = FakePipe::new("a", &script, &log);
    pipe.disconnect_fails = true;
    let admitted = admit_client(pipe, CLIENT, rebinder(&script, &log))
        .await
        .expect("admitted on the new instance");
    assert_eq!(admitted.tag, "b");
    assert_clean(&admitted);
}

#[tokio::test(start_paused = true)]
async fn a_new_instance_is_bound_once_the_old_one_has_let_go_of_the_name() {
    let log = log();
    let script = script(vec![Step::Pid(OTHER), Step::Pid(CLIENT)]);
    let pipe = FakePipe::new("a", &script, &log);
    let mut rebind = rebinder(&script, &log);
    // The dropped instance holds the name for two more tries.
    let mut busy = 2;
    let admitted = admit_client(pipe, CLIENT, move || {
        if busy > 0 {
            busy -= 1;
            return Err(std::io::Error::from_raw_os_error(ACCESS_DENIED));
        }
        rebind()
    })
    .await
    .expect("admitted");
    assert_clean(&admitted);
}

#[tokio::test(start_paused = true)]
async fn when_no_new_instance_can_be_bound_the_launch_is_refused_within_a_second() {
    let log = log();
    let script = script(vec![Step::Pid(OTHER)]);
    let pipe = FakePipe::new("a", &script, &log);
    let started = tokio::time::Instant::now();
    let result = admit_client(pipe, CLIENT, || {
        Err::<FakePipe, _>(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    })
    .await;
    assert_eq!(
        result.err(),
        Some(AdmitError::Rebind(std::io::ErrorKind::PermissionDenied))
    );
    assert!(started.elapsed() <= SECOND, "{:?}", started.elapsed());
}

// --- The real pipe (Windows test executable only).

#[cfg(windows)]
mod windows_pipe {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

    use super::*;

    fn own_sid() -> String {
        crate::launch::peer_identity(std::process::id())
            .expect("own identity")
            .user_sid
            .expect("own SID")
    }

    const BUSY: i32 = 231;

    #[tokio::test]
    async fn the_pipe_exists_under_the_launchs_name_and_goes_with_its_handle() {
        let id = "00000000feed0001";
        let server = create_channel_pipe(id, &own_sid()).expect("create");
        let name = channel_pipe_name(id);
        let client = ClientOptions::new().open(&name).expect("open by name");
        drop(client);
        drop(server);
        let gone = ClientOptions::new().open(&name).expect_err("gone");
        assert_eq!(gone.kind(), std::io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn a_name_that_exists_refuses_the_pipe() {
        let id = "00000000feed0002";
        let squat = ServerOptions::new()
            .first_pipe_instance(true)
            .create(channel_pipe_name(id))
            .expect("the squatter's pipe");
        assert!(create_channel_pipe(id, &own_sid()).is_err());
        drop(squat);
    }

    #[tokio::test]
    async fn no_second_instance_can_be_created_while_the_launchs_exists() {
        let id = "00000000feed0003";
        let server = create_channel_pipe(id, &own_sid()).expect("create");
        let second = ServerOptions::new().create(channel_pipe_name(id));
        let error = second.expect_err("a second instance");
        assert_eq!(error.raw_os_error(), Some(BUSY), "{error}");
        drop(server);
    }

    /// The real pipe, with the pid the test says its client has.
    struct Pretend {
        pipe: tokio::net::windows::named_pipe::NamedPipeServer,
        pid: u32,
    }

    #[async_trait::async_trait]
    impl PipeServer for Pretend {
        async fn connect(&mut self) -> std::io::Result<()> {
            self.pipe.connect().await
        }

        fn client_pid(&self) -> std::io::Result<u32> {
            Ok(self.pid)
        }

        fn disconnect(&mut self) -> std::io::Result<()> {
            self.pipe.disconnect()
        }
    }

    #[tokio::test]
    async fn after_a_refused_peer_the_admitted_client_reads_and_writes_cleanly() {
        let id = "00000000feed0005";
        let sid = own_sid();
        let name = channel_pipe_name(id);
        let first = Pretend {
            pipe: create_channel_pipe(id, &sid).expect("create"),
            pid: OTHER,
        };
        let mut foreign = ClientOptions::new().open(&name).expect("foreign client");
        foreign.write_all(b"foreign").await.expect("foreign write");
        let rebind =
            move || create_channel_pipe(id, &sid).map(|pipe| Pretend { pipe, pid: CLIENT });
        let admitting = tokio::spawn(admit_client(first, CLIENT, rebind));
        // The refused peer gets no byte.
        let mut byte = [0u8; 1];
        let read = foreign.read(&mut byte).await;
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
        let mut client = crate::wsl_client::open_with_retry(|| {
            let name = name.clone();
            async move { ClientOptions::new().open(&name) }
        })
        .await
        .expect("the launch's client");
        let mut admitted = admitting
            .await
            .expect("admission task")
            .expect("admitted")
            .pipe;
        client.write_all(b"hello").await.expect("client write");
        let mut got = [0u8; 5];
        admitted
            .read_exact(&mut got)
            .await
            .expect("the admitted connection's first read");
        assert_eq!(&got, b"hello");
        admitted.write_all(b"back").await.expect("daemon write");
        let mut back = [0u8; 4];
        client.read_exact(&mut back).await.expect("client read");
        assert_eq!(&back, b"back");
    }

    #[tokio::test]
    async fn a_second_client_after_the_first_is_connected_gets_pipe_busy() {
        let id = "00000000feed0004";
        let server = create_channel_pipe(id, &own_sid()).expect("create");
        let name = channel_pipe_name(id);
        let first = ClientOptions::new().open(&name).expect("first client");
        server.connect().await.expect("connected");
        let error = ClientOptions::new().open(&name).expect_err("busy");
        assert_eq!(error.raw_os_error(), Some(BUSY), "{error}");
        drop(first);
    }
}

// --- A served channel.

struct FakeHost {
    started: Mutex<Vec<WslLaunchStarted>>,
    ended: Mutex<Vec<WslLaunchEnded>>,
    lost: Mutex<usize>,
    live: AtomicBool,
}

impl FakeHost {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Mutex::default(),
            ended: Mutex::default(),
            lost: Mutex::new(0),
            live: AtomicBool::new(true),
        })
    }

    fn lost(&self) -> usize {
        *self.lost.lock().unwrap()
    }
}

impl ChannelHost for FakeHost {
    fn started(&self, started: WslLaunchStarted) {
        self.started.lock().unwrap().push(started);
    }

    fn ended(&self, ended: WslLaunchEnded) {
        self.ended.lock().unwrap().push(ended);
    }

    fn session_live(&self) -> bool {
        self.live.load(Ordering::SeqCst)
    }

    fn lost(&self) {
        *self.lost.lock().unwrap() += 1;
    }
}

/// Echoes every stream it is given, or, with `holds`, keeps them without
/// ever reading; records what it was asked to serve.
#[derive(Default)]
struct EchoStreams {
    served: Mutex<Vec<(StreamKind, u32)>>,
    holds: bool,
}

impl StreamServer for EchoStreams {
    fn serve(&self, kind: StreamKind, stream: Stream) {
        self.served.lock().unwrap().push((kind, stream.id()));
        if self.holds {
            tokio::spawn(async move {
                let _held = stream;
                std::future::pending::<()>().await;
            });
            return;
        }
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
            let _ = writer.shutdown().await;
        });
    }
}

struct Served {
    raw: Raw,
    host: Arc<FakeHost>,
    streams: Arc<EchoStreams>,
    stop: tokio::sync::oneshot::Sender<()>,
    end: tokio::task::JoinHandle<ChannelEnd>,
}

/// A channel being served over a pipe of `capacity` bytes, the helper's
/// `HELLO` sent and the daemon's read.
async fn served(capacity: usize) -> Served {
    served_by(capacity, EchoStreams::default()).await
}

async fn served_by(capacity: usize, streams: EchoStreams) -> Served {
    let (ours, theirs) = tokio::io::duplex(capacity);
    let host = FakeHost::new();
    let streams = Arc::new(streams);
    let (stop, stopping) = tokio::sync::oneshot::channel();
    let end = tokio::spawn(serve_channel(
        ours,
        LAUNCH,
        host.clone(),
        streams.clone(),
        stopping,
    ));
    let mut raw = Raw { io: theirs };
    raw.send(&wire::hello_helper()).await;
    let hello = raw.frame(5 * SECOND).await.expect("the daemon's HELLO");
    assert_eq!(hello.frame_type, 0);
    Served {
        raw,
        host,
        streams,
        stop,
        end,
    }
}

fn started_report() -> serde_json::Value {
    serde_json::json!({"started": {"cwd": "/home/dev/app", "managedHooksLocked": true}})
}

fn ended_report(code: i32) -> serde_json::Value {
    serde_json::json!({"ended": {"exitCode": code, "integrityDrift": false}})
}

async fn ack(raw: &mut Raw) -> serde_json::Value {
    let got = raw
        .until(5 * SECOND, |got| got.frame_type == 7)
        .await
        .expect("no ACK")
        .pop()
        .unwrap();
    got.json()
}

#[tokio::test(start_paused = true)]
async fn started_reaches_the_host_and_is_answered_ok() {
    let mut s = served(1 << 16).await;
    s.raw.send(&wire::report(&started_report())).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    let started = s.host.started.lock().unwrap();
    assert_eq!(started.len(), 1);
    assert_eq!(started[0].cwd, std::path::PathBuf::from("/home/dev/app"));
    assert!(started[0].managed_hooks_locked);
}

#[tokio::test(start_paused = true)]
async fn a_second_started_is_answered_with_an_error_and_changes_nothing() {
    let mut s = served(1 << 16).await;
    s.raw.send(&wire::report(&started_report())).await;
    assert_eq!(ack(&mut s.raw).await, serde_json::json!({"ok": true}));
    s.raw.send(&wire::report(&started_report())).await;
    let second = ack(&mut s.raw).await;
    assert!(second["error"].is_string(), "{second}");
    assert_eq!(s.host.started.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn ended_is_answered_ok_then_goaway_ended_and_the_pipe_closes() {
    let mut s = served(1 << 16).await;
    s.raw.send(&wire::report(&ended_report(7))).await;
    let frames = s
        .raw
        .until(5 * SECOND, |got| got.frame_type == 8)
        .await
        .expect("no GOAWAY");
    let kinds: Vec<u8> = frames.iter().map(|got| got.frame_type).collect();
    assert_eq!(kinds, vec![7, 8], "ACK before GOAWAY: {frames:?}");
    assert_eq!(frames[0].json(), serde_json::json!({"ok": true}));
    assert_eq!(frames[1].json()["reason"], "ended");
    // Nothing follows the GOAWAY: the pipe is closed.
    let mut rest = Vec::new();
    tokio::time::timeout(5 * SECOND, s.raw.io.read_to_end(&mut rest))
        .await
        .expect("the pipe stayed open")
        .unwrap();
    assert!(rest.is_empty(), "{rest:?}");

    assert_eq!(s.end.await.unwrap(), ChannelEnd::Ended);
    let ended = s.host.ended.lock().unwrap();
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].exit_code, Some(7));
    assert_eq!(s.host.lost(), 0, "an ended launch is not a lost one");
}

#[tokio::test(start_paused = true)]
async fn the_helpers_pipe_closing_without_ended_ends_the_launch_without_a_code_within_a_poll_and_a_second()
 {
    let s = served(1 << 16).await;
    let before = tokio::time::Instant::now();
    drop(s.raw);
    let end = tokio::time::timeout(5 * SECOND, s.end)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(end, ChannelEnd::Lost(Ending::Eof));
    assert_eq!(s.host.lost(), 1);
    assert!(
        before.elapsed() <= Duration::from_secs(2),
        "{:?}",
        before.elapsed()
    );
    assert!(s.host.ended.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn sending_past_the_credit_ends_the_channel_and_the_launch_exits_without_a_code() {
    // The server never reads, so no credit comes back.
    let mut s = served_by(
        1 << 20,
        EchoStreams {
            holds: true,
            ..EchoStreams::default()
        },
    )
    .await;
    let chunk = vec![1u8; 16384];
    let mut frames = vec![wire::open(1, 1)];
    frames.extend((0..9).map(|_| wire::data(1, &chunk)));
    s.raw.send(&frames.concat()).await;
    let end = tokio::time::timeout(5 * SECOND, s.end)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        end,
        ChannelEnd::Lost(Ending::Protocol(crate::channel::Rule::Credit))
    );
    assert_eq!(s.host.lost(), 1);
    let goaway = s
        .raw
        .until(5 * SECOND, |got| got.frame_type == 8)
        .await
        .expect("no GOAWAY")
        .pop()
        .unwrap();
    assert_eq!(goaway.json()["reason"], "protocol");
}

#[tokio::test(start_paused = true)]
async fn a_revoked_session_resets_open_streams_and_ends_with_goaway_revoked_within_a_poll_and_a_second()
 {
    let mut s = served(1 << 16).await;
    s.raw
        .send(&[wire::open(1, 1), wire::open(3, 1)].concat())
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.host.live.store(false, Ordering::SeqCst);
    let revoked_at = tokio::time::Instant::now();
    let frames = s
        .raw
        .until(5 * SECOND, |got| got.frame_type == 8)
        .await
        .expect("no GOAWAY");
    assert!(
        revoked_at.elapsed() <= REVOCATION_POLL + SECOND,
        "{:?}",
        revoked_at.elapsed()
    );
    let resets: Vec<(u32, u8)> = frames
        .iter()
        .filter(|got| got.frame_type == 5)
        .map(|got| (got.stream, got.payload[0]))
        .collect();
    assert!(
        resets.contains(&(1, 3)) && resets.contains(&(3, 3)),
        "{resets:?}"
    );
    assert_eq!(frames.last().unwrap().json()["reason"], "revoked");
    assert_eq!(s.end.await.unwrap(), ChannelEnd::Revoked);
}

#[tokio::test(start_paused = true)]
async fn a_helper_that_never_reads_cannot_hold_the_daemon_past_a_second_after_the_revoke() {
    // A pipe of 64 bytes and a stream the daemon fills: its writer blocks.
    let mut s = served(64).await;
    s.raw.send(&wire::open(1, 1)).await;
    s.raw.send(&wire::data(1, &vec![2u8; 8000])).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // From here the helper reads nothing at all.
    s.host.live.store(false, Ordering::SeqCst);
    let revoked_at = tokio::time::Instant::now();
    let end = tokio::time::timeout(REVOCATION_POLL + 2 * SECOND, s.end)
        .await
        .expect("the daemon held its side open")
        .unwrap();
    assert_eq!(end, ChannelEnd::Revoked);
    assert!(revoked_at.elapsed() <= REVOCATION_POLL + SECOND);
    drop(s.raw);
}

#[tokio::test(start_paused = true)]
async fn a_stopping_daemon_says_goaway_stopping_and_closes() {
    let mut s = served(1 << 16).await;
    s.stop.send(()).unwrap();
    let goaway = s
        .raw
        .until(5 * SECOND, |got| got.frame_type == 8)
        .await
        .expect("no GOAWAY")
        .pop()
        .unwrap();
    assert_eq!(goaway.json()["reason"], "stopping");
    assert_eq!(s.end.await.unwrap(), ChannelEnd::Stopping);
}

#[tokio::test(start_paused = true)]
async fn streams_of_each_kind_go_to_the_server_and_an_unknown_kind_is_refused() {
    let mut s = served(1 << 16).await;
    s.raw
        .send(&[wire::open(1, 1), wire::open(3, 2), wire::open(5, 9)].concat())
        .await;
    let rst = s
        .raw
        .until(5 * SECOND, |got| got.frame_type == 5)
        .await
        .expect("no RST for the unknown kind")
        .pop()
        .unwrap();
    assert_eq!((rst.stream, rst.payload), (5, vec![1]));
    let served_streams = s.streams.served.lock().unwrap().clone();
    assert_eq!(
        served_streams,
        vec![(StreamKind::Relay, 1), (StreamKind::Agent, 3)]
    );
}

#[tokio::test(start_paused = true)]
async fn bytes_of_a_stream_reach_its_server_and_come_back() {
    let mut s = served(1 << 16).await;
    s.raw
        .send(&[wire::open(1, 1), wire::data(1, b"ping")].concat())
        .await;
    let data = s
        .raw
        .until(5 * SECOND, |got| got.frame_type == 2 && got.stream == 1)
        .await
        .expect("no echo")
        .pop()
        .unwrap();
    assert_eq!(data.payload, b"ping");
}

fn ended_with_drift(code: i32) -> serde_json::Value {
    serde_json::json!({"ended": {
        "exitCode": code,
        "integrityDrift": true,
        "driftPaths": ["/home/dev/.claude/settings.json"],
    }})
}

/// The helper sends `ended` followed at once by `then` and closes its end;
/// the exit and the drift are recorded however the channel ended.
async fn ended_then(then: &[u8]) -> (ChannelEnd, Arc<FakeHost>) {
    let mut s = served(1 << 16).await;
    s.raw
        .send(&[wire::report(&ended_with_drift(7)), then.to_vec()].concat())
        .await;
    drop(s.raw);
    let end = tokio::time::timeout(5 * SECOND, s.end)
        .await
        .expect("the channel did not end")
        .unwrap();
    (end, s.host)
}

fn assert_recorded(host: &FakeHost, round: usize) {
    let ended = host.ended.lock().unwrap();
    assert_eq!(ended.len(), 1, "round {round}: ended was not recorded");
    assert_eq!(ended[0].exit_code, Some(7), "round {round}");
    assert!(ended[0].integrity_drift, "round {round}");
    assert_eq!(ended[0].drift_paths.len(), 1, "round {round}");
}

#[tokio::test(start_paused = true)]
async fn ended_followed_at_once_by_the_end_of_input_is_always_recorded() {
    for round in 0..200 {
        let (end, host) = ended_then(&[]).await;
        assert_recorded(&host, round);
        assert_eq!(end, ChannelEnd::Ended, "round {round}");
    }
}

#[tokio::test(start_paused = true)]
async fn ended_followed_at_once_by_a_broken_frame_is_still_recorded() {
    for round in 0..50 {
        // A frame of a type that does not exist.
        let (_, host) = ended_then(&wire::raw(9, 0, 0, b"")).await;
        assert_recorded(&host, round);
    }
}

#[tokio::test(start_paused = true)]
async fn a_report_after_ended_is_answered_with_an_error_before_the_goaway() {
    let mut s = served(1 << 16).await;
    s.raw
        .send(
            &[
                wire::report(&ended_report(7)),
                wire::report(&started_report()),
            ]
            .concat(),
        )
        .await;
    let frames = s
        .raw
        .until(5 * SECOND, |got| got.frame_type == 8)
        .await
        .expect("no GOAWAY");
    let kinds: Vec<u8> = frames.iter().map(|got| got.frame_type).collect();
    assert_eq!(kinds, vec![7, 7, 8], "{frames:?}");
    assert_eq!(frames[0].json(), serde_json::json!({"ok": true}));
    assert!(frames[1].json()["error"].is_string(), "{:?}", frames[1]);
    assert_eq!(frames[2].json()["reason"], "ended");
    assert!(
        s.host.started.lock().unwrap().is_empty(),
        "a report after ended changed something"
    );
    assert_eq!(s.end.await.unwrap(), ChannelEnd::Ended);
}

mod agent_use;
