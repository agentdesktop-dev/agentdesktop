//! The multiplexer: streams with credit over one byte stream, with one
//! reader and one writer task on the halves it is given.
//!
//! The reader never waits on anything but its half of the pipe: what the
//! writer must send in answer (credit, resets, the end) is recorded as
//! state, and received data goes into a buffer that the credit this side
//! granted bounds. The writer waits only on its half. So the two ends of a
//! channel always drain each other, and a slow consumer holds up only its
//! own stream.

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use super::codec::{
    Decoder, Frame, GoawayReason, HEADER_LEN, INITIAL_CREDIT, MAX_PAYLOAD, MAX_STREAMS, RstReason,
    Rule, StreamKind, VERSION, WINDOW_STEP,
};

/// Which end of the channel this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// The helper in the distro: opens streams, sends reports.
    Helper,
    /// The daemon: admits streams, answers reports, ends the channel.
    Daemon,
}

/// How the channel ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ending {
    /// The daemon said so.
    GoAway(GoawayReason),
    /// The other side closed without a word.
    Eof,
    /// A rule was broken, by the peer.
    Protocol(Rule),
    /// The pipe failed.
    Io(std::io::ErrorKind),
    /// This side closed it (the helper, after its last report).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Closed,
}

/// What one stream holds right now: the counters the bound is checked on.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StreamStats {
    /// What this side may still send before the peer returns credit.
    pub(crate) send_credit: usize,
    /// Bytes `poll_write` took that are not on the wire yet.
    pub(crate) queued: usize,
    /// Bytes received that the consumer has not read.
    pub(crate) received: usize,
}

#[cfg(test)]
const EMPTY_STATS: StreamStats = StreamStats {
    send_credit: 0,
    queued: 0,
    received: 0,
};

/// Bytes the reader asks its half for at once.
const READ_CHUNK: usize = 64 * 1024;
/// The writer stops adding frames to one write at about this size, so that
/// an answer waits behind little data.
const BATCH: usize = 32 * 1024;
/// Once the channel has ended, the writer gets this long to send what it
/// still owes (`RST`, `GOAWAY`); then both halves are dropped whether it is
/// blocked or not.
const CLOSE_GRACE: Duration = Duration::from_millis(500);
/// Reports the daemon has received and not yet taken; the helper sends a
/// handful per launch, so a full queue means a helper that floods. Reports
/// are counted by class, so a flood of one class never takes the place of
/// another: the launch's own (`started`, `ended`), sign uses of the distro
/// agent, and the rest.
const MAX_PENDING_REPORTS: usize = 64;
/// `started` and `ended` received and not yet taken.
const MAX_PENDING_LAUNCH_REPORTS: usize = 8;
/// Sign uses of the distro agent received and not yet taken. A burst can
/// pass it when the daemon reads more slowly than the helper sends; what
/// does not fit is dropped and counted (see `report_dropped`), so every
/// sign is logged or counted.
const MAX_PENDING_SIGN_REPORTS: usize = 32;
/// The largest `agentUse` report kept; an honest one is a few hundred bytes.
const MAX_AGENT_USE_REPORT_BYTES: usize = 1024;
/// Answers the helper has received and not yet taken.
const MAX_PENDING_ACKS: usize = 8;
/// `RST` frames owed for refused `OPEN`s and dropped streams; an honest peer
/// reads them as fast as they come, so a full queue means one that does not,
/// and further ones are not sent.
const MAX_PENDING_RESETS: usize = 2 * MAX_STREAMS;
/// Control frames (`REPORT`, `ACK`) waiting to be sent; the helper sends a
/// few reports and the daemon answers two, so a full queue means a peer that
/// floods without reading, and further ones are not sent.
const MAX_PENDING_CONTROL: usize = 16;
/// `agentUse` reports waiting to be sent (helper), apart from the control
/// frames, so that they never take the place of `started` or `ended`.
const MAX_PENDING_USAGE: usize = 8;

/// The class of a report, for the bounds of the daemon's queue.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReportClass {
    Launch,
    Sign,
    Other,
}

fn report_class(value: &serde_json::Value) -> ReportClass {
    if value.get("started").is_some() || value.get("ended").is_some() {
        ReportClass::Launch
    } else if value["agentUse"]["op"] == "sign_request" {
        ReportClass::Sign
    } else {
        ReportClass::Other
    }
}

/// Whether `value` holds more than `limit` bytes of text and numbers, its
/// keys counted; it stops counting once past the limit, and nothing is
/// serialised again to find out.
fn larger_than(value: &serde_json::Value, limit: usize) -> bool {
    fn take(left: &mut usize, bytes: usize) -> bool {
        match left.checked_sub(bytes) {
            Some(rest) => {
                *left = rest;
                true
            }
            None => false,
        }
    }
    fn size(value: &serde_json::Value, left: &mut usize) -> bool {
        match value {
            serde_json::Value::Null | serde_json::Value::Bool(_) => take(left, 4),
            serde_json::Value::Number(_) => take(left, 8),
            serde_json::Value::String(text) => take(left, text.len() + 2),
            serde_json::Value::Array(items) => {
                take(left, 2) && items.iter().all(|item| size(item, left))
            }
            serde_json::Value::Object(fields) => {
                take(left, 2)
                    && fields
                        .iter()
                        .all(|(name, item)| take(left, name.len() + 3) && size(item, left))
            }
        }
    }
    let mut left = limit;
    !size(value, &mut left)
}

/// Why a report was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReportRefused {
    /// The channel has ended.
    Ended(Ending),
    /// Its queue is full: the peer does not read fast enough.
    Full,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Handle {
    /// Admitted, not yet taken by `accept`.
    Pending,
    Live,
    /// Dropped after a shutdown: what is queued still goes out, what
    /// arrives is discarded (and its credit returned).
    Dropped,
}

struct StreamState {
    kind: StreamKind,
    handle: Handle,
    // This side's direction.
    open_to_send: bool,
    send_queue: VecDeque<Vec<u8>>,
    queued: usize,
    send_credit: usize,
    fin_queued: bool,
    fin_sent: bool,
    // The peer's direction.
    recv: VecDeque<Vec<u8>>,
    recv_offset: usize,
    received: usize,
    /// What the peer may still send.
    recv_allowed: usize,
    consumed_unreturned: usize,
    window_to_send: usize,
    remote_fin: bool,
    reset: Option<u8>,
    in_turn: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    /// Whoever waits for the stream's end (the task serving it).
    end_waker: Option<Waker>,
}

impl StreamState {
    fn new(kind: StreamKind, handle: Handle, open_to_send: bool) -> Self {
        Self {
            kind,
            handle,
            open_to_send,
            send_queue: VecDeque::new(),
            queued: 0,
            send_credit: INITIAL_CREDIT,
            fin_queued: false,
            fin_sent: false,
            recv: VecDeque::new(),
            recv_offset: 0,
            received: 0,
            recv_allowed: INITIAL_CREDIT,
            consumed_unreturned: 0,
            window_to_send: 0,
            remote_fin: false,
            reset: None,
            in_turn: false,
            read_waker: None,
            write_waker: None,
            end_waker: None,
        }
    }

    /// Neither reset nor ended both ways.
    fn is_open(&self) -> bool {
        self.reset.is_none() && !(self.fin_sent && self.remote_fin)
    }

    /// Counts under the stream limit: open, or still held by whoever serves
    /// it (a reset stream's task may still be at work until it lets go).
    fn holds_a_place(&self) -> bool {
        self.is_open() || self.handle == Handle::Live
    }

    fn has_frames(&self) -> bool {
        self.reset.is_none()
            && (self.open_to_send
                || !self.send_queue.is_empty()
                || (self.fin_queued && !self.fin_sent))
    }

    /// Can go: no handle needs it and nothing is left to send.
    fn is_finished(&self) -> bool {
        self.handle == Handle::Dropped && !self.is_open()
    }

    fn wake(&mut self) {
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.end_waker.take() {
            waker.wake();
        }
    }

    /// Ends the stream both ways at once: what is queued either way goes.
    fn reset_with(&mut self, reason: u8) {
        self.reset = Some(reason);
        self.send_queue.clear();
        self.queued = 0;
        self.open_to_send = false;
        self.recv.clear();
        self.recv_offset = 0;
        self.received = 0;
        self.window_to_send = 0;
        self.wake();
    }

    #[cfg(test)]
    fn stats(&self) -> StreamStats {
        StreamStats {
            send_credit: self.send_credit,
            queued: self.queued,
            received: self.received,
        }
    }
}

/// Schedules a `WINDOW` once the consumer has taken a step's worth; it only
/// ever returns what was taken, so the peer's credit stays within the limit.
fn return_credit(stream: &mut StreamState) -> bool {
    if stream.consumed_unreturned < WINDOW_STEP {
        return false;
    }
    stream.window_to_send += stream.consumed_unreturned;
    stream.recv_allowed += stream.consumed_unreturned;
    stream.consumed_unreturned = 0;
    true
}

struct State {
    role: Role,
    launch_id: String,
    /// This side may say `HELLO` (the daemon only after the helper's).
    may_hello: bool,
    hello_sent: bool,
    hello_received: bool,
    ending: Option<Ending>,
    goaway_to_send: Option<GoawayReason>,
    streams: HashMap<u32, StreamState>,
    /// The highest stream id the helper opened.
    highest: u32,
    /// The helper's next id (wider than an id, to notice the end).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    next_id: u64,
    turns: VecDeque<u32>,
    accept_queue: VecDeque<u32>,
    accept_waker: Option<Waker>,
    resets_out: VecDeque<(u32, u8)>,
    reports_in: VecDeque<(ReportClass, serde_json::Value)>,
    /// Reports in `reports_in` per class: launch, sign, other.
    reports_in_counts: [usize; 3],
    /// Reports dropped (a full class, or an `agentUse` report too large)
    /// since the last line about them, and when that line was written.
    reports_dropped: u64,
    reports_dropped_logged: Option<tokio::time::Instant>,
    report_waker: Option<Waker>,
    acks_in: VecDeque<serde_json::Value>,
    ack_waker: Option<Waker>,
    /// Encoded control frames to send (`REPORT` from the helper, `ACK` from
    /// the daemon), in order.
    control_out: VecDeque<Vec<u8>>,
    /// Encoded `agentUse` reports to send (helper), after the control frames.
    usage_out: VecDeque<Vec<u8>>,
}

impl State {
    /// Counts a dropped report; one line a second at most, with the count.
    fn report_dropped(&mut self) {
        self.reports_dropped += 1;
        let now = tokio::time::Instant::now();
        if self
            .reports_dropped_logged
            .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1))
        {
            self.log_dropped_reports();
            self.reports_dropped_logged = Some(now);
        }
    }

    fn log_dropped_reports(&mut self) {
        if self.reports_dropped > 0 {
            tracing::warn!(
                launch_id = %self.launch_id,
                dropped = std::mem::take(&mut self.reports_dropped),
                "WSL channel: reports dropped, too many were waiting or they were too large"
            );
        }
    }

    fn take_report(&mut self) -> Option<serde_json::Value> {
        let (class, value) = self.reports_in.pop_front()?;
        self.reports_in_counts[class as usize] -= 1;
        Some(value)
    }

    #[cfg(test)]
    fn open_count(&self) -> usize {
        self.streams
            .values()
            .filter(|stream| stream.is_open())
            .count()
    }

    fn schedule(&mut self, id: u32) {
        if let Some(stream) = self.streams.get_mut(&id)
            && !stream.in_turn
            && stream.has_frames()
        {
            stream.in_turn = true;
            self.turns.push_back(id);
        }
    }

    fn drop_if_finished(&mut self, id: u32) {
        if self.streams.get(&id).is_some_and(StreamState::is_finished) {
            self.streams.remove(&id);
        }
    }

    fn wake_everyone(&mut self) {
        for stream in self.streams.values_mut() {
            stream.wake();
        }
        for waker in [
            self.accept_waker.take(),
            self.report_waker.take(),
            self.ack_waker.take(),
        ]
        .into_iter()
        .flatten()
        {
            waker.wake();
        }
    }

    /// The stream a frame from the peer is for: `None` when it is gone (the
    /// frame is dropped, it may have crossed an `RST`); an error for an id
    /// above any that was opened.
    fn lookup(&mut self, id: u32) -> Result<Option<&mut StreamState>, Rule> {
        if id > self.highest {
            return Err(Rule::StreamId);
        }
        Ok(self
            .streams
            .get_mut(&id)
            .filter(|stream| stream.reset.is_none()))
    }

    fn check_hello(&self, value: &serde_json::Value) -> Result<(), Rule> {
        if value.get("version").and_then(serde_json::Value::as_u64) != Some(u64::from(VERSION)) {
            return Err(Rule::Hello);
        }
        if self.role == Role::Daemon
            && value.get("launchId").and_then(serde_json::Value::as_str)
                != Some(self.launch_id.as_str())
        {
            return Err(Rule::Hello);
        }
        Ok(())
    }

    /// Applies one frame from the peer. Returns whether the writer has
    /// something new to send.
    fn handle(&mut self, frame: Frame) -> Result<bool, Rule> {
        if !self.hello_received {
            let Frame::Hello(value) = frame else {
                return Err(Rule::Order);
            };
            self.check_hello(&value)?;
            self.hello_received = true;
            if self.role == Role::Daemon {
                self.may_hello = true;
            }
            return Ok(true);
        }
        match frame {
            Frame::Hello(_) => Err(Rule::Order),
            Frame::Report(value) => {
                if self.role != Role::Daemon {
                    return Err(Rule::Sender);
                }
                let class = report_class(&value);
                let limit = match class {
                    ReportClass::Launch => MAX_PENDING_LAUNCH_REPORTS,
                    ReportClass::Sign => MAX_PENDING_SIGN_REPORTS,
                    ReportClass::Other => MAX_PENDING_REPORTS,
                };
                let too_large = value.get("agentUse").is_some()
                    && larger_than(&value, MAX_AGENT_USE_REPORT_BYTES);
                if !too_large && self.reports_in_counts[class as usize] < limit {
                    self.reports_in_counts[class as usize] += 1;
                    self.reports_in.push_back((class, value));
                } else {
                    self.report_dropped();
                }
                if let Some(waker) = self.report_waker.take() {
                    waker.wake();
                }
                Ok(false)
            }
            Frame::Ack(value) => {
                if self.role != Role::Helper {
                    return Err(Rule::Sender);
                }
                if self.acks_in.len() < MAX_PENDING_ACKS {
                    self.acks_in.push_back(value);
                } else {
                    tracing::warn!(launch_id = %self.launch_id, "WSL channel: an answer was dropped, too many are waiting");
                }
                if let Some(waker) = self.ack_waker.take() {
                    waker.wake();
                }
                Ok(false)
            }
            Frame::Goaway(value) => {
                if self.role != Role::Helper {
                    return Err(Rule::Sender);
                }
                let reason = match value.get("reason").and_then(serde_json::Value::as_str) {
                    Some("ended") => GoawayReason::Ended,
                    Some("revoked") => GoawayReason::Revoked,
                    Some("stopping") => GoawayReason::Stopping,
                    _ => GoawayReason::Protocol,
                };
                self.end(Ending::GoAway(reason), None);
                Ok(true)
            }
            Frame::Open { stream: id, kind } => {
                if self.role != Role::Daemon || id % 2 == 0 || id <= self.highest {
                    return Err(Rule::StreamId);
                }
                self.highest = id;
                let kind = match kind {
                    1 => StreamKind::Relay,
                    2 => StreamKind::Agent,
                    _ => return Ok(self.refuse(id, RstReason::Refused)),
                };
                let places = self
                    .streams
                    .values()
                    .filter(|stream| stream.holds_a_place())
                    .count();
                if places >= MAX_STREAMS {
                    return Ok(self.refuse(id, RstReason::Limit));
                }
                self.streams
                    .insert(id, StreamState::new(kind, Handle::Pending, false));
                self.accept_queue.push_back(id);
                if let Some(waker) = self.accept_waker.take() {
                    waker.wake();
                }
                Ok(false)
            }
            Frame::Data {
                stream: id,
                payload,
            } => {
                let Some(stream) = self.lookup(id)? else {
                    return Ok(false);
                };
                if stream.remote_fin {
                    return Err(Rule::AfterFin);
                }
                if payload.len() > stream.recv_allowed {
                    return Err(Rule::Credit);
                }
                stream.recv_allowed -= payload.len();
                if stream.handle == Handle::Dropped {
                    // Nobody reads it: the credit goes back at once.
                    stream.consumed_unreturned += payload.len();
                    return Ok(return_credit(stream));
                }
                stream.received += payload.len();
                stream.recv.push_back(payload);
                if let Some(waker) = stream.read_waker.take() {
                    waker.wake();
                }
                Ok(false)
            }
            Frame::Window {
                stream: id,
                increment,
            } => {
                let Some(stream) = self.lookup(id)? else {
                    return Ok(false);
                };
                let credit = stream.send_credit.saturating_add(increment as usize);
                if credit > INITIAL_CREDIT {
                    return Err(Rule::Credit);
                }
                stream.send_credit = credit;
                if let Some(waker) = stream.write_waker.take() {
                    waker.wake();
                }
                Ok(false)
            }
            Frame::Fin { stream: id } => {
                let Some(stream) = self.lookup(id)? else {
                    return Ok(false);
                };
                if stream.remote_fin {
                    return Err(Rule::AfterFin);
                }
                stream.remote_fin = true;
                if let Some(waker) = stream.read_waker.take() {
                    waker.wake();
                }
                self.drop_if_finished(id);
                Ok(false)
            }
            Frame::Rst { stream: id, reason } => {
                let Some(stream) = self.lookup(id)? else {
                    return Ok(false);
                };
                stream.reset_with(reason);
                self.drop_if_finished(id);
                Ok(false)
            }
        }
    }

    /// Answers an `OPEN` this side does not admit.
    fn refuse(&mut self, id: u32, reason: RstReason) -> bool {
        if self.resets_out.len() >= MAX_PENDING_RESETS {
            return false;
        }
        self.resets_out.push_back((id, reason as u8));
        true
    }

    /// Decides how the channel ends; the first decision stands.
    fn end(&mut self, ending: Ending, goaway: Option<GoawayReason>) -> bool {
        if self.ending.is_some() {
            return false;
        }
        self.ending = Some(ending);
        self.log_dropped_reports();
        if self.role == Role::Daemon {
            self.goaway_to_send = goaway;
        }
        self.wake_everyone();
        true
    }

    /// Adds the frames to send next to `batch`: answers first, then the
    /// streams in turn, one frame each per turn. Returns true when the
    /// writer is done after this batch.
    fn fill(&mut self, batch: &mut Vec<u8>) -> bool {
        if self.may_hello && !self.hello_sent {
            self.hello_sent = true;
            let hello = match self.role {
                Role::Helper => {
                    serde_json::json!({"version": VERSION, "launchId": self.launch_id})
                }
                Role::Daemon => serde_json::json!({"version": VERSION}),
            };
            push_frame(batch, &Frame::Hello(hello));
        }
        if !self.hello_sent {
            // Nothing goes before HELLO, not even a GOAWAY.
            return self.ending.is_some();
        }
        // Uses queued before a report go out before it: the last of them,
        // queued as a launch ends, comes before `ended`.
        while let Some(bytes) = self.usage_out.pop_front() {
            batch.extend_from_slice(&bytes);
        }
        while let Some(bytes) = self.control_out.pop_front() {
            batch.extend_from_slice(&bytes);
        }
        let mut windows: Vec<(u32, u32)> = Vec::new();
        for (id, stream) in &mut self.streams {
            if stream.window_to_send > 0 && stream.reset.is_none() {
                // Never more than the initial credit, so it fits.
                windows.push((*id, stream.window_to_send as u32));
                stream.window_to_send = 0;
            }
        }
        for (stream, increment) in windows {
            push_frame(batch, &Frame::Window { stream, increment });
        }
        while let Some((stream, reason)) = self.resets_out.pop_front() {
            push_frame(batch, &Frame::Rst { stream, reason });
        }
        if let Some(reason) = self.goaway_to_send.take() {
            push_frame(
                batch,
                &Frame::Goaway(serde_json::json!({"reason": reason.as_str()})),
            );
            return true;
        }
        if self.ending.is_some() {
            return true;
        }
        if self.role == Role::Helper && !self.hello_received {
            // No OPEN before the daemon's HELLO.
            return false;
        }
        while batch.len() < BATCH {
            let Some(id) = self.turns.pop_front() else {
                break;
            };
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            stream.in_turn = false;
            if stream.reset.is_some() {
                continue;
            }
            if stream.open_to_send {
                stream.open_to_send = false;
                push_frame(
                    batch,
                    &Frame::Open {
                        stream: id,
                        kind: stream.kind as u8,
                    },
                );
            } else if let Some(payload) = stream.send_queue.pop_front() {
                stream.queued -= payload.len();
                push_frame(
                    batch,
                    &Frame::Data {
                        stream: id,
                        payload,
                    },
                );
            } else if stream.fin_queued && !stream.fin_sent {
                stream.fin_sent = true;
                push_frame(batch, &Frame::Fin { stream: id });
            }
            if stream.has_frames() {
                stream.in_turn = true;
                self.turns.push_back(id);
            }
            self.drop_if_finished(id);
        }
        false
    }
}

fn push_frame(batch: &mut Vec<u8>, frame: &Frame) {
    // Frames built here are within the limits: data is cut to the payload
    // limit when it is queued, and JSON is small or checked when queued.
    if frame.encode(batch).is_err() {
        tracing::warn!(
            frame = frame.name(),
            "WSL channel: a frame over the size limit was not sent"
        );
    }
}

struct Shared {
    state: Mutex<State>,
    writer: Notify,
    /// Woken when the writer has taken the queued reports, and at the end.
    room: Notify,
    hello: watch::Sender<bool>,
    decided: watch::Sender<Option<Ending>>,
    closed: watch::Sender<Option<Ending>>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // Every critical section leaves the state consistent, so a panic
        // elsewhere while it was held does not make it unusable.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Ends the channel; for the daemon with a `GOAWAY` of `goaway`.
    fn end(&self, ending: Ending, goaway: Option<GoawayReason>) {
        let decided = self.lock().end(ending, goaway);
        self.room.notify_waiters();
        if decided {
            self.writer.notify_one();
            self.decided.send_replace(Some(ending));
        }
    }

    /// The peer broke a rule: one log line, the streams reset here, and the
    /// daemon says `GOAWAY protocol`.
    fn protocol_error(&self, rule: Rule, frame: &str, stream: u32) {
        let launch_id = {
            let mut state = self.lock();
            if state.ending.is_some() {
                return;
            }
            for stream in state.streams.values_mut() {
                stream.reset_with(RstReason::Protocol as u8);
            }
            state.launch_id.clone()
        };
        tracing::warn!(%launch_id, frame, stream, ?rule, "WSL channel: the peer broke a rule of the protocol; the channel ends");
        self.end(Ending::Protocol(rule), Some(GoawayReason::Protocol));
    }
}

async fn read_loop<R: AsyncRead + Unpin>(shared: Arc<Shared>, mut input: R) {
    let mut decoder = Decoder::new();
    let mut buffer = vec![0u8; READ_CHUNK];
    loop {
        let n = match input.read(&mut buffer).await {
            Ok(0) => {
                match decoder.finish() {
                    Ok(()) => shared.end(Ending::Eof, None),
                    Err(error) => shared.protocol_error(error.rule, "truncated", 0),
                }
                return;
            }
            Ok(n) => n,
            Err(error) => {
                shared.end(Ending::Io(error.kind()), None);
                return;
            }
        };
        // Frames before a broken one still count (a HELLO among them makes
        // the daemon's GOAWAY possible); nothing of the broken one does.
        let mut frames = Vec::new();
        let decoded = decoder.push_into(&buffer[..n], &mut frames);
        let mut wake_writer = false;
        let mut broken = None;
        let mut hello = false;
        let mut ended = None;
        {
            let mut state = shared.lock();
            if state.ending.is_some() {
                return;
            }
            for frame in frames {
                let (name, stream) = (frame.name(), frame.stream());
                let had_hello = state.hello_received;
                match state.handle(frame) {
                    Ok(more) => wake_writer |= more,
                    Err(rule) => {
                        broken = Some((rule, name, stream));
                        break;
                    }
                }
                hello |= !had_hello && state.hello_received;
                if let Some(ending) = state.ending {
                    ended = Some(ending);
                    break;
                }
            }
        }
        if let Some((rule, name, stream)) = broken {
            shared.protocol_error(rule, name, stream);
            return;
        }
        if hello {
            shared.hello.send_replace(true);
        }
        if let Some(ending) = ended {
            shared.writer.notify_one();
            // Who waits for room in a queue learns of the end at once.
            shared.room.notify_waiters();
            shared.decided.send_replace(Some(ending));
            return;
        }
        if let Err(error) = decoded {
            if wake_writer {
                shared.writer.notify_one();
            }
            shared.protocol_error(error.rule, "undecodable", 0);
            return;
        }
        if wake_writer {
            shared.writer.notify_one();
        }
    }
}

async fn write_loop<W: AsyncWrite + Unpin>(shared: Arc<Shared>, mut output: W) {
    let mut batch = Vec::with_capacity(BATCH + 2 * (HEADER_LEN + MAX_PAYLOAD));
    loop {
        batch.clear();
        let done = shared.lock().fill(&mut batch);
        shared.room.notify_waiters();
        if !batch.is_empty() {
            let written = async {
                output.write_all(&batch).await?;
                output.flush().await
            }
            .await;
            if let Err(error) = written {
                shared.end(Ending::Io(error.kind()), None);
                break;
            }
        }
        if done {
            break;
        }
        if batch.is_empty() {
            shared.writer.notified().await;
        }
    }
    let _ = output.shutdown().await;
}

/// Waits for the end, gives the writer the grace to send what it owes, then
/// drops both halves and says the channel is closed.
async fn supervise(shared: Arc<Shared>, reader: JoinHandle<()>, mut writer: JoinHandle<()>) {
    let mut decided = shared.decided.subscribe();
    let mut writer_done = false;
    tokio::select! {
        _ = decided.wait_for(Option::is_some) => {}
        _ = &mut writer => writer_done = true,
    }
    if !writer_done
        && tokio::time::timeout(CLOSE_GRACE, &mut writer)
            .await
            .is_err()
    {
        writer.abort();
        let _ = writer.await;
    }
    reader.abort();
    let _ = reader.await;
    let ending = shared.lock().ending.unwrap_or(Ending::Eof);
    shared.closed.send_replace(Some(ending));
}

/// One end of the channel. Dropping it does not end the channel: streams
/// handed out may still be draining; the owner ends it with `goaway` or
/// `revoke`, or the pipe ends.
pub(crate) struct Mux {
    shared: Arc<Shared>,
}

impl Mux {
    /// Starts the reader and writer tasks on `io` (which must be used inside
    /// a tokio runtime). The helper's `HELLO` carries `launch_id`, the
    /// daemon's reader checks it.
    pub(crate) fn start<IO>(io: IO, role: Role, launch_id: &str) -> Mux
    where
        IO: AsyncRead + AsyncWrite + Send + 'static,
    {
        Mux::start_with(io, role, launch_id, 1)
    }

    /// `start`, with the first stream id the helper will use (odd): for the
    /// test of the end of the id space.
    pub(crate) fn start_with<IO>(io: IO, role: Role, launch_id: &str, first_stream: u32) -> Mux
    where
        IO: AsyncRead + AsyncWrite + Send + 'static,
    {
        let state = State {
            role,
            launch_id: launch_id.to_owned(),
            may_hello: role == Role::Helper,
            hello_sent: false,
            hello_received: false,
            ending: None,
            goaway_to_send: None,
            streams: HashMap::new(),
            highest: 0,
            next_id: u64::from(first_stream | 1),
            turns: VecDeque::new(),
            accept_queue: VecDeque::new(),
            accept_waker: None,
            resets_out: VecDeque::new(),
            reports_in: VecDeque::new(),
            reports_in_counts: [0; 3],
            reports_dropped: 0,
            reports_dropped_logged: None,
            report_waker: None,
            acks_in: VecDeque::new(),
            ack_waker: None,
            control_out: VecDeque::new(),
            usage_out: VecDeque::new(),
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(state),
            writer: Notify::new(),
            room: Notify::new(),
            hello: watch::Sender::new(false),
            decided: watch::Sender::new(None),
            closed: watch::Sender::new(None),
        });
        let (input, output) = tokio::io::split(io);
        let reader = tokio::spawn(read_loop(shared.clone(), input));
        let writer = tokio::spawn(write_loop(shared.clone(), output));
        let mux = Mux {
            shared: shared.clone(),
        };
        tokio::spawn(supervise(shared.clone(), reader, writer));
        shared.writer.notify_one();
        mux
    }

    /// Waits for the peer's `HELLO`. The caller sets its own time limit.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) async fn ready(&self) -> Result<(), Ending> {
        let mut hello = self.shared.hello.subscribe();
        let mut decided = self.shared.decided.subscribe();
        tokio::select! {
            biased;
            Ok(_) = hello.wait_for(|seen| *seen) => Ok(()),
            Ok(ending) = decided.wait_for(Option::is_some) => {
                let ending = ending.unwrap_or(Ending::Eof);
                if *self.shared.hello.borrow() { Ok(()) } else { Err(ending) }
            }
        }
    }

    /// Opens a stream (helper). Fails once the channel has ended, or when
    /// the highest id has been used.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn open(&self, kind: StreamKind) -> Result<Stream, Ending> {
        let mut state = self.shared.lock();
        if let Some(ending) = state.ending {
            return Err(ending);
        }
        if state.role != Role::Helper {
            return Err(Ending::Protocol(Rule::StreamId));
        }
        let Ok(id) = u32::try_from(state.next_id) else {
            return Err(Ending::Protocol(Rule::StreamId));
        };
        state.next_id += 2;
        state.highest = id;
        state
            .streams
            .insert(id, StreamState::new(kind, Handle::Live, true));
        state.schedule(id);
        drop(state);
        self.shared.writer.notify_one();
        Ok(Stream {
            shared: self.shared.clone(),
            id,
            shut: false,
        })
    }

    /// The next stream the peer opened and this side admitted (daemon).
    /// `None` once the channel has ended. Streams over the limit or of an
    /// unknown kind are answered with `RST` and never appear here.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) async fn accept(&self) -> Option<(StreamKind, Stream)> {
        std::future::poll_fn(|cx| {
            let mut state = self.shared.lock();
            if state.ending.is_some() {
                return Poll::Ready(None);
            }
            while let Some(id) = state.accept_queue.pop_front() {
                if let Some(stream) = state.streams.get_mut(&id) {
                    stream.handle = Handle::Live;
                    let kind = stream.kind;
                    let stream = Stream {
                        shared: self.shared.clone(),
                        id,
                        shut: false,
                    };
                    return Poll::Ready(Some((kind, stream)));
                }
            }
            state.accept_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Sends a report (helper). A report over the frame limit is refused.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn report(&self, value: serde_json::Value) -> Result<(), Ending> {
        self.queue_control(Frame::Report(value))
    }

    /// Sends a report (helper), waiting while the queue of control frames
    /// is full; the caller sets its own time limit.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) async fn report_when_room(&self, value: serde_json::Value) -> Result<(), Ending> {
        let mut bytes = Vec::new();
        Frame::Report(value)
            .encode(&mut bytes)
            .map_err(|error| Ending::Protocol(error.rule))?;
        loop {
            let room = self.shared.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            match self.push_control(&bytes, false) {
                Err(ReportRefused::Full) => room.await,
                Err(ReportRefused::Ended(ending)) => return Err(ending),
                Ok(()) => return Ok(()),
            }
        }
    }

    /// Queues an `agentUse` report (helper) apart from `started` and
    /// `ended`; refused when its own queue is full.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn try_report_usage(&self, value: serde_json::Value) -> Result<(), ReportRefused> {
        let mut bytes = Vec::new();
        Frame::Report(value)
            .encode(&mut bytes)
            .map_err(|error| ReportRefused::Ended(Ending::Protocol(error.rule)))?;
        self.push_control(&bytes, true)
    }

    /// Queues an `agentUse` report (helper), waiting while its queue is
    /// full; the caller sets its own time limit.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) async fn report_usage(&self, value: serde_json::Value) -> Result<(), Ending> {
        let mut bytes = Vec::new();
        Frame::Report(value)
            .encode(&mut bytes)
            .map_err(|error| Ending::Protocol(error.rule))?;
        loop {
            let room = self.shared.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            match self.push_control(&bytes, true) {
                Err(ReportRefused::Full) => room.await,
                Err(ReportRefused::Ended(ending)) => return Err(ending),
                Ok(()) => return Ok(()),
            }
        }
    }

    fn push_control(&self, bytes: &[u8], usage: bool) -> Result<(), ReportRefused> {
        let mut state = self.shared.lock();
        if let Some(ending) = state.ending {
            return Err(ReportRefused::Ended(ending));
        }
        let (queue, limit) = if usage {
            (&mut state.usage_out, MAX_PENDING_USAGE)
        } else {
            (&mut state.control_out, MAX_PENDING_CONTROL)
        };
        if queue.len() >= limit {
            return Err(ReportRefused::Full);
        }
        queue.push_back(bytes.to_vec());
        drop(state);
        self.shared.writer.notify_one();
        Ok(())
    }

    fn queue_control(&self, frame: Frame) -> Result<(), Ending> {
        let mut bytes = Vec::new();
        frame
            .encode(&mut bytes)
            .map_err(|error| Ending::Protocol(error.rule))?;
        let mut state = self.shared.lock();
        if let Some(ending) = state.ending {
            return Err(ending);
        }
        if state.control_out.len() >= MAX_PENDING_CONTROL {
            tracing::warn!(launch_id = %state.launch_id, "WSL channel: the peer reads nothing; an answer was not sent");
            // Not a rule the peer broke: the queue is full because it does
            // not read.
            return Err(Ending::Io(std::io::ErrorKind::WouldBlock));
        }
        state.control_out.push_back(bytes);
        drop(state);
        self.shared.writer.notify_one();
        Ok(())
    }

    /// The next report the helper sent (daemon); `None` at the end.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) async fn next_report(&self) -> Option<serde_json::Value> {
        std::future::poll_fn(|cx| {
            let mut state = self.shared.lock();
            if let Some(report) = state.take_report() {
                return Poll::Ready(Some(report));
            }
            if state.ending.is_some() {
                return Poll::Ready(None);
            }
            state.report_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// A report already received and not yet taken (daemon), without
    /// waiting.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn queued_report(&self) -> Option<serde_json::Value> {
        self.shared.lock().take_report()
    }

    /// Answers a report (daemon).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn ack(&self, value: serde_json::Value) {
        let _ = self.queue_control(Frame::Ack(value));
    }

    /// The next answer the daemon sent (helper); `None` at the end.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) async fn next_ack(&self) -> Option<serde_json::Value> {
        std::future::poll_fn(|cx| {
            let mut state = self.shared.lock();
            if let Some(ack) = state.acks_in.pop_front() {
                return Poll::Ready(Some(ack));
            }
            if state.ending.is_some() {
                return Poll::Ready(None);
            }
            state.ack_waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Ends the channel (daemon): `GOAWAY`, then the pipe is closed.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn goaway(&self, reason: GoawayReason) {
        self.shared.end(Ending::GoAway(reason), Some(reason));
    }

    /// Ends the channel because the session was revoked (daemon): `RST
    /// revoked` on every open stream, `GOAWAY revoked`, and the pipe is
    /// closed within a second even when the peer reads nothing.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn revoke(&self) {
        {
            let mut state = self.shared.lock();
            if state.ending.is_some() {
                return;
            }
            let mut ids: Vec<u32> = state
                .streams
                .iter()
                .filter(|(_, stream)| stream.is_open())
                .map(|(id, _)| *id)
                .collect();
            ids.sort_unstable();
            for id in ids {
                if let Some(stream) = state.streams.get_mut(&id) {
                    stream.reset_with(RstReason::Revoked as u8);
                }
                // One per stream, at most the stream limit.
                state.resets_out.push_back((id, RstReason::Revoked as u8));
            }
        }
        self.shared.end(
            Ending::GoAway(GoawayReason::Revoked),
            Some(GoawayReason::Revoked),
        );
    }

    /// Ends the channel from this side without a word: what the writer owes
    /// goes out, then both halves are dropped (for the helper, the client's
    /// stdin closes).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn close(&self) {
        self.shared.end(Ending::Closed, None);
    }

    /// Whether the channel has ended: a `GOAWAY` was seen, the pipe ended or
    /// failed, a rule was broken, or this side closed it.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn is_ended(&self) -> bool {
        self.shared.lock().ending.is_some()
    }

    /// Resolves when the channel has ended and its pipe halves are closed,
    /// with how it ended.
    pub(crate) async fn closed(&self) -> Ending {
        let mut closed = self.shared.closed.subscribe();
        match closed.wait_for(Option::is_some).await {
            Ok(ending) => ending.unwrap_or(Ending::Eof),
            Err(_) => Ending::Eof,
        }
    }

    /// Streams open now.
    #[cfg(test)]
    pub(crate) fn open_streams(&self) -> usize {
        self.shared.lock().open_count()
    }

    /// Bytes held in all stream buffers, received and queued.
    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.shared
            .lock()
            .streams
            .values()
            .map(|stream| stream.queued + stream.received)
            .sum()
    }
}

/// See [`Stream::watch`].
pub(crate) struct StreamWatch {
    shared: Arc<Shared>,
    id: u32,
}

impl StreamWatch {
    /// True once the stream was reset or the channel has ended.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn gone(&self) -> bool {
        let state = self.shared.lock();
        state.ending.is_some()
            || state
                .streams
                .get(&self.id)
                .is_none_or(|stream| stream.reset.is_some())
    }
}

/// One end of a stream. Reads end at the peer's `FIN`; `poll_shutdown`
/// sends `FIN`; dropping it without a shutdown resets the stream.
pub(crate) struct Stream {
    shared: Arc<Shared>,
    id: u32,
    shut: bool,
}

impl Stream {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    /// Resolves once the stream is reset or the channel has ended: from then
    /// on nobody can be answered on it, so its server can stop at once
    /// instead of when it next touches the stream.
    pub(crate) fn ended(&self) -> impl Future<Output = ()> + Send + 'static {
        let shared = self.shared.clone();
        let id = self.id;
        std::future::poll_fn(move |cx| {
            let mut state = shared.lock();
            let ended = state.ending.is_some();
            match state.streams.get_mut(&id) {
                Some(stream) if stream.reset.is_none() && !ended => {
                    stream.end_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
                _ => Poll::Ready(()),
            }
        })
    }

    /// A handle that says, without waiting, whether the stream is gone
    /// (reset, or the channel ended) while the stream is in use elsewhere.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn watch(&self) -> StreamWatch {
        StreamWatch {
            shared: self.shared.clone(),
            id: self.id,
        }
    }

    /// A handle that reads the counters of this stream while the stream
    /// itself is in use elsewhere.
    #[cfg(test)]
    pub(crate) fn probe(&self) -> Probe {
        Probe {
            shared: self.shared.clone(),
            id: self.id,
        }
    }

    /// The reason of the `RST` that ended the stream, when one did.
    #[cfg(test)]
    pub(crate) fn reset_reason(&self) -> Option<u8> {
        self.shared
            .lock()
            .streams
            .get(&self.id)
            .and_then(|stream| stream.reset)
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> StreamStats {
        stats_of(&self.shared, self.id)
    }
}

#[cfg(test)]
fn stats_of(shared: &Shared, id: u32) -> StreamStats {
    shared
        .lock()
        .streams
        .get(&id)
        .map_or(EMPTY_STATS, StreamState::stats)
}

impl Drop for Stream {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        let ended = state.ending.is_some();
        let Some(stream) = state.streams.get_mut(&self.id) else {
            return;
        };
        stream.handle = Handle::Dropped;
        stream.read_waker = None;
        stream.write_waker = None;
        let mut send_reset = false;
        if stream.reset.is_none() && !ended {
            if stream.open_to_send {
                // The peer never heard of it: nothing to tell.
                stream.reset_with(RstReason::Cancelled as u8);
            } else if !self.shut {
                // Nobody will read or write it again: the peer is told at
                // once, and what is queued either way goes.
                stream.reset_with(RstReason::Cancelled as u8);
                send_reset = true;
            } else {
                // Shut down: the queued data and the FIN still go out; what
                // arrives from now on is discarded and its credit returned.
                stream.consumed_unreturned += stream.received;
                stream.recv.clear();
                stream.recv_offset = 0;
                stream.received = 0;
                return_credit(stream);
            }
        }
        if send_reset && state.resets_out.len() < MAX_PENDING_RESETS {
            state
                .resets_out
                .push_back((self.id, RstReason::Cancelled as u8));
        }
        state.drop_if_finished(self.id);
        drop(state);
        self.shared.writer.notify_one();
    }
}

/// The counters of one stream, readable from anywhere.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct Probe {
    shared: Arc<Shared>,
    id: u32,
}

#[cfg(test)]
impl Probe {
    pub(crate) fn stats(&self) -> StreamStats {
        stats_of(&self.shared, self.id)
    }
}

fn reset_error(reason: u8) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        format!("the channel stream was reset (reason {reason})"),
    )
}

fn ended_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "the channel to the other side has ended",
    )
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut state = this.shared.lock();
        let ended = state.ending.is_some();
        let Some(stream) = state.streams.get_mut(&this.id) else {
            return Poll::Ready(Err(ended_error()));
        };
        if let Some(reason) = stream.reset {
            return Poll::Ready(Err(reset_error(reason)));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !stream.recv.is_empty() {
            let mut taken = 0;
            while buf.remaining() > 0 {
                let Some(front) = stream.recv.front() else {
                    break;
                };
                let rest = &front[stream.recv_offset..];
                let n = rest.len().min(buf.remaining());
                buf.put_slice(&rest[..n]);
                taken += n;
                stream.recv_offset += n;
                if stream.recv_offset == front.len() {
                    stream.recv.pop_front();
                    stream.recv_offset = 0;
                }
            }
            stream.received -= taken;
            stream.consumed_unreturned += taken;
            let window = !ended && return_credit(stream);
            drop(state);
            if window {
                this.shared.writer.notify_one();
            }
            return Poll::Ready(Ok(()));
        }
        if stream.remote_fin {
            return Poll::Ready(Ok(()));
        }
        if ended {
            return Poll::Ready(Err(ended_error()));
        }
        stream.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let mut state = this.shared.lock();
        let ended = state.ending.is_some();
        let Some(stream) = state.streams.get_mut(&this.id) else {
            return Poll::Ready(Err(ended_error()));
        };
        if let Some(reason) = stream.reset {
            return Poll::Ready(Err(reset_error(reason)));
        }
        if ended || stream.fin_queued {
            return Poll::Ready(Err(ended_error()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if stream.send_credit == 0 {
            stream.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let taken = buf.len().min(stream.send_credit);
        for chunk in buf[..taken].chunks(MAX_PAYLOAD) {
            stream.send_queue.push_back(chunk.to_vec());
        }
        stream.queued += taken;
        stream.send_credit -= taken;
        state.schedule(this.id);
        drop(state);
        this.shared.writer.notify_one();
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut state = this.shared.lock();
        let ended = state.ending.is_some();
        let Some(stream) = state.streams.get_mut(&this.id) else {
            return Poll::Ready(Err(ended_error()));
        };
        if let Some(reason) = stream.reset {
            return Poll::Ready(Err(reset_error(reason)));
        }
        if stream.fin_queued {
            return Poll::Ready(Ok(()));
        }
        if ended {
            return Poll::Ready(Err(ended_error()));
        }
        stream.fin_queued = true;
        this.shut = true;
        state.schedule(this.id);
        drop(state);
        this.shared.writer.notify_one();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod size_tests {
    #[test]
    fn a_report_is_measured_without_being_serialised_again() {
        let small = serde_json::json!({"agentUse": {"op": "sign_request", "key": "SHA256:k", "decision": "allow"}});
        assert!(!super::larger_than(&small, 1024));
        let long = serde_json::json!({"agentUse": {"key": "k".repeat(2000)}});
        assert!(super::larger_than(&long, 1024));
        let many = serde_json::json!({"agentUse": {"op": vec![1; 1000]}});
        assert!(super::larger_than(&many, 1024));
        // Close to what serialising gives.
        let text = small.to_string().len();
        assert!(super::larger_than(&small, text - 16));
        assert!(!super::larger_than(&small, text + 16));
    }
}
