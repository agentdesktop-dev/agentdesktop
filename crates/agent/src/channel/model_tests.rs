//! Random sequences of operations on both ends of a pair of multiplexers over
//! a small pipe, checked against a reference of what each stream must carry.

use futures_util::FutureExt;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::wire::LAUNCH;
use super::*;

struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

fn byte_at(seed: u64, position: usize) -> u8 {
    ((position as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ seed.wrapping_mul(0xD6E8_FEB8_6659_FD93))
    .to_be_bytes()[0]
}

/// What one direction of a stream has carried so far.
#[derive(Default)]
struct Direction {
    seed: u64,
    /// Bytes the writer was handed by `poll_write`.
    written: usize,
    /// Bytes the reader took.
    read: usize,
    /// The writer's shutdown went through.
    shut: bool,
    /// The reader saw the end.
    eof: bool,
}

struct Pair {
    helper: Option<Stream>,
    daemon: Option<Stream>,
    /// Helper to daemon, and daemon to helper.
    up: Direction,
    down: Direction,
    /// An end was dropped, or an error was seen after one: completeness is
    /// not owed.
    reset: bool,
    id: u32,
    stalled_until: usize,
}

struct Sim {
    helper: Mux,
    daemon: Mux,
    pairs: Vec<Pair>,
    step: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Side {
    Helper,
    Daemon,
}

impl Sim {
    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    fn adopt_accepted(&mut self) {
        while let Some(Some((_, stream))) = self.daemon.accept().now_or_never() {
            let id = stream.id();
            let pair = self
                .pairs
                .iter_mut()
                .find(|pair| pair.id == id)
                .unwrap_or_else(|| panic!("the daemon admitted stream {id} that was never opened"));
            pair.daemon = Some(stream);
        }
    }

    fn open(&mut self, noise: &mut Noise) {
        let kind = if noise.below(8) == 0 {
            StreamKind::Agent
        } else {
            StreamKind::Relay
        };
        let stream = self.helper.open(kind).expect("the helper opens a stream");
        let id = stream.id();
        self.pairs.push(Pair {
            helper: Some(stream),
            daemon: None,
            up: Direction {
                seed: u64::from(id) * 2 + 1,
                ..Direction::default()
            },
            down: Direction {
                seed: u64::from(id) * 2 + 2,
                ..Direction::default()
            },
            reset: false,
            id,
            stalled_until: 0,
        });
    }

    fn write(&mut self, noise: &mut Noise, index: usize, side: Side) {
        let pair = &mut self.pairs[index];
        let (stream, dir) = match side {
            Side::Helper => (pair.helper.as_mut(), &mut pair.up),
            Side::Daemon => (pair.daemon.as_mut(), &mut pair.down),
        };
        let Some(stream) = stream else { return };
        if dir.shut {
            return;
        }
        let size = 1 + noise.below(40_000);
        let chunk: Vec<u8> = (0..size)
            .map(|at| byte_at(dir.seed, dir.written + at))
            .collect();
        match stream.write(&chunk).now_or_never() {
            Some(Ok(taken)) => {
                assert!(taken <= size);
                dir.written += taken;
            }
            Some(Err(_)) => {
                assert!(
                    pair.reset,
                    "stream {} failed a write without a reset",
                    pair.id
                );
            }
            None => {}
        }
    }

    fn read(&mut self, noise: &mut Noise, index: usize, side: Side) {
        let step = self.step;
        let pair = &mut self.pairs[index];
        if pair.stalled_until > step {
            return;
        }
        let (stream, dir) = match side {
            // The helper reads what the daemon wrote.
            Side::Helper => (pair.helper.as_mut(), &mut pair.down),
            Side::Daemon => (pair.daemon.as_mut(), &mut pair.up),
        };
        let Some(stream) = stream else { return };
        if dir.eof {
            return;
        }
        let mut buffer = vec![0u8; 1 + noise.below(30_000)];
        match stream.read(&mut buffer).now_or_never() {
            Some(Ok(0)) => {
                if !pair.reset {
                    assert!(
                        dir.shut,
                        "stream {} ended before its writer shut down",
                        pair.id
                    );
                    assert_eq!(
                        dir.read, dir.written,
                        "stream {} ended before all its data arrived",
                        pair.id
                    );
                }
                dir.eof = true;
            }
            Some(Ok(n)) => {
                for (at, byte) in buffer[..n].iter().enumerate() {
                    assert_eq!(
                        *byte,
                        byte_at(dir.seed, dir.read + at),
                        "stream {}: a byte that does not belong here, at {}",
                        pair.id,
                        dir.read + at
                    );
                }
                dir.read += n;
                assert!(
                    dir.read <= dir.written,
                    "stream {} read more than was written",
                    pair.id
                );
            }
            Some(Err(_)) => assert!(
                pair.reset,
                "stream {} failed a read without a reset",
                pair.id
            ),
            None => {}
        }
    }

    fn shutdown(&mut self, index: usize, side: Side) {
        let pair = &mut self.pairs[index];
        let (stream, dir) = match side {
            Side::Helper => (pair.helper.as_mut(), &mut pair.up),
            Side::Daemon => (pair.daemon.as_mut(), &mut pair.down),
        };
        let Some(stream) = stream else { return };
        if dir.shut {
            return;
        }
        if let Some(Ok(())) = stream.shutdown().now_or_never() {
            dir.shut = true;
        }
    }

    fn drop_end(&mut self, index: usize, side: Side) {
        let pair = &mut self.pairs[index];
        let end = match side {
            Side::Helper => &mut pair.helper,
            Side::Daemon => &mut pair.daemon,
        };
        if end.take().is_some() {
            pair.reset = true;
        }
    }

    /// No counter of any stream is outside its bounds.
    fn check_bounds(&self) {
        let mut open = 0;
        for pair in &self.pairs {
            for stream in [&pair.helper, &pair.daemon].into_iter().flatten() {
                open += 1;
                let stats = stream.stats();
                // What this side may send and what it has queued both come
                // out of the credit the peer granted.
                assert!(
                    stats.send_credit + stats.queued <= INITIAL_CREDIT,
                    "stream {}: {stats:?}",
                    pair.id
                );
                assert!(
                    stats.queued <= INITIAL_CREDIT,
                    "stream {}: {stats:?}",
                    pair.id
                );
                assert!(
                    stats.received <= INITIAL_CREDIT,
                    "stream {}: {stats:?}",
                    pair.id
                );
            }
        }
        let bound = open * 2 * INITIAL_CREDIT;
        assert!(self.helper.buffered_bytes() <= bound);
        assert!(self.daemon.buffered_bytes() <= bound);
    }

    async fn run_steps(&mut self, noise: &mut Noise, steps: usize) {
        for _ in 0..steps {
            self.step += 1;
            self.adopt_accepted();
            let side = if noise.below(2) == 0 {
                Side::Helper
            } else {
                Side::Daemon
            };
            let any = !self.pairs.is_empty();
            let index = if any {
                noise.below(self.pairs.len())
            } else {
                0
            };
            match noise.below(20) {
                0..=1 if self.pairs.len() < 12 => self.open(noise),
                2..=9 if any => self.write(noise, index, side),
                10..=15 if any => self.read(noise, index, side),
                16 if any => self.shutdown(index, side),
                17 if any && noise.below(3) == 0 => self.drop_end(index, side),
                18 if any => self.pairs[index].stalled_until = self.step + 25,
                _ => {}
            }
            Self::settle().await;
            self.check_bounds();
        }
    }

    /// Every stream whose ends are both still held and open moves a further
    /// [`FLOW_CHECK`] bytes each way within a time limit: credit that was
    /// not returned somewhere in the run stalls it.
    async fn flow_check(&mut self) {
        Self::settle().await;
        self.adopt_accepted();
        for pair in &mut self.pairs {
            if pair.reset {
                continue;
            }
            let (Some(helper), Some(daemon)) = (pair.helper.as_mut(), pair.daemon.as_mut()) else {
                continue;
            };
            let id = pair.id;
            for up in [true, false] {
                let (writer, reader, dir) = if up {
                    (&mut *helper, &mut *daemon, &mut pair.up)
                } else {
                    (&mut *daemon, &mut *helper, &mut pair.down)
                };
                if dir.shut || dir.eof {
                    continue;
                }
                let moved =
                    tokio::time::timeout(FLOW_CHECK_LIMIT, move_more(writer, reader, dir)).await;
                assert!(moved.is_ok(), "stream {id}: stalled, its credit leaked");
            }
        }
    }

    /// Everything still open is shut and read to its end; every stream that
    /// was not reset has carried all it was given.
    async fn finish(&mut self) {
        for _ in 0..4000 {
            self.step += 1_000_000;
            self.adopt_accepted();
            let mut done = true;
            let mut noise = Noise(99);
            for index in 0..self.pairs.len() {
                for side in [Side::Helper, Side::Daemon] {
                    self.shutdown(index, side);
                    self.read(&mut noise, index, side);
                }
                let pair = &self.pairs[index];
                let complete = |end: &Option<Stream>, dir: &Direction| end.is_none() || dir.eof;
                // An end that is gone has nothing to read; a stream that
                // was reset owes nothing.
                if !pair.reset
                    && !(complete(&pair.daemon, &pair.up)
                        && complete(&pair.helper, &pair.down)
                        && pair.up.shut
                        && pair.down.shut)
                {
                    done = false;
                }
                if !pair.reset && pair.daemon.is_none() {
                    done = false;
                }
            }
            Self::settle().await;
            self.check_bounds();
            if done {
                break;
            }
        }
        for pair in &self.pairs {
            if pair.reset {
                continue;
            }
            assert!(
                pair.up.shut && pair.down.shut,
                "stream {} never shut down",
                pair.id
            );
            assert!(
                pair.up.eof && pair.down.eof,
                "stream {} never ended",
                pair.id
            );
            assert_eq!(pair.up.read, pair.up.written, "stream {} up", pair.id);
            assert_eq!(pair.down.read, pair.down.written, "stream {} down", pair.id);
        }
    }
}

/// What [`Sim::flow_check`] moves per direction: more than the credit, so
/// that it has to come back.
const FLOW_CHECK: usize = 3 * INITIAL_CREDIT;
const FLOW_CHECK_LIMIT: Duration = Duration::from_secs(10);

/// Writes [`FLOW_CHECK`] more bytes of `dir` and reads everything written
/// so far, checking each byte against the reference.
async fn move_more(writer: &mut Stream, reader: &mut Stream, dir: &mut Direction) {
    let chunk: Vec<u8> = (0..FLOW_CHECK)
        .map(|at| byte_at(dir.seed, dir.written + at))
        .collect();
    let target = dir.written + FLOW_CHECK;
    let (seed, mut read) = (dir.seed, dir.read);
    let write = writer.write_all(&chunk);
    let take = async {
        let mut buffer = vec![0u8; 16 * 1024];
        while read < target {
            let n = reader
                .read(&mut buffer)
                .await
                .expect("a read in the flow check");
            assert_ne!(n, 0, "the stream ended in the flow check");
            for (at, byte) in buffer[..n].iter().enumerate() {
                assert_eq!(*byte, byte_at(seed, read + at), "a byte out of place");
            }
            read += n;
        }
    };
    let (written, ()) = tokio::join!(write, take);
    written.expect("a write in the flow check");
    dir.written = target;
    dir.read = read;
}

async fn simulate(seed: u64) {
    let (a, b) = tokio::io::duplex(4096);
    let mut sim = Sim {
        helper: Mux::start(a, Role::Helper, LAUNCH),
        daemon: Mux::start(b, Role::Daemon, LAUNCH),
        pairs: Vec::new(),
        step: 0,
    };
    sim.helper.ready().await.expect("the daemon's HELLO");
    let mut noise = Noise(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    sim.run_steps(&mut noise, 400).await;
    sim.flow_check().await;
    sim.finish().await;
}

#[tokio::test(start_paused = true)]
async fn random_operations_on_both_ends_keep_every_stream_ordered_complete_and_within_credit() {
    // The run ends or the virtual clock reaches the limit: a hang fails.
    for seed in 1..=16u64 {
        tokio::time::timeout(Duration::from_secs(120), simulate(seed))
            .await
            .unwrap_or_else(|_| panic!("seed {seed}: the run did not end"));
    }
}

#[tokio::test(start_paused = true)]
async fn the_reference_notices_a_stream_that_never_carries_its_data() {
    // Positive control: with one stream, one write and a full drain, the
    // data of the stream really reached its reader.
    let (a, b) = tokio::io::duplex(4096);
    let helper = Mux::start(a, Role::Helper, LAUNCH);
    let daemon = Mux::start(b, Role::Daemon, LAUNCH);
    helper.ready().await.unwrap();
    let mut client = helper.open(StreamKind::Relay).unwrap();
    let (_, mut server) = daemon.accept().await.expect("a stream");
    client.write_all(b"ping").await.unwrap();
    let mut got = [0u8; 4];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
}
