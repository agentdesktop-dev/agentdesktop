//! The frame format: encoding, decoding, every rule the codec enforces, and
//! the decoder's behaviour on arbitrary input.

use serde_json::json;

use super::wire::{self, LAUNCH};
use super::*;

/// One frame of every type, with ordinary contents.
fn every_type() -> Vec<(Frame, Vec<u8>)> {
    vec![
        (
            Frame::Hello(json!({"version": 1, "launchId": LAUNCH})),
            wire::hello_helper(),
        ),
        (Frame::Open { stream: 1, kind: 1 }, wire::open(1, 1)),
        (
            Frame::Data {
                stream: 1,
                payload: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            },
            wire::data(1, b"GET / HTTP/1.1\r\n\r\n"),
        ),
        (
            Frame::Window {
                stream: 1,
                increment: 32768,
            },
            wire::window(1, 32768),
        ),
        (Frame::Fin { stream: 1 }, wire::fin(1)),
        (
            Frame::Rst {
                stream: 3,
                reason: 5,
            },
            wire::rst(3, 5),
        ),
        (
            Frame::Report(json!({"started": {"cwd": "/home/dev"}})),
            wire::report(&json!({"started": {"cwd": "/home/dev"}})),
        ),
        (Frame::Ack(json!({"ok": true})), wire::ack_ok()),
        (
            Frame::Goaway(json!({"reason": "ended"})),
            wire::goaway("ended"),
        ),
    ]
}

fn encode(frame: &Frame) -> Vec<u8> {
    let mut out = Vec::new();
    frame.encode(&mut out).expect("a valid frame encodes");
    out
}

/// What the decoder makes of `bytes` in one piece, and of the end of input.
fn decode(bytes: &[u8]) -> Result<Vec<Frame>, ProtocolError> {
    let mut decoder = Decoder::new();
    let frames = decoder.push(bytes)?;
    decoder.finish()?;
    Ok(frames)
}

fn rule_of(bytes: &[u8]) -> Option<Rule> {
    decode(bytes).err().map(|error| error.rule)
}

#[test]
fn every_frame_type_encodes_to_the_bytes_of_the_format_table() {
    for (frame, expected) in every_type() {
        let bytes = encode(&frame);
        // A JSON payload may spell its keys in any order.
        if matches!(expected[4], 0 | 6 | 7 | 8) {
            assert_eq!(bytes[4..HEADER_LEN], expected[4..HEADER_LEN], "{frame:?}");
            let got: serde_json::Value = serde_json::from_slice(&bytes[HEADER_LEN..]).unwrap();
            let want: serde_json::Value = serde_json::from_slice(&expected[HEADER_LEN..]).unwrap();
            assert_eq!(got, want, "{frame:?}");
            let length = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
            assert_eq!(length, bytes.len() - HEADER_LEN, "{frame:?}");
        } else {
            assert_eq!(bytes, expected, "{frame:?}");
        }
    }
}

#[test]
fn every_frame_type_decodes_from_the_bytes_of_the_format_table() {
    for (frame, bytes) in every_type() {
        assert_eq!(decode(&bytes).unwrap(), vec![frame.clone()], "{frame:?}");
    }
}

#[test]
fn frames_back_to_back_decode_in_order() {
    let all = every_type();
    let bytes: Vec<u8> = all.iter().flat_map(|(_, bytes)| bytes.clone()).collect();
    let frames: Vec<Frame> = all.into_iter().map(|(frame, _)| frame).collect();
    assert_eq!(decode(&bytes).unwrap(), frames);
}

#[test]
fn integers_are_big_endian() {
    let bytes = encode(&Frame::Window {
        stream: 0x0102_0304,
        increment: 0x0A0B_0C0D,
    });
    assert_eq!(
        bytes,
        vec![0, 0, 0, 4, 3, 0, 1, 2, 3, 4, 0x0A, 0x0B, 0x0C, 0x0D]
    );
}

#[test]
fn a_data_frame_of_the_largest_size_is_accepted() {
    let frame = Frame::Data {
        stream: 5,
        payload: vec![0xAB; MAX_PAYLOAD],
    };
    let bytes = encode(&frame);
    assert_eq!(bytes.len(), HEADER_LEN + MAX_PAYLOAD);
    assert_eq!(decode(&bytes).unwrap(), vec![frame]);
}

#[test]
fn a_payload_over_the_limit_does_not_encode_and_appends_nothing() {
    let frame = Frame::Data {
        stream: 5,
        payload: vec![0; MAX_PAYLOAD + 1],
    };
    let mut out = vec![9u8];
    let error = frame.encode(&mut out).expect_err("too long");
    assert_eq!(error.rule, Rule::Length);
    assert_eq!(out, vec![9u8]);
}

#[test]
fn every_byte_value_survives_a_data_frame() {
    let payload: Vec<u8> = (0..=255u8).collect();
    let frame = Frame::Data {
        stream: 7,
        payload: payload.clone(),
    };
    assert_eq!(decode(&encode(&frame)).unwrap(), vec![frame]);
}

// --- The rules, each with its own test.

macro_rules! rejects {
    ($name:ident, $bytes:expr, $rule:expr) => {
        #[test]
        fn $name() {
            // The positive control: the same decoder takes a valid frame.
            assert_eq!(
                decode(&wire::fin(1)).unwrap(),
                vec![Frame::Fin { stream: 1 }]
            );
            assert_eq!(rule_of(&$bytes), Some($rule));
        }
    };
}

rejects!(
    a_length_over_the_limit_is_an_error,
    // The header of a DATA frame on stream 1 that claims 16385 bytes.
    [0u8, 0, 0x40, 0x01, 2, 0, 0, 0, 0, 1],
    Rule::Length
);
rejects!(
    an_unknown_type_is_an_error,
    wire::raw(9, 0, 1, &[]),
    Rule::Type
);
rejects!(
    the_highest_type_byte_is_an_error_too,
    wire::raw(255, 0, 1, &[]),
    Rule::Type
);
rejects!(
    flags_other_than_zero_are_an_error,
    wire::raw(4, 1, 1, &[]),
    Rule::Flags
);
rejects!(
    data_on_stream_zero_is_an_error,
    wire::data(0, b"x"),
    Rule::Stream
);
rejects!(
    window_on_stream_zero_is_an_error,
    wire::window(0, 1),
    Rule::Stream
);
rejects!(fin_on_stream_zero_is_an_error, wire::fin(0), Rule::Stream);
rejects!(
    open_on_stream_zero_is_an_error,
    wire::open(0, 1),
    Rule::Stream
);
rejects!(
    report_on_a_stream_other_than_zero_is_an_error,
    wire::raw(6, 0, 1, b"{}"),
    Rule::Stream
);
rejects!(
    ack_on_a_stream_other_than_zero_is_an_error,
    wire::raw(7, 0, 1, b"{}"),
    Rule::Stream
);
rejects!(
    goaway_on_a_stream_other_than_zero_is_an_error,
    wire::raw(8, 0, 1, b"{}"),
    Rule::Stream
);
rejects!(
    hello_on_a_stream_other_than_zero_is_an_error,
    wire::raw(0, 0, 1, b"{\"version\":1}"),
    Rule::Stream
);
rejects!(
    an_open_without_its_kind_byte_is_an_error,
    wire::raw(1, 0, 1, &[]),
    Rule::PayloadSize
);
rejects!(
    an_open_with_two_bytes_is_an_error,
    wire::raw(1, 0, 1, &[1, 1]),
    Rule::PayloadSize
);
rejects!(
    an_rst_without_a_reason_is_an_error,
    wire::raw(5, 0, 1, &[]),
    Rule::PayloadSize
);
rejects!(
    an_rst_with_two_bytes_is_an_error,
    wire::raw(5, 0, 1, &[1, 1]),
    Rule::PayloadSize
);
rejects!(
    a_window_of_three_bytes_is_an_error,
    wire::raw(3, 0, 1, &[0, 0, 1]),
    Rule::PayloadSize
);
rejects!(
    a_window_of_five_bytes_is_an_error,
    wire::raw(3, 0, 1, &[0, 0, 0, 0, 1]),
    Rule::PayloadSize
);
rejects!(
    a_fin_with_a_payload_is_an_error,
    wire::raw(4, 0, 1, &[0]),
    Rule::PayloadSize
);
rejects!(
    a_data_frame_without_bytes_is_an_error,
    wire::raw(2, 0, 1, &[]),
    Rule::EmptyData
);
rejects!(
    a_window_of_zero_is_an_error,
    wire::window(1, 0),
    Rule::WindowZero
);
rejects!(
    a_hello_that_is_not_json_is_an_error,
    wire::raw(0, 0, 0, b"{"),
    Rule::Json
);
rejects!(
    a_report_that_is_not_json_is_an_error,
    wire::raw(6, 0, 0, b"started"),
    Rule::Json
);
rejects!(
    an_ack_that_is_not_json_is_an_error,
    wire::raw(7, 0, 0, b"\xff\xfe"),
    Rule::Json
);
rejects!(
    a_goaway_that_is_not_json_is_an_error,
    wire::raw(8, 0, 0, b""),
    Rule::Json
);

#[test]
fn input_that_ends_inside_a_header_is_an_error_at_the_end() {
    let bytes = wire::fin(1);
    let mut decoder = Decoder::new();
    assert!(decoder.push(&bytes[..6]).unwrap().is_empty());
    assert_eq!(decoder.finish().unwrap_err().rule, Rule::Truncated);
}

#[test]
fn input_that_ends_inside_a_payload_is_an_error_at_the_end() {
    let bytes = wire::data(1, b"abcdef");
    let mut decoder = Decoder::new();
    assert!(decoder.push(&bytes[..bytes.len() - 1]).unwrap().is_empty());
    assert_eq!(decoder.finish().unwrap_err().rule, Rule::Truncated);
}

#[test]
fn input_that_ends_between_frames_is_not_an_error() {
    let mut decoder = Decoder::new();
    assert_eq!(decoder.push(&wire::fin(1)).unwrap().len(), 1);
    decoder.finish().unwrap();
}

#[test]
fn a_length_over_the_limit_is_found_from_the_header_and_nothing_is_allocated() {
    // Only the header of a frame that claims 4 GiB.
    let header = [0xFF, 0xFF, 0xFF, 0xFF, 2, 0, 0, 0, 0, 1];
    let mut decoder = Decoder::new();
    let error = decoder.push(&header).expect_err("over the limit");
    assert_eq!(error.rule, Rule::Length);
    assert!(
        decoder.capacity() <= HEADER_LEN + MAX_PAYLOAD,
        "capacity {}",
        decoder.capacity()
    );
    assert!(decoder.buffered() <= HEADER_LEN);
}

#[test]
fn after_an_error_the_decoder_answers_with_the_same_error() {
    let mut decoder = Decoder::new();
    let first = decoder.push(&wire::raw(9, 0, 1, &[])).unwrap_err();
    let second = decoder.push(&wire::fin(1)).unwrap_err();
    assert_eq!(first, second);
}

// --- Robustness (arbitrary input).

/// A small deterministic generator: the tests need repeatable noise, not
/// quality.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        (0..count).map(|_| self.next() as u8).collect()
    }
}

/// A random frame that passes the codec's own rules.
fn valid_frame(noise: &mut Noise) -> Frame {
    let stream = 1 + noise.below(1000) as u32;
    match noise.below(9) {
        0 => Frame::Hello(json!({"version": 1, "n": noise.below(100)})),
        1 => Frame::Open {
            stream,
            kind: 1 + noise.below(3) as u8,
        },
        2 => {
            let length = 1 + noise.below(MAX_PAYLOAD);
            Frame::Data {
                stream,
                payload: noise.bytes(length),
            }
        }
        3 => Frame::Window {
            stream,
            increment: 1 + noise.below(200_000) as u32,
        },
        4 => Frame::Fin { stream },
        5 => Frame::Rst {
            stream,
            reason: 1 + noise.below(5) as u8,
        },
        6 => Frame::Report(json!({"ended": {"exitCode": noise.below(256)}})),
        7 => Frame::Ack(json!({"ok": true})),
        _ => Frame::Goaway(json!({"reason": "ended"})),
    }
}

/// The frames, or the rule that stopped the input, when it is fed in pieces
/// of the sizes `sizes` (cycled). Also checks the bound on what is held.
fn decode_in_pieces(bytes: &[u8], sizes: &[usize]) -> (Vec<Frame>, Option<Rule>) {
    let mut decoder = Decoder::new();
    let mut frames = Vec::new();
    let mut at = 0;
    let mut turn = 0;
    while at < bytes.len() {
        let size = sizes[turn % sizes.len()].max(1);
        turn += 1;
        let end = (at + size).min(bytes.len());
        match decoder.push(&bytes[at..end]) {
            Ok(more) => frames.extend(more),
            Err(error) => return (frames, Some(error.rule)),
        }
        assert!(
            decoder.buffered() <= HEADER_LEN + MAX_PAYLOAD,
            "holds {} bytes",
            decoder.buffered()
        );
        assert!(
            decoder.capacity() <= 2 * (HEADER_LEN + MAX_PAYLOAD),
            "allocated {} bytes",
            decoder.capacity()
        );
        at = end;
    }
    match decoder.finish() {
        Ok(()) => (frames, None),
        Err(error) => (frames, Some(error.rule)),
    }
}

#[test]
fn frames_encoded_and_cut_at_every_offset_decode_to_the_same_frames() {
    let mut noise = Noise(0x9E37_79B9_7F4A_7C15);
    // Small frames, so that every offset can be tried.
    let mut frames = Vec::new();
    let mut bytes = Vec::new();
    for _ in 0..12 {
        let frame = match valid_frame(&mut noise) {
            Frame::Data { stream, payload } => Frame::Data {
                stream,
                payload: payload[..payload.len().min(40)].to_vec(),
            },
            other => other,
        };
        bytes.extend(encode(&frame));
        frames.push(frame);
    }
    for cut in 0..=bytes.len() {
        let mut decoder = Decoder::new();
        let mut got = decoder.push(&bytes[..cut]).unwrap();
        got.extend(decoder.push(&bytes[cut..]).unwrap());
        decoder.finish().unwrap();
        assert_eq!(got, frames, "cut at {cut}");
    }
}

#[test]
fn random_valid_frames_round_trip_whatever_the_read_sizes() {
    for seed in 1..=20u64 {
        let mut noise = Noise(seed.wrapping_mul(0x1234_5678_9ABC_DEF1));
        let frames: Vec<Frame> = (0..30).map(|_| valid_frame(&mut noise)).collect();
        let bytes: Vec<u8> = frames.iter().flat_map(encode).collect();
        let sizes: Vec<usize> = (0..7)
            .map(|_| match noise.below(3) {
                0 => 1,
                1 => 1 + noise.below(64),
                _ => 1 + noise.below(65536),
            })
            .collect();
        let (got, rule) = decode_in_pieces(&bytes, &sizes);
        assert_eq!(rule, None, "seed {seed}");
        assert_eq!(got, frames, "seed {seed}, sizes {sizes:?}");
    }
}

#[test]
fn arbitrary_bytes_in_arbitrary_pieces_never_panic_and_hold_a_bounded_amount() {
    for seed in 1..=300u64 {
        let mut noise = Noise(seed.wrapping_mul(0x0123_4567_89AB_CDEF) | 1);
        let bytes = match seed % 3 {
            // Noise.
            0 => {
                let length = noise.below(70_000);
                noise.bytes(length)
            }
            // Valid frames with some bytes flipped.
            1 => {
                let mut bytes: Vec<u8> = (0..20)
                    .flat_map(|_| encode(&valid_frame(&mut noise)))
                    .collect();
                for _ in 0..1 + noise.below(5) {
                    let at = noise.below(bytes.len());
                    bytes[at] ^= 1 << noise.below(8);
                }
                bytes
            }
            // A valid stream cut short.
            _ => {
                let bytes: Vec<u8> = (0..20)
                    .flat_map(|_| encode(&valid_frame(&mut noise)))
                    .collect();
                let keep = noise.below(bytes.len());
                bytes[..keep].to_vec()
            }
        };
        let sizes = [1, 1 + noise.below(10), 1 + noise.below(65536)];
        let (frames, rule) = decode_in_pieces(&bytes, &sizes);
        // Whatever the pieces, the outcome is the one of the whole input.
        let (whole_frames, whole_rule) = decode_in_pieces(&bytes, &[bytes.len().max(1)]);
        assert_eq!(rule, whole_rule, "seed {seed}");
        if rule.is_none() {
            assert_eq!(frames, whole_frames, "seed {seed}");
        }
    }
}

#[test]
fn a_stream_of_noise_that_is_rejected_is_rejected_for_a_rule_of_the_codec() {
    // Positive control for the property tests: random bytes do get refused,
    // so those tests are not passing on a decoder that accepts anything.
    let mut noise = Noise(7);
    let refused = (0..50)
        .filter(|_| {
            let bytes = noise.bytes(64);
            rule_of(&bytes).is_some()
        })
        .count();
    assert!(refused > 40, "{refused} of 50");
}
