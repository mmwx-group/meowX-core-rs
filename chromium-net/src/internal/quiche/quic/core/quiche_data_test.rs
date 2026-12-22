// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of internal/quiche/quic/core/quiche_data_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::io::{self, Read};
use std::rc::Rc;

use sha2::{Digest, Sha256};

use super::quic_varint_test::{read_var_int, write_var_int};
use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;

/// Collects one output line per operation and checks the SHA-256 of all of
/// them. `input` documents the operation; the optional comparison with a C++
/// executable of the Go helper is not run here.
#[derive(Default)]
pub(super) struct ReferenceCases {
    pub(super) r#in: Vec<String>,
    pub(super) got: String,
}

impl ReferenceCases {
    /// `expected` is what fmt.Sprintln prints, without the newline.
    pub(super) fn check(&mut self, input: impl Into<String>, expected: impl AsRef<str>) {
        self.r#in.push(input.into());
        self.got.push_str(expected.as_ref());
        self.got.push('\n');
    }
    #[track_caller]
    pub(super) fn run(&self, expected_digest: &str) {
        let digest = hex_encode(&Sha256::digest(self.got.as_bytes()));
        assert_eq!(digest, expected_digest, "{} cases, result digest", self.r#in.len());
    }
}

pub(super) fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
pub(super) fn bit(v: bool) -> i32 {
    v as i32
}
pub(super) fn hex_str(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".to_string();
    }
    hex_encode(b)
}
pub(super) fn unhex(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    assert!(s.len() % 2 == 0);
    s.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
}

/// bytes.Reader: the remaining length stays visible to the test.
#[derive(Clone, Default)]
pub(super) struct SharedReader(pub(super) Rc<RefCell<Vec<u8>>>);

impl SharedReader {
    pub(super) fn new(data: &[u8]) -> SharedReader {
        SharedReader(Rc::new(RefCell::new(data.to_vec())))
    }
    pub(super) fn len(&self) -> usize {
        self.0.borrow().len()
    }
}

impl Read for SharedReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let mut data = self.0.borrow_mut();
        let n = dst.len().min(data.len());
        dst[..n].copy_from_slice(&data[..n]);
        data.drain(..n);
        Ok(n)
    }
}

/// quicheRandom{state: state} in Go: there is no secure source.
pub(super) fn seeded_random(state: [u64; 4]) -> Rc<QuicheRandom> {
    Rc::new(QuicheRandom { secure: RefCell::new(Box::new(std::io::empty())), state: Cell::new(state) })
}

/// &quicheRandom{secure: src} in Go: the insecure state stays zero.
pub(super) fn quiche_random_with(src: impl Read + 'static) -> Rc<QuicheRandom> {
    Rc::new(QuicheRandom { secure: RefCell::new(Box::new(src)), state: Cell::new([0; 4]) })
}

#[test]
fn test_write_random_bytes_reserves_then_commits() {
    let src = SharedReader::new(b"abc");
    let rand = quiche_random_with(src.clone());
    let mut buffer = [0u8; 4];
    let mut w = QuicDataWriter::new(&mut buffer);
    assert!(
        !w.write_random_bytes(&rand, 5) && src.len() == 3 && w.length() == 0,
        "consumed entropy before checking available space"
    );
    assert!(w.write_random_bytes(&rand, 2) && w.data() == b"ab", "unexpected random bytes");
    assert!(!w.write_random_bytes(&rand, 2) && w.length() == 2, "committed a short read");
}

#[test]
fn test_data_reader_writer() {
    let mut rc = ReferenceCases::default();
    let mut values: Vec<u64> = vec![
        0,
        1,
        2,
        62,
        63,
        64,
        65,
        (1 << 14) - 1,
        1 << 14,
        (1 << 14) + 1,
        (1 << 30) - 1,
        1 << 30,
        (1 << 30) + 1,
        (1 << 62) - 1,
    ];
    let mut rand = Rand::new(42);
    for _ in 0..80 {
        let v = rand.uint64();
        values.push(v >> (rand.intn(61) + 2));
    }
    for v in values {
        for force in [0usize, 1, 2, 4, 8] {
            for cap in 0..=8usize {
                let mut scratch = [0u8; 8];
                let mut w = QuicDataWriter::new(&mut scratch[..cap]);
                let ok = if force != 0 { w.write_var_int62_with_forced_length(v, force) } else { w.write_var_int62(v) };
                let written = w.data().to_vec();
                rc.check(format!("V {v} {cap} {force}"), format!("{} {} {}", bit(ok), w.length(), hex_encode(&written)));
                if !ok || cap < 8 {
                    continue;
                }
                if force == 0 {
                    assert_eq!(write_var_int(Vec::new(), v).unwrap(), written);
                }
                for n in 0..=written.len() {
                    let input = &written[..n];
                    let mut r = QuicDataReader::new(input);
                    let mut u = 42u64;
                    let size = r.peek_var_int62_length();
                    let read_ok = r.read_var_int62(&mut u);
                    rc.check(
                        format!("R {}", hex_str(input)),
                        format!("{} {} {} {}", bit(read_ok), u, size, r.bytes_remaining()),
                    );
                    let got = read_var_int(&mut &input[..]);
                    let want = if n == 0 {
                        Err(QuicError::Eof)
                    } else if n < written.len() {
                        Err(QuicError::UnexpectedEof)
                    } else {
                        Ok(v)
                    };
                    assert_eq!(got, want, "stream decode {}", hex_str(input));
                }
            }
        }
    }
    for v in [1 << 62, u64::MAX] {
        assert!(write_var_int(vec![1, 2], v).is_none(), "overflowing varint accepted");
    }
    rc.run("ce2d43cde79c82aa9180a6695554a2e80c4f53b532b2f4c7bf17e6c7325e8157");
}

#[test]
fn test_cursor() {
    for b in 0..=u16::MAX {
        let mut buf = [0u8; 2];
        QuicDataWriter::new(&mut buf).write_uint16(b);
        let mut v = 0u64;
        assert!(QuicDataReader::new(&buf).read_u_float16(&mut v), "ufloat");
        let mut back = [0u8; 2];
        assert!(QuicDataWriter::new(&mut back).write_u_float16(v) && back == buf, "round trip ufloat {buf:?} -> {v}");
    }
    let mut data = vec![0u8; 33];
    let mut w = QuicDataWriter::new(&mut data);
    assert!(
        w.write_connection_id(&ConnectionID::default())
            && w.write_length_prefixed_connection_id(&ConnectionID::new(b"\x00x\x00"))
            && w.write_bytes_to_uint64(3, 0x11223344)
            && w.write_tag(0x64636261)
            && w.write_string_piece16(b"ok"),
        "write"
    );
    w.write_padding();
    assert!(
        !w.seek(1) && !w.write_padding_bytes(1) && !w.write_uint8(1) && !w.write_string_piece16(&vec![0u8; 65536]),
        "past end"
    );
    let mut r = QuicDataReader::new(&data);
    let mut id = ConnectionID::default();
    let mut num = 0u32;
    let mut b: &[u8] = &[];
    assert!(r.read_length_prefixed_connection_id(&mut id) && id.to_string() == "007800");
    assert!(r.read_uint24(&mut num) && num == 0x223344);
    assert!(r.read_tag(&mut num) && num == 0x64636261);
    assert!(r.read_string_piece16(&mut b) && b == b"ok");
    assert!(r.truncate_remaining(1) && !r.read_connection_id(&mut id, 2) && r.bytes_remaining() == 1);
    assert!(!r.read_uint32(&mut num) && r.is_done_reading(), "cursor");
}

/// time.Unix(sec, 0) on the clock used by the QUIC core.
pub(super) fn unix(sec: i64) -> TimeTicks {
    TimeTicks::from_microseconds(sec * 1_000_000)
}
/// time.UnixMicro
pub(super) fn unix_micro(us: i64) -> TimeTicks {
    TimeTicks::from_microseconds(us)
}
pub(super) const fn ms(n: i64) -> TimeDelta {
    TimeDelta::from_milliseconds(n)
}
pub(super) const fn sec(n: i64) -> TimeDelta {
    TimeDelta::from_seconds(n)
}

/// *rand.Rand shared by a test and the io.Reader of a QuicheRandom.
#[derive(Clone)]
pub(super) struct SharedRand(pub(super) Rc<RefCell<Rand>>);

impl SharedRand {
    pub(super) fn new(seed: i64) -> SharedRand {
        SharedRand(Rc::new(RefCell::new(Rand::new(seed))))
    }
    pub(super) fn intn(&self, n: usize) -> usize {
        self.0.borrow_mut().intn(n)
    }
    pub(super) fn perm(&self, n: usize) -> Vec<usize> {
        let mut m = vec![0; n];
        for i in 0..n {
            let j = self.intn(i + 1);
            m[i] = m[j];
            m[j] = i;
        }
        m
    }
    /// rand.Shuffle, whose private int31n differs from Int31n.
    pub(super) fn shuffle<T>(&self, values: &mut [T]) {
        let mut rand = self.0.borrow_mut();
        for i in (1..values.len()).rev() {
            let n = i as u32 + 1;
            let mut prod = rand.uint32() as u64 * n as u64;
            if (prod as u32) < n {
                let thresh = n.wrapping_neg() % n;
                while (prod as u32) < thresh {
                    prod = rand.uint32() as u64 * n as u64;
                }
            }
            values.swap(i, (prod >> 32) as usize);
        }
    }
}

impl Read for SharedRand {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.0.borrow_mut().read(dst);
        Ok(dst.len())
    }
}

/// newQuicheRandom(rng)
pub(super) fn new_quiche_random(rng: &SharedRand) -> Rc<QuicheRandom> {
    QuicheRandom::new(Some(Box::new(rng.clone()))).unwrap()
}
