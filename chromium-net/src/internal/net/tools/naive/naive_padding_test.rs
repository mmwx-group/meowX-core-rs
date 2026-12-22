// Copyright 2023 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/tools/naive/naive_padding_test.go.

use std::cell::{Cell, RefCell};
use std::io::Read;
use std::net::SocketAddr;
use std::rc::Rc;

use super::*;
use crate::internal::net::base::{
    AsyncStream, CompletionOnceCallback, IOBuffer, StreamSocket, ERR_NOT_IMPLEMENTED, ERR_TIMED_OUT,
};

/// Completes every operation inline, including short writes.
#[derive(Default)]
pub(super) struct CaptureSocket {
    pub(super) reads: RefCell<Vec<u8>>,
    pub(super) data: RefCell<Vec<u8>>,
    pub(super) writes: RefCell<Vec<usize>>,
    pub(super) limit: usize,
    pub(super) closed: Cell<bool>,
    pub(super) err: Cell<i32>,
}

impl AsyncStream for CaptureSocket {
    fn read_async(&self, buf: IOBuffer, _: CompletionOnceCallback) -> i32 {
        let mut reads = self.reads.borrow_mut();
        let n = buf.copy_from(&reads);
        reads.drain(..n);
        n as i32
    }
    fn write_async(&self, buf: IOBuffer, _: CompletionOnceCallback) -> i32 {
        self.writes.borrow_mut().push(buf.len());
        if self.err.get() != 0 {
            return self.err.get();
        }
        let n = if self.limit > 0 { buf.len().min(self.limit) } else { buf.len() };
        buf.with(|b| self.data.borrow_mut().extend_from_slice(&b[..n]));
        n as i32
    }
    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        ERR_NOT_IMPLEMENTED
    }
}

impl StreamSocket for CaptureSocket {
    fn close(&self) {
        self.closed.set(true);
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
}

pub(super) struct SequenceReader(pub(super) u64);

impl Read for SequenceReader {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        b[..8].copy_from_slice(&self.0.to_le_bytes());
        Ok(8)
    }
}

fn write_inline(conn: &Rc<PaddingSocket>, b: &[u8]) -> i32 {
    conn.write(IOBuffer::from_slice(b), Box::new(|_| panic!("inline write completed later")))
}

/// connection::push over an inline socket: write until everything is accepted.
fn push(conn: &Rc<PaddingSocket>, mut b: &[u8]) -> i32 {
    let mut accepted = 0;
    while !b.is_empty() {
        let rv = write_result(b.len() as i32, write_inline(conn, b));
        if rv < 0 {
            return rv;
        }
        accepted += rv;
        b = &b[rv as usize..];
    }
    accepted
}

#[test]
fn test_padding_write_read() {
    for limit in [0, 1, 17, 255, 1000] {
        let raw = Rc::new(CaptureSocket { limit, ..Default::default() });
        let conn = PaddingSocket::new(raw.clone(), PaddingType::Variant1, SERVER_SIDE);
        *conn.entropy.borrow_mut() = Some(Box::new(SequenceReader(123)));
        let mut expected = Vec::new();
        for (i, size) in [1usize, 13, 99, 100, 200, 201, 1023, 1024, 123, 4096, 65536].into_iter().enumerate() {
            let b = vec![i as u8 + 1; size];
            expected.extend_from_slice(&b);
            let start = raw.data.borrow().len();
            assert_eq!(push(&conn, &b), size as i32);
            let framed = raw.data.borrow()[start..].to_vec();
            if i >= 8 {
                assert_eq!(framed, b, "frame {i}: raw data mismatch");
                continue;
            }
            assert_eq!(usize::from(u16::from_be_bytes([framed[0], framed[1]])), size, "frame {i}");
            assert_eq!(usize::from(framed[2]) + size + 3, framed.len(), "frame {i}");
            assert_eq!(&framed[3..3 + size], &b[..], "frame {i}");
            assert!(size >= 100 || framed.len() >= 258, "small frame {i} too short");
        }
        for stride in [1usize, 2, 3, 17, 137, 1024, 65536] {
            let source = Rc::new(CaptureSocket {
                reads: RefCell::new(raw.data.borrow().clone()),
                ..Default::default()
            });
            let peer = PaddingSocket::new(source, PaddingType::Variant1, CLIENT_SIDE);
            let mut got = Vec::new();
            let b = IOBuffer::new(stride);
            loop {
                let n = peer.read(b.clone(), Box::new(|_| panic!("inline read completed later")));
                assert!(n >= 0);
                if n == 0 {
                    break;
                }
                b.with(|b| got.extend_from_slice(&b[..n as usize]));
            }
            assert!(got == expected, "limit {limit}, stride {stride}: {} of {} bytes", got.len(), expected.len());
            assert_eq!(peer.framer.borrow().num_read_frames, 8);
        }
    }
}

// Go also reports the prefix a failed write got through. A NetError result
// has no room for it, as in the C++ socket.
#[test]
fn test_padding_partial_write() {
    let wire = Rc::new(CaptureSocket { limit: 7, ..Default::default() });
    wire.err.set(ERR_TIMED_OUT);
    let c = PaddingSocket::new(wire.clone(), PaddingType::Variant1, SERVER_SIDE);
    assert_eq!(push(&c, b"12345678"), ERR_TIMED_OUT);
    assert!(!wire.closed.get());
    assert_eq!(push(&c, b""), 0);
}

#[test]
fn test_padding_framer_state() {
    let mut f = PaddingFramer::new(1);
    let mut input = [0, 1, 0, b'x'];
    assert_eq!(f.read(&mut input), 1);
    assert_eq!((input[0], f.state, f.num_read_frames), (b'x', ReadState::Padding, 0));
    let mut data = *b"raw";
    assert_eq!(f.read(&mut data), 3);
    assert_eq!((&data, f.num_read_frames), (b"raw", 1));
    let mut b = vec![0; 65536];
    assert_eq!(f.write(&vec![0; 65536], 255, &mut b), (65536, 65278));
    assert_eq!(u16::from_be_bytes([b[0], b[1]]), 65278);
}

#[test]
fn test_fill_nonindex_header_value() {
    let mut span = [0; 32];
    fill_nonindex_header_value(0xfedcba9876543210, &mut span);
    assert_eq!(&span[..16], b"!\"#$&'()*+,;<>?@");
    assert_eq!(&span[16..], [b'X'; 16]);
}

// FuzzPaddingFrames, over generated frames in place of the fuzzer's corpus.
#[test]
fn test_padding_frames_fragmentation() {
    let mut random = SequenceReader(7);
    let mut next = || {
        let mut b = [0; 8];
        random.read_exact(&mut b).unwrap();
        u64::from_le_bytes(b) >> 32
    };
    for _ in 0..500 {
        let mut data = Vec::new();
        for _ in 0..next() % 12 {
            let (payload, padding) = (next() % 40, next() % 20);
            data.extend_from_slice(&[0, payload as u8, padding as u8]);
            data.resize(data.len() + (payload + padding) as usize, next() as u8);
        }
        data.truncate(data.len() - (next() as usize % 5).min(data.len()));
        let stride = next() as usize % 256 + 1;
        let (mut a, mut b) = (PaddingFramer::new(FIRST_PADDINGS), PaddingFramer::new(FIRST_PADDINGS));
        let mut want = data.clone();
        let n = a.read(&mut want);
        want.truncate(n);
        let mut got = Vec::new();
        for chunk in data.chunks(stride) {
            let mut chunk = chunk.to_vec();
            let n = b.read(&mut chunk);
            got.extend_from_slice(&chunk[..n]);
        }
        assert_eq!((a, got), (b, want), "fragmentation changed padding decoding");
    }
}
