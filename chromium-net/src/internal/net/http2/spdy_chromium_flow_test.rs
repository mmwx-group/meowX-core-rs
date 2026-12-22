// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/spdy_chromium_flow_test.go.

use sha2::{Digest, Sha256};

use super::spdy_session_test::*;
use super::spdy_write_queue_test::*;
use super::*;
use crate::internal::net::base::{IOBuffer, OK};
use crate::internal::net::spdy::{BufferedFramerVisitor, Priority};
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::quiche::http2::decoder::SettingsParameter;

/// F drives the pinned SpdySession, SpdyStream and SpdyWriteQueue in
/// internal/quiche/http2/testdata/spdy_flow.h. Record a complete snapshot
/// after every operation, including IDs left in the stall queues.
#[derive(Default)]
struct FlowBuffer(Vec<u8>);

impl FlowBuffer {
    fn u32(&mut self, v: i64) {
        self.0.extend((v as u32).to_le_bytes());
    }

    fn flag(&mut self, v: bool) {
        self.0.push(u8::from(v));
    }

    fn data(&mut self, p: &[u8]) {
        self.u32(p.len() as i64);
        self.0.extend(p);
    }

    fn state(&mut self, s: &Session) {
        self.u32(s.session_send_window_size.get());
        for st in s.active_in_order() {
            self.u32(st.send_window_size.get());
            self.flag(st.send_stalled_by_flow_control.get());
            self.flag(st.is_locally_closed());
            let pending = st.pending_send_data.borrow();
            self.u32(
                pending
                    .as_ref()
                    .map_or(-1, |p| i64::from(p.bytes_remaining())),
            );
        }
        for q in s.stream_send_unstall_queue.borrow().iter() {
            self.u32(q.size() as i64);
            for j in 0..q.size() {
                self.0.push(*q.at(j) as u8);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct FlowStep {
    op: u8,
    id: u32,
    value: usize,
    fin: bool,
}

const fn step(op: u8, id: u32, value: usize, fin: bool) -> FlowStep {
    FlowStep { op, id, value, fin }
}

const DEQUEUE: FlowStep = step(b'D', 0, 0, false);

/// Go: rand.Perm.
fn perm(prng: &mut Rand, n: usize) -> Vec<usize> {
    let mut m = vec![0; n];
    for i in 0..n {
        let j = prng.intn(i + 1);
        m[i] = m[j];
        m[j] = i;
    }
    m
}

fn run(
    prng: &mut Rand,
    out: &mut FlowBuffer,
    window: usize,
    initial: usize,
    priorities: &[Priority],
    steps: &[FlowStep],
) {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), window as i64);
    s.stream_initial_send_window_size.set(initial as i64);
    let mut sockets = Vec::new();
    for (i, &p) in priorities.iter().enumerate() {
        let id = (2 * i + 1) as u32;
        let max = i64::from(STREAM_MAX_RECV_WINDOW_SIZE);
        sockets.push(new_active_stream(&s, id, p, initial as i64, max, StreamState::Open).1);
    }
    for step in steps {
        match step.op {
            b'W' => {
                let mut buf = vec![0; step.value];
                prng.read(&mut buf);
                let status = if step.fin {
                    SpdySendStatus::NoMoreDataToSend
                } else {
                    SpdySendStatus::MoreDataToSend
                };
                let st = s.active_stream(step.id).unwrap();
                st.send_data(IOBuffer::from_vec(buf), status);
            }
            b'I' => (&**s).on_window_update(step.id, step.value as i32),
            b'S' => s.handle_setting(SettingsParameter::INITIAL_WINDOW_SIZE, step.value as u32),
            b'C' => s.close_active_stream(step.id, OK),
            _ => match s.write_queue.dequeue() {
                None => out.data(b""),
                Some(w) => {
                    let (frame_type, stream) = (w.frame_type, w.stream.clone().unwrap());
                    let buffer = produce(w);
                    let frame = buffer.get_remaining();
                    frame.with(|frame| out.data(frame));
                    buffer.consume(frame.len());
                    stream.on_frame_write_complete(frame_type, frame.len());
                }
            },
        }
        out.state(&s);
    }
    for st in s.active_in_order() {
        assert!(
            st.pending_send_data.borrow().is_none(),
            "stream {} not drained",
            st.stream_id.get()
        );
    }
    drop(sockets);
}

/// The digest is that of the output which naiveproxy-go compared byte for
/// byte with the pinned C++ implementation. The input is not recorded here:
/// it only feeds that reference program (QUICHE_SPDY_REFERENCE).
#[test]
fn test_chromium_spdy_send_flow() {
    let mut out = FlowBuffer::default();
    let mut prng = Rand::new(36725);

    // A direct update can resume the first stream while its old ID is
    // still in the session queue. That ID is visible if the stream stalls
    // again before the next connection-level update.
    run(
        &mut prng,
        &mut out,
        1,
        0,
        &[Priority::Low, Priority::Low],
        &[
            step(b'W', 1, 2, false),
            step(b'W', 3, 1, false),
            step(b'I', 1, 1, false),
            DEQUEUE,
            step(b'I', 3, 1, false),
            step(b'I', 1, 1, false),
            step(b'I', 0, 1, false),
            DEQUEUE,
            step(b'I', 0, 1, false),
            DEQUEUE,
        ],
    );
    let sizes = [0, 1, 3, 123, 8192, 16374, 16375, 16376, 32768, 65536];
    for i in 0..100 {
        let (window, initial) = (sizes[i / 10], sizes[i % 10]);
        let n = 1 + prng.intn(6);
        let mut priority = vec![Priority::Throttled; n];
        let mut steps = Vec::new();
        for j in perm(&mut prng, n) {
            priority[j] = Priority::from_i32(prng.intn(6) as i32).unwrap();
            let size = sizes[prng.intn(sizes.len())];
            let fin = size == 0 || prng.intn(2) == 0;
            steps.push(step(b'W', (2 * j + 1) as u32, size, fin));
        }
        let mut removed = 0;
        for _ in 0..24 {
            let mut id = (2 * prng.intn(n) + 1) as u32;
            if id == removed {
                id = 0;
            }
            let size = sizes[1 + prng.intn(sizes.len() - 1)];
            match prng.intn(8) {
                0 => steps.push(step(b'S', 0, sizes[prng.intn(sizes.len())], false)),
                1 | 2 => steps.push(step(b'I', id, size, false)),
                3 => steps.push(step(b'I', 0, size, false)),
                4 => {
                    if removed == 0 {
                        steps.push(step(b'C', id, 0, false));
                        removed = id;
                    }
                }
                _ => steps.push(DEQUEUE),
            }
        }
        steps.push(step(b'S', 0, 1 << 20, false));
        steps.push(step(b'I', 0, 1 << 20, false));
        steps.extend(vec![DEQUEUE; 5 * n]);
        run(&mut prng, &mut out, window, initial, &priority, &steps);
    }
    assert_eq!(
        to_hex(&Sha256::digest(&out.0)),
        "a297ca2d566c0149179ac4c8e288dd1f45875cd785a82d9a2a6700d1b7cf8323"
    );
}
