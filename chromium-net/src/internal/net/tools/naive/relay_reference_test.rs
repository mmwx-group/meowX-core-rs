// Rust translation of naiveproxy-go e610e492 internal/net/tools/naive/relay_reference_test.go.
//
// As in reference_test.rs, the output of the Go baseline takes the place of
// the C++ reference program.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;

use super::naive_connection_test::endpoint_connection;
use super::naive_padding_test::{CaptureSocket, SequenceReader};
use super::naive_proxy_test::{advance, with_origin, TestOrigin};
use super::reference_test::{join_writes, le_u64, Comparison};
use super::*;
use crate::internal::base::TimeDelta;
use crate::internal::net::base::{
    AsyncStream, CompletionOnceCallback, IOBuffer, StreamSocket, ERR_NOT_IMPLEMENTED,
};
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::testutil::settle;

fn padding_type(b: u8) -> PaddingType {
    if b == 0 {
        PaddingType::None
    } else {
        PaddingType::Variant1
    }
}

async fn project_relay(o: &Rc<TestOrigin>, input: &[u8]) -> Vec<Vec<u8>> {
    let s = &input[1..];
    let limit = usize::from(u16::from_le_bytes([s[8], s[9]]));
    let wire = Rc::new(CaptureSocket {
        limit,
        ..Default::default()
    });
    let conn = PaddingSocket::new(wire.clone(), padding_type(s[10]), SERVER_SIDE);
    conn.entropy
        .replace(Some(Box::new(SequenceReader(le_u64(s)))));
    let (tx, endpoint) = endpoint_connection(o, move |_, b| {
        conn.write(
            IOBuffer::from_slice(b),
            Box::new(|_| panic!("late completion")),
        )
    });
    tx.run(Box::new(|_, _| {}));
    let mut trace = String::new();
    let mut passed = 0;
    for (i, block) in s[11..].chunks_exact(3).enumerate() {
        let offset = 11 + 3 * i;
        let size = match u16::from_le_bytes([block[0], block[1]]) {
            0 => 65536,
            size => usize::from(size),
        };
        advance(TimeDelta::from_milliseconds(i64::from(block[2]))).await;
        let b = (0..size).map(|i| (i + offset) as u8).collect();
        let before = endpoint.accepted.get();
        // Only posting the next Pull resets the budget of Go's connection.
        let yielded = !tx.push(CLIENT_SIDE, SERVER_SIDE, IOBuffer::from_vec(b));
        assert!(
            tx.errors[SERVER_SIDE].get().is_none(),
            "unexpected short push"
        );
        assert_eq!(
            (endpoint.accepted.get() - before) as usize,
            size,
            "unexpected short push"
        );
        passed = if yielded { 0 } else { passed + size };
        trace += &format!(
            "{}/{passed}{}",
            endpoint.pushes.get(),
            if yielded { '+' } else { '-' }
        );
    }
    tx.disconnect(ERR_CLOSED);
    settle().await;
    let writes = join_writes(&wire.writes.borrow());
    vec![trace.into_bytes(), writes, wire.data.take()]
}

#[tokio::test(start_paused = true)]
async fn test_relay_reference() {
    with_origin(|o| async move {
        let mut rng = Rand::new(154);
        let mut comparison = Comparison::default();
        for i in 0..240 {
            let mut b = vec![b'B'; 12];
            rng.read(&mut b[1..9]);
            b[9..11].copy_from_slice(&[0u16, 137, 513, 1073, 4096][i % 5].to_le_bytes());
            b[11] = (i % 2) as u8;
            let mut add = |n: usize, delay: usize| {
                b.extend_from_slice(&[n as u8, (n >> 8) as u8, delay as u8])
            };
            let blocks: &[(usize, usize)] = match i / 2 % 3 {
                0 => &[(65536, 0), (65535, 20), (1, 1)],
                1 => &[(16384, 10), (16384, 10), (1, 0), (99, 21)],
                _ => &[(100, 20), (200, 0), (201, 1), (1023, 1), (1024, 2)],
            };
            for &(n, delay) in blocks {
                add(n, delay);
            }
            for _ in 0..10 {
                let n = 1 + rng.intn(2048);
                add(n, rng.intn(9));
            }
            comparison.add(&b, &project_relay(&o, &b).await);
        }
        comparison.check(
            (
                240,
                "5da6dee2589c294e8a0307f9bc471f464e480854053fa51f7e9b334ccf73f5cd",
            ),
            (
                720,
                "4a8a8d5643e3060e37540b0634dde9849e469d9761227ae956b547ea2f582dc7",
            ),
        );
    })
    .await;
}

struct ReadTraceWire {
    input: Vec<u8>,
    pos: Cell<usize>,
    limit: usize,
    sizes: RefCell<Vec<usize>>,
}

impl AsyncStream for ReadTraceWire {
    fn read_async(&self, buf: IOBuffer, _: CompletionOnceCallback) -> i32 {
        self.sizes.borrow_mut().push(buf.len());
        let mut rest = &self.input[self.pos.get()..];
        if self.limit > 0 {
            rest = &rest[..rest.len().min(self.limit)];
        }
        let n = buf.copy_from(rest);
        self.pos.set(self.pos.get() + n);
        n as i32
    }
    fn write_async(&self, _: IOBuffer, _: CompletionOnceCallback) -> i32 {
        ERR_NOT_IMPLEMENTED
    }
    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        ERR_NOT_IMPLEMENTED
    }
}

impl StreamSocket for ReadTraceWire {
    fn close(&self) {}
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
}

fn project_read_relay(input: &[u8]) -> Vec<Vec<u8>> {
    let data = &input[1..];
    let wire = Rc::new(ReadTraceWire {
        input: data[3..].to_vec(),
        pos: Cell::new(0),
        limit: usize::from(u16::from_le_bytes([data[0], data[1]])),
        sizes: RefCell::default(),
    });
    let conn = PaddingSocket::new(wire.clone(), padding_type(data[2]), SERVER_SIDE);
    let (mut output, mut sizes) = (Vec::new(), Vec::new());
    let b = IOBuffer::new(MAX_BUFFER_SIZE);
    loop {
        let n = conn.read(b.clone(), Box::new(|_| panic!("late completion")));
        assert!(n >= 0, "padding read stalled: {n}");
        if n == 0 {
            break;
        }
        sizes.push(n as usize);
        b.with(|b| output.extend_from_slice(&b[..n as usize]));
    }
    let wire_sizes = join_writes(&wire.sizes.borrow());
    vec![wire_sizes, join_writes(&sizes), output]
}

#[test]
fn test_relay_read_reference() {
    let mut rng = Rand::new(8037);
    let mut comparison = Comparison::default();
    for i in 0..1500 {
        let limit = [1u16, 2, 3, 5, 31, 137, 255, 1024, 16384, 65535, 0][i % 11];
        let mut b = vec![b'V'];
        b.extend_from_slice(&limit.to_le_bytes());
        b.push(u8::from(i % 10 != 0));
        for j in 0..8 {
            let mut n = rng.intn(164);
            let mut pad = rng.intn(45);
            if i % 7 == 1 {
                pad = 0;
            }
            if i % 13 == 2 {
                n = 0;
            }
            if j == 0 && i % 11 >= 8 && i < 160 {
                n = 65535 - pad;
            }
            b.extend_from_slice(&(n as u16).to_be_bytes());
            b.push(pad as u8);
            let offset = b.len();
            b.resize(offset + n + pad, 0);
            rng.read(&mut b[offset..]);
        }
        if i % 5 == 0 {
            b.truncate(4 + rng.intn(b.len() - 4));
        } else {
            b.extend_from_slice(b"trailing bytes after the eighth frame");
        }
        comparison.add(&b, &project_read_relay(&b));
    }
    comparison.check(
        (
            1500,
            "56defa4689ab0d53c469fec444c33dcf883f9c57b9e9b454f11ba6e82201b7f0",
        ),
        (
            4500,
            "61e4953642f74038fb951a158d63c2e2f44f261adc1345fe00b49f5b8facce47",
        ),
    );
}
