// Rust translation of naiveproxy-go e610e492 internal/net/http/stream_reference_test.go.
//
// As in reference_test.rs, the results are compared with those of the Go
// baseline and not with the C++ program named by CHROMIUM_HTTP_STREAM_REFERENCE.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::http_headers_test::{new_test_stream_parser, InlineReadWriter};
use super::reference_test::{bit, compare, itoa};
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;

// The CONNECT parser owns the read buffer. Compare the exact request sizes
// as well as how much data it has removed from the underlying byte stream.
struct ConnectTraceSocket {
    sizes: RefCell<String>,
    first: usize,
    step: usize,
    wire: Vec<u8>,
    pos: Cell<usize>,
}

impl InlineReadWriter for ConnectTraceSocket {
    fn read(&self, b: &mut [u8]) -> i32 {
        let mut sizes = self.sizes.borrow_mut();
        let mut limit = self.step;
        if sizes.is_empty() {
            limit = self.first;
        }
        sizes.push_str(&format!("{},", b.len()));
        let wire = &self.wire[self.pos.get()..];
        let mut n = b.len().min(wire.len());
        if limit > 0 {
            n = n.min(limit);
        }
        b[..n].copy_from_slice(&wire[..n]);
        self.pos.set(self.pos.get() + n);
        n as i32
    }
}

fn connect_read_trace(input: &[u8]) -> Vec<Vec<u8>> {
    let (config, wire) = input.split_at(5);
    let socket = Rc::new(ConnectTraceSocket {
        sizes: RefCell::new(String::new()),
        first: u16::from_le_bytes([config[0], config[1]]).into(),
        step: u16::from_le_bytes([config[2], config[3]]).into(),
        wire: wire.to_vec(),
        pos: Cell::new(0),
    });
    let mut port = 80;
    if config[4] != 0 {
        port = 443;
    }
    let parser = new_test_stream_parser(&socket, port);
    let headers = parser.read_test_headers();
    let (code, status) = match &headers {
        Err(code) => (*code, &b""[..]),
        Ok(headers) => (0, headers.status_line()),
    };
    let sizes = socket.sizes.borrow().clone();
    vec![
        itoa(code),
        sizes.into_bytes(),
        itoa(socket.wire.len() - socket.pos.get()),
        status.to_vec(),
        bit(headers.is_ok() && parser.is_more_data_buffered()),
    ]
}

#[test]
fn test_connect_read_reference() {
    let mut cases = Vec::new();
    let mut add = |first: usize, step: usize, secure_port: usize, wire: &str| {
        let mut case = Vec::new();
        case.extend_from_slice(&(first as u16).to_le_bytes());
        case.extend_from_slice(&(step as u16).to_le_bytes());
        case.push(secure_port as u8);
        case.extend_from_slice(wire.as_bytes());
        cases.push(case);
    };
    for headers in [
        "",
        "HTTP/1.",
        "HTTP/1.1 200 OK\r\n",
        "HTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
        "HTTP/1.0 407 Proxy Authentication Required\nProxy-Authenticate: Basic\n\n",
    ] {
        for i in 0..=headers.len() + 1 {
            add(i, 0, 1, &[headers, "abc"].concat());
            add(i, 3, 0, headers);
        }
    }
    for length in [4095, 4096, 4097, 8192, 8194, 262143, 262144, 262145] {
        const PREFIX: &str = "HTTP/1.1 200 OK\r\nX: ";
        let headers = [PREFIX, &"x".repeat(length - PREFIX.len() - 4), "\r\n\r\n"].concat();
        for step in [0, 1371, 4096] {
            add(5, step, 1, &[headers.as_str(), "extra"].concat());
        }
    }
    let rng = &mut Rand::new(154);
    fn pick<'a>(rng: &mut Rand, v: &[&'a str]) -> &'a str {
        v[rng.intn(v.len())]
    }
    for _ in 0..3000 {
        let line = pick(
            rng,
            &[
                "HTTP/1.1 200 OK",
                "abcdHTTP/1.1 200",
                "xxxxxHTTP/1.1 200",
                "ICY 200 OK",
                "01234567",
                "HTTP/0.9",
                "HTTP/1.1 204",
                "HtTp/1.0 407",
                "HTTP/2.0 200",
            ],
        );
        let nl = pick(rng, &["\n", "\r\n"]);
        let mut wire = [line, nl].concat();
        for _ in 0..rng.intn(5) {
            let key = pick(
                rng,
                &[
                    "Content-Length",
                    "Location",
                    "x",
                    "Content-Disposition",
                    "Transfer-Encoding",
                ],
            );
            let value = pick(
                rng,
                &["chunked", "42", "0", "x", "\x00", "a,a", "a, b", "-1", ""],
            );
            wire += &[key, ": ", value, nl].concat();
        }
        wire += pick(
            rng,
            &[
                "",
                "\n",
                "\r\n",
                "\r\n\x00data",
                "\r\nHTTP/1.1 200 OK\r\n\r\n",
            ],
        );
        let (first, step, secure_port) = (rng.intn(35), rng.intn(19), rng.intn(2));
        add(first, step, secure_port, &wire);
    }
    compare(
        &cases,
        connect_read_trace,
        (
            3448,
            "15159e48fe190ace2e972aadecf6fbe7c20287820e17785fc653dc33e4080615",
        ),
        (
            17240,
            "6b511762896f302cc6c5abcd72bbd0332ac1f8cb0fe487f7b24d7f5bece424cc",
        ),
    );
}
