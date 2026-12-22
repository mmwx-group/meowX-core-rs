// Rust translation of naiveproxy-go internal/net/ssl/socket_reference_test.go (e610e492).
//
// Go compares this trace with a program built from Chromium's
// SocketBIOAdapter and SSLClientSocketImpl, which is not available here.
// testdata/socket_trace.txt is the trace of the Go baseline instead, with the
// same rustls server as here.

use std::cell::Cell;
use std::fmt::Write;
use std::rc::Rc;

use super::reference_test::*;
use super::ssl_client_socket_impl_native_test::*;
use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::ssl as bssl;
use crate::internal::net::base::*;
use crate::internal::testutil::{on_sequence, result_cell};

struct Trace<'a> {
    runner: Rc<SingleThreadTaskRunner>,
    keys: &'a ServerCertificate,
    out: String,
}

fn state(c: &SslClientSocketImpl) -> (u8, u8) {
    (c.is_connected() as u8, c.is_connected_and_idle() as u8)
}

fn check_first(data: &[u8]) {
    check_metadata(&data[..10], bssl::TLS13, 0x1301, bssl::GROUP_X25519, false);
}

#[tokio::test]
async fn test_chromium_socket_reference() {
    let keys = generate_certificate(false);
    on_sequence(|runner| async move {
        let mut trace = Trace { runner, keys: &keys, out: String::new() };
        const RECORD_SIZE: usize = 5 + 4 + 1 + 16;
        let coalesce = launch_server(&keys, &ServerSetup::tls13("http/1.1", "coalesce+no-tickets"));
        for pending in [false, true] {
            for cut in 0..=RECORD_SIZE {
                trace.read(&coalesce, pending, cut).await;
            }
        }
        for n in [1, 16383, 16384, 16385, 17363, 17364, 17365, 32768, 65535, 131071] {
            trace.write(&coalesce, n).await;
        }
        for limit in [1, 10, 11, 14, 64] {
            for cut in 0..=24 {
                trace.eof(&coalesce, limit, cut).await;
            }
        }
        let server = launch_server(&keys, &ServerSetup::tls13("http/1.1", "coalesce+no-tickets+alert-source"));
        for alert in [0, 10, 20, 22, 30, 40, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 70, 71, 80, 112, 116, 120] {
            trace.alert(&server, alert).await;
        }
        for setup in [ServerSetup::tls13("h2", "update"), ServerSetup::tls12("h2", "")] {
            let server = launch_server(&keys, &setup);
            for pending in [false, true] {
                trace.progress(&server, setup.version, pending).await;
            }
        }
        let want = include_str!("testdata/socket_trace.txt");
        for (i, (want, got)) in want.lines().zip(trace.out.lines()).enumerate() {
            assert_eq!(got, want, "trace line {}", i + 1);
        }
        assert_eq!(trace.out.lines().count(), want.lines().count(), "trace lines");
    })
    .await;
}

impl Trace<'_> {
    async fn connect(&self, server: &TestServer) -> (Raw, Rc<SslClientSocketImpl>) {
        connect_ready(&test_client_context(&self.runner, &self.keys.cert), server).await
    }

    async fn alert(&mut self, server: &TestServer, alert: u8) {
        server.alert.set(alert);
        let (raw, c) = self.connect(server).await;
        let (first, mut second) = (raw.read_tls_record().await, raw.read_tls_record().await);
        if alert == 0 {
            *second.last_mut().unwrap() ^= 1;
        }
        raw.finish(&[first, second].concat());
        let buf = IOBuffer::new(64);
        let sync_read = || c.read_async(buf.clone(), Box::new(|_| panic!("read did not complete")));
        assert_eq!(sync_read(), 10, "first read before alert {alert}");
        check_first(&buf.to_vec());
        let deferred = c.pending_read_error.get().unwrap();
        let next = sync_read();
        c.post_handshake_peek();
        let repeated = sync_read();
        writeln!(self.out, "A {alert} {deferred} {next} {repeated}").unwrap();
        if alert == 0 {
            // A locally generated fatal alert shuts down the TLS writer. Its
            // protocol error must reach DoPayloadWrite even on a later call.
            assert_eq!(write(&c, &[1]).await, ERR_SSL_PROTOCOL_ERROR, "write after local alert");
        }
        c.close();
    }

    async fn progress(&mut self, server: &TestServer, version: u16, pending: bool) {
        let client = test_client_context(&self.runner, &self.keys.cert);
        let raw = ReadyTransport::new(server.dial(), &self.runner);
        let c = tls_config_with(&client, Some(raw.clone()), HOST, 443, false);
        let sessions = Rc::new(Cell::new(0));
        let (count, insert) = (sessions.clone(), c.clone());
        c.with_tls(|tls| {
            tls.new_session = Some(Box::new(move |session| {
                count.set(count.get() + 1);
                insert.new_session_callback(session);
            }));
        });
        assert_eq!(connect_without_automatic_peek(&c).await, OK);
        let handshake = || c.with_tls(|tls| (tls.in_false_start(), tls.handshake_complete()));
        assert_eq!(c.false_start.get(), version == 12);
        assert_eq!(handshake(), (version == 12, version == 13), "incorrect early return");
        if version == 12 {
            assert_eq!(write(&c, b"q").await, 1);
        }
        raw.set(true, &[]);
        let result = IOBuffer::new(32);
        let (read, on_read) = result_cell();
        if pending {
            assert_eq!(c.read_async(result.clone(), on_read), ERR_IO_PENDING);
        } else {
            c.post_handshake_peek();
        }
        let mut record = 0;
        while !c.peek_complete.get() {
            assert!(record < 6, "post-handshake data did not reach the user");
            let wire = raw.read_raw_tls_record().await;
            let mut start = 0;
            for end in [1, 4, 5, wire.len() - 1, wire.len()] {
                if end <= start {
                    continue;
                }
                let ready = raw.waiting().await;
                raw.set(true, &wire[start..end]);
                ready(OK);
                let (connected, idle) = state(&c);
                writeln!(
                    self.out,
                    "P {version} {} {record} {} {} {} {} {} {} {connected} {idle}",
                    pending as u8,
                    wire[0],
                    (end == wire.len()) as u8,
                    handshake().1 as u8,
                    sessions.get(),
                    c.peek_complete.get() as u8,
                    read.get().unwrap_or(-1),
                )
                .unwrap();
                start = end;
            }
            record += 1;
        }
        if pending {
            assert_eq!(read.get(), Some(10), "missing application data");
        } else {
            assert_eq!(c.read_async(result.clone(), Box::new(|_| {})), 10);
        }
        assert!(!handshake().0 && c.false_start.get() == (version == 12), "False Start status after handshake");
        let suite = if version == 12 { 0xc02b } else { 0x1301 };
        check_metadata(&result.to_vec()[..10], 0x300 + version - 9, suite, bssl::GROUP_X25519, false);
        raw.set(false, &[]);
        if version == 13 {
            assert_eq!(write(&c, b"q").await, 1);
        }
        assert_eq!(close_write(&c).await, OK);
        assert_eq!(read_all(&c).await.as_deref(), Ok(&b"q"[..]), "post-handshake echo");
        c.close();
    }

    async fn eof(&mut self, server: &TestServer, limit: usize, cut: usize) {
        let (raw, c) = self.connect(server).await;
        let (first, second) = (raw.read_tls_record().await, raw.read_tls_record().await);
        assert_eq!(close_write(&c).await, OK);
        let alert = raw.read_tls_record().await;
        assert_eq!(alert.len(), 24);
        raw.finish(&[&first, &second, &alert[..cut]].concat());
        let data = IOBuffer::new(64);
        let (mut total, mut eof, mut i) = (0, 0, 0);
        while eof < 2 {
            assert!(i < 5, "repeated EOF not reported");
            let out = if i == 0 { data.slice(..limit) } else { data.slice(total..) };
            let n = c.read_async(out, Box::new(|_| panic!("read did not complete")));
            assert!(n >= 0, "limit={limit} cut={cut} read={i} returned {n}");
            eof += (n == 0) as usize;
            total += n as usize;
            if i == 0 {
                c.post_handshake_peek();
            }
            let pending_read_error = c.pending_read_error.get();
            assert!(matches!(pending_read_error, None | Some(0)), "{pending_read_error:?}");
            let (connected, idle) = state(&c);
            writeln!(
                self.out,
                "EOF {limit} {cut} {i} {n} {} {} {} {connected} {idle}",
                pending_read_error.is_none() as u8,
                c.bio.has_pending_read_data() as u8,
                c.peek_complete.get() as u8,
            )
            .unwrap();
            i += 1;
        }
        let data = data.to_vec();
        check_first(&data);
        assert!(total == 14 && data[10..14] == *b"next", "short read lost payload");
        c.close();
    }

    async fn read(&mut self, server: &TestServer, pending: bool, cut: usize) {
        let (raw, c) = self.connect(server).await;
        let (mut first, second) = (raw.read_tls_record().await, raw.read_tls_record().await);
        first.extend(&second[..cut]);
        raw.set(true, &[]);
        let b = IOBuffer::new(64);
        let n = if pending {
            // Execute the first Read to its ERR_IO_PENDING boundary, then
            // resume it from the underlying StreamSocket's notification.
            let (n, on_read) = result_cell();
            assert_eq!(c.read_async(b.clone(), on_read), ERR_IO_PENDING, "first read did not block");
            let notify = raw.waiting().await;
            raw.set(true, &first);
            notify(OK);
            n.get().unwrap()
        } else {
            raw.set(true, &first);
            c.read_async(b.clone(), Box::new(|_| panic!("read did not complete")))
        };
        assert!(n >= 10, "pending={pending} cut={cut} first={n}");
        let after_first = c.peek_complete.get();
        c.post_handshake_peek();
        let notify = || raw.waiting.borrow_mut().pop_front();
        if cut < second.len() {
            raw.set(true, &second[cut..]);
            if let Some(notify) = notify() {
                notify(OK);
            }
        }
        let left = c.bio.has_pending_read_data() || !raw.data.borrow().is_empty();
        let peek_done = c.peek_complete.get();
        let (connected, idle) = state(&c);
        let mut last = 0;
        if n != 14 {
            assert_eq!(n, 10, "unexpected first payload size");
            last = c.read_async(b.slice(n as usize..), Box::new(|_| panic!("read did not complete")));
            assert_eq!(last, 4, "pending={pending} cut={cut}");
        }
        let data = b.to_vec();
        check_first(&data);
        assert_eq!(data[10..14], *b"next");
        let (pending, after_first, peek_done, left) = (pending as u8, after_first as u8, peek_done as u8, left as u8);
        writeln!(self.out, "{pending} {cut} {n} {after_first} {peek_done} {left} {last} {connected} {idle}").unwrap();
        raw.set(false, &[]);
        if let Some(notify) = notify() {
            notify(OK);
        }
        assert_eq!(close_write(&c).await, OK);
        assert_eq!(super::ssl_client_socket_impl_native_test::read(&c, 64).await, 0);
        c.close();
    }

    async fn write(&mut self, server: &TestServer, n: usize) {
        let (raw, c) = self.connect(server).await;
        c.post_handshake_peek();
        read_full(&c, 14).await;
        let data = vec![0x33; n];
        raw.hold_writes.set(true);
        let (written, on_write) = result_cell();
        let rv = c.write_async(IOBuffer::from_slice(&data), on_write);
        if rv != ERR_IO_PENDING {
            written.set(Some(rv));
        }
        for i in 0.. {
            let p = raw.writes.borrow_mut().pop_front();
            let (connected, idle) = state(&c);
            let len = p.as_ref().map_or(0, |p| p.data.len());
            let (report, used) = (written.get().unwrap_or(-1), c.bio.write_used.get());
            writeln!(self.out, "{n} {i} {report} {used} {len} {connected} {idle}").unwrap();
            let Some(p) = p else {
                break;
            };
            let step = (1 + (i * 12757 + 8491) % DEFAULT_OPEN_SSL_BUFFER_SIZE).min(len);
            let conn = raw.conn.as_ref().unwrap();
            assert_eq!(await_rv(|callback| conn.write_async(p.data.slice(..step), callback)).await, step as i32);
            (p.complete)(step as i32);
        }
        assert_eq!(written.get(), Some(n as i32), "unreported write");
        raw.hold_writes.set(false);
        assert_eq!(close_write(&c).await, OK);
        assert!(read_all(&c).await == Ok(data), "echo of {n}");
        c.close();
    }
}
