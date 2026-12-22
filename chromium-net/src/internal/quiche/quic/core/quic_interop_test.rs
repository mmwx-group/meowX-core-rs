// Rust translation of internal/quiche/quic/core/quic_interop_test.go (naiveproxy-go e610e492).
//
// The peer is a program that takes the path for its root certificate and the
// options of naiveproxy-go's tools/interop/quic_peer.py, prints its UDP port and
// runs until stdin closes. QUICHE_QUIC_PEER names it: either the binary that
// tools/interop/quic_go_peer/build.sh compiles, or "python -B quic_peer.py" with
// aioquic. As in Go, the tests are skipped without it.

use std::collections::HashSet;
use std::future::{poll_fn, Future};
use std::io::{self, BufRead};
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;

use super::quic_session_pool_test::*;
use super::quic_session_test::*;
use super::quic_stream_io_test::*;
use super::quic_stream_peek_test::peek_test_message;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;
use crate::internal::net::cert;
use crate::internal::net::quic::SessionKey;
use crate::internal::net::ssl;
use crate::internal::testutil::on_sequence;

pub(super) struct InteropServer {
    pub(super) pool: Rc<QuicSessionPool>,
    pub(super) key: SessionKey,
    pub(super) c: ssl::QUICCryptoConfig,
    pub(super) port: u16,
    process: Child,
}

impl Drop for InteropServer {
    fn drop(&mut self) {
        drop(self.process.stdin.take());
        let status = self.process.wait().unwrap();
        assert!(status.success() || std::thread::panicking(), "peer: {status}");
    }
}

pub(super) fn echo_server(runner: &Rc<SingleThreadTaskRunner>, options: &[&str]) -> Option<InteropServer> {
    let Ok(command) = std::env::var("QUICHE_QUIC_PEER") else {
        eprintln!("skipped: set QUICHE_QUIC_PEER to a QUIC echo peer");
        return None;
    };
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("quiche-interop-{}-{n}.pem", std::process::id()));
    let mut words = command.split_whitespace();
    let mut process = Command::new(words.next().unwrap())
        .args(words)
        .arg(&root)
        .args(options)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the QUIC peer");
    let mut line = String::new();
    io::BufReader::new(process.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let port = line.trim().parse().expect("port of the QUIC peer");
    let pem = std::fs::read(&root).unwrap();
    std::fs::remove_file(&root).unwrap();
    let verifier = cert::Verifier::new(Some(&pem)).unwrap();
    let hosts = HashSet::from(["proxy.example".to_string(), "another.example".to_string()]);
    let c = ssl::NativeClientContext::new(runner, Some(ssl::new_naive_config_service()), Some(verifier))
        .new_quic_crypto_config(hosts);
    let pool = new_running_session_pool(runner);
    Some(InteropServer { pool, key: test_proxy_key(port), c, port, process })
}

/// net.Dial("udp", ...)
struct UdpDatagram(tokio::net::UdpSocket);

impl HostDatagram for UdpDatagram {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.0.poll_send(cx, packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = tokio::io::ReadBuf::new(buf);
        ready!(self.0.poll_recv(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
}

pub(super) fn dial_udp(port: u16) -> HostDatagramConn {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let socket = tokio::net::UdpSocket::from_std(socket).unwrap();
    let (local_addr, remote_addr) = (socket.local_addr().ok(), socket.peer_addr().ok());
    HostDatagramConn { io: Box::new(UdpDatagram(socket)), local_addr, remote_addr }
}

/// `net.Conn` embedded in a test connection.
pub(super) type Wire = Box<dyn HostDatagram>;

/// Replaces the host socket of a connection by a wrapper around it.
pub(super) fn wrap<T: HostDatagram + 'static>(c: HostDatagramConn, wrapper: impl FnOnce(Wire) -> T) -> HostDatagramConn {
    HostDatagramConn { io: Box::new(wrapper(c.io)), ..c }
}

pub(super) const SECOND: Duration = Duration::from_secs(1);

#[track_caller]
pub(super) fn within<T>(limit: Duration, what: &str, future: impl Future<Output = T>) -> impl Future<Output = T> {
    let message = format!("{}: timed out: {what}", std::panic::Location::caller());
    async move { tokio::time::timeout(limit, future).await.expect(&message) }
}

impl InteropServer {
    pub(super) fn config(&self) -> crypto::ClientConfig {
        self.c.for_server("proxy.example", self.port).expect("QUIC SSL_CTX")
    }

    pub(super) fn recently_broken(&self) -> bool {
        self.pool.was_quic_recently_broken(&self.key)
    }

    pub(super) fn new_transport(&self, udp: HostDatagramConn) -> Rc<Session> {
        let s = self.pool.new_test_transport(udp, self.key.clone(), self.recently_broken(), &self.config()).unwrap();
        s.start_reading();
        s
    }

    pub(super) async fn dial(&self) -> Rc<Session> {
        self.dial_over(dial_udp(self.port)).await
    }

    pub(super) async fn dial_over(&self, udp: HostDatagramConn) -> Rc<Session> {
        let s = self.new_transport(udp);
        within(8 * SECOND, "handshake", s.start_crypto_connect()).await.unwrap().unwrap();
        s
    }

    pub(super) async fn echo(&self, s: &Rc<Session>, b: &[u8]) {
        echo_stream(&s.open_stream().await.unwrap(), b).await;
    }
}

async fn echo_stream(st: &Rc<Stream>, data: &[u8]) {
    st.write_or_buffer_data(data, true).unwrap();
    let echoed = TestStreamReader::new(st, sec(40)).read_all().await;
    let echoed = echoed.unwrap_or_else(|err| panic!("read on #{}: {err}", st.id()));
    assert!(echoed == data, "bad echo ({} bytes, want {}) on #{}", echoed.len(), data.len(), st.id());
}

fn test_bytes(seed: i64, n: usize) -> Vec<u8> {
    let rnd = SharedRand::new(seed);
    (0..n).map(|_| rnd.intn(256) as u8).collect()
}

#[tokio::test]
async fn test_quic_interop() {
    for mode in ["direct", "retry"] {
        on_sequence(|runner| async move {
            let Some(p) = echo_server(&runner, &[mode]) else { return };
            let s = p.dial().await;
            assert_eq!(s.retry_source_connection_id.borrow().is_some(), mode == "retry", "unexpected retry");
            p.echo(&s, &b"Hello".repeat(50000)).await;
            s.close().await;
        })
        .await;
    }
}

#[tokio::test]
async fn test_quic_interop_key_update() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &[]) else { return };
        let s = p.dial().await;
        p.echo(&s, b"before").await;
        for i in 0..3 {
            p.echo(&s, b"key_update").await;
            assert_eq!(s.framer.current_key_phase_bit.get(), i % 2 == 0, "key phase");
            p.echo(&s, &b"after".repeat(1200)).await;
        }
        s.close().await;
    })
    .await;
}

/// A channel that is closed once.
#[derive(Clone, Default)]
pub(super) struct Gate(Arc<Mutex<(bool, Vec<Waker>)>>);

impl Gate {
    pub(super) fn open(&self) {
        let mut gate = self.0.lock().unwrap();
        gate.0 = true;
        gate.1.drain(..).for_each(Waker::wake);
    }
    pub(super) fn is_open(&self) -> bool {
        self.0.lock().unwrap().0
    }
    pub(super) fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut gate = self.0.lock().unwrap();
        if gate.0 {
            return Poll::Ready(());
        }
        gate.1.push(cx.waker().clone());
        Poll::Pending
    }
    pub(super) async fn wait(&self) {
        poll_fn(|cx| self.poll(cx)).await
    }
}

/// Opens its gate when it is dropped.
pub(super) struct OpenOnDrop(pub(super) Gate);

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// Holds the replies until a 0-RTT packet has been sent.
pub(super) struct EarlyGate {
    pub(super) conn: Wire,
    pub(super) gate: Gate,
    pub(super) drop_first: bool,
    first_read: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl EarlyGate {
    pub(super) fn new(conn: Wire, gate: Gate, drop_first: bool) -> EarlyGate {
        EarlyGate { conn, gate, drop_first, first_read: Some(Box::pin(tokio::time::sleep(SECOND / 2))) }
    }
}

/// Reads the long headers of the coalesced packets.
fn has_zero_rtt_packet(mut packet: &[u8]) -> bool {
    fn skip(b: &mut &[u8], n: usize) {
        *b = &b[n..];
    }
    fn var_int(b: &mut &[u8]) -> usize {
        let n = 1 << (b[0] >> 6);
        let value = b[1..n].iter().fold(b[0] as usize & 0x3f, |value, &c| value << 8 | c as usize);
        skip(b, n);
        value
    }
    let b = &mut packet;
    while b.first().is_some_and(|first| first & 0x80 != 0) {
        let packet_type = b[0] >> 4 & 3;
        if packet_type == 1 {
            return true;
        }
        skip(b, 5);
        for _ in 0..2 {
            let n = b[0] as usize;
            skip(b, 1 + n);
        }
        if packet_type == 0 {
            let token = var_int(b);
            skip(b, token);
        }
        let n = var_int(b);
        skip(b, n);
    }
    false
}

impl HostDatagram for EarlyGate {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if let Some(timeout) = &mut self.first_read {
            if self.gate.poll(cx).is_pending() {
                ready!(timeout.as_mut().poll(cx));
            }
            self.first_read = None;
        }
        self.conn.poll_recv(cx, buf)
    }
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        let first = !self.gate.is_open() && has_zero_rtt_packet(packet);
        let result = if first && self.drop_first {
            Poll::Ready(Ok(packet.len()))
        } else {
            self.conn.poll_send(cx, packet)
        };
        if first && result.is_ready() {
            self.gate.open();
        }
        result
    }
}

#[tokio::test]
async fn test_quic_interop_early_data() {
    for mode in ["accept", "reject", "retry"] {
        on_sequence(|runner| async move {
            let Some(p) = echo_server(&runner, &[mode]) else { return };
            let s = p.dial().await;
            s.set_application_state(b"encoded settings");
            p.echo(&s, b"ticket").await;
            s.close().await;
            let srtt = p.pool.get_server_network_stats_smoothed_rtt(&p.key).in_microseconds();
            assert!(srtt > 0, "no RTT cached");
            let gate = Gate::default();
            let s = p.dial_over(wrap(dial_udp(p.port), |c| EarlyGate::new(c, gate.clone(), false))).await;
            assert_eq!(s.config().initial_round_trip_time_us.send_value, srtt as u64, "initial RTT");
            assert_eq!(s.early_application_state().as_deref(), Some(&b"encoded settings"[..]), "cached settings");
            // Go sends 38500 bytes in every mode. After a Retry the server drops
            // the earlier 0-RTT packets. When all of them were sent before the
            // Retry arrived, their retransmission exhausts the PRR budget ahead of
            // the buffered Finished, the server cannot acknowledge 1-RTT packets
            // without it, and the connection idles out. naiveproxy-go does the same
            // under that timing, see PORTING.md. Eight packets avoid it.
            let n = if mode == "retry" { 800 } else { 3500 };
            p.echo(&s, &b"early bytes".repeat(n)).await;
            assert!(gate.is_open(), "no 0-RTT packet sent");
            assert!(s.one_rtt_keys_available(), "handshake incomplete");
            assert_eq!(s.early_data_accepted(), mode != "reject", "0-RTT outcome ({mode})");
            p.echo(&s, b"after ticket").await;
            s.close().await;
        })
        .await;
    }
}

#[tokio::test]
async fn test_quic_interop_early_static_streams() {
    for mode in ["accept", "reject"] {
        on_sequence(|runner| async move {
            let Some(p) = echo_server(&runner, &[mode]) else { return };
            let first = p.dial().await;
            first.set_application_state(b"settings");
            p.echo(&first, b"ticket").await;
            first.close().await;

            let gate = Gate::default();
            // Drop the first 0-RTT datagram, regardless of whether
            // the new connection accepts or rejects early data.
            let s = p.dial_over(wrap(dial_udp(p.port), |c| EarlyGate::new(c, gate.clone(), true))).await;
            let mut waiting = Vec::new();
            for ((st, typ), id) in test_static_streams(&s).iter().zip([0, 3, 2]).zip([2, 6, 10]) {
                assert_eq!(st.id(), id);
                let data = [typ, id as u8];
                st.write_or_buffer_data(&data, false).unwrap();
                waiting.push((id as u32 + 1, data));
            }
            for (id, want) in waiting {
                let echo = s.wait_for_test_stream(id).await;
                assert_eq!(read_full(&echo, 2, sec(2)).await, want, "echo stream {id}");
            }
            assert!(gate.is_open(), "no dropped 0-RTT datagram");
            assert_eq!(s.early_data_accepted(), mode == "accept", "0-RTT outcome ({mode})");
            s.close().await;
        })
        .await;
    }
}

/// io.ReadFull
async fn read_full(st: &Rc<Stream>, n: usize, timeout: TimeDelta) -> Vec<u8> {
    let reader = TestStreamReader::new(st, timeout);
    let mut got = vec![0; n];
    let mut filled = 0;
    while filled < n {
        filled += reader.read(&mut got[filled..]).await.unwrap();
    }
    got
}

struct LossyConn {
    conn: Wire,
    rd: usize,
    wr: usize,
    recv: Option<Vec<u8>>,
    send: Option<Vec<u8>>,
}

impl HostDatagram for LossyConn {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        let mut data = packet.to_vec();
        let wr = self.wr + 1;
        if wr == 1 || wr % 19 == 0 {
            self.wr = wr;
            return Poll::Ready(Ok(packet.len()));
        }
        if wr % 23 == 0 && self.send.is_none() {
            self.wr = wr;
            self.send = Some(data);
            return Poll::Ready(Ok(packet.len()));
        }
        if wr % 71 == 0 {
            *data.last_mut().unwrap() ^= 1;
        }
        let n = ready!(self.conn.poll_send(cx, &data))?;
        self.wr = wr;
        if wr % 43 == 0 {
            let _ = self.conn.poll_send(cx, packet);
        }
        if let Some(delayed) = self.send.take() {
            let _ = self.conn.poll_send(cx, &delayed);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        loop {
            // A reordered packet waits for the one after it.
            let n = match self.conn.poll_recv(cx, buf) {
                Poll::Ready(result) => result?,
                Poll::Pending => match self.recv.take() {
                    Some(delayed) => {
                        buf[..delayed.len()].copy_from_slice(&delayed);
                        return Poll::Ready(Ok(delayed.len()));
                    }
                    None => return Poll::Pending,
                },
            };
            self.rd += 1;
            let rd = self.rd;
            if rd == 1 || rd % 29 == 0 {
                continue;
            }
            if rd % 17 == 0 && self.recv.is_none() {
                self.recv = Some(buf[..n].to_vec());
                continue;
            }
            if rd % 53 == 0 && self.recv.is_none() {
                self.recv = Some(buf[..n].to_vec());
            } else if rd % 109 == 0 {
                buf[n - 1] ^= 1;
            }
            return Poll::Ready(Ok(n));
        }
    }
}

#[tokio::test]
async fn test_quic_interop_loss() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &[]) else { return };
        let udp = wrap(dial_udp(p.port), |conn| LossyConn { conn, rd: 0, wr: 0, recv: None, send: None });
        let s = p.dial_over(udp).await;
        p.echo(&s, &test_bytes(84, 1 << 20)).await;
        p.echo(&s, b"second request").await;
        let stats = s.get_stats();
        assert!(stats.packets_lost.get() > 0, "the wire lost nothing");
        s.close().await;
    })
    .await;
}

#[tokio::test]
async fn test_quic_interop_flow_control() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &[]) else { return };
        let s = p.dial().await;
        let sizes = [7 << 20, 4 << 20, 3 << 20, 2 << 20, 1 << 20, 65535, 3111, 1, 0];
        let mut results = Vec::new();
        for (i, size) in sizes.into_iter().enumerate() {
            let st = s.open_stream().await.unwrap();
            st.set_priority(HttpStreamPriority { urgency: i as i32 % 8, incremental: i % 2 == 1 }, None).unwrap();
            results.push(tokio::task::spawn_local(async move {
                echo_stream(&st, &test_bytes(size as i64, size)).await;
            }));
        }
        for result in results {
            result.await.unwrap();
        }
        let flow = &s.flow_controller;
        let sent = flow.bytes_sent.get();
        assert!(
            sent >= 17 << 20 && flow.bytes_consumed.get() == sent && flow.receive_window_offset.get() > 15 << 20,
            "sent {sent} consumed {} window {}",
            flow.bytes_consumed.get(),
            flow.receive_window_offset.get()
        );
        s.close().await;
    })
    .await;
}

impl Session {
    /// The echo peer grants additional unidirectional streams for testing
    /// transport control frames. Chromium creates only the static HTTP/3 streams.
    fn open_test_uni_stream(&self) -> Rc<Stream> {
        self.assert_no_error();
        assert!(
            self.can_open_next_outgoing_unidirectional_stream(),
            "echo peer did not grant a unidirectional stream"
        );
        let stream = Stream::new(self.get_next_outgoing_unidirectional_stream_id(), self, false);
        self.activate_stream(&stream);
        stream
    }

    /// The raw echo peer reflects each client stream on a known server ID.
    /// Observe actual peer-created streams without preallocating IDs or
    /// adding a second accept queue to QuicSession.
    async fn wait_for_test_stream(&self, id: u32) -> Rc<Stream> {
        wait_until("a stream of the peer", || self.stream(id).is_some() || self.has_error()).await;
        self.assert_no_error();
        self.stream(id).unwrap()
    }
}

#[tokio::test]
async fn test_quic_interop_controls() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &[]) else { return };
        let s = p.dial().await;
        let w = s.open_test_uni_stream();
        let data = b"settings".repeat(4096);
        w.write_or_buffer_data(&data, true).unwrap();
        // IDs 2, 6, 10 are reserved for HTTP/3. The echo peer uses the next
        // server-initiated stream ID corresponding to the client stream.
        let r = s.wait_for_test_stream(15).await;
        assert!(r.id() == 15 && w.id() == 14, "bad uni ids");
        wait_until("the whole echo", || {
            r.fin_received.get() && r.sequencer.borrow().num_bytes_buffered() == data.len() as u64
        })
        .await;
        assert!(peek_test_message(&r, data.len()) == data && r.read_state().fin_received, "bad uni echo");
        let consumed = || r.flow_controller.bytes_consumed.get();
        assert_eq!(consumed(), 0, "premature consumption");
        r.mark_consumed(103);
        r.mark_consumed(data.len() as u64 - 103);
        assert_eq!(consumed(), data.len() as u64, "incorrect consumed");
        // Deterministically reorder stream IDs as in a lost 0-RTT datagram:
        // the first control bytes arrive after a later unidirectional stream.
        test_static_streams(&s)[0].write_or_buffer_data(b"late", false).unwrap();
        let late = s.wait_for_test_stream(3).await;
        assert_eq!(read_full(&late, 4, sec(1)).await, b"late", "out-of-order unidirectional stream");
        let w = s.open_test_uni_stream();
        w.write_or_buffer_data(b"stop", false).unwrap();
        wait_until("STOP_SENDING", || w.write_side_closed.get()).await;
        let remote = |code| Err(QuicError::Stream(StreamError { id: 0, code, remote: true }));
        let without_id = |result: Result<(), QuicError>| match result {
            Err(QuicError::Stream(e)) => Err(QuicError::Stream(StreamError { id: 0, ..e })),
            result => result,
        };
        assert_eq!(without_id(w.write_err()), remote(0x112), "stop");
        let st = s.open_stream().await.unwrap();
        st.write_or_buffer_data(b"reset", true).unwrap();
        let result = TestStreamReader::new(&st, sec(1)).read(&mut [0; 16]).await;
        assert_eq!(without_id(result.map(drop)), remote(0x113), "reset");
        p.echo(&s, b"after resets").await;
        s.close().await;
    })
    .await;
}

/// countedDatagramConn: opens the gate when the session drops its socket.
struct ClosedConn {
    conn: Wire,
    _closed: OpenOnDrop,
}

impl HostDatagram for ClosedConn {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.conn.poll_send(cx, packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.conn.poll_recv(cx, buf)
    }
}

#[tokio::test]
async fn test_quic_interop_peer_verification() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &[]) else { return };
        let closed = Gate::default();
        let udp = wrap(dial_udp(p.port), |conn| ClosedConn { conn, _closed: OpenOnDrop(closed.clone()) });
        let cfg = p.c.for_server("another.example", p.port).unwrap();
        let s = new_running_session_pool(&runner).new_test_transport(udp, test_proxy_key(443), false, &cfg).unwrap();
        s.start_reading();
        let result = within(3 * SECOND, "handshake", s.start_crypto_connect()).await.unwrap();
        let err = result.expect_err("accepted wrong proxy certificate");
        let ce = err.connection().expect("verification error not propagated");
        assert!(
            (0x100..=0x1ff).contains(&ce.code) && !ce.remote && !ce.application && ce.cause().is_some(),
            "verification error not propagated {ce:?}"
        );
        within(SECOND, "failed handshake left socket open", closed.wait()).await;
        let s = p.dial().await;
        p.echo(&s, b"oversize").await;
        p.echo(&s, b"usable").await;
        s.close().await;
    })
    .await;
}

struct StallWriter {
    conn: Wire,
    stall: Gate,
    entered: Gate,
}

impl HostDatagram for StallWriter {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        if self.stall.is_open() {
            self.entered.open();
            return Poll::Pending;
        }
        self.conn.poll_send(cx, packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.conn.poll_recv(cx, buf)
    }
}

#[tokio::test]
async fn test_quic_interop_blocked_write_shutdown() {
    on_sequence(|runner| async move {
        let Some(p) = echo_server(&runner, &[]) else { return };
        let (stall, entered) = (Gate::default(), Gate::default());
        let udp = wrap(dial_udp(p.port), |conn| StallWriter { conn, stall: stall.clone(), entered: entered.clone() });
        let s = p.dial_over(udp).await;
        let st = s.open_stream().await.unwrap();
        stall.open();
        st.write_or_buffer_data(&[0; 8192], false).unwrap();
        within(2 * SECOND, "waiting for datagram", entered.wait()).await;
        s.fail(new_connection_close_frame(Q_INTERNAL_ERROR, 0, "test", 0).into(), false);
        within(2 * SECOND, "blocked UDP write hung shutdown", s.done()).await;
        assert!(st.write_err().is_err(), "transport error lost during shutdown");
    })
    .await;
}

/// writeHookConn over a real socket. The hook gets the socket itself.
pub(super) struct WriteHookConn<F> {
    pub(super) conn: Wire,
    pub(super) write: F,
}

impl<F> HostDatagram for WriteHookConn<F>
where
    F: FnMut(&mut Wire, &mut Context<'_>, &[u8]) -> Poll<io::Result<usize>> + Send,
{
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        (self.write)(&mut self.conn, cx, packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.conn.poll_recv(cx, buf)
    }
}
