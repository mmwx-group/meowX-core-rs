// Rust translation of internal/quiche/quic/core/quic_session_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use super::quic_connection_alarms_test::*;
use super::quic_connection_test::{close_of, stream_frame, PendingStreamVisitor};
use super::quic_packets_test::*;
use super::quic_session_pool_test::*;
use super::quic_spdy_stream_test::RecordingStreamAckListener;
use super::quic_stream_peek_test::peek_test_message;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;
use crate::internal::net::base::ERR_IO_PENDING;
use crate::internal::net::quic::SessionKey;
use crate::internal::testutil::{on_sequence, settle};

/// The unread end of net.Pipe: a write never completes, and nothing arrives.
pub(super) struct BlockedDatagram;

impl HostDatagram for BlockedDatagram {
    fn poll_send(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_recv(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
}

pub(super) fn blocked_datagram() -> HostDatagramConn {
    HostDatagramConn { io: Box::new(BlockedDatagram), local_addr: None, remote_addr: None }
}

/// `&chromiumPacketWriter{pending: make(chan []byte, n)}`: the test takes the
/// submitted packets itself, and completes the write if it wants to.
pub(super) fn held_writer() -> Rc<ChromiumPacketWriter> {
    ChromiumPacketWriter::new(DatagramSocket::new(blocked_datagram()), None, Rc::new(|| {}))
}

/// `&chromiumPacketWriter{packet: []byte("pending")}`
pub(super) fn busy_writer() -> Rc<ChromiumPacketWriter> {
    let writer = held_writer();
    writer.packet.set(true);
    writer
}

impl ChromiumPacketWriter {
    /// len(w.pending)
    pub(super) fn pending_len(&self) -> usize {
        self.in_flight.get() as usize
    }

    /// `<-w.pending`
    pub(super) fn take_pending(&self) -> Vec<u8> {
        assert!(self.in_flight.replace(false), "no packet submitted");
        let b = self.batch.borrow();
        b.packets[b.next].clone()
    }
}

impl QuicConnection {
    pub(super) fn set_writer(&self, writer: &Rc<ChromiumPacketWriter>) {
        *self.writer.borrow_mut() = Some(writer.clone());
    }
    /// conn.start
    pub(super) fn start(&self) -> TimeTicks {
        self.stats.start.get()
    }
    /// conn.err as a *ConnectionError
    pub(super) fn connection_error(&self) -> ConnectionError {
        self.err.borrow().as_ref().expect("no error").connection().expect("not a ConnectionError").clone()
    }
    #[track_caller]
    pub(super) fn assert_no_error(&self) {
        assert_eq!(*self.err.borrow(), None);
    }
}

pub(super) fn empty_session_key() -> SessionKey {
    let mut key = test_proxy_key(0);
    key.server_id = crypto::ServerID::default();
    key
}

/// `&Session{savedConfig: newSavedConfig(initializeQuicConfig())}`, with the
/// callbacks bound and without a socket, keys or stream credit.
pub(super) fn bare_session(server: &[u8]) -> Rc<Session> {
    bare_session_with_random(server, QuicheRandom::new(None).unwrap())
}

pub(super) fn bare_session_with_random(server: &[u8], random: Rc<QuicheRandom>) -> Rc<Session> {
    let conn = QuicConnection::new(random, ConnectionID::new(server), TimeTicks::now()).unwrap();
    *conn.alarm_factory.borrow_mut() = test_alarm_factory();
    let params = ClientSessionParams {
        pool: None,
        key: empty_session_key(),
        socket: None,
        require_confirmation: false,
    };
    let s = Session::construct_session(conn, initialize_quic_config(), 0, params);
    s.bind_connection();
    s
}

pub(super) fn active_test_session() -> Rc<Session> {
    active_test_session_in(None, empty_session_key())
}

/// Go sets s.pool and s.sessionKey afterwards.
pub(super) fn active_test_session_in(pool: Option<&Rc<QuicSessionPool>>, key: SessionKey) -> Rc<Session> {
    active_test_session_over(blocked_datagram(), pool, key)
}

/// Go also replaces the addresses or the socket of the reader afterwards.
pub(super) fn active_test_session_over(
    udp: HostDatagramConn,
    pool: Option<&Rc<QuicSessionPool>>,
    key: SessionKey,
) -> Rc<Session> {
    let require_confirmation = pool.is_some_and(|pool| pool.was_quic_recently_broken(&key));
    let s = new_session(udp, pool, key, require_confirmation, &test_client_config()).unwrap();
    s.replace_initial_server_connection_id(ConnectionID::default());
    s.support_key_update_for_connection.set(true);
    s.framer.set_key_update_support_for_connection(true);
    s.framer.remove_encrypter(EncryptionLevel::Initial);
    s.framer.remove_decrypter(EncryptionLevel::Initial);
    let secret = [0; 32];
    s.crypto_stream.set_write_secret_at_level(EncryptionLevel::Application, TLS_AES_128_GCM_SHA256, &secret).unwrap();
    s.crypto_stream
        .set_read_secret(boring_level(EncryptionLevel::Application), TLS_AES_128_GCM_SHA256, &secret)
        .unwrap();
    s.config_mut().initial_max_stream_data_bytes_outgoing_bidirectional.set_received_value(6 << 20);
    s.config_mut().initial_max_stream_data_bytes_unidirectional.set_received_value(6 << 20);
    s.flow_controller.send_window_offset.set(15 << 20);
    s.is_configured.set(true);
    s.crypto_stream.encryption_established.set(true);
    s.crypto_stream.state.set(HandshakeState::HandshakeConfirmed);
    s.sent.handshake_finished.set(true);
    let idle_network_timeout = s.config().idle_network_timeout();
    s.set_network_timeouts(INFINITE_DURATION, idle_network_timeout);
    s.silent_idle_timeout.set(true);
    s
}

impl Session {
    /// Transport tests can install a stream with a fixed ID without requesting
    /// an outgoing ID or running the Chromium client admission checks.
    pub(super) fn create_stream(&self, id: u32) -> Rc<Stream> {
        let st = Stream::new(id, &self.strong(), false);
        self.activate_stream(&st);
        st
    }

    pub(super) fn peer_packet(&self, pn: u64, frames: &[QuicFrame<'static>]) -> Vec<u8> {
        let mut h = PacketHeader {
            form: PacketHeaderFormat::IetfShortHeaderPacket,
            destination_connection_id_included: ConnectionIDIncluded::ConnectionIDPresent,
            source_connection_id_included: ConnectionIDIncluded::ConnectionIDAbsent,
            packet_number: pn,
            packet_number_length: 2,
            ..Default::default()
        };
        let decrypter = self.framer.decrypter(EncryptionLevel::Application);
        self.framer
            .build_test_packet(MAX_INCOMING_PACKET_SIZE, &mut h, frames, decrypter, self.framer.current_key_phase_bit.get())
            .expect("peer packet serialization")
    }

    pub(super) fn receive_test_frames(&self, number: u64, frames: &[QuicFrame<'static>]) -> Result<(), QuicError> {
        let packet = self.peer_packet(number, frames);
        self.process_udp_packet(&packet, self.start(), self.start())
    }
}

/// A Go test embeds a nil ClientApplication and overrides single methods.
pub(super) trait PartialApplication {
    fn resume_application_state(&self, _: &[u8]) -> bool {
        unimplemented!()
    }
    fn on_alps_data(&self, _: &[u8]) -> String {
        unimplemented!()
    }
    fn on_zero_rtt_rejected(&self) {
        unimplemented!()
    }
    fn on_datagram_received(&self, _: &[u8]) -> Result<(), QuicError> {
        unimplemented!()
    }
    fn on_stream_reset(&self, _: &Rc<Stream>) {
        unimplemented!()
    }
    fn process_read_unidirectional_pending_stream(
        &self,
        _: u64,
        _: &Rc<Stream>,
    ) -> Result<Option<OnDataAvailable>, QuicError> {
        unimplemented!()
    }
    fn maybe_bundle_opportunistically(&self) {
        unimplemented!()
    }
    fn send_initial_data(&self) -> Result<(), QuicError> {
        unimplemented!()
    }
}

pub(super) struct TestApplication<T>(pub(super) T);

impl<T: PartialApplication> ClientApplication for TestApplication<T> {
    fn resume_application_state(&self, state: &[u8]) -> bool {
        self.0.resume_application_state(state)
    }
    fn on_alps_data(&self, data: &[u8]) -> String {
        self.0.on_alps_data(data)
    }
    fn on_zero_rtt_rejected(&self) {
        self.0.on_zero_rtt_rejected()
    }
    fn on_datagram_received(&self, datagram: &[u8]) -> Result<(), QuicError> {
        self.0.on_datagram_received(datagram)
    }
    fn on_stream_reset(&self, stream: &Rc<Stream>) {
        self.0.on_stream_reset(stream)
    }
    fn process_read_unidirectional_pending_stream(
        &self,
        stream_type: u64,
        pending: &Rc<Stream>,
    ) -> Result<Option<OnDataAvailable>, QuicError> {
        self.0.process_read_unidirectional_pending_stream(stream_type, pending)
    }
    fn maybe_bundle_opportunistically(&self) {
        self.0.maybe_bundle_opportunistically()
    }
    fn send_initial_data(&self) -> Result<(), QuicError> {
        self.0.send_initial_data()
    }
}

impl Session {
    pub(super) fn set_application<T: PartialApplication + 'static>(&self, application: T) -> Rc<TestApplication<T>> {
        let application = Rc::new(TestApplication(application));
        *self.application.borrow_mut() = Some(application.clone());
        application
    }
}

/// Direct transport tests have no HTTP/3 session handle.
#[derive(Default)]
pub(super) struct TestStreamRequest {
    pub(super) result: RefCell<Option<Result<Rc<Stream>, QuicError>>>,
    done: tokio::sync::Notify,
}

impl StreamRequest for TestStreamRequest {
    fn on_request_complete_success(&self, stream: Rc<Stream>) {
        *self.result.borrow_mut() = Some(Ok(stream));
        self.done.notify_one();
    }
    fn on_request_complete_failure(&self, err: QuicError) {
        *self.result.borrow_mut() = Some(Err(err));
        self.done.notify_one();
    }
}

/// Withdraws a queued request whose caller stops waiting (ctx.Done() in Go).
struct QueuedTestRequest(Rc<Session>, Rc<dyn StreamRequest>);

impl Drop for QueuedTestRequest {
    fn drop(&mut self) {
        self.0.cancel_stream_request(&self.1);
    }
}

impl Session {
    pub(super) async fn open_stream(&self) -> Result<Rc<Stream>, QuicError> {
        self.open_stream_queued(|| {}).await
    }

    pub(super) async fn open_stream_queued(&self, on_queued: impl FnOnce()) -> Result<Rc<Stream>, QuicError> {
        let request = Rc::new(TestStreamRequest::default());
        let rv = self.try_create_stream(request.clone());
        if rv.is_err() {
            on_queued();
        }
        if !matches!(rv, Err(QuicError::Net(ERR_IO_PENDING))) {
            return rv;
        }
        let _queued = QueuedTestRequest(self.strong(), request.clone());
        request.done.notified().await;
        let result = request.result.borrow_mut().take();
        result.unwrap()
    }
}

/// The peer's end of the pipe, for the datagrams that a session reads.
#[derive(Default)]
struct Inbox {
    packets: VecDeque<Vec<u8>>,
    closed: bool,
    waker: Option<Waker>,
    /// Datagrams taken by the session.
    reads: usize,
}

/// writeHookConn over a pipe, which also is a countedDatagramConn: dropping
/// the host socket closes it. The hook returns the result of each write.
struct HookDatagram<F> {
    write: F,
    peer: HookPeer,
}

#[derive(Clone, Default)]
pub(super) struct HookPeer {
    closes: Arc<AtomicUsize>,
    writes: Arc<AtomicUsize>,
    inbox: Arc<Mutex<Inbox>>,
}

impl HookPeer {
    pub(super) fn closes(&self) -> usize {
        self.closes.load(Ordering::Relaxed)
    }

    pub(super) fn writes(&self) -> usize {
        self.writes.load(Ordering::Relaxed)
    }

    pub(super) fn reads(&self) -> usize {
        self.inbox.lock().unwrap().reads
    }

    /// Datagrams that the session has not read yet.
    pub(super) fn queued(&self) -> usize {
        self.inbox.lock().unwrap().packets.len()
    }

    pub(super) fn send(&self, packet: &[u8]) {
        let mut inbox = self.inbox.lock().unwrap();
        inbox.packets.push_back(packet.to_vec());
        if let Some(waker) = inbox.waker.take() {
            waker.wake();
        }
    }

    /// The peer closes net.Pipe: reads end with io.EOF.
    pub(super) fn close(&self) {
        let mut inbox = self.inbox.lock().unwrap();
        inbox.closed = true;
        if let Some(waker) = inbox.waker.take() {
            waker.wake();
        }
    }
}

impl<F: FnMut(&[u8]) -> Poll<io::Result<usize>> + Send> HostDatagram for HookDatagram<F> {
    fn poll_send(&mut self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.peer.writes.fetch_add(1, Ordering::Relaxed);
        (self.write)(packet)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut inbox = self.peer.inbox.lock().unwrap();
        if let Some(packet) = inbox.packets.pop_front() {
            inbox.reads += 1;
            buf[..packet.len()].copy_from_slice(&packet);
            return Poll::Ready(Ok(packet.len()));
        }
        if inbox.closed {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        inbox.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl<F> Drop for HookDatagram<F> {
    fn drop(&mut self) {
        self.peer.closes.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) fn hook_datagram(
    write: impl FnMut(&[u8]) -> Poll<io::Result<usize>> + Send + 'static,
) -> (HostDatagramConn, HookPeer) {
    let peer = HookPeer::default();
    let io = Box::new(HookDatagram { write, peer: peer.clone() });
    (HostDatagramConn { io, local_addr: None, remote_addr: None }, peer)
}

/// A select with a deadline.
#[track_caller]
pub(super) fn wait_until<'a>(what: &'a str, condition: impl Fn() -> bool + 'a) -> impl Future<Output = ()> + 'a {
    let location = std::panic::Location::caller();
    async move {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while !condition() {
            assert!(tokio::time::Instant::now() < deadline, "{location}: timed out: {what}");
            tokio::time::sleep(std::time::Duration::from_micros(500)).await;
        }
    }
}

/// The channel of startCryptoConnect.
pub(super) type ConnectResult = tokio::sync::oneshot::Receiver<Result<(), QuicError>>;

impl Session {
    pub(super) fn start_crypto_connect(&self) -> ConnectResult {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx = Rc::new(Cell::new(Some(tx)));
        let weak = self.weak_self.clone();
        let done: Rc<dyn Fn(Result<(), QuicError>)> = Rc::new(move |mut rv| {
            if weak.upgrade().is_some_and(|s| rv.is_ok() && s.require_confirmation && !s.one_rtt_keys_available()) {
                rv = Err(QuicError::new("CryptoConnect completed before 1-RTT keys were available"));
            }
            let _ = tx.take().expect("a second connect result").send(rv);
        });
        let callback = done.clone();
        let rv = self.crypto_connect(Box::new(move |rv| callback(rv)));
        if rv != Err(QuicError::Net(ERR_IO_PENDING)) {
            done(rv);
        }
        rx
    }

    fn outgoing_streams(&self, bidirectional: u32) {
        self.ietf_stream_id_manager.borrow().bidirectional.outgoing_max_streams.set(bidirectional);
    }

    fn receive_max_streams(&self, stream_count: u32) {
        let frame = QuicFrame { typ: F_MAX_STREAMS_BIDIRECTIONAL, stream_count, ..Default::default() };
        self.on_max_streams_frame(&frame);
    }
}

#[test]
fn test_chromium_stream_creation() {
    let s = active_test_session();
    let invalid = QuicFrame { typ: F_STREAM, id: INVALID_STREAM_ID, ..Default::default() };
    assert!(
        s.on_stream_frame(&invalid, s.start()).is_err() && s.num_total_streams.get() == 0,
        "reserved stream ID reached admission"
    );
    s.framer.current_frame_type.set(F_STREAM | 7);
    for id in [0, 1, 2] {
        let e = close_of(s.create_incoming_stream(id).map(drop));
        assert!(
            e.internal == Q_INVALID_STREAM_ID
                && e.frame_type == F_STREAM | 7
                && e.reason == b"Server created non write unidirectional stream"
                && s.num_total_streams.get() == 0,
            "invalid incoming stream {id} {e:?}"
        );
    }
    s.framer.current_frame_type.set(0);
    let incoming = s.create_incoming_stream(3).unwrap().expect("incoming stream");
    assert!(
        same_object(s.stream(3).as_ref(), Some(&incoming))
            && incoming.write_side_closed.get()
            && s.num_total_streams.get() == 1,
        "incoming stream"
    );
    s.outgoing_streams(1);
    let request = Rc::new(TestStreamRequest::default());
    let stream = s.try_create_stream(request.clone()).unwrap();
    assert!(
        same_object(s.stream(0).as_ref(), Some(&stream))
            && request.result.borrow().is_none()
            && s.num_pending_stream_requests() == 0
            && s.num_total_streams.get() == 2,
        "outgoing stream"
    );
    let existing = s.get_or_create_stream(3, F_STREAM).unwrap();
    assert!(
        same_object(existing.as_ref(), Some(&incoming)) && s.num_total_streams.get() == 2,
        "existing stream counted twice"
    );
    s.fail(QuicError::Closed, true);
    assert!(s.create_incoming_stream(1).unwrap().is_none(), "checked stream direction after disconnect");
    s.tear_down_local_connection_state();
    assert!(s.going_away.get() && s.num_total_streams.get() == 2, "closed session");
}

#[test]
fn test_max_streams_acknowledgement_releases_unidirectional_credit_first() {
    let s = active_test_session();
    let m = &s.control_frame_manager;
    m.write_or_buffer_max_streams(1, false);
    m.write_or_buffer_max_streams(1, true);
    for _ in 0..2 {
        let f = m.next_frame().expect("missing MAX_STREAMS");
        m.on_control_frame_sent(&f);
    }
    let ids = s.ietf_stream_id_manager.borrow().clone();
    for id_manager in [&ids.bidirectional, &ids.unidirectional] {
        id_manager.incoming_stream_count.set(id_manager.incoming_advertised_max_streams.get());
        id_manager.incoming_actual_max_streams.add(1);
    }
    let first = FrameRecord { typ: F_MAX_STREAMS_BIDIRECTIONAL, control_id: 1, ..Default::default() };
    assert!(
        SessionNotifier::on_frame_acked(
            &*s,
            EncryptionLevel::Application,
            first,
            TimeDelta::ZERO,
            s.start(),
            false
        ),
        "initial MAX_STREAMS not acknowledged"
    );
    let f = m.next_frame().expect("no MAX_STREAMS");
    assert!(
        f.typ == F_MAX_STREAMS_UNIDIRECTIONAL
            && f.stream_count == ids.unidirectional.incoming_actual_max_streams.get()
            && ids.bidirectional.incoming_advertised_max_streams.get()
                != ids.bidirectional.incoming_actual_max_streams.get(),
        "single free slot must go to unidirectional credit first"
    );
}

#[tokio::test]
async fn test_stream_request_fifo() {
    on_sequence(|_| async {
        let s = active_test_session();
        let mut pending = Vec::new();
        for i in 0..17 {
            let queued = Rc::new(Cell::new(false));
            let (session, on_queued) = (s.clone(), queued.clone());
            let request = tokio::task::spawn_local(async move {
                let reentrant = session.clone();
                session
                    .open_stream_queued(move || {
                        reentrant.error();
                        on_queued.set(true);
                    })
                    .await
            });
            settle().await;
            assert!(queued.get(), "request {i} was not queued");
            if i % 3 == 1 {
                // The caller of a cancelled request drops its future.
                request.abort();
                assert!(request.await.is_err_and(|err| err.is_cancelled()), "uncancelled request");
            } else {
                pending.push(request);
            }
        }
        for (i, request) in pending.into_iter().enumerate() {
            if i % 3 == 0 {
                s.receive_max_streams(i as u32 + 3);
            }
            let st = request.await.unwrap().unwrap();
            assert_eq!(st.id(), 4 * i as u64, "request {i}");
        }
        assert_eq!(s.num_pending_stream_requests(), 0, "retained request");
    })
    .await;
}

/// OpenStream when there is stream credit.
impl Session {
    #[track_caller]
    pub(super) fn open_stream_now(&self) -> Rc<Stream> {
        self.try_create_stream(Rc::new(TestStreamRequest::default())).unwrap()
    }
}

#[test]
fn test_stream_cancellation_with_buffered_data() {
    let s = active_test_session();
    s.receive_max_streams(1);
    let st = s.open_stream_now();
    st.write_or_buffer_data(&vec![0; BUFFERED_DATA_THRESHOLD as usize], false).unwrap();
    st.cancel_read(0x101);
    st.cancel_write(0x102);
    let stream_error = |err: QuicError| match err {
        QuicError::Stream(e) => (e.code, e.remote),
        err => panic!("{err:?}"),
    };
    assert_eq!(stream_error(st.peek(0).unwrap_err()), (0x101, false));
    assert_eq!(stream_error(st.write_or_buffer_data(&[1], false).unwrap_err()), (0x102, false));
    assert!(
        st.handle_buffered_data_bytes() == 0 && s.stream_map.borrow().is_empty(),
        "closed stream retained"
    );
    assert_eq!(s.locally_closed_streams_highest_offset.borrow().get(&0), Some(&0), "missing final-offset state");
    s.on_final_byte_offset_received(0, 100, TimeTicks::now()).unwrap();
    assert!(
        s.flow_controller.bytes_consumed.get() == 100 && s.locally_closed_streams_highest_offset.borrow().is_empty(),
        "connection flow-control leak"
    );
}

#[test]
fn test_stream_final_offset() {
    let s = active_test_session();
    s.receive_max_streams(1);
    let st = s.open_stream_now();
    let last = stream_frame(0, 4, b"tail", true);
    st.on_stream_frame(&last).unwrap();
    assert!(st.read_state().fin_received, "missing early FIN");
    assert!(st.on_stream_frame(&stream_frame(0, 8, b"x", false)).is_err(), "accepted data past FIN");
    let reset = QuicFrame { typ: F_RST_STREAM, offset: 6, ..Default::default() };
    assert!(st.on_stream_reset(&reset).is_err(), "accepted changed final offset");
    st.rst_received.set(false);
    st.on_stream_frame(&stream_frame(0, 0, b"head", false)).unwrap();
    st.on_stream_frame(&last).unwrap();
    assert_eq!(peek_test_message(&st, 8), b"headtail", "wrong stream data");
    assert!(
        !st.read_side_closed.get() && st.flow_controller.bytes_consumed.get() == 0,
        "credited unread HTTP body"
    );
    st.mark_consumed(5);
    st.mark_consumed(3);
    assert!(
        st.read_side_closed.get()
            && st.flow_controller.bytes_consumed.get() == 8
            && s.flow_controller.bytes_consumed.get() == 8,
        "missing consumed bytes"
    );
    st.write_or_buffer_data(b"reply", true).unwrap();
    assert_eq!(st.write_or_buffer_data(b"more", false), Err(QuicError::Closed), "write after FIN");
    let wire = s.connection.on_can_write(TimeTicks::now()).unwrap();
    assert!(!wire.is_empty() && st.is_zombie(), "FIN not outstanding");
    let ack = quic_sent_packet_manager_test::ack_frame(1, &[(1, 2)]);
    s.on_ack_frame(EncryptionLevel::Application, 1, &ack, TimeTicks::now(), TimeTicks::now()).unwrap();
    assert!(
        s.stream_map.borrow().is_empty() && !st.is_waiting_for_acks(),
        "acknowledged zombie retained"
    );
    st.cancel_write(0x10c);
    st.reset(0x10c);
    assert!(
        !st.rst_sent.get() && !st.stop_sending_sent.get() && !s.control_frame_manager.willing_to_write(),
        "cancel reset a fully acknowledged closed stream"
    );
}

#[test]
fn test_static_stream_failures() {
    for (typ, id, stream_type, code, message) in [
        (F_STREAM, 3, 0, Q_INVALID_STREAM_ID, "Attempt to close a static stream"),
        (F_RST_STREAM, 3, 0, Q_HTTP_CLOSED_CRITICAL_STREAM, "RESET_STREAM received for receive control stream"),
        (F_RST_STREAM, 7, 2, Q_HTTP_CLOSED_CRITICAL_STREAM, "RESET_STREAM received for QPACK receive stream"),
        (F_STOP_SENDING, 2, 0, Q_HTTP_CLOSED_CRITICAL_STREAM, "STOP_SENDING received for send control stream"),
        (F_STOP_SENDING, 6, 3, Q_HTTP_CLOSED_CRITICAL_STREAM, "STOP_SENDING received for QPACK send stream"),
    ] {
        for early in [true, false] {
            let s = active_test_session();
            let mut bad = QuicFrame { typ, id, fin: typ == F_STREAM, ..Default::default() };
            let prefix = if s.is_incoming_stream(id) {
                s.set_application(PendingStreamVisitor::default());
                bad.offset = 1;
                stream_frame(id, 0, &[stream_type], false)
            } else {
                initialize_test_streams(&s);
                QuicFrame { typ: F_PADDING, value: 2, ..Default::default() }
            };
            let result = if early {
                s.receive_test_frames(1, &[prefix, bad])
            } else {
                s.receive_test_frames(1, &[prefix]).unwrap();
                s.receive_test_frames(2, &[bad])
            };
            let e = close_of(result);
            assert!(
                e.internal == code && e.reason == message.as_bytes(),
                "{typ:#x} on {id} early={early} got {e:?}"
            );
        }
    }
}

#[tokio::test]
async fn test_liveness_and_path_challenge() {
    on_sequence(|_| async {
        let s = active_test_session();
        s.receive_max_streams(3);
        s.sent.rtt.borrow_mut().smoothed = ms(25);
        let pto = s.sent.pto_delay();
        let now = s.idle_network_detector.get_idle_network_deadline() - pto * 3;
        assert!(!s.maybe_test_liveness(now), "unexpected probe at 3 PTOs");
        let now = now + TimeDelta::from_microseconds(1);
        s.liveness_testing.set(s.maybe_test_liveness(now));
        assert!(s.liveness_testing.get(), "no probe");
        let queued = Rc::new(Cell::new(false));
        let (session, on_queued) = (s.clone(), queued.clone());
        let stream =
            tokio::task::spawn_local(async move { session.open_stream_queued(move || on_queued.set(true)).await });
        settle().await;
        assert!(queued.get(), "opened a stream while probing");
        assert_eq!(s.control_frame_manager.control_frames.borrow().size(), 0, "STREAMS_BLOCKED while probing");
        let wire = s.connection.on_can_write(now).unwrap();
        assert_eq!(wire.len(), s.max_packet_length() as usize, "probe");
        let peer = test_peer_framer_of(&s);
        let plain = peer.read_packet(&wire).plain.unwrap();
        assert!(
            plain.len() >= 9 && plain[0] == F_PATH_CHALLENGE as u8 && plain[9..].iter().all(|b| *b == 0),
            "bad padded probe"
        );
        let challenge = |data: &'static [u8]| QuicFrame { typ: F_PATH_CHALLENGE, data: data.into(), ..Default::default() };
        let pkt = s.peer_packet(2, &[challenge(b"12345678"), challenge(b"abcdefgh")]);
        let mut fake = pkt.clone();
        *fake.last_mut().unwrap() ^= 1;
        s.process_udp_packet(&fake, now, now).unwrap();
        assert!(s.liveness_testing.get(), "unauthenticated probe");
        let writer = held_writer();
        s.set_writer(&writer);
        s.process_udp_packet(&pkt, now, now).unwrap();
        assert!(
            !s.liveness_testing.get()
                && s.stats.num_connectivity_probing_received.get() == 1
                && s.stats.first_decrypted_packet.get() == 2
                && writer.pending_len() == 1,
            "challenge"
        );
        assert_eq!(stream.await.unwrap().expect("missing queued stream").id(), 0);
        let wire = writer.take_pending();
        assert_eq!(wire.len(), s.max_packet_length() as usize, "response");
        let plain = peer.read_packet(&wire).plain.unwrap();
        let mut frames = s.framer.test_frames(&plain, EncryptionLevel::Application);
        frames.retain(|f| f.typ == F_PATH_RESPONSE);
        assert!(frames.len() == 1 && *frames[0].data == *b"12345678", "wrong response {frames:?}");
    })
    .await;
}

#[test]
fn test_peer_connection_ids() {
    let s = active_test_session();
    let weak = Rc::downgrade(&s);
    let on_alarm: RepeatingClosure = Rc::new(move || weak.upgrade().unwrap().on_retire_connection_id_alarm());
    let original = ConnectionID::new(b"original");
    s.peer_issued_cid_manager.borrow_mut().initialize(original.clone(), 2, &test_alarm_factory(), on_alarm);
    *s.creator.server_id.borrow_mut() = original.clone();
    let one = NewConnectionIDFrame {
        sequence_number: 1,
        connection_id: ConnectionID::new(b"one"),
        ..Default::default()
    };
    let mut token = [0; 16];
    token[..3].copy_from_slice(&[3, 4, 5]);
    let mut two = NewConnectionIDFrame {
        sequence_number: 2,
        retire_prior_to: 2,
        connection_id: ConnectionID::new(b"two"),
        stateless_reset_token: token,
    };
    let receive = |f: &NewConnectionIDFrame| s.peer_issued_cid_manager.borrow_mut().on_new_connection_id_frame(f.clone());
    assert!(!receive(&one).unwrap());
    assert!(receive(&one).unwrap(), "duplicate");
    assert!(!receive(&two).unwrap());
    s.retire_connection_id_alarm().fire();
    assert!(
        *s.creator.server_id.borrow() == two.connection_id
            && s.control_frame_manager.control_frames.borrow().size() == 2
            && s.peer_issued_cid_manager.borrow().retiring.is_empty(),
        "rotation failed"
    );
    assert_eq!(*s.peer_reset_token.borrow(), token, "reset token not rotated");
    let reused = NewConnectionIDFrame { sequence_number: 3, connection_id: two.connection_id.clone(), ..Default::default() };
    assert!(receive(&reused).is_err(), "CID reuse");
    let pkt = [&[0x42, 0x14, 0x31, 0x53, 0x91], &token[..]].concat();
    let err = s.process_udp_packet(&pkt, TimeTicks::now(), TimeTicks::now()).unwrap_err();
    assert!(err.to_string().contains("stateless reset"), "{err}");

    let conn = bare_session(b"");
    assert!(conn.on_new_connection_id_frame_inner(one.clone()).is_err(), "NEW_CONNECTION_ID with empty ID");
    let mut m = conn.peer_issued_cid_manager.borrow_mut();
    m.initialize(original, 2, &test_alarm_factory(), Rc::new(|| {}));
    m.on_new_connection_id_frame(one).unwrap();
    two.retire_prior_to = 0;
    assert!(m.on_new_connection_id_frame(two).is_err(), "exceeded CID limit");
}

#[test]
fn test_version_negotiation() {
    let s = active_test_session();
    for (wire, versions, code) in [
        ("000000016b3343cf0a0a0a0a", "{RFCv1,RFCv2}", Q_INVALID_VERSION_NEGOTIATION_PACKET),
        ("ff00001d51303436", "{draft29,Q046}", Q_INVALID_VERSION),
    ] {
        let packet = unhex(&format!("82000000000000{wire}"));
        s.process_udp_packet(&packet[..packet.len() - 1], s.start(), s.start()).expect("truncated VN");
        let e = close_of(s.process_udp_packet(&packet, s.start(), s.start()));
        let reason = String::from_utf8_lossy(&e.reason);
        assert!(e.internal == code && reason.contains(versions) && s.silent.get(), "{e:?}");
        s.silent.set(false);
    }
}

#[test]
fn test_truncated_ack_packet() {
    let s = active_test_session();
    let app = EncryptionLevel::Application;
    let a = quic_sent_packet_manager_test::ack_frame(600, &[(1, 2), (500, 501), (600, 601)]);
    let base = s.creator.start_packet(app, 2, 0);
    let limit = base.packet_size() + AUTH_TAG_SIZE + s.framer.get_ietf_ack_frame_size(&a) - 1;
    let mut p = s.creator.start_packet(app, 2, limit);
    let ack = QuicFrame { typ: F_ACK, ack: Some(Box::new(a)), ..Default::default() };
    assert!(p.add_frame(&ack, TransmissionType::NotRetransmission), "ACK did not fit");
    let mut c = CoalescedPacket { limit: limit as u16, ..Default::default() };
    p.packet_number = s.creator.assign_packet_number(&mut p.header);
    assert!(p.serialize_packet(true) && c.maybe_coalesce_packet(&p, limit as u16), "cannot add ACK packet");
    let wire = s.creator.serialize_coalesced_packet(&c, limit).unwrap();
    assert!(wire.len() < limit);
    let plain = test_peer_framer_of(&s).read_packet(&wire).plain.unwrap();
    for f in s.framer.test_frames(&plain, app) {
        let ack = f.ack.as_ref().expect("not an ACK");
        assert!(f.typ == F_ACK && ack.packets.min() == 500 && largest_acked(ack) == 600, "bad truncated ACK");
    }
}

#[tokio::test]
async fn test_dial_cancellation_and_wire_ownership() {
    for pre in [true, false] {
        on_sequence(|runner| async move {
            let sent = Arc::new(AtomicUsize::new(0));
            let count = sent.clone();
            let (wire, wire_peer) = hook_datagram(move |packet| {
                count.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(packet.len()))
            });
            let s = new_running_session_pool(&runner)
                .new_test_transport(wire, test_proxy_key(443), false, &test_client_config())
                .unwrap();
            s.start_reading();
            let result = s.start_crypto_connect();
            if !pre {
                wait_until("the Initial flight", || sent.load(Ordering::Relaxed) != 0).await;
            }
            s.cancel_crypto_connect(QuicError::Canceled);
            let result = tokio::time::timeout(std::time::Duration::from_secs(3), result).await.expect("hung dial");
            assert_eq!(result.unwrap(), Err(QuicError::Canceled));
            // The result is not published before the wire is closed.
            assert_eq!(wire_peer.closes(), 1, "pre-canceled {pre}: socket closes");
            s.close().await;
            assert_eq!(wire_peer.closes(), 1, "pre-canceled {pre}: socket closes");
        })
        .await;
    }
}

#[test]
fn test_write_drain_and_read_reset() {
    for remote in [false, true] {
        let s = active_test_session();
        s.receive_max_streams(1);
        let st = s.open_stream_now();
        st.write_or_buffer_data(b"test", false).unwrap();
        let calls = Rc::new(Cell::new(0));
        let (count, weak) = (calls.clone(), Rc::downgrade(&st));
        st.attach_writer(move || {
            count.set(count.get() + 1);
            assert_eq!(weak.upgrade().unwrap().handle_buffered_data_bytes(), 0, "OnCanWrite before drain");
        });
        s.connection.on_can_write(TimeTicks::now()).unwrap();
        assert_eq!(calls.get(), 1, "write completions");
        assert!(!st.read_state().reset, "early reset");
        if remote {
            st.on_stream_reset(&QuicFrame { typ: F_RST_STREAM, value: 0x106, ..Default::default() }).unwrap();
        } else {
            st.cancel_read(0x106);
        }
        assert!(st.read_state().reset, "missing reset");
    }
}

#[test]
fn test_naive_proxy_max_packet_size() {
    // net.UDPAddr of Go holds an IPv4 address in the 16-byte mapped form, which
    // is SocketAddr::V4 here. An explicit IPv4-mapped IPv6 endpoint is IPv6.
    for (ip, want) in [("127.0.0.1", 1250), ("::1", 1230), ("192.0.2.1", 1250), ("::ffff:192.0.2.1", 1230)] {
        let mut c = initialize_quic_config();
        let session = active_test_session();
        session.adjust_packet_length_for_local_address(Some((ip.parse::<std::net::IpAddr>().unwrap(), 443).into()));
        assert_eq!(session.max_packet_length(), want, "address {ip} max packet length");
        let params = parse_transport_parameters(&[3, 2, 0x44, 0xb0], true).unwrap();
        c.process_transport_parameters(&params, true).unwrap();
        *session.saved_config.borrow_mut() = SavedConfig::new(c.clone());
        session.connection.set_from_config(&c).unwrap();
        assert_eq!(session.max_packet_length(), 1200, "ignored peer maximum");
    }
}

#[tokio::test]
async fn test_session_close_releases_buffers() {
    on_sequence(|runner| async move {
        let wrote = Arc::new(AtomicUsize::new(0));
        let count = wrote.clone();
        let (wire, _) = hook_datagram(move |packet| {
            count.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(packet.len()))
        });
        let pool = new_running_session_pool(&runner);
        let s = new_session(wire, Some(&pool), test_proxy_key(443), false, &test_client_config()).unwrap();
        initialize_test_streams(&s);
        let payload = b"pending".repeat(32000);
        let (st, next, closed) = (s.create_stream(0), s.create_stream(4), s.create_stream(8));
        *closed.ack_listener.borrow_mut() = Some(Rc::new(RecordingStreamAckListener::default()));
        closed.fin_sent.set(true);
        closed.fin_received.set(true);
        closed.close_read_side();
        closed.close_write_side();
        assert!(
            s.closed_streams.borrow().len() == 1 && closed.ack_listener.borrow().is_some(),
            "cleanup ran before the event loop"
        );
        // Go truncates the length of this frame, whose data stays whole.
        let frame = QuicFrame {
            typ: F_STREAM,
            data_length: payload.len() as u16,
            data: payload.clone().into(),
            fin: true,
            ..Default::default()
        };
        st.on_stream_frame(&frame).unwrap();
        let view = st.peek(0).unwrap();
        assert!(!view.is_empty(), "missing borrowed view");
        for stream in [&st, &next] {
            stream.write_or_buffer_data(&payload, false).unwrap();
        }
        s.pause_stream_writes();
        {
            let blocked = s.write_blocked_streams.borrow();
            assert!(blocked.is_stream_blocked(st.id) && blocked.is_stream_blocked(next.id), "missing blocked list");
        }
        s.control_frame_manager.write_or_buffer_window_update(INVALID_STREAM_ID, 1 << 20);
        let end = s.scoped_stream_flusher();
        test_static_streams(&s)[0].write_or_buffer_data(&payload, false).unwrap();
        let _result = s.start_crypto_connect();
        wait_until("missing initial datagram", || wrote.load(Ordering::Relaxed) != 0).await;
        assert!(
            s.closed_streams.borrow().is_empty() && closed.ack_listener.borrow().is_none(),
            "event loop did not release the detached stream"
        );
        s.close().await;
        drop(end);
        assert!(!st.read_state().reset, "connection closure reported a RESET_STREAM");
        assert!(
            s.stream_map.borrow().is_empty()
                && s.write_blocked_streams.borrow().num_blocked_streams() == 0
                && s.flusher.direct.borrow().is_empty()
                && s.flusher.depth.get() == 0
                && s.control_frame_manager.control_frames.borrow().capacity() == 0
                && s.sent.unacked.packets.borrow().capacity() == 0,
            "retained session queues"
        );
        let substream = &s.crypto_stream.substreams[PacketNumberSpace::InitialData.idx()];
        assert!(
            s.reader.borrow().is_none()
                && s.crypto_stream.conn.borrow().is_none()
                && !s.close_watchdog.is_running()
                && substream.send_buffer.borrow().interval_deque.container.capacity() == 0
                && s.framer.encrypter(EncryptionLevel::Initial).is_none(),
            "retained socket or handshake state"
        );
        let released = |st: &Stream| st.send_buffer.borrow().interval_deque.container.capacity() == 0;
        assert!(
            s.write_blocked_streams.borrow().priority_write_scheduler.stream_infos.is_empty()
                && st.sequencer.borrow().buffered_frames.blocks.is_empty()
                && st.io.pending_consumed.get() == 0
                && released(&st)
                && released(&next)
                && st.handle_buffered_data_bytes() == 0,
            "retained stream data"
        );
        assert_eq!(view, payload[..view.len()], "borrowed view overwritten");
        st.mark_consumed(view.len() as u64);
        assert_eq!(st.peek(0).err(), s.error(), "missing connection error after unread FIN");
        assert_eq!(st.write_err().err(), s.error(), "drain should fail after discard");
        s.close().await;
    })
    .await;
}

#[test]
fn test_session_initialization() {
    let conn = QuicConnection::new(QuicheRandom::new(None).unwrap(), ConnectionID::new(b"12345678"), TimeTicks::now())
        .unwrap();
    let sent = conn.sent.clone();
    let u = &sent.unacked;
    assert!(
        conn.visitor.borrow().upgrade().is_none()
            && conn.framer.data_producer.borrow().is_none()
            && u.packets.borrow().capacity() == 0
            && conn.framer.encrypter(EncryptionLevel::Initial).is_some()
            && conn.framer.decrypter(EncryptionLevel::Initial).is_some(),
        "unexpected connection constructor state"
    );
    let config = initialize_quic_config();
    let uni = config.max_unidirectional_streams.send_value;
    let params =
        ClientSessionParams { pool: None, key: empty_session_key(), socket: None, require_confirmation: false };
    let s = Session::construct_session(conn, config, EXPECTED_UNIDIRECTIONAL_STATIC_STREAMS, params);
    assert!(
        same_object(s.control_frame_manager.delegate.borrow().upgrade().as_ref(), Some(&s))
            && s.config().max_unidirectional_streams.send_value == uni + EXPECTED_UNIDIRECTIONAL_STATIC_STREAMS,
        "session construction omitted static streams or the control frame manager"
    );
    s.initialize(None).unwrap();
    assert!(
        same_object(s.connection.visitor.borrow().upgrade().as_ref(), Some(&s))
            && s.framer.data_producer.borrow().as_ref().is_some_and(|p| p.upgrade().is_some())
            && u.packets.borrow().capacity() == 64
            && u.packets.borrow().empty()
            && s.max_undecryptable_packets.get() == s.config().max_undecryptable_packets,
        "session initialization did not bind its connection"
    );
    for n in 1..=64 {
        s.sent.send_test_packet(n, EncryptionLevel::Initial, s.start(), 1200, &[], false);
    }
    assert!(
        u.packets.borrow().capacity() == 64 && u.packets.borrow().size() == 64 && u.largest_sent.get() == 64,
        "initial packet capacity"
    );
}
