// Rust translation of internal/quiche/quic/core/quic_connection_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::quic_packet_flusher_test::*;
use super::quic_packets_test::*;
use super::quic_sent_packet_manager_test::{ack_frame, ping};
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;
use crate::internal::net::base::{ERR_CONNECTION_CLOSED, ERR_IO_PENDING};

pub(super) const APP: EncryptionLevel = EncryptionLevel::Application;
const APP_SPACE: PacketNumberSpace = PacketNumberSpace::ApplicationData;

pub(super) fn null() -> TimeTicks {
    TimeTicks::default()
}

fn padding(value: u64) -> QuicFrame<'static> {
    QuicFrame { typ: F_PADDING, value, ..Default::default() }
}

pub(super) fn stream_frame(id: u32, offset: u64, data: &[u8], fin: bool) -> QuicFrame<'static> {
    QuicFrame {
        typ: F_STREAM,
        id,
        offset,
        data_length: data.len() as u16,
        data: data.to_vec().into(),
        fin,
        ..Default::default()
    }
}

fn path_challenge(data: &[u8]) -> QuicFrame<'static> {
    QuicFrame { typ: F_PATH_CHALLENGE, data: data.to_vec().into(), ..Default::default() }
}

/// The close frame held by `result`.
#[track_caller]
pub(super) fn close_of<T: std::fmt::Debug>(result: Result<T, QuicError>) -> ConnectionError {
    let err = result.unwrap_err();
    err.connection().unwrap_or_else(|| panic!("not a ConnectionError: {err:?}")).clone()
}

fn initial_encrypter() -> PacketCrypter {
    create_initial_obfuscators(&ConnectionID::new(b"abcdefgh")).unwrap().0
}

/// `packetBuilder{serializedPacket{packetNumber: number, packetNumberLength: 1}}`
fn sealed_packet(number: u64, fate: SerializedPacketFate, wire: Vec<u8>) -> PacketBuilder {
    let mut packet = SerializedPacket::new(number, 1, wire, false);
    packet.encryption_level = APP;
    packet.fate = fate;
    PacketBuilder {
        framer: None,
        random: None,
        limit: 0,
        max_plaintext_size: 0,
        frames: Vec::new(),
        size: 0,
        packet,
        pending_padding_bytes: 0,
        needs_full_padding: false,
        next_transmission_type: TransmissionType::NotRetransmission,
        latched_hard_max_packet_length: 0,
        header: PacketHeader::default(),
        fast_path: false,
        err: None,
        delegate: None,
        now: null(),
    }
}

impl Session {
    fn next_control_frame(&self) -> Option<QuicFrame<'static>> {
        self.control_frame_manager.next_frame()
    }

    fn control_frame_count(&self) -> usize {
        self.control_frame_manager.control_frames.borrow().size()
    }
}

#[test]
fn test_early_undecryptable_packet_pto() {
    for reordered in [true, false] {
        let s = active_test_session();
        s.crypto_stream.state.set(HandshakeState::HandshakeStart);
        s.sent.handshake_finished.set(false);
        s.framer.remove_encrypter(APP);
        s.framer.remove_decrypter(APP);
        s.encryption_level.set(EncryptionLevel::Initial);
        s.crypto_stream.encryption_established.set(false);
        s.install_initial_crypters(&ConnectionID::new(b"abcdefgh")).unwrap();
        let now = s.start();
        let crypto = QuicFrame { typ: F_CRYPTO, data_length: 2, data: vec![1, 2].into(), ..Default::default() };
        s.sent.send_test_packet(1, EncryptionLevel::Initial, now, 1234, &[crypto], false);
        s.set_retransmission_alarm(now);
        let normal = s.retransmission_alarm.get();
        assert_eq!(normal - now, INITIAL_RTT * 3, "unexpected initial timer");
        let received = |now| {
            s.last_received_packet_info.set(ReceivedPacketInfo { receipt_time: now, now, ..Default::default() });
        };
        received(now);
        s.connection.on_undecryptable_packet(&[0xe0], EncryptionLevel::Handshake, false).unwrap();
        let due = now + ALARM_GRANULARITY;
        assert_eq!(s.next_alarm(null()), due, "did not expedite retransmission");
        if reordered {
            s.on_new_encryption_key_available(EncryptionLevel::Handshake, initial_encrypter()).unwrap();
            let level = boring_level(EncryptionLevel::Handshake);
            s.crypto_stream.set_read_secret(level, TLS_AES_128_GCM_SHA256, &[0; 32]).unwrap();
            s.maybe_process_undecryptable_packets(now).unwrap();
            assert!(
                s.undecryptable_packets.borrow().is_empty() && s.next_alarm(null()) == normal,
                "stale first probe {:?}",
                s.next_alarm(null())
            );
            continue;
        }
        s.fire_alarms(due, None).unwrap();
        assert!(
            s.stats.pto_count.get() == 1 && s.sent.pending_timer_transmission_count.get() != 0,
            "no first probe"
        );
        // A new send consumes the probe credit. The second undecryptable
        // datagram must not advance the timer again.
        s.sent.send_test_packet(3, EncryptionLevel::Initial, due, 1234, &[ping()], false);
        s.sent.consecutive_pto.set(0);
        s.set_retransmission_alarm(due);
        let normal = s.retransmission_alarm.get();
        assert!(!normal.is_null() && normal > due + ALARM_GRANULARITY, "probe timer {normal:?}");
        received(due);
        s.connection.on_undecryptable_packet(&[0x40], APP, false).unwrap();
        assert_eq!(s.next_alarm(null()), normal, "expedited more than the first PTO");
    }
}

#[test]
fn test_connection_close_dispatch_order() {
    for mode in ["send", "silent", "remote", "buffer-busy"] {
        let s = active_test_session();
        s.set_writer(&if mode == "buffer-busy" { busy_writer() } else { held_writer() });
        let req = Rc::new(TestStreamRequest::default());
        let rv = s.try_create_stream(req.clone());
        assert!(
            rv.err() == Some(QuicError::Net(ERR_IO_PENDING)) && s.num_pending_stream_requests() == 1,
            "request did not enter stream queue"
        );
        let later = s.start() + sec(1);
        s.ping_manager.alarm.set(later);
        let retire = s.peer_issued_cid_manager.borrow().retire_connection_id_alarm.clone();
        retire.set(later);
        let mut frame = new_connection_close_frame(Q_INTERNAL_ERROR, 0, "first error", 0);
        frame.remote = mode == "remote";
        s.fail(frame.clone().into(), mode == "silent");
        s.fail(new_connection_close_frame(Q_NO_ERROR, 0, "second error", 0).into(), true);
        assert!(req.result.borrow().is_none(), "stream request was canceled inside the failing callback");
        let packets = s.close_connection(s.start());
        assert_eq!(packets.len(), (mode == "send") as usize, "unexpected number of close datagrams ({mode})");
        assert!(
            s.writer().is_none() && s.ping_manager.alarm.get().is_null() && !retire.is_set(),
            "connection retained writer or alarms"
        );
        let result = req.result.borrow_mut().take().expect("stream request survived teardown");
        assert_eq!(result.err(), Some(QuicError::Net(ERR_CONNECTION_CLOSED)));
        assert_eq!(s.connection_error(), frame, "lost original failure");
    }
}

#[test]
fn test_connection_receive_stats() {
    let s = active_test_session();
    let stats = s.get_stats();
    let initial = s.sent.rtt.borrow().initial.in_microseconds();
    assert!(
        stats.first_decrypted_packet.get() == NO_PACKET_NUMBER
            && stats.min_rttus.get() == initial
            && stats.srtt_us.get() == initial
            && stats.egress_mtu.get() == s.max_packet_length() as u64,
        "before first packet: {stats:?}"
    );
    let packet = s.peer_packet(
        5,
        &[
            QuicFrame { typ: F_DATA_BLOCKED, offset: 1, ..Default::default() },
            QuicFrame { typ: F_PATH_RESPONSE, data: b"12345678"[..].into(), ..Default::default() },
        ],
    );
    for _ in 0..2 {
        s.process_udp_packet(&packet, s.start(), s.start()).unwrap();
    }
    let stats = s.get_stats();
    assert!(
        stats.first_decrypted_packet.get() == 5
            && stats.packets_received.get() == 2
            && stats.packets_processed.get() == 2
            && stats.packets_dropped.get() == 1
            && stats.bytes_received.get() == 2 * packet.len() as u64
            && stats.blocked_frames_received.get() == 1
            && stats.num_path_response_received.get() == 1
            && stats.ingress_mtu.get() == packet.len() as u64,
        "duplicate packet: {stats:?}"
    );
    let unissued = PacketHeader {
        form: PacketHeaderFormat::IetfShortHeaderPacket,
        destination_connection_id: ConnectionID::new(b"unissued"),
        ..Default::default()
    };
    assert!(
        !s.connection.on_unauthenticated_public_header(&unissued) && stats.packets_dropped.get() == 2,
        "invalid client CID"
    );
}

#[test]
fn test_ack_post_processing_with_queued_ack() {
    let s = active_test_session();
    let mut info = s.last_received_packet_info.get();
    info.decrypted_level = APP;
    s.last_received_packet_info.set(info);
    s.creator.packet.borrow_mut().has_ack = true;
    s.post_process_after_ack_frame(false).expect("packet builder still owns its ACK");
    s.creator.packet.borrow_mut().has_ack = false;
    let err = close_of(s.post_process_after_ack_frame(false));
    assert_eq!(err.internal, Q_PROTOCOL_VIOLATION, "missing opportunistic ACK check");
}

#[test]
fn test_retry_undecryptable_packet() {
    for arrival in [false, true] {
        let s = active_test_session();
        s.crypto_stream.state.set(HandshakeState::HandshakeStart);
        let mut wire = s.peer_packet(8, &[ping(), padding(2)]);
        let decrypter = s.framer.decrypter(APP).unwrap();
        s.framer.remove_decrypter(APP);
        s.encryption_level.set(EncryptionLevel::Initial);
        let receipt = s.start();
        s.process_udp_packet(&wire, receipt, receipt).unwrap();
        assert_eq!(s.undecryptable_packets.borrow().len(), 1, "missing packet before key installation");
        // The caller can reuse the receive buffer while the packet waits.
        let stats = s.get_stats();
        assert!(
            stats.bytes_received.get() == wire.len() as u64
                && stats.packets_received.get() == 1
                && stats.packets_processed.get() == 0
                && stats.undecryptable_packets_received_before_handshake_complete.get() == 1
                && stats.ingress_mtu.get() == 0,
            "undecryptable packet stats: {stats:?}"
        );
        wire[0] ^= 0xff;
        s.install_decrypter(APP, decrypter);
        let now = s.process_undecryptable_packets_alarm.get();
        assert!(!now.is_null(), "missing decrypter alarm");
        if arrival {
            // An initial-level connection cannot retry yet. The next successfully
            // processed datagram must drain the queue even without another alarm.
            s.fire_alarms(now, None).unwrap();
            assert!(
                s.undecryptable_packets.borrow().len() == 1 && s.process_undecryptable_packets_alarm.get().is_null(),
                "early alarm consumed pending packet"
            );
            s.encryption_level.set(APP);
            let next = s.peer_packet(7, &[ping(), padding(2)]);
            s.process_udp_packet(&next, now, now).unwrap();
        } else {
            s.encryption_level.set(APP);
            s.fire_alarms(now, None).unwrap();
        }
        let received = s.received.borrow();
        let m = &received.received_packet_managers[APP_SPACE.idx()];
        assert!(
            s.process_undecryptable_packets_alarm.get().is_null()
                && s.undecryptable_packets.borrow().is_empty()
                && m.frame.largest_acked == 8
                && m.time_largest_observed == receipt
                && !(arrival && m.is_awaiting_packet(7)),
            "bad replay state {arrival} {} {:?}",
            m.frame.largest_acked,
            m.time_largest_observed
        );
        let stats = s.get_stats();
        assert!(
            stats.packets_processed.get() == stats.packets_received.get()
                && stats.ingress_mtu.get() == wire.len() as u64,
            "replayed packet stats: {stats:?}"
        );
    }
}

#[tokio::test]
async fn test_stop_sending_on_zombie() {
    let s = active_test_session();
    s.on_max_streams_frame(&QuicFrame { typ: F_MAX_STREAMS_BIDIRECTIONAL, stream_count: 1, ..Default::default() });
    let st = s.open_stream().await.unwrap();
    let now = TimeTicks::now();
    st.on_stream_frame(&QuicFrame { typ: F_STREAM, fin: true, ..Default::default() }).unwrap();
    assert_eq!(st.peek_region(0).err(), Some(QuicError::Eof));
    st.write_or_buffer_data(b"reply", true).unwrap();
    s.connection.on_can_write(now).unwrap();
    assert!(st.is_zombie() && st.is_waiting_for_acks(), "no outstanding FIN");
    let stop = QuicFrame { typ: F_STOP_SENDING, id: st.id, value: 0x10c, ..Default::default() };
    s.process_frame(APP, &stop, now).unwrap();
    assert!(
        st.rst_sent.get() && !st.is_waiting_for_acks() && s.stream_map.borrow().is_empty(),
        "zombie retained after STOP_SENDING"
    );
    let f = s.next_control_frame().unwrap();
    assert!(f.typ == F_RST_STREAM && f.value == stop.value && f.offset == 5, "bad reset {f:?}");
    s.process_frame(APP, &stop, now).unwrap();
    assert_eq!(s.control_frame_count(), 1, "duplicate STOP_SENDING");
    s.on_ack_frame(APP, 1, &ack_frame(1, &[(1, 2)]), now + sec(1), now + sec(1)).unwrap();
}

#[test]
fn test_invalid_stream_control_frame() {
    let s = active_test_session();
    let now = TimeTicks::now();
    let window_update = Q_WINDOW_UPDATE_RECEIVED_ON_READ_UNIDIRECTIONAL_STREAM;
    for (typ, id, code, detail) in [
        (F_STOP_SENDING, MAX_QUIC_STREAM_ID, Q_INVALID_STREAM_ID, "Received STOP_SENDING for an invalid stream"),
        (F_STREAM, MAX_QUIC_STREAM_ID, Q_INVALID_STREAM_ID, "Received data for an invalid stream"),
        (F_RST_STREAM, MAX_QUIC_STREAM_ID, Q_INVALID_STREAM_ID, "Received data for an invalid stream"),
        (F_STOP_SENDING, 3, Q_INVALID_STREAM_ID, "Received STOP_SENDING for a read-only stream"),
        (F_RST_STREAM, 2, Q_INVALID_STREAM_ID, "Received RESET_STREAM for a write-only stream"),
        (F_MAX_STREAM_DATA, 3, window_update, "WindowUpdateFrame received on READ_UNIDIRECTIONAL stream."),
    ] {
        let err = close_of(s.process_frame(APP, &QuicFrame { typ, id, ..Default::default() }, now));
        assert!(
            err.internal == code && err.reason == detail.as_bytes() && s.stream_map.borrow().is_empty(),
            "frame {typ:#x} on {id} got {err:?}"
        );
    }
    let update = QuicFrame { typ: F_MAX_STREAM_DATA, id: MAX_QUIC_STREAM_ID, offset: 16 << 20, ..Default::default() };
    s.process_frame(APP, &update, now).unwrap();
    assert_eq!(s.flow_controller.send_window_offset.get(), 16 << 20, "connection window");
}

/// Pending streams enter through QuicSession just as they do on HTTP/3.
/// The test decoder deliberately leaves application bytes in the sequencer.
#[derive(Default)]
pub(super) struct PendingStreamVisitor {
    pub(super) stream: RefCell<Option<Rc<Stream>>>,
    pub(super) stream_type: Cell<u64>,
    pub(super) calls: Rc<Cell<i32>>,
}

impl PartialApplication for PendingStreamVisitor {
    fn on_stream_reset(&self, _: &Rc<Stream>) {}
    fn maybe_bundle_opportunistically(&self) {}
    fn process_read_unidirectional_pending_stream(
        &self,
        typ: u64,
        stream: &Rc<Stream>,
    ) -> Result<Option<OnDataAvailable>, QuicError> {
        *self.stream.borrow_mut() = Some(stream.clone());
        self.stream_type.set(typ);
        if !matches!(typ, 0 | 2 | 3) {
            return Ok(None);
        }
        let calls = self.calls.clone();
        Ok(Some(Rc::new(move || {
            calls.set(calls.get() + 1);
            Ok(())
        })))
    }
}

struct DatagramApplication {
    session: Rc<Session>,
    received: RefCell<Vec<String>>,
}

impl PartialApplication for DatagramApplication {
    fn on_datagram_received(&self, data: &[u8]) -> Result<(), QuicError> {
        if !self.session.should_last_packet_instigate_acks.get() {
            return Err(QuicError::new("datagram delivered before ACK scheduling"));
        }
        self.received.borrow_mut().push(String::from_utf8(data.to_vec()).unwrap());
        if data == b"stop" {
            return Err(ConnectionError::new(Q_HTTP_FRAME_ERROR.0, "stop").into());
        }
        Ok(())
    }
}

#[test]
fn test_datagram_delivery() {
    let s = active_test_session();
    let frame = |payload: &'static str| QuicFrame {
        typ: F_EXTENSION_DATAGRAM_V99,
        data: payload.as_bytes().into(),
        ..Default::default()
    };
    s.receive_test_frames(1, &[frame("no application")]).unwrap();
    let app = s.set_application(DatagramApplication { session: s.clone(), received: RefCell::default() });
    s.receive_test_frames(2, &[frame("first"), frame("last")]).unwrap();
    let err = close_of(s.receive_test_frames(3, &[frame("stop"), frame("unreachable")]));
    assert!(err.internal == Q_HTTP_FRAME_ERROR && err.application && err.code == 0x106, "datagram close = {err:?}");
    assert_eq!(*app.0.received.borrow(), ["first", "last", "stop"], "received datagrams");
}

#[test]
fn test_pending_stream_activity() {
    let s = active_test_session();
    s.set_application(PendingStreamVisitor::default());
    s.receive_test_frames(1, &[stream_frame(3, 0, &[0x40], false)]).unwrap();
    assert_eq!(s.ping_manager.alarm.get(), s.start() + PING_TIMEOUT, "no ping for pending stream");
    s.receive_test_frames(2, &[stream_frame(3, 1, &[0], false)]).unwrap();
    assert!(s.ping_manager.alarm.get().is_null(), "ping for static stream");
    let stream = s.create_stream(0);
    assert!(s.should_keep_connection_alive(), "inactive bidirectional stream");
    stream.fin_sent.set(true);
    stream.fin_received.set(true);
    s.stream_draining(&stream);
    assert!(
        s.get_num_active_streams() == 0 && s.should_keep_connection_alive(),
        "outgoing draining stream must keep the client session alive"
    );
    s.notify_session_going_away();
    assert!(s.should_keep_connection_alive(), "GOAWAY stopped keep-alive before the outgoing stream closed");
    stream.close_write_side();
    stream.close_read_side();
    assert!(
        s.num_outgoing_draining_streams.get() == 0 && !s.should_keep_connection_alive(),
        "closed stream kept the session alive"
    );
}

#[test]
fn test_close_packet_with_ack() {
    for l in [EncryptionLevel::EarlyData, APP] {
        let s = active_test_session();
        if l == EncryptionLevel::EarlyData {
            s.framer.set_encrypter(l, s.framer.encrypter(APP).unwrap());
            s.framer.install_decrypter(l, s.framer.decrypter(APP).unwrap());
            s.framer.remove_encrypter(APP);
            s.framer.remove_decrypter(APP);
        }
        s.record_test_packet(APP_SPACE, 8, null());
        let e = Rc::new(ConnectionError {
            code: 0x103,
            application: true,
            reason: b"test close".to_vec(),
            internal: Q_IETF_GQUIC_ERROR_MISSING,
            ..Default::default()
        });
        s.fail(QuicError::Connection(e.clone()), false);
        let packets = s.send_connection_close_packet(&e, s.start());
        assert_eq!(packets.len(), 1, "close datagrams");
        let k = test_peer_framer_of(&s);
        let p = k.read_packet(&packets[0]);
        assert!(p.h.get_encryption_level() == l && p.remaining.is_none(), "unexpected close level {l}");
        let frames = s.framer.test_frames(&p.plain.unwrap(), l);
        let close = frames.last().unwrap();
        let c = close.close.as_ref().unwrap();
        assert!(close.typ == F_APPLICATION_CLOSE && c.code == 0x103 && c.reason == b"test close", "{c:?}");
        if l == APP {
            assert!(frames.len() == 2 && frames[0].typ == F_ACK, "{frames:?}");
            assert_eq!(largest_acked(frames[0].ack.as_ref().unwrap()), 8);
        } else {
            assert_eq!(frames.len(), 1, "{frames:?}");
        }
    }
}

/// A packet with no room left.
#[track_caller]
fn fill_packet<'a>(f: &'a ScopedPacketFlusher<'_>) -> &'a CurrentPacket {
    let p = f.packet_at_level(APP).expect("missing full packet");
    assert!(p.add_frame(&padding(u64::MAX), TransmissionType::NotRetransmission), "missing full packet");
    assert_eq!(p.borrow().bytes_free(), 0, "expected full packet");
    p
}

#[test]
fn test_opportunistic_ack_after_full_packet() {
    let s = active_test_session();
    s.record_test_packet(APP_SPACE, 23, s.start() + ms(1));
    let m = || {
        let received = s.received.borrow();
        let m = &received.received_packet_managers[APP_SPACE.idx()];
        (m.ack_timeout.is_null(), m.updated, m.last_sent_largest_acked)
    };
    let writer = held_writer();
    s.set_writer(&writer);
    let f = s.connection.scoped_packet_flusher(s.start());
    let p = fill_packet(&f);
    s.connection.maybe_bundle_opportunistically(p, TransmissionType::NotRetransmission, s.start());
    assert!(p.borrow().has_ack && m() == (true, false, 23), "full packet did not flush before the ACK retry");
    f.submit(Some(&writer)).unwrap();
    assert!(writer.pending_len() == 1 && s.buffered_packets.borrow().size() == 1, "full packet");
    let (_, frames) = s.read_application_frames(&writer.take_pending());
    assert!(frames.len() == 1 && frames[0].typ == F_PADDING, "unexpected first packet {frames:?}");
    writer.complete_write();
    s.write_if_not_blocked(Some(&writer), s.start()).unwrap();
    assert_eq!(writer.pending_len(), 1, "second packet");
    let (_, frames) = s.read_application_frames(&writer.take_pending());
    assert!(
        frames.len() == 1
            && frames[0].typ == F_ACK
            && largest_acked(frames[0].ack.as_ref().unwrap()) == 23
            && m() == (true, false, 23),
        "missing deferred ACK {frames:?}"
    );
}

#[test]
fn test_opportunistic_ack_deferred_at_probe_limit() {
    let s = active_test_session();
    let writer = busy_writer();
    s.set_writer(&writer);
    s.sent.pending_timer_transmission_count.set(1);
    let deadline = s.start() + ms(1);
    s.record_test_packet(APP_SPACE, 23, deadline);
    s.ack_alarm.set(deadline);
    let updated = || s.received.borrow().received_packet_managers[APP_SPACE.idx()].updated;

    // The probe can bypass a blocked writer once. Flushing the full
    // packet spends that allowance before the ACK can start a new one.
    let f = s.connection.scoped_packet_flusher(s.start());
    let p = fill_packet(&f);
    s.connection.maybe_bundle_opportunistically(p, TransmissionType::NotRetransmission, s.start());
    f.submit(Some(&writer)).unwrap();
    assert!(
        updated()
            && s.ack_timeout_of(APP_SPACE) == deadline
            && s.received.borrow().received_packet_managers[APP_SPACE.idx()].last_sent_largest_acked
                == NO_PACKET_NUMBER
            && s.ack_alarm.get() == deadline
            && s.sent.pending_timer_transmission_count.get() == 0
            && writer.pending_len() == 0
            && s.buffered_packets.borrow().size() == 1
            && writer.packet.get(),
        "ACK or blocked packet lost"
    );
    writer.complete_write();
    s.write_if_not_blocked(Some(&writer), s.start()).unwrap();
    assert_eq!(writer.pending_len(), 1, "expected queued probe");
    let (_, frames) = s.read_application_frames(&writer.take_pending());
    assert!(frames.len() == 1 && frames[0].typ == F_PADDING, "unexpected probe {frames:?}");
    writer.complete_write();
    s.fire_alarms(deadline, Some(&writer)).unwrap();
    assert_eq!(writer.pending_len(), 1, "expected deferred ACK");
    let (_, frames) = s.read_application_frames(&writer.take_pending());
    assert!(
        frames.len() == 1
            && frames[0].typ == F_ACK
            && largest_acked(frames[0].ack.as_ref().unwrap()) == 23
            && !updated()
            && s.ack_alarm.get().is_null(),
        "missing deferred ACK {frames:?}"
    );
}

#[test]
fn test_close_ack_after_full_packet() {
    let s = active_test_session();
    s.set_writer(&held_writer());
    s.record_test_packet(APP_SPACE, 17, null());
    let f = s.connection.scoped_packet_flusher(s.start());
    fill_packet(&f);
    f.prepare_for_connection_close();
    let e = Rc::new(new_connection_close_frame(Q_INTERNAL_ERROR, 0, "closing", 0));
    s.fail(QuicError::Connection(e.clone()), false);
    let packets = s.send_connection_close_packet(&e, s.start());
    assert_eq!(packets.len(), 2, "close datagrams");
    let (_, full) = s.read_application_frames(&packets[0]);
    let (_, last) = s.read_application_frames(&packets[1]);
    assert!(
        full.len() == 1
            && full[0].typ == F_PADDING
            && last.len() == 2
            && last[0].typ == F_ACK
            && largest_acked(last[0].ack.as_ref().unwrap()) == 17
            && last[1].typ == F_CONNECTION_CLOSE,
        "missing ACK after flushing full packet {full:?} {last:?}"
    );
}

#[test]
fn test_closing_flight_across_encryption_levels() {
    let max_ranges = MAX_ACK_RANGES as u64;
    let levels = [EncryptionLevel::Initial, EncryptionLevel::Handshake, EncryptionLevel::EarlyData];
    for application_error in [false, true] {
        let s = active_test_session();
        s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
        s.sent.handshake_finished.set(false);
        for level in levels {
            s.framer.set_encrypter(level, s.framer.encrypter(APP).unwrap());
            s.framer.install_decrypter(level, s.framer.decrypter(APP).unwrap());
        }
        // Reserve a whole packet for the largest application-space ACK.
        for (space, ranges) in s.received.borrow_mut().received_packet_managers.iter_mut().zip([32, 96, max_ranges]) {
            for i in max_ranges - ranges + 1..=max_ranges {
                space.record_packet_received(&PacketHeader { packet_number: i << 20, ..Default::default() }, s.start());
            }
        }
        let mut e = new_connection_close_frame(Q_INTERNAL_ERROR, 0, vec![b'x'; MAX_ERROR_STRING_LENGTH], 0);
        if application_error {
            e = ConnectionError {
                code: 0x103,
                application: true,
                reason: b"application detail".to_vec(),
                internal: Q_IETF_GQUIC_ERROR_MISSING,
                ..Default::default()
            };
        }
        let e = Rc::new(e);
        s.fail(QuicError::Connection(e.clone()), false);
        s.buffered_packets.borrow_mut().push_back(b"obsolete".to_vec());
        let datagrams = s.send_connection_close_packet(&e, s.start());
        assert!(
            datagrams.len() >= 2
                && s.buffered_packets.borrow().empty()
                && s.coalesced_packet.borrow().length == 0
                && !s.creator.has_pending_frames(),
            "incomplete close flight {}",
            datagrams.len()
        );
        let k = test_peer_framer_of(&s);
        let (mut acks, mut closes) = ([0; LEVEL_COUNT], [0; LEVEL_COUNT]);
        let (mut prior, mut pn) = (EncryptionLevel::Initial, 0);
        for datagram in datagrams {
            let mut wire = Some(datagram);
            while let Some(packet) = wire {
                let p = k.read_packet(&packet);
                wire = p.remaining;
                let l = p.h.get_encryption_level();
                assert!(l >= prior && p.h.packet_number > pn, "close order {prior} {l} {pn} {}", p.h.packet_number);
                (prior, pn) = (l, p.h.packet_number);
                for f in s.framer.test_frames(&p.plain.unwrap(), l) {
                    match f.typ {
                        F_PADDING => {}
                        F_ACK => {
                            assert!(
                                l != EncryptionLevel::EarlyData
                                    && closes[l as usize] == 0
                                    && largest_acked(f.ack.as_ref().unwrap()) == max_ranges << 20,
                                "unexpected closing ACK {l}"
                            );
                            acks[l as usize] += 1;
                        }
                        F_CONNECTION_CLOSE | F_APPLICATION_CLOSE => {
                            closes[l as usize] += 1;
                            let close = f.close.as_ref().unwrap();
                            if application_error && matches!(l, EncryptionLevel::Initial | EncryptionLevel::Handshake) {
                                assert!(
                                    f.typ == F_CONNECTION_CLOSE && close.code == 0xc && close.reason.is_empty(),
                                    "revealed application error {l} {close:?}"
                                );
                            } else {
                                assert!(
                                    close.application == application_error && close.code == e.code,
                                    "wrong close {l} {close:?}"
                                );
                            }
                        }
                        typ => panic!("unexpected frame {typ:#x}"),
                    }
                }
            }
        }
        assert_eq!((acks, closes), ([1, 1, 0, 1], [1; LEVEL_COUNT]));
    }
}

#[test]
fn test_close_after_full_ack() {
    let s = active_test_session();
    let max_ranges = MAX_ACK_RANGES as u64;
    for i in 1..=max_ranges {
        s.record_test_packet(APP_SPACE, i << 20, null());
    }
    let e = Rc::new(new_connection_close_frame(Q_INTERNAL_ERROR, 0, vec![0; MAX_ERROR_STRING_LENGTH], 0));
    s.fail(QuicError::Connection(e.clone()), false);
    let packets = s.send_connection_close_packet(&e, s.start());
    assert_eq!(packets.len(), 2, "close datagrams");
    assert!(
        s.stats.packets_sent.get() == 2 && s.stats.bytes_sent.get() == (packets[0].len() + packets[1].len()) as u64,
        "missing terminal packet accounting"
    );
    let peer = test_peer_framer_of(&s);
    for (packet, typ) in packets.iter().zip([F_ACK, F_CONNECTION_CLOSE]) {
        let p = peer.read_packet(packet);
        assert!(p.h.get_encryption_level() == APP && p.remaining.is_none(), "close packet");
        let frames = s.framer.test_frames(&p.plain.unwrap(), APP);
        assert!(frames.len() == 1 && frames[0].typ == typ, "unexpected frames {frames:?}");
        match typ {
            F_ACK => assert_eq!(largest_acked(frames[0].ack.as_ref().unwrap()), max_ranges << 20),
            _ => assert_eq!(frames[0].close.as_ref().unwrap().code, e.code),
        }
    }
}

#[test]
fn test_coalesced_packet_queue() {
    let s = active_test_session();
    // Two handshake packets without a decrypter followed by valid 1-RTT.
    // Only the next header is inspected before the first decryption attempt.
    let first = unhex("e00000000100000100");
    let last = s.peer_packet(19, &[ping(), padding(2)]);
    let full = [&first[..], &first, &last].concat();
    let mut info = s.last_received_packet_info.get();
    info.length = full.len() as u64;
    s.last_received_packet_info.set(info);
    assert!(
        !s.framer.process_packet(&full).unwrap() && s.framer.error_code.get() == Q_DECRYPTION_FAILURE,
        "missing key"
    );
    let q = &s.received_coalesced_packets;
    let stats = &s.stats;
    assert!(
        q.borrow().size() == 1
            && stats.num_coalesced_packets_received.get() == 1
            && stats.num_coalesced_packets_processed.get() == 0
            && q.borrow().front()[..] == full[first.len()..],
        "tail was not queued during header processing"
    );
    assert!(s.maybe_process_coalesced_packets(s.start()).unwrap(), "coalesced packet processing");
    let info = s.last_received_packet_info.get();
    assert!(
        q.borrow().empty()
            && stats.num_coalesced_packets_received.get() == 2
            && stats.num_coalesced_packets_processed.get() == 1
            && info.packet_number == 19
            && info.length == full.len() as u64,
        "unexpected queue or metadata"
    );
    // A malformed or differently addressed tail is ignored.
    for tail in [vec![0], unhex("e00000000101ff000100")] {
        assert!(
            !s.framer.process_packet(&[&first[..], &tail].concat()).unwrap()
                && q.borrow().empty()
                && stats.num_coalesced_packets_received.get() == 2,
            "invalid coalesced header was queued"
        );
    }
}

#[test]
fn test_flush_before_queued_receive() {
    for mode in ["coalesced", "undecryptable"] {
        let s = active_test_session();
        let now = s.start();
        let mut packet = s.peer_packet(2, &[ping(), padding(2)]);
        let f = s.connection.scoped_packet_flusher(now);
        let p = f.packet_at_level(APP).unwrap();
        assert!(p.add_frame(&ping(), TransmissionType::NotRetransmission), "missing pending frame");
        if mode == "coalesced" {
            s.connection.on_coalesced_packet(&packet);
            packet[0] = 0; // the UDP reader is free to reuse the original datagram
            assert!(
                s.maybe_process_coalesced_packets(now).unwrap()
                    && s.stats.num_coalesced_packets_received.get() == 1
                    && s.stats.num_coalesced_packets_processed.get() == 1
                    && s.received_coalesced_packets.borrow().empty(),
                "coalesced packet"
            );
        } else {
            s.queue_undecryptable_packet(&packet, APP);
            s.maybe_process_undecryptable_packets(now).unwrap();
            assert!(
                s.undecryptable_packets.borrow().is_empty() && s.stats.packets_processed.get() == 1,
                "previously undecryptable packet"
            );
        }
        assert!(
            !s.creator.has_pending_frames() && s.stats.packets_sent.get() == 1,
            "did not serialize the previous packet before the next receive"
        );
        f.clear();
    }
}

#[test]
fn test_ack_cancels_pto_while_writer_busy() {
    let s = active_test_session();
    let mut now = s.start();
    s.sent.send_test_packet(1, APP, now, 100, &[ping()], false);
    s.creator.packet_number.set(1);
    s.set_retransmission_alarm(now);
    assert!(!s.retransmission_alarm.get().is_null(), "PTO not armed");
    let writer = busy_writer();
    s.set_writer(&writer);
    let ack = QuicFrame { typ: F_ACK, ack: Some(Box::new(ack_frame(1, &[(1, 2)]))), ..Default::default() };
    let pkt = s.peer_packet(1, &[ack]);
    now += ms(20);
    s.process_udp_packet(&pkt, now, now).unwrap();
    assert!(
        !s.pending_retransmission_alarm.get()
            && s.retransmission_alarm.get().is_null()
            && !s.sent.unacked.has_in_flight_packets()
            && writer.packet.get(),
        "stale alarm after final ACK"
    );
}

#[test]
fn test_path_response_precedes_due_ack() {
    let s = active_test_session();
    let writer = held_writer();
    s.set_writer(&writer);
    let now = s.start();
    let earliest = || s.received.borrow().get_earliest_ack_timeout();
    s.process_udp_packet(&s.peer_packet(1, &[ping(), padding(2)]), now, now).unwrap();
    assert!(
        s.ack_alarm.get() > now && s.ack_alarm.get() == earliest() && !writer.is_write_blocked(),
        "missing delayed ACK"
    );
    // OnPathChallengeFrame adds the first response while processing
    // the packet. The flusher appends the now-due ACK to that response.
    let second = s.peer_packet(2, &[path_challenge(b"abcdefgh"), path_challenge(b"12345678")]);
    s.process_udp_packet(&second, now, now).unwrap();
    assert!(
        s.ack_alarm.get().is_null()
            && earliest().is_null()
            && writer.pending_len() == 1
            && s.buffered_packets.borrow().empty(),
        "expected one response with a bundled ACK"
    );
    let (_, frames) = s.read_application_frames(&writer.take_pending());
    assert!(
        frames.len() == 3
            && frames[0].typ == F_PADDING
            && frames[1].typ == F_PATH_RESPONSE
            && *frames[1].data == *b"abcdefgh"
            && frames[2].typ == F_ACK
            && largest_acked(frames[2].ack.as_ref().unwrap()) == 2,
        "unexpected response {frames:?}"
    );
}

#[test]
fn test_response_writer_owns_pending_datagram() {
    let s = active_test_session();
    let writer = held_writer();
    s.set_writer(&writer);
    let now = s.start();
    let deliver = |pn, data: &[u8]| {
        let pkt = s.peer_packet(pn, &[path_challenge(data)]);
        s.process_udp_packet(&pkt, now, now).unwrap();
        assert!(
            !s.creator.flusher_attached.get() && !s.pending_retransmission_alarm.get(),
            "response flusher not released"
        );
    };
    deliver(1, b"12345678");
    assert!(
        writer.is_write_blocked() && writer.pending_len() == 1 && s.buffered_packets.borrow().empty(),
        "missing first response"
    );
    let sent = writer.take_pending();
    deliver(2, b"abcdefgh");
    let in_flight = {
        let batch = writer.batch.borrow();
        batch.packets[batch.next].clone()
    };
    assert!(
        writer.pending_len() == 0 && s.buffered_packets.borrow().empty() && in_flight == sent,
        "second receive overwrote outstanding datagram"
    );
    writer.complete_write();
    s.write_if_not_blocked(Some(&writer), now).unwrap();
    assert!(
        writer.pending_len() == 1 && s.buffered_packets.borrow().empty(),
        "expected an ACK after releasing the writer"
    );
    // AddPaddedFrameWithRetry cannot start a packet on the blocked path.
    // The second challenge still elicits an ACK, but no delayed response.
    let (_, frames) = s.read_application_frames(&writer.take_pending());
    assert!(
        frames.len() == 1 && frames[0].typ == F_ACK && largest_acked(frames[0].ack.as_ref().unwrap()) == 2,
        "unexpected frames after writer release: {frames:?}"
    );
}

#[test]
fn test_can_write_and_order() {
    let s = active_test_session();
    s.send_alarm.set(s.start() + sec(1));
    assert!(
        !s.can_write(HAS_RETRANSMITTABLE_DATA, s.start()) && s.can_write(NO_RETRANSMITTABLE_DATA, s.start()),
        "pacing should not block an ACK-only packet"
    );
    s.sent.pending_timer_transmission_count.set(1);
    assert!(s.can_write(HAS_RETRANSMITTABLE_DATA, s.start()), "paced PTO");
    s.framer.is_processing_packet.set(true);
    s.framer.set_encrypter(EncryptionLevel::Initial, s.framer.encrypter(APP).unwrap());
    assert!(!s.can_write(NO_RETRANSMITTABLE_DATA, s.start()), "wrote while processing Initial");
    s.sent.unacked.largest_sent.set(9);
    let mut old = sealed_packet(8, SerializedPacketFate::DiscardPacket, Vec::new());
    let err = close_of(s.connection.write_packet(&mut old, s.start()));
    assert!(err.internal == Q_INTERNAL_ERROR && err.reason == b"Packet written out of order.", "{err:?}");
}

#[test]
fn test_serialized_packet_fate() {
    use SerializedPacketFate::*;
    let s = active_test_session();
    s.coalesced_packet.borrow_mut().limit = s.max_packet_length() as u16;
    assert_eq!(s.get_serialized_packet_fate(EncryptionLevel::Initial), DiscardPacket, "stale Initial in 1-RTT mode");
    s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
    // The visitor and the sent packet manager update in distinct callbacks.
    assert!(
        s.is_handshake_complete()
            && !s.is_handshake_confirmed()
            && !s.should_detect_path_degrading()
            && !s.should_detect_blackhole(),
        "connection used the packet manager's confirmation state"
    );
    assert_eq!(s.get_serialized_packet_fate(APP), CoalescePacket, "handshake not confirmed");
    s.sent.handshake_finished.set(false);
    s.crypto_stream.state.set(HandshakeState::HandshakeConfirmed);
    assert!(
        s.should_detect_path_degrading() && s.should_detect_blackhole(),
        "confirmation did not reach the path detectors"
    );
    s.coalesced_packet.borrow_mut().length = 8;
    assert_eq!(s.get_serialized_packet_fate(APP), CoalescePacket, "overtook a coalesced packet");
    s.coalesced_packet.borrow_mut().length = 0;
    assert_eq!(s.get_serialized_packet_fate(APP), SendToWriter, "empty coalescer after confirmation");
    s.buffered_packets.borrow_mut().push_back(b"older".to_vec());
    assert_eq!(s.get_serialized_packet_fate(APP), BufferPacket, "overtook a buffered packet");
    s.buffered_packets.borrow_mut().pop_front();
    *s.err.borrow_mut() = Some(QuicError::Closed);
    assert_eq!(s.get_serialized_packet_fate(APP), DiscardPacket, "sent after close");
}

#[test]
fn test_send_control_frame_immediately_flushes_ping() {
    let s = active_test_session();
    let f = s.connection.scoped_packet_flusher(s.start());
    let p = f.packet_at_level(APP).unwrap();
    assert!(s.send_control_frame(p, &ping()), "PING rejected");
    assert!(
        !s.creator.has_pending_frames()
            && s.stats.ping_frames_sent.get() == 1
            && s.coalesced_packet.borrow().direct.is_some(),
        "PING was not serialized in SendControlFrame"
    );
    assert!(!f.flush().unwrap().is_empty(), "PING datagram");
}

#[test]
fn test_probe_retransmission() {
    let s = active_test_session();
    let st = s.create_stream(0);
    st.send_buffer.borrow_mut().save_stream_data(b"abcdefghi");
    st.send_buffer.borrow_mut().on_stream_data_consumed(9);
    st.fin_sent.set(true);
    st.fin_outstanding.set(true);
    assert!(st.send_buffer.borrow_mut().on_stream_data_acked(3, 3).1, "ACK");
    s.control_frame_manager.write_or_buffer_window_update(INVALID_STREAM_ID, 16 << 20);
    let control = s.next_control_frame().expect("control");
    s.control_frame_manager.on_control_frame_sent(&control);
    let frames = [stream_frame(0, 0, b"abcdefghi", true), control.clone(), ping()]; // no control frame ID
    s.sent.send_test_packet(1, APP, s.start(), 100, &frames, false);
    s.creator.packet_number.set(1);
    s.set_retransmission_alarm(s.start());
    let now = s.retransmission_alarm.get();
    let writer = held_writer();
    s.set_writer(&writer);
    s.fire_alarm(AlarmSlot::RetransmissionSlot, now, Some(&writer)).unwrap();
    assert!(
        s.coalescing_done.get() && writer.pending_len() == 1 && !s.in_probe_time_out.get(),
        "post-handshake PTO should go directly to the writer"
    );
    let (h, frames) = s.read_application_frames(&writer.take_pending());
    assert!(h.packet_number == 3 && frames.len() == 3, "probe {frames:?}");
    {
        let info = s.sent.unacked.get_transmission_info(h.packet_number);
        assert!(
            info.transmission_type == TransmissionType::PtoRetransmission
                && info.frames.len() == 3
                && info.frames[2].control_id == control.control_id,
            "missing control frame ID"
        );
    }
    let (a, b, f) = (&frames[0], &frames[1], &frames[2]);
    assert!(
        a.typ == F_STREAM
            && a.offset == 0
            && !a.fin
            && *a.data == *b"abc"
            && b.typ == F_STREAM
            && b.offset == 6
            && b.fin
            && *b.data == *b"ghi"
            && f.typ == F_MAX_DATA
            && f.offset == control.offset,
        "frames {frames:?}"
    );
    assert!(
        !s.control_frame_manager.willing_to_write()
            && s.streams_with_pending_retransmission.borrow().empty()
            && s.sent.unacked.get_transmission_info(1).state == SentPacketState::PtoRetransmitted,
        "PTO altered loss queues"
    );
    st.send_buffer.borrow_mut().on_stream_data_acked(0, 9);
    st.fin_lost.set(true);
    let flusher = s.connection.scoped_packet_flusher(now);
    let record = FrameRecord { typ: F_STREAM, length: 9, fin: true, ..Default::default() };
    let retransmit = || st.retransmit_stream_data(&flusher, &record, TransmissionType::PtoRetransmission);
    // The first probe used its transmission token. A second write must
    // wait for its completion even when only the FIN is outstanding.
    assert!(
        !retransmit() && flusher.current().borrow().frames.is_empty() && st.fin_lost.get(),
        "second probe passed a blocked writer"
    );
    writer.complete_write();
    assert!(retransmit(), "FIN-only probe");
    {
        let only_fin = flusher.current().borrow();
        assert!(
            only_fin.frames.len() == 1
                && only_fin.frames[0].fin
                && only_fin.frames[0].offset == 9
                && only_fin.frames[0].data_length == 0,
            "FIN-only probe {:?}",
            only_fin.frames
        );
    }
    assert!(st.fin_lost.get(), "a FIN-only probe must not consume a pending loss retransmission");
    flusher.clear();
}

#[test]
fn test_coalesced_handshake_probe() {
    let s = active_test_session();
    s.sent.handshake_finished.set(false);
    s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
    let mut now = s.start();
    let send = |level, now, size, frame| {
        s.sent.send_test_packet(s.creator.next_sending_packet_number(), level, now, size, &[frame], false);
        s.creator.packet_number.set(s.creator.next_sending_packet_number());
    };
    for l in [EncryptionLevel::Initial, EncryptionLevel::Handshake] {
        s.framer.set_encrypter(l, s.framer.encrypter(APP).unwrap());
        let body = b"handshake bytes";
        let mut b = s.crypto_stream.substreams[get_packet_number_space(l).idx()].send_buffer.borrow_mut();
        b.save_stream_data(body);
        b.on_stream_data_consumed(body.len() as u64);
        drop(b);
        send(l, now, 1200, QuicFrame { typ: F_CRYPTO, ..stream_frame(0, 0, body, false) });
        now += ms(1);
    }
    let st = s.create_stream(0);
    let body = [0; 1024];
    st.send_buffer.borrow_mut().save_stream_data(&body);
    st.send_buffer.borrow_mut().on_stream_data_consumed(body.len() as u64);
    send(APP, now, 1100, stream_frame(0, 0, &body, false));
    s.set_retransmission_alarm(now);
    now = s.retransmission_alarm.get();
    // The flight above includes a Handshake packet. The first-send
    // notification has already been delivered for this synthetic peer.
    s.handshake_packet_sent.set(true);
    s.creator.set_max_packet_length(450);
    let writer = held_writer();
    s.set_writer(&writer);
    s.fire_alarm(AlarmSlot::RetransmissionSlot, now, Some(&writer)).unwrap();
    assert!(writer.pending_len() == 1 && !s.in_probe_time_out.get(), "missing handshake probe");
    let wire = writer.take_pending();
    assert_eq!(wire.len(), 450, "partial coalescing");
    let k = test_peer_framer_of(&s);
    let mut wire = Some(wire);
    for l in [EncryptionLevel::Initial, EncryptionLevel::Handshake, APP] {
        k.install_decrypter(l, s.framer.encrypter(l).unwrap());
        let p = k.read_packet(&wire.expect("missing packet"));
        let mut frames = s.framer.test_frames(&p.plain.unwrap(), l);
        frames.retain(|f| f.typ != F_PADDING);
        let info = s.sent.unacked.get_transmission_info(p.h.packet_number);
        assert!(
            info.transmission_type == TransmissionType::PtoRetransmission
                && p.h.get_encryption_level() == l
                && frames.len() == 1
                && !frames[0].data.is_empty(),
            "missing retransmission {l} {frames:?}"
        );
        wire = p.remaining;
    }
    assert!(wire.is_none(), "unexpected trailing packet");
    let states = [1, 2, 3].map(|pn| s.sent.unacked.get_transmission_info(pn).state);
    assert_eq!(
        states,
        [SentPacketState::PtoRetransmitted, SentPacketState::PtoRetransmitted, SentPacketState::Outstanding],
        "partially retransmitted packet is no longer outstanding"
    );
}

#[test]
fn test_reduced_early_data_limits() {
    let rejected = "Server rejected 0-RTT, aborting because ";
    for (name, which, limit, was_rejected, code, message) in [
        (
            "accepted",
            0,
            2,
            false,
            Q_ZERO_RTT_RESUMPTION_LIMIT_REDUCED,
            "new bidirectional limit 2 decreases the current limit: 10".to_string(),
        ),
        (
            "rejected",
            1,
            2,
            true,
            Q_ZERO_RTT_REJECTION_LIMIT_REDUCED,
            format!("{rejected}new unidirectional limit 2 decreases the current limit: 10"),
        ),
        (
            "used",
            0,
            0,
            true,
            Q_ZERO_RTT_UNRETRANSMITTABLE,
            format!("{rejected}new bidirectional initial stream limit 0 is less than current open streams: 1"),
        ),
        (
            "uni",
            3,
            100,
            true,
            Q_ZERO_RTT_UNRETRANSMITTABLE,
            format!("{rejected}new stream max data 100 for stream 2 is less than currently used: 500"),
        ),
        (
            "bidi",
            2,
            1000,
            true,
            Q_ZERO_RTT_REJECTION_LIMIT_REDUCED,
            format!("{rejected}new stream max data 1000 decreases current limit: 6291456"),
        ),
        (
            "connection",
            4,
            999,
            true,
            Q_ZERO_RTT_UNRETRANSMITTABLE,
            "Server rejected 0-RTT. Aborting because the client received session flow control send window: 999, \
             which is below currently used: 1000"
                .to_string(),
        ),
        (
            "connection-reduced",
            4,
            1001,
            false,
            Q_ZERO_RTT_RESUMPTION_LIMIT_REDUCED,
            "new session max data 1001 decreases current limit: 15728640".to_string(),
        ),
        ("larger", 4, 16000000, true, Q_NO_ERROR, String::new()),
    ] {
        let s = active_test_session();
        s.attempted_zero_rtt.set(true);
        let mut p = TransportParameters::new(true);
        p.initial_max_stream_data_bidi_remote.value = 6 << 20;
        p.initial_max_stream_data_uni.value = 6 << 20;
        p.initial_max_streams_bidi.value = 10;
        p.initial_max_streams_uni.value = 10;
        p.initial_max_data.value = 15 << 20;
        let manager = s.ietf_stream_id_manager.borrow().clone();
        for m in [&manager.bidirectional, &manager.unidirectional] {
            m.outgoing_max_streams.set(10);
        }
        for m in [&manager.bidirectional, &manager.unidirectional] {
            let st = s.create_stream(m.get_next_outgoing_stream_id());
            st.flow_controller.bytes_sent.set(500);
            s.flow_controller.bytes_sent.add(500);
        }
        let limits = [
            &mut p.initial_max_streams_bidi,
            &mut p.initial_max_streams_uni,
            &mut p.initial_max_stream_data_bidi_remote,
            &mut p.initial_max_stream_data_uni,
            &mut p.initial_max_data,
        ];
        limits.into_iter().nth(which).unwrap().value = limit;
        Session::process_transport_parameters(&s, &p, true).unwrap();
        s.was_zero_rtt_rejected.set(was_rejected);
        let result = s.on_config_negotiated();
        if code == Q_NO_ERROR {
            result.unwrap();
            assert_eq!(s.flow_controller.send_window_offset.get(), limit);
            continue;
        }
        let err = close_of(result);
        assert_eq!((err.internal, String::from_utf8(err.reason).unwrap()), (code, message), "{name}");
    }
}

#[test]
fn test_pending_stream_type() {
    for (prefix, typ, reset, fail) in [
        (&[0][..], 0, true, true),
        (&[0x40, 2], 2, true, true),
        (&[0x80, 0, 0, 3], 3, true, true),
        (&[0xc0, 0, 0, 0, 0, 0, 0, 3], 3, true, true),
        (&[0x40], 0, true, false),
        (&[0x80], 0, false, false),
        (&[], 0, false, false),
    ] {
        let s = active_test_session();
        let v = s.set_application(PendingStreamVisitor::default());
        let mut frames = vec![stream_frame(3, 0, prefix, !reset)];
        if reset {
            frames.push(QuicFrame {
                typ: F_RST_STREAM,
                id: 3,
                offset: prefix.len() as u64,
                value: 0x102,
                ..Default::default()
            });
        }
        let result = s.receive_test_frames(1, &frames);
        if !fail {
            result.unwrap();
            s.assert_no_error();
            assert!(
                v.0.stream.borrow().is_none()
                    && s.pending_stream_map.borrow().empty()
                    && s.stream_map.borrow().is_empty(),
                "incomplete prefix {prefix:x?}"
            );
            continue;
        }
        assert!(v.0.stream.borrow().is_some() && v.0.stream_type.get() == typ, "prefix {prefix:x?}");
        assert_eq!(close_of(result).internal, Q_HTTP_CLOSED_CRITICAL_STREAM, "type {typ}");
    }
}

#[test]
fn test_static_stream_fin_in_type_frame() {
    for typ in [0u8, 2, 3] {
        for payload in [&[][..], &[4, 0]] {
            let s = active_test_session();
            let v = s.set_application(PendingStreamVisitor::default());
            let data = [&[typ], payload].concat();
            s.receive_test_frames(1, &[stream_frame(3, 0, &data, true)]).unwrap();
            let st = v.0.stream.borrow().clone().expect("missing stream");
            assert!(
                st.is_static.get()
                    && v.0.calls.get() == 1
                    && st.fin_received.get()
                    && s.pending_stream_map.borrow().empty()
                    && st.sequencer.borrow().num_bytes_consumed() == 1,
                "pending FIN was lost or replayed {typ} {}",
                v.0.calls.get()
            );
            assert_eq!(
                s.stats.num_total_pending_streams.get() != 0,
                !st.pending_duration.get().is_zero(),
                "pending stream clock"
            );
            assert_eq!(*st.get_readable_region(), *payload, "payload {typ}");
            st.mark_consumed(payload.len() as u64);
            assert!(
                !st.read_side_closed.get()
                    && same_object(s.stream(3).as_ref(), Some(&st))
                    && st.sequencer.borrow().is_closed(),
                "consuming final bytes removed the static stream {typ}"
            );
            s.assert_no_error();
            let err = close_of(s.receive_test_frames(2, &[stream_frame(3, data.len() as u64, &[], true)]));
            assert!(
                err.internal == Q_INVALID_STREAM_ID && err.reason == b"Attempt to close a static stream",
                "later FIN on type {typ}: {err:?}"
            );
        }
    }
}

#[test]
fn test_split_stream_type() {
    let s = active_test_session();
    let v = s.set_application(PendingStreamVisitor::default());
    s.receive_test_frames(1, &[stream_frame(3, 0, &[0x40], false)]).unwrap();
    let pending = {
        let map = s.pending_stream_map.borrow();
        map.value(map.find(&3).expect("missing pending stream")).0.clone()
    };
    assert!(
        v.0.stream.borrow().is_none()
            && pending.sequencer.borrow().num_bytes_consumed() == 0
            && pending.flow_controller.bytes_consumed.get() == 0,
        "consumed partial type"
    );
    pending.creation_time.set(s.start() - ms(1));
    s.receive_test_frames(2, &[stream_frame(3, 1, &[2, 3, 4], false)]).unwrap();
    let st = v.0.stream.borrow().clone().unwrap();
    assert!(
        Rc::ptr_eq(&st, &pending)
            && v.0.stream_type.get() == 2
            && v.0.calls.get() == 1
            && s.stats.num_total_pending_streams.get() == 1
            && s.pending_stream_map.borrow().empty()
            && same_object(s.stream(3).as_ref(), Some(&st))
            && st.sequencer.borrow().num_bytes_consumed() == 2
            && st.flow_controller.bytes_consumed.get() == 2
            && s.flow_controller.bytes_consumed.get() == 2,
        "type {} {}",
        v.0.stream_type.get(),
        v.0.calls.get()
    );
    assert!(!st.sequencer.borrow().level_triggered, "QPACK receive stream uses edge-triggered notifications");
    assert_eq!(*st.get_readable_region(), [3, 4]);
    st.mark_consumed(2);
}

#[test]
fn test_unknown_stream_bundles_before_next_frame() {
    for paced in [false, true] {
        for first in [false, true] {
            let s = active_test_session();
            s.set_application(PendingStreamVisitor::default());
            let writer = held_writer();
            s.set_writer(&writer);
            if paced {
                s.send_alarm.set(s.start() + sec(1));
            }
            let stream = stream_frame(3, 0, &[0x21], false);
            let challenge = path_challenge(b"12345678");
            let mut recv = [challenge, stream];
            let (mut ack, mut stop, mut response) = (2, 3, 1);
            if first {
                recv.reverse();
                (ack, stop, response) = (1, 2, 3);
            }
            s.receive_test_frames(1, &recv).unwrap();
            assert_eq!(writer.pending_len(), 1, "missing response");
            let (_, frames) = s.read_application_frames(&writer.take_pending());
            assert!(
                frames.len() == 4
                    && frames[0].typ == F_PADDING
                    && frames[ack].typ == F_ACK
                    && largest_acked(frames[ack].ack.as_ref().unwrap()) == 1
                    && frames[stop].typ == F_STOP_SENDING
                    && frames[stop].id == 3
                    && frames[stop].value == 0x103
                    && frames[response].typ == F_PATH_RESPONSE
                    && *frames[response].data == *b"12345678"
                    && !s.control_frame_manager.has_buffered_frames()
                    && paced != s.send_alarm.get().is_null(),
                "paced={paced} stream first={first} frames={frames:?}"
            );
        }
    }
}

#[test]
fn test_stop_sending_bundles_before_next_frame() {
    for paced in [false, true] {
        for first in [false, true] {
            let (s, decoder, st) = decoder_write_session();
            if paced {
                s.send_alarm.set(s.start() + sec(1));
            }
            let stop = QuicFrame { typ: F_STOP_SENDING, id: st.id, value: 0x10c, ..Default::default() };
            let mut recv = [path_challenge(b"12345678"), stop];
            if first {
                recv.reverse();
            }
            s.receive_test_frames(1, &recv).unwrap();
            let writer = s.writer().unwrap();
            assert_eq!(writer.pending_len(), 1, "missing response");
            let (_, mut frames) = s.read_application_frames(&writer.take_pending());
            assert!(
                frames.len() >= 4 && frames[0].typ == F_PADDING,
                "paced={paced} STOP_SENDING first={first} frames={frames:?}"
            );
            frames.remove(0);
            let response = frames.remove(if first { frames.len() - 1 } else { 0 });
            assert!(
                response.typ == F_PATH_RESPONSE
                    && *response.data == *b"12345678"
                    && frames[0].typ == F_ACK
                    && largest_acked(frames[0].ack.as_ref().unwrap()) == 1,
                "incorrect ACK or PATH_RESPONSE order {first} {frames:?}"
            );
            // A paced decoder write stays buffered. The reset can still be
            // appended to a packet carrying an ACK.
            if paced {
                assert!(
                    frames.len() == 2 && decoder.buffered_data_bytes() == 2 && !s.send_alarm.get().is_null(),
                    "lost paced decoder write {frames:?}"
                );
            } else {
                assert!(
                    frames.len() == 3
                        && frames[1].typ == F_STREAM
                        && frames[1].id == decoder.id
                        && *frames[1].data == *b"\x03\x80",
                    "missing decoder stream before reset {frames:?}"
                );
            }
            let reset = frames.last().unwrap();
            assert!(
                reset.typ == F_RST_STREAM
                    && reset.id == st.id
                    && reset.value == 0x10c
                    && reset.offset == 0
                    && !s.control_frame_manager.has_buffered_frames(),
                "RESET_STREAM did not follow in this packet {reset:?}"
            );
        }
    }
}

#[test]
fn test_reset_stream_bundles_window_update_before_next_frame() {
    for mask in 0..16u64 {
        let (first, paced, late) = (mask & 1 != 0, mask & 2 != 0, mask & 4 != 0);
        let offset = mask >> 3;
        let (s, decoder, st) = decoder_write_session();
        s.get_next_outgoing_bidirectional_stream_id();
        st.fin_sent.set(true);
        st.close_write_side();
        if paced {
            s.send_alarm.set(s.start() + sec(1));
        }
        // Keep exactly half the receive window available. A reset with
        // one more byte triggers MAX_DATA, an empty reset does not.
        let fc = &s.flow_controller;
        fc.bytes_consumed.set(fc.receive_window_size.get() / 2);
        fc.highest_received_byte_offset.set(fc.bytes_consumed.get());
        let flag = || Rc::new(Cell::new(false));
        let (cancelled, notified, bundled) = (flag(), flag(), flag());
        if late {
            st.close_read_side();
        } else {
            let (notified, handle) = (notified.clone(), st.clone());
            let on_data_available: OnDataAvailable = Rc::new(move || {
                notified.set(handle.read_side_closed.get() && handle.rst_received.get());
                Ok(())
            });
            st.attach_proxy_handle(on_data_available, Rc::new(|| {}));
        }
        let reset = {
            let (cancelled, st) = (cancelled.clone(), st.clone());
            move |stream: &Rc<Stream>| {
                cancelled.set(Rc::ptr_eq(stream, &st) && !st.rst_received.get() && !st.read_side_closed.get());
            }
        };
        let write = {
            let (cancelled, bundled, decoder) = (cancelled.clone(), bundled.clone(), decoder.clone());
            move || {
                bundled.set(true);
                if cancelled.get() {
                    decoder.write_or_buffer_data(&[3, 0x40], false).unwrap();
                }
            }
        };
        s.set_application(BundleApplication {
            write: RefCell::new(Some(Box::new(write))),
            reset: Some(Box::new(reset)),
        });
        let reset = QuicFrame { typ: F_RST_STREAM, id: st.id, value: 0x10c, offset, ..Default::default() };
        let mut recv = [path_challenge(b"12345678"), reset];
        if first {
            recv.reverse();
        }
        s.receive_test_frames(1, &recv).unwrap();
        let writer = s.writer().unwrap();
        assert_eq!(writer.pending_len(), 1, "missing response {mask}");
        let (_, mut frames) = s.read_application_frames(&writer.take_pending());
        assert!(
            cancelled.get() != late
                && notified.get() != late
                && bundled.get() == (offset != 0)
                && !s.control_frame_manager.has_buffered_frames()
                && frames.len() >= 2
                && frames[0].typ == F_PADDING,
            "stream reset or control write state {mask} {cancelled:?} {notified:?} {bundled:?} {frames:?}"
        );
        frames.remove(0);
        let response = frames.remove(if first { frames.len() - 1 } else { 0 });
        assert!(
            response.typ == F_PATH_RESPONSE && *response.data == *b"12345678",
            "PATH_RESPONSE out of order {mask} {frames:?}"
        );
        if offset == 0 {
            assert!(frames.is_empty(), "unexpected window update at threshold {mask} {frames:?}");
            continue;
        }
        let last = frames.last().unwrap();
        assert!(
            frames.len() >= 2
                && frames[0].typ == F_ACK
                && largest_acked(frames[0].ack.as_ref().unwrap()) == 1
                && last.typ == F_MAX_DATA
                && last.offset == fc.receive_window_size.get() + fc.bytes_consumed.get(),
            "missing ACK or MAX_DATA {mask} {frames:?}"
        );
        if !late && !paced {
            assert!(
                frames.len() == 3
                    && frames[1].typ == F_STREAM
                    && frames[1].id == decoder.id
                    && *frames[1].data == *b"\x03\x40",
                "missing decoder cancellation before MAX_DATA {mask} {frames:?}"
            );
        } else {
            assert!(
                frames.len() == 2 && (late || decoder.buffered_data_bytes() == 2),
                "unexpected decoder state {mask} {frames:?}"
            );
        }
    }
}

#[test]
fn test_unknown_pending_stream() {
    for fin in [true, false] {
        let s = active_test_session();
        let v = s.set_application(PendingStreamVisitor::default());
        let body = [stream_frame(3, 0, &[0x21], fin)];
        s.receive_test_frames(1, &body).unwrap();
        let stream = v.0.stream.borrow().clone().expect("missing stream");
        assert!(v.0.stream_type.get() == 0x21 && v.0.calls.get() == 0, "type {:#x}", v.0.stream_type.get());
        s.receive_test_frames(2, &body).unwrap();
        let f = s.next_control_frame().expect("missing STOP_SENDING");
        assert!(
            f.typ == F_STOP_SENDING && f.id == 3 && f.value == 0x103 && s.control_frame_count() == 1,
            "missing STOP_SENDING {f:?}"
        );
        let retained = || {
            (
                s.pending_stream_map.borrow().contains(&3),
                s.stream_map.borrow().len(),
                s.locally_closed_streams_highest_offset.borrow().len(),
            )
        };
        if !fin {
            assert_eq!(retained(), (true, 0, 0), "closed pending stream too early");
            s.receive_test_frames(3, &[stream_frame(3, 1, b"discarded", true)]).unwrap();
            assert_eq!(
                (stream.flow_controller.bytes_consumed.get(), s.flow_controller.bytes_consumed.get()),
                (10, 10),
                "window"
            );
        }
        assert_eq!(retained(), (false, 0, 0), "pending stream retained");
    }
}

#[test]
fn test_network_timeouts() {
    let s = active_test_session();
    s.crypto_stream.state.set(HandshakeState::HandshakeStart);
    s.silent_idle_timeout.set(false);
    let (handshake, idle) = {
        let config = s.config();
        (config.max_time_before_crypto_handshake, config.max_idle_time_before_crypto_handshake)
    };
    s.set_network_timeouts(handshake, idle);
    *s.undecryptable_packets.borrow_mut() = vec![UndecryptablePacket {
        packet: vec![1, 2].into(),
        encryption_level: EncryptionLevel::Handshake,
        packet_info: ReceivedPacketInfo::default(),
    }];
    let d = &s.idle_network_detector;
    let check = |now, code, silent, detail: &str| {
        d.set_alarm();
        let e = close_of(s.fire_alarms(now, None));
        assert!(e.timeout() && s.silent.get() == silent && e.internal == code, "timeout {e:?}, {silent}");
        assert_eq!(String::from_utf8(e.reason).unwrap(), detail);
    };
    check(
        s.start() + sec(10),
        Q_NETWORK_IDLE_TIMEOUT,
        false,
        "No recent network activity after 10s. Timeout:4s num_undecryptable_packets: 1 {[ENCRYPTION_HANDSHAKE, 2]}",
    );
    d.on_packet_received(s.start() + sec(7));
    check(
        s.start() + sec(10) + TimeDelta::from_microseconds(1),
        Q_HANDSHAKE_TIMEOUT,
        false,
        "Handshake timeout expired after 10000001us. Timeout:10s num_undecryptable_packets: 1 {[ENCRYPTION_HANDSHAKE, 2]}",
    );
    s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
    let idle = s.config().idle_network_timeout();
    s.set_network_timeouts(INFINITE_DURATION, idle);
    s.silent_idle_timeout.set(true);
    let last_received = d.time_of_last_received_packet.get();
    let now = last_received + sec(29);
    let detail = "No recent network activity after 29s. Timeout:29s";
    check(now, Q_NETWORK_IDLE_TIMEOUT, true, detail);
    s.sent.consecutive_pto.set(1);
    check(now, Q_NETWORK_IDLE_TIMEOUT, false, detail);
    s.sent.consecutive_pto.set(0);
    let st = s.create_stream(0);
    st.creation_time.set(now - ms(50));
    let streams = ", num_active_streams: 1, num_pending_streams: 0, num_outgoing_draining_streams: 0 \
                   {0:50ms;0,0,0,0;0,0}";
    check(now, Q_NETWORK_IDLE_TIMEOUT, false, &format!("{detail}{streams}"));
    s.set_ping_alarm(last_received);
    let w = held_writer();
    s.set_writer(&w);
    s.retransmission_alarm.set(s.ping_manager.alarm.get() + sec(1));
    s.fire_alarms(s.ping_manager.alarm.get(), Some(&w)).unwrap();
    assert_eq!(w.pending_len(), 0, "keep-alive while retransmitting");
    s.retransmission_alarm.set(null());
    s.set_ping_alarm(last_received);
    s.fire_alarms(s.ping_manager.alarm.get(), Some(&w)).unwrap();
    assert!(w.pending_len() == 1 && s.stats.ping_frames_sent.get() == 1, "missing keep-alive");
}

#[test]
fn test_coalesced_write_retry_status() {
    // A fully sealed packet larger than the creator's current limit
    // forces both attempts to fail. v154 sets error_code, not status.
    let s = active_test_session();
    let size = s.max_packet_length() + 1;
    let mut b = sealed_packet(1, SerializedPacketFate::CoalescePacket, vec![0; size]);
    b.has_ack_ecn = true;
    b.transmission_type = TransmissionType::LossRetransmission;
    b.bytes_not_retransmitted = size as u64 + 1;
    s.connection.write_packet(&mut b, s.start()).unwrap();
    let stats = &s.stats;
    assert!(
        s.coalesced_packet.borrow().length == 0
            && s.buffered_packets.borrow().empty()
            && !s.write_error_occurred.get()
            && stats.packets_sent.get() == 1
            && stats.bytes_sent.get() == size as u64
            && stats.num_ack_frames_sent_with_ecn.get() == 1
            && stats.packets_retransmitted.get() == 1
            && stats.bytes_retransmitted.get() == 0,
        "incorrect accounting after a second coalescing failure {stats:?}"
    );
}

#[test]
fn test_coalesced_write_flush_error() {
    let s = active_test_session();
    let mut b = sealed_packet(1, SerializedPacketFate::CoalescePacket, vec![0; 40]);
    let limit = s.max_packet_length() as u16;
    assert!(s.coalesced_packet.borrow_mut().maybe_coalesce_packet(&b, limit), "initial coalescing failed");
    // A second packet at this level needs a flush. The pending frame
    // makes SerializeCoalescedPacket fail before a retry is possible.
    s.creator.packet.borrow_mut().frames = vec![ping()];
    let close = close_of(s.connection.write_packet(&mut b, s.start()));
    assert!(close.internal == Q_FAILED_TO_SERIALIZE_PACKET && s.silent.get(), "missing serialization error {close:?}");
    assert!(
        s.stats.packets_sent.get() == 0 && s.stats.bytes_sent.get() == 0 && s.buffered_packets.borrow().empty(),
        "accounted a failed write"
    );
}

#[test]
fn test_buffered_write_owns_ciphertext() {
    let s = active_test_session();
    let mut b = sealed_packet(1, SerializedPacketFate::SendToWriter, b"first".to_vec());
    s.connection.write_packet(&mut b, s.start()).unwrap();
    // Go overwrites the builder's buffer. Here the packet took it.
    b.packet = sealed_packet(2, SerializedPacketFate::BufferPacket, b"second".to_vec()).packet;
    s.connection.write_packet(&mut b, s.start()).unwrap();
    b.encrypted_buffer.fill(b'Y');
    let c = s.coalesced_packet.borrow();
    assert!(c.direct.is_none() && c.length == 0, "buffered ciphertext was overwritten or reordered");
    assert_eq!(s.write_queued_packets(), b"first");
    assert_eq!(s.write_queued_packets(), b"second");
    assert!(s.buffered_packets.borrow().empty());
}

/// The datagram of a finished flusher.
#[track_caller]
pub(super) fn sent_wire(f: &ScopedPacketFlusher) -> Vec<u8> {
    let wire = f.flush().unwrap();
    assert!(!wire.is_empty(), "missing datagram");
    wire
}
