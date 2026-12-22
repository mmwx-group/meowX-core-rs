// Rust translation of internal/quiche/quic/core/quic_packet_flusher_test.go (naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use sha2::{Digest, Sha256};

use super::quic_packet_creator_test::*;
use super::quic_packets_test::*;
use super::quic_sent_packet_manager_test::ack_frame;
use super::quic_session_pool_test::*;
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::tls_handshaker_test::*;
use super::*;
use crate::internal::base::*;

#[test]
fn test_http3_write_or_buffer_body() {
    let s = active_test_session();
    *s.creator.server_id.borrow_mut() = ConnectionID::new(b"abcdefgh");
    s.framer.set_encrypter(EncryptionLevel::Application, creator_keys());
    let st = s.create_stream(0);
    let header = [0u8, 1, 2, 3];
    let body: Vec<u8> = (0..3455).map(|i| (header.len() + i) as u8).collect();

    let outer = s.scoped_stream_flusher();
    let inner = s.scoped_stream_flusher();
    st.write_or_buffer_body(&header, &body, true).unwrap();
    drop(inner);
    let now = TimeTicks::now();
    let wire = s.connection.on_can_write(now).unwrap();
    assert!(wire.is_empty(), "inner flush serialized packet");
    drop(outer);
    // The same request was passed directly to the pinned packet creator:
    // G 0 1250 1 0 0 -1 2 0 0 4 0 16777216 0 4 3455 1 16777216
    for (i, want) in [
        "1246.cc60b1f02240533281b33fdd35eb071990a6e38f84fbfb34717a926e9cd66994",
        "1250.33c0af033ce60230393e6e635def98b381e1330cb4fd30b4d3f4f326ce14ae4e",
        "1051.adaba9f281874dd1215050dca9a65fe072cf8a2217a14c0dc1040737db5b0c82",
    ]
    .into_iter()
    .enumerate()
    {
        let wire = s.connection.on_can_write(now).unwrap();
        assert_eq!(format!("{}.{}", wire.len(), hex_encode(&Sha256::digest(&wire))), want, "packet {i}");
        assert_eq!(s.flusher.continuing.get(), i < 2, "wrong ConsumeData continuation {i}");
    }
    assert!(st.fin_outstanding.get() && st.fin_sent.get(), "write not consumed");
    assert!(st.handle_buffered_data_bytes() == 0 && !s.has_stream_writes(), "write not consumed");
    let later = now + ms(1);
    s.on_ack_frame(EncryptionLevel::Application, 1, &ack_frame(3, &[(1, 4)]), later, later).unwrap();
    let b = st.send_buffer.borrow();
    assert!(
        !st.is_waiting_for_acks() && b.size() == 0 && b.stream_bytes_outstanding == 0,
        "coalesced spans or FIN left unacked"
    );
}

#[derive(Default)]
pub(super) struct BundleApplication {
    pub(super) write: RefCell<Option<Box<dyn FnOnce()>>>,
    pub(super) reset: Option<Box<dyn Fn(&Rc<Stream>)>>,
}

impl PartialApplication for BundleApplication {
    fn on_stream_reset(&self, stream: &Rc<Stream>) {
        if let Some(reset) = &self.reset {
            reset(stream);
        }
    }

    fn maybe_bundle_opportunistically(&self) {
        let write = self.write.borrow_mut().take();
        if let Some(write) = write {
            write();
        }
    }
}

pub(super) fn decoder_write_session() -> (Rc<Session>, Rc<Stream>, Rc<Stream>) {
    let s = active_test_session();
    s.set_writer(&held_writer());
    let decoder = Stream::new(6, &s, true);
    decoder.static_type.set(3);
    s.activate_stream(&decoder);
    let st = s.create_stream(0);
    let d = decoder.clone();
    let write = move || {
        let _flush = d.scoped_packet_flusher();
        for fragment in [&[3u8][..], &[0x80]] {
            d.write_or_buffer_data(fragment, false).unwrap();
        }
    };
    s.set_application(BundleApplication { write: RefCell::new(Some(Box::new(write))), reset: None });
    (s, decoder, st)
}

pub(super) fn decoder_packet(s: &Session, alarm: bool) -> Vec<QuicFrame<'static>> {
    let writer = s.writer().unwrap();
    if alarm {
        s.on_ack_alarm(Some(&writer), s.start()).unwrap();
    } else {
        s.connection.write_if_not_blocked(Some(&writer), s.start()).unwrap();
    }
    assert_eq!(writer.pending_len(), 1, "missing datagram");
    let wire = writer.take_pending();
    let (_, frames) = s.read_application_frames(&wire);
    writer.on_write_complete(DatagramWrite { n: wire.len(), ..Default::default() }).unwrap();
    frames
}

/// The type, the stream and the data or the offset of a frame.
type Frame<'a> = (u64, u32, &'a [u8]);

fn summary<'a>(frames: &'a [QuicFrame<'static>]) -> Vec<Frame<'a>> {
    frames.iter().map(|f| (f.typ, f.id, &*f.data)).collect()
}

#[test]
fn test_decoder_write_preserves_flow_window() {
    let (s, decoder, st) = decoder_write_session();
    decoder.flow_controller.send_window_offset.set(1);
    st.write_or_buffer_data(b"outer", false).unwrap();
    let frames = decoder_packet(&s, false);
    let want: [Frame; 3] = [(F_STREAM, 6, b"\x03"), (F_STREAM_DATA_BLOCKED, 6, b""), (F_STREAM, st.id, b"outer")];
    assert_eq!(summary(&frames), want, "decoder flow control");
    assert_eq!((frames[1].offset, decoder.buffered_data_bytes()), (1, 1));
    assert!(decoder.flow_controller.update_send_window_offset(32), "decoder window not blocked");
    s.mark_connection_level_write_blocked(decoder.id);
    let frames = decoder_packet(&s, false);
    let want: [Frame; 1] = [(F_STREAM, decoder.id, b"\x80")];
    assert_eq!(summary(&frames), want, "decoder failed to resume");
    assert_eq!((frames[0].offset, decoder.buffered_data_bytes(), s.flow_controller.bytes_sent.get()), (1, 0, 7));
}

#[test]
fn test_nested_control_frame_bundles_decoder_stream() {
    let (s, decoder, _) = decoder_write_session();
    let f = s.connection.scoped_packet_flusher(s.start());
    assert!(f.packet_at_level(EncryptionLevel::Application).is_some());
    s.control_frame_manager.write_or_buffer_window_update(4, 100);
    let frames: Vec<_> = f.current().borrow().frames.iter().map(|f| (f.typ, f.id, f.offset)).collect();
    assert_eq!(
        frames,
        [(F_STREAM, decoder.id, 0), (F_MAX_STREAM_DATA, 4, 100)],
        "expected decoder instructions before MAX_STREAM_DATA"
    );
    f.clear();
}

#[test]
fn test_opportunistic_decoder_write() {
    for trigger in ["stream", "ack", "control", "stream-with-ack"] {
        let (s, decoder, st) = decoder_write_session();
        if trigger == "stream" || trigger == "stream-with-ack" {
            st.write_or_buffer_data(b"outer", false).unwrap();
        }
        if trigger == "control" {
            s.control_frame_manager.write_or_buffer_max_streams(42, false);
        }
        let has_ack = trigger == "ack" || trigger == "stream-with-ack";
        if has_ack {
            let timeout = if trigger == "ack" { s.start() } else { s.start() + ms(1) };
            s.record_test_packet(PacketNumberSpace::ApplicationData, 23, timeout);
        }
        let mut frames = decoder_packet(&s, trigger == "ack");
        if has_ack {
            assert_eq!(frames[0].typ, F_ACK, "ACK not bundled before decoder ({trigger})");
            assert!(s.received.borrow().get_earliest_ack_timeout().is_null());
            frames.remove(0);
        }
        let mut want: Vec<Frame> = vec![(F_STREAM, decoder.id, b"\x03\x80")];
        match trigger {
            "ack" => {}
            "control" => want.push((F_MAX_STREAMS_BIDIRECTIONAL, 0, b"")),
            _ => want.push((F_STREAM, st.id, b"outer")),
        }
        assert_eq!(summary(&frames), want, "{trigger}");
        assert!(
            !s.has_stream_writes() && !decoder.has_buffered_data() && s.flusher.depth.get() == 0,
            "incomplete nested write"
        );
    }
}

#[test]
fn test_packet_flush_scope_and_priority() {
    let s = active_test_session();
    let (one, two) = (s.create_stream(0), s.create_stream(4));
    let send = |st: &Stream, n: usize| st.write_or_buffer_data(&vec![0; n], false).unwrap();
    let make_packet = || -> Vec<u32> {
        let f = s.connection.scoped_packet_flusher(s.start());
        s.coalesced_packet.borrow_mut().limit = 1250;
        s.on_can_write(&f);
        let ids = f.current().borrow().frames.iter().filter(|f| f.typ == F_STREAM).map(|f| f.id).collect();
        f.clear();
        ids
    };
    // Distinct synchronous writes flush separately.
    send(&one, 10);
    send(&two, 20);
    assert_eq!(make_packet(), [one.id], "independent writes");
    assert_eq!(make_packet(), [two.id], "independent writes");
    let done = s.scoped_stream_flusher();
    send(&two, 6);
    send(&one, 9);
    drop(done);
    assert_eq!(make_packet(), [two.id, one.id], "one scope");

    // The 16000-byte priority batch matters only when a write is blocked
    // and requeued. A single active ConsumeData can exceed that threshold.
    send(&one, 36000);
    send(&two, 7);
    s.pause_stream_writes();
    for i in 0..15 {
        assert_eq!(make_packet(), [one.id], "interleaved active write at {i}");
    }
    let active = s.flusher.active.borrow().as_ref().map(|w| w.stream.id);
    assert_eq!(active, Some(one.id));
    let urgency = one.priority.get().urgency as usize;
    assert_eq!(s.write_blocked_streams.borrow().bytes_left_for_batch_write[urgency], 0, "priority accounting");
    s.pause_stream_writes();
    assert_eq!(make_packet(), [two.id, one.id], "did not yield after pacing block");
    one.reset(0x10c);
    assert!(make_packet().is_empty() && !s.has_stream_writes(), "reset resumed a partial write");
}

impl Session {
    /// recordPacketReceived with an ACK that is due at `ack_timeout`.
    pub(super) fn record_test_packet(&self, space: PacketNumberSpace, packet_number: u64, ack_timeout: TimeTicks) {
        let mut received = self.received.borrow_mut();
        let m = &mut received.received_packet_managers[space.idx()];
        m.record_packet_received(&PacketHeader { packet_number, ..Default::default() }, self.start());
        m.ack_timeout = ack_timeout;
    }

    pub(super) fn ack_timeout_of(&self, space: PacketNumberSpace) -> TimeTicks {
        self.received.borrow().received_packet_managers[space.idx()].ack_timeout
    }

    /// The bytes of a STREAM frame that is backed by the send buffer.
    pub(super) fn written_stream_data(&self, f: &QuicFrame<'_>) -> Vec<u8> {
        assert!(f.typ == F_STREAM && f.data.is_empty(), "expected a STREAM frame backed by the send buffer");
        let mut data = vec![0; f.data_length as usize];
        let mut w = QuicDataWriter::new(&mut data);
        let result = StreamFrameDataProducer::write_stream_data(self, f.id, f.offset, f.data_length as u64, &mut w);
        assert!(result == WriteStreamDataResult::WriteSuccess, "missing stream data");
        w.data().to_vec()
    }

    /// Exercise one connection flush with an optional coalescing limit. Inspect
    /// the plaintext at the receiving end, after packet protection and padding.
    #[track_caller]
    pub(super) fn pending_application_frames(&self, limit: usize, now: TimeTicks) -> Vec<QuicFrame<'static>> {
        let f = self.connection.scoped_packet_flusher(now);
        self.coalesced_packet.borrow_mut().limit = limit as u16;
        self.on_can_write(&f);
        let wire = f.flush().unwrap();
        assert!(!wire.is_empty(), "missing datagram");
        assert!(f.current().borrow().frames.is_empty(), "flusher retained the datagram");
        self.read_application_frames(&wire).1
    }

    #[track_caller]
    pub(super) fn read_application_frames(&self, wire: &[u8]) -> (PacketHeader, Vec<QuicFrame<'static>>) {
        let packet = test_peer_framer_of(self).read_packet(wire);
        assert!(
            packet.h.get_encryption_level() == EncryptionLevel::Application && packet.remaining.is_none(),
            "expected a single application packet"
        );
        let plain = packet.plain.expect("application packet did not authenticate");
        (packet.h, self.framer.test_frames(&plain, EncryptionLevel::Application))
    }
}

#[test]
fn test_flow_blocked_body() {
    for session_blocked in [false, true] {
        let s = active_test_session();
        let st = s.create_stream(0);
        let window = if session_blocked { &s.flow_controller } else { &st.flow_controller };
        window.send_window_offset.set(2);
        st.write_or_buffer_body(b"HEAD", b"body", true).unwrap();
        let frames = s.pending_application_frames(1250, s.start());
        let blocked = if session_blocked { F_DATA_BLOCKED } else { F_STREAM_DATA_BLOCKED };
        // With an active outer flusher, MaybeSendBlocked goes through
        // WriteBufferedFrames while the STREAM is still in this packet.
        assert_eq!(frames.len(), 2, "partial admission or premature FIN ({session_blocked})");
        assert!(&*frames[0].data == b"HE" && !frames[0].fin && !st.fin_sent.get() && !s.has_stream_writes());
        assert_eq!((frames[1].typ, frames[1].offset, s.stats.blocked_frames_sent.get()), (blocked, 2, 1));
        assert!(window.update_send_window_offset(12), "window not blocked");
        if !session_blocked {
            s.mark_connection_level_write_blocked(st.id);
        }
        let frames = s.pending_application_frames(1250, s.start());
        assert_eq!(frames.len(), 1, "pending write did not resume {session_blocked}");
        assert!(&*frames[0].data == b"ADbody" && frames[0].offset == 2 && frames[0].fin && st.fin_sent.get());
        assert_eq!(s.stats.blocked_frames_sent.get(), 1);
        assert_eq!(st.send_buffer.borrow().stream_bytes_written, 8);
        assert_eq!((s.flow_controller.bytes_sent.get(), st.flow_controller.bytes_sent.get()), (8, 8), "flow delta");
    }
}

#[test]
fn test_pending_retransmission_order() {
    let s = active_test_session();
    let app = EncryptionLevel::Application;
    let frames = [8u32, 0, 4].map(|id| FrameRecord { typ: F_STREAM, id, length: 1, ..Default::default() });
    for f in frames {
        let st = s.create_stream(f.id);
        st.send_buffer.borrow_mut().save_stream_data(&[f.id as u8]);
        st.send_buffer.borrow_mut().on_stream_data_consumed(1);
        s.on_frame_lost(app, f);
    }
    s.on_frame_lost(app, frames[0]);
    s.flusher.loss_fast.set(true);
    let lost = || -> Vec<u32> {
        let lost = s.streams_with_pending_retransmission.borrow();
        let mut ids = Vec::new();
        let mut it = lost.begin();
        while let Some(at) = it {
            ids.push(lost.key(at));
            it = lost.next(at);
        }
        ids
    };
    assert_eq!(lost(), [8, 0, 4], "repeat loss changed queue");
    assert!(s.on_frame_acked(app, frames[1], TimeDelta::ZERO, s.start(), false));
    assert!(lost() == [8, 4] && s.flusher.loss_fast.get(), "ack of middle entry disturbed queued retransmission");
    assert!(s.on_frame_acked(app, frames[0], TimeDelta::ZERO, s.start(), false));
    assert!(lost() == [4] && !s.flusher.loss_fast.get(), "ack of first entry left a suspended write");
    let packet = s.pending_application_frames(1250, s.start());
    assert!(packet.len() == 1 && packet[0].id == 4 && lost().is_empty(), "remaining loss was not retransmitted");
}

#[test]
fn test_retransmission_fast_path() {
    let s = active_test_session();
    let (first, next) = (s.create_stream(0), s.create_stream(4));
    let data = b"abc".repeat(700);
    first.send_buffer.borrow_mut().save_stream_data(&data);
    first.send_buffer.borrow_mut().on_stream_data_consumed(data.len() as u64);
    first.fin_sent.set(true);
    first.fin_outstanding.set(true);
    first.write_side_closed.set(true);
    let lost = FrameRecord { typ: F_STREAM, id: 0, length: data.len() as u64, fin: true, ..Default::default() };
    s.on_frame_lost(EncryptionLevel::Application, lost);
    next.write_or_buffer_data(b"after", false).unwrap();
    let mut recovered = Vec::new();
    for i in 0..3 {
        let frames = s.pending_application_frames(1250, TimeTicks::now());
        assert_eq!(frames.len(), 1, "packet {i}: expected a separate packet");
        let f = &frames[0];
        if i < 2 {
            assert!(f.id == 0 && f.fin == (i == 1) && f.offset as usize == recovered.len(), "lost range {i}");
            recovered.extend_from_slice(&f.data);
        } else {
            assert!(f.id == 4 && &*f.data == b"after", "missing new write");
        }
    }
    assert!(
        recovered == data && !first.has_pending_retransmission() && !s.flusher.loss_fast.get(),
        "bad retransmission"
    );
}

#[test]
fn test_reset_with_error() {
    for acknowledged in [false, true] {
        let s = active_test_session();
        let st = s.create_stream(0);
        let unread =
            QuicFrame { typ: F_STREAM, fin: true, data_length: 6, data: b"unread"[..].into(), ..Default::default() };
        st.on_stream_frame(&unread).unwrap();
        st.write_or_buffer_data(b"sent", true).unwrap();
        let now = TimeTicks::now();
        s.connection.on_can_write(now).unwrap();
        if acknowledged {
            let later = now + ms(1);
            s.on_ack_frame(EncryptionLevel::Application, 1, &ack_frame(1, &[(1, 2)]), later, later).unwrap();
            let stop = QuicFrame { typ: F_STOP_SENDING, id: 0, value: 0x102, ..Default::default() };
            s.process_frame(EncryptionLevel::Application, &stop, now).unwrap();
            assert!(!st.rst_sent.get(), "peer STOP_SENDING reset acknowledged bytes");
        }
        st.reset(0x10c);
        st.reset(0x10d);
        let frames = s.control_frame_manager.test_frames();
        let got: Vec<_> = frames.iter().map(|f| (f.typ, f.offset, f.value)).collect();
        assert_eq!(got, [(F_STOP_SENDING, 0, 0x10c), (F_RST_STREAM, 4, 0x10c)], "wrong reset pair");
        assert!(st.read_side_closed.get() && st.write_side_closed.get(), "not closed");
        assert!(st.rst_sent.get() && st.stop_sending_sent.get() && !st.is_waiting_for_acks(), "not closed");
    }
}

/// QuicStream::OnStreamReset only closes the read side in IETF QUIC.
/// MaybeSendStopSending tests stop_sending_sent_, independently of
/// rst_received_. A subsequent local ResetWithError sends one pair.
#[test]
fn test_local_reset_after_peer_reset() {
    let s = active_test_session();
    let st = s.create_stream(0);
    let now = s.start() + ms(1);
    let rst = QuicFrame { typ: F_RST_STREAM, id: st.id, offset: 31, value: 0x10c, ..Default::default() };
    s.process_udp_packet(&s.peer_packet(1, &[rst]), now, now).unwrap();
    assert!(
        st.read_side_closed.get()
            && !st.write_side_closed.get()
            && st.rst_received.get()
            && !st.stop_sending_sent.get()
            && !st.rst_sent.get()
            && !s.control_frame_manager.willing_to_write(),
        "peer reset triggered a local reset"
    );
    st.write_or_buffer_data(b"still writable", false).unwrap();
    st.reset(0x10d);
    st.reset(0x102);
    st.cancel_read(0x102);
    st.cancel_write(0x102);
    let wire = s.connection.on_can_write(now).unwrap();
    assert!(!wire.is_empty(), "missing reset pair");
    let packet = test_peer_framer_of(&s).read_packet(&wire);
    assert!(packet.remaining.is_none());
    let mut control = s.framer.test_frames(&packet.plain.unwrap(), EncryptionLevel::Application);
    control.retain(|f| f.typ != F_ACK);
    let got: Vec<_> = control.iter().map(|f| (f.typ, f.offset, f.value, f.id)).collect();
    assert_eq!(got, [(F_STOP_SENDING, 0, 0x10d, st.id), (F_RST_STREAM, 0, 0x10d, st.id)], "wire reset pair");
    let extra = s.connection.on_can_write(now).unwrap();
    assert!(
        extra.is_empty() && s.flow_controller.bytes_consumed.get() == 31 && s.stream_map.borrow().is_empty(),
        "duplicate reset or retained flow credit"
    );
}

/// WritePendingCryptoRetransmission processes each gap in the same
/// ScopedPacketFlusher. Only the last packet at that level may trigger
/// MaybeCoalescePacketOfHigherSpace when the scope is released.
#[test]
fn test_no_application_keys_needed_for_skipped_retransmissions() {
    let s = initial_test_handshaker();
    let writer = held_writer();
    s.set_writer(&writer);
    let frames = [
        FrameRecord { typ: F_PING, ..Default::default() },
        FrameRecord { typ: F_STREAM, id: 4, length: 8, ..Default::default() },
    ];
    assert!(s.retransmit_frames(EncryptionLevel::Initial, &frames, TransmissionType::PtoRetransmission, s.start()));
    assert_eq!(writer.pending_len(), 0, "a PING without a control ID or a deleted stream opened an application packet");
    s.assert_no_error();
}

impl Session {
    /// s.framer.encrypter[to] = s.framer.encrypter[from], for both directions.
    pub(super) fn copy_keys(&self, from: EncryptionLevel, to: EncryptionLevel) {
        self.framer.set_encrypter(to, self.framer.encrypter(from).unwrap());
        self.framer.install_decrypter(to, self.framer.decrypter(from).unwrap());
    }
}

impl PeerFramer {
    /// The frames of the next packet of a datagram, without the padding.
    #[track_caller]
    pub(super) fn read_frames(&self, wire: &[u8], level: EncryptionLevel) -> (TestPacket, Vec<QuicFrame<'static>>) {
        let packet = self.read_packet(wire);
        assert_eq!(packet.h.get_encryption_level(), level);
        let mut frames = self.test_frames(packet.plain.as_ref().expect("not authenticated"), level);
        frames.retain(|f| f.typ != F_PADDING);
        (packet, frames)
    }
}

const LEVELS: [EncryptionLevel; 3] =
    [EncryptionLevel::Initial, EncryptionLevel::Handshake, EncryptionLevel::Application];

#[test]
fn test_handshake_ack_fills_open_application_packet() {
    let s = active_test_session();
    s.sent.handshake_finished.set(false);
    s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
    s.handshake_packet_sent.set(true);
    s.copy_keys(EncryptionLevel::Application, EncryptionLevel::Handshake);
    let writer = held_writer();
    s.set_writer(&writer);
    let data = &b"handshake"[..];
    {
        let mut b = s.crypto_stream.substreams[PacketNumberSpace::HandshakeData.idx()].send_buffer.borrow_mut();
        b.save_stream_data(data);
        b.on_stream_data_consumed(data.len() as u64);
    }
    let frame = |typ, id, data: &'static [u8]| QuicFrame {
        typ,
        id,
        data: data.into(),
        data_length: data.len() as u16,
        ..Default::default()
    };
    s.sent.send_test_packet(1, EncryptionLevel::Handshake, s.start(), 120, &[frame(F_CRYPTO, 0, b"handshake")], false);
    let st = s.create_stream(0);
    let payload = &b"stream"[..];
    st.send_buffer.borrow_mut().save_stream_data(payload);
    st.send_buffer.borrow_mut().on_stream_data_consumed(payload.len() as u64);
    let sent = [frame(F_STREAM, st.id, b"stream")];
    s.sent.send_test_packet(2, EncryptionLevel::Application, s.start(), 120, &sent, false);
    s.creator.packet_number.set(2);
    for space in [PacketNumberSpace::HandshakeData, PacketNumberSpace::ApplicationData] {
        s.record_test_packet(space, space.idx() as u64 + 23, s.start());
    }
    let f = s.connection.scoped_packet_flusher(s.start());
    s.send_all_pending_acks(&f);
    assert_eq!(*f.err.borrow(), None);
    assert!(
        writer.pending_len() == 0
            && s.coalesced_packet.borrow().contains_packet_of_encryption_level(EncryptionLevel::Handshake)
            && f.current().borrow().encryption_level == EncryptionLevel::Application
            && f.current().borrow().has_ack,
        "nested handshake retransmission should leave the application ACK open"
    );
    f.submit(Some(&writer)).unwrap();
    assert_eq!(writer.pending_len(), 1, "expected one datagram");
    let k = test_peer_framer_of(&s);
    let mut wire = writer.take_pending();
    for (level, typ, want) in
        [(EncryptionLevel::Handshake, F_CRYPTO, data), (EncryptionLevel::Application, F_STREAM, payload)]
    {
        let (packet, frames) = k.read_frames(&wire, level);
        wire = packet.remaining.unwrap_or_default();
        assert!(
            frames.len() == 2 && frames[0].typ == F_ACK && frames[1].typ == typ && *frames[1].data == *want,
            "wrong coalesced frame order {level}"
        );
    }
    assert!(
        wire.is_empty()
            && s.sent.pending_timer_transmission_count.get() == 0
            && s.received.borrow().get_earliest_ack_timeout().is_null(),
        "unconsumed ACK or retransmission"
    );
}

/// QuicCoalescedPacket collects one packet of each level and serializes
/// them by encryption level, even when the ACK was queued last.
#[test]
fn test_coalesce_handshake_and_initial_ack_after_one_rtt() {
    let s = active_test_session();
    s.sent.handshake_finished.set(false);
    s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
    let app = s.framer.encrypter(EncryptionLevel::Application).unwrap();
    s.framer.set_encrypter(EncryptionLevel::Initial, app.clone());
    s.framer.set_encrypter(EncryptionLevel::Handshake, app.clone());
    let k = test_peer_framer_of(&s);
    for level in LEVELS {
        k.install_decrypter(level, app.clone());
    }

    let f = s.connection.scoped_packet_flusher(s.start());
    let p = f.packet_at_level(EncryptionLevel::Application).unwrap();
    assert!(
        s.send_control_frame(p, &QuicFrame { typ: F_PING, ..Default::default() })
            && s.coalesced_packet.borrow().contains_packet_of_encryption_level(EncryptionLevel::Application),
        "1-RTT packet did not enter the coalescer"
    );
    let body = b"handshake";
    let substream = &s.crypto_stream.substreams[PacketNumberSpace::HandshakeData.idx()];
    substream.send_buffer.borrow_mut().save_stream_data(body);
    s.crypto_stream.write_buffered_crypto_frames(&f);
    assert!(
        !s.crypto_stream.has_buffered_crypto_frames() && !s.flusher.continuing.get(),
        "a pending 1-RTT packet deferred Handshake CRYPTO"
    );

    s.record_test_packet(PacketNumberSpace::InitialData, 23, s.start());
    let mut wire = f.flush().unwrap();
    assert!(
        wire.len() == s.max_packet_length() as usize
            && s.buffered_packets.borrow().empty()
            && s.ack_timeout_of(PacketNumberSpace::InitialData).is_null(),
        "expected one padded datagram with the Initial ACK"
    );
    for (i, level) in LEVELS.into_iter().enumerate() {
        let (packet, frames) = k.read_frames(&wire, level);
        assert_eq!(packet.h.packet_number, 3 - i as u64, "unexpected packet order {level}");
        assert!(frames.len() == 1 && frames[0].typ == [F_ACK, F_CRYPTO, F_PING][i], "unexpected frames {level}");
        match level {
            EncryptionLevel::Initial => assert_eq!(frames[0].ack.as_ref().unwrap().largest_acked, 23),
            EncryptionLevel::Handshake => assert_eq!(&*frames[0].data, body),
            _ => {}
        }
        wire = packet.remaining.unwrap_or_default();
    }
    assert!(wire.is_empty(), "unexpected trailing packet");
}

#[test]
fn test_handshake_retransmission_before_higher_space() {
    let s = active_test_session();
    s.sent.handshake_finished.set(false);
    s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
    s.copy_keys(EncryptionLevel::Application, EncryptionLevel::Handshake);
    {
        let mut b = s.crypto_stream.substreams[PacketNumberSpace::HandshakeData.idx()].send_buffer.borrow_mut();
        b.save_stream_data(b"one---two");
        b.on_stream_data_consumed(9);
        b.on_stream_data_lost(0, 3);
        b.on_stream_data_lost(6, 3);
    }
    let st = s.create_stream(0);
    let payload = &b"application"[..];
    st.send_buffer.borrow_mut().save_stream_data(payload);
    st.send_buffer.borrow_mut().on_stream_data_consumed(payload.len() as u64);
    let frame = QuicFrame {
        typ: F_STREAM,
        id: st.id,
        data_length: payload.len() as u16,
        data: payload.into(),
        ..Default::default()
    };
    let number = s.creator.next_sending_packet_number();
    s.sent.send_test_packet(number, EncryptionLevel::Application, s.start(), 100, &[frame], false);
    s.creator.packet_number.set(number);
    let k = test_peer_framer_of(&s);
    for i in 0..2 {
        let wire = s.connection.on_can_write(s.start() + ms(1)).unwrap();
        assert!(!wire.is_empty(), "missing datagram {i}");
        let packet = k.read_packet(&wire);
        assert!(
            packet.h.get_encryption_level() == EncryptionLevel::Handshake
                && packet.remaining.is_some() == (i == 1)
                && s.flusher.continuing.get() == (i == 0),
            "premature higher-space retransmission {i}"
        );
        if let Some(tail) = packet.remaining {
            let app = k.read_packet(&tail);
            assert!(
                app.h.get_encryption_level() == EncryptionLevel::Application && app.remaining.is_none(),
                "expected one coalesced application packet"
            );
        }
    }
}

#[test]
fn test_control_frame_flushes() {
    for confirmed in [false, true] {
        let s = active_test_session();
        s.sent.handshake_finished.set(confirmed);
        if !confirmed {
            s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
        }
        let st = s.create_stream(0);
        st.write_or_buffer_data(b"later", false).unwrap();
        // The second response cannot use the remaining eight bytes. AddFrame
        // must flush the first packet and retry before the later PING or STREAM.
        let f = s.connection.scoped_packet_flusher(s.start());
        let max_packet_length = s.max_packet_length() as usize;
        let base = s.creator.start_packet(EncryptionLevel::Application, 1, max_packet_length);
        s.coalesced_packet.borrow_mut().limit = (base.packet_size() + AUTH_TAG_SIZE + 9 + 8) as u16;
        assert!(
            s.send_path_response(b"12345678") && s.send_path_response(b"ABCDEFGH"),
            "failed to retry the second response"
        );
        s.send_ping_at_level(EncryptionLevel::Application, None, s.start()).unwrap();
        assert_eq!(s.stats.ping_frames_sent.get(), 1, "PING did not flush the second packet");
        let wire = f.flush().unwrap();
        assert!(!wire.is_empty() && s.buffered_packets.borrow().size() == 1, "expected two datagrams");
        let (_, mut frames) = s.read_application_frames(&wire);
        if confirmed {
            // Only COALESCE clears needs_full_padding_. The direct packet fills
            // the remaining eight bytes before the saved PATH_RESPONSE.
            assert!(
                frames.len() == 2 && frames[0].typ == F_PADDING && frames[0].value == 8,
                "direct PATH_RESPONSE padding"
            );
            frames.remove(0);
        }
        assert!(
            frames.len() == 1 && frames[0].typ == F_PATH_RESPONSE && &*frames[0].data == b"12345678",
            "response retry order"
        );
        let (_, mut frames) = s.read_application_frames(&s.write_queued_packets());
        if confirmed {
            assert!(frames.len() == 3 && frames[0].typ == F_PADDING, "direct response was not padded");
            frames.remove(0);
        }
        assert!(
            frames.len() == 2
                && frames[0].typ == F_PATH_RESPONSE
                && &*frames[0].data == b"ABCDEFGH"
                && frames[1].typ == F_PING,
            "PING flush order"
        );
        let frames = s.pending_application_frames(max_packet_length, s.start());
        assert!(frames.len() == 1 && frames[0].typ == F_STREAM && &*frames[0].data == b"later", "missing stream");
    }
}

#[test]
fn test_reset_removes_blocked_stream() {
    let s = active_test_session();
    s.flow_controller.send_window_offset.set(0);
    let (first, middle, last) = (s.create_stream(0), s.create_stream(4), s.create_stream(8));
    initialize_test_streams(&s);
    let [control, _, encoder] = test_static_streams(&s);
    for st in [&first, &middle, &last, &control, &encoder] {
        st.write_or_buffer_data(b"waiting", false).unwrap();
    }
    s.pause_stream_writes();
    middle.reset(0x10c);
    control.reset(0x10c);
    let blocked = |st: &Stream| s.write_blocked_streams.borrow().is_stream_blocked(st.id);
    assert!(
        s.closed_streams.borrow().len() == 2
            && s.stream(middle.id).is_none()
            && s.stream(control.id).is_none()
            && blocked(&middle)
            && blocked(&control),
        "reset unregistered the writer before closed stream cleanup"
    );
    s.clean_up_closed_streams();
    assert!(!blocked(&middle) && !blocked(&control), "closed streams retained by blocked writer");
    let mut list = s.write_blocked_streams.borrow_mut();
    assert!(!list.priority_write_scheduler.stream_infos.contains_key(&middle.id));
    assert_eq!((list.num_blocked_special_streams(), list.num_blocked_streams()), (1, 3));
    for st in [&encoder, &first, &last] {
        assert_eq!(list.pop_front(), st.id, "changed priority after unregistering");
    }
    assert_eq!(list.num_blocked_streams(), 0, "stale entry");
}

/// SendAllPendingAcks returns to the latched encryption level at the end
/// of each packet number space. A non-default ACK is already serialized
/// when the connection decides whether to request a retransmittable frame.
#[test]
fn test_ack_restores_default_encryption_level() {
    let (app, handshake) = (EncryptionLevel::Application, EncryptionLevel::Handshake);
    for (name, level, count, flushed, window) in [
        ("handshake", app, 0, true, false),
        ("handshake_at_threshold", app, MAX_CONSECUTIVE_NON_RETRANSMITTABLE_PACKETS - 1, true, true),
        ("default", handshake, 0, false, false),
    ] {
        let s = active_test_session();
        s.sent.handshake_finished.set(false);
        s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
        s.handshake_packet_sent.set(true);
        s.copy_keys(app, handshake);
        s.set_default_encryption_level(level);
        s.consecutive_non_retransmittable.set(count);
        s.record_test_packet(PacketNumberSpace::HandshakeData, 23, s.start());
        let f = s.connection.scoped_packet_flusher(s.start());
        s.send_all_pending_acks(&f);
        assert_eq!(*f.err.borrow(), None);
        s.assert_no_error();
        assert!(s.encryption_level.get() == level && s.ack_timeout_of(PacketNumberSpace::HandshakeData).is_null());
        assert_eq!(s.coalesced_packet.borrow().contains_packet_of_encryption_level(handshake), flushed, "{name}");
        assert_eq!(f.current().borrow().has_ack, !flushed, "{name}: pending ACK");
        if window {
            assert!(
                s.consecutive_non_retransmittable.get() == 0
                    && f.current().borrow().encryption_level == app
                    && f.current().borrow().has_pending_retransmittable_frames(),
                "{name}: MAX_DATA"
            );
        } else {
            assert!(!f.current().borrow().has_pending_retransmittable_frames(), "{name}: premature window update");
        }
        let wire = f.flush().unwrap();
        assert!(!wire.is_empty(), "missing datagram");
        let k = test_peer_framer_of(&s);
        let (packet, frames) = k.read_frames(&wire, handshake);
        assert_eq!(packet.h.long_packet_type, QuicLongHeaderType::HandshakePacket);
        assert_eq!(packet.remaining.is_some(), window, "wrong coalesced packets");
        let last = frames.last().unwrap();
        assert!(last.typ == F_ACK && largest_acked(last.ack.as_ref().unwrap()) == 23, "missing Handshake ACK");
        if let Some(tail) = packet.remaining {
            let (_, frames) = s.read_application_frames(&tail);
            let got: Vec<_> = frames.iter().map(|f| (f.typ, f.offset)).collect();
            assert_eq!(got, [(F_MAX_DATA, s.flow_controller.receive_window_offset.get())], "window update");
        }
    }
}

#[test]
fn test_ack_needs_retransmittable_frame() {
    for count in [MAX_CONSECUTIVE_NON_RETRANSMITTABLE_PACKETS - 1, MAX_CONSECUTIVE_NON_RETRANSMITTABLE_PACKETS] {
        let s = active_test_session();
        let now = s.start() + ms(1);
        s.record_test_packet(PacketNumberSpace::ApplicationData, 8, now);
        s.consecutive_non_retransmittable.set(count);
        let wire = s.connection.on_can_write(now).unwrap();
        assert!(!wire.is_empty(), "missing ACK");
        let (_, frames) = s.read_application_frames(&wire);
        assert!(frames[0].typ == F_ACK && largest_acked(frames[0].ack.as_ref().unwrap()) == 8, "ACK");
        if count < MAX_CONSECUTIVE_NON_RETRANSMITTABLE_PACKETS {
            assert_eq!((frames.len(), s.consecutive_non_retransmittable.get()), (1, count + 1), "premature bundle");
        } else {
            assert_eq!((frames.len(), frames[1].typ), (2, F_MAX_DATA), "expected connection window update");
            assert_eq!(frames[1].offset, s.flow_controller.receive_window_offset.get());
            assert_eq!(s.consecutive_non_retransmittable.get(), 0);
        }
    }
}
