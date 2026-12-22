// Rust translation of internal/quiche/quic/core/quic_framer_test.go (naiveproxy-go e610e492).

use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;

use super::quic_connection_test::close_of;
use super::quic_session_test::*;
use super::quic_varint_test::write_var_int;
use super::quiche_data_test::{ReferenceCases, SharedRand, bit, hex_str, unhex};
use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

fn ms(n: i64) -> TimeDelta {
    TimeDelta::from_milliseconds(n)
}

pub(super) fn packets(intervals: &[(u64, u64)]) -> PacketNumberQueue {
    let mut q = PacketNumberQueue::default();
    for &(lo, hi) in intervals {
        q.0.add(lo, hi);
    }
    q
}

fn f(typ: u64) -> QuicFrame<'static> {
    QuicFrame { typ, ..Default::default() }
}

fn ack(largest_acked: u64, intervals: &[(u64, u64)], delay: TimeDelta, ecn: Option<EcnCounts>) -> AckFrame {
    AckFrame { largest_acked, packets: packets(intervals), ack_delay_time: delay, ecn_counters: ecn }
}

fn sample_frames() -> Vec<QuicFrame<'static>> {
    let us = TimeDelta::from_microseconds;
    let data = |d: &'static [u8]| Cow::Borrowed(d);
    vec![
        QuicFrame { value: 4, ..f(F_PADDING) },
        f(F_PING),
        QuicFrame {
            ack: Some(Box::new(ack(
                1 << 31,
                &[(1, 2), (3, 15), (25, 123), (1 << 31, (1 << 31) + 1)],
                us(256),
                None,
            ))),
            ..f(F_ACK)
        },
        QuicFrame {
            ack: Some(Box::new(ack(99998, &[(62, 99999)], us(8), Some(EcnCounts { ect0: 0, ect1: 1, ce: 31 })))),
            ..f(F_ACK_ECN)
        },
        QuicFrame { id: 12, offset: 1 << 33, value: 0x10c, ..f(F_RST_STREAM) },
        QuicFrame { id: 13, value: 0x10a, ..f(F_STOP_SENDING) },
        QuicFrame { offset: 30, data_length: 5, data: data(b"hello"), ..f(F_CRYPTO) },
        QuicFrame { data: data(&[0, 1, 2, 3]), ..f(F_NEW_TOKEN) },
        QuicFrame { id: 4, ..f(F_STREAM) },
        QuicFrame { id: 0, offset: 33, data_length: 3, data: data(b"xyz"), fin: true, ..f(F_STREAM) },
        QuicFrame {
            id: 1 << 31,
            offset: (1 << 32) + 34,
            data_length: 65,
            data: data(&[1; 65]),
            ..f(F_STREAM)
        },
        QuicFrame { id: INVALID_STREAM_ID, offset: 1 << 35, ..f(F_MAX_DATA) },
        QuicFrame { id: 24, offset: 1 << 26, ..f(F_MAX_STREAM_DATA) },
        QuicFrame { stream_count: 123, ..f(F_MAX_STREAMS_BIDIRECTIONAL) },
        QuicFrame { stream_count: 15, ..f(F_MAX_STREAMS_UNIDIRECTIONAL) },
        QuicFrame { id: INVALID_STREAM_ID, offset: 65536, ..f(F_DATA_BLOCKED) },
        QuicFrame { id: 8, offset: 2, ..f(F_STREAM_DATA_BLOCKED) },
        QuicFrame { stream_count: 4095, ..f(F_STREAMS_BLOCKED_BIDIRECTIONAL) },
        QuicFrame { stream_count: 1 << 30, ..f(F_STREAMS_BLOCKED_UNIDIRECTIONAL) },
        QuicFrame {
            new_id: Some(Box::new(NewConnectionIDFrame {
                sequence_number: 4,
                retire_prior_to: 3,
                connection_id: ConnectionID::new(b"abcdefgh"),
                ..Default::default()
            })),
            ..f(F_NEW_CONNECTION_ID)
        },
        QuicFrame { value: 9, ..f(F_RETIRE_CONNECTION_ID) },
        QuicFrame { data: data(b"12345678"), ..f(F_PATH_CHALLENGE) },
        QuicFrame { data: data(b"87654321"), ..f(F_PATH_RESPONSE) },
        QuicFrame {
            close: Some(Rc::new(new_connection_close_frame(Q_PROTOCOL_VIOLATION, 0, "message", F_STREAM))),
            ..f(F_CONNECTION_CLOSE)
        },
        QuicFrame {
            close: Some(Rc::new(ConnectionError {
                code: 0x100,
                application: true,
                reason: b"closed".to_vec(),
                internal: Q_IETF_GQUIC_ERROR_MISSING,
                ..Default::default()
            })),
            ..f(F_APPLICATION_CLOSE)
        },
        f(F_HANDSHAKE_DONE),
        f(F_IMMEDIATE_ACK),
        QuicFrame { data: data(b"abc"), ..f(F_EXTENSION_DATAGRAM_V99) },
        QuicFrame {
            frequency: Some(Box::new(AckFrequencyFrame {
                sequence_number: 5,
                ack_eliciting_threshold: 2,
                reordering_threshold: 3,
                requested_max_ack_delay: ms(25),
            })),
            ..f(F_ACK_FREQUENCY)
        },
    ]
}

#[track_caller]
fn encode_test_frame(q: &QuicFramer, frame: &QuicFrame, last: bool) -> Vec<u8> {
    let length = q.get_serialized_frame_length(frame, MAX_OUTGOING_PACKET_SIZE, true, last);
    let mut frames = vec![frame.clone()];
    let mut capacity = length;
    if !last {
        frames.push(f(F_PING));
        capacity += 1;
    }
    let mut buffer = vec![0u8; capacity];
    let mut w = QuicDataWriter::new(&mut buffer);
    let n = q.append_ietf_frames(&frames, &mut w);
    assert!(length != 0 && n == capacity, "encoding {frame:?} length {capacity} vs {}", w.length());
    buffer.truncate(length);
    buffer
}

#[test]
fn test_framer_round_trip() {
    let q = QuicFramer::new();
    let frames = sample_frames();
    for frame in &frames {
        for last in [false, true] {
            let data = encode_test_frame(&q, frame, last);
            let mut r = QuicDataReader::new(&data);
            let mut count = 0;
            let result = q.collect_ietf_frame_data(&mut r, EncryptionLevel::Application, |back| {
                count += 1;
                assert_eq!(data, encode_test_frame(&q, back, last), "roundtrip {frame:?}");
                Ok(())
            });
            assert!(result.is_ok() && count == 1, "parse {data:x?} returned {result:?} count {count}");
        }
    }
    let mut buffer = vec![0u8; 2048];
    let mut w = QuicDataWriter::new(&mut buffer);
    assert_ne!(q.append_ietf_frames(&frames, &mut w), 0, "all frames");
    let mut r = QuicDataReader::new(w.data());
    let mut count = 0;
    let result = q.collect_ietf_frame_data(&mut r, EncryptionLevel::Application, |_| {
        count += 1;
        Ok(())
    });
    assert!(result.is_ok() && count == frames.len(), "all frames {result:?} count {count}");
}

/// Go overwrites the packet after parsing. Here a frame either borrows the
/// packet, so the packet cannot be reused before the visitor returns, or owns
/// its payload.
#[test]
fn test_received_frame_payload_storage() {
    let q = QuicFramer::new();
    for frame in sample_frames() {
        if frame.data.is_empty() {
            continue;
        }
        for last in [true, false] {
            let data = encode_test_frame(&q, &frame, last);
            let mut r = QuicDataReader::new(&data);
            let result = q.collect_ietf_frame_data(&mut r, EncryptionLevel::Application, |parsed| {
                assert_eq!(parsed.data, frame.data, "frame {:#x}", frame.typ);
                let borrows = matches!(parsed.data, Cow::Borrowed(_));
                let want = matches!(frame.typ, F_STREAM | F_CRYPTO | F_EXTENSION_DATAGRAM_V99);
                assert_eq!(borrows, want, "frame {:#x} storage", frame.typ);
                if let Cow::Borrowed(d) = parsed.data {
                    assert!(data.as_ptr_range().contains(&d.as_ptr()), "borrowed from another buffer");
                }
                Ok(())
            });
            assert!(result.is_ok(), "{result:?}");
        }
    }
}

#[test]
fn test_datagram_frame_packet_length() {
    // An oversized reader exercises the QuicPacketLength conversion even
    // though a UDP packet cannot reach this size.
    let q = QuicFramer::new();
    for no_length in [false, true] {
        for n in [0usize, 65535, 65536, 65538] {
            let mut buffer = vec![0u8; n + 8];
            let mut w = QuicDataWriter::new(&mut buffer);
            assert!(no_length || w.write_var_int62(n as u64), "length");
            assert!(w.write_bytes(&vec![0; n]), "data");
            let mut frame = QuicFrame::default();
            let mut r = QuicDataReader::new(w.data());
            assert!(
                q.process_datagram_frame(&mut r, no_length, &mut frame)
                    && r.is_done_reading()
                    && frame.data_length == n as u16
                    && frame.data.len() == n as u16 as usize,
                "length {n}, no length {no_length}, data {}, remaining {}",
                frame.data.len(),
                r.bytes_remaining()
            );
        }
    }
}

#[test]
fn test_process_ietf_frame_data() {
    let mut cases = ReferenceCases::default();
    let q = QuicFramer::new();
    let mut add = |data: &[u8], level: EncryptionLevel| {
        let mut r = QuicDataReader::new(data);
        let mut count = 0;
        let result = q.collect_ietf_frame_data(&mut r, level, |_| {
            count += 1;
            Ok(())
        });
        let (mut code, mut reason) = (Q_NO_ERROR, Vec::new());
        if let Err(err) = &result {
            let ce = err.connection().expect("connection error");
            (code, reason) = (ce.internal, ce.reason.clone());
        }
        cases.check(
            format!("F {} {}", level.idx(), hex_str(data)),
            format!(
                "{} {} {} {} {}",
                bit(result.is_ok()),
                code.0,
                r.bytes_remaining(),
                count,
                String::from_utf8(reason).unwrap()
            ),
        );
    };
    let rng = SharedRand::new(1143);
    for frame in sample_frames() {
        let b = encode_test_frame(&q, &frame, false);
        for i in 0..=b.len() {
            for level in EncryptionLevel::ALL {
                add(&b[..i], level);
            }
        }
        for i in 0..b.len() {
            for bit in 0..8 {
                let mut sample = b.clone();
                sample[i] ^= 1 << bit;
                add(&sample, EncryptionLevel::Application);
            }
        }
    }
    for typ in 0..256u64 {
        for j in 0..12usize {
            let mut b = vec![0u8; rng.intn(55) as usize];
            std::io::Read::read(&mut rng.clone(), &mut b).unwrap();
            let mut data = write_var_int(Vec::new(), typ).unwrap();
            data.extend_from_slice(&b);
            add(&data, EncryptionLevel::ALL[j % 4]);
        }
    }
    for v in [1 << 16, (1 << 30) + 1, 1 << 32, MAX_VAR_INT] {
        for typ in [4u8, 5, 6, 7, 10, 11, 0x11, 0x12, 0x13, 0x16, 0x17] {
            add(&write_var_int(vec![typ], v).unwrap(), EncryptionLevel::Application);
            add(&write_var_int(vec![typ, 0], v).unwrap(), EncryptionLevel::Application);
        }
    }
    for b in [
        "0201",
        "0200000000",
        "0201000002",
        "02020101000000",
        "02040001000304",
        "4000",
        "400100",
        "1c000000",
        "1d40000130",
        "0301000000000000",
        "18010000",
        "c000000000000000",
        "2e",
        "24",
        "83178307",
        "83178308",
        "40af010280ffffff00",
    ] {
        for level in EncryptionLevel::ALL {
            add(&unhex(b), level);
        }
    }
    cases.run("3e66b8cdd9dacb71188f92bf8112aba6745d33a973de3a0520145261062bdf3a");
}

#[test]
fn test_connection_error_details() {
    for code in [Q_NO_ERROR, Q_INTERNAL_ERROR, Q_PROTOCOL_VIOLATION, Q_TLS_BAD_CERTIFICATE, Q_HTTP_FRAME_ERROR] {
        let mut e = new_connection_close_frame(code, 0, "peer: detail", 1);
        e.reason = generate_error_string(&e.reason, e.internal);
        e.internal = QuicErrorCode(0);
        maybe_extract_quic_error_code(&mut e);
        assert!(e.internal == code && e.reason == b"peer: detail", "mismatch {e:?}");
    }
    let mut e = new_connection_close_frame(Q_IETF_GQUIC_ERROR_MISSING, 0, "x".repeat(1000), 0);
    let phrase = generate_error_string(&e.reason, e.internal);
    assert!(
        phrase.len() == 1000
            && truncate_error_string(&phrase).len() == 256
            && truncated_error_string_size(&phrase) == 256,
        "truncate"
    );
    e.code = 1;
    e.reason = b"4294967295:peer:detail:".to_vec();
    maybe_extract_quic_error_code(&mut e);
    assert!(e.internal.0 == 0xffffffff && e.reason == b"peer:detail:", "max uint32 {e:?}");
    let wire = generate_error_string("x".repeat(MAX_ERROR_STRING_LENGTH - 1).as_bytes(), e.internal);
    assert!(
        truncated_error_string_size(&wire) == MAX_ERROR_STRING_LENGTH
            && truncate_error_string(&wire)
                == format!("4294967295:{}", "x".repeat(MAX_ERROR_STRING_LENGTH - 11)).as_bytes(),
        "prefix must count against the length limit"
    );
    for s in ["hello", ":bad", "1x:bad", "+2:oops", "-9:xx", "4294967296:overflow", "99999999999999999999999999:"] {
        e.reason = s.as_bytes().to_vec();
        maybe_extract_quic_error_code(&mut e);
        assert!(e.internal == Q_IETF_GQUIC_ERROR_MISSING && e.reason == s.as_bytes(), "extracted from {s:?}");
    }
}

#[test]
fn test_ack_truncation() {
    let q = QuicFramer::new();
    let a = ack(
        100,
        &[(1, 3), (5, 7), (64, 70), (99, 101)],
        TimeDelta::from_seconds(1),
        Some(EcnCounts { ect0: 1, ect1: 2, ce: 3 }),
    );
    let frame = QuicFrame { ack: Some(Box::new(a.clone())), ..f(F_ACK_ECN) };
    let (lo, hi) = (q.get_min_ack_frame_size(&a), q.get_ietf_ack_frame_size(&a));
    for n in 0..=hi + 1 {
        let size = q.get_serialized_frame_length(&frame, n, true, true);
        if n < lo {
            assert_eq!(size, 0, "{n}");
            continue;
        }
        let mut buffer = vec![0u8; size];
        let mut w = QuicDataWriter::new(&mut buffer);
        assert!(q.append_ietf_ack_frame_and_type_byte(&mut w, &a), "{n} {size}");
        let mut r = QuicDataReader::new(w.data());
        let result = q.collect_ietf_frame_data(&mut r, EncryptionLevel::Application, |frame| {
            let got = frame.ack.as_ref().unwrap();
            assert!(
                largest_acked(got) == largest_acked(&a) && got.ecn_counters == a.ecn_counters,
                "truncated ack {n}"
            );
            Ok(())
        });
        assert!(result.is_ok(), "{n} {result:?}");
    }
}

#[test]
fn test_interval_set() {
    let mut s = IntervalSet::new();
    let mut flags = [false; 100];
    let rng = SharedRand::new(15);
    for i in 0..2048 {
        let (mut lo, mut hi) = (rng.intn(101) as u64, rng.intn(101) as u64);
        if lo > hi {
            (lo, hi) = (hi, lo);
        }
        let add = rng.intn(2) == 1;
        if add {
            s.add_optimized_for_append(lo, hi);
        } else {
            s.difference(lo, hi);
        }
        flags[lo as usize..hi as usize].fill(add);
        let mut holes = [false; 100];
        let mut missing = s.clone();
        missing.complement(0, 100);
        for v in missing.iter() {
            holes[v.lo as usize..v.hi as usize].fill(true);
        }
        for (j, &v) in flags.iter().enumerate() {
            assert!(s.contains(j as u64) == v && holes[j] != v, "iteration {i} position {j} spans {s:?}");
        }
    }
}

/// A recording visitor for codec tests. Live sessions consume ranges in
/// wire order and never allocate a list of the peer's ACK blocks.
struct CollectingFrameVisitor<F> {
    visit: RefCell<F>,
    ack: RefCell<AckFrame>,
}

impl<F: FnMut(&QuicFrame) -> VisitorResult> CollectingFrameVisitor<F> {
    fn visit(&self, frame: &QuicFrame) -> VisitorResult {
        (self.visit.borrow_mut())(frame)
    }
}

macro_rules! visit_frames {
    ($($name:ident)*) => { $(fn $name(&self, frame: &QuicFrame) -> VisitorResult { self.visit(frame) })* };
}

impl<F: FnMut(&QuicFrame) -> VisitorResult> QuicFramerVisitor for CollectingFrameVisitor<F> {
    visit_frames! {
        on_stream_frame on_crypto_frame on_padding_frame on_ping_frame on_rst_stream_frame
        on_connection_close_frame on_stop_sending_frame on_path_challenge_frame on_path_response_frame
        on_window_update_frame on_blocked_frame on_new_connection_id_frame on_retire_connection_id_frame
        on_new_token_frame on_datagram_frame on_handshake_done_frame on_ack_frequency_frame
        on_immediate_ack_frame on_max_streams_frame on_streams_blocked_frame
    }
    fn on_ack_frame_start(&self, largest_acked: u64, ack_delay_time: TimeDelta) -> VisitorResult {
        *self.ack.borrow_mut() = AckFrame { largest_acked, ack_delay_time, ..Default::default() };
        Ok(())
    }
    fn on_ack_range(&self, start: u64, end: u64) -> bool {
        self.ack.borrow_mut().packets.0.add(start, end);
        true
    }
    fn on_ack_frame_end(&self, _: u64, counts: Option<EcnCounts>) -> VisitorResult {
        let mut a = self.ack.take();
        a.ecn_counters = counts;
        let typ = if counts.is_some() { F_ACK_ECN } else { F_ACK };
        self.visit(&QuicFrame { ack: Some(Box::new(a)), ..f(typ) })
    }
}

/// &quicConnection{lastReceivedPacketInfo: receivedPacketInfo{decrypted: true}}:
/// only onError is ever called.
struct DecryptedConnection(CollectingFrameVisitor<fn(&QuicFrame) -> VisitorResult>);

macro_rules! unused_frames {
    ($($name:ident)*) => { $(fn $name(&self, frame: &QuicFrame) -> VisitorResult { self.0.visit(frame) })* };
}

impl QuicFramerVisitor for DecryptedConnection {
    unused_frames! {
        on_stream_frame on_crypto_frame on_padding_frame on_ping_frame on_rst_stream_frame
        on_connection_close_frame on_stop_sending_frame on_path_challenge_frame on_path_response_frame
        on_window_update_frame on_blocked_frame on_new_connection_id_frame on_retire_connection_id_frame
        on_new_token_frame on_datagram_frame on_handshake_done_frame on_ack_frequency_frame
        on_immediate_ack_frame on_max_streams_frame on_streams_blocked_frame
    }
    fn on_ack_frame_start(&self, _: u64, _: TimeDelta) -> VisitorResult {
        unreachable!()
    }
    fn on_ack_range(&self, _: u64, _: u64) -> bool {
        unreachable!()
    }
    fn on_ack_frame_end(&self, _: u64, _: Option<EcnCounts>) -> VisitorResult {
        unreachable!()
    }
}

impl QuicFramerConnection for DecryptedConnection {
    fn on_error(&self, framer: &QuicFramer) -> VisitorResult {
        Err(new_connection_close_frame(
            framer.error_code.get(),
            0,
            framer.detailed_error(),
            framer.current_frame_type.get(),
        )
        .into())
    }
    fn on_packet(&self) {
        unreachable!()
    }
    fn on_unauthenticated_public_header(&self, _: &PacketHeader) -> bool {
        unreachable!()
    }
    fn on_unauthenticated_header(&self) -> VisitorResult {
        unreachable!()
    }
    fn on_authenticated_ietf_stateless_reset_packet(&self) -> VisitorResult {
        unreachable!()
    }
    fn on_undecryptable_packet(&self, _: &[u8], _: EncryptionLevel, _: bool) -> VisitorResult {
        unreachable!()
    }
    fn on_decrypted_packet(&self, _: EncryptionLevel) {
        unreachable!()
    }
    fn on_packet_header(&self, _: &PacketHeader) -> bool {
        unreachable!()
    }
    fn on_packet_complete(&self) -> VisitorResult {
        unreachable!()
    }
    fn on_coalesced_packet(&self, _: &[u8]) {
        unreachable!()
    }
    fn on_version_negotiation_packet(&self, _: &VersionNegotiationPacket) -> VisitorResult {
        unreachable!()
    }
    fn on_retry_packet(&self, _: &ConnectionID, _: &[u8], _: &[u8], _: &[u8]) -> VisitorResult {
        unreachable!()
    }
    fn is_valid_stateless_reset_token(&self, _: &[u8]) -> bool {
        unreachable!()
    }
    fn advance_keys_and_create_current_one_rtt_decrypter(&self) -> Option<Rc<PacketCrypter>> {
        unreachable!()
    }
    fn create_current_one_rtt_encrypter(&self) -> Option<Rc<PacketCrypter>> {
        unreachable!()
    }
    fn on_key_update(&self) {
        unreachable!()
    }
    fn on_decrypted_first_packet_in_key_phase(&self) {
        unreachable!()
    }
    fn last_decrypted_level(&self) -> EncryptionLevel {
        unreachable!()
    }
    fn connection_error(&self) -> Option<QuicError> {
        None
    }
}

/// The part of fillPacketHeader that selects the encryption level.
pub(super) fn header_at_level(level: EncryptionLevel) -> PacketHeader {
    let mut h = PacketHeader::new();
    h.packet_number_length = 2;
    if level == EncryptionLevel::Application {
        h.form = PacketHeaderFormat::IetfShortHeaderPacket;
        return h;
    }
    h.form = PacketHeaderFormat::IetfLongHeaderPacket;
    h.version_flag = true;
    h.long_packet_type = match level {
        EncryptionLevel::Initial => QuicLongHeaderType::InitialPacket,
        EncryptionLevel::Handshake => QuicLongHeaderType::HandshakePacket,
        EncryptionLevel::EarlyData => QuicLongHeaderType::ZeroRTTProtected,
        _ => QuicLongHeaderType::InvalidPacketType,
    };
    h
}

impl QuicFramer {
    /// Parses with a copy of the framer, so that errors do not stick.
    pub(super) fn collect_ietf_frame_data(
        &self,
        r: &mut QuicDataReader,
        level: EncryptionLevel,
        visit: impl FnMut(&QuicFrame) -> VisitorResult,
    ) -> VisitorResult {
        let framer = self.clone();
        framer.current_frame_type.set(0);
        framer.previous_frame_type.set(0);
        let connection: Rc<dyn QuicFramerConnection> =
            Rc::new(DecryptedConnection(CollectingFrameVisitor {
                visit: RefCell::new(|_| unreachable!()),
                ack: Default::default(),
            }));
        *framer.visitor.borrow_mut() = Some(Rc::downgrade(&connection));
        let visitor = CollectingFrameVisitor { visit: RefCell::new(visit), ack: Default::default() };
        framer.process_ietf_frame_data(r, &header_at_level(level), level, &visitor)
    }
}

impl Session {
    pub(super) fn process_frame(
        &self,
        _: EncryptionLevel,
        frame: &QuicFrame<'_>,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        let mut frame = frame.owned();
        if frame.typ == F_RST_STREAM || frame.typ == F_STOP_SENDING {
            frame.reset_code = ietf_reset_stream_error_code_to_rst_stream_error_code(frame.value);
        }
        match frame.typ {
            F_STREAM => self.on_stream_frame(&frame, now),
            F_RST_STREAM => self.on_rst_stream(&frame, now),
            F_STOP_SENDING => self.on_stop_sending_frame(&frame),
            F_MAX_DATA | F_MAX_STREAM_DATA => self.on_window_update_frame(&frame),
            _ => panic!("unexpected test frame"),
        }
    }

    /// Inject a complete ACK into the same visitor used by process_packet.
    pub(super) fn on_ack_frame(
        &self,
        level: EncryptionLevel,
        packet_number: u64,
        frame: &AckFrame,
        receipt: TimeTicks,
        now: TimeTicks,
    ) -> Result<(), QuicError> {
        self.last_received_packet_info.set(ReceivedPacketInfo {
            decrypted_level: level,
            packet_number,
            receipt_time: receipt,
            now,
            ..Default::default()
        });
        self.idle_network_detector.on_packet_received(receipt);
        {
            let mut received = self.received.borrow_mut();
            let m = &mut received.received_packet_managers[get_packet_number_space(level).idx()];
            if m.is_awaiting_packet(packet_number) {
                m.record_packet_received(&PacketHeader { packet_number, ..Default::default() }, receipt);
            }
        }
        self.framer.current_frame_type.set(F_ACK);
        let conn = &self.connection;
        let result = conn.on_ack_frame_start(largest_acked(frame), frame.ack_delay_time).and_then(|()| {
            for range in frame.packets.0.iter().rev() {
                conn.on_ack_range(range.lo, range.hi);
            }
            conn.on_ack_frame_end(frame.packets.min(), frame.ecn_counters)
        });
        self.framer.current_frame_type.set(0);
        result
    }
}

#[test]
fn test_unexpected_frame_uses_last_parsed_type() {
    let q = QuicFramer::new();
    let mut r = QuicDataReader::new(&[F_PING as u8, F_STREAM as u8]);
    let err = q.collect_ietf_frame_data(&mut r, EncryptionLevel::Initial, |_| Ok(())).unwrap_err();
    let ce = err.connection().expect("connection error");
    assert!(
        ce.internal == Q_PROTOCOL_VIOLATION && ce.frame_type == F_PING,
        "unexpected frame type before current frame is assigned: {ce:?}"
    );
}

#[test]
fn test_ack_truncation_at_block_count_boundary() {
    for blocks in [63u64, 64, 65] {
        let q = QuicFramer::new();
        let mut a =
            AckFrame { ecn_counters: Some(EcnCounts { ect0: 64, ect1: 65536, ce: 1 }), ..Default::default() };
        for i in 0..=blocks {
            let n = 1 + i * 2;
            a.packets.add(n);
            a.largest_acked = n;
        }
        let full = q.get_ietf_ack_frame_size(&a);
        let mut buffer = vec![0u8; full - 2];
        let mut w = QuicDataWriter::new(&mut buffer);
        let ok = q.append_ietf_ack_frame_and_type_byte(&mut w, &a);
        if blocks == 64 {
            assert!(
                !ok && q.detailed_error() == "ACK frame truncation fails",
                "rewrote a two-byte count as one byte, ok {ok} detail {}",
                q.detailed_error()
            );
            continue;
        }
        assert!(
            ok && w.remaining() == 0,
            "blocks {blocks}, detail {}, remaining {}",
            q.detailed_error(),
            w.remaining()
        );
        let mut r = QuicDataReader::new(w.data());
        let result = q.collect_ietf_frame_data(&mut r, EncryptionLevel::Application, |frame| {
            let got = frame.ack.as_ref().unwrap();
            assert!(
                got.packets.num_intervals() as u64 == blocks
                    && got.packets.min() == 3
                    && got.ecn_counters == a.ecn_counters,
                "blocks {blocks} decoded {got:?}"
            );
            Ok(())
        });
        assert!(result.is_ok(), "{result:?}");
    }
}

#[test]
fn test_frame_write_failure_at_field_boundary() {
    let new_id = NewConnectionIDFrame {
        sequence_number: 3,
        retire_prior_to: 1,
        connection_id: ConnectionID::new(b"abcd"),
        ..Default::default()
    };
    for (frame, room, detail) in [
        (QuicFrame { id: 1, value: 64, ..f(F_STOP_SENDING) }, 2, "Can not write application error code"),
        (QuicFrame { id: 5, offset: 4096, ..f(F_MAX_STREAM_DATA) }, 2, "Can not write MAX_STREAM_DATA byte-offset"),
        (
            QuicFrame { new_id: Some(Box::new(new_id)), ..f(F_NEW_CONNECTION_ID) },
            8,
            "Can not write New Connection ID Reset Token",
        ),
        (
            QuicFrame { id: 1, offset: 65, data_length: 1, data: Cow::Borrowed(&[1]), ..f(F_STREAM) },
            3,
            "Writing data offset failed.",
        ),
        (QuicFrame { ack: Some(Default::default()), ..f(F_ACK) }, 20, "Malformed ack frame"),
    ] {
        let q = QuicFramer::new();
        let mut buffer = vec![0u8; room];
        let mut w = QuicDataWriter::new(&mut buffer);
        assert!(
            q.append_ietf_frames(std::slice::from_ref(&frame), &mut w) == 0 && q.detailed_error() == detail,
            "type {:#x} room {room} got {:?}, want {detail:?}",
            frame.typ,
            q.detailed_error()
        );
    }
}

#[test]
fn test_malformed_outgoing_ack() {
    let q = QuicFramer::new();
    let n = q.get_serialized_frame_length(&f(F_ACK), 512, true, true);
    assert!(n == 0 && q.error_code.get() == Q_INTERNAL_ERROR, "null ACK length={n} error={:?}", q.error_code);
    for intervals in [&[][..], &[(5, 10)], &[(5, 12)]] {
        let frame = AckFrame { largest_acked: 10, packets: packets(intervals), ..Default::default() };
        let mut buffer = [0u8; 32];
        let mut w = QuicDataWriter::new(&mut buffer);
        assert_eq!(q.get_ietf_ack_frame_size(&frame), 3, "bad ACK measured");
        assert!(
            !q.append_ietf_ack_frame_and_type_byte(&mut w, &frame)
                && q.detailed_error() == "Malformed ack frame"
                && w.data() == [F_ACK as u8, 10, 0],
            "ACK encoded {:x?}, error {:?}",
            w.data(),
            q.detailed_error()
        );
    }
}

/// &Session{}: no stream and no crypto data.
struct EmptyProducer;

impl StreamFrameDataProducer for EmptyProducer {
    fn write_stream_data(&self, _: u32, _: u64, _: u64, _: &mut QuicDataWriter) -> WriteStreamDataResult {
        WriteStreamDataResult::StreamMissing
    }
    fn write_crypto_data(&self, _: EncryptionLevel, _: u64, _: u64, _: &mut QuicDataWriter) -> bool {
        false
    }
    fn get_flow_control_send_window_size(&self, _: u32) -> u64 {
        u64::MAX
    }
}

#[test]
fn test_frame_payload_length_and_producer() {
    for typ in [F_STREAM, F_CRYPTO] {
        let q = QuicFramer::new();
        let mut frame = QuicFrame { data: Cow::Borrowed(b"abextra"), data_length: 2, ..f(typ) };
        let wire = encode_test_frame(&q, &frame, true);
        assert!(wire.ends_with(b"ab"), "frame {typ:#x} encoded {wire:x?}");
        frame.data_length = 8;
        let mut buffer = [0u8; 32];
        let mut w = QuicDataWriter::new(&mut buffer);
        assert!(
            q.append_ietf_frames(std::slice::from_ref(&frame), &mut w) == 0
                && q.detailed_error() == "Writing frame data failed.",
            "frame {typ:#x} accepted short buffer"
        );
        let producer: Rc<dyn StreamFrameDataProducer> = Rc::new(EmptyProducer);
        *q.data_producer.borrow_mut() = Some(Rc::downgrade(&producer));
        frame.data_length = 2;
        let mut w = QuicDataWriter::new(&mut buffer);
        assert!(
            q.append_ietf_frames(std::slice::from_ref(&frame), &mut w) == 0
                && q.detailed_error() == "Writing frame data from producer failed.",
            "frame {typ:#x} bypassed producer"
        );
    }
}

#[test]
fn test_control_frame_uses_stream_id() {
    let q = QuicFramer::new();
    for (typ, id, want) in [
        (F_MAX_STREAM_DATA, INVALID_STREAM_ID, vec![F_MAX_DATA as u8, 10]),
        (F_MAX_DATA, 0, vec![F_MAX_STREAM_DATA as u8, 0, 10]),
        (F_STREAM_DATA_BLOCKED, INVALID_STREAM_ID, vec![F_DATA_BLOCKED as u8, 10]),
        (F_DATA_BLOCKED, 4, vec![F_STREAM_DATA_BLOCKED as u8, 4, 10]),
    ] {
        assert_eq!(encode_test_frame(&q, &QuicFrame { id, offset: 10, ..f(typ) }, true), want);
    }
}

#[test]
fn test_visitor_close_frame_type() {
    for (err, want) in [
        (ConnectionError::default(), F_CRYPTO),
        (ConnectionError { remote: true, frame_type: F_ACK, ..Default::default() }, F_ACK),
        (ConnectionError { application: true, ..Default::default() }, 0),
    ] {
        let err = Rc::new(err);
        let before = err.frame_type;
        let mut r = QuicDataReader::new(&[F_CRYPTO as u8, 0, 1, 1]);
        let result = QuicFramer::new().collect_ietf_frame_data(&mut r, EncryptionLevel::Initial, |_| {
            Err(QuicError::Connection(err.clone()))
        });
        let got = result.unwrap_err();
        let e = got.connection().expect("connection error");
        assert!(
            e.frame_type == want && err.frame_type == before,
            "visitor {err:?} returned {e:?}, want type {want:#x}"
        );
    }
}

impl Session {
    /// The frame data of an authenticated 1-RTT packet, received at `at`.
    fn process_test_frame_data(&self, data: &[u8], at: TimeTicks) -> ConnectionError {
        self.last_received_packet_info.set(ReceivedPacketInfo {
            decrypted: true,
            decrypted_level: EncryptionLevel::Application,
            packet_number: 1,
            receipt_time: at,
            now: at,
            ..Default::default()
        });
        let header = PacketHeader { form: PacketHeaderFormat::IetfShortHeaderPacket, ..Default::default() };
        let mut r = QuicDataReader::new(data);
        close_of(self.framer.process_ietf_frame_data(&mut r, &header, EncryptionLevel::Application, &*self.connection))
    }
}

#[test]
fn test_ack_visitor_validation_before_block_count() {
    let s = active_test_session();
    // The sender has not sent packet 8. No ACK blocks follow the delay.
    let ce = s.process_test_frame_data(&[F_ACK_ECN as u8, 8, 0], s.start());
    assert!(
        ce.internal == Q_INVALID_ACK_DATA && ce.frame_type == F_ACK_ECN && ce.reason == b"Largest observed too high.",
        "visitor error lost to frame decoder: {ce:?}"
    );
}

#[test]
fn test_ack_visitor_does_not_commit_truncated_ranges() {
    let s = active_test_session();
    let at = s.start();
    for n in 1..=3 {
        s.sent.send_test_packet(n, EncryptionLevel::Application, at, 1200, &[f(F_PING)], false);
    }
    s.idle_network_detector.on_packet_received(at + ms(20));
    let received = s.idle_network_detector.time_of_last_received_packet.get();
    // The first block [3,4) is followed by the gap and a missing second block.
    let ce = s.process_test_frame_data(&[F_ACK as u8, 3, 0, 1, 0, 0], received);
    assert!(
        ce.internal == Q_INVALID_ACK_DATA && ce.reason == b"Unable to read ack block value.",
        "unexpected truncated ACK error: {ce:?}"
    );
    let acked = s.sent.acked.borrow();
    assert!(
        s.sent.rtt.borrow().smoothed == ms(20) && acked.len() == 1 && acked[0].number == 3,
        "OnAckFrameStart or OnAckRange did not run in wire order"
    );
    assert!(
        s.sent.unacked.bytes_in_flight.get() == 3600
            && !s.sent.one_rtt_acked.get()
            && s.largest_seen_packets_with_ack.get()[PacketNumberSpace::ApplicationData.idx()] == NO_PACKET_NUMBER,
        "OnAckFrameEnd ran on an incomplete frame"
    );
}

#[test]
fn test_transport_close_retains_stream_flags() {
    for typ in F_STREAM as u8..F_STREAM as u8 + 8 {
        let s = active_test_session();
        let st = s.create_stream(0);
        st.sequencer.borrow_mut().close_offset = 0;
        let mut data = vec![typ, 0];
        if typ & 4 != 0 {
            data.push(0);
        }
        if typ & 2 != 0 {
            data.push(1);
        }
        data.push(1);
        let ce = s.process_test_frame_data(&data, s.start());
        assert!(
            ce.internal == Q_STREAM_DATA_BEYOND_CLOSE_OFFSET && ce.frame_type == typ as u64,
            "type {typ:#x}: {ce:?}"
        );
    }
}
