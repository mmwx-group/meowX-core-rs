// Rust translation of internal/quiche/quic/core/quic_crypto_stream_test.go (naiveproxy-go e610e492).

use super::quic_connection_test::{null, sent_wire};
use super::quic_packets_test::*;
use super::quiche_data_test::*;
use super::tls_handshaker_test::*;
use super::*;
use crate::internal::base::*;
use crate::internal::boringssl::ssl;

const INITIAL: EncryptionLevel = EncryptionLevel::Initial;
const HANDSHAKE: EncryptionLevel = EncryptionLevel::Handshake;

fn crypto_record(offset: u64, length: u64) -> FrameRecord {
    FrameRecord { typ: F_CRYPTO, offset, length, ..Default::default() }
}

/// The first Initial packet of the pending datagram.
#[track_caller]
fn split_initial(s: &Session) -> (FrameRecord, FrameRecord) {
    let coalesced = s.coalesced_packet.borrow();
    let frames = &coalesced.initial_packet.as_ref().expect("missing Initial").retransmittable_frames;
    assert_eq!(frames.len(), 2, "missing split Initial");
    (frames[0], frames[1])
}

impl Session {
    fn initial_buffer(&self) -> std::cell::RefMut<'_, StreamSendBufferInlining> {
        self.crypto_stream.substreams[PacketNumberSpace::InitialData.idx()].send_buffer.borrow_mut()
    }

    /// (streamBytesWritten, streamBytesOutstanding)
    fn initial_counters(&self) -> (u64, u64) {
        let b = self.initial_buffer();
        (b.stream_bytes_written, b.stream_bytes_outstanding)
    }

    fn crypto_acked(&self, offset: u64, length: u64) -> bool {
        self.crypto_stream.on_crypto_frame_acked(INITIAL, &crypto_record(offset, length), TimeDelta::ZERO)
    }
}

fn pending(b: &StreamSendBufferInlining) -> Vec<(u64, u64)> {
    b.pending_retransmissions.iter().map(|i| (i.lo, i.hi)).collect()
}

#[test]
fn test_crypto_stream_encryption_levels() {
    let s = initial_test_handshaker();
    let h = &s.crypto_stream;
    assert_eq!(boring_level(EncryptionLevel::LevelCount), boring_level(INITIAL), "unexpected invalid-level fallback");
    for (space, level) in [
        (PacketNumberSpace::InitialData, INITIAL),
        (PacketNumberSpace::HandshakeData, HANDSHAKE),
        (PacketNumberSpace::ApplicationData, EncryptionLevel::LevelCount),
        (PacketNumberSpace::SpaceCount, EncryptionLevel::LevelCount),
    ] {
        assert_eq!(h.get_encryption_level_to_send_crypto_data_of_space(space), level, "{space:?}");
    }
    for level in [INITIAL, HANDSHAKE, EncryptionLevel::EarlyData, EncryptionLevel::Application] {
        assert_eq!(
            h.is_crypto_frame_expected_for_encryption_level(level),
            level != EncryptionLevel::EarlyData,
            "unexpected CRYPTO legality {level}"
        );
    }
    s.framer.current_frame_type.set(F_CRYPTO);
    let sent = s.send_session_crypto_data(None, HANDSHAKE, 1, 0, TransmissionType::NotRetransmission);
    assert_eq!(sent.0, 0);
    let e = s.connection_error();
    assert!(
        e.internal == Q_MISSING_WRITE_KEYS
            && e.reason == b"Try to send crypto data with missing keys of encryption level: ENCRYPTION_HANDSHAKE"
            && e.frame_type == F_CRYPTO,
        "missing keys {e:?}"
    );
}

#[test]
fn test_crypto_stream_write_in_packet_scope() {
    let s = initial_test_handshaker();
    let h = &s.crypto_stream;
    let f = s.connection.scoped_packet_flusher(s.start());
    let contains = |level| s.coalesced_packet.borrow().contains_packet_of_encryption_level(level);
    h.add_handshake_data(boring_level(INITIAL), b"initial").unwrap();
    assert!(
        s.creator.has_pending_frames()
            && h.state.get() == HandshakeState::HandshakeStart
            && !h.has_buffered_crypto_frames(),
        "Initial did not enter the active packet"
    );
    h.set_write_secret(boring_level(HANDSHAKE), TLS_AES_128_GCM_SHA256, &[0; 32]).unwrap();
    assert!(!s.creator.has_pending_frames() && contains(INITIAL), "switch did not serialize pending Initial");
    h.add_handshake_data(boring_level(HANDSHAKE), b"handshake").unwrap();
    assert!(
        h.state.get() == HandshakeState::HandshakeProcessed
            && !h.one_rtt_keys_available()
            && !s.creator.has_pending_frames()
            && contains(HANDSHAKE),
        "Handshake not serialized immediately"
    );
    ssl::QUICMethod::flush_flight(&*HandshakerCallbacks::new(&h.parser)).unwrap();
    f.flush().unwrap();
    assert!(
        h.initial_keys_dropped.get() && s.framer.encrypter(INITIAL).is_none() && s.framer.decrypter(INITIAL).is_none(),
        "Initial keys not dropped"
    );
    assert!(h.on_handshake_done_received(s.start()).is_err(), "HANDSHAKE_DONE before handshake completion");
    h.state.set(HandshakeState::HandshakeComplete);
    for _ in 0..2 {
        h.on_handshake_done_received(s.start()).unwrap();
        assert!(
            h.state.get() == HandshakeState::HandshakeConfirmed
                && h.one_rtt_keys_available()
                && s.framer.encrypter(HANDSHAKE).is_none(),
            "handshake not confirmed"
        );
    }
}

#[test]
fn test_crypto_stream_defers_while_processing_with_initial_keys() {
    let s = initial_test_handshaker();
    let h = &s.crypto_stream;
    let f = s.connection.scoped_packet_flusher(s.start());
    h.set_write_secret(boring_level(HANDSHAKE), TLS_AES_128_GCM_SHA256, &[0; 32]).unwrap();
    s.framer.is_processing_packet.set(true);
    h.add_handshake_data(boring_level(HANDSHAKE), b"finished").unwrap();
    let written = || {
        let b = h.substreams[PacketNumberSpace::HandshakeData.idx()].send_buffer.borrow();
        (b.stream_bytes_written, b.stream_bytes_outstanding)
    };
    assert!(
        written() == (0, 0)
            && h.has_buffered_crypto_frames()
            && !s.creator.has_pending_frames()
            && s.coalesced_packet.borrow().length == 0,
        "handshake data consumed before leaving the packet callback"
    );
    s.framer.is_processing_packet.set(false);
    s.on_can_write(&f);
    assert!(
        written() == (8, 8)
            && !h.has_buffered_crypto_frames()
            && s.coalesced_packet.borrow().contains_packet_of_encryption_level(HANDSHAKE),
        "missing handshake data after the callback"
    );
    sent_wire(&f);
}

#[test]
fn test_crypto_stream_partial_initial_accounting() {
    const LENGTH: u64 = 2048;
    let s = initial_test_handshaker();
    let h = &s.crypto_stream;
    s.set_max_packet_length(1250);
    let f = s.connection.scoped_packet_flusher(s.start());
    h.write_crypto_data(INITIAL, &[0; LENGTH as usize]).unwrap();
    let (head, tail) = split_initial(&s);
    let sub_middle = || h.substreams[PacketNumberSpace::InitialData.idx()].middle.get();
    let counters = || s.initial_counters();
    let middle = sub_middle();
    let written = head.length + tail.length;
    assert!(
        written != 0 && written < LENGTH && counters() == (written, written) && written + middle.length() == LENGTH,
        "first datagram consumption {written} {:?} {middle:?}",
        counters()
    );
    sent_wire(&f);
    for frame in [head, tail] {
        assert!(s.crypto_acked(frame.offset, frame.length), "first datagram ACK {frame:?}");
    }
    assert!(counters().1 == 0 && h.has_buffered_crypto_frames(), "unsent middle counted as outstanding");
    let f = s.connection.scoped_packet_flusher(s.start());
    s.send_alarm.set(s.start() + sec(1));
    h.write_buffered_crypto_frames(&f);
    assert!(counters().0 == written && sub_middle() == middle, "blocked middle was consumed");
    s.send_alarm.set(null());
    h.write_buffered_crypto_frames(&f);
    assert!(
        counters() == (LENGTH, middle.length()) && !h.has_buffered_crypto_frames(),
        "resumed middle consumption"
    );
    sent_wire(&f);
    assert!(
        s.crypto_acked(middle.lo, middle.length()) && counters().1 == 0 && s.initial_buffer().size() == 0,
        "middle ACK did not release all data"
    );
}

#[test]
fn test_crypto_stream_retry_after_split_initial() {
    const LENGTH: u64 = 2048;
    let s = initial_test_handshaker();
    let h = &s.crypto_stream;
    s.set_max_packet_length(1250);
    s.replace_initial_server_connection_id(ConnectionID::new(&unhex("8394c8f03e515708")));
    s.initial_buffer().save_stream_data(&[0; LENGTH as usize]);
    for _ in 0..2 {
        let f = s.connection.scoped_packet_flusher(s.start());
        h.write_buffered_crypto_frames(&f);
        sent_wire(&f);
    }
    let counters = || s.initial_counters();
    assert_eq!(counters(), (LENGTH, LENGTH), "original flight incomplete");
    // RFC 9001 A.4. A Retry requeues all Initial frames. The interval
    // set merges them back into one contiguous ClientHello.
    let retry = unhex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
    let mut r = QuicDataReader::new(&retry);
    let mut header = PacketHeader::default();
    assert!(s.framer.process_ietf_packet_header(&mut r, &mut header), "{}", s.framer.detailed_error());
    assert!(
        s.framer.process_retry_packet(&mut r, &header, &*s.connection).unwrap() && s.stats.retry_packet_processed.get(),
        "Retry"
    );
    let next = s.initial_buffer().next_pending_retransmission();
    assert!(next.offset == 0 && next.length == LENGTH, "Retry did not combine all ranges {next:?}");
    let f = s.connection.scoped_packet_flusher(s.start());
    h.write_pending_crypto_retransmission(&f);
    let (head, tail) = split_initial(&s);
    let middle = (head.length, tail.offset);
    assert!(
        head.offset == 0
            && (55..=86).contains(&head.length)
            && tail.offset + tail.length == LENGTH
            && pending(&s.initial_buffer()) == [middle],
        "incorrect retransmission ranges {head:?} {tail:?}"
    );
    sent_wire(&f);
    // The first packet's ACK can arrive before the writer gets another turn.
    for frame in [tail, head] {
        assert!(s.crypto_acked(frame.offset, frame.length), "Retry ACK {frame:?}");
    }
    let middle_length = middle.1 - middle.0;
    assert_eq!(counters(), (LENGTH, middle_length), "Retry counted new bytes");
    let f = s.connection.scoped_packet_flusher(s.start());
    s.send_alarm.set(s.start() + sec(1));
    h.write_pending_crypto_retransmission(&f);
    assert_eq!(pending(&s.initial_buffer()), [middle], "paced middle consumed");
    s.send_alarm.set(null());
    h.write_pending_crypto_retransmission(&f);
    sent_wire(&f);
    assert!(!s.initial_buffer().has_pending_retransmission(), "middle Retry datagram");
    assert!(
        s.crypto_acked(middle.0, middle_length) && counters().1 == 0 && s.initial_buffer().size() == 0,
        "Retry middle ACK did not release the send buffer"
    );
}

#[test]
fn test_crypto_stream_retransmit_across_acked_hole() {
    const LENGTH: u64 = 4096;
    let s = initial_test_handshaker();
    let h = &s.crypto_stream;
    s.set_max_packet_length(1250);
    s.initial_buffer().save_stream_data(&[0; LENGTH as usize]);
    s.initial_buffer().on_stream_data_consumed(LENGTH);
    let lost = crypto_record(0, LENGTH);
    h.on_crypto_frame_lost(INITIAL, &lost);
    assert!(s.crypto_acked(2048, 128), "overlapping ACK");
    let f = s.connection.scoped_packet_flusher(s.start());
    assert!(
        !h.retransmit_data(&f, INITIAL, &lost, TransmissionType::PtoRetransmission),
        "PTO consumed the whole range in a single packet"
    );
    let (first, last) = split_initial(&s);
    assert!(
        first.offset == 0
            && last.offset + last.length == 2048
            && pending(&s.initial_buffer()) == [(first.length, last.offset), (2176, LENGTH)],
        "PTO erased unsent CRYPTO data {first:?} {last:?}"
    );
    sent_wire(&f);
    for _ in 0..4 {
        if !s.initial_buffer().has_pending_retransmission() {
            break;
        }
        let f = s.connection.scoped_packet_flusher(s.start());
        h.write_pending_crypto_retransmission(&f);
        sent_wire(&f);
    }
    let counters = || s.initial_counters();
    assert!(
        !s.initial_buffer().has_pending_retransmission() && counters() == (LENGTH, LENGTH - 128),
        "lost original offsets {:?}",
        counters()
    );
    assert!(s.crypto_acked(0, LENGTH) && counters().1 == 0 && s.initial_buffer().size() == 0, "overlap not released");
}

#[test]
fn test_pending_crypto_retransmission_across_acked_hole() {
    const DATA: &[u8; 12] = b"abc123456789";
    let s = initial_test_handshaker();
    let h = &s.crypto_stream;
    s.initial_buffer().save_stream_data(DATA);
    s.initial_buffer().on_stream_data_consumed(DATA.len() as u64);
    h.on_crypto_frame_lost(INITIAL, &crypto_record(0, DATA.len() as u64));
    assert!(s.crypto_acked(3, 4), "partial ACK");

    // WritePendingCryptoRetransmission continues with the next pending
    // interval when the first one fits, even in the same Initial packet.
    let f = s.connection.scoped_packet_flusher(s.start());
    h.write_pending_crypto_retransmission(&f);
    let wire = sent_wire(&f);
    let peer = test_peer_framer_of(&s);
    peer.install_decrypter(INITIAL, s.framer.encrypter(INITIAL).unwrap());
    let p = peer.read_packet(&wire);
    assert!(
        p.h.get_encryption_level() == INITIAL && p.remaining.is_none(),
        "expected a single Initial packet"
    );
    let mut received = [0; DATA.len()];
    for frame in peer.test_frames(&p.plain.unwrap(), INITIAL) {
        if frame.typ == F_CRYPTO {
            received[frame.offset as usize..][..frame.data.len()].copy_from_slice(&frame.data);
        }
    }
    assert!(
        received == *b"abc\0\0\0\x0056789"
            && !h.has_pending_crypto_retransmission()
            && s.initial_buffer().stream_bytes_outstanding == 8,
        "retransmitted {received:?}"
    );
}

#[test]
fn test_crypto_stream_neuters_only_outstanding_ranges() {
    let s = initial_test_handshaker();
    let h = &s.crypto_stream;
    s.initial_buffer().save_stream_data(b"abc123456789");
    s.initial_buffer().on_stream_data_consumed(12);
    assert!(s.crypto_acked(3, 4), "partial ACK");
    h.on_crypto_frame_lost(INITIAL, &crypto_record(0, 12));
    assert_eq!(pending(&s.initial_buffer()).len(), 2);
    h.neuter_stream_data_of_encryption_level(INITIAL);
    {
        let b = s.initial_buffer();
        assert!(
            b.stream_bytes_outstanding == 0
                && !b.has_pending_retransmission()
                && b.bytes_acked.contains_range(0, 12)
                && b.size() == 0,
            "pending CRYPTO range survived key discard"
        );
    }
    let seq = &h.substreams[PacketNumberSpace::InitialData.idx()].sequencer;
    let tail = QuicFrame { typ: F_CRYPTO, offset: 6, data: b"tail"[..].into(), ..Default::default() };
    seq.borrow_mut().on_crypto_frame(&tail).unwrap();
    s.discard_old_decryption_key(INITIAL);
    assert_eq!(seq.borrow().num_bytes_buffered(), 4, "key discard prematurely freed unread CRYPTO");
}
