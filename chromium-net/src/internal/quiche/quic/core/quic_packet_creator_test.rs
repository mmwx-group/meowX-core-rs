// Rust translation of internal/quiche/quic/core/quic_packet_creator_test.go (naiveproxy-go e610e492).

use std::cell::Cell;
use std::fmt::Write;
use std::rc::Rc;

use sha2::{Digest, Sha256};

use super::quic_packets_test::*;
use super::quic_sent_packet_manager_test::{ack_frame, ping};
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::tls_handshaker_test::*;
use super::*;
use crate::internal::base::*;

#[derive(Clone, Copy)]
struct CreatorWrite {
    id: u32,
    off: u64,
    n: usize,
    fin: bool,
    window: u64,
}

fn creator_write(id: u32, off: u64, n: usize, fin: bool, window: u64) -> CreatorWrite {
    CreatorWrite { id, off, n, fin, window }
}

fn creator_crypter() -> PacketCrypter {
    let mut enc = create_from_cipher_suite(TLS_AES_128_GCM_SHA256).unwrap();
    enc.set_key(&[1; 16]).unwrap();
    assert!(enc.set_iv(&[2; 12]));
    enc.set_header_protection_key(&[3; 16]).unwrap();
    enc
}

pub(super) fn creator_keys() -> Rc<PacketCrypter> {
    Rc::new(creator_crypter())
}

fn wire_digest(wire: &[u8]) -> String {
    format!("{}.{} ", wire.len(), hex_encode(&Sha256::digest(wire)))
}

fn is_crypto_level(level: EncryptionLevel) -> bool {
    level == EncryptionLevel::Initial || level == EncryptionLevel::Handshake
}

const MODES: [EncryptionLevel; 4] = [
    EncryptionLevel::Application,
    EncryptionLevel::EarlyData,
    EncryptionLevel::Initial,
    EncryptionLevel::Handshake,
];

/// The state of `mode`, `maximum`, `pn`, `soft`, `prefix` and `budget` in the
/// arguments of the reference program.
#[derive(Clone, Copy)]
struct CreatorCase {
    mode: usize,
    maximum: usize,
    pn: u8,
    soft: usize,
    prefix: i64,
    budget: i64,
}

impl ReferenceCases {
    /// Run the transport's buffered stream scheduler, not a model of its
    /// packet lengths. QUICHE's test producer serves identical bytes at
    /// arbitrary offsets, including offsets above the current address space.
    /// Each digest covers the entire packet after AEAD and header protection.
    #[track_caller]
    fn creator(&mut self, case: CreatorCase, writes: &[CreatorWrite]) {
        let CreatorCase { mode, maximum, pn, soft, prefix, mut budget } = case;
        let mut input = format!("G {mode} {maximum} {pn} {soft} {prefix} {budget} {}", writes.len());
        let mut out = String::new();
        let level = MODES[mode];
        let s = bare_session_with_random(b"abcdefgh", seeded_random([1, 2, 3, 4]));
        s.crypto_stream.encryption_established.set(!is_crypto_level(level));
        s.flow_controller.send_window_offset.set(MAX_VAR_INT);
        s.creator.set_max_packet_length(maximum as u64);
        s.on_new_encryption_key_available(level, creator_crypter()).unwrap();
        let crypto = &s.crypto_stream.substreams[get_packet_number_space(level).idx()];
        let release = s.scoped_stream_flusher();
        for w in writes {
            write!(input, " {} {} {} {} {}", w.id, w.off, w.n, bit(w.fin), w.window).unwrap();
            let data: Vec<u8> = (0..w.n as u64).map(|j| (w.id as u64 * 53 + w.off + j) as u8).collect();
            if is_crypto_level(level) {
                let mut b = crypto.send_buffer.borrow_mut();
                b.stream_bytes_written = w.off;
                b.stream_offset = w.off;
                b.save_stream_data(&data);
                continue;
            }
            let st = s.stream(w.id).unwrap_or_else(|| {
                let st = Stream::new(w.id, &s, false);
                st.flow_controller.send_window_offset.set(w.window);
                st.send_buffer.borrow_mut().stream_bytes_written = w.off;
                st.send_buffer.borrow_mut().stream_offset = w.off;
                s.stream_map.borrow_mut().insert(w.id, st.clone());
                st
            });
            assert_eq!(st.send_buffer.borrow().stream_offset, w.off, "noncontiguous test data {input}");
            st.write_or_buffer_data(&data, w.fin).unwrap();
        }
        drop(release);
        let (mut total, mut fins) = (0, 0);
        let mut first = true;
        while budget != 0 {
            let mut p = s.creator.start_packet(level, pn, maximum);
            if first && soft > 0 {
                p.set_soft_max_packet_length(soft);
            }
            if first && prefix != 0 {
                let f = match prefix {
                    -2 => QuicFrame { typ: F_PATH_RESPONSE, data: vec![0; 8].into(), ..Default::default() },
                    -1 => ping(),
                    _ => QuicFrame { typ: F_PADDING, value: prefix as u64, ..Default::default() },
                };
                assert!(p.add_frame(&f, TransmissionType::NotRetransmission), "test prefix {input}");
            }
            // The flusher finds the packet in the creator. It has no delegate.
            let current = &s.creator.packet;
            current.set(p);
            if is_crypto_level(level) {
                let (offset, written) = {
                    let b = crypto.send_buffer.borrow();
                    (b.stream_offset, b.stream_bytes_written)
                };
                let (consumed, _) = current.consume_crypto_data(None, crypto, offset - written, written);
                crypto.send_buffer.borrow_mut().on_stream_data_consumed(consumed);
            } else {
                // The creator reference delegates flow control to a fixed send
                // window. It has no session controller to enqueue BLOCKED frames.
                if s.control_frame_manager.willing_to_write() {
                    for f in s.control_frame_manager.test_frames() {
                        assert!(
                            f.typ == F_STREAM_DATA_BLOCKED || f.typ == F_DATA_BLOCKED,
                            "unexpected control frame {:x}",
                            f.typ
                        );
                    }
                    s.control_frame_manager.reset();
                }
                s.on_can_write(&ScopedPacketFlusher {
                    conn: &s.connection,
                    active: false,
                    handshake_packet_sent: false,
                    sending_ping: Cell::new(false),
                    now: TimeTicks::default(),
                    err: Default::default(),
                });
            }
            let mut p = std::mem::take(&mut *current.borrow_mut());
            let has_crypto = || crypto.has_data();
            if p.frames.is_empty() {
                // A soft limit too small for the first STREAM causes the current
                // datagram to finish. The next one starts with the hard limit.
                if p.has_soft_max_packet_length() {
                    first = false;
                    continue;
                }
                assert!(!s.has_stream_writes() && !has_crypto(), "stuck: {input}");
                break;
            }
            if first && prefix == -2 && mode == 0 {
                p.needs_full_padding = true;
            }
            if level != EncryptionLevel::Application {
                p.fate = SerializedPacketFate::CoalescePacket;
            }
            for f in &p.frames {
                if f.typ == F_STREAM || f.typ == F_CRYPTO {
                    total += f.data_length as usize;
                    fins += bit(f.fin);
                }
            }
            p.packet_number = s.creator.assign_packet_number(&mut p.header);
            assert!(
                p.serialize_packet(true) && p.size == 0 && !p.encrypted_buffer.is_empty(),
                "serialize {input}, size {}, got {}",
                p.size,
                p.encrypted_buffer.len()
            );
            out.push_str(&wire_digest(&p.encrypted_buffer));
            budget -= 1;
            if !s.has_stream_writes() && !has_crypto() {
                break;
            }
            first = false;
        }
        write!(out, "{total} {fins}").unwrap();
        self.check(input, out);
    }
}

impl ControlFrameManager {
    /// s.controlFrameManager = newControlFrameManager(s)
    pub(super) fn reset(&self) {
        self.control_frames.take();
        let fresh = ControlFrameManager::new(self.delegate.borrow().clone());
        self.last_control_frame_id.set(fresh.last_control_frame_id.get());
        self.least_unacked.set(fresh.least_unacked.get());
        self.least_unsent.set(fresh.least_unsent.get());
        self.pending_retransmissions.take();
        self.window_update_frames.take();
        self.num_buffered_max_stream_frames.set(0);
    }
}

impl CryptoSubstream {
    pub(super) fn has_data(&self) -> bool {
        let b = self.send_buffer.borrow();
        let middle = self.middle.get();
        middle.lo < middle.hi || b.has_pending_retransmission() || b.stream_bytes_written < b.stream_offset
    }
}

#[test]
fn test_packet_creator_frame_retries() {
    // Compare the acceptance and ciphertext of 36 QuicPacketCreator
    // cases. Empty and full packets consult ShouldGeneratePacket.
    // A frame that fits in a pending packet does not.
    let mut rc = ReferenceCases::default();
    for padding in [0i64, 4, -1] {
        for (g, gate) in ["blocked", "paced", "open"].into_iter().enumerate() {
            for (action, typ) in [F_PATH_RESPONSE, F_ACK, F_MAX_STREAM_DATA, F_PING].into_iter().enumerate() {
                let s = active_test_session();
                *s.creator.server_id.borrow_mut() = ConnectionID::new(b"abcdefgh");
                s.creator.set_encrypter(EncryptionLevel::Application, creator_keys());
                s.set_max_packet_length(1250);
                match gate {
                    "blocked" => s.set_writer(&busy_writer()),
                    "paced" => s.send_alarm.set(s.start() + TimeDelta::from_seconds(1)),
                    _ => {}
                }
                let f = s.connection.scoped_packet_flusher(s.start());
                let p = f.packet_at_level(EncryptionLevel::Application).unwrap();
                if padding != 0 {
                    let frame = QuicFrame { typ: F_PADDING, value: padding as u64, ..Default::default() };
                    assert!(p.add_frame(&frame, TransmissionType::NotRetransmission), "padding");
                }
                let ok = match typ {
                    F_PATH_RESPONSE => p.add_path_response_frame(&[0; 8]),
                    F_ACK => p.flush_ack_frame(&QuicFrame {
                        typ: F_ACK,
                        ack: Some(ack_frame(23, &[(23, 24)]).into()),
                        ..Default::default()
                    }),
                    F_MAX_STREAM_DATA => p.consume_retransmittable_control_frame(&QuicFrame {
                        typ,
                        control_id: 1,
                        id: 4,
                        offset: 100,
                        ..Default::default()
                    }),
                    _ => p.consume_retransmittable_control_frame(&ping()),
                };
                let wire = f.flush().unwrap();
                let mut out = String::new();
                if !wire.is_empty() {
                    out.push_str(&wire_digest(&wire));
                }
                while !s.buffered_packets.borrow().empty() {
                    out.push_str(&wire_digest(&s.write_queued_packets()));
                }
                write!(out, "{}", bit(ok)).unwrap();
                rc.check(format!("K {padding} {g} {action}"), out);
            }
        }
    }
    rc.run("cabe18fbeac765e41cfe9528813279ffbeac9eb448c6e176038fbe06c8337f8a");
}

#[test]
fn test_packet_creator_data_gates() {
    // Give the C++ creator a budget of zero or one serialized packet.
    // This creator asks its connection for the equivalent decision at
    // each write. Compare both the reported consumption and wire bytes.
    let mut rc = ReferenceCases::default();
    for (mode, level) in MODES.into_iter().enumerate() {
        for n in [7usize, 2048] {
            let mut gates = vec!["blocked", "paced", "initial-processing", "pto", "open"];
            if level == EncryptionLevel::Initial {
                // MultiPacketChaosProtect is independent of transmission
                // type. Retry must produce the same protected payload.
                gates.push("retry");
            }
            for gate in gates {
                let s = initial_test_handshaker();
                s.creator.random.state.set([1, 2, 3, 4]);
                *s.creator.server_id.borrow_mut() = ConnectionID::new(b"abcdefgh");
                s.creator.set_encrypter(level, creator_keys());
                s.set_max_packet_length(1250);
                s.flow_controller.send_window_offset.set(1 << 20);
                s.config_mut().initial_max_stream_data_bytes_outgoing_bidirectional.set_received_value(1 << 20);
                let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
                let mut budget = 0;
                match gate {
                    "blocked" => s.set_writer(&busy_writer()),
                    "paced" => s.send_alarm.set(s.start() + TimeDelta::from_seconds(1)),
                    "initial-processing" => s.framer.is_processing_packet.set(true),
                    "pto" => {
                        s.set_writer(&busy_writer());
                        s.sent.pending_timer_transmission_count.set(1);
                        budget = 1;
                    }
                    _ => budget = 1,
                }
                let mut p = s.creator.start_packet(level, 1, 1250);
                p.delegate = Some(Rc::downgrade(&s.connection));
                p.now = s.start();
                if gate == "retry" {
                    p.set_transmission_type(TransmissionType::HandshakeRetransmission);
                }
                let p = CurrentPacket::new(p);
                let (consumed, fin) = if is_crypto_level(level) {
                    let sub = &s.crypto_stream.substreams[get_packet_number_space(level).idx()];
                    sub.send_buffer.borrow_mut().save_stream_data(&data);
                    (p.consume_crypto_data(None, sub, n as u64, 0).0, false)
                } else {
                    let st = s.create_stream(0);
                    st.send_buffer.borrow_mut().save_stream_data(&data);
                    p.consume_data(0, n as u64, 0, true, &Cell::new(false))
                };
                let mut out = String::new();
                let mut p = p.borrow_mut();
                if !p.frames.is_empty() {
                    if level != EncryptionLevel::Application {
                        p.fate = SerializedPacketFate::CoalescePacket;
                    }
                    p.packet_number = s.creator.assign_packet_number(&mut p.header);
                    assert!(p.serialize_packet(true), "serialize {mode} {n} {gate}");
                    out.push_str(&wire_digest(&p.encrypted_buffer));
                }
                write!(out, "{consumed} {}", bit(fin)).unwrap();
                rc.check(format!("G {mode} 1250 1 0 0 {budget} 1 0 0 {n} 1 1048576"), out);
            }
        }
    }
    rc.run("ab3c4caa82ed547cfb1309532eb387a85c4b62ce21634dc9a11382e864fa0536");
}

#[test]
fn test_consume_data_reference() {
    let mut rc = ReferenceCases::default();
    const WINDOW: u64 = 1 << 20;
    let plain = CreatorCase { mode: 0, maximum: 1250, pn: 1, soft: 0, prefix: 0, budget: -1 };
    // QuicSpdyStream writes the HTTP/3 frame header before the payload.
    // Adjacent writes from the same stream may coalesce only *after* the
    // packet creator reserved a new STREAM header. Check both sides of
    // the hard-coded fast-path threshold and the short tail packet.
    for mode in [0, 1] {
        for pn in [1, 2, 4] {
            for off in [0, 1, 60, 63, 64, (1 << 14) - 4, 1 << 14, 1 << 30] {
                for n in [
                    1, 5, 62, 63, 64, 65, 1198, 1200, 1218, 1220, 1249, 1250, 1451, 1452, 1453, 2450, 2653, 2669, 2670,
                    2671, 3455, 4096, 16384,
                ] {
                    rc.creator(
                        CreatorCase { mode, pn, ..plain },
                        &[
                            creator_write(0, off, 4, false, WINDOW),
                            creator_write(0, off + 4, n, true, WINDOW),
                            creator_write(4, 0, 9, true, WINDOW),
                        ],
                    );
                }
            }
        }
    }
    // Unprefixed writes enter ConsumeDataFastPath iff n > 1452. In
    // particular, an otherwise valid short tail cannot take the next flow.
    for mode in [0, 1] {
        for pn in [1, 2, 4] {
            for n in [
                1usize, 62, 63, 64, 1208, 1211, 1220, 1221, 1222, 1223, 1451, 1452, 1453, 1454, 2450, 8192, 16385, 65536,
            ] {
                for same in [false, true] {
                    let next = if same {
                        creator_write(0, n as u64, 0, true, WINDOW)
                    } else {
                        creator_write(4, 0, 9, true, WINDOW)
                    };
                    rc.creator(CreatorCase { mode, pn, ..plain }, &[creator_write(0, 0, n, false, WINDOW), next]);
                }
            }
        }
    }
    let rng = SharedRand::new(3187);
    for j in 0..2500 {
        let mode = rng.intn(2);
        let pn = [1, 2, 4][rng.intn(3)];
        let maximum = [1200, 1230, 1250, 1452][rng.intn(4)];
        // Go evaluates the elements before the index.
        let sizes = [0, 1, 2, 5, 63, 64, 1451, 1452, 1453, 6001, 1 + rng.intn(9000)];
        let n = sizes[rng.intn(11)];
        let id = [0, 4, 60, 64, 1 << 14, 1 << 30][rng.intn(6)];
        let off = [0, 1, 63, 64, (1 << 14) - 1, 1 << 14, 1 << 30, 1 << 35][rng.intn(8)];
        let (mut prefix, mut soft, mut budget) = (0, 0, -1);
        match j % 5 {
            0 => prefix = -1,
            1 if mode == 0 => prefix = -2,
            2 => prefix = (maximum - 50 - rng.intn(10)) as i64,
            3 => soft = 24 + rng.intn(maximum - 24),
            4 => budget = 1 + rng.intn(6) as i64,
            _ => {}
        }
        let mut w = creator_write(id, off, n, n == 0 || rng.intn(2) == 0, WINDOW);
        if j % 7 == 0 {
            w.window = rng.intn(n + 1) as u64;
        }
        let case = CreatorCase { mode, maximum, pn, soft, prefix, budget };
        rc.creator(case, &[w, creator_write(8, 0, 17, true, WINDOW)]);
    }
    // In particular a FIN-only frame must not consume the exact remaining
    // header length. Try all the tiny residues of a coalesced datagram.
    for pn in [1u8, 2, 4] {
        for space in 0..=20 {
            for n in [0, 1, 63, 2000] {
                let writes = [creator_write(0, 0, n, true, WINDOW), creator_write(8, 0, 2, false, WINDOW)];
                rc.creator(CreatorCase { pn, soft: 25 + pn as usize + space, ..plain }, &writes);
                let prefix = 1250 - 25 - pn as i64 - space as i64;
                rc.creator(CreatorCase { pn, prefix, ..plain }, &writes);
            }
        }
    }
    rc.run("51b506a27a62754fb485bca578bda6bc34bc2ef7b47a6f939a487280ca3c913f");
}

#[test]
fn test_consume_crypto_data_reference() {
    let mut rc = ReferenceCases::default();
    for mode in [2, 3] {
        for maximum in [1200, 1230, 1250, 1452] {
            for pn in [1, 2, 4] {
                for n in [
                    1, 2, 54, 55, 63, 64, 512, 1024, 1148, 1150, 1184, 1199, 1200, 1201, 1205, 1206, 1207, 1208, 1209,
                    1210, 1211, 1250, 1452, 1732, 2048, 2400, 4095, 4096, 8192, 16384,
                ] {
                    let case = CreatorCase { mode, maximum, pn, soft: 0, prefix: 0, budget: -1 };
                    rc.creator(case, &[creator_write(0, 0, n, false, MAX_VAR_INT)]);
                }
            }
        }
    }
    rc.run("a599745016c57a948dded37896a8df7ddfd01a2357ec1d6753b3d45e3ffef79e");
}

/// The same writes also go through QuicCoalescedPacket with a fixed
/// identity and ECN value. Compare the final UDP payloads, including
/// the reserialized Initial's chaos protection and datagram padding.
#[test]
fn test_coalesced_data_reference() {
    let mut rc = ReferenceCases::default();
    for maximum in [1200usize, 1230, 1250, 1452] {
        let mut hellos = vec![
            0, 63, 64, 552, 1040, 1100, 1138, 1147, 1150, 1160, 1170, 1173, 1175, 1180, 1192, 1199, 1200, 1209, 1210,
            1220, 1435, 1732, 1920, 2399, 2400, 2450, 3257, 4096, 8192,
        ];
        // Around the previous long header's SetSoftMaxPacketLength guard,
        // a short header with an entire tiny write may still fit.
        hellos.extend((24..=39).map(|spare| maximum - 119 - spare));
        // Lifting the soft limit can move Handshake into a fresh datagram.
        // Its remaining capacity is still available to the first 1-RTT packet.
        hellos.extend([maximum - 75, maximum - 76, maximum - 77, maximum - 78]);
        for hello in hellos {
            for (handshake, request) in [
                (0usize, 0usize),
                (0, 3),
                (0, 31),
                (0, 65),
                (0, 200),
                (0, 1452),
                (0, 1453),
                (0, 3000),
                (43, 0),
                (43, 1),
                (43, 3),
                (43, 4),
                (43, 8),
                (43, 9),
                (43, 60),
                (43, 512),
                (43, 2600),
                (63, 7),
                (64, 8),
                (65, 9),
                (2000, 16),
            ] {
                let count = [hello, handshake, request].into_iter().filter(|n| *n > 0).count();
                if count < 2 {
                    continue;
                }
                let s = bare_session_with_random(b"abcdefgh", seeded_random([1, 2, 3, 4]));
                s.config_mut().initial_max_stream_data_bytes_unidirectional.set_received_value(1 << 20);
                s.creator.set_max_packet_length(maximum as u64);
                s.flow_controller.send_window_offset.set(MAX_VAR_INT);
                let mut input = format!("G 4 {maximum} 1 0 0 -1 {count}");
                for (action, n, level) in
                    [(2, hello, EncryptionLevel::Initial), (3, handshake, EncryptionLevel::Handshake)]
                {
                    if n == 0 {
                        continue;
                    }
                    s.on_new_encryption_key_available(level, creator_crypter()).unwrap();
                    let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
                    let sub = &s.crypto_stream.substreams[get_packet_number_space(level).idx()];
                    sub.send_buffer.borrow_mut().save_stream_data(&data);
                    write!(input, " {action} 0 0 {n} 0 1048576").unwrap();
                }
                let mut st = None;
                if request > 0 {
                    let (action, level) =
                        if handshake != 0 { (0, EncryptionLevel::Application) } else { (1, EncryptionLevel::EarlyData) };
                    s.crypto_stream.encryption_established.set(true);
                    s.on_new_encryption_key_available(level, creator_crypter()).unwrap();
                    let stream = s.create_stream(2);
                    let data: Vec<u8> = (0..request).map(|i| (2 * 53 + i) as u8).collect();
                    stream.write_or_buffer_data(&data, false).unwrap();
                    st = Some(stream);
                    write!(input, " {action} 2 0 {request} 0 1048576").unwrap();
                }
                let mut out = String::new();
                for i in 0.. {
                    assert!(i <= 24, "coalesced packet did not terminate {input}");
                    let wire = s
                        .connection
                        .on_can_write(unix(i + 1))
                        .unwrap_or_else(|err| panic!("datagram {i}: {err:?} {input}"));
                    if wire.is_empty() {
                        break;
                    }
                    out.push_str(&wire_digest(&wire));
                }
                assert!(
                    st.is_none_or(|st| st.buffered_data_bytes() == 0)
                        && !s.crypto_stream.substreams[PacketNumberSpace::InitialData.idx()].has_data()
                        && !s.crypto_stream.substreams[PacketNumberSpace::HandshakeData.idx()].has_data(),
                    "unsent data {input}"
                );
                write!(out, "{} 0", hello + handshake + request).unwrap();
                rc.check(input, out);
            }
        }
    }
    rc.run("abf44f2f9ebb2c130d9a712c5d5124e42350d1535ec9eb5278a86f340e68ced9");
}

#[test]
fn test_write_while_coalescing_behind_queued_datagram() {
    let s = active_test_session();
    let app = EncryptionLevel::Application;
    s.buffered_packets.borrow_mut().push_back(b"older".to_vec());
    let f = s.connection.scoped_packet_flusher(s.start());
    assert!(
        !s.can_write(NO_RETRANSMITTABLE_DATA, s.start()) && f.packet_at_level(app).is_none(),
        "started a new datagram before draining the queue"
    );
    s.coalesced_packet.borrow_mut().length = 80;
    s.set_writer(&busy_writer());
    assert!(
        !s.can_write(NO_RETRANSMITTABLE_DATA, s.start()) && !s.can_write(HAS_RETRANSMITTABLE_DATA, s.start()),
        "ignored a blocked socket while coalescing"
    );
    s.writer().unwrap().packet.set(false);
    assert!(
        s.can_write(HAS_RETRANSMITTABLE_DATA, s.start()) && f.packet_at_level(app).is_some(),
        "failed to fill a datagram after flushing the preceding one"
    );
    assert_eq!(s.write_queued_packets(), b"older", "lost the preceding datagram");
    f.clear();
}

fn not_retransmission() -> TransmissionType {
    TransmissionType::NotRetransmission
}

fn ack(frame: AckFrame) -> QuicFrame<'static> {
    QuicFrame { typ: F_ACK, ack: Some(frame.into()), ..Default::default() }
}

#[test]
fn test_on_serialized_packet_accounts_for_truncated_ack() {
    let s = active_test_session();
    let a = ack_frame(600, &[(1, 2), (500, 501), (600, 601)]);
    let base = s.creator.start_packet(EncryptionLevel::Application, 2, 0);
    let limit = base.packet_size() + AUTH_TAG_SIZE + s.framer.get_ietf_ack_frame_size(&a) - 1;
    let mut p = s.creator.start_packet(EncryptionLevel::Application, 2, limit);
    assert!(p.add_frame(&ack(a), not_retransmission()), "ACK did not fit");
    s.coalesced_packet.borrow_mut().limit = limit as u16;
    s.serialize_packet(p, s.start()).unwrap();
    let reserved = s.coalesced_packet.borrow().length as usize;
    let wire = s.flush_coalesced_packet().unwrap();
    let c = s.coalesced_packet.borrow();
    let info = s.sent.unacked.get_transmission_info(s.creator.packet_number.get());
    assert!(
        wire.len() < limit
            && (reserved == wire.len())
            && c.length == 0
            && c.direct.is_none()
            && info.bytes as usize == wire.len(),
        "reserved {limit}, coalesced {reserved}, actual {}, sent {}",
        wire.len(),
        info.bytes
    );
}

/// QuicPacketCreator::SerializeCoalescedPacket from the pinned QUICHE.
/// The first encoding truncates an overlong ACK to whole ranges. During
/// reserialization that ACK reserves all available space again, so even
/// one additional padding byte can prevent the Initial from being rebuilt.
#[test]
fn test_initial_ack_reserialization_boundary() {
    for (ranges, pn, first_length, result) in [
        (32u64, 1u8, [190; 5], [1247, 1248, 1249, 1250, 1251]),
        (32, 2, [191; 5], [1247, 1248, 1249, 1250, 1251]),
        (196, 1, [1011; 5], [1247, 1248, 1249, 1250, 1251]),
        (196, 2, [1012; 5], [1247, 1248, 1249, 1250, 1251]),
        (255, 1, [1246, 1246, 1246, 1246, 1251], [0, 0, 0, 0, 1251]),
        (255, 2, [1247; 5], [1247, 0, 0, 0, 0]),
    ] {
        for (i, want) in result.into_iter().enumerate() {
            let limit = 1247 + i;
            let s = active_test_session();
            s.crypto_stream.state.set(HandshakeState::HandshakeStart);
            s.sent.handshake_finished.set(false);
            s.encryption_level.set(EncryptionLevel::Initial);
            let keys = s.framer.encrypter(EncryptionLevel::Application).unwrap();
            s.framer.set_encrypter(EncryptionLevel::Initial, keys);
            s.creator.set_max_packet_length(limit as u64);
            s.coalesced_packet.borrow_mut().limit = limit as u16;
            let frame = {
                let mut received = s.received.borrow_mut();
                let m = &mut received.received_packet_managers[PacketNumberSpace::InitialData.idx()];
                for j in 1..=ranges {
                    let h = PacketHeader { packet_number: j << 20, ..Default::default() };
                    m.record_packet_received(&h, s.start());
                }
                m.get_updated_ack_frame(s.start())
            };
            let p = CurrentPacket::new(s.creator.start_packet(EncryptionLevel::Initial, pn, limit));
            assert!(p.flush_ack_frame(&frame), "ACK did not fit");
            let p = std::mem::take(&mut *p.borrow_mut());
            s.serialize_packet(p, s.start()).unwrap();
            let length = s.coalesced_packet.borrow().length;
            let wire = s.flush_coalesced_packet();
            let got = wire.as_ref().map_or(0, Vec::len);
            assert!(
                length == first_length[i]
                    && got == want
                    && wire.is_err() == (want == 0)
                    && s.silent.get() == (want == 0)
                    && s.coalesced_packet.borrow().length == 0,
                "ranges={ranges} pn={pn} limit={limit} initial={length} final={got} err={:?}",
                wire.err()
            );
        }
    }
}

#[test]
fn test_coalesced_packet_length_transition() {
    let mut c = CoalescedPacket::default();
    let packet = |level, length| {
        let mut p = PacketBuilder::default();
        p.encryption_level = level;
        p.encrypted_buffer = vec![0; length];
        p
    };
    let (handshake, app) = (EncryptionLevel::Handshake, EncryptionLevel::Application);
    assert!(
        c.maybe_coalesce_packet(&packet(handshake, 1100), 1200) && (c.length, c.limit) == (1100, 1200),
        "first packet did not set the datagram limit"
    );
    assert!(
        !c.maybe_coalesce_packet(&packet(app, 32), 1150) && (c.length, c.limit) == (1100, 1200),
        "MTU decrease must flush the old datagram first"
    );
    assert!(
        !c.maybe_coalesce_packet(&packet(handshake, 32), 1300) && (c.length, c.limit) == (1100, 1300),
        "MTU increase precedes the duplicate encryption-level check"
    );
    assert!(
        c.maybe_coalesce_packet(&packet(app, 200), 1300) && c.length == 1300,
        "new datagram capacity was not available"
    );
    c.clear();
    assert!(c.maybe_coalesce_packet(&packet(handshake, 65530), 65535), "failed to fill wide packet");
    assert!(
        !c.maybe_coalesce_packet(&packet(app, 6), 65535) && c.length == 65530,
        "packet lengths wrapped before comparison"
    );
}

#[test]
fn test_cached_address_token_does_not_override_retry() {
    let s = active_test_session();
    s.set_source_address_token_to_send(b"initial");
    assert_eq!(s.creator.get_retry_token(EncryptionLevel::Initial), b"initial");
    assert!(s.creator.get_retry_token(EncryptionLevel::Handshake).is_empty(), "token level");
    s.creator.set_retry_token(b"retry");
    s.set_source_address_token_to_send(b"stale");
    assert_eq!(s.creator.get_retry_token(EncryptionLevel::Initial), b"retry", "retry token overwritten");
}

#[test]
fn test_packet_creator_number_and_length() {
    let c = PacketCreator::new(seeded_random([1, 2, 3, 4]), Rc::new(QuicFramer::new()), ConnectionID::new(b"dest"));
    let state = || (c.packet_number.get(), c.packet_number_length.get());
    assert_eq!(state(), (NO_PACKET_NUMBER, 1));
    assert_eq!(c.next_sending_packet_number(), FIRST_SENDING_PACKET_NUMBER);
    c.packet_number.set(63);
    c.update_packet_number_length(1, 0);
    assert_eq!(c.packet_number_length.get(), 1, "grew before 4*delta reached 256");
    c.skip_n_packet_numbers(1, 1, 0);
    assert_eq!(state(), (64, 2), "skipped packet did not update the number length");
    c.packet.set(c.start_packet(EncryptionLevel::Application, 2, 1200));
    {
        let mut p = c.packet.borrow_mut();
        assert_eq!((p.packet_number, p.header.packet_number), (NO_PACKET_NUMBER, NO_PACKET_NUMBER));
        assert_eq!(p.header.packet_number_length, 2, "packet size estimation lost the number width");
        assert!(p.add_frame(&ping(), not_retransmission()));
    }
    c.update_packet_number_length(65, 1);
    c.skip_n_packet_numbers(1, 65, 1);
    assert_eq!(state(), (64, 2), "queued frame changed packet number");
    c.packet.set(PacketBuilder::default());
    c.update_packet_number_length(65, 1 << 14);
    assert_eq!(c.packet_number_length.get(), 4);
    c.packet_number.set(u64::MAX - 1);
    c.skip_n_packet_numbers(2, 65, 1);
    assert_eq!(c.packet_number.get(), u64::MAX - 1, "packet number wrapped");
}

#[track_caller]
fn assert_internal_error(p: &PacketBuilder, code: QuicErrorCode) {
    assert_eq!(p.err.as_ref().and_then(|err| err.connection()).map(|err| err.internal), Some(code));
}

#[test]
fn test_serialized_packet_frame_accounting() {
    let s = active_test_session();
    let loss = TransmissionType::LossRetransmission;
    let mut p = s.creator.start_packet(EncryptionLevel::Application, 1, 1200);
    let mut a = ack_frame(3, &[(1, 4)]);
    a.ecn_counters = Some(EcnCounts { ect0: 3, ..Default::default() });
    let ack_size = s.framer.get_ietf_ack_frame_size(&a);
    let stream = |offset, data_length, fin| QuicFrame {
        typ: F_STREAM,
        id: 4,
        offset,
        data_length,
        fin,
        ..Default::default()
    };
    assert!(
        p.add_frame(&ack(a), not_retransmission())
            && p.add_frame(&stream(0, 5, false), loss)
            && p.add_frame(&stream(5, 9, true), loss),
        "could not queue frames"
    );
    assert!(p.has_ack && p.has_ack_ecn && p.largest_acked == 3 && !p.has_crypto_handshake, "mixed packet");
    assert!(p.transmission_type == loss && p.bytes_not_retransmitted == ack_size as u64, "mixed packet");
    let coalesced = &p.retransmittable_frames;
    assert!(coalesced.len() == 1 && coalesced[0].length == 14 && coalesced[0].fin, "coalesced frame {coalesced:?}");
    assert_eq!(p.packet_size(), p.header.get_packet_header_size() + ack_size + 2 + 14);
    assert_eq!(p.max_plaintext_size, 1200 - AUTH_TAG_SIZE);
    let mut p = s.creator.start_packet(EncryptionLevel::Initial, 1, 1200);
    let frame = QuicFrame { typ: F_STREAM, data_length: 1, ..Default::default() };
    assert!(!p.add_frame(&frame, not_retransmission()), "attempted to send STREAM on Initial");
    assert_internal_error(&p, Q_ATTEMPT_TO_SEND_UNENCRYPTED_STREAM_DATA);
}

#[test]
fn test_initial_coalescing_owns_ack_ranges() {
    let s = active_test_session();
    let keys = s.framer.encrypter(EncryptionLevel::Application).unwrap();
    s.framer.set_encrypter(EncryptionLevel::Initial, keys);
    let mut a = ack_frame(4, &[(1, 5)]);
    a.ecn_counters = Some(EcnCounts { ect1: 1, ..Default::default() });
    let current = CurrentPacket::new(s.creator.start_packet(EncryptionLevel::Initial, 1, 1200));
    assert!(
        current.flush_ack_frame(&ack(a)) && current.add_frame(&ping(), TransmissionType::PtoRetransmission),
        "queue"
    );
    let mut p = current.borrow_mut();
    p.fate = SerializedPacketFate::CoalescePacket;
    let mut c = CoalescedPacket { limit: 1200, ..Default::default() };
    p.packet_number = s.creator.assign_packet_number(&mut p.header);
    assert!(p.serialize_packet(true) && c.maybe_coalesce_packet(&p, 1200), "coalesce");
    p.frames[1].typ = F_HANDSHAKE_DONE;
    let initial_packet = c.initial_packet.as_ref().unwrap();
    let saved = initial_packet.nonretransmittable_frames[0].ack.as_ref().unwrap();
    assert!(
        saved.largest_acked == 4
            && saved.packets.max() == 4
            && saved.ecn_counters.as_ref().unwrap().ect1 == 1
            && initial_packet.frames.len() == 1
            && initial_packet.frames[0].typ == F_PING,
        "coalesced Initial retained changed frame state {saved:?}"
    );
    assert_eq!(s.creator.serialize_coalesced_packet(&c, 1200).unwrap().len(), 1200);
    assert!(!p.serialize_packet(true), "serialized twice without clearing packet");
    assert_internal_error(&p, Q_FAILED_TO_SERIALIZE_PACKET);
}

#[test]
fn test_crypto_requires_producer_for_chaos() {
    let random = seeded_random([1, 2, 3, 4]);
    let q = Rc::new(QuicFramer::new());
    q.set_encrypter(EncryptionLevel::Initial, creator_keys());
    let creator = PacketCreator::new(random.clone(), q, ConnectionID::new(b"serverid"));
    let current = CurrentPacket::new(creator.start_packet(EncryptionLevel::Initial, 1, 1200));
    assert!(current.multi_packet_chaos_protect(1600, 0).is_none(), "split without a data producer");
    let mut p = current.borrow_mut();
    let hi = QuicFrame {
        typ: F_CRYPTO,
        level: EncryptionLevel::Initial,
        data_length: 2,
        data: b"hi"[..].into(),
        ..Default::default()
    };
    assert!(p.add_frame(&hi, not_retransmission()), "crypto");
    p.needs_full_padding = true;
    let before = random.state.get();
    p.packet_number = creator.assign_packet_number(&mut p.header);
    assert!(
        p.serialize_packet(true) && p.encrypted_buffer.len() == 1200 && before == random.state.get(),
        "changed random state on direct CRYPTO serialization"
    );
}

#[test]
fn test_consume_data_checks_window_before_fin() {
    let s = active_test_session();
    let st = s.create_stream(0);
    st.flow_controller.send_window_offset.set(1);
    let fast = Cell::new(false);
    let start = || CurrentPacket::new(s.creator.start_packet(EncryptionLevel::Application, 1, 1200));
    assert_eq!(start().consume_data(0, 4, 0, true, &fast), (1, false));
    let p = start();
    p.borrow_mut().set_transmission_type(TransmissionType::LossRetransmission);
    assert_eq!(p.consume_data(0, 4, 0, true, &fast), (4, true), "retransmit");
}

#[test]
fn test_coalesced_packet_ciphertext_lifetime() {
    let (initial, handshake) = (EncryptionLevel::Initial, EncryptionLevel::Handshake);
    let s = active_test_session();
    s.sent.handshake_finished.set(false);
    s.crypto_stream.state.set(HandshakeState::HandshakeStart);
    s.encryption_level.set(initial);
    let app = s.framer.encrypter(EncryptionLevel::Application).unwrap();
    s.framer.set_encrypter(initial, app.clone());
    s.framer.set_encrypter(handshake, app.clone());
    s.framer.install_decrypter(handshake, app);
    s.coalesced_packet.borrow_mut().limit = 1200;
    for level in [initial, handshake] {
        let free = {
            let c = s.coalesced_packet.borrow();
            (c.limit - c.length) as usize
        };
        let mut p = s.creator.start_packet(level, 2, free);
        s.crypto_stream.write_crypto_data(level, b"saved").unwrap();
        let frame = QuicFrame { typ: F_CRYPTO, level, data_length: 5, ..Default::default() };
        assert!(p.add_frame(&frame, not_retransmission()), "add");
        s.serialize_packet(p, s.start()).unwrap();
    }
    let protected = s.coalesced_packet.borrow().encrypted_buffers[handshake.idx()].clone();
    s.framer.remove_encrypter(initial);
    s.framer.remove_decrypter(initial);
    s.framer.remove_encrypter(handshake);
    let wire = s.flush_coalesced_packet().unwrap();
    let c = s.coalesced_packet.borrow();
    assert!(
        wire == protected
            && !protected.is_empty()
            && !c.contains_packet_of_encryption_level(initial)
            && !c.contains_packet_of_encryption_level(handshake)
            && c.length == 0,
        "failed to discard Initial while retaining protected Handshake"
    );
}

#[test]
fn test_soft_limit_only_removed_from_empty_packet() {
    let s = active_test_session();
    let mut p = s.creator.start_packet(EncryptionLevel::Application, 2, 1200);
    let size = p.packet_size() + AUTH_TAG_SIZE;
    assert!(
        p.set_soft_max_packet_length(size + 2)
            && p.has_room_for_stream_frame(0, 0, 4)
            && p.limit == 1200
            && !p.has_soft_max_packet_length(),
        "empty packet did not recover its hard limit"
    );
    let size = p.packet_size() + AUTH_TAG_SIZE;
    assert!(p.set_soft_max_packet_length(size + 3) && p.add_frame(&ping(), not_retransmission()), "prefix");
    let p = CurrentPacket::new(p);
    assert_eq!(p.consume_data_to_fill_current_packet(0, 4, 0, false, not_retransmission()), (0, false));
    assert!(p.borrow().has_soft_max_packet_length(), "extended a partially populated packet");
}

#[test]
fn test_max_packet_length_change_with_queued_frame() {
    let s = active_test_session();
    let old = s.max_packet_length();
    let f = s.connection.scoped_packet_flusher(s.start());
    let p = f.packet_at_level(EncryptionLevel::Application).unwrap();
    assert!(p.add_padded_saved_frame(&ping(), not_retransmission()), "failed to queue a PING");
    s.set_max_packet_length(1220);
    s.set_max_packet_length(1200);
    let state =
        || (s.max_packet_length(), s.creator.next_max_packet_length.get() as usize, s.creator.max_plaintext_size.get());
    assert_eq!(state(), (old, 1200, old - AUTH_TAG_SIZE), "length changed with a queued frame");
    assert_eq!(f.flush().unwrap().len(), old, "previous packet");
    assert_eq!(state(), (1200, 0, 1200 - AUTH_TAG_SIZE), "new limit not applied after delivery");
    let (p2, ok) = s.start_packet(EncryptionLevel::Application, 1200);
    assert!(ok, "packet builder has no room");
    assert_eq!((p2.limit, p2.max_plaintext_size), (1200, 1200 - AUTH_TAG_SIZE), "stale limit");
}

#[test]
fn test_coalesced_packet_owns_non_initial_ciphertext() {
    let mut c = CoalescedPacket::default();
    for level in [EncryptionLevel::Application, EncryptionLevel::EarlyData, EncryptionLevel::Handshake] {
        let data = vec![level as u8; level as usize + 1];
        let mut p = PacketBuilder { packet: SerializedPacket::new(level as u64, 2, data, false), ..Default::default() };
        p.encryption_level = level;
        assert!(c.maybe_coalesce_packet(&p, 1200), "failed to coalesce {level}");
    }
    let mut wire = Vec::new();
    assert!(c.copy_encrypted_buffers(&mut wire, 128));
    assert_eq!(wire, [1, 1, 2, 2, 2, 3, 3, 3, 3], "coalesced ciphertext");
}

#[test]
fn test_coalesced_close_with_pending_application_packet() {
    let s = active_test_session();
    s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
    s.sent.handshake_finished.set(false);
    s.copy_keys(EncryptionLevel::Application, EncryptionLevel::Handshake);
    let k = test_peer_framer_of(&s);
    let f = s.connection.scoped_packet_flusher(s.start());
    let p = f.packet_at_level(EncryptionLevel::Application).unwrap();
    assert!(p.add_frame(&ping(), not_retransmission()), "failed to queue application packet");
    f.prepare_for_connection_close();
    let e = Rc::new(new_connection_close_frame(Q_INTERNAL_ERROR, 0, "close", 0));
    s.fail(QuicError::Connection(e.clone()), false);
    let datagrams = s.send_connection_close_packet(&e, s.start());
    assert_eq!(datagrams.len(), 2, "closing datagrams");

    // A pending short header packet is serialized before the Handshake
    // close, but has to follow it on the wire. The second short header
    // packet starts another datagram.
    let first = k.read_packet(&datagrams[0]);
    assert!(
        first.h.get_encryption_level() == EncryptionLevel::Handshake
            && first.plain.unwrap()[0] == F_CONNECTION_CLOSE as u8,
        "missing handshake close"
    );
    let second = k.read_packet(&first.remaining.expect("missing pending packet"));
    assert!(second.h.get_encryption_level() == EncryptionLevel::Application && second.remaining.is_none());
    let plain = second.plain.unwrap();
    let plain: Vec<u8> = plain.into_iter().skip_while(|b| *b == 0).collect();
    assert_eq!(plain, [F_PING as u8], "pending application packet");
    let last = k.read_packet(&datagrams[1]);
    assert!(
        last.h.get_encryption_level() == EncryptionLevel::Application
            && last.plain.unwrap()[0] == F_CONNECTION_CLOSE as u8
            && last.remaining.is_none(),
        "missing application close"
    );
}

#[test]
fn test_max_packet_length_change_with_empty_packet() {
    for coalescing in [false, true] {
        for limit in [1200, 1230, DEFAULT_MAX_PACKET_SIZE as usize, MAX_OUTGOING_PACKET_SIZE] {
            let s = active_test_session();
            if coalescing {
                s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
            }
            let f = s.connection.scoped_packet_flusher(s.start());
            let p = f.packet_at_level(EncryptionLevel::Application).unwrap();
            s.set_max_packet_length(limit as u64);
            assert!(p.add_frame(&ping(), not_retransmission()), "failed to queue a PING");
            p.borrow_mut().pending_padding_bytes = MAX_OUTGOING_PACKET_SIZE as u64;
            let wire = f.flush().unwrap();
            assert_eq!(
                (wire.len(), s.stats.bytes_sent.get()),
                (limit, limit as u64),
                "coalescing {coalescing}, new limit {limit}"
            );
        }
    }
}

#[test]
fn test_max_packet_length_change_under_soft_limit() {
    for queued in [false, true] {
        let s = active_test_session();
        s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
        let f = s.connection.scoped_packet_flusher(s.start());
        let p = f.packet_at_level(EncryptionLevel::Application).unwrap();
        assert!(p.borrow_mut().set_soft_max_packet_length(128), "failed to apply soft limit");
        let (mut want, mut next) = (1200, DEFAULT_MAX_PACKET_SIZE as usize);
        if !queued {
            s.set_max_packet_length(1200);
        }
        assert!(p.add_frame(&ping(), not_retransmission()), "failed to queue a PING");
        p.borrow_mut().pending_padding_bytes = MAX_OUTGOING_PACKET_SIZE as u64;
        if queued {
            s.set_max_packet_length(1200);
            (want, next) = (128, 1200);
        }
        assert_eq!((p.borrow().limit, p.borrow().max_plaintext_size), (want, want - AUTH_TAG_SIZE), "{queued}");
        let wire = f.flush().unwrap();
        assert_eq!((wire.len(), s.max_packet_length()), (want, next), "soft limit removal {queued}");
    }
}

#[test]
fn test_max_packet_length_after_peer_negotiation() {
    for peer in [1200, 1201, 1230, 1249, 1250, 1452, MAX_VAR_INT] {
        let s = active_test_session();
        s.config_mut().max_udp_payload_size.set_received_value(peer);
        let config = s.config().clone();
        s.set_from_config(&config).unwrap();
        s.connection.on_path_mtu_increased(DEFAULT_MAX_PACKET_SIZE as u16);
        let want = min_bytes(peer, DEFAULT_MAX_PACKET_SIZE) as usize;
        for state in [HandshakeState::HandshakeComplete, HandshakeState::HandshakeConfirmed] {
            s.crypto_stream.state.set(state);
            let f = s.connection.scoped_packet_flusher(s.start());
            let p = f.packet_at_level(EncryptionLevel::Application).unwrap();
            assert!(p.add_frame(&ping(), not_retransmission()), "failed to queue a PING");
            p.borrow_mut().pending_padding_bytes = MAX_OUTGOING_PACKET_SIZE as u64;
            let wire = f.flush().unwrap();
            assert_eq!((wire.len(), s.max_packet_length()), (want, want), "negotiated packet size {peer}");
        }
    }
}
