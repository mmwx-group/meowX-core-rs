// Rust translation of internal/quiche/quic/core/quic_chaos_protector_test.go (naiveproxy-go e610e492).

use std::fmt::Write;
use std::rc::Weak;

use super::quic_packets_test::*;
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;

#[test]
fn test_chaos_protector() {
    let mut rc = ReferenceCases::default();
    let random = seeded_random([1, 2, 3, 4]);
    let framer = QuicFramer::new();
    let mut rnd = Rand::new(65);
    for i in 0..1024 {
        let offset = rnd.intn(700) as u64;
        let n = 1 + rnd.intn(1280);
        let pad = 1 + rnd.intn(1320 - n);
        let ack = i % 3 == 0;
        let mut frames = Vec::new();
        if ack {
            frames.push(QuicFrame { typ: F_ACK, ack: Some(Box::default()), ..Default::default() });
        }
        frames.push(QuicFrame { typ: F_CRYPTO, offset, data_length: n as u16, ..Default::default() });
        frames.push(QuicFrame { typ: F_PADDING, value: pad as u64, ..Default::default() });
        let mut c = ChaosProtector::new(0, EncryptionLevel::Initial, &framer, &random);
        assert!(c.ingest_frames(&frames), "ingest");
        c.split_crypto_frame();
        c.add_ping_frames();
        c.spread_padding();
        c.reorder_frames();
        let mut description = String::new();
        for f in &c.frames {
            match f.typ {
                F_CRYPTO => write!(description, "c{}+{}", f.offset, f.data_length).unwrap(),
                F_PADDING => write!(description, "p{}", f.value).unwrap(),
                F_ACK => description.push('a'),
                F_PING => description.push('g'),
                _ => {}
            }
        }
        rc.check(format!("C {offset} {n} {pad} {}", bit(ack)), description);
    }
    rc.run("4c71ac098fda4c44d09959a54b6918e07b65cdc6dd7a6fa5f8d38b27ef48a210");
}

#[test]
fn test_multi_packet_chaos() {
    let random = seeded_random([1, 2, 3, 4]);
    let k = test_peer_framer();
    let framer = QuicFramer::new();
    let cid = ConnectionID::new(b"serverid");
    k.0.install_initial_crypters(&cid).unwrap();
    k.install_decrypter(EncryptionLevel::Initial, k.encrypter(EncryptionLevel::Initial).unwrap());
    for length in [1320usize, 1350, 1536, 1931, 2457, 3180, 5000] {
        let mut input = vec![0; length];
        random.insecure_rand_bytes(&mut input);
        // The packet creator reaches the producer and the packet writer
        // through the connection, so each length has a sender of its own.
        let s = bare_session_with_random(b"serverid", random.clone());
        s.set_max_packet_length(1350);
        s.framer.set_encrypter(EncryptionLevel::Initial, k.encrypter(EncryptionLevel::Initial).unwrap());
        s.encryption_level.set(EncryptionLevel::Initial);
        let pc = &s.creator;
        let written = {
            let mut b = s.crypto_stream.substreams[PacketNumberSpace::InitialData.idx()].send_buffer.borrow_mut();
            b.save_stream_data(&input);
            b.stream_bytes_written
        };
        let mut seq = StreamSequencer::new();
        pc.packet.set(pc.start_packet(EncryptionLevel::Initial, 1, 1350));
        pc.packet.borrow_mut().delegate = Some(Weak::clone(&s.connection.weak_self));
        let mut middle = pc.packet.multi_packet_chaos_protect(length, written).expect("chaos protection");
        assert!((55..=86).contains(&middle.lo) && middle.hi < length as u64, "{middle:?}");
        loop {
            let mut c = CoalescedPacket { limit: 1350, ..Default::default() };
            {
                let mut builder = pc.packet.borrow_mut();
                builder.packet_number = pc.assign_packet_number(&mut builder.header);
                assert!(builder.serialize_packet(false));
                assert!(c.maybe_coalesce_packet(&builder, c.limit), "coalesce");
            }
            // The builder is a local variable in Go.
            pc.packet.set(PacketBuilder::default());
            let data = pc.serialize_coalesced_packet(&c, 1350).unwrap();
            assert_eq!(data.len(), 1350);
            let mut r = QuicDataReader::new(&data);
            let mut h = PacketHeader::default();
            k.expected_client_connection_id_length.set(8);
            assert!(k.process_ietf_packet_header(&mut r, &mut h), "{}", k.detailed_error());
            assert!(k.maybe_process_ietf_length(&mut r, &mut h, &*k.0.connection), "{}", k.detailed_error());
            assert!(k.take_test_coalesced_packet().is_none());
            let decrypter = k.decrypter(EncryptionLevel::Initial).unwrap();
            let mut ad = vec![0; 1350];
            let mut packet_number = 0;
            let n = remove_header_protection(&mut r, &mut h, NO_PACKET_NUMBER, &decrypter, &mut packet_number, &mut ad)
                .expect("hp");
            let mut plain = vec![0; 1350];
            let n = decrypter
                .decrypt_packet(packet_number, &ad[..n], r.read_remaining_payload(), &mut plain)
                .expect("decrypt");
            let mut r = QuicDataReader::new(&plain[..n]);
            framer.collect_ietf_frame_data(&mut r, EncryptionLevel::Initial, |f| {
                if f.typ == F_CRYPTO {
                    seq.on_crypto_frame(f)?;
                }
                Ok(())
            })
            .unwrap();
            if middle.empty() {
                break;
            }
            pc.packet.set(pc.start_packet(EncryptionLevel::Initial, 1, 1350));
            pc.packet.borrow_mut().delegate = Some(Weak::clone(&s.connection.weak_self));
            middle.lo += pc.packet.consume_crypto_data_to_fill_current_packet(
                middle.length(),
                middle.lo,
                TransmissionType::NotRetransmission,
            );
        }
        let mut output = vec![0; length];
        assert_eq!(seq.readv(&mut [&mut output]).unwrap(), length);
        assert!(input == output, "corrupt CRYPTO");
    }
}
