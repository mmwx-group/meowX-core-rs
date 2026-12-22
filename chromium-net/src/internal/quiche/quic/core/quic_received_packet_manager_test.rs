// Rust translation of internal/quiche/quic/core/quic_received_packet_manager_test.go (naiveproxy-go e610e492).

use std::rc::Rc;

use super::quic_session_test::active_test_session;
use super::quiche_data_test::{ms, sec, unix};
use super::*;
use crate::internal::base::TimeDelta;

fn header(packet_number: u64) -> PacketHeader {
    PacketHeader { packet_number, ..Default::default() }
}


#[test]
fn test_ack_when_missing_packet_arrives() {
    let mut m = ReceivedPacketManager::new(Rc::default());
    let now = unix(300);
    m.record_packet_received(&header(1), now);
    m.record_packet_received(&header(3), now);
    m.reset_ack_states();
    m.record_packet_received(&header(2), now);
    let r = RttStats::new();
    m.maybe_update_ack_timeout(false, 2, now, now, &r);
    assert!(
        !m.has_missing_packets() && m.ack_timeout == now,
        "gap filled by non-eliciting packet, ranges {:?} timeout {:?}",
        m.frame.packets,
        m.ack_timeout
    );
}

#[test]
fn test_receive_reordering_and_ack_range_limit() {
    use EncryptionLevel::{Application, EarlyData, Handshake, Initial};
    use PacketNumberSpace::{ApplicationData, InitialData};
    let stats = Rc::new(QuicConnectionStats::default());
    let mut m = UberReceivedPacketManager::new(stats.clone());
    let at = unix(123);
    for (i, pn) in [9, 5, 3, 7].into_iter().enumerate() {
        m.record_packet_received(Handshake, &header(pn), at + ms(i as i64));
    }
    m.enable_multiple_packet_number_spaces_support();
    assert!(
        !m.supports_multiple_packet_number_spaces
            && !m.is_awaiting_packet(Initial, 9)
            && !m.is_ack_frame_empty(ApplicationData),
        "switched spaces after first packet"
    );
    assert!(
        stats.packets_reordered.get() == 3
            && stats.max_sequence_reordering.get() == 6
            && stats.max_time_reordering_us.get() == 3000,
        "reordering {stats:?}"
    );
    let n = m.get_updated_ack_frame(InitialData, at).ack.unwrap().packets.num_intervals();
    assert_eq!(n, 4, "limit disabled");
    m.set_max_ack_ranges(2);
    let a = m.get_updated_ack_frame(ApplicationData, at + ms(8)).ack.unwrap();
    assert!(
        a.packets.num_intervals() == 2 && a.packets.min() == 7 && a.ack_delay_time == ms(8),
        "trimmed frame {a:?}"
    );
    m.record_packet_received(Application, &header(11), at + ms(12));
    let a = m.get_updated_ack_frame(ApplicationData, at).ack.unwrap();
    assert!(
        a.packets.num_intervals() == 2 && a.packets.min() == 9 && a.ack_delay_time == TimeDelta::ZERO,
        "new frame {a:?}"
    );
    m.dont_wait_for_packets_before(EarlyData, 12);
    assert!(
        m.is_ack_frame_empty(InitialData) && !m.is_awaiting_packet(Handshake, 11),
        "retained obsolete packet"
    );
}

#[test]
fn test_earliest_ack_across_number_spaces() {
    use EncryptionLevel::{Application, Handshake, Initial};
    use PacketNumberSpace::{ApplicationData, InitialData};
    let mut m = UberReceivedPacketManager::new(Rc::default());
    m.enable_multiple_packet_number_spaces_support();
    m.received_packet_managers[InitialData.idx()].local_max_ack_delay = sec(1);
    m.enable_multiple_packet_number_spaces_support();
    assert_eq!(
        m.received_packet_managers[InitialData.idx()].local_max_ack_delay,
        sec(1),
        "repeated initialization"
    );
    m.reset_ack_states(Initial);
    let now = unix(123);
    let r = RttStats::new();
    for level in [Application, Initial, Handshake] {
        m.record_packet_received(level, &header(1), now);
        m.maybe_update_ack_timeout(true, level, 1, now, now, &r);
    }
    assert!(
        m.get_earliest_ack_timeout() == now + ALARM_GRANULARITY
            && m.get_ack_timeout(ApplicationData) == now + DEFAULT_DELAYED_ACK_TIME,
        "wrong ACK deadline"
    );
    m.reset_ack_states(Initial);
    m.reset_ack_states(Handshake);
    assert_eq!(m.get_earliest_ack_timeout(), now + DEFAULT_DELAYED_ACK_TIME, "application ACK lost");
    m.reset_ack_states(Application);
    assert!(m.get_earliest_ack_timeout().is_null(), "ACK still armed");
}

#[test]
fn test_client_ack_delay_by_packet_number_space() {
    let s = active_test_session();
    let now = std::cell::Cell::new(unix(300));
    let check = |space: PacketNumberSpace, delay: TimeDelta| {
        let mut received = s.received.borrow_mut();
        let m = &mut received.received_packet_managers[space.idx()];
        for n in 0..2 {
            let at = now.get();
            m.record_packet_received(&header(n), at);
            m.maybe_update_ack_timeout(true, n, at, at, &s.sent.rtt.borrow());
            assert_eq!(m.ack_timeout - at, delay, "space {space:?} packet {n}");
            m.reset_ack_states();
            now.set(at + delay);
        }
    };
    check(PacketNumberSpace::InitialData, ms(1));
    check(PacketNumberSpace::HandshakeData, ms(1));
    check(PacketNumberSpace::ApplicationData, ms(25));
    for level in [EncryptionLevel::Initial, EncryptionLevel::Handshake] {
        s.discard_old_encryption_key(level, now.get());
        s.discard_old_decryption_key(level);
        check(get_packet_number_space(level), ms(1));
    }
}
