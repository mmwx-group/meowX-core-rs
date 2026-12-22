// Rust translation of internal/quiche/quic/core/quic_unacked_packet_map_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::quic_sent_packet_manager_test::{ack_frame, new_test_sent_packet_manager, ping, SentPacketTestPeer};
use super::quiche_data_test::{ms, sec, unix};
use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};

#[derive(Default)]
struct StreamAckTestNotifier {
    frames: RefCell<Vec<FrameRecord>>,
}

impl SessionNotifier for StreamAckTestNotifier {
    fn is_frame_outstanding(&self, _: EncryptionLevel, _: FrameRecord) -> bool {
        true
    }
    fn on_frame_lost(&self, _: EncryptionLevel, _: FrameRecord) {}
    fn retransmit_frames(&self, _: EncryptionLevel, _: &[FrameRecord], _: TransmissionType, _: TimeTicks) -> bool {
        true
    }
    fn on_frame_acked(&self, _: EncryptionLevel, f: FrameRecord, _: TimeDelta, _: TimeTicks, _: bool) -> bool {
        self.frames.borrow_mut().push(f);
        true
    }
}

fn stream_record(id: u32, offset: u64, length: u64) -> FrameRecord {
    FrameRecord { typ: F_STREAM, id, offset, length, ..Default::default() }
}

#[test]
fn test_aggregate_stream_acks() {
    use EncryptionLevel::{Application, EarlyData};
    let notify = Rc::new(StreamAckTestNotifier::default());
    let m = SentPacketTestPeer::new(&notify);
    let now = unix(500);
    let send = |number: u64, level: EncryptionLevel, retransmission: bool, frames: &[QuicFrame<'_>]| {
        m.send_test_packet(number, level, now, 1200, frames, retransmission);
    };
    let stream = |id: u32, offset: u64, fin: bool| QuicFrame {
        typ: F_STREAM,
        id,
        offset,
        fin,
        data_length: 3,
        data: b"abc".into(),
        ..Default::default()
    };
    send(1, EarlyData, false, &[stream(0, 0, false)]);
    send(2, Application, false, &[stream(0, 3, true), stream(4, 0, false)]);
    send(3, Application, false, &[stream(4, 3, false)]);
    send(4, Application, true, &[stream(4, 6, false), stream(4, 9, false)]);
    send(5, Application, false, &[stream(4, 12, false), ping(), stream(4, 15, false)]);
    send(6, Application, false, &[stream(8, 0, false), stream(8, 6, false)]);

    m.on_ack_frame(PacketNumberSpace::ApplicationData, 1, &ack_frame(6, &[(1, 7)]), now + ms(10)).unwrap();
    let want = [
        FrameRecord { fin: true, ..stream_record(0, 0, 6) },
        stream_record(4, 0, 6),
        stream_record(4, 6, 3),
        stream_record(4, 9, 3),
        stream_record(4, 12, 3),
        FrameRecord { typ: F_PING, ..Default::default() },
        stream_record(4, 15, 3),
        stream_record(8, 0, 3),
        stream_record(8, 6, 3),
    ];
    assert_eq!(*notify.frames.borrow(), want, "ACK notifications");
    assert!(
        m.zero_rtt_acked.get()
            && m.one_rtt_acked.get()
            && m.unacked.aggregated_stream_frame.get().id == MAX_QUIC_STREAM_ID,
        "ACK did not finish both encryption levels"
    );
}

#[test]
fn test_aggregate_stream_ack_length_limit() {
    let notify = Rc::new(StreamAckTestNotifier::default());
    let u = UnackedPacketMap::new();
    let weak = Rc::downgrade(&notify);
    u.set_session_notifier(weak);
    let mut offset = 0u64;
    for n in [65534u64, 1, 1] {
        u.packets.borrow_mut().push_back(TransmissionInfo {
            level: EncryptionLevel::Application,
            frames: vec![stream_record(0, offset, n)],
            ..Default::default()
        });
        let number = u.packets.borrow().size() as u64;
        u.maybe_aggregate_acked_stream_frame(number, TimeDelta::ZERO, TimeTicks::default());
        offset += n;
    }
    u.notify_aggregated_stream_frame_acked(TimeDelta::ZERO);
    let frames = notify.frames.borrow();
    assert!(
        frames.len() == 2 && frames[0].length == 65535 && frames[1].offset == 65535 && frames[1].length == 1,
        "QuicPacketLength overflow, notifications {frames:?}"
    );
}

#[test]
fn test_unacked_packet_retained_after_loss() {
    let u = UnackedPacketMap::new();
    let now = unix(500);
    let mut first = SerializedPacket::new(1, 1, vec![0; 500], false);
    first.encryption_level = EncryptionLevel::Application;
    let mut third = SerializedPacket::new(3, 1, vec![0; 500], false);
    third.encryption_level = EncryptionLevel::Handshake;
    u.add_sent_packet(&mut first, now, true, true);
    u.add_sent_packet(&mut third, now, true, true);

    assert!(
        !u.is_unacked(2) && u.packets_in_flight.get() == 2 && u.has_multiple_in_flight_packets(),
        "skipped packet entered flight"
    );
    u.increase_largest_acked(3);
    u.remove_from_in_flight(1);
    {
        let mut info = u.get_transmission_info_mut(1);
        info.state = SentPacketState::PacketLost;
        info.first_sent_after_loss = 4;
    }
    u.remove_obsolete_packets();
    assert!(
        u.least.get() == 1
            && u.is_unacked(1)
            && !u.has_multiple_in_flight_packets()
            && u.get_last_in_flight_packet_sent_time(PacketNumberSpace::ApplicationData).is_null()
            && u.get_last_in_flight_packet_sent_time(PacketNumberSpace::HandshakeData) == now,
        "lost packet was retired before a later transmission was ACKed"
    );
    u.increase_largest_acked(4);
    u.remove_obsolete_packets();
    assert!(
        u.least.get() == 3 && !u.is_unacked(1) && u.is_unacked(3),
        "lost packet retained after ACK of first post-loss packet"
    );
}

struct RelocatingPacketNotifier {
    manager: RefCell<Weak<SentPacketManager>>,
    sent: TimeTicks,
    refuse: Cell<bool>,
    probes: Cell<usize>,
    acked: Cell<usize>,
    time_received: Cell<TimeTicks>,
    ack_delay: Cell<TimeDelta>,
    retransmitted: Cell<bool>,
}

impl RelocatingPacketNotifier {
    fn send(&self) {
        let manager = self.manager.borrow().upgrade().unwrap();
        let number = manager.unacked.largest_sent.get() + 1;
        manager.send_test_packet(number, EncryptionLevel::Application, self.sent, 100, &[ping()], false);
    }
}

impl SessionNotifier for RelocatingPacketNotifier {
    fn is_frame_outstanding(&self, _: EncryptionLevel, _: FrameRecord) -> bool {
        true
    }
    fn on_frame_lost(&self, _: EncryptionLevel, _: FrameRecord) {}
    fn retransmit_frames(
        &self,
        _: EncryptionLevel,
        records: &[FrameRecord],
        _: TransmissionType,
        _: TimeTicks,
    ) -> bool {
        if self.refuse.get() {
            return false;
        }
        self.probes.add(records.len());
        self.send();
        true
    }
    fn on_frame_acked(
        &self,
        _: EncryptionLevel,
        _: FrameRecord,
        delay: TimeDelta,
        received: TimeTicks,
        is_retransmission: bool,
    ) -> bool {
        self.acked.add(1);
        self.ack_delay.set(delay);
        self.time_received.set(received);
        self.retransmitted.set(is_retransmission);
        self.send();
        false
    }
}

/// Go compares TransmissionInfo pointers to prove that the deque storage has
/// moved. Packets are named by number here, so the test checks the entry
/// after a callback has appended to the deque instead.
#[test]
fn test_packet_callbacks_may_relocate_unacked_deque() {
    for op in ["ack", "retransmitted-ack", "probe", "refuse"] {
        let now = unix(1200);
        let n = Rc::new(RelocatingPacketNotifier {
            manager: RefCell::default(),
            sent: now,
            refuse: Cell::new(op == "refuse"),
            probes: Cell::default(),
            acked: Cell::default(),
            time_received: Cell::default(),
            ack_delay: Cell::default(),
            retransmitted: Cell::default(),
        });
        let m = new_test_sent_packet_manager(&n, Rc::default());
        *n.manager.borrow_mut() = Rc::downgrade(&m);
        m.handshake_finished.set(true);
        for i in 1..=3 {
            m.send_test_packet(i, EncryptionLevel::Application, now, 500, &[ping()], op == "retransmitted-ack");
        }
        if op == "probe" || op == "refuse" {
            m.on_retransmission_timeout(now + sec(1));
            m.maybe_send_probe_packet(now + sec(1));
        } else {
            m.mark_packet_handled(1, now + sec(1), ms(1), now);
        }
        let current = m.unacked.get_transmission_info(1).clone();
        let pending = m.pending_timer_transmission_count.get();
        if op == "refuse" {
            assert!(
                current.state == SentPacketState::Outstanding && pending == 1 && m.unacked.packets.borrow().size() == 3,
                "failed retransmission changed packet"
            );
            continue;
        }
        assert_eq!(m.unacked.packets.borrow().size(), 4, "{op}: the callback did not send");
        if op == "probe" {
            assert!(
                current.state == SentPacketState::PtoRetransmitted
                    && n.probes.get() == 1
                    && pending == 0
                    && m.stats.pto_count.get() == 1,
                "probe state {current:?}"
            );
            continue;
        }
        assert!(
            current.state == SentPacketState::PacketAcked
                && !current.in_flight
                && current.frames.is_empty()
                && m.unacked.bytes_in_flight.get() == 1100
                && n.acked.get() == 1
                && n.time_received.get() == now
                && n.ack_delay.get() == ms(1),
            "{op}: ack state {current:?}"
        );
        assert_eq!(n.retransmitted.get(), op == "retransmitted-ack", "wrong retransmission bit");
        if n.retransmitted.get() {
            assert!(
                m.stats.packets_spuriously_retransmitted.get() == 1
                    && m.stats.bytes_spuriously_retransmitted.get() == 500,
                "spurious retransmission {:?}",
                m.stats
            );
        }
    }
}

#[test]
fn test_packet_map_transmission_metadata() {
    let u = UnackedPacketMap::new();
    let now = unix(500);
    let mut p = SerializedPacket::new(1, 1, vec![0; 800], false);
    p.encryption_level = EncryptionLevel::Handshake;
    p.has_crypto_handshake = true;
    p.has_ack = true;
    p.largest_acked = 15;
    p.retransmittable_frames = vec![FrameRecord { typ: F_CRYPTO, length: 310, ..Default::default() }];
    u.add_sent_packet(&mut p, now, true, true);
    let largest_sent = |space| u.get_largest_sent_retransmittable_of_packet_number_space(space);
    assert!(
        p.retransmittable_frames.is_empty()
            && u.get_transmission_info(1).has_crypto_handshake
            && u.last_crypto_packet_sent_time.get() == now
            && u.last_in_flight_packet_sent_time.get() == now
            && u.largest_sent_largest_acked.get() == 15
            && largest_sent(PacketNumberSpace::HandshakeData) == 1
            && largest_sent(PacketNumberSpace::SpaceCount) == NO_PACKET_NUMBER,
        "lost sent metadata"
    );
    let mut p = SerializedPacket::new(3, 1, vec![0; 300], false);
    p.encryption_level = EncryptionLevel::Application;
    u.add_sent_packet(&mut p, now + sec(1), false, false);
    assert!(
        u.get_transmission_info(2).state == SentPacketState::NeverSent
            && u.get_transmission_info(3).state == SentPacketState::NotContributingRTT
            && u.largest_sent_largest_acked.get() == 15
            && largest_sent(PacketNumberSpace::ApplicationData) == NO_PACKET_NUMBER,
        "nonflight and skipped packets"
    );
}
