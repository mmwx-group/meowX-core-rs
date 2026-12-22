// Rust translation of internal/quiche/quic/core/quic_sent_packet_manager_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::ops::Deref;
use std::rc::Rc;

use super::quic_session_test::active_test_session;
use super::quiche_data_test::{ms, unix, unix_micro, ReferenceCases};
use super::*;
use crate::internal::base::{Time, TimeDelta, TimeTicks};
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;

/// The manager holds its notifier weakly, so the caller keeps `notify` alive.
pub(super) fn new_test_sent_packet_manager<N: SessionNotifier + 'static>(
    notify: &Rc<N>,
    stats: Rc<QuicConnectionStats>,
) -> Rc<SentPacketManager> {
    let m = SentPacketManager::new(stats);
    let weak = Rc::downgrade(notify);
    m.unacked.set_session_notifier(weak);
    m
}

#[derive(Default)]
pub(super) struct PacketTestNotifier {
    pub(super) lost: Cell<usize>,
    pub(super) probes: Cell<usize>,
    pub(super) acked: Cell<usize>,
    pub(super) probe_space: Cell<Option<PacketNumberSpace>>,
}

impl SessionNotifier for PacketTestNotifier {
    fn is_frame_outstanding(&self, _: EncryptionLevel, _: FrameRecord) -> bool {
        true
    }
    fn on_frame_lost(&self, _: EncryptionLevel, _: FrameRecord) {
        self.lost.add(1);
    }
    fn retransmit_frames(
        &self,
        level: EncryptionLevel,
        frames: &[FrameRecord],
        _: TransmissionType,
        _: TimeTicks,
    ) -> bool {
        self.probe_space.set(Some(get_packet_number_space(level)));
        self.probes.add(frames.len());
        true
    }
    fn on_frame_acked(&self, _: EncryptionLevel, _: FrameRecord, _: TimeDelta, _: TimeTicks, _: bool) -> bool {
        self.acked.add(1);
        true
    }
}

pub(super) fn ping() -> QuicFrame<'static> {
    ping_with_id(0)
}
pub(super) fn ping_with_id(control_id: u32) -> QuicFrame<'static> {
    QuicFrame { typ: F_PING, control_id, ..Default::default() }
}

impl SentPacketManager {
    /// Replay a complete frame for the sent manager reference fixture.
    pub(super) fn send_test_packet(
        &self,
        number: u64,
        level: EncryptionLevel,
        sent_time: TimeTicks,
        length: usize,
        frames: &[QuicFrame<'_>],
        retransmission: bool,
    ) {
        let mut packet = SerializedPacket::new(number, 1, vec![0; length], false);
        packet.encryption_level = level;
        if retransmission {
            packet.transmission_type = TransmissionType::LossRetransmission;
        }
        for f in frames {
            if let Some(ack) = &f.ack {
                packet.has_ack = true;
                packet.largest_acked = largest_acked(ack);
            }
            if is_retransmittable_frame(f.typ) {
                packet.retransmittable_frames.push(f.record());
            }
        }
        // isRetransmittable
        let has_retransmittable_data = packet.transmission_type != TransmissionType::NotRetransmission
            || !packet.retransmittable_frames.is_empty();
        self.on_packet_sent(&mut packet, sent_time, has_retransmittable_data, true);
    }
}

/// A manager-only reference driver supplies the duplicate-ACK filter
/// normally owned by QuicConnection.
pub(super) struct SentPacketTestPeer {
    manager: Rc<SentPacketManager>,
    largest_seen_packets_with_ack: Cell<[u64; SPACE_COUNT]>,
}

impl Deref for SentPacketTestPeer {
    type Target = SentPacketManager;
    fn deref(&self) -> &SentPacketManager {
        &self.manager
    }
}

pub(super) fn ack_frame(largest_acked: u64, ranges: &[(u64, u64)]) -> AckFrame {
    let mut packets = PacketNumberQueue::default();
    for &(lo, hi) in ranges {
        packets.add_range(lo, hi);
    }
    AckFrame { largest_acked, packets, ..Default::default() }
}

impl SentPacketTestPeer {
    pub(super) fn new<N: SessionNotifier + 'static>(notify: &Rc<N>) -> SentPacketTestPeer {
        SentPacketTestPeer {
            manager: new_test_sent_packet_manager(notify, Rc::default()),
            largest_seen_packets_with_ack: Cell::new([NO_PACKET_NUMBER; SPACE_COUNT]),
        }
    }

    pub(super) fn on_ack_frame(
        &self,
        space: PacketNumberSpace,
        packet_number: u64,
        frame: &AckFrame,
        ack_receive_time: TimeTicks,
    ) -> Result<bool, ConnectionError> {
        let mut largest_seen = self.largest_seen_packets_with_ack.get();
        if largest_seen[space.idx()] != NO_PACKET_NUMBER && packet_number <= largest_seen[space.idx()] {
            return Ok(false);
        }
        let largest_acked = largest_acked(frame);
        let largest_sent = self.unacked.largest_sent.get();
        if largest_sent == NO_PACKET_NUMBER || largest_acked > largest_sent {
            return Err(new_connection_close_frame(Q_INVALID_ACK_DATA, 0, "Largest observed too high.", F_ACK));
        }
        self.on_ack_frame_start(largest_acked, frame.ack_delay_time, ack_receive_time);
        for i in (0..frame.packets.num_intervals()).rev() {
            let range = frame.packets.0[i];
            self.on_ack_range(range.lo, range.hi);
        }
        let result = self.on_ack_frame_end(
            ack_receive_time,
            get_encryption_level_to_send_ack_of_space(space),
            frame.ecn_counters.as_ref(),
        );
        if result != AckResult::PacketsNewlyAcked && result != AckResult::NoPacketsNewlyAcked {
            return Err(new_connection_close_frame(
                Q_INVALID_ACK_DATA,
                0,
                "Error occurs when visitor finishes processing the ACK frame.",
                F_ACK,
            ));
        }
        largest_seen[space.idx()] = packet_number;
        self.largest_seen_packets_with_ack.set(largest_seen);
        Ok(result == AckResult::PacketsNewlyAcked)
    }
}

#[test]
fn test_sent_packet_manager() {
    use EncryptionLevel::{Application, Handshake, Initial};
    let mut rc = ReferenceCases::default();
    let notify = Rc::new(PacketTestNotifier::default());
    let m = SentPacketTestPeer::new(&notify);
    let now = Cell::new(5000i64);
    let mut event = |typ: i32, l: EncryptionLevel, n: u64, b: u64, delay: u64| {
        now.add(100);
        let current = unix_micro(now.get());
        match typ {
            0 | 1 => {
                let frames = if typ == 1 { vec![ping_with_id(n as u32)] } else { Vec::new() };
                m.send_test_packet(n, l, current, b as usize, &frames, false);
            }
            2 => {
                let mut frame = ack_frame(n, &[(b, n + 1)]);
                frame.ack_delay_time = microseconds(delay as i64);
                m.on_ack_frame(get_packet_number_space(l), now.get() as u64, &frame, current).unwrap();
            }
            3 => {
                m.on_retransmission_timeout(current);
                m.maybe_send_probe_packet(current);
            }
            4 => m.neuter_unencrypted_packets(),
            5 => m.set_handshake_confirmed(),
            6 => m.mark_initial_packets_for_retransmission(),
            _ => unreachable!(),
        }
        let x = m.get_retransmission_time(current);
        let timeout = if x.is_null() { 0 } else { x.in_microseconds() };
        let mut wait = m.time_until_send(current).in_microseconds();
        if m.time_until_send(current) == INFINITE_DURATION {
            wait = -1;
        }
        rc.check(
            format!("M {} {typ} {} {n} {b} {delay}", now.get(), l as i32),
            format!(
                "{} {} {} {} {timeout} {wait} {}",
                m.unacked.least.get(),
                m.unacked.bytes_in_flight.get(),
                m.rtt.borrow().smoothed.in_microseconds(),
                m.pacing.borrow().sender.window,
                m.pto_delay().in_microseconds()
            ),
        );
    };
    event(1, Initial, 1, 1350, 0);
    event(1, Initial, 2, 1350, 0);
    now.add(20000);
    event(6, Initial, 0, 0, 0); // retry
    event(1, Initial, 3, 1350, 0);
    event(1, Initial, 4, 1350, 0);
    now.add(50000);
    event(2, Initial, 4, 3, 0);
    event(1, Handshake, 5, 1200, 0);
    event(4, Initial, 0, 0, 0);
    event(1, Application, 6, 710, 0);
    now.add(150000);
    event(3, Handshake, 0, 0, 0);
    event(1, Handshake, 8, 1200, 0);
    now.add(48000);
    event(2, Handshake, 8, 8, 1000);
    event(5, Handshake, 0, 0, 0);
    event(2, Application, 6, 6, 5100);
    assert!(
        notify.probes.get() == 1 && notify.lost.get() == 3,
        "probes {}, lost {}",
        notify.probes.get(),
        notify.lost.get()
    );

    let mut rnd = Rand::new(919);
    let mut n = 8u64;
    for i in 0..120 {
        let start = n + 1;
        let count = 5 + rnd.intn(37) as u64;
        for j in 0..count {
            n += 1;
            if j == 0 || rnd.intn(10) > 0 {
                event(1, Application, n, 1100 + rnd.intn(250) as u64, 0);
            } else {
                event(0, Application, n, 50, 0);
            }
            now.add(rnd.int63n(1000));
        }
        now.add(40000 + rnd.int63n(12000));
        let b = n - rnd.intn(3) as u64;
        event(2, Application, n, b, rnd.intn(5000) as u64);
        if i % 3 == 0 {
            now.add(80000);
            event(3, Application, 0, 0, 0);
        }
        event(2, Application, n, start, rnd.intn(60000) as u64);
    }
    rc.run("fd1f5da9a8f119315b973eccf165153a4cc8750b674ceca3c18e432e43c38d36");
}

#[test]
fn test_ack_feedback_copied() {
    let notify = Rc::new(PacketTestNotifier::default());
    let m = SentPacketTestPeer::new(&notify);
    let at = unix(123);
    m.send_test_packet(1, EncryptionLevel::Application, at, 1200, &[ping()], false);
    let mut frame = ack_frame(1, &[(1, 2)]);
    frame.ecn_counters = Some(EcnCounts { ect0: 2, ect1: 1, ce: 3 });
    m.on_ack_frame(PacketNumberSpace::ApplicationData, 7, &frame, at + ms(1)).unwrap();
    frame.ecn_counters.as_mut().unwrap().ce = 17;
    assert_eq!(m.last_ack_frame.borrow().ecn_counters.map(|c| c.ce), Some(3), "ACK retained borrowed ECN counters");
    frame.ecn_counters = None;
    m.on_ack_frame(PacketNumberSpace::ApplicationData, 8, &frame, at + ms(2)).unwrap();
    assert!(m.last_ack_frame.borrow().ecn_counters.is_none(), "plain ACK did not clear ECN counters");
}

#[test]
fn test_ack_validation() {
    use PacketNumberSpace::{HandshakeData, InitialData};
    let at = unix(123);
    for (space, number, valid) in [
        (InitialData, 4, false),
        (HandshakeData, 1, false),
        (InitialData, 2, false),
        (HandshakeData, 3, true),
        (InitialData, 1, true),
    ] {
        // An invalid ACK is a connection error. No further ACK is processed
        // with a partially applied frame.
        let notify = Rc::new(PacketTestNotifier::default());
        let m = SentPacketTestPeer::new(&notify);
        let send = |n: u64, l: EncryptionLevel| {
            let crypto = QuicFrame { typ: F_CRYPTO, data_length: 1, data: vec![1].into(), ..Default::default() };
            m.send_test_packet(n, l, at, 1200, &[crypto], false);
        };
        send(1, EncryptionLevel::Initial);
        send(3, EncryptionLevel::Handshake);
        let n = number;
        let result = m.on_ack_frame(space, 10 + n, &ack_frame(n, &[(n, n + 1)]), at + ms(1));
        assert_eq!(result.is_ok(), valid, "space {space:?} packet {n} err {result:?}");
    }
}

#[test]
fn test_repeated_ack_ranges_and_spurious_loss() {
    let notify = Rc::new(PacketTestNotifier::default());
    let m = SentPacketTestPeer::new(&notify);
    m.handshake_finished.set(true);
    let at = unix(1000);
    for n in 1..=8u64 {
        m.send_test_packet(n, EncryptionLevel::Application, at, 1200, &[ping_with_id(n as u32)], false);
    }
    let ack = |pn: u64, ranges: &[(u64, u64)], want: bool| {
        let largest = ranges[ranges.len() - 1].1 - 1;
        let got =
            m.on_ack_frame(PacketNumberSpace::ApplicationData, pn, &ack_frame(largest, ranges), at + ms(20)).unwrap();
        assert_eq!(got, want, "ACK {pn} {ranges:?}");
    };
    let loss_timeout = || m.loss.borrow().get_loss_timeout();
    let ranges = [(2, 4), (5, 7), (8, 9)];
    ack(1, &ranges, true);
    assert!(
        notify.acked.get() == 5
            && notify.lost.get() == 2
            && m.last_ack_frame.borrow().packets.num_intervals() == 3
            && m.unacked.bytes_in_flight.get() == 1200
            && m.unacked.least.get() == 1
            && loss_timeout() == at + ms(25),
        "ACKs {} losses {} intervals {:?} flight {} least {} timeout {:?}",
        notify.acked.get(),
        notify.lost.get(),
        m.last_ack_frame.borrow().packets,
        m.unacked.bytes_in_flight.get(),
        m.unacked.least.get(),
        loss_timeout() - at
    );
    let stats = &m.stats;
    assert!(
        m.loss.borrow().reorder_happened.get()
            && stats.sent_packets_max_sequence_reordering.get() == 7
            && stats.packets_lost.get() == 2
            && stats.total_loss_detection_response_time.get() == 2.0
            && stats.slowstart_packets_sent.get() == 8
            && stats.slowstart_packets_lost.get() == 2
            && stats.slowstart_bytes_lost.get() == 1200
            && stats.tcp_loss_events.get() == 1,
        "loss and cutback statistics {stats:?}"
    );
    ack(2, &ranges, false);
    assert!(notify.acked.get() == 5 && notify.lost.get() == 2, "repeated ACK delivered notifications twice");
    ack(3, &[(1, 9)], true);
    assert!(
        notify.acked.get() == 8
            && notify.lost.get() == 2
            && m.unacked.least.get() == 9
            && m.last_ack_frame.borrow().packets.empty()
            && loss_timeout().is_null(),
        "ACK did not fill all remaining gaps"
    );
    assert_eq!(stats.packet_spuriously_detected_lost.get(), 2, "spurious loss count");
    {
        let loss = m.loss.borrow();
        assert!(
            loss.general_loss_algorithms[PacketNumberSpace::ApplicationData.idx()].reordering_threshold == 8
                && loss.general_loss_algorithms[PacketNumberSpace::HandshakeData.idx()].reordering_threshold == 3,
            "spurious loss threshold changed in wrong number space"
        );
    }
    ack(4, &[(1, 9)], false);
    ack(1, &[(9, 10)], false);
}

#[test]
fn test_ack_range_bounded_by_local_window() {
    let notify = Rc::new(PacketTestNotifier::default());
    let m = SentPacketTestPeer::new(&notify);
    let at = unix(1000);
    const NUMBER: u64 = MAX_VAR_INT - 1;
    m.unacked.least.set(NUMBER);
    m.unacked.largest_sent.set(NUMBER - 1);
    m.send_test_packet(NUMBER, EncryptionLevel::Application, at, 1200, &[ping()], false);
    let got = m
        .on_ack_frame(PacketNumberSpace::ApplicationData, 1, &ack_frame(NUMBER, &[(1, NUMBER + 1)]), at + ms(1))
        .unwrap();
    assert!(
        got && notify.acked.get() == 1
            && m.unacked.least.get() == NUMBER + 1
            && m.acked.borrow().capacity() <= 8,
        "ACK range extends before window, newly {got} ACKs {} least {} capacity {}",
        notify.acked.get(),
        m.unacked.least.get(),
        m.acked.borrow().capacity()
    );
}

#[test]
fn test_initial_and_zero_rtt_retransmission() {
    use EncryptionLevel::{Application, EarlyData, Handshake, Initial};
    let notify = Rc::new(PacketTestNotifier::default());
    let m = new_test_sent_packet_manager(&notify, Rc::default());
    let at = unix(1000);
    let state = |m: &SentPacketManager, n: u64| m.unacked.get_transmission_info(n).state;
    for (i, level) in [Initial, EarlyData, Handshake, Application].into_iter().enumerate() {
        m.send_test_packet(i as u64 + 1, level, at, 800, &[ping()], false);
    }
    m.mark_initial_packets_for_retransmission();
    assert!(
        state(&m, 1) == SentPacketState::Unackable
            && state(&m, 2) == SentPacketState::Outstanding
            && notify.lost.get() == 1,
        "Retry affected 0-RTT packets"
    );
    m.mark_zero_rtt_packets_for_retransmission();
    assert!(
        state(&m, 2) == SentPacketState::Unackable
            && state(&m, 4) == SentPacketState::Outstanding
            && m.unacked.in_flight_per_space.get()[PacketNumberSpace::ApplicationData.idx()] == 800
            && m.unacked.packets_in_flight.get() == 2
            && notify.lost.get() == 2,
        "0-RTT rejection affected 1-RTT packets"
    );
    m.on_ack_frame_start(2, ms(35), at + ms(1));
    m.on_ack_range(2, 3);
    let result = m.on_ack_frame_end(at + ms(1), Application, None);
    assert_eq!(result, AckResult::UnackablePacketsAcked, "received ACK for rejected early data");
    assert_eq!(m.last_ack_frame.borrow().ack_delay_time, ms(35), "handshake ACK delay clipped");
    let m = new_test_sent_packet_manager(&notify, Rc::default());
    m.send_test_packet(4, Application, at, 800, &[ping()], false);
    m.set_handshake_confirmed();
    m.on_ack_frame_start(4, ms(35), at + ms(50));
    assert_eq!(
        m.last_ack_frame.borrow().ack_delay_time,
        DEFAULT_PEER_DELAYED_ACK_TIME,
        "post-handshake ACK delay not clipped"
    );
}

#[test]
fn test_loss_reset_and_probe_space() {
    let notify = Rc::new(PacketTestNotifier::default());
    let m = new_test_sent_packet_manager(&notify, Rc::default());
    let at = unix(1000);
    let (initial, handshake) = (PacketNumberSpace::InitialData.idx(), PacketNumberSpace::HandshakeData.idx());
    {
        let mut loss = m.loss.borrow_mut();
        let general = &mut loss.general_loss_algorithms;
        assert!(
            general[initial].least_in_flight == FIRST_SENDING_PACKET_NUMBER
                && general[handshake].least_in_flight == FIRST_SENDING_PACKET_NUMBER,
            "new algorithm did not start at the first packet"
        );
        general[initial].loss_detection_timeout = at;
        general[handshake].loss_detection_timeout = at + ms(1);
        general[initial].reordering_threshold = 7;
    }
    m.neuter_unencrypted_packets();
    {
        let mut loss = m.loss.borrow_mut();
        assert!(
            loss.general_loss_algorithms[initial].least_in_flight == NO_PACKET_NUMBER
                && loss.general_loss_algorithms[initial].reordering_threshold == 7
                && loss.get_loss_timeout() == at + ms(1),
            "discarding Initial keys reset the wrong loss state"
        );
        loss.reset_loss_detection(PacketNumberSpace::HandshakeData);
    }
    m.send_test_packet(1, EncryptionLevel::Application, at, 1200, &[ping()], false);
    let (space, sent) = m.get_earliest_packet_sent_time_for_pto();
    assert!(
        space == PacketNumberSpace::SpaceCount && sent.is_null(),
        "armed application PTO before handshake confirmation"
    );
    m.set_handshake_confirmed();
    let (space, sent) = m.get_earliest_packet_sent_time_for_pto();
    assert!(
        space == PacketNumberSpace::ApplicationData && sent == at,
        "application PTO missing after handshake confirmation"
    );
    assert_eq!(m.on_retransmission_timeout(at + ms(300)), RetransmissionTimeoutMode::PtoMode, "expected PTO alarm");
    m.maybe_send_probe_packet(at + ms(300));
    assert!(
        notify.probe_space.get() == Some(PacketNumberSpace::ApplicationData)
            && m.unacked.get_transmission_info(1).state == SentPacketState::PtoRetransmitted,
        "wrong probe space"
    );
}

#[test]
fn test_sustained_bandwidth_recorder() {
    let r = RefCell::new(SustainedBandwidthRecorder::default());
    let srtt = ms(50);
    let start = unix(1001);
    let record = |dt: TimeDelta, b: i64, wall: i64, recovery: bool, slow: bool| {
        let wall_time = Time::from_unix_microseconds(wall * 1_000_000 + 123);
        r.borrow_mut().record_estimate(recovery, slow, Bandwidth(b), start + dt, wall_time, srtt);
    };
    record(TimeDelta::ZERO, 5, 91, false, true);
    {
        let r = r.borrow();
        assert!(
            !r.has_estimate && r.is_recording && r.start_time == start && r.max_bandwidth_estimate == Bandwidth(0),
            "recorded before the second sample {r:?}"
        );
    }
    record(srtt * 3 - microseconds(1), 4, 92, false, true);
    {
        let r = r.borrow();
        assert!(
            !r.has_estimate && r.max_bandwidth_estimate == Bandwidth(4) && r.max_bandwidth_timestamp == 92,
            "bad early maximum {r:?}"
        );
    }
    record(srtt * 3, 3, 93, false, true);
    {
        let r = r.borrow();
        assert!(
            r.has_estimate
                && r.bandwidth_estimate == Bandwidth(3)
                && r.bandwidth_estimate_recorded_during_slow_start
                && r.max_bandwidth_timestamp == 92,
            "sustained estimate at three RTTs {r:?}"
        );
    }
    record(srtt * 4, 9, 94, true, false);
    {
        let r = r.borrow();
        assert!(
            !r.is_recording
                && r.bandwidth_estimate == Bandwidth(3)
                && r.has_estimate
                && r.max_bandwidth_estimate == Bandwidth(4),
            "recovery changed estimates {r:?}"
        );
    }
    record(srtt * 5, 8, 95, false, false);
    record(srtt * 7, 4, 96, false, false);
    {
        let r = r.borrow();
        assert!(
            r.bandwidth_estimate == Bandwidth(3) && r.max_bandwidth_timestamp == 92,
            "restart or equal maxima changed estimates {r:?}"
        );
    }
    record(srtt * 8, 6, 97, false, false);
    let r = r.borrow();
    assert!(
        r.bandwidth_estimate == Bandwidth(6)
            && !r.bandwidth_estimate_recorded_during_slow_start
            && r.max_bandwidth_estimate == Bandwidth(6)
            && r.max_bandwidth_timestamp == 97,
        "post-recovery estimate {r:?}"
    );
}

#[test]
fn test_ack_updates_per_space_and_mtu() {
    use EncryptionLevel::{Application, Handshake, Initial};
    let s = active_test_session();
    let m = &s.sent;
    s.config_mut().max_udp_payload_size.set_received_value(1200);
    s.set_from_config(&s.config()).unwrap();
    for (n, (level, known, size)) in
        (1..).zip([(Handshake, 21, 1230), (Application, 13, 1250), (Application, 7, 1200)])
    {
        let ack = Some(Box::new(ack_frame(known, &[(known, known + 1)])));
        let frames = [QuicFrame { typ: F_ACK, ack, ..Default::default() }, ping()];
        m.send_test_packet(n, level, s.start(), size, &frames, false);
        let received = s.start() + ms(1);
        m.on_ack_frame_start(n, TimeDelta::ZERO, received);
        m.on_ack_range(n, n + 1);
        assert!(m.on_ack_frame_end(received, level, None) == AckResult::PacketsNewlyAcked, "ack {n}");
    }
    {
        let recorder = m.sustained_bandwidth_recorder.borrow();
        assert!(
            m.loss.borrow().min_rtt_available && recorder.is_recording && !recorder.has_estimate,
            "missing min RTT or premature sustained estimate"
        );
    }
    assert!(
        m.largest_packet_peer_knows_is_acked.get() == 21
            && m.get_largest_packet_peer_knows_is_acked(Handshake) == 21
            && m.get_largest_packet_peer_knows_is_acked(Application) == 13
            && m.get_largest_packet_peer_knows_is_acked(Initial) == NO_PACKET_NUMBER,
        "incorrect largest ACK known to the peer {:?}",
        m.largest_packets_peer_knows_is_acked.get()
    );
    assert!(
        m.largest_mtu_acked.get() == 1250
            && s.previous_validated_mtu.get() == 1200
            && s.long_term_mtu.get() == 1250
            && s.max_packet_length() == 1200,
        "peer's smaller transport limit must survive ACK of older, larger packets"
    );
}
