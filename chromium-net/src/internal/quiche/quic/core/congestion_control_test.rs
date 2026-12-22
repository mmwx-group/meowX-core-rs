// Rust translation of internal/quiche/quic/core/congestion_control_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::quic_sent_packet_manager_test::{new_test_sent_packet_manager, ping, PacketTestNotifier};
use super::quiche_data_test::{bit, ms, sec, unix, unix_micro, ReferenceCases};
use super::*;
use crate::internal::base::{nanoseconds, TimeDelta, TimeTicks};
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;

fn update_rtt_case(rc: &mut ReferenceCases, r: &mut RttStats, d: i64, delay: i64) {
    let ok = r.update_rtt(microseconds(d), microseconds(delay), unix_micro(1000));
    rc.check(
        format!("T {d} {delay}"),
        format!(
            "{} {} {} {} {} {}",
            bit(ok),
            r.minimum.in_microseconds(),
            r.latest.in_microseconds(),
            r.smoothed.in_microseconds(),
            r.previous.in_microseconds(),
            r.mean_deviation.in_microseconds()
        ),
    );
}

#[test]
fn test_rtt() {
    let mut rc = ReferenceCases::default();
    let mut r = RttStats::new();
    let mut rnd = Rand::new(41);
    for us in [0, -1, 209, 1500, 1024, 1109, 5000, 1200, 1000, 1, 45000000] {
        for ack in [0, 10, 1000, 25000, 7000000] {
            update_rtt_case(&mut rc, &mut r, us, ack);
        }
    }
    for _ in 0..1024 {
        let us = rnd.int63n(2500000);
        update_rtt_case(&mut rc, &mut r, us, rnd.int63n(30000));
    }
    rc.run("01f5192e0d008ed239fdf02fc92fc6107ebe06f58a9232c1e78add3a0299dcf5");
}

#[test]
fn test_received_packet_manager() {
    let mut rc = ReferenceCases::default();
    let mut r = RttStats::new();
    update_rtt_case(&mut rc, &mut r, 34986, 25);
    let mut rnd = Rand::new(470);
    let mut m = ReceivedPacketManager::new(Rc::default());
    m.max_ack_ranges = MAX_ACK_RANGES;
    let mut least = NO_PACKET_NUMBER;
    let mut now = 5000i64;
    for n in 1..=4096u64 {
        now += rnd.int63n(1250);
        let t0 = unix_micro(now);
        let receipt = t0 - microseconds(rnd.int63n(5000) - 2000);
        let eliciting = rnd.intn(6) != 0;
        let reset = expired(m.ack_timeout, t0) || rnd.intn(9) == 0;
        if reset {
            m.reset_ack_states();
        }
        if n >= 128 && n < 2000 && n % 47 == 0 {
            least = n - 50;
        }
        m.dont_wait_for_packets_before(least);
        let mut pn = n;
        if n > 25 && n < 3000 && rnd.intn(5) == 0 {
            pn -= rnd.intn(25) as u64;
        }
        if n >= 3000 {
            pn *= 2;
        }
        let awaited = m.is_awaiting_packet(pn);
        if awaited {
            m.record_packet_received(&PacketHeader { packet_number: pn, ..Default::default() }, receipt);
            m.maybe_update_ack_timeout(eliciting, pn, receipt, t0, &r);
        }
        m.get_updated_ack_frame(t0);
        let timeout = if m.ack_timeout.is_null() { 0 } else { m.ack_timeout.in_microseconds() };
        rc.check(
            format!("A {pn} {} {now} {} {} {least}", receipt.in_microseconds(), bit(eliciting), bit(reset)),
            format!(
                "{} {} {} {timeout} {} {} {}",
                bit(awaited),
                bit(m.updated),
                m.frame.largest_acked,
                m.frame.packets.num_intervals(),
                m.frame.ack_delay_time.in_microseconds(),
                m.frequency
            ),
        );
    }
    rc.run("8d9fca4d997b479785ef3a15a02648001113ae09ea643282b5773bcbd9600dc3");
}

#[test]
fn test_cubic_sender() {
    let rc = RefCell::new(ReferenceCases::default());
    let r = Rc::new(RefCell::new(RttStats::new()));
    update_rtt_case(&mut rc.borrow_mut(), &mut r.borrow_mut(), 180001, 0);
    let p = RefCell::new(PacingSender::new(r.clone(), Rc::default()));
    let mut rnd = Rand::new(601);
    let now = Cell::new(10500i64);
    let event = |typ: i32, pn: u64, bytes: u64, prior: u64| {
        let mut p = p.borrow_mut();
        let t0 = unix_micro(now.get());
        match typ {
            0 | 1 => p.on_packet_sent(t0, prior, pn, bytes, typ == 1),
            2 => {
                let acked = [AckedPacket { number: pn, bytes: bytes as u16, ..Default::default() }];
                p.on_congestion_event(true, prior, t0, &acked, &[]);
            }
            3 => {
                let lost = [LostPacket { number: pn, bytes: bytes as u16 }];
                p.on_congestion_event(false, prior, t0, &[], &lost);
            }
            4 => p.on_application_limited(),
            _ => unreachable!(),
        }
        let mut wait = p.time_until_send(t0, prior).in_microseconds();
        if p.time_until_send(t0, prior) == INFINITE_DURATION {
            wait = -1;
        }
        let s = &p.sender;
        rc.borrow_mut().check(
            format!("S {} {typ} {pn} {bytes} {prior}", now.get()),
            format!(
                "{} {} {} {} {} {} {wait}",
                s.window,
                s.threshold,
                bit(s.in_slow_start()),
                bit(s.in_recovery()),
                bit(s.can_send(prior)),
                s.pacing_rate(prior).0
            ),
        );
    };
    let mut pn = 0u64;
    for round in 0..96i64 {
        let mut start = pn + 1;
        let mut prior = 0u64;
        let mut bytes = Vec::new();
        let mut i = 0;
        while i < 128 && p.borrow().sender.can_send(prior) {
            now.add(rnd.int63n(400));
            pn += 1;
            if i != 0 && rnd.intn(12) == 0 {
                event(0, pn, 70, prior);
                pn += 1;
            }
            let n = 1170 + rnd.intn(190) as u64;
            bytes.push(n);
            event(1, pn, n, prior);
            prior += n;
            if i == 36 && round % 3 == 0 {
                event(4, pn, 0, prior);
                break;
            }
            i += 1;
        }
        now.add(150000);
        update_rtt_case(&mut rc.borrow_mut(), &mut r.borrow_mut(), 180000 + round * 1500, 1000);
        for n in bytes {
            now.add(rnd.int63n(1000));
            if round >= 3 && rnd.intn(60) == 0 {
                event(3, start, n, prior);
            } else {
                event(2, start, n, prior);
            }
            prior -= n;
            start += 1;
        }
    }
    rc.borrow().run("bae5fa40ee140da79791d3c635d0d7fb9260a7ccbe127ad1c88be9c133cb4e6c");
}

#[test]
fn test_cubic_ack_before_epoch() {
    // A previously queued datagram can carry an earlier receive time.
    let mut c = CubicBytes::new();
    const WINDOW: u64 = 100 * DEFAULT_TCP_MSS;
    let epoch = unix(10);
    c.congestion_window_after_ack(0, WINDOW, TimeDelta::ZERO, epoch);
    c.congestion_window_after_ack(DEFAULT_TCP_MSS, WINDOW, ms(1), epoch - sec(1) - ms(1));
    // At exactly -1024 ticks the cubic term is subtracted.
    assert_eq!(c.last_target_congestion_window, WINDOW - 584, "Cubic target");
}

/// TimeDelta holds whole microseconds, so the inputs are truncated before
/// they reach RttStats instead of inside it.
#[test]
fn test_rtt_uses_microsecond_ticks() {
    let mut r = RttStats::new();
    r.set_initial_rtt(nanoseconds(1200));
    assert!(
        r.smoothed_or_initial_rtt() == microseconds(1)
            && !r.update_rtt(INFINITE_DURATION, TimeDelta::ZERO, TimeTicks::default())
            && !r.update_rtt(nanoseconds(1), TimeDelta::ZERO, TimeTicks::default()),
        "RTT initialization or invalid sample"
    );
    r.update_rtt(nanoseconds(4200), TimeDelta::ZERO, unix(1));
    r.update_rtt(nanoseconds(7500), nanoseconds(3900), unix(2));
    // QUICHE rounds both products, 3.5 and 0.5 microseconds, separately.
    assert!(
        r.latest == microseconds(4)
            && r.minimum == microseconds(4)
            && r.smoothed_or_initial_rtt() == microseconds(5),
        "RTT {r:?}"
    );
}

#[test]
fn test_loss_detection_by_number_space() {
    use EncryptionLevel::{Handshake, Initial};
    let notify = Rc::new(PacketTestNotifier::default());
    let m = new_test_sent_packet_manager(&notify, Rc::default());
    let sent = unix(1000);
    m.rtt.borrow_mut().latest = ms(80);
    assert!(
        detection_response_time(TimeDelta::ZERO, sent, sent + sec(1)) == 1.0
            && detection_response_time(sec(1), sent, sent - ms(1)) == 1.0,
        "invalid detection time"
    );
    for (i, level) in [Initial, Handshake, Initial, Handshake].into_iter().enumerate() {
        let n = i as u64 + 1;
        m.send_test_packet(n, level, sent, 1200, &[ping()], false);
        if n >= 3 {
            m.unacked.remove_from_in_flight(n);
            m.unacked.maybe_update_largest_acked_of_packet_number_space(get_packet_number_space(level), n);
        }
    }
    {
        let mut loss = m.loss.borrow_mut();
        let parent = loss.reorder_happened.clone();
        let first = &mut loss.general_loss_algorithms[PacketNumberSpace::InitialData.idx()];
        first.initialize(PacketNumberSpace::HandshakeData, Some(parent));
        assert_eq!(
            first.packet_number_space,
            PacketNumberSpace::InitialData,
            "loss detection switched packet number space"
        );
    }
    let stats = &m.stats;
    let loss_timeout = || m.loss.borrow().get_loss_timeout();
    m.invoke_loss_detection(sent + ms(90) - microseconds(1));
    assert!(
        stats.sent_packets_num_borderline_time_reorderings.get() == 0
            && stats.sent_packets_max_sequence_reordering.get() == 2
            && loss_timeout() == sent + ms(100),
        "early detection {stats:?}"
    );
    m.invoke_loss_detection(sent + ms(90));
    assert!(
        stats.sent_packets_num_borderline_time_reorderings.get() == 2 && stats.packets_lost.get() == 0,
        "borderline detection {stats:?}"
    );
    m.invoke_loss_detection(sent + ms(100));
    assert!(
        stats.packets_lost.get() == 2
            && stats.total_loss_detection_response_time.get() == 2.5
            && stats.sent_packets_num_borderline_time_reorderings.get() == 2
            && loss_timeout().is_null(),
        "timeout detection {stats:?}"
    );
}

#[test]
fn test_runt_and_adaptive_reordering_thresholds() {
    let notify = Rc::new(PacketTestNotifier::default());
    let m = new_test_sent_packet_manager(&notify, Rc::default());
    let sent = unix(1000);
    m.rtt.borrow_mut().previous = ms(40);
    for n in 1..=4u64 {
        let size = if n == 4 { 200 } else { 1200 };
        m.send_test_packet(n, EncryptionLevel::Application, sent, size, &[ping()], false);
    }
    m.unacked.remove_from_in_flight(4);
    m.unacked.maybe_update_largest_acked_of_packet_number_space(PacketNumberSpace::ApplicationData, 4);
    let set = |change: &dyn Fn(&mut GeneralLossAlgorithm)| {
        change(&mut m.loss.borrow_mut().general_loss_algorithms[PacketNumberSpace::ApplicationData.idx()]);
    };
    set(&|a| a.use_packet_threshold_for_runt_packets = false);
    m.invoke_loss_detection(sent + ms(1));
    assert_eq!(m.stats.packets_lost.get(), 0, "runt ACK triggered packet threshold");
    set(&|a| a.use_packet_threshold_for_runt_packets = true);
    m.invoke_loss_detection(sent + ms(1));
    assert_eq!(m.stats.packets_lost.get(), 1, "packet threshold disabled");
    set(&|a| {
        a.use_adaptive_time_threshold = true;
        a.use_adaptive_reordering_threshold = false;
    });
    m.loss.borrow_mut().spurious_loss_detected(&m.unacked, &m.rtt.borrow(), sent + ms(60), 1, 4);
    let loss = m.loss.borrow();
    let a = &loss.general_loss_algorithms[PacketNumberSpace::ApplicationData.idx()];
    assert!(
        a.reordering_shift == 1 && a.reordering_threshold == 3,
        "adaptive thresholds {} {}",
        a.reordering_shift,
        a.reordering_threshold
    );
}

fn pacing_sender_with_rtt(rtt: TimeDelta) -> PacingSender {
    let mut r = RttStats::new();
    r.update_rtt(rtt, TimeDelta::ZERO, TimeTicks::now());
    PacingSender::new(Rc::new(RefCell::new(r)), Rc::default())
}

#[test]
fn test_pacing_burst_and_cwnd_limit() {
    let mut p = pacing_sender_with_rtt(ms(100));
    let mut now = unix(10);
    p.set_burst_tokens(0);
    p.on_packet_sent(now, 0, 1, 1250, true);
    assert!(
        p.pacing_limited && p.lumpy_tokens == 1 && p.time_until_send(now, 1250).is_zero(),
        "first packet of a lump was paced"
    );
    let first = p.ideal_next_packet_send_time;
    p.on_packet_sent(now, 1250, 2, 1250, true);
    assert!(
        p.lumpy_tokens == 0
            && p.ideal_next_packet_send_time > first
            && p.time_until_send(now, 2500) > TimeDelta::ZERO,
        "second packet did not consume the last token"
    );
    p.on_application_limited();
    now = now + sec(1);
    let window = p.sender.get_congestion_window();
    p.on_packet_sent(now, window - 1250, 3, 1250, true);
    assert!(
        p.lumpy_tokens == 0
            && !p.pacing_limited
            && p.ideal_next_packet_send_time > now
            && p.time_until_send(now, p.sender.get_congestion_window()) == INFINITE_DURATION,
        "cwnd-limited packet was granted a burst"
    );
    p.set_burst_tokens(1000);
    assert_eq!(p.burst_tokens as u64, INITIAL_CONGESTION_WINDOW, "burst was not bounded by cwnd");
    p.on_congestion_event(false, 2500, now, &[], &[LostPacket { number: 3, bytes: 1250 }]);
    assert_eq!(p.burst_tokens, 0, "burst survived loss");
}

#[test]
fn test_pacing_low_bandwidth() {
    let mut p = pacing_sender_with_rtt(sec(1));
    p.set_burst_tokens(0);
    p.max_pacing_rate = bandwidth_from_k_bits_per_second(400);
    let now = unix(10);
    p.on_packet_sent(now, 0, 1, 1250, true);
    assert!(
        p.lumpy_tokens == 0 && p.time_until_send(now, 1250) == ms(25),
        "low bandwidth lump or transfer time incorrect"
    );
    p.on_packet_sent(now, 1250, 2, 64, false);
    assert!(
        p.sender.largest_sent_packet_number == 1 && p.time_until_send(now + ms(24), 1250).is_zero(),
        "ACK-only packet consumed pacing credit or alarm rounding incorrect"
    );
}
