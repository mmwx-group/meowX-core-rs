// Rust translation of internal/quiche/quic/core/quic_alarm_reference_test.go (naiveproxy-go e610e492).

use std::rc::Rc;

use super::quic_connection_alarms_test::*;
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;

#[test]
fn test_connection_timeouts() {
    let mut rc = ReferenceCases::default();
    let r = SharedRand::new(2485);
    let int63n = |n: i64| r.0.borrow_mut().int63n(n);
    let us = TimeDelta::from_microseconds;
    let m = SentPacketManager::new(Rc::new(QuicConnectionStats::default()));
    for i in 0..2048 {
        let mut cached = 1 + r.intn(2_000_000) as i64;
        let mut smoothed = int63n(1_000_000);
        let mut dev = int63n(90000);
        if i % 3 == 0 {
            smoothed = 0;
            dev = 0;
        }
        if i % 7 == 0 {
            cached = 1;
        }
        if i % 5 == 0 {
            dev = int63n(1000);
        }
        let delay = int63n(16384) * 1000;
        let count = r.intn(9);
        let multiple = r.intn(2);
        m.set_initial_rtt(us(cached));
        m.rtt.borrow_mut().smoothed = us(smoothed);
        m.rtt.borrow_mut().mean_deviation = us(dev);
        m.consecutive_pto.set(count as u32);
        m.peer_max_ack_delay.set(us(delay));
        m.unacked.bytes_in_flight.set(500 + multiple as u64 * 1500);
        let initial = m.rtt.borrow().initial;
        let got = [
            initial,
            m.probe_timeout_delay(PacketNumberSpace::InitialData),
            m.pto_delay(),
            m.get_path_degrading_delay(),
            m.get_network_blackhole_delay(5),
        ];
        rc.check(
            format!("Y {cached} {smoothed} {dev} {delay} {count} {multiple}"),
            got.map(|d| d.in_microseconds().to_string()).join(" "),
        );
    }
    rc.run("5f675d389c41109860b277d281abdec4e97727a1f6871a259f03430fcc298806");
}

#[test]
fn test_connection_id_manager() {
    let mut rc = ReferenceCases::default();
    let r = SharedRand::new(1937);
    let s = bare_session(b"0");
    let m = &s.peer_issued_cid_manager;
    let (mut next, mut limit) = (0u64, 0u64);
    let mut reset = true;
    for _ in 0..4096 {
        let mut start = 0;
        if reset {
            limit = 2 + r.intn(8) as u64;
            start = limit;
            let mut fresh = PeerIssuedConnectionIDManager::default();
            let session = Rc::downgrade(&s);
            let on_alarm: RepeatingClosure = Rc::new(move || session.upgrade().unwrap().on_retire_connection_id_alarm());
            fresh.initialize(ConnectionID::new(b"0"), limit, &test_alarm_factory(), on_alarm);
            *m.borrow_mut() = fresh;
            *s.creator.server_id.borrow_mut() = ConnectionID::new(b"0");
            next = 1;
            reset = false;
        }
        let mut seq = next;
        let mut prior = if seq >= limit { seq - limit + 1 } else { 0 };
        let mut value = seq;
        match r.intn(12) {
            0 => {
                seq = r.intn(seq as usize) as u64;
                prior = 0;
            }
            1 => prior = 0,
            2 => prior = seq,
            3 => value = 0,
            4 | 5 => {
                seq += 3;
                value = seq;
                prior = seq - 1;
            }
            _ => {}
        }
        let flush = r.intn(3) != 0;
        let frame = NewConnectionIDFrame {
            connection_id: ConnectionID::new(value.to_string().as_bytes()),
            sequence_number: seq,
            retire_prior_to: prior,
            ..Default::default()
        };
        let result = m.borrow_mut().on_new_connection_id_frame(frame);
        let (duplicate, code) = match &result {
            Ok(duplicate) => (*duplicate, Q_NO_ERROR),
            Err(err) => (false, err.internal),
        };
        reset |= result.is_err();
        let mut retired = 0u64;
        let alarm = s.retire_connection_id_alarm();
        if flush && result.is_ok() && alarm.is_set() {
            s.control_frame_manager.reset();
            alarm.fire();
            for f in s.control_frame_manager.test_frames() {
                retired = retired.wrapping_mul(257).wrapping_add(f.value).wrapping_add(1);
            }
        }
        let m = m.borrow();
        let active = m.active.first().map_or(u64::MAX, |data| data.sequence_number);
        rc.check(
            format!("J {start} {seq} {prior} {value} {}", bit(flush)),
            format!(
                "{} {} {active} {} {} {} {retired}",
                code.0,
                bit(duplicate),
                m.unused.len(),
                m.retiring.len(),
                m.recent.len()
            ),
        );
        next += 1;
    }
    rc.run("1626d90a87b4b7d25061295390443f539df944d5334d2f066403acc238a016da");
}
