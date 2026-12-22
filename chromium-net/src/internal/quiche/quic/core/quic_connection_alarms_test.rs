// Rust translation of internal/quiche/quic/core/quic_connection_alarms_test.go (naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::Rc;

use super::quic_connection_test::{null, APP};
use super::quic_sent_packet_manager_test::ping;
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::tls_handshaker_test::*;
use super::*;
use crate::internal::base::*;
use crate::internal::testutil::*;

thread_local! {
    /// A runner refuses tasks once its executor is gone. In Go the collector
    /// keeps the executor alive.
    static STOPPED_EXECUTOR: SingleThreadTaskExecutor = SingleThreadTaskExecutor::new();
}

/// base.NewSingleThreadTaskExecutor().TaskRunner(), whose pump never runs.
pub(super) fn stopped_task_runner() -> Rc<SingleThreadTaskRunner> {
    STOPPED_EXECUTOR.with(|executor| executor.task_runner())
}

/// A stopped pump lets tests fire individual alarms at exact deadlines.
pub(super) fn test_alarm_factory() -> QuicChromiumAlarmFactory {
    QuicChromiumAlarmFactory { task_runner: Some(stopped_task_runner()) }
}

fn us(n: i64) -> TimeDelta {
    TimeDelta::from_microseconds(n)
}

impl QuicConnection {
    pub(super) fn next_alarm(&self, retry_at: TimeTicks) -> TimeTicks {
        let alarms = AlarmMultiplexer::new(&test_alarm_factory(), Rc::new(|| {}));
        alarms.reschedule_underlying_alarms(self.start(), self.alarm_deadlines_for_writer(!retry_at.is_null()));
        let at = earlier(alarms.now_alarm.deadline.get(), alarms.later_alarm.deadline.get());
        let at = earlier(at, self.retire_connection_id_alarm().deadline.get());
        earlier(at, retry_at)
    }

    pub(super) fn retire_connection_id_alarm(&self) -> Rc<QuicChromeAlarm> {
        self.peer_issued_cid_manager.borrow().retire_connection_id_alarm.clone()
    }

    fn app_ack<T>(&self, f: impl FnOnce(&mut ReceivedPacketManager) -> T) -> T {
        f(&mut self.received.borrow_mut().received_packet_managers[PacketNumberSpace::ApplicationData.idx()])
    }
}

impl ChromiumPacketWriter {
    /// w.onWriteComplete(datagramWrite{n: len(w.packet)})
    pub(super) fn complete_write(&self) {
        self.on_write_complete(DatagramWrite { n: 1, ..Default::default() }).unwrap();
    }
}

#[track_caller]
fn assert_error<T: std::fmt::Debug>(result: Result<T, QuicError>, code: QuicErrorCode) {
    let err = result.unwrap_err();
    assert_eq!(err.connection().map(|err| err.internal), Some(code), "{err:?}");
}

#[test]
fn test_alarm_multiplexer_reschedule() {
    let now = unix(1);
    for shift in [ms(-1), us(-999), us(999), ms(1)] {
        let conn = &bare_session(b"");
        // Only the slots set here take part.
        for slot in [&conn.idle_network_detector.alarm, &conn.ping_manager.alarm, &conn.blackhole_detector.alarm] {
            slot.set(null());
        }
        let fires = Rc::new(Cell::new(0));
        let f = fires.clone();
        let m = AlarmMultiplexer::new(&test_alarm_factory(), Rc::new(move || f.set(f.get() + 1)));
        let first = now + ms(5);
        conn.send_alarm.set(first);
        m.reschedule_underlying_alarms(now, conn.alarm_deadlines());
        assert!(m.later_alarm.deadline.get() == first && m.later_alarm.timer.is_running());
        // The future alarm keeps its deadline across a slot change.
        conn.send_alarm.set(null());
        conn.ack_alarm.set(first + shift);
        let want = if shift.in_microseconds().abs() < 1000 { first } else { first + shift };
        m.reschedule_underlying_alarms(now, conn.alarm_deadlines());
        assert_eq!(m.later_alarm.deadline.get(), want, "shift {shift:?}");
        conn.send_alarm.set(now);
        m.reschedule_underlying_alarms(now, conn.alarm_deadlines());
        assert!(
            m.now_alarm.deadline.get() == now
                && m.later_alarm.deadline.get() == want
                && m.now_alarm.timer.is_running()
                && m.later_alarm.timer.is_running(),
            "immediate slot displaced the future alarm"
        );
        m.now_alarm.fire();
        m.now_alarm.fire();
        assert!(
            fires.get() == 1 && !m.now_alarm.is_set() && m.later_alarm.deadline.get() == want,
            "immediate alarm did not fire once"
        );
        conn.send_alarm.set(null());
        m.later_alarm.fire();
        assert!(fires.get() == 2 && !m.later_alarm.is_set(), "future alarm did not fire");
        conn.fire_alarms(want, None).unwrap();
        m.reschedule_underlying_alarms(want, conn.alarm_deadlines());
        if want < first + shift {
            assert_eq!(m.later_alarm.deadline.get(), first + shift, "early platform wake did not arm remaining delay");
        } else {
            assert!(!m.later_alarm.is_set() && !m.now_alarm.is_set(), "consumed ACK remained scheduled");
        }
    }
}

#[test]
fn test_alarm_multiplexer_independent_deadlines() {
    let s = active_test_session();
    s.replace_initial_server_connection_id(ConnectionID::new(b"old"));
    let now = s.start();
    s.send_alarm.set(now);
    s.ack_alarm.set(now);
    s.retransmission_alarm.set(now + ms(3));
    let retire = s.retire_connection_id_alarm();
    retire.set(now + ms(1));
    let alarms = s.alarms.borrow().clone();
    alarms.reschedule_underlying_alarms(now, s.alarm_deadlines_for_writer(true));
    assert!(
        !alarms.now_alarm.is_set()
            && alarms.later_alarm.deadline.get() == s.retransmission_alarm.get()
            && retire.timer.is_running()
            && retire.deadline.get() == now + ms(1),
        "connection ID retirement and transport alarms must be independent"
    );
    alarms.cancel_all_alarms();
    alarms.reschedule_underlying_alarms(now, s.alarm_deadlines());
    assert!(
        retire.is_set()
            && !alarms.later_alarm.is_set()
            && !alarms.now_alarm.is_set()
            && alarms.now_alarm.is_permanently_cancelled()
            && alarms.later_alarm.is_permanently_cancelled(),
        "canceling connection alarms affected a standalone alarm"
    );
    retire.cancel();
}

#[tokio::test]
async fn test_quic_chrome_alarm_rearm() {
    on_sequence(|runner| async move {
        let woke = Rc::new(tokio::sync::Notify::new());
        let fired = Rc::new(Cell::new(false));
        let factory = QuicChromiumAlarmFactory { task_runner: Some(runner) };
        let (notify, flag) = (woke.clone(), fired.clone());
        let alarm = factory.create_alarm(Rc::new(move || {
            flag.set(true);
            notify.notify_one();
        }));
        alarm.set(TimeTicks::now() + TimeDelta::from_seconds(3600));
        alarm.on_alarm();
        assert!(alarm.timer.is_running() && !fired.get(), "early wake-up fired the delegate");
        alarm.cancel();
        assert!(!alarm.is_set() && !alarm.timer.is_running(), "a canceled timer must not wake the event loop");
        alarm.set(TimeTicks::now());
        let second = std::time::Duration::from_secs(1);
        tokio::time::timeout(second, woke.notified()).await.expect("alarm did not rearm");
    })
    .await;
}

#[test]
fn test_network_alarm_deadlines() {
    let s = active_test_session();
    s.crypto_stream.state.set(HandshakeState::HandshakeStart);
    s.sent.handshake_finished.set(false);
    s.config_mut().max_time_before_crypto_handshake = sec(6);
    s.config_mut().max_idle_time_before_crypto_handshake = sec(3);
    s.set_network_timeouts(sec(6), sec(3));
    s.max_undecryptable_packets.set(0);
    assert!(
        !s.should_enqueue_undecryptable_packet(EncryptionLevel::Handshake, false),
        "queued with zero configured allowance"
    );
    let d = &s.idle_network_detector;
    assert_eq!(d.alarm.get(), s.start() + sec(2), "idle deadline");
    d.on_packet_received(s.start() + sec(3));
    d.on_packet_sent(s.start() + sec(4));
    d.on_packet_received(s.start() + sec(1));
    d.on_packet_sent(s.start() + sec(5));
    assert_eq!(
        d.last_network_activity_time(),
        s.start() + sec(4),
        "a reordered read or additional write restarted the idle timer"
    );
    let due = s.start() + sec(6);
    assert_eq!(s.next_alarm(null()), due, "handshake deadline");
    // An exact tie must select the idle timeout.
    assert_error(s.fire_alarms(due, None), Q_NETWORK_IDLE_TIMEOUT);
    d.on_packet_received(s.start() + sec(5));
    assert_error(s.fire_alarms(due, None), Q_HANDSHAKE_TIMEOUT);
}

#[test]
fn test_ack_alarm_after_handshake_keys_dropped() {
    for level in [EncryptionLevel::Initial, EncryptionLevel::Handshake] {
        for delay in [TimeDelta::ZERO, ALARM_GRANULARITY / 2, ALARM_GRANULARITY, ms(20)] {
            let s = initial_test_handshaker();
            let deadline = s.start() + ms(1);
            s.ack_alarm.set(deadline);
            let retired = get_packet_number_space(level).idx();
            {
                let mut received = s.received.borrow_mut();
                let m = &mut received.received_packet_managers[retired];
                (m.ack_timeout, m.updated) = (deadline, true);
            }
            let mut want = null();
            if !delay.is_zero() {
                s.app_ack(|app| (app.ack_timeout, app.updated) = (deadline + delay, true));
                want = if delay < ALARM_GRANULARITY { deadline } else { deadline + delay };
            }
            if level == EncryptionLevel::Initial {
                s.neuter_unencrypted_packets(s.start());
            } else {
                s.connection.on_handshake_complete(s.start());
            }
            let received = s.received.borrow();
            let m = &received.received_packet_managers[retired];
            assert!(
                m.ack_timeout.is_null() && !m.updated && s.ack_alarm.get() == want,
                "level {level}, delay {delay:?}: retired {}, alarm {:?}, want {want:?}",
                m.updated,
                s.ack_alarm.get()
            );
        }
    }
}

#[test]
fn test_keep_alive_granularity() {
    let s = active_test_session();
    let stream = s.create_stream(0);
    let alarm = || s.ping_manager.alarm.get();
    s.set_ping_alarm(s.start());
    let first = s.start() + PING_TIMEOUT;
    s.set_ping_alarm(s.start() + sec(1) - us(1));
    assert_eq!(alarm(), first, "rescheduled keep-alive less than a second later");
    s.set_ping_alarm(s.start() + sec(1));
    assert_eq!(alarm(), first + sec(1), "failed to extend keep-alive");
    s.fire_alarms(s.start() + sec(5), None).unwrap();
    assert_eq!(alarm(), first + sec(1), "a local wakeup postponed the ping");
    stream.fin_received.set(true);
    stream.fin_sent.set(true);
    s.stream_draining(&stream);
    s.set_ping_alarm(s.start() + sec(6));
    assert_eq!(alarm(), first + sec(6), "outgoing draining stream lost its keep-alive alarm");
    stream.close_write_side();
    stream.close_read_side();
    s.set_ping_alarm(s.start() + sec(7));
    assert!(alarm().is_null(), "kept the alarm after the last outgoing stream closed");
}

#[test]
fn test_keep_alive_sends_immediately() {
    for mode in ["paced", "blocked", "backlog"] {
        let s = active_test_session();
        s.create_stream(0);
        let w = if mode == "paced" { held_writer() } else { busy_writer() };
        s.set_writer(&w);
        s.set_ping_alarm(s.start());
        let now = s.ping_manager.alarm.get();
        if mode == "paced" {
            s.send_alarm.set(now + ms(1));
        }
        if mode == "backlog" {
            s.buffered_packets.borrow_mut().push_back(b"older".to_vec());
        }
        s.fire_alarms(now, Some(&w)).unwrap();
        assert!(
            s.stats.ping_frames_sent.get() == 1
                && s.sent.unacked.has_in_flight_packets()
                && s.retransmission_alarm.get() > now
                && s.ping_manager.alarm.get() > now,
            "keep-alive was deferred ({mode})"
        );
        if mode != "paced" {
            assert!(w.packet.get() && w.pending_len() == 0, "overwrote a borrowed datagram");
            if mode == "backlog" {
                assert_eq!(s.write_queued_packets(), b"older", "PING overtook an earlier datagram");
            }
            w.complete_write();
            s.write_if_not_blocked(Some(&w), now).unwrap();
        }
        assert!(w.pending_len() == 1 && !s.has_queued_data(), "expected one PING datagram ({mode})");
        let (_, mut frames) = s.read_application_frames(&w.take_pending());
        if frames[0].typ == F_PADDING {
            frames.remove(0);
        }
        assert!(frames.len() == 1 && frames[0].typ == F_PING, "keep-alive frames: {frames:?}");
    }
}

#[test]
fn test_earlier_loss_alarm_cancels_blackhole_detection() {
    let s = active_test_session();
    let m = &s.sent;
    for n in 1..=2 {
        m.send_test_packet(n, APP, s.start(), 1200, &[ping()], false);
    }
    let received = s.start() + ms(1);
    m.on_ack_frame_start(2, TimeDelta::ZERO, received);
    m.on_ack_range(2, 3);
    assert_eq!(m.on_ack_frame_end(received, APP, None), AckResult::PacketsNewlyAcked);
    s.retransmission_alarm.set(m.loss.borrow().get_loss_timeout());
    assert!(
        !s.retransmission_alarm.get().is_null() && m.unacked.has_in_flight_packets(),
        "expected an outstanding packet with a loss deadline"
    );
    let d = &s.blackhole_detector;
    d.restart_detection(null(), s.retransmission_alarm.get() + us(1), null());
    s.fire_alarms(d.alarm.get(), None).unwrap();
    assert!(
        !m.unacked.has_in_flight_packets() && d.alarm.get().is_null(),
        "loss timeout did not stop blackhole detection"
    );
}

#[test]
fn test_duplicate_new_connection_id_does_not_instigate_ack() {
    let s = active_test_session();
    let id = ConnectionID::new;
    s.replace_initial_server_connection_id(id(b"original"));
    let next = NewConnectionIDFrame { sequence_number: 1, connection_id: id(b"next"), ..Default::default() };
    let f = QuicFrame { typ: F_NEW_CONNECTION_ID, new_id: Some(next.into()), ..Default::default() };
    for pn in 1..=2 {
        let now = s.start() + ms(pn as i64);
        s.process_udp_packet(&s.peer_packet(pn, &[f.clone()]), now, now).unwrap();
        assert!(!s.should_last_packet_instigate_acks.get(), "packet {pn} retained ACK state after OnPacketComplete");
        let got = s.app_ack(|m| m.num_retransmittable_packets_received_since_last_ack_sent);
        assert_eq!(got, 1, "packet {pn}: packets that elicited ACKs");
    }
    let m = &s.peer_issued_cid_manager;
    let last = NewConnectionIDFrame {
        sequence_number: 2,
        connection_id: id(b"last"),
        retire_prior_to: 2,
        ..Default::default()
    };
    m.borrow_mut().on_new_connection_id_frame(last).unwrap();
    s.replace_initial_server_connection_id(id(b"replacement"));
    assert!(
        !m.borrow().is_connection_id_new(&id(b"replacement")) && m.borrow().is_connection_id_new(&id(b"original")),
        "pending retirement used the old ID"
    );
    s.retire_connection_id_alarm().fire();
    assert!(
        *s.creator.server_id.borrow() == id(b"last")
            && m.borrow().is_connection_id_active(&id(b"last"))
            && m.borrow().retiring.is_empty(),
        "missing active ID after retirement"
    );
}

#[test]
fn test_mtu_reduction_and_blackhole_alarm() {
    let s = active_test_session();
    let old = s.max_packet_length();
    assert!(
        !s.maybe_revert_to_previous_mtu() && s.get_path_mtu_reduction_deadline(s.start()).is_null(),
        "unvalidated MTU reduction"
    );
    s.connection.on_path_mtu_increased(old as u16 + 20);
    s.sent.send_test_packet(1, APP, s.start(), old + 20, &[ping()], false);
    s.on_forward_progress_made(s.start());
    let d = &s.blackhole_detector;
    assert_eq!(
        d.path_mtu_reduction_deadline.get(),
        s.start() + s.sent.get_network_blackhole_delay(2),
        "wrong MTU deadline"
    );
    assert!(d.path_mtu_reduction_deadline.get() < d.blackhole_deadline.get(), "wrong MTU deadline");
    let due = s.start() + ms(250);
    d.restart_detection(due, due, due);
    assert_error(s.fire_alarms(due, None), Q_TOO_MANY_RTOS);
    assert!(
        s.is_path_degrading.get()
            && s.stats.num_path_degrading.get() == 1
            && s.max_packet_length() == old
            && s.previous_validated_mtu.get() == 0
            && !d.is_detection_in_progress(),
        "coincident alarm did not process path and MTU first"
    );
}

#[test]
fn test_forward_progress_after_path_degrading() {
    let s = active_test_session();
    s.sent.send_test_packet(1, APP, s.start(), 1200, &[ping()], false);
    s.on_forward_progress_made(s.start());
    let d = &s.blackhole_detector;
    let due = d.path_degrading_deadline.get();
    s.fire_alarms(due, None).unwrap();
    assert!(s.is_path_degrading.get() && d.alarm.get() == d.blackhole_deadline.get(), "missing path degradation");
    s.on_forward_progress_made(due);
    assert!(
        !s.is_path_degrading.get()
            && s.stats.num_forward_progress_after_path_degrading.get() == 1
            && d.path_degrading_deadline.get() > due,
        "did not restart path detection"
    );
}

#[test]
fn test_retransmission_alarm_after_flush() {
    let s = active_test_session();
    let f = s.connection.scoped_packet_flusher(s.start());
    let p = f.packet_at_level(APP).unwrap();
    assert!(p.add_frame(&ping(), TransmissionType::NotRetransmission) && f.flush_current_packet(), "scheduling PING");
    assert!(
        s.pending_retransmission_alarm.get() && s.retransmission_alarm.get().is_null(),
        "alarm updated before coalesced packet completed"
    );
    assert!(!f.flush().unwrap().is_empty(), "missing datagram");
    assert!(
        !s.pending_retransmission_alarm.get()
            && !s.creator.flusher_attached.get()
            && s.retransmission_alarm.get() == s.sent.get_retransmission_time(s.start()),
        "pending PTO not applied"
    );
}

/// The stream has sent `data` in packet 1.
fn session_with_sent_data(writer: &Rc<ChromiumPacketWriter>, data: &'static [u8]) -> (Rc<Session>, Rc<Stream>) {
    let s = active_test_session();
    s.set_writer(writer);
    let st = s.create_stream(0);
    st.send_buffer.borrow_mut().save_stream_data(data);
    st.send_buffer.borrow_mut().on_stream_data_consumed(data.len() as u64);
    let frame = QuicFrame { typ: F_STREAM, id: 0, data_length: data.len() as u16, ..Default::default() };
    s.sent.send_test_packet(1, APP, s.start(), 100, &[frame], false);
    s.creator.packet_number.set(1);
    s.set_retransmission_alarm(s.start());
    (s, st)
}

#[test]
fn test_pto_while_writer_blocked() {
    let writer = busy_writer();
    let (s, _) = session_with_sent_data(&writer, b"probe");
    let mut now = null();
    for (i, want) in [3, 5].into_iter().enumerate() {
        assert!(s.retransmission_alarm.get() > now, "PTO was not rearmed");
        now = s.retransmission_alarm.get();
        s.fire_alarm(AlarmSlot::RetransmissionSlot, now, Some(&writer)).unwrap();
        assert!(
            !s.in_probe_time_out.get()
                && !s.creator.flusher_attached.get()
                && s.creator.packet_number.get() == want
                && s.sent.pending_timer_transmission_count.get() == 0,
            "PTO returned with flag {}, attached {}, packet {}, pending {}",
            s.in_probe_time_out.get(),
            s.creator.flusher_attached.get(),
            s.creator.packet_number.get(),
            s.sent.pending_timer_transmission_count.get()
        );
        assert!(
            writer.packet.get() && writer.pending_len() == 0 && s.buffered_packets.borrow().size() == i + 1,
            "probe changed the in-flight datagram or bypassed the queue"
        );
    }
    for want in [3, 5] {
        writer.complete_write();
        s.write_if_not_blocked(Some(&writer), now).unwrap();
        assert_eq!(writer.pending_len(), 1, "probe missing after write completion");
        let (h, frames) = s.read_application_frames(&writer.take_pending());
        assert!(
            h.packet_number == want && frames.len() == 1 && frames[0].typ == F_STREAM && &*frames[0].data == b"probe",
            "wrong probe {h:?} {frames:?}"
        );
    }
    assert!(!s.has_queued_data(), "left queued packets");
}

#[test]
fn test_pto_prefers_new_data() {
    let writer = held_writer();
    let (s, st) = session_with_sent_data(&writer, b"old");
    st.write_or_buffer_data(b"new", false).unwrap();
    s.fire_alarm(AlarmSlot::RetransmissionSlot, s.retransmission_alarm.get(), Some(&writer)).unwrap();
    assert!(
        writer.pending_len() == 1
            && !s.has_queued_data()
            && !s.in_probe_time_out.get()
            && s.sent.pending_timer_transmission_count.get() == 0
            && s.sent.unacked.get_transmission_info(1).state == SentPacketState::Outstanding,
        "PTO retransmitted old data after a new packet"
    );
    let (h, frames) = s.read_application_frames(&writer.take_pending());
    assert!(
        h.packet_number == 3
            && frames.len() == 1
            && frames[0].typ == F_STREAM
            && frames[0].offset == 3
            && &*frames[0].data == b"new",
        "expected new data first {h:?} {frames:?}"
    );
}

#[test]
fn test_undecryptable_alarm_flushes_ack() {
    let s = active_test_session();
    let writer = held_writer();
    s.set_writer(&writer);
    let packet = s.peer_packet(8, &[ping(), QuicFrame { typ: F_PADDING, value: 2, ..Default::default() }]);
    s.last_received_packet_info.set(ReceivedPacketInfo {
        receipt_time: s.start(),
        now: s.start(),
        length: packet.len() as u64,
        packet_number: NO_PACKET_NUMBER,
        ..Default::default()
    });
    s.queue_undecryptable_packet(&packet, APP);
    let now = s.start() + s.app_ack(|ack| ack.local_max_ack_delay) + ms(1);
    s.process_undecryptable_packets_alarm.set(now);
    s.fire_alarm(AlarmSlot::ProcessUndecryptablePacketsSlot, now, Some(&writer)).unwrap();
    assert!(
        s.undecryptable_packets.borrow().is_empty()
            && !s.creator.flusher_attached.get()
            && s.process_undecryptable_packets_alarm.get().is_null(),
        "undecryptable packet alarm did not finish"
    );
    assert!(
        writer.pending_len() == 1 && s.ack_timeout_of(PacketNumberSpace::ApplicationData).is_null(),
        "overdue ACK not flushed on alarm"
    );
    let (_, frames) = s.read_application_frames(&writer.take_pending());
    assert!(frames[0].typ == F_ACK && largest_acked(frames[0].ack.as_ref().unwrap()) == 8, "ACK after retry");
}

#[test]
fn test_alarm_send_and_ack_ordering() {
    let ack_timeout = |s: &Session| s.ack_timeout_of(PacketNumberSpace::ApplicationData);
    for send_first in [false, true] {
        let s = active_test_session();
        let writer = held_writer();
        let now = s.start() + ms(1);
        let received = |packet_number, timeout| {
            s.app_ack(|ack| {
                ack.record_packet_received(&PacketHeader { packet_number, ..Default::default() }, now);
                ack.ack_timeout = timeout;
            });
            s.ack_alarm.set(timeout);
        };
        received(8, if send_first { now } else { now - us(1) });
        s.send_alarm.set(now);
        s.set_writer(&writer);
        let st = s.create_stream(0);
        st.write_or_buffer_data(b"pending", false).unwrap();
        s.fire_alarms(now, Some(&writer)).unwrap();
        assert!(
            writer.pending_len() == 1 && ack_timeout(&s).is_null() && s.send_alarm.get().is_null(),
            "alarm dispatch"
        );
        let (_, frames) = s.read_application_frames(&writer.take_pending());
        assert!(
            frames[0].typ == F_ACK && (st.send_buffer.borrow().stream_bytes_written != 0) == send_first,
            "expected only the earlier ACK to suppress the send while blocked {send_first} {frames:?}"
        );
        received(9, now);
        s.fire_alarms(now, Some(&writer)).unwrap();
        assert!(
            writer.pending_len() == 0 && !ack_timeout(&s).is_null() && s.ack_alarm.get().is_null(),
            "pending ACK consumed with writer blocked"
        );
        writer.complete_write();
        s.write_if_not_blocked(Some(&writer), now).unwrap();
        assert!(writer.pending_len() == 1 && ack_timeout(&s).is_null(), "pending ACK not released");
    }
}

#[test]
fn test_path_response_respects_scheduled_send() {
    let s = active_test_session();
    let w = held_writer();
    s.set_writer(&w);
    let st = s.create_stream(0);
    st.write_or_buffer_data(b"waiting", false).unwrap();
    // The pacer scheduled the STREAM before this read callback. Its
    // deadline has passed, but OnSendAlarm has not run yet.
    s.pause_stream_writes();
    let now = s.start() + ms(1);
    s.send_alarm.set(now - us(1));
    let challenge = QuicFrame { typ: F_PATH_CHALLENGE, data: b"12345678"[..].into(), ..Default::default() };
    s.process_udp_packet(&s.peer_packet(1, &[challenge]), now, now).unwrap();
    assert_eq!(w.pending_len(), 1, "missing path response");
    let (_, frames) = s.read_application_frames(&w.take_pending());
    assert!(
        frames.len() == 2
            && frames[0].typ == F_PADDING
            && frames[1].typ == F_PATH_RESPONSE
            && st.send_buffer.borrow().stream_bytes_written == 0
            && !s.send_alarm.get().is_null(),
        "read callback ran the send alarm early: {frames:?}"
    );
    s.fire_alarms(now, Some(&w)).unwrap();
    assert!(s.send_alarm.get().is_null() && w.pending_len() == 0, "send alarm should wait for writer");
    w.complete_write();
    s.write_if_not_blocked(Some(&w), now).unwrap();
    assert_eq!(w.pending_len(), 1, "missing queued stream");
    let (_, frames) = s.read_application_frames(&w.take_pending());
    let last = frames.last().unwrap();
    assert!(last.typ == F_STREAM && &*last.data == b"waiting", "pending stream did not resume: {frames:?}");
}

#[test]
fn test_connection_id_retirement_alarm() {
    let s = active_test_session();
    let id = ConnectionID::new;
    s.replace_initial_server_connection_id(id(b"old"));
    let m = &s.peer_issued_cid_manager;
    let send = |n: u64, prior: u64, connection_id: &[u8]| {
        let mut token = [0; STATELESS_RESET_TOKEN_LENGTH];
        token[0] = n as u8;
        let f = NewConnectionIDFrame {
            sequence_number: n,
            retire_prior_to: prior,
            connection_id: id(connection_id),
            stateless_reset_token: token,
            ..Default::default()
        };
        assert!(!m.borrow_mut().on_new_connection_id_frame(f).unwrap(), "duplicate");
    };
    let alarm = s.retire_connection_id_alarm();
    let path = || (s.creator.server_id.borrow().clone(), s.peer_reset_token.borrow().first().copied());
    let retired = || s.stats.num_retire_connection_id_sent.get();
    send(1, 1, b"one");
    assert!(
        alarm.is_set() && path().0 == id(b"old") && s.next_alarm(null()) == alarm.deadline.get(),
        "rotation occurred inside frame parsing"
    );
    alarm.fire();
    assert_eq!((path(), retired()), ((id(b"one"), Some(1)), 1), "new default path was not installed on alarm");
    send(3, 3, b"three");
    let due = alarm.deadline.get();
    send(2, 0, b"delayed");
    assert!(
        !due.is_null()
            && alarm.deadline.get() == due
            && m.borrow().retiring.len() == 2
            && path() == (id(b"one"), Some(1)),
        "out-of-order ID rescheduled the alarm or overwrote the current path token"
    );
    alarm.fire();
    assert!(!alarm.is_set(), "rotation did not consume both queued sequence numbers");
    assert_eq!((path(), retired()), ((id(b"three"), Some(3)), 3), "rotation did not consume both sequence numbers");
    send(4, 0, b"four");
    assert!(m.borrow_mut().consume_one_unused_connection_id().is_some(), "unused CID");
    s.retire_peer_issued_connection_ids_no_longer_on_path();
    {
        let m = m.borrow();
        assert!(
            m.active.len() == 1
                && m.active[0].connection_id == id(b"three")
                && m.retiring.len() == 1
                && m.retiring[0].sequence_number == 4
                && alarm.is_set(),
            "unreferenced active ID remained on the path"
        );
    }
    alarm.fire();
    assert_eq!((path().0, retired()), (id(b"three"), 4), "retiring another path changed the current path");
}
