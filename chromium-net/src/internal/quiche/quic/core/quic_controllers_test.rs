// Rust translation of internal/quiche/quic/core/quic_controllers_test.go (naiveproxy-go e610e492).

use std::collections::HashMap;

use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;

#[test]
fn test_write_blocked_list() {
    let mut rng = Rand::new(766);
    let mut rc = ReferenceCases::default();
    let mut w = WriteBlockedList::default();
    let mut streams: Vec<u32> = Vec::new();
    for i in 0..5000 {
        let mut id;
        let mut action = 0;
        let (urgency, inc, n) = (rng.intn(8) as i32, rng.intn(2), rng.intn(21000));
        let priority = HttpStreamPriority { urgency, incremental: inc != 0 };
        if i < 35 {
            id = if i < 3 { 2 + 4 * i } else { 4 * (i - 3) };
            w.register_stream(id, !is_bidirectional_stream_id(id), priority);
            streams.push(id);
        } else {
            id = streams[rng.intn(streams.len())];
            let choice = rng.intn(20);
            if choice < 6 || w.num_blocked_streams() == 0 {
                action = 1;
                w.add_stream(id);
            } else if choice < 10 && is_bidirectional_stream_id(id) {
                action = 2;
                w.update_stream_priority(id, priority);
            } else {
                action = 3;
                id = w.pop_front();
                w.update_bytes_for_stream(id, n as usize);
                if inc != 0 {
                    w.add_stream(id);
                }
            }
        }
        let got = format!(
            "{id} {} {} {}",
            w.num_blocked_streams(),
            w.num_blocked_special_streams(),
            bit(w.is_stream_blocked(id))
        );
        rc.check(format!("W {action} {id} {urgency} {inc} {n}"), got);
    }
    rc.run("60c06206b10ae27ceac0ba4200d758d0408b3a3cf3cb194f393e901217a4684d");
}

#[test]
fn test_flow_controller() {
    let mut rc = ReferenceCases::default();
    let mut rng = Rand::new(178);
    let s = bare_session(b"");
    let ctrl = &s.control_frame_manager;
    s.sent.rtt.borrow_mut().smoothed = ms(40);
    rc.check("T 40000 0", "1 40000 40000 40000 0 20000");
    let session = &s.flow_controller;
    session.send_window_offset.set(32768);
    assert_eq!((session.receive_window_offset.get(), session.auto_tune_receive_window), (15 << 20, true));
    let f = FlowController::new(s.weak_self.clone(), 12, false, 8192, 6 << 20, STREAM_RECEIVE_WINDOW_LIMIT, true);

    let (mut updates, mut blocks) = (0, 0);
    let mut now = 1i64;
    for i in 0..3999 {
        now += rng.intn(5000) as i64;
        let mut n = rng.intn(1 << 20) as u64;
        let mut action = rng.intn(6);
        if action == 4 && i < 600 {
            action = 0;
        }
        let mut ok = false;
        match action {
            0 => {
                n = (n * 3)
                    .min(f.receive_window_offset.get() - f.bytes_consumed.get())
                    .min(session.receive_window_offset.get() - session.bytes_consumed.get());
                f.add_bytes_consumed(n, unix_micro(now));
                session.add_bytes_consumed(n, unix_micro(now));
            }
            1 => {
                n = f.receive_window_offset.get() - n + 150000;
                ok = f.update_highest_received_offset(n);
            }
            2 => {
                n = f.send_window_size().min(n * 2);
                f.add_bytes_sent(n);
                s.assert_no_error();
                f.maybe_send_blocked();
            }
            3 => {
                n += f.bytes_sent.get();
                ok = f.update_send_window_offset(n);
            }
            4 => {
                n *= 80;
                f.ensure_window_at_least(n);
            }
            _ => f.maybe_send_blocked(),
        }
        for fr in ctrl.test_frames() {
            if fr.typ == F_MAX_DATA || fr.typ == F_MAX_STREAM_DATA {
                updates += 1;
            } else {
                blocks += 1;
            }
        }
        while !ctrl.control_frames.borrow().empty() {
            ctrl.control_frames.borrow_mut().pop_front();
        }
        let got = format!(
            "{} {} {} {} {} {} {} {} {} {updates} {blocks}",
            bit(ok),
            f.send_window_size(),
            f.bytes_consumed.get(),
            f.receive_window_offset.get(),
            f.receive_window_size.get(),
            f.highest_received_byte_offset.get(),
            bit(f.flow_control_violation()),
            session.receive_window_offset.get(),
            session.receive_window_size.get()
        );
        rc.check(format!("L {now} {action} {n}"), got);
    }
    rc.run("d32564643290f8eb0fe0b89404ccce2188dbb2bcfb14292372659b22b8a29389");
}

impl ControlFrameManager {
    pub(super) fn test_frames(&self) -> Vec<QuicFrame<'static>> {
        let frames = self.control_frames.borrow();
        (0..frames.size()).map(|i| frames.at(i).clone()).collect()
    }

    pub(super) fn next_frame(&self) -> Option<QuicFrame<'static>> {
        if self.has_pending_retransmission() {
            return self.next_pending_retransmission();
        }
        self.has_buffered_frames().then(|| self.control_frame(self.least_unsent.get()))
    }
}

#[test]
fn test_control_frame_manager() {
    let mut rc = ReferenceCases::default();
    let mut rng = Rand::new(4127);
    let delegate = bare_session(b"");
    let m = ControlFrameManager::new(delegate.weak_self.clone());
    let mut sent: HashMap<u32, FrameRecord> = HashMap::new();
    for _ in 0..5000 {
        let mut action = rng.intn(4);
        let mut id = 4 * rng.intn(8) as u32;
        let chance = rng.intn(12);
        let least_unsent = m.least_unsent.get();
        if least_unsent > 1 && chance < 5 {
            action = 5;
            id = m.least_unacked.get();
            if id >= least_unsent || rng.intn(3) == 0 {
                id = 1 + rng.intn(least_unsent as usize - 1) as u32;
            } else if rng.intn(3) == 0 {
                action = 6;
                id += rng.intn((least_unsent - id) as usize) as u32;
            }
        } else if m.willing_to_write() && chance < 10 {
            action = 4;
        }
        let input = format!("U {action} {id}");
        let mut acked = false;
        match action {
            0 => m.write_or_buffer_window_update(id, 500),
            1 => m.write_or_buffer_streams_blocked(1, true),
            2 => m.write_or_buffer_max_streams(3, false),
            3 => m.write_or_buffer_blocked(id, 100),
            4 => {
                let f = m.next_frame().expect("missing frame");
                id = f.control_id;
                sent.insert(id, FrameRecord { typ: f.typ, id: f.id, control_id: id, ..Default::default() });
                m.on_control_frame_sent(&f);
            }
            5 => acked = m.on_control_frame_acked(&sent[&id]),
            _ => m.on_control_frame_lost(id),
        }
        delegate.assert_no_error();
        let got = format!(
            "{id} {} {} {} {} {} {} {} {}",
            bit(acked),
            m.least_unacked.get(),
            m.least_unsent.get(),
            m.control_frames.borrow().size(),
            m.pending_retransmissions.borrow().size(),
            m.num_buffered_max_stream_frames.get(),
            m.window_update_frames.borrow().len(),
            bit(m.willing_to_write())
        );
        rc.check(input, got);
    }
    rc.run("bcf60e46b729c9f720fdb2f240f27a280cab83a0e5b421e92f00c6296656e1d0");
}

#[test]
fn test_control_frame_manager_buffer_limit() {
    let s = active_test_session();
    let m = &s.control_frame_manager;
    for i in 0..MAX_NUM_CONTROL_FRAMES as u64 {
        m.write_or_buffer_blocked(0, i);
    }
    s.assert_no_error();
    assert_eq!((m.control_frames.borrow().size(), m.least_unsent.get()), (1000, 1));
    m.write_or_buffer_blocked(0, 1000);
    let ce = s.connection_error();
    assert_eq!(ce.internal, Q_TOO_MANY_BUFFERED_CONTROL_FRAMES);
    assert_eq!(
        String::from_utf8_lossy(&ce.reason),
        "More than 1000buffered control frames, least_unacked: 1, least_unsent_: 1"
    );
    s.tear_down_local_connection_state();
    m.write_or_buffer_blocked(0, 1001);
    assert!(m.control_frames.borrow().empty(), "late frame retained after session teardown");
}

#[test]
fn test_control_frame_manager_send_and_retransmit() {
    let s = active_test_session();
    let m = &s.control_frame_manager;
    let start_packet = || {
        let (p, ok) = s.start_packet(EncryptionLevel::Application, s.max_packet_length() as usize);
        assert!(ok, "packet");
        CurrentPacket::new(p)
    };
    let control_ids = |p: &CurrentPacket| -> Vec<u32> {
        p.borrow().retransmittable_frames.iter().map(|f| f.control_id).collect()
    };
    let p = start_packet();
    m.write_or_buffer_window_update(4, 500);
    m.write_or_buffer_max_streams(5, false);
    m.write_or_buffer_blocked(0, 100);
    s.crypto_stream.encryption_established.set(false);
    assert!(!m.on_can_write(&p) && m.least_unsent.get() == 1 && control_ids(&p).is_empty(), "sent before encryption");
    s.crypto_stream.encryption_established.set(true);
    assert!(m.on_can_write(&p));
    assert_eq!((m.least_unsent.get(), m.num_buffered_max_streams(), control_ids(&p).len()), (4, 1, 3));
    let previous = p.borrow().retransmittable_frames[0].clone();
    let max_streams = p.borrow().retransmittable_frames[1].clone();
    for id in [3, 1, 3, 2] {
        m.on_control_frame_lost(id);
    }
    assert_eq!(m.pending_retransmissions.borrow().size(), 3);
    assert_eq!(m.next_pending_retransmission().unwrap().control_id, 3, "lost frame ordering");

    // A newer update for the same stream retires the older frame, even
    // when it was already in the pending retransmission list.
    let f = s.scoped_packet_flusher(s.start());
    assert!(f.packet_at_level(EncryptionLevel::Application).is_some(), "missing control packet");
    m.write_or_buffer_window_update(4, 1000);
    assert_eq!(control_ids(f.current()), [4], "update queued despite active packet");
    f.clear();
    assert_eq!((m.pending_retransmissions.borrow().size(), m.least_unacked.get()), (2, 2));
    assert!(!m.on_control_frame_acked(&previous));
    assert_eq!(m.window_update_frames.borrow().get(&4), Some(&4), "window update replacement");
    m.write_or_buffer_blocked(4, 500);
    let p = start_packet();
    assert!(m.on_can_write(&p) && !m.has_pending_retransmission() && m.has_buffered_frames());
    assert_eq!(m.least_unsent.get(), 5);
    assert_eq!(control_ids(&p), [3, 2], "retransmissions must be sent in loss order before new frames");
    assert!(m.on_control_frame_acked(&max_streams) && !m.on_control_frame_acked(&max_streams));
    assert_eq!(m.num_buffered_max_streams(), 0, "MAX_STREAMS tracking");
    assert!(m.on_can_write(&p) && !m.willing_to_write() && m.least_unsent.get() == 6, "pending unsent frame");
    s.assert_no_error();
}
