// Rust translation of internal/quiche/quic/core/quic_stream_reset_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::quic_connection_test::*;
use super::quic_packet_flusher_test::*;
use super::quic_packets_test::*;
use super::quic_session_test::*;
use super::quic_spdy_stream_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;

#[test]
fn test_stream_direction_windows() {
    let s = active_test_session();
    {
        let mut c = s.config_mut();
        c.initial_max_stream_data_bytes_outgoing_bidirectional.set_send_value(11);
        c.initial_max_stream_data_bytes_incoming_bidirectional.set_send_value(22);
        c.initial_max_stream_data_bytes_unidirectional.set_send_value(33);
        c.initial_max_stream_data_bytes_outgoing_bidirectional.set_received_value(44);
        c.initial_max_stream_data_bytes_incoming_bidirectional.set_received_value(55);
        c.initial_max_stream_data_bytes_unidirectional.set_received_value(66);
    }
    for (id, local, remote) in [(0, 11, 44), (1, 22, 55), (2, 33, 66), (3, 33, 66)] {
        let ctrl = stream_flow_controller(id, &s);
        assert_eq!((ctrl.receive_window_offset.get(), ctrl.send_window_offset.get()), (local, remote), "stream {id}");
    }
    s.config_mut().initial_max_stream_data_bytes_unidirectional.has_receive_value = false;
    assert_eq!(get_received_flow_control_window(&s, 3), 0, "missing limit");
}

#[test]
fn test_reset_stream_error_representations() {
    let s = active_test_session();
    let st = s.create_stream(0);
    assert!(st.stream_error.get().ok() && st.stream_error.get().ietf_application_code == 0x100, "initial error");
    let code = reset_error_from_internal(R_ERROR_PROCESSING_STREAM);
    assert_ne!(
        reset_error_from_ietf(code.ietf_application_code).internal,
        code.internal,
        "test requires a lossy mapping"
    );
    st.reset_stream_with_error(code);
    assert_eq!(st.stream_error.get(), code, "internal code lost on reset");
    let frames = s.control_frame_manager.test_frames();
    let codes: Vec<_> = frames.iter().map(QuicFrame::reset_stream_error).collect();
    assert_eq!(codes, [code, code], "control frames lost reset reason");

    let s = active_test_session();
    let st = s.create_stream(0);
    let unknown = 1u64 << 57 | 7;
    let stop = QuicFrame { typ: F_STOP_SENDING, id: st.id, value: unknown, ..Default::default() };
    s.receive_test_frames(1, &[stop]).unwrap();
    let error = st.stream_error.get();
    assert!(
        error.internal == R_STREAM_UNKNOWN_APPLICATION_ERROR_CODE && error.ietf_application_code == unknown,
        "peer code lost {error:?}"
    );
    let frames = s.control_frame_manager.test_frames();
    assert!(
        frames[0].typ == F_RST_STREAM && frames[0].reset_stream_error() == error,
        "unknown peer error did not round trip {frames:?}"
    );
}

#[test]
fn test_reset_flushes_pending_stream_packet() {
    for code in [0x100, 0x10c] {
        let s = active_test_session();
        let st = s.create_stream(0);
        st.write_or_buffer_data(b"pending", false).unwrap();
        let f = s.connection.scoped_packet_flusher(s.start());
        s.on_can_write(&f);
        assert!(s.creator.has_pending_stream_frames_of_stream(st.id), "missing pending stream packet");
        st.cancel_write(code);
        let no_error = code == 0x100;
        assert!(
            s.creator.has_pending_stream_frames_of_stream(st.id) == no_error && st.is_waiting_for_acks() == no_error,
            "reset flush policy {code:#x}"
        );
        let wire = f.flush().unwrap();
        assert!(!wire.is_empty(), "empty packet {code:#x}");
        let p = test_peer_framer_of(&s).read_packet(&wire);
        let frames = QuicFramer::new().test_frames(&p.plain.unwrap(), APP);
        assert!(
            p.remaining.is_none()
                && frames.len() == 2
                && frames[0].typ == F_STREAM
                && *frames[0].data == *b"pending"
                && frames[1].typ == F_RST_STREAM
                && frames[1].offset == 7
                && frames[1].value == code,
            "pending stream data and reset ordering {code:#x} {frames:?}"
        );
        let frame = frames[0].record();
        assert!(s.is_frame_outstanding(APP, frame), "half-closed stream lost pending data {code:#x}");
        s.on_frame_lost(APP, frame);
        assert!(st.has_pending_retransmission(), "late loss ignored {code:#x}");
        assert!(
            s.on_frame_acked(APP, frame, TimeDelta::ZERO, null(), false)
                && !st.is_waiting_for_acks()
                && !st.has_pending_retransmission()
                && s.stats.application_data_acked.get() == 7,
            "reset dropped late ACK {code:#x}"
        );
        st.cancel_read(code);
        assert!(
            s.closed_streams.borrow().len() == 1
                && Rc::ptr_eq(&s.closed_streams.borrow()[0], &st)
                && s.stream(st.id).is_none()
                && st.send_buffer.borrow().stream_offset == 7
                && st.handle_buffered_data_bytes() == 0,
            "fully closed stream destroyed inside callback {code:#x}"
        );
        s.clean_up_closed_streams();
        assert!(
            s.stream(st.id).is_none() && st.send_buffer.borrow().stream_offset == 0,
            "fully closed stream retained send state {code:#x}"
        );
    }
}

#[test]
fn test_closed_stream_cleanup_after_final_ack() {
    let s = active_test_session();
    let st = s.create_stream(0);
    *st.ack_listener.borrow_mut() = Some(Rc::new(RecordingStreamAckListener::default()));
    *st.on_data_available.borrow_mut() = Some(Rc::new(|| Ok(())));
    st.fin_sent.set(true);
    st.fin_outstanding.set(true);
    st.close_write_side();
    st.cancel_read(0x10c);
    assert!(
        st.is_zombie() && same_object(s.stream(0).as_ref(), Some(&st)) && s.closed_streams.borrow().is_empty(),
        "unacknowledged FIN on the closed stream list"
    );
    s.streams_with_pending_retransmission.borrow_mut().insert(0, true);
    let fin = FrameRecord { typ: F_STREAM, fin: true, ..Default::default() };
    assert!(s.on_frame_acked(APP, fin, TimeDelta::ZERO, s.start(), false), "missing FIN acknowledgement");
    let scheduled =
        || s.write_blocked_streams.borrow().priority_write_scheduler.stream_infos.contains_key(&0);
    assert!(
        s.stream(0).is_none()
            && s.streams_with_pending_retransmission.borrow().empty()
            && s.closed_streams.borrow().len() == 1
            && s.num_zombie_streams.get() == 0
            && scheduled()
            && st.on_data_available.borrow().is_some()
            && st.ack_listener.borrow().is_some(),
        "stream lifetime ended at the wrong point in the ACK callback"
    );
    s.clean_up_closed_streams();
    assert!(
        s.closed_streams.borrow().is_empty()
            && !scheduled()
            && st.on_data_available.borrow().is_none()
            && st.ack_listener.borrow().is_none()
            && !st.read_state().sequencer_closed,
        "closed stream kept callbacks or acquired a synthetic EOF"
    );
}

#[test]
fn test_session_close_visits_non_static_and_zombie_streams() {
    let s = active_test_session();
    let st = s.create_stream(0);
    let zombie = s.create_stream(4);
    let fixed = Stream::new(2, &s, true);
    s.activate_stream(&fixed);
    zombie.on_stream_frame(&stream_frame(4, 0, &[], true)).unwrap();
    zombie.close_read_side();
    zombie.fin_sent.set(true);
    zombie.fin_outstanding.set(true);
    zombie.close_write_side();
    assert!(zombie.is_zombie() && s.num_zombie_streams.get() == 1, "zombie setup");
    let mut visited = 0;
    s.perform_action_on_non_static_streams(|_| {
        visited += 1;
        false
    });
    assert_eq!(visited, 1, "early completion");
    s.fail(new_connection_close_frame(Q_INTERNAL_ERROR, 0, "closed", 0).into(), false);
    s.tear_down_local_connection_state();
    let err = s.err.borrow().clone();
    assert!(
        st.read_side_closed.get()
            && st.write_side_closed.get()
            && st.connection_error.get() == Q_INTERNAL_ERROR
            && st.stream_error.get() == reset_error_from_internal(R_STREAM_CONNECTION_ERROR)
            && *st.io.write_err.borrow() == err
            && *st.io.read_err.borrow() == err,
        "open stream not closed {:?} {:?}",
        st.stream_error,
        st.connection_error
    );
    assert!(
        !zombie.is_zombie()
            && zombie.connection_error.get() == Q_NO_ERROR
            && fixed.connection_error.get() == Q_NO_ERROR
            && s.num_zombie_streams.get() == 0
            && s.stream_map.borrow().is_empty()
            && s.closed_streams.borrow().is_empty(),
        "closure altered an already closed or static stream"
    );
}

#[test]
fn test_pending_stream_promotion_preserves_receive_state() {
    let s = active_test_session();
    let pending = PendingStream::new(3, &s);
    pending.creation_time.set(s.start() - ms(1));
    pending.on_pending_stream_frame(&stream_frame(3, 0, b"abc", true)).unwrap();
    pending.pending_mark_consumed(1);
    let stream = Stream::from_pending(&pending, true);
    assert!(
        Rc::ptr_eq(&stream, &pending.0)
            && stream.is_static.get()
            && stream.typ.get() == StreamType::ReadUnidirectional
            && stream.write_side_closed.get()
            && stream.fin_sent.get()
            && stream.fin_received.get()
            && stream.pending_duration.get() >= ms(1)
            && stream.stream_bytes_read.get() == 3
            && stream.flow_controller.bytes_consumed.get() == 1
            && stream.sequencer.borrow().get_readable_region() == b"bc",
        "lost pending stream state"
    );
    let blocked = s.write_blocked_streams.borrow();
    let registered = &blocked.static_stream_collection.streams;
    assert!(
        registered.len() == 1 && registered[0].id == 3 && !registered[0].is_blocked,
        "pending stream missing from static list"
    );
}

/// QuicSpdyStream::OnStreamReset runs before QuicStream::OnStreamReset,
/// including repeated frames and a final offset rejected by flow control.
#[test]
fn test_stream_reset_dispatch() {
    let s = active_test_session();
    let st = s.create_stream(0);
    let current = Rc::new(RefCell::new(st.clone()));
    let (resets, closed) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
    let reset = {
        let (current, resets) = (current.clone(), resets.clone());
        move |stream: &Rc<Stream>| {
            assert!(
                Rc::ptr_eq(stream, &current.borrow())
                    && stream.rst_received.get() == (resets.get() > 0)
                    && stream.flow_controller.highest_received_byte_offset.get() == 0,
                "base stream ran before decoder"
            );
            resets.set(resets.get() + 1);
        }
    };
    s.set_application(BundleApplication { write: RefCell::new(None), reset: Some(Box::new(reset)) });
    let (handle, closes) = (st.clone(), closed.clone());
    let on_data_available: OnDataAvailable = Rc::new(move || {
        if handle.write_side_closed() {
            closes.set(closes.get() + 1);
        }
        Ok(())
    });
    st.attach_proxy_handle(on_data_available, Rc::new(|| {}));
    let mut rst = QuicFrame { typ: F_RST_STREAM, id: st.id, value: 0x10c, ..Default::default() };
    let stop = QuicFrame { typ: F_STOP_SENDING, id: st.id, value: 0x10c, ..Default::default() };
    s.receive_test_frames(1, &[rst.clone(), rst.clone(), stop]).unwrap();
    assert_eq!((resets.get(), closed.get()), (2, 1), "resets and closes");

    let st = s.create_stream(4);
    *current.borrow_mut() = st.clone();
    resets.set(0);
    rst.id = st.id;
    rst.offset = st.flow_controller.receive_window_offset.get() + 1;
    let err = close_of(s.on_rst_stream(&rst, s.start()));
    assert!(
        err.internal == Q_FLOW_CONTROL_RECEIVED_TOO_MUCH_DATA && resets.get() == 1 && !st.read_side_closed.get(),
        "invalid final offset: resets {}, err {err:?}",
        resets.get()
    );
}
