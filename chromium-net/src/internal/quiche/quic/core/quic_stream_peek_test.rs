// Rust translation of internal/quiche/quic/core/quic_stream_peek_test.go (naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::Rc;

use super::quic_connection_test::*;
use super::quic_sent_packet_manager_test::ack_frame;
use super::quic_session_test::*;
use super::*;
use crate::internal::base::*;

/// Keep the receive window unchanged until the test calls MarkConsumed.
#[track_caller]
pub(super) fn peek_test_message(st: &Stream, n: usize) -> Vec<u8> {
    let mut got = Vec::new();
    while got.len() < n {
        let data = st.peek(got.len() as u64).unwrap();
        assert!(!data.is_empty(), "peek at offset {}", got.len());
        got.extend_from_slice(&data);
    }
    got
}

impl Session {
    fn control_frames_len(&self) -> usize {
        self.control_frame_manager.control_frames.borrow().size()
    }
}

#[test]
fn test_proxy_handle_clean_fin() {
    let s = active_test_session();
    let st = s.create_stream(0);
    st.fin_buffered.set(true);
    st.fin_received.set(true);
    assert!(!st.has_clean_fin(), "buffering FIN does not count as sending it");
    st.fin_sent.set(true);
    st.fin_received.set(false);
    assert!(!st.has_clean_fin(), "missing peer FIN");
    st.fin_received.set(true);
    assert!(st.has_clean_fin(), "both directions finished without an error");
    st.stream_error.set(reset_error_from_internal(R_STREAM_CANCELLED));
    assert!(!st.has_clean_fin(), "stream error after FIN");
    st.stream_error.set(no_reset_error());
    st.connection_error.set(Q_INTERNAL_ERROR);
    assert!(!st.has_clean_fin(), "connection error after FIN");
}

async fn opened_test_stream() -> (Rc<Session>, Rc<Stream>) {
    let s = active_test_session();
    s.on_max_streams_frame(&QuicFrame { typ: F_MAX_STREAMS_BIDIRECTIONAL, stream_count: 1, ..Default::default() });
    let st = s.open_stream().await.unwrap();
    (s, st)
}

#[tokio::test]
async fn test_stream_peek_and_mark_consumed() {
    const BLOCK: usize = BLOCK_SIZE_BYTES as usize;
    const WINDOW: u64 = 4 * BLOCK_SIZE_BYTES;
    let (s, st) = opened_test_stream().await;
    for c in [&st.flow_controller, &s.flow_controller] {
        c.receive_window_offset.set(WINDOW);
        c.receive_window_size.set(WINDOW);
    }
    let consumed = || (st.flow_controller.bytes_consumed.get(), s.flow_controller.bytes_consumed.get());
    let before = s.control_frames_len();
    // A later fragment and FIN arrive first. The first missing byte
    // prevents the decoder from reading past this gap.
    let payload = b"0123456789abcdef".repeat(WINDOW as usize / 16);
    st.on_stream_frame(&stream_frame(0, 1, &payload[1..], true)).unwrap();
    assert!(st.peek(0).unwrap().is_empty(), "gap");
    st.on_stream_frame(&stream_frame(0, 0, &payload[..1], false)).unwrap();
    for i in 0..4 {
        let off = i * BLOCK;
        let view = st.peek_region(off as u64).unwrap();
        let sequencer = st.sequencer.borrow();
        let block = sequencer.buffered_frames.blocks[i].as_ref().unwrap();
        assert!(
            view.as_ptr() == block.as_ptr() && *view == payload[off..off + BLOCK],
            "region {i} length {}",
            view.len()
        );
    }
    {
        let sequencer = st.sequencer.borrow();
        let b = &sequencer.buffered_frames;
        assert!(
            b.total_bytes_read == 0
                && b.num_bytes_buffered == WINDOW
                && st.io.pending_consumed.get() == WINDOW
                && consumed() == (0, 0)
                && s.control_frames_len() == before,
            "peek consumed, credited, or copied the unread body"
        );
    }
    // Resume part way through the first decoded block, as after a QPACK wait.
    st.mark_consumed(13);
    assert_eq!(st.peek(13).unwrap(), payload[13..BLOCK], "resumed region");
    assert_eq!(st.io.pending_consumed.get(), WINDOW - 13);
    assert!(st.peek(12).is_err(), "peek returned a consumed byte");
    assert!(st.peek(WINDOW).unwrap().is_empty(), "early FIN");
    st.mark_consumed(WINDOW / 2 - 13);
    {
        let sequencer = st.sequencer.borrow();
        let kept: Vec<_> = sequencer.buffered_frames.blocks.iter().map(Option::is_some).collect();
        assert!(
            s.control_frames_len() == before
                && consumed() == (WINDOW / 2, WINDOW / 2)
                && kept[..3] == [false, false, true],
            "incorrect half-window accounting"
        );
    }
    st.mark_consumed(1);
    let frames = s.control_frame_manager.test_frames().split_off(before);
    assert!(
        frames.len() == 2
            && frames[0].typ == F_MAX_STREAM_DATA
            && frames[1].typ == F_MAX_DATA
            && frames[0].offset == WINDOW + WINDOW / 2 + 1
            && frames[1].offset == frames[0].offset,
        "receive credit {frames:?}"
    );
    assert!(!st.read_state().sequencer_closed, "EOF before body consumption");
    st.mark_consumed(WINDOW / 2 - 1);
    assert_eq!(st.peek(WINDOW), Err(QuicError::Eof), "final drain");
    assert!(
        consumed() == (WINDOW, WINDOW)
            && st.sequencer.borrow().buffered_frames.blocks.is_empty()
            && st.io.pending_consumed.get() == 0,
        "final drain"
    );
}

#[tokio::test]
async fn test_stream_reset_after_peek() {
    let (s, st) = opened_test_stream().await;
    let offset = BLOCK_SIZE_BYTES;
    st.on_stream_frame(&stream_frame(0, 0, &vec![0; offset as usize], false)).unwrap();
    assert_eq!(st.peek(0).unwrap().len() as u64, offset);
    assert!(st.peek(offset).unwrap().is_empty(), "unexpected read");
    let reset = QuicFrame { typ: F_RST_STREAM, offset, value: 0x10c, ..Default::default() };
    st.on_stream_reset(&reset).unwrap();
    assert!(st.read_state().reset, "missing stream reset");
    // The application may have been returning data concurrently with a
    // reset. This delayed acknowledgement must not credit discarded bytes.
    st.mark_consumed(offset);
    let result = st.peek(0);
    assert!(
        matches!(&result, Err(QuicError::Stream(se)) if se.remote && se.code == 0x10c),
        "region after reset {result:?}"
    );
    assert!(
        st.io.pending_consumed.get() == 0
            && st.sequencer.borrow().buffered_frames.blocks.is_empty()
            && st.flow_controller.bytes_consumed.get() == 0
            && s.flow_controller.bytes_consumed.get() == 0,
        "retained data or credited reset twice"
    );
    st.cancel_write(0x10c);
    assert_eq!(s.flow_controller.bytes_consumed.get(), offset);
    s.assert_no_error();
}

#[test]
fn test_get_readable_region_after_stream_type() {
    const BLOCK: usize = BLOCK_SIZE_BYTES as usize;
    let s = active_test_session();
    let v = s.set_application(PendingStreamVisitor::default());
    let v = &v.0;
    let on_stream_frame =
        |offset: usize, data: &[u8]| s.on_stream_frame(&stream_frame(3, offset as u64, data, false), s.start());

    let mut payload: Vec<u8> = (0..BLOCK + 33).map(|i| i as u8).collect();
    payload[..4].copy_from_slice(&[0x80, 0, 0, 0]);
    on_stream_frame(1, &payload[1..]).unwrap();
    assert!(
        s.pending_stream_map.borrow().contains(&3) && v.stream.borrow().is_none() && v.calls.get() == 0,
        "unfilled gap"
    );
    on_stream_frame(0, &payload[..1]).unwrap();
    let st = v.stream.borrow().clone().expect("gap fill did not wake control stream");
    assert!(v.stream_type.get() == 0 && v.calls.get() == 1, "gap fill did not wake control stream");
    assert!(
        st.sequencer.borrow().level_triggered,
        "control stream must be notified whenever readable data grows"
    );
    for (off, end, consume) in [(4, BLOCK, 7), (11, BLOCK, BLOCK - 11), (BLOCK, payload.len(), 33)] {
        assert_eq!(*st.get_readable_region(), payload[off..end], "region {off}");
        let consumed = (st.flow_controller.bytes_consumed.get(), s.flow_controller.bytes_consumed.get());
        assert_eq!(consumed, (off as u64, off as u64), "credited undecoded prefix {off}");
        st.mark_consumed(consume as u64);
    }
    assert!(st.get_readable_region().is_empty(), "unexpected decoder input");
    assert!(
        st.io.pending_consumed.get() == 0 && st.flow_controller.bytes_consumed.get() == payload.len() as u64,
        "bad final accounting"
    );
    on_stream_frame(payload.len(), &[1]).unwrap();
    assert_eq!(v.calls.get(), 2, "missing decoder callback");
}

#[test]
fn test_invalid_mark_consumed_resets_only_stream() {
    let s = active_test_session();
    let st = s.create_stream(0);
    st.on_stream_frame(&stream_frame(0, 0, b"data", false)).unwrap();
    assert_eq!(st.get_readable_region().len(), 4, "missing region");
    st.mark_consumed(5);
    s.assert_no_error();
    let frames = s.control_frame_manager.test_frames();
    assert!(
        st.rst_sent.get()
            && frames.len() == 2
            && frames[1].value == rst_stream_error_code_to_ietf_reset_stream_error_code(R_ERROR_PROCESSING_STREAM),
        "invalid consumption should only reset this stream {frames:?}"
    );
}

#[test]
fn test_detach_handle_keeps_transport() {
    let s = active_test_session();
    let st = s.create_stream(0);
    st.attach_empty_handle();
    st.write_or_buffer_data(b"before", false).unwrap();
    let detached = QuicError::new("request can be retried");
    st.detach_handle(detached.clone());
    st.reset(0x10c); // Disconnect must ignore the handle detached by GOAWAY.
    assert!(!st.read_state().reset, "GOAWAY signalled RESET");
    assert_eq!(st.write_err(), Err(detached.clone()), "write wait");
    assert_eq!(st.peek(0), Err(detached.clone()), "read");
    assert_eq!(st.write_or_buffer_body(&[0, 3], b"new", false), Err(detached), "new write");
    assert!(
        !st.rst_sent.get() && !st.stop_sending_sent.get() && s.control_frames_len() == 0,
        "GOAWAY reset transport"
    );
    let f = s.connection.scoped_packet_flusher(s.start());
    s.on_can_write(&f);
    {
        let p = f.current().borrow();
        assert!(
            p.frames.len() == 1 && s.written_stream_data(&p.frames[0]) == b"before" && st.is_waiting_for_acks(),
            "buffered data discarded"
        );
    }
    st.on_stream_frame_acked(0, 6, false, TimeDelta::ZERO, null(), &mut 0, false);
    assert!(!st.is_waiting_for_acks(), "transport lost acknowledgement");
    s.assert_no_error();
    f.clear();
}

#[test]
fn test_proxy_handle_eof_lifecycle() {
    for (name, payload, ack_first, peer_reset) in [
        ("empty", "", true, false),
        ("body", "response", true, false),
        ("before_ack", "response", false, false),
        ("peer_reset", "response", true, true),
        ("peer_reset_before_ack", "", false, true),
    ] {
        let s = active_test_session();
        let st = s.create_stream(0);
        st.attach_empty_handle();
        st.write_or_buffer_data(b"request", true).unwrap();
        let wire = s.connection.on_can_write(s.start()).unwrap();
        assert!(!wire.is_empty() && st.fin_sent.get(), "missing local FIN ({name})");
        let ack = || s.on_ack_frame(APP, 1, &ack_frame(1, &[(1, 2)]), s.start(), s.start()).unwrap();
        if ack_first {
            ack();
        }
        st.on_stream_frame(&stream_frame(0, 0, payload.as_bytes(), true)).unwrap();
        assert!(st.read_state().fin_received, "missing peer FIN ({name})");
        let end = payload.len() as u64;
        if end != 0 {
            assert_eq!(st.peek(0).unwrap(), payload.as_bytes(), "body ({name})");
            assert!(st.peek(end).unwrap().is_empty(), "unexpected early EOF ({name})");
            st.mark_consumed(end - 1);
            assert!(!st.read_state().sequencer_closed, "early EOF ({name})");
            st.mark_consumed(1);
        }
        for _ in 0..2 {
            assert_eq!(st.peek(end), Err(QuicError::Eof), "EOF ({name})");
        }
        assert!(
            !st.read_side_closed.get()
                && !st.is_zombie()
                && same_object(s.stream(st.id).as_ref(), Some(&st))
                && s.flow_controller.bytes_consumed.get() == end
                && st.flow_controller.bytes_consumed.get() == end,
            "drained proxy handle did not survive EOF ({name})"
        );
        assert!(
            s.num_outgoing_draining_streams.get() == 1 && s.should_keep_connection_alive(),
            "drained proxy handle lost keep-alive at EOF ({name})"
        );
        assert!(
            st.sequencer.borrow().buffered_frames.blocks.iter().all(Option::is_none),
            "retained consumed data ({name})"
        );
        assert!(!st.read_state().reset, "EOF generated RESET_STREAM ({name})");
        if peer_reset {
            let reset = QuicFrame { typ: F_RST_STREAM, id: st.id, offset: end, value: 0x10d, ..Default::default() };
            s.process_frame(APP, &reset, s.start()).unwrap();
            assert!(st.read_state().reset, "peer reset after EOF missed ({name})");
            st.reset(0x10c);
            if !ack_first {
                ack();
            }
            assert!(
                s.control_frames_len() == 0
                    && s.stream_map.borrow().is_empty()
                    && !s.should_keep_connection_alive(),
                "reset on detached stream ({name})"
            );
            continue;
        }
        st.reset(0x10c);
        st.reset(0x10c);
        if !ack_first {
            ack();
        }
        let frames = s.control_frame_manager.test_frames();
        assert!(!s.should_keep_connection_alive(), "detached proxy handle kept the session alive ({name})");
        assert!(
            s.stream_map.borrow().is_empty()
                && frames.len() == 2
                && frames[0].typ == F_STOP_SENDING
                && frames[1].typ == F_RST_STREAM
                && frames[1].offset == 7
                && frames[0].value == 0x10c
                && frames[1].value == 0x10c,
            "disconnect after EOF ({name}): {frames:?}"
        );
    }
}

#[test]
fn test_proxy_handle_requires_bidirectional_request() {
    let s = active_test_session();
    for id in [2, 3, 6, 7, 10, 11] {
        let st = s.create_stream(id);
        st.attach_empty_handle();
        assert!(!st.proxy_handle.get(), "unidirectional stream attached to proxy {id}");
    }
}

#[test]
fn test_proxy_eof_on_connection_closed() {
    let s = active_test_session();
    let st = s.create_stream(0);
    st.attach_empty_handle();
    st.on_stream_frame(&stream_frame(0, 0, &[], true)).unwrap();
    assert!(st.peek(0) == Err(QuicError::Eof) && !st.read_side_closed.get(), "lost handle at EOF");
    s.fail(new_connection_close_frame(Q_NO_ERROR, 0, "session closed", 0).into(), false);
    st.on_connection_closed();
    assert!(
        st.peek(0) == Err(QuicError::Eof) && st.read_side_closed.get(),
        "lost a previously delivered EOF"
    );
    assert_eq!(st.write_err().err(), *s.err.borrow(), "missing connection error on open write side");
    assert!(!st.read_state().reset, "closed connection became a stream reset");
}

#[test]
fn test_proxy_handle_reset_then_stop_sending() {
    let s = active_test_session();
    let st = s.create_stream(0);
    let state = Rc::new(Cell::new((0, false)));
    let (handle, calls) = (st.clone(), state.clone());
    let on_data_available: OnDataAvailable = Rc::new(move || {
        calls.set((calls.get().0 + 1, handle.write_side_closed() && handle.write_err().is_err()));
        Ok(())
    });
    st.attach_proxy_handle(on_data_available, Rc::new(|| {}));
    let frame = |typ| QuicFrame { typ, id: st.id, reset_code: R_STREAM_CANCELLED, value: 0x10c, ..Default::default() };
    s.on_rst_stream(&frame(F_RST_STREAM), s.start()).unwrap();
    assert!(
        state.get() == (1, false)
            && !st.write_side_closed.get()
            && st.read_side_closed.get()
            && !st.rst_sent.get()
            && !st.stop_sending_sent.get(),
        "RESET_STREAM must only close the read side {state:?}"
    );
    s.on_stop_sending_frame(&frame(F_STOP_SENDING)).unwrap();
    assert!(
        state.get() == (2, true)
            && st.write_side_closed.get()
            && st.rst_sent.get()
            && !st.stop_sending_sent.get(),
        "STOP_SENDING must complete the close callback {state:?}"
    );
}
