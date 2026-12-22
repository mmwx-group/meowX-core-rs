// Rust translation of internal/quiche/quic/core/quic_spdy_stream_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::quic_connection_test::*;
use super::quic_packet_flusher_test::*;
use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;

#[test]
fn test_http3_local_static_stream_sequencers() {
    let s = active_test_session();
    s.ietf_stream_id_manager.borrow().unidirectional.outgoing_max_streams.set(3);
    for (i, typ) in [0, 2, 3].into_iter().enumerate() {
        let st = s.open_static_stream(typ).expect("static stream");
        assert!(
            st.id == 2 + i as u32 * 4
                && st.is_static.get()
                && st.static_type.get() == typ
                && st.read_side_closed.get()
                && !st.write_side_closed.get()
                && !st.sequencer.borrow().level_triggered,
            "unexpected send-only stream for type {typ}"
        );
        let err = close_of(st.on_stream_frame(&stream_frame(st.id, 0, b"x", false)));
        assert!(
            err.internal == Q_DATA_RECEIVED_ON_WRITE_UNIDIRECTIONAL_STREAM
                && st.sequencer.borrow().num_bytes_buffered() == 0,
            "delivery to send-only stream {} returned {err:?}",
            st.id
        );
    }
}

#[test]
fn test_http3_stream_sequencer_notifications() {
    // Leave each byte unread. Only level-triggered streams wake up when
    // subsequent frames extend an already readable region.
    for (name, id, prefix, level) in [
        ("request", 0, &[][..], true),
        ("incoming reliable", 3, &[], true),
        ("receive control", 3, &[0], true),
        ("receive QPACK encoder", 3, &[2], false),
        ("receive QPACK decoder", 3, &[3], false),
    ] {
        let s = active_test_session();
        let visitor = PendingStreamVisitor::default();
        let calls = visitor.calls.clone();
        let mut stream = None;
        let mut application = None;
        if !prefix.is_empty() {
            application = Some(s.set_application(visitor));
        } else {
            let st = if id == 0 {
                s.ietf_stream_id_manager.borrow().bidirectional.outgoing_max_streams.set(1);
                s.create_outgoing_reliable_stream_impl()
            } else {
                s.create_reliable_stream_impl(id)
            };
            let calls = calls.clone();
            *st.on_data_available.borrow_mut() = Some(Rc::new(move || {
                calls.set(calls.get() + 1);
                Ok(())
            }));
            stream = Some(st);
        }
        let start = prefix.len() as u64;
        let send = |pn, off, data: &[u8], want: i32| {
            s.receive_test_frames(pn, &[stream_frame(id, off, data, false)]).unwrap();
            assert_eq!(calls.get(), want, "packet {pn} ({name})");
        };
        send(1, 0, &[prefix, b"a"].concat(), 1);
        if let Some(v) = application {
            stream = v.0.stream.borrow().clone();
        }
        let st = stream.unwrap();
        assert!(
            st.id == id
                && st.sequencer.borrow().level_triggered == level
                && st.is_static.get() == (start > 0)
                && !st.read_side_closed.get()
                && st.write_side_closed.get() == (id == 3),
            "unexpected receive stream state ({name})"
        );
        send(2, start, b"a", 1);
        send(3, start + 2, b"c", 1);
        let want = 1 + level as i32;
        send(4, start + 1, b"b", want);
        assert_eq!(*st.get_readable_region(), *b"abc", "{name}");
        st.mark_consumed(3);
        send(5, start + 3, b"d", want + 1);
    }
}

#[derive(Default)]
pub(super) struct RecordingStreamAckListener {
    acked: RefCell<Vec<i32>>,
    retransmitted: RefCell<Vec<i32>>,
    delay: Cell<TimeDelta>,
}

impl StreamAckListener for RecordingStreamAckListener {
    fn on_packet_acked(&self, n: i32, delay: TimeDelta) {
        self.acked.borrow_mut().push(n);
        self.delay.set(delay);
    }

    fn on_packet_retransmitted(&self, n: i32) {
        self.retransmitted.borrow_mut().push(n);
    }
}

#[test]
fn test_spdy_ack_excludes_frame_headers() {
    let s = active_test_session();
    let st = s.create_stream(0);
    let r = Rc::new(RecordingStreamAckListener::default());
    *st.ack_listener.borrow_mut() = Some(r.clone());
    st.write_headers_frame(&[1, 3], b"abc", false).unwrap();
    assert_eq!(st.write_or_buffer_body(&[0, 4], b"body", true).unwrap(), 4);
    let headers: Vec<_> = st.unacked_frame_headers_offsets.borrow().iter().map(|i| (i.lo, i.hi)).collect();
    assert_eq!(headers, [(0, 2), (5, 7)], "HTTP/3 frame header offsets");
    for i in 0..2 {
        let f = s.connection.scoped_packet_flusher(s.start());
        s.on_can_write(&f);
        assert!(!f.flush().unwrap().is_empty(), "flush {i}");
    }
    assert!(st.fin_sent.get() && st.send_buffer.borrow().stream_bytes_written == 11, "buffered data not sent");
    let ack = |offset, length, fin| {
        let frame = FrameRecord { typ: F_STREAM, id: st.id, offset, length, fin, ..Default::default() };
        s.on_frame_acked(APP, frame, ms(5), s.start(), false)
    };
    assert!(ack(1, 5, false) && !ack(1, 5, false), "partial and duplicate ACK");
    assert!(*r.acked.borrow() == [3] && r.delay.get() == ms(5), "partial and duplicate ACK");
    st.on_stream_frame_retransmitted(6, 5, true);
    assert_eq!(*r.retransmitted.borrow(), [4], "remaining frame header was counted");
    assert!(
        ack(0, 11, true)
            && *r.acked.borrow() == [3, 4]
            && st.unacked_frame_headers_offsets.borrow().is_empty()
            && !st.is_waiting_for_acks()
            && s.stats.application_data_acked.get() == 11,
        "overlapping final ACK"
    );
}

#[test]
fn test_spdy_write_header_threshold() {
    let s = active_test_session();
    let st = s.create_stream(0);
    st.write_or_buffer_data(&vec![0; BUFFERED_DATA_THRESHOLD - 2], false).unwrap();
    let headers = || st.unacked_frame_headers_offsets.borrow().len();
    assert!(
        !st.write_data_frame_header(&[0, 1], false).unwrap() && headers() == 0,
        "threshold equality must not consume an unforced header"
    );
    assert!(st.write_data_frame_header(&[0, 1], true).unwrap() && headers() == 1, "forced header");
    let n = s.flusher.direct.borrow().len();
    let rejected = st.write_mem_slices(vec![b"x".to_vec()], true, false).unwrap();
    assert!(rejected == (0, false) && s.flusher.direct.borrow().len() == n, "rejected slice queued a write");
    let empty = st.write_mem_slices(Vec::new(), true, false).unwrap();
    assert!(empty == (0, true) && st.fin_buffered.get(), "empty FIN");
}

#[test]
fn test_detached_proxy_decoder() {
    let s = active_test_session();
    let st = s.create_stream(0);
    let called = Rc::new(Cell::new(false));
    let (flag, handle) = (called.clone(), st.clone());
    let on_data_available: OnDataAvailable = Rc::new(move || {
        flag.set(true);
        let data = handle.peek(0).unwrap();
        assert!(data == b"late" && !handle.read_state().sequencer_closed, "pending stream data");
        handle.mark_consumed(data.len() as u64);
        assert!(handle.read_state().sequencer_closed, "final offset not observed synchronously");
        Ok(())
    });
    st.attach_proxy_handle(on_data_available, Rc::new(|| {}));
    let retry = QuicError::new("GOAWAY");
    st.detach_handle(retry.clone());
    assert_eq!(st.write_or_buffer_data(b"x", false), Err(retry));
    st.reset(0x10c);
    assert!(
        !st.write_side_closed() && s.control_frame_manager.test_frames().is_empty(),
        "detached handle reset a live decoder"
    );
    st.on_stream_frame(&stream_frame(st.id, 0, b"late", true)).unwrap();
    assert!(called.get(), "late STREAM did not reach decoder");
    st.reset_with_error(0x10d);
    let frames = s.control_frame_manager.test_frames();
    assert!(
        st.write_side_closed()
            && frames.len() == 2
            && frames[0].typ == F_STOP_SENDING
            && frames[1].typ == F_RST_STREAM
            && frames[0].value == 0x10d
            && frames[1].value == 0x10d,
        "decoder reset lost after detachment {frames:?}"
    );
}

/// The QPACK decoder stream.
fn qpack_stream(s: &Rc<Session>) -> Rc<Stream> {
    let qpack = Stream::new(6, s, true);
    qpack.static_type.set(3);
    s.activate_stream(&qpack);
    qpack
}

fn without_acks(mut frames: Vec<QuicFrame<'static>>) -> Vec<QuicFrame<'static>> {
    frames.retain(|f| f.typ != F_ACK);
    frames
}

#[test]
fn test_spdy_reset_bundles_control_before_close() {
    for state in ["ready", "completed", "inflight"] {
        let s = active_test_session();
        let writer = if state == "ready" { held_writer() } else { busy_writer() };
        s.set_writer(&writer);
        let st = s.create_stream(4);
        let qpack = qpack_stream(&s);
        if state == "inflight" {
            st.write_or_buffer_body(&[0, 1], b"x", false).unwrap();
        }
        let bundled = Rc::new(Cell::new(0));
        let write = {
            let (bundled, writer) = (bundled.clone(), writer.clone());
            move || {
                bundled.set(bundled.get() + 1);
                if state == "completed" {
                    writer.completed.set(Some(DatagramWrite { n: 7, ..Default::default() }));
                }
                let _flush = qpack.scoped_packet_flusher();
                qpack.write_or_buffer_data(&[3], false).unwrap();
                qpack.write_or_buffer_data(&[0x44], false).unwrap();
            }
        };
        s.set_application(BundleApplication { write: RefCell::new(Some(Box::new(write))), reset: None });
        let handle = st.clone();
        let on_data_available: OnDataAvailable = Rc::new(move || {
            handle.reset_with_error(0x107);
            handle.reset_with_error(0x10e);
            Err(new_connection_close_frame(Q_INVALID_HEADERS_STREAM_DATA, 0, "Trailers are malformed", 0).into())
        });
        st.attach_proxy_handle(on_data_available, Rc::new(|| {}));
        let packet = s.peer_packet(1, &[stream_frame(4, 0, b"trailers", false)]);
        let ok = s.on_chromium_packet(&packet, s.start());
        let e = Rc::new(s.connection_error());
        assert!(
            !ok && e.internal == Q_INVALID_HEADERS_STREAM_DATA
                && bundled.get() == 1
                && writer.is_write_blocked() == (state == "inflight")
                && writer.pending_len() == 0,
            "packet callback ({state}) {bundled:?} {e:?}"
        );
        let wire = s.send_connection_close_packet(&e, s.start());
        assert_eq!(writer.packet.get(), state == "inflight", "overwrote outstanding datagram ({state})");
        assert_eq!(wire.len(), 1, "expected a single closing datagram ({state})");
        let frames = without_acks(s.read_application_frames(&wire[0]).1);
        assert!(
            frames.len() == 4
                && frames[0].typ == F_STREAM
                && frames[0].id == 6
                && *frames[0].data == *b"\x03\x44"
                && frames[1].typ == F_STOP_SENDING
                && frames[1].value == 0x107
                && frames[2].typ == F_RST_STREAM
                && frames[2].value == 0x107
                && frames[3].typ == F_CONNECTION_CLOSE
                && frames[3].close.as_ref().unwrap().internal == Q_INVALID_HEADERS_STREAM_DATA,
            "missing or reordered reset frames ({state}) {frames:?}"
        );
    }
}

#[test]
fn test_spdy_reset_while_writer_blocked() {
    let s = active_test_session();
    let writer = busy_writer();
    s.set_writer(&writer);
    let st = s.create_stream(4);
    let qpack = qpack_stream(&s);
    let q = qpack.clone();
    let write = move || {
        let _flush = q.scoped_packet_flusher();
        q.write_or_buffer_data(&[3], false).unwrap();
        q.write_or_buffer_data(&[0x44], false).unwrap();
    };
    s.set_application(BundleApplication { write: RefCell::new(Some(Box::new(write))), reset: None });
    let handle = st.clone();
    let on_data_available: OnDataAvailable = Rc::new(move || {
        handle.reset_with_error(0x107);
        qpack.write_or_buffer_data(&[0x44], false)
    });
    st.attach_proxy_handle(on_data_available, Rc::new(|| {}));
    let packet = s.peer_packet(1, &[stream_frame(4, 0, b"headers", false)]);
    assert!(
        s.on_chromium_packet(&packet, s.start())
            && writer.packet.get()
            && s.flusher.before_control.get() == 2
            && writer.pending_len() == 0,
        "overwrote busy writer or dropped nested write {}",
        s.flusher.before_control.get()
    );
    writer.complete_write();
    for i in 0..2 {
        let wire = s.connection.on_can_write(s.start()).unwrap();
        assert!(!wire.is_empty(), "datagram {i}");
        let frames = without_acks(s.read_application_frames(&wire).1);
        if i == 0 {
            assert!(
                frames.len() == 3
                    && frames[0].typ == F_STREAM
                    && *frames[0].data == *b"\x03\x44"
                    && frames[1].typ == F_STOP_SENDING
                    && frames[2].typ == F_RST_STREAM,
                "unexpected first cancellation {frames:?}"
            );
        } else {
            assert!(
                frames.len() == 1
                    && frames[0].typ == F_STREAM
                    && frames[0].offset == 2
                    && *frames[0].data == *b"\x44",
                "unexpected second cancellation {frames:?}"
            );
        }
    }
}

/// Only a write drained before the terminal event may complete successfully.
#[test]
fn test_proxy_write_completion_order() {
    for close_by in ["stop", "goaway", "connection"] {
        for order in ["write-first", "close-first", "partial", "continuation"] {
            let name = format!("{close_by}/{order}");
            let s = active_test_session();
            let st = s.create_stream(0);
            let calls = Rc::new(Cell::new(0));
            let (count, handle) = (calls.clone(), st.clone());
            st.attach_writer(move || {
                count.set(count.get() + 1);
                assert_eq!(handle.handle_buffered_data_bytes(), 0, "callback before drain");
            });
            let (mut header, mut body) = (vec![0, 8], b"stop now".to_vec());
            match order {
                "partial" => (header, body) = (vec![0, 0x50, 0], vec![0; 4096]),
                "continuation" => header[1] += 4,
                _ => {}
            }
            assert_eq!(st.write_or_buffer_body(&header, &body, false).unwrap(), body.len(), "{name}");
            let flush = || {
                assert!(!s.connection.on_can_write(s.start()).unwrap().is_empty(), "missing write ({name})");
            };
            if order != "close-first" {
                flush();
                assert_eq!(st.has_buffered_data(), order == "partial", "unexpected buffered data ({name})");
            }
            if order == "continuation" {
                st.write_or_buffer_data(b"more", false).unwrap();
            }
            match close_by {
                "stop" => {
                    st.cancel_read(0x10c);
                    st.on_stop_sending(reset_error_from_ietf(0x10c)).unwrap();
                    s.clean_up_closed_streams();
                }
                "goaway" => {
                    st.detach_handle(QuicError::new("retry request"));
                    // GOAWAY leaves the stream on the transport. A later drain
                    // must not run the callback of an already detached handle.
                    if order == "close-first" {
                        flush();
                    }
                }
                _ => {
                    s.fail(new_connection_close_frame(Q_INTERNAL_ERROR, 0, "closed", 0).into(), false);
                    Session::on_connection_closed(&s);
                }
            }
            let want = matches!(order, "write-first" | "continuation") as i32;
            assert_eq!(calls.get(), want, "callbacks ({name})");
            assert!(st.write_err().is_err(), "missing terminal error ({name})");
        }
    }
}

/// Resetting the stream from Handle::OnCanWrite flushes the packet that
/// contains its STREAM frame. The next stream needs a fresh packet.
#[test]
fn test_reset_from_on_can_write_with_another_stream() {
    for blocked in [false, true] {
        let s = active_test_session();
        let (first, next) = (s.create_stream(0), s.create_stream(4));
        let completed = Rc::new(RefCell::new(Vec::new()));
        let (ids, st) = (completed.clone(), first.clone());
        first.attach_writer(move || {
            ids.borrow_mut().push(st.id());
            st.reset_with_error(0x10c);
        });
        let (ids, st) = (completed.clone(), next.clone());
        next.attach_writer(move || ids.borrow_mut().push(st.id()));
        for st in [&first, &next] {
            st.write_or_buffer_data(b"body", false).unwrap();
        }
        if blocked {
            s.pause_stream_writes();
        }
        let mut delivered = Vec::new();
        for i in 0..4 {
            if completed.borrow().len() >= 2 {
                break;
            }
            // The blocked list schedules the next write on the send alarm.
            s.fire_alarms(s.start(), None).unwrap();
            let wire = s.connection.on_can_write(s.start()).unwrap();
            assert!(!wire.is_empty(), "blocked={blocked}: datagram {i}");
            for frame in s.read_application_frames(&wire).1 {
                if frame.typ == F_STREAM {
                    assert_eq!(*frame.data, *b"body", "stream {}", frame.id);
                    delivered.push(frame.id);
                }
            }
        }
        assert!(
            *completed.borrow() == [0, 4] && first.rst_sent.get() && delivered == [0, 4],
            "blocked={blocked}: callbacks {completed:?}, sent {delivered:?}, reset {:?}",
            first.rst_sent
        );
    }
}

#[test]
fn test_proxy_write_from_on_can_write() {
    for blocked in [false, true] {
        let s = active_test_session();
        let st = s.create_stream(0);
        let calls = Rc::new(Cell::new(0));
        let (count, handle) = (calls.clone(), st.clone());
        st.attach_writer(move || {
            count.set(count.get() + 1);
            match count.get() {
                1 => assert_eq!(handle.write_or_buffer_body(&[0, 1], b"b", false).unwrap(), 1),
                2 => handle.reset_with_error(0x10c),
                _ => {}
            }
        });
        st.write_or_buffer_body(&[0, 1], b"a", false).unwrap();
        if blocked {
            s.pause_stream_writes();
        }
        for _ in 0..3 {
            if calls.get() >= 2 {
                break;
            }
            s.connection.on_can_write(s.start()).unwrap();
        }
        let written = st.send_buffer.borrow().stream_bytes_written;
        assert!(
            calls.get() == 2 && st.rst_sent.get() && written == 6,
            "blocked={blocked}: {calls:?} callbacks, {written} bytes"
        );
    }
}
