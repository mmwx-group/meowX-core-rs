// Rust translation of internal/quiche/quic/core/quic_chromium_client_stream_stop_test.go (naiveproxy-go e610e492).

use std::cell::RefCell;

use super::quic_connection_test::*;
use super::quic_packet_flusher_test::*;
use super::quic_session_test::*;
use super::*;

#[test]
fn test_proxy_stop_sending_after_drain() {
    let s = active_test_session();
    let st = s.create_stream(0);
    st.attach_empty_handle();
    st.on_stop_sending(reset_error_from_ietf(0x10c)).unwrap();
    // QuicChromiumClientStream::WriteStreamData returns !HasBufferedData.
    // Neither the DATA header nor its body can enter the closed write side.
    let data = vec![0; (64 << 10) + 1];
    let n = st.write_or_buffer_body(&[0, 0x80, 1, 0, 1], &data, false).unwrap();
    assert!(n == data.len() && !st.has_buffered_data(), "missing immediate completion {n}");
    st.write_or_buffer_data(&data[1..], false).expect("continued DATA");
    st.close_write().unwrap();
    assert!(
        st.rst_sent.get()
            && st.write_side_closed.get()
            && !st.read_side_closed.get()
            && !st.fin_buffered.get()
            && st.send_buffer.borrow().stream_offset == 0,
        "STOP_SENDING changed read state or accepted more stream bytes"
    );
    st.on_stream_frame(&stream_frame(0, 0, b"response", false)).unwrap();
    assert_eq!(st.peek(0).unwrap(), b"response", "lost response");
}

#[test]
fn test_proxy_write_during_stop_sending() {
    let (s, _, st) = decoder_write_session();
    st.attach_empty_handle();
    st.write_or_buffer_data(b"sent", false).unwrap();
    decoder_packet(&s, false);

    // Reenter the stream during QPACK bundling, before RESET_STREAM is serialized.
    let late = st.clone();
    let write = move || {
        assert_eq!(late.write_or_buffer_body(&[0, 4], b"late", false).unwrap(), 4);
    };
    s.set_application(BundleApplication { write: RefCell::new(Some(Box::new(write))), reset: None });
    let stop = QuicFrame { typ: F_STOP_SENDING, id: st.id, value: 0x10c, ..Default::default() };
    s.receive_test_frames(1, &[stop]).unwrap();
    let writer = s.writer().unwrap();
    assert_eq!(writer.pending_len(), 1, "missing response to STOP_SENDING");
    let (_, frames) = s.read_application_frames(&writer.take_pending());
    let reset = frames.last().unwrap();
    let written = st.send_buffer.borrow().stream_bytes_written;
    assert!(
        reset.typ == F_RST_STREAM && reset.id == st.id && reset.offset == 4 && written == reset.offset,
        "sent {written} bytes, reset {reset:?}"
    );
    assert!(
        !st.has_buffered_data() && !st.read_side_closed.get(),
        "late proxy write must complete without queuing data or closing the response"
    );
}

#[test]
fn test_proxy_stop_sending_during_write() {
    for end in ["reset", "detach", "cancel"] {
        let s = active_test_session();
        let st = s.create_stream(0);
        st.attach_writer(|| panic!("cancelled write completed successfully"));
        let body = vec![0; (64 << 10) + 1];
        let n = st.write_or_buffer_body(&[0, 0x80, 1, 0, 1], &body, false).unwrap();
        assert_eq!(n, body.len(), "expected the complete DATA frame");
        st.on_stop_sending(reset_error_from_ietf(0x100)).unwrap();
        assert!(
            !st.read_side_closed.get() && st.has_buffered_data(),
            "STOP_SENDING discarded pending data or closed the read side"
        );
        let mut want = st.write_err();
        match end {
            "reset" => {
                let reset = QuicFrame {
                    typ: F_RST_STREAM,
                    id: st.id,
                    value: 0x10c,
                    reset_code: R_STREAM_CANCELLED,
                    ..Default::default()
                };
                st.on_stream_reset(&reset).unwrap();
            }
            "detach" => {
                want = Err(QuicError::new("GOAWAY"));
                st.detach_handle(QuicError::new("GOAWAY"));
            }
            _ => st.cancel_read(0x10c),
        }
        assert!(want.is_err() && st.write_err() == want, "lost terminal handle error {want:?} ({end})");
    }
}

#[test]
fn test_non_proxy_stop_sending() {
    let s = active_test_session();
    let st = s.create_stream(0);
    st.on_stop_sending(reset_error_from_ietf(0x10c)).unwrap();
    let want = st.write_err();
    assert!(want.is_err());
    assert_eq!(st.write_or_buffer_data(&[1], false), want);
    assert_eq!(st.close_write(), want, "raw stream lost STOP_SENDING");
}
