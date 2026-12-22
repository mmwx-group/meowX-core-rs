// Rust translation of internal/quiche/quic/core/http/quic_spdy_stream_test.go (naiveproxy-go e610e492).

use std::rc::Rc;

use super::super::qpack;
use super::quic_receive_control_stream_test::require_session_error;
use super::quic_spdy_session_test::{new_test_spdy_session, unhex, CapturedStream, HeaderObserver};
use super::*;
use crate::internal::quiche::common::HttpHeaderBlock;

#[test]
fn test_h3_request_stream_frame_errors() {
    for (wire, code, detail) in [
        ("", HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM, "Received FIN before finishing receiving HTTP headers."),
        ("010300", HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM, "Received FIN before finishing receiving HTTP headers."),
        ("000161", HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM, "Unexpected DATA frame received."),
        ("01030000d9010200000000", HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM, "Unexpected DATA frame received."),
        (
            "01030000d9010200000100",
            HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM,
            "HEADERS frame received after trailing HEADERS.",
        ),
        ("01030000d901030000d9", INVALID_HEADERS_STREAM_DATA, "Trailers are malformed"),
        (
            "0100",
            QPACK_DECOMPRESSION_FAILED,
            "Error decoding headers on stream 12: Incomplete header data prefix.",
        ),
        ("0103000080", QPACK_DECOMPRESSION_FAILED, "Error decoding headers on stream 12: Invalid relative index."),
        (
            "01030000d9010100",
            QPACK_DECOMPRESSION_FAILED,
            "Error decoding trailers on stream 12: Incomplete header data prefix.",
        ),
        ("0d0100", HTTP_FRAME_UNEXPECTED_ON_SPDY_STREAM, "Max Push Id frame received on data stream"),
        ("070100", HTTP_FRAME_UNEXPECTED_ON_SPDY_STREAM, "Goaway frame received on data stream"),
        ("0400", HTTP_FRAME_UNEXPECTED_ON_SPDY_STREAM, "Settings frame received on data stream"),
        ("800f0700020069", HTTP_FRAME_UNEXPECTED_ON_SPDY_STREAM, "Priority update frame received on data stream"),
        ("0c00", HTTP_FRAME_UNEXPECTED_ON_SPDY_STREAM, "ORIGIN frame received on data stream"),
        ("408900", HTTP_FRAME_UNEXPECTED_ON_SPDY_STREAM, "ACCEPT_CH frame received on data stream"),
    ] {
        for single_byte in [false, true] {
            let s = new_test_spdy_session(1 << 18);
            let o = HeaderObserver::new();
            o.new_stream(&s, 12);
            let input = unhex(wire);
            if single_byte {
                for b in input {
                    o.deliver(&[b]);
                }
            } else {
                o.deliver(&input);
            }
            o.on_fin();
            require_session_error(&s, code, detail);
        }
    }
}

#[test]
fn test_h3_request_stream_reset() {
    for (name, value, max_bytes, code) in [
        (":status", "200", 42, 0),
        (":status", "200", 41, HEADERS_TOO_LARGE),
        ("x", "1\n2", 512, BAD_APPLICATION_PAYLOAD),
        ("x", "1\r2", 512, BAD_APPLICATION_PAYLOAD),
        ("x", "1\x002", 512, BAD_APPLICATION_PAYLOAD),
        ("", "empty", 512, BAD_APPLICATION_PAYLOAD),
        ("x y", "spaces", 512, BAD_APPLICATION_PAYLOAD),
        ("connection", "close", 512, BAD_APPLICATION_PAYLOAD),
        ("keep-alive", "yes", 512, BAD_APPLICATION_PAYLOAD),
        ("proxy-connection", "yes", 512, BAD_APPLICATION_PAYLOAD),
        ("transfer-encoding", "chunked", 512, BAD_APPLICATION_PAYLOAD),
    ] {
        let s = new_test_spdy_session(max_bytes);
        let o = HeaderObserver::new();
        let st = o.new_stream(&s, 0);
        // A literal with an explicit name preserves a NUL in the field value.
        let mut h = vec![0, 0];
        if name.len() < 7 {
            h.push(0x20 + name.len() as u8);
        } else {
            h.extend([0x27, name.len() as u8 - 7]);
        }
        h.extend_from_slice(name.as_bytes());
        h.push(value.len() as u8);
        h.extend_from_slice(value.as_bytes());
        o.deliver(&[serialize_headers_frame_header(h.len() as u64), h].concat());
        assert!(
            s.err().is_none() && st.reset_code.get() == code && o.block.borrow().is_none() == (code != 0),
            "{name:?} {value:?} maximum {max_bytes} reset {:#x}, want {code:#x}, error {:?}",
            st.reset_code.get(),
            s.err()
        );
    }
}

#[test]
fn test_oversized_trailers_after_headers() {
    for fin in [false, true] {
        let s = new_test_spdy_session(42);
        let o = HeaderObserver::new();
        let stream = o.new_stream(&s, 4);
        o.deliver(&unhex("01030000d9")); // :status 200, exactly 42 bytes
        o.fin.set(fin);
        o.deliver(&unhex("01040000d9c2")); // oversized, illegal :status in trailers
        assert!(
            stream.reset_code.get() == HEADERS_TOO_LARGE && o.trailers.borrow().is_none(),
            "FIN {fin} reset {:#x}",
            stream.reset_code.get()
        );
        // OnStreamHeaderList tests IsDoneReading after the size reset.
        // Only the FIN case with no outstanding body skips trailer parsing.
        if !fin {
            require_session_error(&s, INVALID_HEADERS_STREAM_DATA, "Trailers are malformed");
        } else {
            assert_eq!(s.err(), None);
        }
    }
}

#[test]
fn test_oversized_trailers_reset_during_decode() {
    for unread_body in [false, true] {
        for fin in [false, true] {
            let s = new_test_spdy_session(42);
            let o = HeaderObserver::new();
            let st = o.new_stream(&s, 4);
            o.deliver(&unhex("01030000d9")); // :status 200, exactly 42 bytes
            if unread_body {
                o.deliver(&unhex("000161"));
            }
            o.available.set(0);
            o.fin.set(fin);
            // x: 0123456789 costs 43 bytes. Reset stops the decoder
            // before the next call to PeekRegion can return EOF.
            o.deliver(&unhex("010f000021780a30313233343536373839"));
            let context = format!("unread {unread_body} FIN {fin}");
            assert!(s.err().is_none() && st.reset_code.get() == HEADERS_TOO_LARGE, "{context}: {:?}", s.err());
            assert!(!st.has_bytes_to_read(), "{context}: local reset retained a borrowed body");
            // QuicSpdyStream checks the final offset after returning
            // from ProcessInput, including when it stopped on reset.
            let want_available = if fin && !unread_body { 1 } else { 0 };
            assert_eq!(o.available.get(), want_available, "{context}: body notifications");
        }
    }
}

#[test]
fn test_h3_request_stream_body_credits() {
    // Header and frame prefix bytes are consumed immediately up to the first
    // unread body byte. METADATA, unknown frames and trailing HEADERS can only
    // be acknowledged when the preceding body fragments have been consumed.
    let headers = unhex("01030000d9");
    let before = unhex("0003616263");
    let between = unhex("404d01642101650000");
    let after = unhex("00026667");
    let trailers = unhex("0106000021780179");
    let wire = [&headers[..], &before, &between, &after, &trailers].concat();
    for fragment in [wire.len(), 1, 9] {
        let s = new_test_spdy_session(1 << 18);
        let o = HeaderObserver::new();
        let st = o.new_stream(&s, 0);
        for input in wire.chunks(fragment) {
            let got = o.deliver(input);
            assert_eq!(got, input.len(), "{:?}", s.err());
        }
        o.on_fin();
        assert!(
            s.err().is_none()
                && st.reset_code.get() == 0
                && st.finished_reading_headers()
                && o.trailers.borrow().is_some()
                && st.has_bytes_to_read(),
            "response state {:?}",
            s.err()
        );
        let x = o.trailers.borrow().as_ref().and_then(|t| t.find(b"x").map(|v| v.value().to_vec()));
        assert_eq!(x.as_deref(), Some(&b"y"[..]), "trailers");
        let read = |want: &str, expected: usize| {
            let mut dst = vec![0; want.len()];
            let n = st.readv(&mut [&mut dst]);
            assert_eq!((n, &dst[..], o.consumed.get()), (want.len(), want.as_bytes(), expected as u64));
        };
        read("", headers.len() + 2);
        read("ab", headers.len() + 4);
        read("c", headers.len() + before.len() + between.len() + 2);
        assert!(
            !st.is_done_reading() && !o.read_state().sequencer_closed,
            "FIN completed the body before the final DATA was consumed"
        );
        read("fg", wire.len());
        assert!(!st.has_bytes_to_read(), "pending body");
        assert!(
            !st.is_done_reading() && !st.finished_reading_trailers(true),
            "returning flow control credit consumed trailers"
        );
        st.mark_trailers_consumed();
        assert!(
            !st.finished_reading_trailers(false) && st.is_done_reading(),
            "expected EOF only after FIN, body and trailer consumption"
        );
    }
}

#[test]
fn test_h3_cancel_blocked_headers() {
    for fin in [false, true] {
        let s = new_test_spdy_session(1 << 18);
        let decoder = s.decoder().unwrap();
        let o = HeaderObserver::new();
        let instructions = Rc::new(CapturedStream::default());
        decoder.set_stream_sender_delegate(Rc::new(qpack::SendStream::new(instructions.clone(), QPACK_DECODER_STREAM)));
        let st = o.new_stream(&s, 8);
        qpack::StreamReceiver::decode(&**decoder.encoder_stream_receiver(), &unhex("3fe11f"));
        let prefix = unhex("01040280d910");
        let combined = [&prefix[..], &unhex("000161")].concat();
        let n = o.deliver(&combined);
        assert!(n == prefix.len() && st.blocked_on_decoding_headers(), "not blocked after {n} bytes {:?}", s.err());
        if fin {
            o.on_fin();
        }
        st.reset_with_error(STREAM_CANCELLED);
        let has_accumulator = || st.qpack_decoded_headers_accumulator.borrow().is_some();
        assert_eq!(has_accumulator(), fin, "observer lifetime did not follow ResetWithError");
        st.on_close();
        assert!(
            !has_accumulator() && !st.blocked_on_decoding_headers(),
            "OnClose retained a blocked header observer"
        );
        decoder.flush_decoder_stream();
        let want = if fin { Vec::new() } else { unhex("0348") };
        assert_eq!(*instructions.data.borrow(), want, "FIN {fin}");
        qpack::StreamReceiver::decode(
            &**decoder.encoder_stream_receiver(),
            &unhex("6eac72486aa6593eab2ad616ba3d7f0131"),
        );
        assert!(
            o.deliver(&combined) == 0
                && o.block.borrow().is_none()
                && o.unblocked.get() == 0
                && s.err().is_none(),
            "cancelled stream received headers {:?}",
            s.err()
        );
        decoder.close();
    }
}

#[test]
fn test_h3_peer_reset_then_local_reset() {
    for fin in [false, true] {
        let s = new_test_spdy_session(1 << 18);
        let decoder = s.decoder().unwrap();
        let o = HeaderObserver::new();
        let instructions = Rc::new(CapturedStream::default());
        decoder.set_stream_sender_delegate(Rc::new(qpack::SendStream::new(instructions.clone(), QPACK_DECODER_STREAM)));
        let st = o.new_stream(&s, 8);
        qpack::StreamReceiver::decode(&**decoder.encoder_stream_receiver(), &unhex("3fe11f"));
        o.deliver(&unhex("01040280d910"));
        assert!(st.blocked_on_decoding_headers(), "expected a blocked header section");
        if fin {
            o.on_fin();
        }
        st.on_stream_reset();
        assert_eq!(
            st.qpack_decoded_headers_accumulator.borrow().is_some(),
            fin,
            "observer lifetime did not follow OnStreamReset"
        );
        // A local Disconnect can reset the other half independently.
        // Both paths check fin_received before emitting cancellation.
        st.reset_with_error(STREAM_CANCELLED);
        st.on_close();
        decoder.flush_decoder_stream();
        let want = if fin { Vec::new() } else { unhex("034848") };
        assert_eq!(*instructions.data.borrow(), want, "FIN {fin}");
        decoder.close();
    }
}

#[test]
fn test_h3_response_status() {
    for (text, code) in [
        ("", None),
        ("100", Some(100)),
        ("103", Some(103)),
        ("200", Some(200)),
        ("599", Some(599)),
        ("600", None),
        ("020", None),
        ("500 OK", None),
        ("20a", None),
        ("2a0", None),
    ] {
        let mut b = HttpHeaderBlock::new();
        b.insert(b":status", text.as_bytes());
        assert_eq!(parse_header_status_code(&b), code, "status {text:?}");
    }
}

#[test]
fn test_h3_resume_blocked_headers_reads_buffered_data() {
    let s = new_test_spdy_session(1 << 18);
    let decoder = s.decoder().unwrap();
    let o = HeaderObserver::new();
    let st = o.new_stream(&s, 8);
    qpack::StreamReceiver::decode(&**decoder.encoder_stream_receiver(), &unhex("3fe11f"));
    let prefix = unhex("01040280d910");
    let combined = [&prefix[..], &unhex("0003616263")].concat();
    let n = o.deliver(&combined);
    assert!(
        n == prefix.len() && st.blocked_on_decoding_headers() && o.available.get() == 0,
        "before unblock consumed {n} notifications {}",
        o.available.get()
    );
    qpack::StreamReceiver::decode(&**decoder.encoder_stream_receiver(), &unhex("6eac72486aa6593eab2ad616ba3d7f0131"));
    let total = combined.len() as u64;
    assert!(
        s.err().is_none()
            && !st.blocked_on_decoding_headers()
            && o.unblocked.get() == 1
            && o.available.get() == 1
            && st.sequencer_offset() == total
            && o.consumed.get() == total - 3,
        "unblock state {:?}",
        s.err()
    );
    let mut data = [0u8; 3];
    let n = st.readv(&mut [&mut data]);
    assert!(n == 3 && &data == b"abc" && o.consumed.get() == total, "body {data:?}, consumed {}", o.consumed.get());
    o.on_fin();
    o.on_fin();
    assert_eq!(o.available.get(), 2, "FIN must deliver one additional notification");
}

#[test]
fn test_h3_missing_header_accumulator() {
    for end in [false, true] {
        let s = new_test_spdy_session(1 << 18);
        let o = HeaderObserver::new();
        let st = o.new_stream(&s, 4);
        let ok = if end { st.on_headers_frame_end() } else { st.on_headers_frame_payload(&[0]) };
        assert!(!ok, "accepted a header without its accumulator");
        require_session_error(
            &s,
            INTERNAL_ERROR,
            "Error decoding headers on stream 4: qpack_decoded_headers_accumulator_ is nullptr",
        );
    }
}
