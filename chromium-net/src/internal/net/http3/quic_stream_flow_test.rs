// Rust translation of internal/net/http3/quic_stream_flow_test.go (naiveproxy-go e610e492).
//
// All but one of the tests need the peer of http3_interop_test.

use std::cell::RefCell;
use std::rc::Rc;

use tokio::time::timeout;

use super::http3_interop_test::*;
use super::quic_chromium_client_stream_test::{check_stream_state, TestSession};
use super::quic_session_pool_test::TestPool;
use super::*;
use crate::internal::net::base::{
    IOBuffer, ERR_IO_PENDING, ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED, ERR_QUIC_PROTOCOL_ERROR, OK,
};
use crate::internal::net::spdy::QUICClientStream;
use crate::internal::quiche::quic::core::{http as qh, qpack};
use crate::internal::testutil::{result_cell, settle};

fn data_frame_len(payload: usize) -> u64 {
    (payload + qh::serialize_data_frame_header(payload as u64).len()) as u64
}

#[tokio::test]
async fn test_http3_write_or_buffer_body() {
    with_peer("accept", |p| async move {
        let s = p.dial().await;
        for size in [65536, 65543] {
            let st = p.connect(&s, 0).await;
            let mut payload = vec![b'x'; size];
            let (result, callback) = result_cell();
            {
                let _flush = s.conn.scoped_stream_flusher();
                let rv = st.write_stream_data(IOBuffer::from_slice(&payload), false, callback);
                assert_eq!((rv, result.get()), (ERR_IO_PENDING, None));
                let buffered = st.raw.buffered_data_bytes();
                assert_eq!(buffered, data_frame_len(size), "want a complete DATA frame before OnCanWrite");
            }
            wait_for_stream(&st, |_| result.get().is_some()).await;
            assert_eq!(result.get(), Some(OK));
            assert_eq!(st.write(b"next").await, OK);
            assert_eq!(st.close_write(), OK);
            payload.extend(b"next");
            assert!(st.read_all().await.unwrap() == payload);
            st.close();
        }
    })
    .await;
}

#[tokio::test]
async fn test_http3_go_away_detaches_pending_write() {
    with_peer("accept", |p| async move {
        let s = p.dial().await;
        let st = p.connect(&s, 0).await;
        // Hold a real writer pending while delivering GOAWAY at its ID.
        // Handle::OnError completes the caller, leaving the transport queue
        // intact and sending neither RESET_STREAM nor QPACK cancellation.
        let _flush = s.conn.scoped_stream_flusher();
        let decoder_stream = s.h3.qpack_decoder_send_stream.borrow().clone().unwrap();
        let decoder_stream_bytes = || qpack::StreamSenderDelegate::num_bytes_buffered(&*decoder_stream);
        let last = decoder_stream_bytes();
        let payload = [b'A'; 128];
        let want = data_frame_len(payload.len());
        let goaway = async {
            wait_for_stream(&st, |_| st.raw.buffered_data_bytes() == want).await;
            assert!(s.h3.on_http3_go_away(st.id()), "invalid GOAWAY");
            s.finish_callbacks();
        };
        let (result, ()) = tokio::join!(timeout(2 * SECOND, st.write(&payload)), goaway);
        let result = result.expect("GOAWAY did not detach pending write");
        assert_eq!(result, ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED);
        check_stream_state(&st, false, false);
        st.close();
        assert_eq!(st.raw.buffered_data_bytes(), want, "transport DATA dropped at GOAWAY");
        assert_eq!(decoder_stream_bytes(), last, "unexpected QPACK cancellation");
    })
    .await;
}

/// The original ARM64 client acknowledges a dynamic trailer even
/// after GOAWAY detached the handle. Stream 0 drives the peer and
/// carries back its capture of our QPACK decoder stream (ID 6).
#[tokio::test]
async fn test_http3_go_away_keeps_decoder() {
    for order in ["BG", "GB"] {
        with_peer("accept", |p| async move {
            let s = p.dial().await;
            let monitor = round_trip(&s, p.request("goaway-monitor")).await.unwrap().body;
            let target = round_trip(&s, p.request("goaway-target")).await.unwrap().body;
            let command = |op: u8| {
                let monitor = &monitor;
                async move { assert_eq!(monitor.write(&[op]).await, OK) }
            };
            for op in order.bytes() {
                command(op).await;
                if op == b'B' {
                    wait_for_stream(&monitor, |_| target.h3().blocked_on_decoding_headers()).await;
                } else {
                    assert_eq!(target.read(1).await, Err(ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED), "GOAWAY read");
                    check_stream_state(&target, false, false);
                    target.close();
                }
            }
            command(b'U').await;
            // Decoder stream type, Section Acknowledgement.
            assert_eq!(monitor.read_full(2).await.unwrap(), [0x03, 0x84], "decoder stream");
            command(b'R').await;
            // Stream Cancellation on the subsequent RESET_STREAM.
            assert_eq!(monitor.read_full(1).await.unwrap(), [0x44], "decoder stream");
            assert!(
                target.read_eof.get() && !target.stream_closed.get() && target.h3().trailers_decompressed(),
                "detaching the handle closed the transport write side"
            );
            command(b'S').await;
            wait_for_stream(&monitor, |_| {
                target.stream_closed.get() && !s.active.borrow().contains_key(&target.id())
            })
            .await;
        })
        .await;
    }
}

#[test]
fn test_http3_control_stream_consumption() {
    let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
    let mut data = qh::serialize_settings_frame(&qh::SettingsFrame::new());
    data.extend(qh::serialize_origin_frame(&qh::OriginFrame { origins: vec![b"https://proxy.example".to_vec()] }));
    let valid = data.len() as u64;
    // ORIGIN pauses ProcessInput. It is followed by DATA, forbidden on
    // this stream, and an unread tail whose bytes must not be credited.
    data.extend([0, 3, b'a', b'b', b'c']);
    let input =
        Rc::new(TestControlInput { session: s.clone(), region: RefCell::new(data), credits: RefCell::default() });
    let stream = s.h3.process_read_unidirectional_pending_stream(qh::CONTROL_STREAM, input.clone()).unwrap();
    stream.on_data_available();
    assert_eq!(s.h3.err().unwrap().code, qh::HTTP_FRAME_UNEXPECTED_ON_CONTROL_STREAM);
    assert_eq!(*input.credits.borrow(), [valid, 2]);
}

struct TestControlInput {
    session: Rc<Session>,
    region: RefCell<Vec<u8>>,
    credits: RefCell<Vec<u64>>,
}

impl qpack::StreamSequencer for TestControlInput {
    fn get_readable_region(&self) -> Vec<u8> {
        self.region.borrow().clone()
    }
    fn mark_consumed(&self, n: u64) {
        self.region.borrow_mut().drain(..n as usize);
        let origins = self.session.received_origins.borrow().len();
        assert_eq!(origins, 1, "control stream credit returned before ORIGIN");
        self.credits.borrow_mut().push(n);
    }
}

#[tokio::test]
async fn test_http3_done_releases_decoder_views() {
    with_peer("accept", |p| async move {
        // Drive on_connection_closed explicitly: no pool observes the close.
        let pool = TestPool::new(&p.runner);
        let s = p.unpooled_session(&pool, false);
        s.conn.start_reading();
        s.crypto_connect_and_wait().await.unwrap();
        s.conn.activate().unwrap();

        let blocked = open_request(&s, p.request("blocked-reset"), || {}).await.unwrap();
        wait_for_stream(&blocked, qh::SpdyStream::blocked_on_decoding_headers).await;
        let unread = round_trip(&s, p.request("reset-unread-data")).await.unwrap().body;
        wait_for_stream(&unread, qh::SpdyStream::has_bytes_to_read).await;

        s.conn.close().await;
        assert!(!s.done.is_closed(), "HTTP/3 done with live body fragments and QPACK observer");
        s.on_connection_closed();
        timeout(2 * SECOND, s.done.wait()).await.expect("HTTP/3 cleanup blocked");

        assert_eq!(s.active.borrow().len(), 0);
        assert!(!blocked.h3().blocked_on_decoding_headers() && !unread.h3().has_bytes_to_read());
        assert_eq!(blocked.read_response(SECOND).await.err(), Some(ERR_QUIC_PROTOCOL_ERROR), "blocked read");
        assert_eq!(unread.read(10).await, Err(ERR_QUIC_PROTOCOL_ERROR), "stale body");
        pool.close().await;
    })
    .await;
}

#[tokio::test]
async fn test_http3_close_while_data_buffered() {
    with_peer("accept", |p| async move {
        let s = p.dial().await;
        let st = p.connect(&s, 0).await;
        {
            let _flush = s.conn.scoped_stream_flusher();
            let callback = Box::new(|_| panic!("callback after disconnect"));
            assert_eq!(st.write_stream_data(IOBuffer::new(65537), false, callback), ERR_IO_PENDING);
            st.close();
        }
        settle().await;
        assert_eq!(st.raw.buffered_data_bytes(), 0, "retained data after reset");
        echo(&p.connect(&s, 0).await, b"survives reset during DATA").await;
    })
    .await;
}
