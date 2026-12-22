// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/spdy_stream_test.go.

use std::cell::Cell;
use std::rc::Rc;

use super::spdy_flow_control_test::*;
use super::spdy_proxy_client_socket_io_test::*;
use super::spdy_session_test::*;
use super::spdy_write_queue_test::*;
use super::*;
use crate::internal::net::base::{
    AsyncStream, IOBuffer, ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_HTTP2_PROTOCOL_ERROR,
    ERR_HTTP2_SERVER_REFUSED_STREAM, ERR_IO_PENDING, ERR_TIMED_OUT, OK,
};
use crate::internal::net::spdy::{BufferedFramerVisitor, DEFAULT_PRIORITY};
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, SettingsParameter, FLAG_END_STREAM,
};
use crate::internal::quiche::http2::{HeadersIR, DATA_FRAME_MINIMUM_SIZE};
use crate::internal::testutil::headerblock::{self, headers};
use crate::internal::testutil::{on_sequence, result_cell};

pub(super) fn status_block(status: &str) -> HttpHeaderBlock {
    headerblock::new(&headers(&[(":status", status)]))
}

/// A stream in the active map whose HEADERS have been written, with the
/// session's initial send window.
fn open_active_stream(s: &Session) -> (Rc<Stream>, Rc<SpdyProxyClientSocket>) {
    new_active_stream(
        s,
        1,
        DEFAULT_PRIORITY,
        s.stream_initial_send_window_size.get(),
        i64::from(STREAM_MAX_RECV_WINDOW_SIZE),
        StreamState::Open,
    )
}

#[test]
fn test_stream_states() {
    // spdy_stream.h keeps the push reservation even when ENABLE_PUSH is 0.
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 0);
    for (n, state) in [
        StreamState::Idle,
        StreamState::Open,
        StreamState::HalfClosedLocal,
        StreamState::HalfClosedRemote,
        StreamState::ReservedRemote,
        StreamState::Closed,
    ]
    .into_iter()
    .enumerate()
    {
        let st = Stream::new(s.weak_self(), DEFAULT_PRIORITY, 0, 0);
        st.io_state.set(state);
        assert!(
            state as usize == n
                && st.is_closed() == (n == 5)
                && st.is_open() == (n == 1)
                && st.is_locally_closed() == (n == 2 || n == 5)
                && st.is_remote_closed() == (n == 3),
            "SpdyStream state {n} has value {} or wrong open/close flags",
            state as u8
        );
    }
    assert_eq!(SpdySendStatus::MoreDataToSend as i32, 0);
    assert_eq!(SpdySendStatus::NoMoreDataToSend as i32, 1);
}

#[test]
fn test_stream_delegate_lifetime() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 0);
    let (st, socket) = new_stream(&s, DEFAULT_PRIORITY, 100, 100);
    let delegate = st.delegate.borrow().as_ref().and_then(|d| d.upgrade());
    assert!(
        delegate.is_some_and(|d| Rc::ptr_eq(&d, &socket))
            && socket.spdy_stream().is_some_and(|s| Rc::ptr_eq(&s, &st)),
        "proxy delegate was not installed"
    );
    st.stream_id.set(1);
    st.on_close(ERR_ABORTED);
    assert!(
        st.delegate.borrow().is_none() && socket.spdy_stream().is_none() && st.stream_id.get() == 0,
        "OnClose left the delegate attached"
    );
    st.on_close(OK);
    assert_eq!(
        socket.err.get(),
        ERR_ABORTED,
        "a second close reached the detached delegate"
    );
}

#[test]
fn test_response_state_transitions() {
    let empty = HttpHeaderBlock::new;
    let chunked = |status| {
        headerblock::new(&headers(&[
            (":status", status),
            ("transfer-encoding", "chunked"),
        ]))
    };
    const FAILED: i32 = ERR_HTTP2_PROTOCOL_ERROR;
    for (name, blocks, want_status, want_state, want_error) in [
        (
            "missing status",
            vec![empty()],
            0,
            ResponseState::ReadyForHeaders,
            FAILED,
        ),
        (
            "invalid status",
            vec![status_block("200 status")],
            0,
            ResponseState::ReadyForHeaders,
            FAILED,
        ),
        (
            "overflow",
            vec![status_block("2147483648")],
            0,
            ResponseState::ReadyForHeaders,
            FAILED,
        ),
        (
            "early hints",
            vec![status_block("103")],
            0,
            ResponseState::ReadyForHeaders,
            FAILED,
        ),
        (
            "early hints with transfer encoding",
            vec![chunked("103")],
            0,
            ResponseState::ReadyForHeaders,
            FAILED,
        ),
        (
            "informational",
            vec![
                status_block("100"),
                status_block("102"),
                status_block("199"),
                status_block("200"),
            ],
            200,
            ResponseState::ReadyForDataOrTrailers,
            OK,
        ),
        (
            "switching protocols",
            vec![status_block("101")],
            101,
            ResponseState::ReadyForDataOrTrailers,
            OK,
        ),
        (
            "transfer encoding",
            vec![chunked("200")],
            0,
            ResponseState::ReadyForDataOrTrailers,
            FAILED,
        ),
        (
            "trailers",
            vec![status_block("200"), empty()],
            200,
            ResponseState::TrailersReceived,
            OK,
        ),
        (
            "headers after trailers",
            vec![status_block("200"), empty(), empty()],
            200,
            ResponseState::TrailersReceived,
            FAILED,
        ),
    ] {
        let s = write_test_session(ShortFrameSocket::new(Some(0)), 0);
        let (stream, socket) = open_active_stream(&s);
        for h in blocks {
            stream.on_headers_received(h);
        }
        assert_eq!(stream.response_state.get(), want_state, "{name}");
        assert_eq!(socket.err.get(), want_error, "{name}");
        assert_eq!(stream.is_closed(), want_error != OK, "{name}");
        let status = socket
            .response
            .borrow()
            .as_ref()
            .map(|response| response.find(b":status").unwrap().value().to_vec());
        let want = (want_status != 0).then(|| want_status.to_string().into_bytes());
        assert_eq!(status, want, "{name}");
        if want_error != OK {
            let rst = s
                .write_queue
                .dequeue()
                .expect("missing protocol error reset");
            assert_eq!(rst.frame_type, FrameType::RST_STREAM, "{name}");
            assert_eq!(
                produce(rst).get_remaining().to_vec(),
                rst_stream(1, ErrorCode::PROTOCOL_ERROR),
                "{name}"
            );
        }
    }
}

#[test]
fn test_response_during_request_headers_write() {
    for (in_flight, fin) in [(false, false), (true, false), (true, true)] {
        let s = write_test_session(ShortFrameSocket::new(Some(0)), 10);
        let (stream, socket) = new_stream(
            &s,
            DEFAULT_PRIORITY,
            10,
            i64::from(STREAM_MAX_RECV_WINDOW_SIZE),
        );
        stream.stream_id.set(1);
        if fin {
            stream
                .pending_send_status
                .set(SpdySendStatus::NoMoreDataToSend);
        }
        s.insert_activated_stream(&stream);
        if in_flight {
            s.in_flight_write_stream.replace(Some(stream.clone()));
            s.in_flight_write_frame_type.set(FrameType::HEADERS);
        }
        stream.on_headers_received(status_block("200"));
        if !in_flight {
            assert!(
                stream.is_closed() && socket.err.get() == ERR_HTTP2_PROTOCOL_ERROR,
                "response accepted before HEADERS"
            );
            continue;
        }
        stream.on_data_received(None);
        assert!(
            stream.io_state.get() == StreamState::HalfClosedRemote && !socket.headers_sent.get(),
            "early FIN: {:?}",
            stream.io_state.get()
        );
        stream.on_frame_write_complete(FrameType::HEADERS, 9);
        s.in_flight_write_stream.replace(None);
        assert!(socket.headers_sent.get());
        assert_eq!(socket.err.get(), OK, "request completion");
        if fin {
            assert!(
                stream.is_closed()
                    && s.write_queue.is_empty()
                    && s.active_streams.borrow().is_empty(),
                "preamble remained open"
            );
        } else {
            s.run_next_task();
            let w = s.write_queue.dequeue().expect("missing DATA FIN");
            assert_eq!(w.frame_type, FrameType::DATA);
            assert_eq!(produce(w).get_remaining().to_vec(), fin_frame(1, b""));
            assert!(s.write_queue.is_empty(), "expected exactly one DATA FIN");
        }
    }
}

#[tokio::test]
async fn test_data_after_trailers_restores_connection_window() {
    on_sequence(|runner| async move {
        let (s, mut server) = pipe_session(&runner, None).await;
        let stream = open_stream(&s, &mut server, 1).await;
        let mut f = wire_framer();
        server
            .send_frames(&[
                f.serialize_headers(&HeadersIR::new(1, status_block("200"))),
                f.serialize_headers(&HeadersIR::new(
                    1,
                    headerblock::new(&headers(&[("x", "a")])),
                )),
                data_frame(1, b"extra"),
            ])
            .await;
        server
            .check_padded_reset(1, ErrorCode::PROTOCOL_ERROR)
            .await;
        read_response(&stream, 200).await;
        assert_eq!(stream.read_all().await.unwrap(), b"");
        assert!(
            s.session_recv_window_size.get() == i64::from(SESSION_MAX_RECV_WINDOW_SIZE)
                && s.active_streams.borrow().is_empty(),
            "leaked connection credit or stream"
        );
    })
    .await;
}

#[test]
fn test_rst_after_remote_end_stream() {
    for (status, code, want_error) in [
        ("200", ErrorCode::NO_ERROR, OK),
        ("200", ErrorCode::CANCEL, ERR_HTTP2_PROTOCOL_ERROR),
        ("299", ErrorCode::STREAM_CLOSED, ERR_HTTP2_PROTOCOL_ERROR),
        ("300", ErrorCode::CANCEL, OK),
        ("407", ErrorCode::STREAM_CLOSED, OK),
        (
            "407",
            ErrorCode::REFUSED_STREAM,
            ERR_HTTP2_SERVER_REFUSED_STREAM,
        ),
    ] {
        let s = write_test_session(ShortFrameSocket::new(Some(0)), 0);
        let (stream, socket) = open_active_stream(&s);
        stream.on_headers_received(status_block(status));
        // The proxy owns the published block. A late RST_STREAM still
        // needs the status retained by SpdyStream.
        socket
            .response
            .borrow_mut()
            .as_mut()
            .expect("no response")
            .clear();
        stream.on_data_received(None);
        (&**s).on_rst_stream(1, code);
        s.run_posted_tasks();
        assert_eq!(
            socket.err.get(),
            want_error,
            "status={status} reset={code:?}"
        );
        assert!(
            stream.is_closed() && s.active_streams.borrow().is_empty() && s.write_queue.is_empty(),
            "status={status} reset={code:?}: state {:?}",
            stream.io_state.get()
        );
    }
}

#[tokio::test]
async fn test_end_stream_waits_for_pending_data() {
    on_sequence(|runner| async move {
        let mut framer = wire_framer();
        let alps = settings_frame(&[(SettingsParameter::INITIAL_WINDOW_SIZE, 1)]);
        let (s, mut server) = pipe_session(&runner, Some(alps)).await;
        let stream = open_stream(&s, &mut server, 1).await;
        server
            .send_frames(&[framer.serialize_headers(&HeadersIR::new(1, status_block("200")))])
            .await;
        read_response(&stream, 200).await;
        let written = start_write(&stream, b"abc");
        server.check_frame("00000100000000000161").await;
        server
            .send_frames(&[fin_frame(1, b""), window_update(1, 3)])
            .await;
        server.check_frame("0000020000000000016263").await;
        expect_write(written, 3).await;
        server.check_frame("000000000100000001").await;
        assert_eq!(stream.close_write().await, OK);
    })
    .await;
}

#[test]
fn test_close_before_posted_write_callback() {
    // OnDataSent posts RunWriteCallback, then OnClose consumes the
    // still-pending callback before the task runs. The Go socket reports the
    // last payload byte and a terminal error together. Here a completion has
    // one or the other, so the read side ends the session in between.
    let s = write_test_session(ShortFrameSocket::new(None), 100);
    let (_st, socket) = new_active_stream(
        &s,
        1,
        DEFAULT_PRIORITY,
        100,
        i64::from(STREAM_MAX_RECV_WINDOW_SIZE),
        StreamState::Open,
    );
    let (written, callback) = result_cell();
    let rv = socket.write_async(IOBuffer::from_slice(b"data"), callback);
    assert_eq!(rv, ERR_IO_PENDING);
    s.run_next_task();
    assert!(written.get().is_none() && s.manual().len() == 1);
    s.complete_socket_read(ERR_TIMED_OUT);
    assert_eq!(written.get(), Some(ERR_CONNECTION_CLOSED));
    assert_eq!(s.err(), ERR_TIMED_OUT, "lost underlying socket error");
    s.run_posted_tasks();
    assert_eq!(written.get(), Some(ERR_CONNECTION_CLOSED));
}

#[test]
fn test_write_callback_posts_end_stream_after_completion() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    let (st, socket) = new_active_stream(
        &s,
        1,
        DEFAULT_PRIORITY,
        100,
        i64::from(STREAM_MAX_RECV_WINDOW_SIZE),
        StreamState::HalfClosedRemote,
    );
    socket
        .end_stream_state
        .set(EndStreamState::EndStreamReceived);
    let called = Rc::new(Cell::new(0));
    let count = called.clone();
    let rv = socket.write_async(
        IOBuffer::from_slice(b"data"),
        Box::new(move |rv| {
            assert_eq!(rv, 4);
            count.set(count.get() + 1);
        }),
    );
    assert_eq!(rv, ERR_IO_PENDING);
    s.manual().tasks.borrow_mut().pop_front();
    let buffer = produce(s.write_queue.dequeue().expect("missing data write"));
    let size = buffer.get_remaining_size();
    buffer.consume(size);
    st.on_frame_write_complete(FrameType::DATA, size);
    // A task posted by OnDataReceived can reach MaybeSendEndStream
    // after the stream released its payload but before RunWriteCallback.
    socket.maybe_send_end_stream();
    assert!(
        s.manual().len() == 1
            && socket.write_callback.borrow().is_some()
            && s.write_queue.is_empty(),
        "write callback ran inside OnFrameWriteComplete"
    );
    s.run_posted_tasks();
    assert_eq!(called.get(), 1);
    assert!(
        s.manual().len() == 0 && socket.end_stream_state.get() == EndStreamState::EndStreamSent,
        "END_STREAM not posted by RunWriteCallback"
    );
    let w = s.write_queue.dequeue().expect("missing FIN");
    assert!(
        w.frame_type == FrameType::DATA && is_stream(&w, &st) && s.write_queue.is_empty(),
        "wrong pending FIN"
    );
    let buffer = produce(w);
    let frame = buffer.get_remaining().to_vec();
    assert!(
        frame.len() == DATA_FRAME_MINIMUM_SIZE
            && frame[4] == FLAG_END_STREAM
            && be32(&frame[5..]) == 1,
        "expected empty DATA with FIN on stream 1"
    );
    buffer.consume(frame.len());
    st.on_frame_write_complete(FrameType::DATA, DATA_FRAME_MINIMUM_SIZE);
    assert!(
        st.is_closed()
            && st.stream_id.get() == 0
            && TestStream::new(socket).id() == 0
            && s.manual().len() == 0,
        "closed stream retained its protocol ID or callback"
    );
}
