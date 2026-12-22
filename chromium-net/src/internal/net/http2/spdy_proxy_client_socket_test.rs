// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/spdy_proxy_client_socket_test.go.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::spdy_flow_control_test::*;
use super::spdy_fragmentation_test::start_pending_read;
use super::spdy_proxy_client_socket_io_test::*;
use super::spdy_session_test::*;
use super::spdy_stream_test::status_block;
use super::spdy_write_queue_test::*;
use super::*;
use crate::internal::net::base::{
    AsyncStream, IOBuffer, StreamSocket, ERR_CONNECTION_CLOSED, ERR_HTTP2_PROTOCOL_ERROR,
    ERR_HTTP2_SERVER_REFUSED_STREAM, ERR_IO_PENDING, ERR_SOCKET_NOT_CONNECTED, ERR_TIMED_OUT,
    ERR_TUNNEL_CONNECTION_FAILED, OK,
};
use crate::internal::net::spdy::{
    Buffer, BufferedFramerVisitor, ClientStream, Priority, StreamDelegate, DEFAULT_PRIORITY,
};
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::http2::decoder::{ErrorCode, FrameType, SettingsParameter};
use crate::internal::quiche::http2::HeadersIR;
use crate::internal::testutil::headerblock::headers;
use crate::internal::testutil::{on_sequence, result_cell};

#[track_caller]
fn check_proxy_state(st: &SpdyProxyClientSocket, want_connected: bool, want_idle: bool) {
    let connected = !st.is_closed();
    let idle = connected && st.read_buffer_empty() && st.is_open();
    assert_eq!(
        (connected, idle),
        (want_connected, want_idle),
        "connected, idle"
    );
}

#[tokio::test]
async fn test_preamble_socket_state() {
    on_sequence(|runner| async move {
        let (s, mut server) = pipe_session(&runner, None).await;
        let opened = start_open(
            &s,
            Request {
                headers: headers(&[
                    (":method", "GET"),
                    (":authority", "proxy.example"),
                    (":scheme", "https"),
                    (":path", "/style.css"),
                ]),
                priority: Priority::Highest,
                end_stream: true,
                on_queued: None,
            },
        );
        let h = server.frame().await;
        assert!(
            h[3] == FrameType::HEADERS.0 && h[4] & 1 != 0,
            "missing preamble END_STREAM: {}",
            to_hex(&h)
        );
        let st = expect_open(opened).await;
        server
            .send_frames(&[raw_headers(1, 4, &[0x88]), data_frame(1, b"body{}")])
            .await;
        read_response(&st, 200).await;
        // A non-root preamble stops after one successful read. Even with an
        // empty queue the locally half-closed stream is not an idle socket.
        assert_eq!(st.read_full(6).await, b"body{}");
        check_proxy_state(&st, true, false);
        st.close();
        server.check_padded_reset(1, ErrorCode::CANCEL).await;
        check_proxy_state(&st, false, false);
        assert!(
            s.can_open_stream(),
            "cancelled preamble closed the shared session"
        );
    })
    .await;
}

#[tokio::test]
async fn test_tunnel_socket_state() {
    on_sequence(|runner| async move {
        let (s, mut server) = pipe_session(&runner, None).await;
        let st = open_stream(&s, &mut server, 1).await;
        server.send_frames(&[raw_headers(1, 4, &[0x88])]).await;
        read_response(&st, 200).await;
        check_proxy_state(&st, true, true);
        server.send_frames(&[data_frame(1, b"ab")]).await;
        assert_eq!(st.read_full(1).await, b"a");
        check_proxy_state(&st, true, false);
        assert_eq!(st.read_full(1).await, b"b");
        check_proxy_state(&st, true, true);
        // The pipe withholds the client's FIN, keeping the stream in the
        // remote half-closed state until we read that frame.
        let read = start_pending_read(&st, &IOBuffer::new(1));
        server.send_frames(&[fin_frame(1, b"")]).await;
        // io.EOF
        expect_write(read, 0).await;
        // A later ReadIfReady has no data and the local FIN is still in flight.
        let rv = st.read_if_ready(&IOBuffer::new(1), Box::new(|_| {}));
        st.cancel_read_if_ready();
        assert_eq!(rv, ERR_IO_PENDING, "read after remote FIN");
        check_proxy_state(&st, true, false);
        // Hold the last byte in the pipe so the automatic FIN has started
        // but OnClose cannot have detached the stream yet.
        let mut fin = server.read_full(8).await;
        let rv = st.write(b"late").await;
        assert!(
            response_complete(rv).is_some(),
            "write during automatic FIN: {rv}"
        );
        fin.extend(server.read_full(1).await);
        assert_eq!(fin, [0, 0, 0, 0, 1, 0, 0, 0, 1]);
        assert_eq!(st.close_write().await, OK);
        check_proxy_state(&st, false, false);
        let other = open_stream(&s, &mut server, 3).await;
        server.send_frames(&[raw_headers(3, 4, &[0x88])]).await;
        read_response(&other, 200).await;
        check_proxy_state(&other, true, true);
        s.close();
        check_proxy_state(&other, false, false);
    })
    .await;
}

#[tokio::test]
async fn test_reset_while_fast_open_write_is_pending() {
    on_sequence(|runner| async move {
        let alps = settings_frame(&[(SettingsParameter::INITIAL_WINDOW_SIZE, 0)]);
        let (s, mut server) = pipe_session(&runner, Some(alps)).await;
        let st = open_stream(&s, &mut server, 1).await;
        // A fast-open tunnel can already be writing while its response header
        // callback is pending. Hold the write on stream flow control.
        let written = start_write(&st, b"early");
        assert!(
            st.stream().send_stalled_by_flow_control.get(),
            "early write did not block"
        );
        server
            .send_frames(&[rst_stream(1, ErrorCode::REFUSED_STREAM)])
            .await;
        assert_eq!(
            st.read_response().await.unwrap_err(),
            ERR_HTTP2_SERVER_REFUSED_STREAM
        );
        // The caller may tear down the failed socket before Write resumes.
        st.close();
        expect_write(written, ERR_CONNECTION_CLOSED).await;
    })
    .await;
}

#[tokio::test]
async fn test_write_while_response_ends() {
    on_sequence(|runner| async move {
        for code in [ErrorCode::NO_ERROR, ErrorCode::CANCEL] {
            let want = |err| {
                if code == ErrorCode::NO_ERROR {
                    with_response_complete(err)
                } else {
                    err
                }
            };
            let mut f = wire_framer();
            let alps = settings_frame(&[(SettingsParameter::INITIAL_WINDOW_SIZE, 1)]);
            let (s, mut server) = pipe_session(&runner, Some(alps)).await;
            let st = open_stream(&s, &mut server, 1).await;
            server
                .send_frames(&[f.serialize_headers(&HeadersIR::new(1, status_block("200")))])
                .await;
            read_response(&st, 200).await;
            // Keep the second byte stalled until the reset consumes the callback.
            let written = start_write(&st, b"ab");
            server.check_frame("00000100000000000161").await;
            server
                .send_frames(&[fin_frame(1, b"reply"), rst_stream(1, code)])
                .await;
            assert_eq!(
                finish(written).await,
                want(ERR_CONNECTION_CLOSED),
                "reset {code:?}: pending write"
            );
            assert_eq!(
                st.write(b"late").await,
                want(ERR_SOCKET_NOT_CONNECTED),
                "reset {code:?}: late write"
            );
            assert_eq!(st.read_all().await.unwrap(), b"reply", "reset {code:?}");
        }
    })
    .await;
}

#[tokio::test]
async fn test_close_write_before_peer_end_stream() {
    // Go: io.ErrUnexpectedEOF.
    const TRANSPORT_ERROR: i32 = ERR_TIMED_OUT;
    on_sequence(|runner| async move {
        for (name, want) in [
            ("complete", OK),
            ("reset", ERR_HTTP2_PROTOCOL_ERROR),
            ("transport error", TRANSPORT_ERROR),
        ] {
            let (s, mut server) = pipe_session(&runner, None).await;
            let st = Rc::new(open_stream(&s, &mut server, 1).await);
            server.send_frames(&[raw_headers(1, 4, &[0x88])]).await;
            read_response(&st, 200).await;
            let pending_read = start_pending_read(&st, &IOBuffer::new(1));
            let reader = st.clone();
            let read = tokio::task::spawn_local(async move {
                let rv = finish(pending_read).await;
                // NaiveConnection::OnPullError disconnects both endpoints.
                reader.close();
                rv
            });
            let fin = st.start(|c, done| c.close_write_async(done));
            // Hold DoWriteComplete behind the last byte of the outbound FIN.
            // The peer's END_STREAM can reach the session first.
            let mut header = server.read_full(8).await;
            (&**s).on_stream_end(1);
            assert!(
                st.user_buffer.borrow().is_some() && st.read_callback.borrow().is_some(),
                "{name}: delivered EOF before the FIN write completed"
            );
            match want {
                ERR_HTTP2_PROTOCOL_ERROR => (&**s).on_rst_stream(1, ErrorCode::CANCEL),
                TRANSPORT_ERROR => s.abort(TRANSPORT_ERROR),
                _ => {}
            }
            header.extend(server.read_full(1).await);
            assert_eq!(header, [0, 0, 0, 0, 1, 0, 0, 0, 1], "{name}");
            // io.EOF
            assert_eq!(within("read", read).await.unwrap(), 0, "{name}");
            expect_write(fin, want).await;

            if want != TRANSPORT_ERROR {
                // A clean shutdown must not queue RST_STREAM or another FIN.
                open_stream(&s, &mut server, 3).await;
            }
        }
    })
    .await;
}

type Hook = RefCell<Option<Box<dyn Fn()>>>;

#[derive(Default)]
struct EarlyResponseDelegate {
    on_sent: Hook,
    on_reply: Hook,
    events: Rc<RefCell<Vec<&'static str>>>,
}

impl EarlyResponseDelegate {
    fn events(&self) -> String {
        self.events.borrow().join(" ")
    }
}

impl StreamDelegate for EarlyResponseDelegate {
    fn on_headers_sent(&self) {
        self.events.borrow_mut().push("sent");
        if let Some(on_sent) = &*self.on_sent.borrow() {
            on_sent();
        }
    }

    fn on_headers_received(&self, _: &HttpHeaderBlock) {
        self.events.borrow_mut().push("received");
        if let Some(on_reply) = &*self.on_reply.borrow() {
            on_reply();
        }
    }

    fn on_close(&self, _: i32) {
        self.events.borrow_mut().push("closed");
    }
}

fn set_delegate(st: &SpdyProxyClientSocket, d: &Rc<EarlyResponseDelegate>) {
    st.set_delegate(Some(Rc::downgrade(d) as Weak<dyn StreamDelegate>));
}

/// A stream whose HEADERS frame is still in flight.
fn stream_with_headers_in_flight(s: &Session) -> (Rc<Stream>, Rc<SpdyProxyClientSocket>) {
    let (st, socket) = new_stream(s, DEFAULT_PRIORITY, 100, 100);
    st.stream_id.set(1);
    s.insert_activated_stream(&st);
    s.in_flight_write_stream.replace(Some(st.clone()));
    s.in_flight_write_frame_type.set(FrameType::HEADERS);
    (st, socket)
}

#[test]
fn test_response_before_headers_write_completion() {
    for close_on_sent in [false, true] {
        let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
        let (st, socket) = stream_with_headers_in_flight(&s);
        let d = Rc::new(EarlyResponseDelegate::default());
        if close_on_sent {
            let socket = Rc::downgrade(&socket);
            d.on_sent.replace(Some(Box::new(move || {
                socket.upgrade().unwrap().close();
            })));
        }
        set_delegate(&socket, &d);
        st.on_headers_received(status_block("200"));
        st.on_frame_write_complete(FrameType::HEADERS, 10);
        let want = if close_on_sent {
            "sent"
        } else {
            "sent received"
        };
        assert_eq!(d.events(), want, "close on sent {close_on_sent}");
    }
}

#[test]
fn test_fast_open_buffered_response_before_headers_write_completion() {
    for status in ["200", "403"] {
        let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
        let (st, socket) = stream_with_headers_in_flight(&s);
        let d = Rc::new(EarlyResponseDelegate::default());
        let buf = IOBuffer::new(4);
        let result = Rc::new(Cell::new(None));
        let (weak, events) = (Rc::downgrade(&socket), d.events.clone());
        let (dst, done) = (buf.clone(), result.clone());
        d.on_sent.replace(Some(Box::new(move || {
            let (reader, events, done) = (weak.clone(), events.clone(), done.clone());
            let rv = weak.upgrade().unwrap().read_async(
                dst.clone(),
                Box::new(move |rv| {
                    events.borrow_mut().push("read");
                    done.set(Some(rv));
                    let st = reader.upgrade().unwrap();
                    assert!(
                        st.user_buffer.borrow().is_none() && st.read_callback.borrow().is_none(),
                        "read completed with {rv} and a pending buffer"
                    );
                }),
            );
            assert_eq!(rv, ERR_IO_PENDING, "DATA returned before response headers");
        })));
        let weak = Rc::downgrade(&socket);
        d.on_reply.replace(Some(Box::new(move || {
            if status != "200" {
                weak.upgrade()
                    .unwrap()
                    .fail_pending_read(ERR_TUNNEL_CONNECTION_FAILED);
            }
        })));
        set_delegate(&socket, &d);
        st.on_headers_received(status_block(status));
        st.on_data_received(Some(Buffer::new(b"body")));
        st.on_frame_write_complete(FrameType::HEADERS, 10);
        assert_eq!(d.events(), "sent received read", "{status}");
        if status == "200" {
            assert_eq!(result.get(), Some(4));
            assert_eq!(buf.to_vec(), b"body");
        } else {
            assert_eq!(result.get(), Some(ERR_TUNNEL_CONNECTION_FAILED));
            assert_eq!(buf.to_vec(), [0; 4], "refused read");
        }
        socket.close();
    }
}

#[test]
fn test_read_consume_callback_disconnects_socket() {
    for pending in [false, true] {
        let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
        let (st, socket) = new_active_stream(&s, 1, DEFAULT_PRIORITY, 100, 100, StreamState::Open);
        st.on_headers_received(status_block("200"));

        let data = Buffer::new(b"body");
        let weak = Rc::downgrade(&socket);
        data.add_consume_callback(Rc::new(move |_, _| weak.upgrade().unwrap().close()));
        let mut data = Some(data);
        if !pending {
            st.on_data_received(data.take());
        }
        let rv = socket.read_async(
            IOBuffer::new(4),
            Box::new(|_| panic!("read callback ran after disconnect")),
        );
        if pending {
            assert_eq!(rv, ERR_IO_PENDING);
            st.on_data_received(data.take());
        } else {
            assert_eq!(rv, ERR_CONNECTION_CLOSED);
        }
        assert!(
            socket.disconnected.get()
                && socket.user_buffer.borrow().is_none()
                && socket.read_callback.borrow().is_none(),
            "read retained after disconnect"
        );
    }
}

#[test]
fn test_fast_open_cancels_read_if_ready_before_data() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    let (_st, socket) = new_active_stream(&s, 1, DEFAULT_PRIORITY, 100, 100, StreamState::Open);

    let buf = IOBuffer::new(4);
    let rv = socket.read_if_ready(&buf, Box::new(|_| panic!("cancelled readiness callback")));
    assert!(
        rv == ERR_IO_PENDING
            && socket.read_callback.borrow().is_some()
            && socket.user_buffer.borrow().is_none(),
        "ReadIfReady must wait without retaining the caller's buffer"
    );
    socket.cancel_read_if_ready();
    socket.on_data_received(Some(Buffer::new(b"data")));
    assert_eq!(buf.to_vec(), [0; 4], "late data reached a cancelled read");
    assert_eq!(socket.read_buffer_queue.total_size(), 4);
    let rv = socket.read_async(buf.clone(), Box::new(|_| panic!("unexpected callback")));
    assert_eq!(rv, 4);
    assert_eq!(buf.to_vec(), b"data");
}

#[tokio::test]
async fn test_fast_open_reset_before_headers_completes_pending_read() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    let (_st, socket) = new_active_stream(&s, 1, DEFAULT_PRIORITY, 100, 100, StreamState::Open);

    let (called, callback) = result_cell();
    let rv = socket.read_async(IOBuffer::new(1), callback);
    assert_eq!(rv, ERR_IO_PENDING, "expected a pending Fast Open read");
    s.close_active_stream(1, ERR_HTTP2_SERVER_REFUSED_STREAM);
    // io.EOF
    assert_eq!(called.get(), Some(0));
    assert!(
        socket.read_callback.borrow().is_none()
            && socket.user_buffer.borrow().is_none()
            && socket.end_stream_state.get() == EndStreamState::EndStreamReceived
            && s.manual().len() == 0,
        "OnClose must complete the read with EOF without scheduling another FIN"
    );
    assert_eq!(
        TestStream::new(socket).read_response().await.unwrap_err(),
        ERR_HTTP2_SERVER_REFUSED_STREAM,
        "response callback lost the stream error"
    );
}

#[tokio::test]
async fn test_socket_drains_read_buffer_after_stream_close() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    let (st, socket) = new_active_stream(&s, 1, DEFAULT_PRIORITY, 100, 100, StreamState::Open);
    st.on_headers_received(status_block("200"));
    st.on_data_received(Some(Buffer::new(b"body")));
    st.on_data_received(None);
    s.close_active_stream(1, OK);
    assert!(
        socket.spdy_stream().is_none()
            && !socket.is_open()
            && socket.is_closed()
            && !socket.read_buffer_empty(),
        "OnClose must detach the stream and preserve the socket's queued data"
    );
    s.run_posted_tasks();
    socket.maybe_send_end_stream();
    assert!(
        s.write_queue.is_empty(),
        "detached socket sent a late END_STREAM"
    );
    let socket = TestStream::new(socket);
    assert_eq!(socket.read_all().await.unwrap(), b"body");
    socket.close();
}
