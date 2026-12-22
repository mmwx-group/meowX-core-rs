// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/spdy_fragmentation_test.go.

use super::spdy_flow_control_test::*;
use super::spdy_proxy_client_socket_io_test::*;
use super::spdy_session_test::*;
use super::spdy_stream_test::status_block;
use super::*;
use crate::internal::base::time_ticks_now;
use crate::internal::net::base::{
    AsyncStream, IOBuffer, ERR_CONNECTION_CLOSED, ERR_CONNECTION_RESET, OK,
};
use crate::internal::quiche::http2::decoder::{ErrorCode, FrameType, SettingsParameter};
use crate::internal::quiche::http2::HeadersIR;
use crate::internal::testutil::on_sequence;

const PING_7_ACK: &str = "0000080601000000000000000000000007";

/// Starts a Read that has to wait. Go polls until its goroutine has done so.
pub(super) fn start_pending_read(st: &TestStream, buf: &IOBuffer) -> Operation {
    let read = st.start(|c, done| c.read_async(buf.clone(), done));
    assert!(st.user_buffer.borrow().is_some(), "read did not pend");
    read
}

#[tokio::test]
async fn test_pending_read_follows_data_callbacks() {
    on_sequence(|runner| async move {
        let f = wire_framer();
        let (s, mut server) = pipe_session(&runner, None).await;
        let st = open_stream(&s, &mut server, 1).await;
        server.send_frames(&[raw_headers(1, 4, &[0x88])]).await;
        read_response(&st, 200).await;
        for size in [2, 64 << 10] {
            let buf = IOBuffer::new(size);
            let done = start_pending_read(&st, &buf);

            // One socket read delivers three DATA callbacks. The pending Read
            // completes in the first, while a later synchronous Read can span
            // both queued DATA frames and any remainder of the first.
            server
                .send_frames(&[[
                    data_frame(1, b"abc"),
                    f.serialize_data(&padded_data_ir(1, b"12345", false, 2)),
                    data_frame(1, b"XYZ"),
                    ping_frame(7, false),
                ]
                .concat()])
                .await;
            server.check_frame(PING_7_ACK).await;
            let want = &b"abc"[..size.min(3)];
            let n = finish(done).await;
            assert_eq!(n, want.len() as i32);
            assert_eq!(buf.slice(..n as usize).to_vec(), want);
            let tail = st.read(64 << 10).await.unwrap();
            assert_eq!(tail, b"abc12345XYZ"[want.len()..], "queued read");
        }
    })
    .await;
}

#[tokio::test]
async fn test_read_if_ready_during_response() {
    on_sequence(|runner| async move {
        let mut f = wire_framer();
        let (s, mut server) = pipe_session(&runner, None).await;
        let st = open_stream(&s, &mut server, 1).await;
        let buf = IOBuffer::new(32);
        let ready = st.start(|c, done| c.read_if_ready(&buf, done));
        server
            .send_frames(&[[
                f.serialize_headers(&HeadersIR::new(1, status_block("200"))),
                data_frame(1, b"a"),
                data_frame(1, b"bc"),
                data_frame(1, b"de"),
                ping_frame(7, false),
            ]
            .concat()])
            .await;
        server.check_frame(PING_7_ACK).await;
        expect_write(ready, OK).await;
        assert_eq!(
            buf.to_vec(),
            [0; 32],
            "ReadIfReady consumed unverified bytes"
        );
        read_response(&st, 200).await;
        assert_eq!(st.read(32).await.unwrap(), b"abcde");
    })
    .await;
}

#[tokio::test]
async fn test_window_updates_follow_buffer_consumption() {
    on_sequence(|runner| async move {
        for discard in [false, true] {
            let (s, mut server) = pipe_session(&runner, None).await;
            let st = open_stream(&s, &mut server, 1).await;
            server
                .send_frames(&[[
                    raw_headers(1, 4, &[0x88]),
                    data_frame(1, b"abc"),
                    data_frame(1, b"12345"),
                    data_frame(1, b"XYZ"),
                    ping_frame(7, false),
                ]
                .concat()])
                .await;
            read_response(&st, 200).await;
            server.check_frame(PING_7_ACK).await;
            let last = time_ticks_now() - TIME_TO_BUFFER_SMALL_WINDOW_UPDATES;
            s.last_recv_window_update.set(last);
            st.stream().last_recv_window_update.set(last);
            if discard {
                st.close();
            } else {
                assert_eq!(st.read(10).await.unwrap(), b"abc12345XY");
                assert_eq!(st.read_full(1).await, b"Z");
            }
            // SpdyReadQueue partially consumes its last buffer before
            // destroying complete ones. Clear destroys all buffered fragments
            // in FIFO order.
            let want = if discard { 3 } else { 2 };
            for id in [0, 1] {
                assert_eq!(
                    server.frame().await,
                    window_update(id, want),
                    "discard={discard} WINDOW_UPDATE {id}"
                );
            }
            if discard {
                server.check_padded_reset(1, ErrorCode::CANCEL).await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn test_settings_resume_active_streams_in_id_order() {
    on_sequence(|runner| async move {
        let alps = settings_frame(&[(SettingsParameter::INITIAL_WINDOW_SIZE, 0)]);
        let (s, mut server) = pipe_session(&runner, Some(alps)).await;
        const COUNT: usize = 12;
        let mut streams = Vec::new();
        for i in 0..COUNT {
            streams.push(open_stream(&s, &mut server, (i * 2 + 1) as u32).await);
        }
        // Deliberately queue in reverse order. SETTINGS iterates the active
        // stream map, whereas a session WINDOW_UPDATE uses the stall queue.
        for (i, st) in streams.iter().enumerate().rev() {
            st.stream().send_data(
                IOBuffer::from_slice(&[i as u8]),
                SpdySendStatus::MoreDataToSend,
            );
        }
        server
            .send_frames(&[settings_frame(&[(
                SettingsParameter::INITIAL_WINDOW_SIZE,
                1,
            )])])
            .await;
        server.check_frame("000000040100000000").await;
        for i in 0..COUNT {
            let got = server.frame().await;
            assert!(
                be32(&got[5..]) == (i * 2 + 1) as u32
                    && got[3] == FrameType::DATA.0
                    && got.len() == 10
                    && got[9] == i as u8,
                "position {i} got frame {}",
                to_hex(&got)
            );
        }
    })
    .await;
}

#[tokio::test]
async fn test_session_stall_queue_retains_earlier_stream_ids() {
    // A and B are initially stream-stalled in that order. A one-byte
    // update resumes A and exhausts the connection window. When A re-enters
    // the stall queue, its previous ID still precedes B in the session FIFO.
    on_sequence(|runner| async move {
        let alps = settings_frame(&[(SettingsParameter::INITIAL_WINDOW_SIZE, 0)]);
        let (s, mut server) = pipe_session(&runner, Some(alps)).await;
        let a = open_stream(&s, &mut server, 1).await;
        let b = open_stream(&s, &mut server, 3).await;
        s.session_send_window_size.set(1);
        a.stream()
            .send_data(IOBuffer::from_slice(b"AB"), SpdySendStatus::MoreDataToSend);
        b.stream()
            .send_data(IOBuffer::from_slice(b"C"), SpdySendStatus::MoreDataToSend);
        server.send_frames(&[window_update(1, 1)]).await;
        server.check_frame("00000100000000000141").await;
        // Wait for DoWriteComplete, which queues A's second fragment.
        wait_until("second stall of A", || {
            a.stream().send_stalled_by_flow_control.get()
        })
        .await;
        server
            .send_frames(&[
                window_update(3, 1),
                window_update(1, 1),
                window_update(0, 1),
            ])
            .await;
        server.check_frame("00000100000000000142").await;
        server.send_frames(&[window_update(0, 1)]).await;
        server.check_frame("00000100000000000343").await;
    })
    .await;
}

#[tokio::test]
async fn test_post_end_stream_after_read_callbacks() {
    on_sequence(|runner| async move {
        let (s, mut server) = pipe_session(&runner, None).await;
        let a = open_stream(&s, &mut server, 1).await;
        let b = open_stream(&s, &mut server, 3).await;
        server.send_frames(&[raw_headers(1, 4, &[0x88])]).await;
        read_response(&a, 200).await;
        b.stream().send_window_size.set(0);
        b.stream()
            .send_data(IOBuffer::from_slice(b"b"), SpdySendStatus::MoreDataToSend);
        // OnDataReceived(nullptr) posts MaybeSendEndStream. A later
        // WINDOW_UPDATE in this same DoReadComplete immediately resumes B.
        // B's DATA is therefore in the queue before A's automatic FIN.
        server
            .send_frames(&[[fin_frame(1, b""), window_update(3, 1)].concat()])
            .await;
        server.check_frame("00000100000000000362").await;
        server.check_frame("000000000100000001").await;
    })
    .await;
}

#[tokio::test]
async fn test_abort_with_pending_read_and_stalled_write() {
    on_sequence(|runner| async move {
        let alps = settings_frame(&[(SettingsParameter::INITIAL_WINDOW_SIZE, 0)]);
        let (s, mut server) = pipe_session(&runner, Some(alps)).await;
        let st = open_stream(&s, &mut server, 1).await;
        let second = open_stream(&s, &mut server, 3).await;
        server
            .send_frames(&[
                raw_headers(1, 4, &[0x88]),
                raw_headers(3, 4, &[0x88]),
                data_frame(3, b"still readable"),
                ping_frame(7, false),
            ])
            .await;
        read_response(&st, 200).await;
        read_response(&second, 200).await;
        server.check_frame(PING_7_ACK).await;

        let sent = start_write(&st, &vec![0; 64 << 10]);
        let read = start_pending_read(&st, &IOBuffer::new(64 << 10));
        let stream = st.stream();
        assert!(stream.send_stalled_by_flow_control.get());
        s.abort(ERR_CONNECTION_RESET);
        assert!(st.user_buffer.borrow().is_none(), "retained read");
        assert!(
            stream.pending_send_data.borrow().is_none(),
            "retained write"
        );
        let stalled = s.stream_send_unstall_queue.borrow()[stream.priority.get() as usize].size();
        assert_eq!((stalled, s.active_streams.borrow().len()), (0, 0));
        expect_write(sent, ERR_CONNECTION_CLOSED).await;
        // io.EOF
        expect_write(read, 0).await;
        // SpdyProxyClientSocket keeps already queued DATA across OnClose.
        assert_eq!(second.read_all().await.unwrap(), b"still readable");
    })
    .await;
}
