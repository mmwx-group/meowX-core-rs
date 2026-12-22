// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/spdy_flow_control_test.go.

use std::rc::Rc;
use std::time::Duration;

use tokio::task::JoinHandle;

use super::spdy_proxy_client_socket_io_test::*;
use super::spdy_session_test::*;
use super::spdy_write_queue_test::*;
use super::*;
use crate::internal::base::{time_ticks_now, SingleThreadTaskRunner, TimeDelta};
use crate::internal::net::base::{
    AsyncStream, IOBuffer, ERR_CONNECTION_CLOSED, ERR_HTTP2_COMPRESSION_ERROR,
    ERR_HTTP2_FLOW_CONTROL_ERROR, ERR_HTTP2_FRAME_SIZE_ERROR, ERR_HTTP2_PROTOCOL_ERROR,
    ERR_HTTP2_SERVER_REFUSED_STREAM, ERR_IO_PENDING, ERR_SOCKET_NOT_CONNECTED, OK,
};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::spdy::{Priority, DEFAULT_PRIORITY};
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, SettingsParameter, MAXIMUM_WINDOW_SIZE,
};
use crate::internal::quiche::http2::{
    DataIR, GoAwayIR, PingIR, RstStreamIR, SettingsIR, SettingsMap, UnknownIR, WindowUpdateIR,
    ACCEPT_CH, DEPRECATE_HTTP2_PRIORITIES, ENABLE_CONNECT_PROTOCOL,
};
use crate::internal::testutil::{on_sequence, SSLClientSocket};
use crate::internal::url::checked_https_origin;

pub(super) fn start_write(st: &TestStream, b: &[u8]) -> Operation {
    let buf = IOBuffer::from_slice(b);
    st.start(|c, done| c.write_async(buf, done))
}

/// Checks a byte count or an error. The upload mark is not part of the error.
pub(super) async fn expect_write(op: Operation, want: i32) {
    let rv = finish(op).await;
    assert_eq!(response_complete(rv).unwrap_or(rv), want);
}

/// A serialized SETTINGS frame with the given values.
pub(super) fn settings_frame(values: &[(SettingsParameter, u32)]) -> Vec<u8> {
    let mut ir = SettingsIR::new();
    ir.values = SettingsMap::from_iter(values.iter().copied());
    wire_framer().serialize_settings(&ir)
}

pub(super) fn window_update(stream_id: u32, delta: i32) -> Vec<u8> {
    wire_framer().serialize_window_update(&WindowUpdateIR::new(stream_id, delta))
}

pub(super) fn data_frame(stream_id: u32, data: &[u8]) -> Vec<u8> {
    wire_framer().serialize_data(&DataIR::new(stream_id, data))
}

pub(super) fn fin_frame(stream_id: u32, data: &[u8]) -> Vec<u8> {
    wire_framer().serialize_data(&fin_data_ir(stream_id, data))
}

pub(super) fn rst_stream(stream_id: u32, code: ErrorCode) -> Vec<u8> {
    wire_framer().serialize_rst_stream(&RstStreamIR::new(stream_id, code))
}

pub(super) fn ping_frame(id: u64, ack: bool) -> Vec<u8> {
    let mut ir = PingIR::new(id);
    ir.is_ack = ack;
    wire_framer().serialize_ping(&ir)
}

pub(super) fn go_away(last: u32, code: ErrorCode, description: &str) -> Vec<u8> {
    wire_framer().serialize_go_away(&GoAwayIR::new(last, code, description.as_bytes()))
}

const SETTINGS_ACK: &str = "000000040100000000";

#[tokio::test]
async fn test_stream_and_session_flow_control() {
    on_sequence(|runner| async move {
        let alps = settings_frame(&[(SettingsParameter::INITIAL_WINDOW_SIZE, 3)]);
        let (s, mut server) = pipe_session(&runner, Some(alps)).await;
        let st = open_stream(&s, &mut server, 1).await;
        server.send_frames(&[raw_headers(1, 4, &[0x88])]).await;
        read_response(&st, 200).await;
        let mut sent = start_write(&st, b"123456789");
        server.check_frame("000003000000000001313233").await;
        assert!(
            sent.try_recv().is_err(),
            "write completed with a stalled suffix"
        );
        server.send_frames(&[window_update(1, 2)]).await;
        server.check_frame("0000020000000000013435").await;
        server
            .send_frames(&[settings_frame(&[(
                SettingsParameter::INITIAL_WINDOW_SIZE,
                7,
            )])])
            .await;
        server.check_frame(SETTINGS_ACK).await;
        server.check_frame("00000400000000000136373839").await;
        expect_write(sent, 9).await;
        let last = time_ticks_now() - TimeDelta::from_seconds(6);
        s.last_recv_window_update.set(last);
        st.stream().last_recv_window_update.set(last);
        server.send_frames(&[data_frame(1, b"ok")]).await;
        st.read_full(2).await;
        server.check_frame("00000408000000000000000002").await;
        server.check_frame("00000408000000000100000002").await;
        server.send_frames(&[window_update(1, 1)]).await;
        let fin = st.start(|c, done| c.close_write_async(done));
        server.check_frame("000000000100000001").await;
        assert_eq!(finish(fin).await, OK);
        server.send_frames(&[fin_frame(1, b"ok")]).await;
        assert_eq!(st.read_all().await.unwrap(), b"ok", "after CloseWrite");
    })
    .await;
}

#[tokio::test]
async fn test_write_callback_after_final_frame() {
    on_sequence(|runner| async move {
        let (s, mut server) = pipe_session(&runner, None).await;
        let st = open_stream(&s, &mut server, 1).await;
        let input = vec![b'x'; MAX_FRAME_CHUNK_SIZE + 10];
        let mut writing = start_write(&st, &input);
        let first = server.frame().await;
        assert!(
            first[9..] == input[..MAX_FRAME_CHUNK_SIZE] && writing.try_recv().is_err(),
            "first frame did not leave the suffix pending"
        );
        let last = server.frame().await;
        assert_eq!(last[9..], input[MAX_FRAME_CHUNK_SIZE..]);
        expect_write(writing, input.len() as i32).await;
    })
    .await;
}

#[tokio::test]
async fn test_reentrant_write_after_posted_completion() {
    let s = write_test_session(ShortFrameSocket::new(None), 100);
    let (st, socket) = new_active_stream(&s, 1, DEFAULT_PRIORITY, 100, 100, StreamState::Open);
    let (tx, mut done) = tokio::sync::oneshot::channel();
    let weak = Rc::downgrade(&socket);
    let on_first = Box::new(move |rv| {
        let socket = weak.upgrade().unwrap();
        assert_eq!(rv, 5);
        assert!(socket.write_callback.borrow().is_none());
        let rv = socket.write_async(
            IOBuffer::from_slice(b"second"),
            Box::new(move |rv| tx.send(rv).unwrap()),
        );
        assert_eq!(rv, ERR_IO_PENDING);
    });
    assert_eq!(
        socket.write_async(IOBuffer::from_slice(b"first"), on_first),
        ERR_IO_PENDING
    );
    s.run_next_task(); // OnDataSent posts RunWriteCallback.
    assert!(
        st.pending_send_data.borrow().is_none() && socket.write_callback.borrow().is_some(),
        "callback ran inside the frame write"
    );
    s.run_next_task();
    assert!(
        done.try_recv().is_err() && st.pending_send_data.borrow().is_some(),
        "first completion consumed the new write"
    );
    s.run_posted_tasks();
    expect_write(done, 6).await;
}

#[tokio::test]
async fn test_cancel_queued_write() {
    on_sequence(|runner| async move {
        let (s, mut server) = pipe_session(&runner, None).await;
        let a = open_stream(&s, &mut server, 1).await;
        let b = open_stream(&s, &mut server, 3).await;
        let sent = start_write(&a, b"one");
        server.read_full(9).await;
        let rv = b.write_async(
            IOBuffer::from_slice(b"second"),
            Box::new(|_| panic!("canceled callback ran")),
        );
        assert_eq!(rv, ERR_IO_PENDING);
        b.close();
        // Dropping the future on the deadline cancels the request.
        let rv = tokio::time::timeout(
            Duration::from_millis(20),
            open_request(s.clone(), connect_request()),
        )
        .await;
        assert!(rv.is_err(), "request headers passed the frame in flight");
        server.read_full(3).await;
        expect_write(sent, 3).await;
        server.check_padded_reset(3, ErrorCode::CANCEL).await;
        let c = open_stream(&s, &mut server, 5).await;
        // Go closes a stream whose ReadResponse context was canceled.
        let rv = tokio::time::timeout(Duration::ZERO, c.read_response()).await;
        assert!(rv.is_err());
        c.close();
        server.check_padded_reset(5, ErrorCode::CANCEL).await;
    })
    .await;
}

#[tokio::test]
async fn test_multiplexed_echo() {
    on_sequence(|runner| async move {
        const STREAMS: usize = 12;
        const SIZE: usize = 240000;
        let (s, mut server) = pipe_session(&runner, None).await;
        let mut results: Vec<JoinHandle<()>> = Vec::new();
        let mut all = Vec::new();
        for i in 0..STREAMS {
            let id = (i * 2 + 1) as u32;
            let st = open_stream(&s, &mut server, id).await;
            server.send_frames(&[raw_headers(id, 4, &[0x88])]).await;
            read_response(&st, 200).await;
            all.push(Rc::new(st));
        }
        for (i, st) in all.iter().enumerate() {
            let input = vec![(i + 1) as u8; SIZE];
            let (st, b) = (st.clone(), input.clone());
            let (reader, want) = (st.clone(), input);
            results.push(tokio::task::spawn_local(async move {
                assert_eq!(st.write(&b).await, b.len() as i32);
                assert_eq!(st.close_write().await, OK);
            }));
            results.push(tokio::task::spawn_local(async move {
                assert!(reader.read_all().await.unwrap() == want, "echo mismatch");
            }));
        }
        let mut finished = 0;
        while finished < STREAMS {
            let b = server.frame().await;
            if b[3] == 8 {
                continue;
            }
            assert!(
                b[3] == 0 && b.len() <= 16 * 1024,
                "unexpected frame {}",
                to_hex(&b[..9])
            );
            let id = be32(&b[5..]);
            let delta = (b.len() - 9) as i32;
            if delta != 0 {
                server
                    .send_frames(&[window_update(0, delta), window_update(id, delta)])
                    .await;
            }
            let fin = b[4] & 1 != 0;
            server.send_frames(&[b]).await;
            if fin {
                finished += 1;
            }
        }
        for result in results {
            within("echo", result).await.unwrap();
        }
        assert!(s.can_open_stream(), "{}", s.err());
    })
    .await;
}

#[tokio::test]
async fn test_session_and_stream_errors() {
    on_sequence(|runner| async move {
        let f = wire_framer();
        for (name, frame, net, wire) in [
            (
                "invalid_data_flags",
                f.serialize_unknown(&UnknownIR::new(1, FrameType::DATA, 0x10, b"")),
                ERR_HTTP2_PROTOCOL_ERROR,
                ErrorCode::PROTOCOL_ERROR,
            ),
            (
                "compression",
                raw_headers(1, 4, &[0xff]),
                ERR_HTTP2_COMPRESSION_ERROR,
                ErrorCode::COMPRESSION_ERROR,
            ),
            (
                "bad_length",
                f.serialize_unknown(&UnknownIR::new(0, FrameType::PING, 0, b"")),
                ERR_HTTP2_FRAME_SIZE_ERROR,
                ErrorCode::FRAME_SIZE_ERROR,
            ),
            (
                "bad_delta",
                window_update(0, 0),
                ERR_HTTP2_PROTOCOL_ERROR,
                ErrorCode::PROTOCOL_ERROR,
            ),
            (
                "bad_unknown_stream",
                f.serialize_unknown(&UnknownIR::new(4, FrameType(88), 0, b"")),
                ERR_HTTP2_PROTOCOL_ERROR,
                ErrorCode::PROTOCOL_ERROR,
            ),
            (
                "push",
                f.serialize_unknown(&UnknownIR::new(
                    1,
                    FrameType::PUSH_PROMISE,
                    4,
                    &[0, 0, 0, 2, 0x88],
                )),
                ERR_HTTP2_PROTOCOL_ERROR,
                ErrorCode::PROTOCOL_ERROR,
            ),
            (
                "unexpected_ping_ack",
                ping_frame(1, true),
                ERR_HTTP2_PROTOCOL_ERROR,
                ErrorCode::PROTOCOL_ERROR,
            ),
            (
                "window_overflow",
                window_update(0, MAXIMUM_WINDOW_SIZE as i32),
                ERR_HTTP2_PROTOCOL_ERROR,
                ErrorCode::PROTOCOL_ERROR,
            ),
        ] {
            let (s, mut server) = pipe_session(&runner, None).await;
            let st = open_stream(&s, &mut server, 1).await;
            server.send_frames(&[frame]).await;
            let b = server.frame().await;
            assert!(
                b.len() >= 17 && b[3] == 7 && be32(&b[13..]) == wire.0,
                "{name}: goaway {}",
                to_hex(&b)
            );
            assert_eq!(st.read_response().await.unwrap_err(), net, "{name}");
            assert_eq!(s.err(), net, "{name}");
            assert!(!s.can_open_stream(), "{name}");
        }
        let (s, mut server) = pipe_session(&runner, None).await;
        let a = open_stream(&s, &mut server, 1).await;
        let b = open_stream(&s, &mut server, 3).await;
        server
            .send_frames(&[
                window_update(1, 0),
                rst_stream(3, ErrorCode::REFUSED_STREAM),
            ])
            .await;
        server
            .check_padded_reset(1, ErrorCode::FLOW_CONTROL_ERROR)
            .await;
        assert_eq!(
            a.read_response().await.unwrap_err(),
            ERR_HTTP2_FLOW_CONTROL_ERROR
        );
        assert_eq!(
            b.read_response().await.unwrap_err(),
            ERR_HTTP2_SERVER_REFUSED_STREAM
        );
        assert!(s.can_open_stream(), "{}", s.err());
    })
    .await;
}

#[tokio::test]
async fn test_alps_and_concurrent_limit() {
    on_sequence(|runner| async move {
        let (client, peer) = net_pipe();
        let pool = SessionPool::new(&runner, &ServerProperties::new());
        let bad_alps = {
            let mut ack = SettingsIR::new();
            ack.is_ack = true;
            wire_framer().serialize_settings(&ack)
        };
        let rv = create_test_session(
            &empty_key(),
            SSLClientSocket::new(host_conn(client), Some(bad_alps), &runner),
            &pool,
        );
        assert_eq!(rv.err(), Some(ERR_HTTP2_PROTOCOL_ERROR));
        drop(peer);
        let mut alps = settings_frame(&[(SettingsParameter::MAX_CONCURRENT_STREAMS, 1)]);
        alps.extend(wire_framer().serialize_unknown(&UnknownIR::new(
            0,
            ACCEPT_CH,
            0,
            b"\x00\x0dhttps://a.com\x00\x01v",
        )));
        let (s, mut server) = pipe_session(&runner, Some(alps)).await;
        assert_eq!(
            s.get_accept_ch_via_alps(&checked_https_origin("a.com", 443)),
            b"v",
            "missing ACCEPT_CH"
        );
        let a = open_stream(&s, &mut server, 1).await;
        assert!(s.can_open_stream(), "saturated session is queueable");
        let rv = tokio::time::timeout(
            Duration::from_millis(25),
            open_request(s.clone(), connect_request()),
        )
        .await;
        assert!(rv.is_err());
        let pending = enqueue(&s, DEFAULT_PRIORITY).await;
        server
            .send_frames(&[rst_stream(1, ErrorCode::NO_ERROR)])
            .await;
        assert_eq!(
            a.read_response().await.unwrap_err(),
            ERR_HTTP2_PROTOCOL_ERROR
        );
        let b = server.frame().await;
        assert_eq!(be32(&b[5..]), 3, "stream ids {}", to_hex(&b));
        let _pending = expect_open(pending).await;
        server.send_frames(&[ping_frame(7, false)]).await;
        server
            .check_frame("0000080601000000000000000000000007")
            .await;
        s.last_read_time
            .set(time_ticks_now() - TimeDelta::from_seconds(20));
        s.maybe_send_preface_ping();
        server
            .check_frame("0000080600000000000000000000000001")
            .await;
        server.send_frames(&[ping_frame(1, true)]).await;
    })
    .await;
}

/// Starts a request that has to wait for a slot, and returns once it has
/// been queued.
async fn enqueue(s: &Rc<Session>, priority: Priority) -> JoinHandle<Result<TestStream, i32>> {
    let (tx, queued) = tokio::sync::oneshot::channel();
    let mut request = connect_request();
    request.priority = priority;
    request.on_queued = Some(Box::new(move || tx.send(()).unwrap()));
    let opened = start_open(s, request);
    within("queue notification", queued).await.unwrap();
    opened
}

#[tokio::test]
async fn test_established_reset_drains_queued_bytes() {
    on_sequence(|runner| async move {
        let f = wire_framer();
        let alps = settings_frame(&[(SettingsParameter::INITIAL_WINDOW_SIZE, 0)]);
        let (s, mut server) = pipe_session(&runner, Some(alps)).await;
        let a = open_stream(&s, &mut server, 1).await;
        let b = open_stream(&s, &mut server, 3).await;
        server
            .send_frames(&[raw_headers(1, 4, &[0x88]), raw_headers(3, 4, &[0x88])])
            .await;
        read_response(&a, 200).await;
        read_response(&b, 200).await;
        let sent = start_write(&a, b"not sent");
        assert!(
            a.stream().send_stalled_by_flow_control.get(),
            "write did not block"
        );
        // A stalled stream retains connection credit for queued DATA. Padding
        // and all DATA for a stream already closed are consumed immediately.
        server
            .send_frames(&[
                f.serialize_data(&padded_data_ir(1, b"pending", false, 3)),
                rst_stream(1, ErrorCode::CANCEL),
                data_frame(1, b"discarded"),
                data_frame(3, b"live"),
            ])
            .await;
        expect_write(sent, ERR_CONNECTION_CLOSED).await;
        assert_eq!(b.read_full(4).await, b"live");
        let max = i64::from(SESSION_MAX_RECV_WINDOW_SIZE);
        assert_eq!(s.session_recv_window_size.get(), max - 7);
        assert_eq!(a.read_all().await.unwrap(), b"pending", "drain queued");
        // OnClose completes an outstanding write with ERR_CONNECTION_CLOSED.
        // A new write observes STATE_CLOSED instead, before inspecting the
        // reset.
        assert_eq!(a.write(b"late").await, ERR_SOCKET_NOT_CONNECTED);
        assert_eq!(a.write_error(), ERR_HTTP2_PROTOCOL_ERROR);
        assert_eq!(s.session_recv_window_size.get(), max);
    })
    .await;
}

#[tokio::test]
async fn test_close_write_waits_for_window() {
    on_sequence(|runner| async move {
        let alps = settings_frame(&[(SettingsParameter::INITIAL_WINDOW_SIZE, 0)]);
        let (s, mut server) = pipe_session(&runner, Some(alps)).await;
        let st = open_stream(&s, &mut server, 1).await;
        let mut fin = st.start(|c, done| c.close_write_async(done));
        assert!(
            fin.try_recv().is_err() && st.stream().send_stalled_by_flow_control.get(),
            "FIN did not wait for stream credit"
        );
        server.send_frames(&[window_update(1, 7)]).await;
        server.check_frame("000000000100000001").await;
        expect_write(fin, OK).await;
    })
    .await;
}

#[tokio::test]
async fn test_preamble_priority_after_stream_acquisition() {
    on_sequence(|runner| async move {
        let alps = settings_frame(&[(SettingsParameter::MAX_CONCURRENT_STREAMS, 1)]);
        let (s, mut server) = pipe_session(&runner, Some(alps)).await;
        let a = open_stream(&s, &mut server, 1).await;
        let first = enqueue(&s, DEFAULT_PRIORITY).await;
        let second = enqueue(&s, Priority::Highest).await;
        a.close();
        server.check_padded_reset(1, ErrorCode::CANCEL).await;
        let b = server.frame().await;
        assert_eq!(b[13], 146, "priority changed queue order: {}", to_hex(&b));
        let st = expect_open(first).await;
        st.close();
        server.check_padded_reset(3, ErrorCode::CANCEL).await;
        let b = server.frame().await;
        assert_eq!(
            b[13],
            255,
            "new stream did not apply preamble priority: {}",
            to_hex(&b)
        );
        expect_open(second).await;
    })
    .await;
}

#[tokio::test]
async fn test_peer_settings_transitions() {
    async fn transition(
        runner: &Rc<SingleThreadTaskRunner>,
        first: Option<&[(SettingsParameter, u32)]>,
        second: &[(SettingsParameter, u32)],
        detail: &str,
    ) {
        let (s, mut server) = pipe_session(runner, None).await;
        if let Some(first) = first {
            server.send_frames(&[settings_frame(first)]).await;
            server.check_frame(SETTINGS_ACK).await;
        }
        let st = open_stream(&s, &mut server, 1).await;
        server.send_frames(&[settings_frame(second)]).await;
        server.check_frame(SETTINGS_ACK).await;
        let got = server.frame().await;
        assert_eq!(
            to_hex(&got),
            to_hex(&go_away(0, ErrorCode::PROTOCOL_ERROR, detail)),
            "{detail}"
        );
        assert_eq!(
            st.read_response().await.unwrap_err(),
            ERR_HTTP2_PROTOCOL_ERROR
        );
    }
    on_sequence(|runner| async move {
        const CONNECT: SettingsParameter = ENABLE_CONNECT_PROTOCOL;
        const PRIORITIES: SettingsParameter = DEPRECATE_HTTP2_PRIORITIES;
        let connect = "Invalid value for spdy::SETTINGS_ENABLE_CONNECT_PROTOCOL.";
        let changed = "spdy::SETTINGS_DEPRECATE_HTTP2_PRIORITIES value changed after first SETTINGS frame.";
        // connect value
        transition(&runner, None, &[(CONNECT, 2)], connect).await;
        // connect disabled
        transition(&runner, Some(&[(CONNECT, 1)]), &[(CONNECT, 0)], connect).await;
        // priority value
        let invalid = "Invalid value for spdy::SETTINGS_DEPRECATE_HTTP2_PRIORITIES.";
        transition(&runner, None, &[(PRIORITIES, 2)], invalid).await;
        // priority update
        transition(&runner, Some(&[(PRIORITIES, 1)]), &[(PRIORITIES, 0)], changed).await;
        // late priority
        transition(&runner, Some(&[]), &[(PRIORITIES, 1)], changed).await;

        let (s, mut server) = pipe_session(&runner, None).await;
        let st = open_stream(&s, &mut server, 1).await;
        server
            .send_frames(&[settings_frame(&[
                (SettingsParameter::MAX_CONCURRENT_STREAMS, u32::MAX),
                (SettingsParameter::INITIAL_WINDOW_SIZE, 1 << 31),
            ])])
            .await;
        server.check_frame(SETTINGS_ACK).await;
        assert_eq!(s.max_concurrent_streams.get(), 256);
        assert_eq!(s.stream_initial_send_window_size.get(), 65535);
        assert_eq!(st.stream().send_window_size.get(), 65535);
        // Raising the initial window may cause an overflow even when the
        // individual WINDOW_UPDATE and SETTINGS frames are both valid.
        server
            .send_frames(&[
                window_update(1, (MAXIMUM_WINDOW_SIZE - 65535) as i32),
                settings_frame(&[(SettingsParameter::INITIAL_WINDOW_SIZE, 65536)]),
            ])
            .await;
        server.check_frame(SETTINGS_ACK).await;
        let got = server.frame().await;
        let detail = "New spdy::SETTINGS_INITIAL_WINDOW_SIZE value overflows flow control window of stream 1.";
        assert_eq!(
            to_hex(&got),
            to_hex(&go_away(0, ErrorCode::FLOW_CONTROL_ERROR, detail))
        );
        assert_eq!(
            st.read_response().await.unwrap_err(),
            ERR_HTTP2_FLOW_CONTROL_ERROR
        );
    })
    .await;
}

#[tokio::test]
async fn test_negative_window_and_no_reset_padding() {
    on_sequence(|runner| async move {
        let (s, mut server) = pipe_session(&runner, None).await;
        let st = open_stream(&s, &mut server, 1).await;
        // Leave 71 bytes at connection level. Naive omits padded DATA on a
        // reset when the connection lacks room for a maximum-sized prefix.
        let data = vec![b'a'; 65535 - 71];
        let write = start_write(&st, &data);
        let mut remaining = data.len();
        while remaining > 0 {
            let got = server.frame().await;
            assert!(
                got[3] == FrameType::DATA.0 && got.len() != 9,
                "DATA {}",
                to_hex(&got[..9])
            );
            remaining -= got.len() - 9;
        }
        expect_write(write, data.len() as i32).await;
        server
            .send_frames(&[settings_frame(&[(
                SettingsParameter::INITIAL_WINDOW_SIZE,
                0,
            )])])
            .await;
        server.check_frame(SETTINGS_ACK).await;
        assert_eq!(st.stream().send_window_size.get(), -(data.len() as i64));
        let mut done = start_write(&st, b"b");
        assert!(
            done.try_recv().is_err() && st.stream().send_stalled_by_flow_control.get(),
            "write with negative window"
        );
        server
            .send_frames(&[window_update(1, data.len() as i32 + 1)])
            .await;
        server.check_frame("00000100000000000162").await;
        expect_write(done, 1).await;
        st.close();
        server.check_frame("00000403000000000100000008").await;
    })
    .await;
}
