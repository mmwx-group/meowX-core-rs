// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/spdy_read_loop_test.go.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::spdy_flow_control_test::*;
use super::spdy_session_test::*;
use super::spdy_stream_test::status_block;
use super::spdy_write_queue_test::*;
use super::*;
use crate::internal::base::{TimeDelta, TimeTicks};
use crate::internal::net::base::{
    AsyncStream, CompletionOnceCallback, IOBuffer, StreamSocket, ERR_ABORTED,
    ERR_CONNECTION_CLOSED, ERR_CONNECTION_RESET, ERR_FAILED, ERR_HTTP2_PING_FAILED,
    ERR_INVALID_ARGUMENT, ERR_IO_PENDING, ERR_READ_IF_READY_NOT_IMPLEMENTED, OK,
};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::spdy::{
    BufferedFramerVisitor, Priority, StreamRequest as _, DEFAULT_PRIORITY,
};
use crate::internal::net::ssl;
use crate::internal::quiche::http2::decoder::{FrameType, SettingsParameter, FRAME_HEADER_SIZE};
use crate::internal::quiche::http2::{SettingsMap, UnknownIR, CONNECTION_HEADER_PREFIX};
use crate::internal::testutil::{headerblock, on_sequence, SSLClientSocket};

/// Overrides single methods of another socket, as embedding
/// testutil.SSLClientSocket does in Go.
pub(super) struct HookSocket {
    pub(super) inner: Rc<dyn ssl::ClientSocket>,
    pub(super) read_if_ready: Box<dyn Fn(IOBuffer, CompletionOnceCallback) -> i32>,
    pub(super) cancel_read_if_ready: Box<dyn Fn()>,
    pub(super) connection_status: Box<dyn Fn() -> Option<i32>>,
    pub(super) on_application_settings: Box<dyn Fn()>,
}

impl HookSocket {
    pub(super) fn new(inner: Rc<dyn ssl::ClientSocket>) -> HookSocket {
        HookSocket {
            inner,
            read_if_ready: Box::new(|_, _| ERR_READ_IF_READY_NOT_IMPLEMENTED),
            cancel_read_if_ready: Box::new(|| {}),
            connection_status: Box::new(|| None),
            on_application_settings: Box::new(|| {}),
        }
    }
}

impl AsyncStream for HookSocket {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.inner.read_async(buf, callback)
    }

    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        self.inner.write_async(buf, callback)
    }

    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32 {
        self.inner.close_write_async(callback)
    }
}

impl StreamSocket for HookSocket {
    fn close(&self) {
        self.inner.close();
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.inner.remote_addr()
    }

    fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }
}

impl ssl::ClientSocket for HookSocket {
    fn read_if_ready(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        (self.read_if_ready)(buf, callback)
    }

    fn cancel_read_if_ready(&self) -> i32 {
        (self.cancel_read_if_ready)();
        OK
    }

    fn negotiated_protocol(&self) -> String {
        self.inner.negotiated_protocol()
    }

    fn peer_application_settings(&self) -> Option<Vec<u8>> {
        (self.on_application_settings)();
        self.inner.peer_application_settings()
    }

    fn get_ssl_info(&self, info: &mut ssl::Info) -> bool {
        if let Some(status) = (self.connection_status)() {
            info.connection_status = status;
            return true;
        }
        self.inner.get_ssl_info(info)
    }
}

/// Go: `s.doReadComplete(copy(s.readBuffer[:], input))`.
pub(super) fn feed(s: &Session, input: &[u8]) {
    let read_buffer = IOBuffer::new(READ_BUFFER_SIZE);
    let n = read_buffer.copy_from(input);
    assert_eq!(n, input.len());
    s.read_buffer.replace(Some(read_buffer));
    s.do_read_complete(n as i32);
}

fn extension_frame(payload_size: usize) -> Vec<u8> {
    wire_framer().serialize_unknown(&UnknownIR::new(
        0,
        FrameType(0xff),
        0,
        &vec![0; payload_size],
    ))
}

#[test]
fn test_do_read_loop_yield_limits() {
    // Each successful ReadIfReady feeds the framer one complete 8 KiB
    // extension frame. Neither 32 KiB nor exactly 20 ms yields the loop.
    let frame = extension_frame(8192 - FRAME_HEADER_SIZE);
    for (name, expire, want_reads, want_clock_calls) in
        [("bytes", false, 5, 10), ("time", true, 2, 5)]
    {
        let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
        let reads = Rc::new(Cell::new(0));
        let mut r = HookSocket::new(s.conn());
        let (count, data) = (reads.clone(), frame.clone());
        r.read_if_ready = Box::new(move |buf, _| {
            count.set(count.get() + 1);
            if count.get() > 5 {
                return ERR_IO_PENDING;
            }
            buf.copy_from(&data) as i32
        });
        s.conn.replace(Some(Rc::new(r)));
        let start = TimeTicks::from_microseconds(1);
        let clock_calls = Rc::new(Cell::new(0));
        let (calls, count) = (clock_calls.clone(), reads.clone());
        s.time_func.replace(Rc::new(move || {
            calls.set(calls.get() + 1);
            if count.get() == 0 {
                return start;
            }
            let limit = start + TimeDelta::from_milliseconds(20);
            if expire && count.get() > 1 {
                return limit + TimeDelta::from_microseconds(1);
            }
            limit
        }));
        s.do_read_loop(0);
        assert!(
            s.read_state.get() == ReadState::DoRead
                && s.read_buffer.borrow().is_none()
                && s.availability_state.get() != AvailabilityState::Draining,
            "{name}: loop did not yield at a read boundary: {}",
            s.err()
        );
        assert_eq!(
            (reads.get(), clock_calls.get()),
            (want_reads, want_clock_calls),
            "{name}: reads, clock calls"
        );
    }
}

#[test]
fn test_preface_ping_clock() {
    // The clock counts whole microseconds; Go steps it by a nanosecond.
    const STEP: TimeDelta = TimeDelta::from_microseconds(1);
    const TEN_SECONDS: TimeDelta = TimeDelta::from_seconds(10);
    for mode in ["ack", "read-then-idle", "timeout"] {
        let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
        let start = TimeTicks::from_microseconds(1);
        let now = Rc::new(Cell::new(start + TEN_SECONDS));
        let clock = now.clone();
        s.time_func.replace(Rc::new(move || clock.get()));
        s.last_read_time.set(start);
        s.next_ping_id.set(1);
        s.ping_in_flight.set(false);
        s.maybe_send_preface_ping();
        assert!(
            !s.ping_in_flight.get() && s.write_queue.is_empty(),
            "{mode}: sent a ping exactly at the idle threshold"
        );
        now.set(now.get() + STEP);
        let last_check = Cell::new(now.get());
        s.maybe_send_preface_ping();
        s.maybe_send_preface_ping();
        let ping = s.write_queue.dequeue().expect("missing PING");
        assert_eq!(produce(ping).get_remaining().to_vec(), ping_frame(1, false));
        assert!(
            s.write_queue.is_empty() && s.ping_in_flight.get() && s.next_ping_id.get() == 2,
            "{mode}: expected a single outstanding PING with ID 1"
        );
        // Advance the delayed tasks explicitly, leaving their pending
        // state in place until CheckPingStatus runs.
        let check = || {
            let timer = s.check_ping_status_timer.borrow().clone();
            let timer = timer.expect("missing pending status check");
            assert!(timer.is_valid(), "{mode}: missing pending status check");
            timer.cancel_task();
            s.check_ping_status(last_check.get());
            last_check.set(now.get());
        };
        match mode {
            "ack" => {
                feed(&s, &ping_frame(1, true));
                now.set(now.get() + TEN_SECONDS + STEP);
                s.maybe_send_preface_ping();
                assert!(
                    !s.ping_in_flight.get() && s.write_queue.is_empty(),
                    "sent a second ping with the status check still pending"
                );
                check();
                assert!(
                    s.check_ping_status_timer.borrow().is_none(),
                    "acknowledged ping was rescheduled"
                );
                s.maybe_send_preface_ping();
                assert!(
                    s.ping_in_flight.get() && s.next_ping_id.get() == 3,
                    "did not resume health checks after the acknowledgment"
                );
                continue;
            }
            "read-then-idle" => {
                now.set(now.get() + TimeDelta::from_seconds(6));
                feed(&s, &extension_frame(0));
                now.set(now.get() + TimeDelta::from_seconds(4));
                check();
                assert!(
                    s.availability_state.get() == AvailabilityState::Available
                        && s.ping_in_flight.get(),
                    "recent input should postpone the check"
                );
                // At exactly the new timeout the first comparison is
                // false, but no data has arrived since the previous check.
                now.set(s.last_read_time.get() + TEN_SECONDS);
            }
            _ => {
                feed(&s, &extension_frame(0));
                now.set(now.get() + TEN_SECONDS + STEP);
            }
        }
        check();
        assert_eq!(s.err(), ERR_HTTP2_PING_FAILED, "{mode}");
        assert!(s.check_ping_status_timer.borrow().is_none(), "{mode}");
    }
}

#[test]
fn test_synchronous_read_if_ready_eof() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    let mut socket = HookSocket::new(s.conn());
    socket.read_if_ready = Box::new(|_, _| 0);
    s.conn.replace(Some(Rc::new(socket)));
    s.do_read_loop(0);
    assert_eq!(
        s.err(),
        ERR_CONNECTION_CLOSED,
        "a zero result must drain the session without waiting for a callback"
    );
    assert!(s.read_buffer.borrow().is_none());
}

/// The script of a ReadIfReady socket. The first call is always pending.
#[derive(Default)]
struct ReadyPipe {
    first: Cell<bool>,
    sync_result: RefCell<Option<Vec<u8>>>,
    fallback: Cell<bool>,
    /// Go hands io.EOF to the callback. Here the callback reports readiness
    /// and the next read finds the end of the stream.
    eof: Cell<bool>,
    pending: RefCell<Option<CompletionOnceCallback>>,
    cancelled: Cell<bool>,
}

impl ReadyPipe {
    fn read_if_ready(&self, b: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if b.len() != 8 * 1024 {
            return ERR_INVALID_ARGUMENT;
        }
        if !self.first.replace(true) {
            // Fall through to the pending result.
        } else if let Some(result) = self.sync_result.take() {
            return b.copy_from(&result) as i32;
        } else if self.fallback.replace(false) {
            return ERR_READ_IF_READY_NOT_IMPLEMENTED;
        } else if self.eof.get() {
            return 0;
        }
        self.pending.replace(Some(callback));
        ERR_IO_PENDING
    }

    async fn wait(&self) -> CompletionOnceCallback {
        wait_until("ReadIfReady callback", || self.pending.borrow().is_some()).await;
        self.pending.take().unwrap()
    }
}

#[tokio::test]
async fn test_do_read_loop_if_ready() {
    on_sequence(|runner| async move {
        for mode in ["sync-and-fallback", "async-error", "async-eof", "cancel"] {
            let (client, server) = net_pipe();
            let mut server = Peer(server);
            let r = Rc::new(ReadyPipe::default());
            if mode == "sync-and-fallback" {
                r.sync_result.replace(Some(ping_frame(10, false)));
                r.fallback.set(true);
            }
            let mut socket =
                HookSocket::new(SSLClientSocket::new(host_conn(client), None, &runner));
            let (reader, canceller) = (r.clone(), r.clone());
            socket.read_if_ready = Box::new(move |b, callback| reader.read_if_ready(b, callback));
            socket.cancel_read_if_ready = Box::new(move || canceller.cancelled.set(true));
            let pool = SessionPool::new(&runner, &ServerProperties::new());
            let s = create_test_session(&empty_key(), Rc::new(socket), &pool).unwrap();
            let s = PipeSession { s, pool };
            server
                .read_full(CONNECTION_HEADER_PREFIX.len() + 33 + 13)
                .await;
            let cb = r.wait().await;
            let post = |cb: CompletionOnceCallback, rv| {
                runner.post_task(Box::new(move || cb(rv)));
            };
            let mut want = ERR_CONNECTION_RESET;
            match mode {
                "sync-and-fallback" => {
                    post(cb, OK);
                    server
                        .check_frame("000008060100000000000000000000000a")
                        .await;
                    server.send_frames(&[ping_frame(11, false)]).await;
                    server
                        .check_frame("000008060100000000000000000000000b")
                        .await;
                    post(r.wait().await, want);
                }
                "async-error" => post(cb, want),
                "async-eof" => {
                    r.eof.set(true);
                    post(cb, OK);
                    want = ERR_CONNECTION_CLOSED;
                }
                _ => {
                    s.close();
                    assert!(r.cancelled.get(), "pending readiness not cancelled");
                    want = ERR_ABORTED;
                }
            }
            wait_until("session error", || s.err() != OK).await;
            assert_eq!(s.err(), want, "{mode}");
        }
    })
    .await;
}

#[test]
fn test_do_read_complete_with_final_frames() {
    // Go passes the bytes and the error in one completion. Here the next
    // read reports the error.
    for (err, want) in [
        (0, ERR_CONNECTION_CLOSED),
        (ERR_CONNECTION_RESET, ERR_CONNECTION_RESET),
    ] {
        let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
        let read_buffer = IOBuffer::new(READ_BUFFER_SIZE);
        let n = read_buffer.copy_from(&ping_frame(42, false));
        s.read_buffer.replace(Some(read_buffer));
        s.complete_socket_read(n as i32);
        s.complete_socket_read(err);
        assert_eq!(s.availability_state.get(), AvailabilityState::Draining);
        assert_eq!(s.error_on_close.get(), want);
        let ack = s.write_queue.dequeue().expect("missing PING ACK");
        assert_eq!(produce(ack).get_remaining().to_vec(), ping_frame(42, true));
        assert!(
            s.write_queue.is_empty(),
            "last complete PING was not acknowledged before drain"
        );
    }
}

#[test]
fn test_end_stream_and_write_task_order() {
    for end_first in [false, true] {
        let conn = ShortFrameSocket::new(None);
        let s = write_test_session(conn.clone(), 100);
        let (_low, low_socket) = new_active_stream(&s, 1, Priority::Low, 0, 100, StreamState::Open);
        let rv = low_socket.write_async(IOBuffer::from_slice(b"x"), Box::new(|_| {}));
        assert_eq!(rv, ERR_IO_PENDING);
        let (high, _high_socket) =
            new_active_stream(&s, 3, Priority::Highest, 100, 100, StreamState::Open);
        high.on_headers_received(status_block("200"));

        // WINDOW_UPDATE posts PumpWriteLoop for the stalled DATA.
        // A high-priority FIN can pass it only if posted earlier.
        let update = window_update(1, 8);
        let end = fin_frame(3, b"");
        let data = data_frame(1, b"x");
        let (input, want) = if end_first {
            ([end.clone(), update], [end, data])
        } else {
            ([update, end.clone()], [data, end])
        };
        feed(&s, &input.concat());
        s.run_posted_tasks();
        assert_eq!(
            to_hex(&conn.sent.borrow()),
            to_hex(&want.concat()),
            "END_STREAM first {end_first}"
        );
    }
}

#[test]
fn test_posted_drain_keeps_read_task_order() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    s.write_queue
        .num_queued_capped_frames
        .set(SESSION_MAX_QUEUED_CAPPED_FRAMES + 1);
    s.write_state.set(WriteState::DoWriteComplete); // A blocked write cannot dispatch tasks.
    let states = Rc::new(RefCell::new(Vec::new()));
    let record = || {
        let states = states.clone();
        s.post_task(move |s| states.borrow_mut().push(s.availability_state.get()));
    };
    record();
    (&**s).on_ping(42, false); // The ACK exceeds the cap and posts DoDrainSession.
    record();

    s.run_posted_tasks();
    assert_eq!(
        *states.borrow(),
        [AvailabilityState::GoingAway, AvailabilityState::Draining],
        "states around posted drain"
    );
    // The count above does not match the queue.
    s.write_queue.clear();
}

fn max_concurrent_streams(value: u32) -> Vec<u8> {
    settings_frame(&[(SettingsParameter::MAX_CONCURRENT_STREAMS, value)])
}

fn settings_ack() -> Vec<u8> {
    vec![0, 0, 0, 4, 1, 0, 0, 0, 0]
}

#[test]
fn test_posted_admission_rechecks_concurrent_limit() {
    let conn = ShortFrameSocket::new(None);
    let s = write_test_session(conn.clone(), 100);
    let (request, rv) = start_request(&s, DEFAULT_PRIORITY);
    assert_eq!(rv, ERR_IO_PENDING);
    let allow = max_concurrent_streams(1);
    let hold = max_concurrent_streams(0);
    // The first SETTINGS posts CompleteStreamRequest. Before it can run the
    // decoder sees another SETTINGS taking the slot back.
    feed(&s, &[&allow[..], &hold[..]].concat());
    s.run_posted_tasks();
    assert!(
        s.created_streams.borrow().is_empty() && pending_queue_size(&s, DEFAULT_PRIORITY) == 1,
        "stream admitted despite the second SETTINGS"
    );
    feed(&s, &allow);
    s.run_posted_tasks();
    let (stream, _socket) = release_stream(&request);
    assert!(
        s.created_streams
            .borrow()
            .iter()
            .any(|st| Rc::ptr_eq(st, &stream))
            && s.get_next_pending_stream_request().is_none(),
        "stream did not resume"
    );
    // SpdyStreamRequest has the slot. The socket queues its headers next.
    stream.send_request_headers(
        headerblock::new(&connect_request().headers),
        SpdySendStatus::MoreDataToSend,
    );
    assert_eq!(
        *conn.sent.borrow(),
        settings_ack().repeat(3),
        "expected three SETTINGS acknowledgments"
    );

    let w = s.write_queue.dequeue().expect("missing HEADERS");
    assert!(
        w.frame_type == FrameType::HEADERS && is_stream(&w, &stream) && s.write_queue.is_empty(),
        "expected exactly one HEADERS write after admission"
    );
}

#[test]
fn test_cancel_posted_stream_request() {
    let conn = ShortFrameSocket::new(None);
    let s = write_test_session(conn.clone(), 100);
    let (request, rv) = start_request(&s, DEFAULT_PRIORITY);
    assert_eq!(rv, ERR_IO_PENDING);
    feed(&s, &max_concurrent_streams(1));
    assert!(
        s.manual().len() == 2
            && request.session.borrow().is_some()
            && pending_queue_size(&s, DEFAULT_PRIORITY) == 0,
        "missing posted request"
    );
    request.cancel_request();
    s.run_posted_tasks();
    assert!(
        request.stream.borrow().is_none()
            && request.session.borrow().is_none()
            && s.created_streams.borrow().is_empty()
            && s.manual().len() == 0,
        "cancelled request was reactivated"
    );
    assert_eq!(*conn.sent.borrow(), settings_ack());
    assert!(
        s.write_queue.is_empty(),
        "unexpected HEADERS after cancellation"
    );
}

#[test]
fn test_pending_after_settings_reduces_limit_below_active() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    s.max_concurrent_streams.set(1);
    let (first, rv) = start_request(&s, Priority::Low);
    assert_eq!(rv, OK);
    let (second, rv) = start_request(&s, Priority::Low);
    assert_eq!(rv, ERR_IO_PENDING);
    let (third, rv) = start_request(&s, Priority::Highest);
    assert_eq!(rv, ERR_IO_PENDING);
    s.handle_setting(SettingsParameter::MAX_CONCURRENT_STREAMS, 0);
    assert_eq!(s.manual().len(), 2, "expected both waiters to be posted");
    s.run_next_task();
    assert!(
        pending_queue_size(&s, Priority::Highest) == 1
            && std::ptr::eq(
                s.pending_create_stream_queues.borrow()[Priority::Highest as usize]
                    .front()
                    .as_ptr(),
                Rc::as_ptr(&third)
            )
            && pending_queue_size(&s, Priority::Low) == 0,
        "waiters not posted in descending priority"
    );
    s.run_posted_tasks();
    assert!(
        s.created_streams.borrow().len() == 1
            && pending_queue_size(&s, Priority::Highest) == 1
            && pending_queue_size(&s, Priority::Low) == 1,
        "admitted a stream above the new limit"
    );
    second.cancel_request();
    third.cancel_request();
    release_stream(&first).0.cancel(ERR_ABORTED);
}

#[test]
fn test_pending_after_limit_reduction_and_local_close() {
    for state in [WriteState::Idle, WriteState::DoWriteComplete] {
        let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
        s.max_concurrent_streams.set(2);
        let (first, rv) = start_request(&s, DEFAULT_PRIORITY);
        assert_eq!(rv, OK);
        let (second, rv) = start_request(&s, DEFAULT_PRIORITY);
        assert_eq!(rv, OK);
        let (low, rv) = start_request(&s, Priority::Low);
        assert_eq!(rv, ERR_IO_PENDING);
        let (high, rv) = start_request(&s, Priority::Highest);
        assert_eq!(rv, ERR_IO_PENDING);
        s.handle_setting(SettingsParameter::MAX_CONCURRENT_STREAMS, 0);
        s.run_posted_tasks();

        // Cancel a created stream outside the read loop, while the pool
        // is still over the new limit. A failed retry queues the request
        // again but cannot be picked up a second time by this dispatch.
        s.write_state.set(state);
        release_stream(&first).0.cancel(ERR_ABORTED);
        s.run_posted_tasks();
        assert!(
            s.created_streams.borrow().len() == 1
                && pending_queue_size(&s, Priority::Low) == 1
                && pending_queue_size(&s, Priority::Highest) == 1
                && low.stream.borrow().is_none()
                && high.stream.borrow().is_none(),
            "lost or admitted a request after lowering the limit, write state {state:?}"
        );
        release_stream(&second).0.cancel(ERR_ABORTED);
        s.run_posted_tasks();
        s.handle_setting(SettingsParameter::MAX_CONCURRENT_STREAMS, 1);
        s.run_posted_tasks();
        assert!(
            high.stream.borrow().is_some()
                && low.stream.borrow().is_none()
                && s.created_streams.borrow().len() == 1,
            "first new slot went to the wrong request"
        );
        release_stream(&high).0.cancel(ERR_ABORTED);
        s.run_posted_tasks();
        assert!(
            low.stream.borrow().is_some() && s.get_next_pending_stream_request().is_none(),
            "remaining request did not resume"
        );
        release_stream(&low).0.cancel(ERR_ABORTED);
    }
}

#[test]
fn test_session_initial_settings_and_handshake_state() {
    let settings = add_default_http2_settings(SettingsMap::from_iter([
        (SettingsParameter::INITIAL_WINDOW_SIZE, 12345),
        (SettingsParameter::HEADER_TABLE_SIZE, 777),
        (SettingsParameter::ENABLE_PUSH, 1),
    ]));
    let runner = ManualRunner::new();
    let s = Session::new(
        empty_key(),
        ServerProperties::new(),
        settings,
        runner.clone(),
    );
    s.initialize_with_socket(ShortFrameSocket::new(Some(0)), &Weak::new());
    assert!(
        runner.len() == 2 && s.write_state.get() == WriteState::DoWrite,
        "initialization must post the preface write and the first read"
    );
    assert_eq!(s.max_header_table_size, 777);
    assert_eq!(s.initial_settings[&SettingsParameter::ENABLE_PUSH], 0);
    assert_eq!(
        s.initial_settings[&SettingsParameter::MAX_HEADER_LIST_SIZE],
        MAX_HEADER_LIST_SIZE
    );
    let (request, rv) = start_request(&s, DEFAULT_PRIORITY);
    assert_eq!(rv, OK);
    let (st, _socket) = release_stream(&request);
    assert_eq!(st.max_recv_window_size.get(), 12345);
    assert_eq!(st.recv_window_size.get(), 12345);
    st.cancel(ERR_ABORTED);
    for (state, err) in [
        (AvailabilityState::GoingAway, ERR_FAILED),
        (AvailabilityState::Draining, ERR_CONNECTION_CLOSED),
    ] {
        s.availability_state.set(state);
        let (request, rv) = start_request(&s, DEFAULT_PRIORITY);
        assert_eq!(rv, err, "{state:?}");
        assert!(request.stream.borrow().is_none() && request.callback.borrow().is_none());
        request.cancel_request();
    }
}

#[test]
fn test_discard_after_framer_detached() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    s.session_recv_window_size.set(100);
    let (st, socket) = new_active_stream(&s, 1, DEFAULT_PRIORITY, 100, 100, StreamState::Open);
    st.response_state.set(ResponseState::ReadyForDataOrTrailers);
    (&**s).on_stream_frame_data(1, b"late");
    s.do_drain_session(ERR_CONNECTION_CLOSED, "");
    s.buffered_spdy_framer.replace(None);
    socket.read_buffer_queue.clear();
    assert!(
        s.session_recv_window_size.get() == 96
            && s.session_unacked_recv_window_bytes.get() == 0
            && s.write_queue.is_empty(),
        "detached session received a window callback"
    );
}
