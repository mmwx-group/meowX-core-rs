// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/spdy_write_queue_test.go.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::spdy_flow_control_test::*;
use super::spdy_proxy_client_socket_io_test::*;
use super::spdy_session_test::*;
use super::*;
use crate::internal::base::{
    time_ticks_now, DelayedTaskHandle, OnceClosure, SingleThreadTaskExecutor, TimeDelta,
};
use crate::internal::net::base::{
    AsyncStream, CompletionOnceCallback, IOBuffer, NetError, StreamSocket, ERR_ABORTED,
    ERR_CONNECTION_CLOSED, ERR_CONNECTION_RESET, ERR_FAILED, ERR_HTTP2_PROTOCOL_ERROR,
    ERR_HTTP2_SERVER_REFUSED_STREAM, ERR_IO_PENDING, ERR_READ_IF_READY_NOT_IMPLEMENTED, OK,
};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::spdy::{
    Buffer, BufferedFramer, BufferedFramerVisitor, ClientStream, ConsumeSource, Priority,
    SimpleBufferProducer, StreamRequest as _, DEFAULT_PRIORITY,
};
use crate::internal::net::ssl;
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, SettingsParameter, FRAME_HEADER_SIZE,
};
use crate::internal::quiche::http2::{DataIR, GoAwayIR, SettingsMap, DATA_FRAME_MINIMUM_SIZE};
use crate::internal::testutil::{headerblock, on_sequence, result_cell};

/// Wire tests step immediate work by hand. The PING tests use the real timer
/// queue and cancel each check before advancing their clock.
pub(super) struct ManualRunner {
    pub(super) tasks: RefCell<VecDeque<OnceClosure>>,
    /// Never run.
    executor: SingleThreadTaskExecutor,
}

impl SessionRunner for ManualRunner {
    fn post_task(&self, task: OnceClosure) -> bool {
        self.tasks.borrow_mut().push_back(task);
        true
    }

    fn post_cancelable_delayed_task(
        &self,
        task: OnceClosure,
        delay: TimeDelta,
    ) -> DelayedTaskHandle {
        self.executor
            .task_runner()
            .post_cancelable_delayed_task(task, delay)
    }
}

impl ManualRunner {
    pub(super) fn new() -> Rc<ManualRunner> {
        Rc::new(ManualRunner {
            tasks: RefCell::default(),
            executor: SingleThreadTaskExecutor::new(),
        })
    }

    /// The number of posted tasks.
    pub(super) fn len(&self) -> usize {
        self.tasks.borrow().len()
    }

    pub(super) fn run_next_task(&self) {
        let task = self.tasks.borrow_mut().pop_front();
        task.expect("no posted task")();
    }

    pub(super) fn run_posted_tasks(&self) {
        while self.len() > 0 {
            self.run_next_task();
        }
    }
}

/// Go: a shortFrameConn inside a synchronousFrameSocket. Writes complete at
/// once and accept at most three bytes. Go reports the last bytes before
/// `fail_at` together with the error; here the next write reports it.
pub(super) struct ShortFrameSocket {
    /// `None` never fails; `Some(0)` is Go's zero value.
    pub(super) fail_at: Option<usize>,
    pub(super) sent: RefCell<Vec<u8>>,
}

/// The error of a failed ShortFrameSocket. Go: io.ErrUnexpectedEOF, which
/// net/base maps to this code.
pub(super) const SHORT_FRAME_ERROR: NetError = ERR_CONNECTION_CLOSED;

impl ShortFrameSocket {
    pub(super) fn new(fail_at: Option<usize>) -> Rc<ShortFrameSocket> {
        Rc::new(ShortFrameSocket {
            fail_at,
            sent: RefCell::default(),
        })
    }
}

impl AsyncStream for ShortFrameSocket {
    fn read_async(&self, _: IOBuffer, _: CompletionOnceCallback) -> i32 {
        panic!("unexpected read");
    }

    fn write_async(&self, buf: IOBuffer, _: CompletionOnceCallback) -> i32 {
        let mut n = buf.len().min(3);
        let mut sent = self.sent.borrow_mut();
        if let Some(fail_at) = self.fail_at {
            n = n.min(fail_at - sent.len());
            if n == 0 {
                return SHORT_FRAME_ERROR;
            }
        }
        buf.slice(..n).with(|b| sent.extend_from_slice(b));
        n as i32
    }

    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        panic!("unexpected half-close");
    }
}

impl StreamSocket for ShortFrameSocket {
    fn close(&self) {}

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }

    fn is_connected(&self) -> bool {
        true
    }
}

impl ssl::ClientSocket for ShortFrameSocket {
    fn read_if_ready(&self, _: IOBuffer, _: CompletionOnceCallback) -> i32 {
        ERR_READ_IF_READY_NOT_IMPLEMENTED
    }

    fn cancel_read_if_ready(&self) -> i32 {
        OK
    }

    fn negotiated_protocol(&self) -> String {
        "h2".to_string()
    }

    fn peer_application_settings(&self) -> Option<Vec<u8>> {
        None
    }

    fn get_ssl_info(&self, _: &mut ssl::Info) -> bool {
        true
    }
}

/// A session without a preface, stepped by hand. Closed on drop.
pub(super) struct WriteTestSession {
    pub(super) s: Rc<Session>,
    pub(super) runner: Rc<ManualRunner>,
}

impl std::ops::Deref for WriteTestSession {
    type Target = Rc<Session>;
    fn deref(&self) -> &Rc<Session> {
        &self.s
    }
}

impl Drop for WriteTestSession {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.s.close();
        }
    }
}

impl WriteTestSession {
    pub(super) fn manual(&self) -> &ManualRunner {
        &self.runner
    }

    pub(super) fn run_next_task(&self) {
        self.runner.run_next_task();
    }

    pub(super) fn run_posted_tasks(&self) {
        self.runner.run_posted_tasks();
    }
}

pub(super) fn write_test_session(conn: Rc<dyn ssl::ClientSocket>, window: i64) -> WriteTestSession {
    let runner = ManualRunner::new();
    let s = Session::new(
        empty_key(),
        ServerProperties::new(),
        SettingsMap::new(),
        runner.clone(),
    );
    s.conn.replace(Some(conn));
    s.session_send_window_size.set(window);
    s.ping_in_flight.set(true);
    // The remaining fields hold Go's zero values.
    s.stream_hi_water_mark.set(0);
    s.max_concurrent_streams.set(0);
    s.stream_initial_send_window_size.set(0);
    s.buffered_spdy_framer
        .replace(Some(Rc::new(BufferedFramer::new(
            1 << 18,
            Rc::new(time_ticks_now),
        ))));
    WriteTestSession { s, runner }
}

/// Go: newStream, which embeds the proxy socket. The caller keeps the socket:
/// dropping it cancels the stream.
pub(super) fn new_stream(
    s: &Session,
    priority: Priority,
    send_window: i64,
    max_recv_window: i64,
) -> (Rc<Stream>, Rc<SpdyProxyClientSocket>) {
    let stream = Stream::new(s.weak_self(), priority, send_window, max_recv_window);
    let socket = SpdyProxyClientSocket::new(s, &stream);
    (stream, socket)
}

/// A stream whose HEADERS have been written, in the given state.
pub(super) fn new_active_stream(
    s: &Session,
    id: u32,
    priority: Priority,
    send_window: i64,
    max_recv_window: i64,
    io_state: StreamState,
) -> (Rc<Stream>, Rc<SpdyProxyClientSocket>) {
    let (stream, socket) = new_stream(s, priority, send_window, max_recv_window);
    stream.stream_id.set(id);
    socket.headers_sent.set(true);
    stream.io_state.set(io_state);
    s.active_streams.borrow_mut().insert(id, stream.clone());
    (stream, socket)
}

fn queue_test_data(
    s: &Session,
    id: u32,
    window: i64,
    data: &[u8],
) -> (Rc<Stream>, Rc<SpdyProxyClientSocket>) {
    let (stream, socket) = new_active_stream(
        s,
        id,
        DEFAULT_PRIORITY,
        window,
        i64::from(STREAM_MAX_RECV_WINDOW_SIZE),
        StreamState::Open,
    );
    stream.send_data(IOBuffer::from_slice(data), SpdySendStatus::MoreDataToSend);
    (stream, socket)
}

/// Go: `r.startRequest(s, priority)` with a nil callback.
pub(super) fn start_request(s: &Rc<Session>, priority: Priority) -> (Rc<StreamRequest>, i32) {
    start_request_with(s, priority, Box::new(|_| {}))
}

pub(super) fn start_request_with(
    s: &Rc<Session>,
    priority: Priority,
    callback: CompletionOnceCallback,
) -> (Rc<StreamRequest>, i32) {
    let request = StreamRequest::new(s.clone());
    let rv = request.start_request(priority, callback);
    (request, rv)
}

/// Go: `r.ReleaseStream().(*Stream)`.
pub(super) fn release_stream(request: &StreamRequest) -> (Rc<Stream>, Rc<SpdyProxyClientSocket>) {
    let socket = request.stream.borrow().clone().expect("no stream");
    assert!(request.release_stream().is_some());
    (socket.spdy_stream().unwrap(), socket)
}

pub(super) fn produce(w: PendingWrite) -> Rc<Buffer> {
    w.frame_producer.produce_buffer()
}

pub(super) fn pending_queue_size(s: &Session, priority: Priority) -> usize {
    s.pending_create_stream_queues.borrow()[priority as usize].size()
}

pub(super) fn is_stream(w: &PendingWrite, stream: &Rc<Stream>) -> bool {
    w.stream.as_ref().is_some_and(|s| Rc::ptr_eq(s, stream))
}

#[test]
fn test_do_write_complete_consumes_short_write_prefix() {
    let data = b"frame payload";
    let frame = wire_framer().serialize_data(&DataIR::new(1, data));
    const WINDOW: i64 = 100;
    for fail_at in std::iter::once(None).chain((0..=frame.len()).map(Some)) {
        let conn = ShortFrameSocket::new(fail_at);
        let s = write_test_session(conn.clone(), WINDOW);
        let (stream, _socket) = queue_test_data(&s, 1, WINDOW, data);
        s.do_write_loop(0);
        assert!(
            s.write_state.get() == WriteState::Idle
                && s.in_flight_write.borrow().is_none()
                && s.in_flight_write_frame_size.get() == 0
                && s.write_queue.is_empty(),
            "fail_at={fail_at:?}: incomplete write loop"
        );
        let sent = fail_at.unwrap_or(frame.len());
        // Go also sees the error that accompanies the last byte. A socket
        // that accepted the whole frame has nothing to report here until
        // the next write.
        let want = if sent == frame.len() {
            OK
        } else {
            SHORT_FRAME_ERROR
        };
        assert_eq!(s.error_on_close.get(), want, "fail_at={fail_at:?}");
        assert_eq!(*conn.sent.borrow(), frame[..sent], "fail_at={fail_at:?}");
        let used = sent.saturating_sub(DATA_FRAME_MINIMUM_SIZE) as i64;
        assert_eq!(
            (
                s.session_send_window_size.get(),
                stream.send_window_size.get()
            ),
            (WINDOW - used, WINDOW - used),
            "fail_at={fail_at:?}"
        );
        // Only a complete frame reaches the stream, whose delegate then posts
        // RunWriteCallback behind the write pump.
        assert_eq!(
            s.manual().len(),
            1 + usize::from(sent == frame.len()),
            "fail_at={fail_at:?}: reported an incomplete frame"
        );
    }
}

#[test]
fn test_do_write_complete_drains_by_net_error() {
    let f = wire_framer();
    for (err, want) in [
        (
            ERR_HTTP2_PROTOCOL_ERROR,
            f.serialize_go_away(&GoAwayIR::new(0, ErrorCode::PROTOCOL_ERROR, b"Write error")),
        ),
        (ERR_CONNECTION_RESET, Vec::new()),
    ] {
        let conn = ShortFrameSocket::new(None);
        let s = write_test_session(conn.clone(), 100);
        let _stream = queue_test_data(&s, 1, 100, b"payload");
        let pending = s.write_queue.dequeue().expect("missing pending write");
        s.in_flight_write_frame_type.set(pending.frame_type);
        s.in_flight_write_stream.replace(pending.stream.clone());
        let in_flight_write = produce(pending);
        s.in_flight_write_frame_size
            .set(in_flight_write.get_remaining_size());
        s.in_flight_write.replace(Some(in_flight_write));
        s.write_state.set(WriteState::DoWriteComplete);
        s.complete_socket_write(err);
        s.do_write_loop(0);
        assert_eq!(s.error_on_close.get(), err);
        assert_eq!(*conn.sent.borrow(), want, "{err}");
    }
}

#[test]
fn test_discard_restores_credit_before_reentrant_enqueue() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 3);
    let (first, _first_socket) = queue_test_data(&s, 1, 3, b"one");
    let (second, _second_socket) = queue_test_data(&s, 3, 3, b"two");
    assert!(
        second.send_stalled_by_flow_control.get(),
        "second stream did not stall"
    );
    s.write_queue.remove_pending_writes_for_stream(&first);
    assert_eq!(first.send_window_size.get(), 3);
    assert_eq!(second.send_window_size.get(), 0);
    assert_eq!(s.session_send_window_size.get(), 0);
    assert!(!second.send_stalled_by_flow_control.get());
    let w = s.write_queue.dequeue().expect("lost reentrant write");
    assert!(
        is_stream(&w, &second) && w.frame_type == FrameType::DATA && s.write_queue.is_empty(),
        "lost reentrant write"
    );
    let buffer = produce(w);
    assert_eq!(
        buffer
            .get_remaining()
            .slice(DATA_FRAME_MINIMUM_SIZE..)
            .to_vec(),
        b"two"
    );
    buffer.discard();
}

#[test]
fn test_remove_writes_for_streams_after() {
    let q = Rc::new(WriteQueue::default());
    let discarded = Rc::new(RefCell::new(Vec::new()));
    for (stream_id, priority) in [
        (0, Priority::Low),
        (3, Priority::Highest),
        (5, Priority::Highest),
        (7, Priority::Low),
    ] {
        let stream = Stream::new(Weak::new(), priority, 0, 0);
        stream.stream_id.set(stream_id);
        if stream_id == 0 {
            let producer = Box::new(HeadersBufferProducer {
                stream: stream.clone(),
            });
            q.enqueue(priority, FrameType::HEADERS, producer, Some(stream));
            continue;
        }
        let id = stream_id as u8;
        let b = Buffer::from_frame(vec![id]);
        let (queue, log) = (Rc::downgrade(&q), discarded.clone());
        b.add_consume_callback(Rc::new(move |size, source| {
            assert_eq!((size, source), (1, ConsumeSource::Discard));
            log.borrow_mut().push(id);
            queue.upgrade().unwrap().enqueue(
                Priority::Highest,
                FrameType::PING,
                SimpleBufferProducer::new(Buffer::from_frame(vec![id])),
                None,
            );
        }));
        q.enqueue(
            priority,
            FrameType::DATA,
            SimpleBufferProducer::new(b),
            Some(stream),
        );
    }
    q.remove_pending_writes_for_streams_after(3);
    assert_eq!(*discarded.borrow(), [5, 7]);
    assert_eq!(q.num_queued_capped_frames.get(), 2);
    let w = q.dequeue().unwrap();
    assert_eq!(
        w.stream.unwrap().stream_id.get(),
        3,
        "first retained stream"
    );
    for &id in discarded.borrow().iter() {
        let w = q.dequeue().expect("lost callback frame");
        assert_eq!(w.frame_type, FrameType::PING);
        assert_eq!(produce(w).get_remaining().to_vec(), [id]);
    }
    assert!(q.is_empty() && q.num_queued_capped_frames.get() == 0);
}

#[test]
fn test_capped_writes_defer_session_drain() {
    let s = write_test_session(ShortFrameSocket::new(None), 100);
    for _ in 0..=SESSION_MAX_QUEUED_CAPPED_FRAMES {
        s.enqueue_session_write(Priority::Highest, FrameType::PING, vec![0]);
    }
    let count = s.write_queue.num_queued_capped_frames.get();
    assert_eq!(count, SESSION_MAX_QUEUED_CAPPED_FRAMES + 1);
    assert_eq!(s.availability_state.get(), AvailabilityState::Available);
    for _ in 0..3 {
        s.enqueue_session_write(Priority::Highest, FrameType::SETTINGS, vec![0]);
    }
    assert!(
        s.availability_state.get() == AvailabilityState::GoingAway
            && s.drain_pending.get()
            && s.write_queue.num_queued_capped_frames.get() == count,
        "overflow failed to make session unavailable before deferred close"
    );
    s.run_posted_tasks();
    assert_eq!(s.availability_state.get(), AvailabilityState::Draining);
    assert_eq!(s.err(), ERR_CONNECTION_CLOSED);
}

#[tokio::test]
async fn test_in_flight_stream_cancellation() {
    on_sequence(|runner| async move {
        let (s, mut server) = pipe_session(&runner, None).await;
        let stream = open_stream(&s, &mut server, 1).await;
        let original = b"kept until the transport finishes";
        let data = IOBuffer::from_slice(original);
        let written = stream.start(|c, done| c.write_async(data.clone(), done));
        server.read_full(FRAME_HEADER_SIZE).await;
        stream.close();
        expect_write(written, ERR_ABORTED).await;
        let retained = s.in_flight_write.borrow().clone().unwrap();
        assert!(
            s.in_flight_write_stream.borrow().is_none()
                && retained.get_remaining_size() == FRAME_HEADER_SIZE + original.len(),
            "cancellation must detach the stream without discarding the frame"
        );
        data.with_mut(|data| data.fill(0));
        assert_eq!(server.read_full(original.len()).await, original);
        server.check_padded_reset(1, ErrorCode::CANCEL).await;
        open_stream(&s, &mut server, 3).await;
    })
    .await;
}

#[test]
fn test_going_away_detaches_pending_and_created_streams() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    s.max_concurrent_streams.set(1);
    let (first, rv) = start_request(&s, DEFAULT_PRIORITY);
    assert_eq!(rv, OK);
    let (cancelled, rv) = start_request(&s, DEFAULT_PRIORITY);
    assert_eq!(rv, ERR_IO_PENDING);
    let (ready, callback) = result_cell();
    let (second, rv) = start_request_with(&s, DEFAULT_PRIORITY, callback);
    assert_eq!(rv, ERR_IO_PENDING);
    let (_, socket) = release_stream(&first);
    let st = TestStream::new(socket);
    let (tx, mut written) = tokio::sync::oneshot::channel();
    st.observe(TestStreamDelegate {
        sent: RefCell::new(Some(tx)),
        received: RefCell::new(None),
    });
    cancelled.cancel_request();

    assert_eq!(s.created_streams.borrow().len(), 1);
    assert_eq!(pending_queue_size(&s, DEFAULT_PRIORITY), 1);
    assert!(
        std::ptr::eq(
            s.pending_create_stream_queues.borrow()[DEFAULT_PRIORITY as usize]
                .front()
                .as_ptr(),
            Rc::as_ptr(&second)
        ),
        "cancelling a queued stream changed the reserved slot"
    );
    (&**s).on_go_away(0, ErrorCode::NO_ERROR, b"");
    assert!(
        s.created_streams.borrow().is_empty()
            && s.get_next_pending_stream_request().is_none()
            && s.write_queue.is_empty()
            && s.availability_state.get() == AvailabilityState::Draining,
        "GOAWAY retained stream requests"
    );
    assert_eq!(written.try_recv(), Ok(ERR_HTTP2_SERVER_REFUSED_STREAM));
    assert_eq!(st.err.get(), ERR_HTTP2_SERVER_REFUSED_STREAM);
    assert!(!st.headers_sent.get());
    assert_eq!(ready.get(), Some(ERR_HTTP2_SERVER_REFUSED_STREAM));
    assert!(second.stream.borrow().is_none() && second.callback.borrow().is_none());
}

#[test]
fn test_last_stream_activates_before_posted_request() {
    let s = write_test_session(ShortFrameSocket::new(None), 100);
    s.stream_hi_water_mark.set(LAST_STREAM_ID);
    s.max_concurrent_streams.set(1);
    let (first, rv) = start_request(&s, DEFAULT_PRIORITY);
    assert_eq!(rv, OK);
    let (result, callback) = result_cell();
    let (next, rv) = start_request_with(&s, DEFAULT_PRIORITY, callback);
    assert_eq!(rv, ERR_IO_PENDING);
    let (last, last_socket) = release_stream(&first);
    last.send_request_headers(
        headerblock::new(&connect_request().headers),
        SpdySendStatus::MoreDataToSend,
    );
    // PumpWriteLoop is already posted when a new slot appears. It
    // exhausts the session's IDs before CompleteStreamRequest can run.
    s.handle_setting(SettingsParameter::MAX_CONCURRENT_STREAMS, 2);
    assert!(
        s.manual().len() == 2
            && next.session.borrow().is_some()
            && pending_queue_size(&s, DEFAULT_PRIORITY) == 0,
        "request was not posted behind the write"
    );
    s.run_posted_tasks();
    assert!(
        s.availability_state.get() == AvailabilityState::GoingAway
            && last.stream_id.get() == LAST_STREAM_ID
            && last_socket.headers_sent.get(),
        "last HEADERS failed to activate the final stream"
    );
    assert!(next.stream.borrow().is_none());
    assert_eq!(result.get(), Some(ERR_FAILED));
}

#[test]
fn test_headers_producer_waits_for_activation_and_reprioritization() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    s.stream_hi_water_mark.set(1);
    let create = |priority| {
        let (stream, socket) = new_stream(&s, priority, 100, 100);
        s.insert_created_stream(stream.clone());
        stream.send_request_headers(
            headerblock::new(&connect_request().headers),
            SpdySendStatus::MoreDataToSend,
        );
        (stream, socket)
    };
    let (first, _first_socket) = create(Priority::Low);
    let (second, second_socket) = create(Priority::Low);
    let (removed, removed_socket) = create(Priority::Highest);
    removed.cancel(ERR_ABORTED);
    assert_eq!(removed_socket.set_priority(Priority::Medium), ERR_ABORTED);
    assert_eq!(second_socket.set_priority(Priority::Medium), OK);
    assert!(
        s.stream_hi_water_mark.get() == 1
            && s.created_streams.borrow().len() == 2
            && s.active_streams.borrow().is_empty(),
        "headers encoded or stream activated while queued"
    );
    for (i, want) in [&second, &first].into_iter().enumerate() {
        let w = s.write_queue.dequeue().expect("missing headers");
        assert!(
            is_stream(&w, want) && want.request_headers.borrow().is_some(),
            "wrong queued stream {i}"
        );
        s.activate_created_stream(want);
        s.insert_activated_stream(want);
        let buffer = produce(w);
        let frame = buffer.get_remaining().to_vec();
        assert!(
            frame.len() >= 9
                && frame[3] == FrameType::HEADERS.0
                && usize::from(frame[8]) == 2 * i + 1
                && want.request_headers.borrow().is_none(),
            "out of order frame {}",
            to_hex(&frame)
        );
        buffer.consume(frame.len());
    }
    assert!(s.write_queue.is_empty(), "cancelled headers were retained");
}

#[test]
fn test_posted_admission_follows_fin_completion() {
    let s = write_test_session(ShortFrameSocket::new(Some(0)), 100);
    s.max_concurrent_streams.set(1);
    let (st, socket) = new_active_stream(
        &s,
        1,
        DEFAULT_PRIORITY,
        100,
        100,
        StreamState::HalfClosedRemote,
    );
    socket
        .end_stream_state
        .set(EndStreamState::EndStreamReceived);
    let (next, rv) = start_request(&s, DEFAULT_PRIORITY);
    assert_eq!(rv, ERR_IO_PENDING);

    // CloseWrite issued a FIN before the automatic END_STREAM task ran.
    // The stream closes during its write callback and releases its slot.
    let completed = Rc::new(Cell::new(false));
    let (done, request) = (completed.clone(), next.clone());
    let rv = socket.close_write_async(Box::new(move |rv| {
        assert_eq!(rv, OK);
        assert!(request.stream.borrow().is_none());
        done.set(true);
    }));
    assert_eq!(rv, ERR_IO_PENDING);
    // This fixture consumes the posted write pump by hand.
    s.manual().tasks.borrow_mut().pop_front();
    let buffer = produce(s.write_queue.dequeue().expect("missing pending write"));
    let size = buffer.get_remaining_size();
    buffer.consume(size);
    s.write_state.set(WriteState::DoWriteComplete);
    st.on_frame_write_complete(FrameType::DATA, size);
    // A FIN has no payload write callback. Only CompleteStreamRequest
    // should be queued after the stream releases its slot.
    assert!(
        completed.get()
            && st.is_closed()
            && next.stream.borrow().is_none()
            && s.manual().len() == 1,
        "stream admission ran inside FIN completion or a redundant task was posted"
    );
    s.run_posted_tasks();
    assert!(
        next.stream.borrow().is_some() && s.manual().len() == 0,
        "stream admission did not resume after completion"
    );
}
