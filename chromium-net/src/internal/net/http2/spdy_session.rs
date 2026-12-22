// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_session.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Multiplexes proxy requests on a Chromium HTTP/2 session.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{
    number_to_string, rand_int_inclusive, time_ticks_now, CircularDeque, DelayedTaskHandle,
    OnceClosure, SingleThreadTaskRunner, TimeDelta, TimeTicks,
};
use crate::internal::net::base::{
    IOBuffer, NetError, ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_CONNECTION_RESET, ERR_FAILED,
    ERR_HTTP2_COMPRESSION_ERROR, ERR_HTTP2_FLOW_CONTROL_ERROR, ERR_HTTP2_FRAME_SIZE_ERROR,
    ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY, ERR_HTTP2_PROTOCOL_ERROR, ERR_HTTP2_STREAM_CLOSED,
    ERR_HTTP_1_1_REQUIRED, ERR_IO_PENDING, ERR_NETWORK_CHANGED, ERR_SOCKET_NOT_CONNECTED,
    ERR_TIMED_OUT, ERR_UNEXPECTED, OK,
};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::spdy::{
    AlpsDecoder, AlpsError, Buffer, BufferProducer, BufferedFramer, ConsumeSource, Priority,
    PriorityDependencies, SimpleBufferProducer, NUM_PRIORITIES,
};
use crate::internal::net::ssl;
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, SettingsParameter, DEFAULT_HEADER_TABLE_SIZE,
    DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, FLAG_END_STREAM, FLAG_PADDED,
};
use crate::internal::quiche::http2::{
    FrameBuilder, FramerError, GoAwayIR, HeadersIR, SettingsMap, DATA_FRAME_MINIMUM_SIZE,
    ENABLE_CONNECT_PROTOCOL, RST_STREAM_FRAME_SIZE,
};
use crate::internal::url::{checked_https_origin, scheme_host_port_from_url, SchemeHostPort, GURL};

pub(super) const MAX_FRAME_CHUNK_SIZE: usize = 16 * 1024 - DATA_FRAME_MINIMUM_SIZE;
pub(super) const INITIAL_MAX_CONCURRENT_STREAMS: usize = 100;
pub const YIELD_AFTER_BYTES_READ: i32 = 32 * 1024;
pub const YIELD_AFTER_DURATION: TimeDelta = TimeDelta::from_milliseconds(20);
pub(super) const FIRST_STREAM_ID: u32 = 1;
pub(super) const LAST_STREAM_ID: u32 = 0x7fffffff;
pub(super) const SESSION_MAX_QUEUED_CAPPED_FRAMES: usize = 10000;
pub(super) const CONNECTION_AT_RISK_OF_LOSS_TIME: TimeDelta = TimeDelta::from_seconds(10);

pub(super) const READ_BUFFER_SIZE: usize = 8 * 1024;
pub(super) const HUNG_INTERVAL: TimeDelta = TimeDelta::from_seconds(10);
pub(super) const MAX_CONCURRENT_STREAM_LIMIT: u32 = 256;
pub(super) const TIME_TO_BUFFER_SMALL_WINDOW_UPDATES: TimeDelta = TimeDelta::from_seconds(5);

pub(super) fn is_spdy_setting_at_default_initial_value(
    setting_id: SettingsParameter,
    value: u32,
) -> bool {
    match setting_id {
        SettingsParameter::HEADER_TABLE_SIZE => value == DEFAULT_HEADER_TABLE_SIZE,
        SettingsParameter::ENABLE_PUSH => value == 1,
        SettingsParameter::MAX_CONCURRENT_STREAMS => false,
        SettingsParameter::INITIAL_WINDOW_SIZE => value == DEFAULT_INITIAL_WINDOW_SIZE,
        SettingsParameter::MAX_FRAME_SIZE => value == DEFAULT_MAX_FRAME_SIZE,
        SettingsParameter::MAX_HEADER_LIST_SIZE => false,
        ENABLE_CONNECT_PROTOCOL => value == 0,
        _ => false,
    }
}

pub(super) fn map_framer_error_to_net_error(err: FramerError) -> NetError {
    match err {
        FramerError::NoError => OK,
        FramerError::InvalidControlFrame => ERR_HTTP2_PROTOCOL_ERROR,
        FramerError::ControlPayloadTooLarge => ERR_HTTP2_FRAME_SIZE_ERROR,
        FramerError::DecompressFailure
        | FramerError::HpackIndexVarintError
        | FramerError::HpackNameLengthVarintError
        | FramerError::HpackValueLengthVarintError
        | FramerError::HpackNameTooLong
        | FramerError::HpackValueTooLong
        | FramerError::HpackNameHuffmanError
        | FramerError::HpackValueHuffmanError
        | FramerError::HpackMissingDynamicTableSizeUpdate
        | FramerError::HpackInvalidIndex
        | FramerError::HpackInvalidNameIndex
        | FramerError::HpackDynamicTableSizeUpdateNotAllowed
        | FramerError::HpackInitialDynamicTableSizeUpdateIsAboveLowWaterMark
        | FramerError::HpackDynamicTableSizeUpdateIsAboveAcknowledgedSetting
        | FramerError::HpackTruncatedBlock
        | FramerError::HpackFragmentTooLong
        | FramerError::HpackCompressedHeaderSizeExceedsLimit => ERR_HTTP2_COMPRESSION_ERROR,
        FramerError::StopProcessing => ERR_HTTP2_COMPRESSION_ERROR,
        FramerError::InvalidPadding => ERR_HTTP2_PROTOCOL_ERROR,
        FramerError::InvalidDataFrameFlags => ERR_HTTP2_PROTOCOL_ERROR,
        FramerError::UnexpectedFrame => ERR_HTTP2_PROTOCOL_ERROR,
        FramerError::InternalFramerError => ERR_HTTP2_PROTOCOL_ERROR,
        FramerError::InvalidControlFrameSize => ERR_HTTP2_FRAME_SIZE_ERROR,
        FramerError::InvalidStreamID => ERR_HTTP2_PROTOCOL_ERROR,
        FramerError::OversizedPayload => ERR_HTTP2_FRAME_SIZE_ERROR,
        FramerError::LastError => ERR_HTTP2_PROTOCOL_ERROR,
    }
}

pub(super) fn map_net_error_to_go_away_status(err: NetError) -> ErrorCode {
    match err {
        OK => ErrorCode::NO_ERROR,
        ERR_HTTP2_PROTOCOL_ERROR => ErrorCode::PROTOCOL_ERROR,
        ERR_HTTP2_FLOW_CONTROL_ERROR => ErrorCode::FLOW_CONTROL_ERROR,
        ERR_HTTP2_FRAME_SIZE_ERROR => ErrorCode::FRAME_SIZE_ERROR,
        ERR_HTTP2_COMPRESSION_ERROR => ErrorCode::COMPRESSION_ERROR,
        ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY => ErrorCode::INADEQUATE_SECURITY,
        _ => ErrorCode::PROTOCOL_ERROR,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(super) enum AvailabilityState {
    Available = 0,
    GoingAway = 1,
    Draining = 2,
}

/// The part of the network sequence that a session uses (Go: the interface
/// of its runner field). Tests substitute a manual queue.
pub(super) trait SessionRunner {
    fn post_task(&self, task: OnceClosure) -> bool;
    fn post_cancelable_delayed_task(
        &self,
        task: OnceClosure,
        delay: TimeDelta,
    ) -> DelayedTaskHandle;
}

impl SessionRunner for SingleThreadTaskRunner {
    fn post_task(&self, task: OnceClosure) -> bool {
        (**self).post_task(task)
    }

    fn post_cancelable_delayed_task(
        &self,
        task: OnceClosure,
        delay: TimeDelta,
    ) -> DelayedTaskHandle {
        SingleThreadTaskRunner::post_cancelable_delayed_task(self, task, delay)
    }
}

pub(super) type StreamQueues = [CircularDeque<Weak<StreamRequest>>; NUM_PRIORITIES];
pub(super) type SendStallQueues = [CircularDeque<u32>; NUM_PRIORITIES];

/// Session takes ownership of an already-negotiated HTTP/2 connection.
/// The client's task runner owns both pumps and all posted callbacks.
///
/// Any call into a socket, a stream delegate or a request callback can
/// re-enter the session, so its state is kept in cells that are never
/// borrowed across such a call. Posted tasks and socket completions refer to
/// the session weakly, as C++ binds weak pointers; its pool keeps it until
/// the transport is closed.
pub struct Session {
    pub(super) spdy_session_key: SessionKey,
    pool: RefCell<Weak<SessionPool>>,
    properties: Rc<ServerProperties>,
    pub(super) conn: RefCell<Option<Rc<dyn ssl::ClientSocket>>>,
    pub(super) read_buffer: RefCell<Option<IOBuffer>>,
    pub(super) stream_hi_water_mark: Cell<u32>,
    pub(super) pending_create_stream_queues: RefCell<StreamQueues>,
    pub(super) active_streams: RefCell<BTreeMap<u32, Rc<Stream>>>,
    pub(super) created_streams: RefCell<Vec<Rc<Stream>>>,

    pub(super) write_queue: WriteQueue,
    pub(super) in_flight_write: RefCell<Option<Rc<Buffer>>>,
    pub(super) in_flight_write_frame_type: Cell<FrameType>,
    pub(super) in_flight_write_frame_size: Cell<usize>,
    pub(super) in_flight_write_stream: RefCell<Option<Rc<Stream>>>,

    pub(super) buffered_spdy_framer: RefCell<Option<Rc<BufferedFramer>>>,
    pub(super) availability_state: Cell<AvailabilityState>,
    pub(super) read_state: Cell<ReadState>,
    pub(super) write_state: Cell<WriteState>,
    pub(super) error_on_close: Cell<NetError>,
    pub(super) error_on_unavailable: Cell<NetError>,
    pub(super) initial_settings: SettingsMap,
    pub(super) deprecate_http2_priorities: Cell<bool>,
    pub(super) settings_frame_received: Cell<bool>,
    pub(super) max_concurrent_streams: Cell<usize>,

    pub(super) ping_in_flight: Cell<bool>,
    pub(super) next_ping_id: Cell<u64>,
    pub(super) last_read_time: Cell<TimeTicks>,
    pub(super) check_ping_status_timer: RefCell<Option<DelayedTaskHandle>>,

    pub(super) session_send_window_size: Cell<i64>,
    pub(super) session_recv_window_size: Cell<i64>,
    pub(super) session_unacked_recv_window_bytes: Cell<i64>,
    pub(super) last_recv_window_update: Cell<TimeTicks>,
    pub(super) stream_initial_send_window_size: Cell<i64>,
    pub(super) max_header_table_size: u32,
    pub(super) stream_max_recv_window_size: Cell<i64>,
    pub(super) stream_send_unstall_queue: RefCell<SendStallQueues>,
    pub(super) support_websocket: Cell<bool>,
    pub(super) time_func: RefCell<Rc<dyn Fn() -> TimeTicks>>,
    pub(super) priority_dependency_state: RefCell<PriorityDependencies>,
    pub(super) accept_ch_entries_received_via_alps: RefCell<HashMap<SchemeHostPort, Vec<u8>>>,

    pub(super) runner: Rc<dyn SessionRunner>,
    pub(super) transport_closed: Cell<bool>,
    pub(super) waiting_for_read: Cell<bool>,
    pub(super) drain_pending: Cell<bool>,
    pub(super) drain_timer: RefCell<Option<DelayedTaskHandle>>,

    weak_self: Weak<Session>,
}

impl Session {
    pub(super) fn new(
        key: SessionKey,
        properties: Rc<ServerProperties>,
        initial_settings: SettingsMap,
        runner: Rc<dyn SessionRunner>,
    ) -> Rc<Session> {
        let setting = |id| initial_settings.get(&id).copied().unwrap_or(0);
        let max_header_table_size = setting(SettingsParameter::HEADER_TABLE_SIZE);
        let stream_max_recv_window_size = setting(SettingsParameter::INITIAL_WINDOW_SIZE);
        Rc::new_cyclic(|weak| Session {
            spdy_session_key: key,
            pool: RefCell::new(Weak::new()),
            properties,
            conn: RefCell::new(None),
            read_buffer: RefCell::new(None),
            stream_hi_water_mark: Cell::new(FIRST_STREAM_ID),
            pending_create_stream_queues: RefCell::default(),
            active_streams: RefCell::default(),
            created_streams: RefCell::default(),
            write_queue: WriteQueue::default(),
            in_flight_write: RefCell::new(None),
            in_flight_write_frame_type: Cell::new(FrameType::DATA),
            in_flight_write_frame_size: Cell::new(0),
            in_flight_write_stream: RefCell::new(None),
            buffered_spdy_framer: RefCell::new(None),
            availability_state: Cell::new(AvailabilityState::Available),
            read_state: Cell::new(ReadState::DoRead),
            write_state: Cell::new(WriteState::Idle),
            error_on_close: Cell::new(OK),
            error_on_unavailable: Cell::new(OK),
            initial_settings,
            deprecate_http2_priorities: Cell::new(false),
            settings_frame_received: Cell::new(false),
            max_concurrent_streams: Cell::new(INITIAL_MAX_CONCURRENT_STREAMS),
            ping_in_flight: Cell::new(false),
            next_ping_id: Cell::new(1),
            last_read_time: Cell::new(time_ticks_now()),
            check_ping_status_timer: RefCell::new(None),
            session_send_window_size: Cell::new(0),
            session_recv_window_size: Cell::new(0),
            session_unacked_recv_window_bytes: Cell::new(0),
            last_recv_window_update: Cell::new(time_ticks_now()),
            stream_initial_send_window_size: Cell::new(i64::from(DEFAULT_INITIAL_WINDOW_SIZE)),
            max_header_table_size,
            stream_max_recv_window_size: Cell::new(i64::from(stream_max_recv_window_size)),
            stream_send_unstall_queue: RefCell::default(),
            support_websocket: Cell::new(false),
            time_func: RefCell::new(Rc::new(time_ticks_now)),
            priority_dependency_state: RefCell::default(),
            accept_ch_entries_received_via_alps: RefCell::default(),
            runner,
            transport_closed: Cell::new(false),
            waiting_for_read: Cell::new(false),
            drain_pending: Cell::new(false),
            drain_timer: RefCell::new(None),
            weak_self: weak.clone(),
        })
    }

    pub(super) fn self_rc(&self) -> Rc<Session> {
        self.weak_self
            .upgrade()
            .expect("SpdySession used while it is being destroyed")
    }

    pub(super) fn weak_self(&self) -> Weak<Session> {
        self.weak_self.clone()
    }

    /// Posts `task` bound to a weak reference to the session.
    pub(super) fn post_task(&self, task: impl FnOnce(&Session) + 'static) {
        self.runner.post_task(self.bind_weak(task));
    }

    pub(super) fn bind_weak(&self, task: impl FnOnce(&Session) + 'static) -> OnceClosure {
        let weak = self.weak_self();
        Box::new(move || {
            if let Some(session) = weak.upgrade() {
                task(&session);
            }
        })
    }

    pub(super) fn time_now(&self) -> TimeTicks {
        let time_func = self.time_func.borrow().clone();
        time_func()
    }

    pub(super) fn conn(&self) -> Rc<dyn ssl::ClientSocket> {
        self.conn
            .borrow()
            .clone()
            .expect("SpdySession is not initialized")
    }

    pub(super) fn framer(&self) -> Rc<BufferedFramer> {
        self.buffered_spdy_framer
            .borrow()
            .clone()
            .expect("SpdySession is not initialized")
    }

    pub(super) fn pool(&self) -> Option<Rc<SessionPool>> {
        self.pool.borrow().upgrade()
    }

    pub(super) fn active_stream(&self, stream_id: u32) -> Option<Rc<Stream>> {
        self.active_streams.borrow().get(&stream_id).cloned()
    }

    pub(super) fn is_in_flight_write_stream(&self, stream: &Stream) -> bool {
        self.in_flight_write_stream
            .borrow()
            .as_ref()
            .is_some_and(|s| std::ptr::eq(Rc::as_ptr(s), stream))
    }

    pub(super) fn initialize_with_socket(
        &self,
        conn: Rc<dyn ssl::ClientSocket>,
        pool: &Weak<SessionPool>,
    ) {
        self.conn.replace(Some(conn));
        self.initialize_internal(pool);
    }

    fn num_streams(&self) -> usize {
        self.active_streams.borrow().len() + self.created_streams.borrow().len()
    }

    pub(super) fn is_active(&self) -> bool {
        self.num_streams() != 0
    }

    pub(super) fn is_send_stalled(&self) -> bool {
        self.session_send_window_size.get() == 0
    }

    pub(super) fn parse_alps(&self) -> i32 {
        let Some(data) = self.conn().peer_application_settings() else {
            return OK;
        };
        let mut alps_decoder = AlpsDecoder::new();
        let code = alps_decoder.decode(&data);
        if code != AlpsError::AlpsNoError {
            self.do_drain_session(
                ERR_HTTP2_PROTOCOL_ERROR,
                &format!("Error parsing ALPS: {}", number_to_string(code as i32)),
            );
            return ERR_HTTP2_PROTOCOL_ERROR;
        }
        for setting in alps_decoder.settings().in_order() {
            self.handle_setting(setting.parameter, setting.value);
        }
        let mut entries = self.accept_ch_entries_received_via_alps.borrow_mut();
        for entry in alps_decoder.accept_ch() {
            let scheme_host_port = scheme_host_port_from_url(&GURL::new(&entry.origin));
            let serialized = scheme_host_port.serialize();
            if serialized.is_empty() || entry.origin != serialized.as_bytes() {
                continue;
            }
            entries
                .entry(scheme_host_port)
                .or_insert_with(|| entry.value.clone());
        }
        OK
    }

    /// The value the server sent for the origin, or an empty one.
    pub fn get_accept_ch_via_alps(&self, scheme_host_port: &SchemeHostPort) -> Vec<u8> {
        self.accept_ch_entries_received_via_alps
            .borrow()
            .get(scheme_host_port)
            .cloned()
            .unwrap_or_default()
    }

    pub(super) fn enqueue_stream_write(
        &self,
        stream: &Rc<Stream>,
        frame_type: FrameType,
        producer: Box<dyn BufferProducer>,
    ) {
        self.enqueue_write(
            stream.priority.get(),
            frame_type,
            producer,
            Some(stream.clone()),
        );
    }

    pub(super) fn confirm_handshake(&self) -> i32 {
        match self.availability_state.get() {
            AvailabilityState::GoingAway => ERR_FAILED,
            AvailabilityState::Draining => ERR_CONNECTION_CLOSED,
            // SSLClientSocketImpl::ConfirmHandshake returns OK outside TLS early
            // data. Proxy sockets do not enable 0-RTT, including TLS False Start.
            AvailabilityState::Available => OK,
        }
    }

    pub(super) fn create_headers(
        &self,
        stream_id: u32,
        priority: Priority,
        flags: u8,
        block: HttpHeaderBlock,
    ) -> Vec<u8> {
        self.maybe_send_preface_ping();
        let spdy_priority = priority.spdy_priority();
        let has_priority = true;
        let mut weight = 0;
        let mut parent_stream_id = 0;
        let mut exclusive = false;
        self.priority_dependency_state
            .borrow_mut()
            .on_stream_creation(
                stream_id,
                spdy_priority,
                &mut parent_stream_id,
                &mut weight,
                &mut exclusive,
            );

        let mut headers = HeadersIR::new(stream_id, block);
        headers.has_priority = has_priority;
        headers.weight = weight;
        headers.parent_stream_id = parent_stream_id;
        headers.exclusive = exclusive;
        headers.fin = flags & FLAG_END_STREAM != 0;
        self.framer().serialize_frame(&headers)
    }

    pub(super) fn create_data_buffer(
        &self,
        stream_id: u32,
        data: IOBuffer,
        mut flags: u8,
    ) -> Option<Rc<Buffer>> {
        if self.availability_state.get() == AvailabilityState::Draining {
            return None;
        }
        let stream = self
            .active_stream(stream_id)
            .expect("DATA for a stream that is not active");
        let mut effective_len = data.len();
        if effective_len > MAX_FRAME_CHUNK_SIZE {
            effective_len = MAX_FRAME_CHUNK_SIZE;
        }
        let stream_send_window_size = stream.send_window_size.get();
        let send_stalled_by_stream = stream_send_window_size <= 0;
        let send_stalled_by_session = self.is_send_stalled();
        if send_stalled_by_stream {
            stream.send_stalled_by_flow_control.set(true);
            self.queue_send_stalled_stream(&stream);
            return None;
        }
        if effective_len as i64 > stream_send_window_size {
            effective_len = stream_send_window_size as usize;
        }
        if send_stalled_by_session {
            stream.send_stalled_by_flow_control.set(true);
            self.queue_send_stalled_stream(&stream);
            return None;
        }
        if effective_len as i64 > self.session_send_window_size.get() {
            effective_len = self.session_send_window_size.get() as usize;
        }
        if effective_len < data.len() {
            flags &= !FLAG_END_STREAM;
        }
        if effective_len > 0 {
            self.maybe_send_preface_ping();
        }
        let framer = self.framer();
        let frame = data
            .slice(..effective_len)
            .with(|data| framer.create_data_frame(stream_id, data, flags));
        let data_buffer = Buffer::from_frame(frame);
        if effective_len != 0 {
            self.decrease_send_window_size(effective_len as i64);
            let weak = self.weak_self();
            data_buffer.add_consume_callback(Rc::new(
                move |consume_size, consume_source: ConsumeSource| {
                    if let Some(session) = weak.upgrade() {
                        session.on_write_buffer_consumed(
                            effective_len,
                            consume_size,
                            consume_source,
                        );
                    }
                },
            ));
        }
        Some(data_buffer)
    }

    pub(super) fn update_stream_priority(
        &self,
        stream: &Rc<Stream>,
        old_priority: Priority,
        new_priority: Priority,
    ) {
        self.write_queue
            .change_priority_of_writes_for_stream(stream, old_priority, new_priority);
        let stream_id = stream.stream_id.get();
        if stream_id == 0 {
            return;
        }
        // kAvoidH2Reprioritization is disabled in this revision.
        let updates = self
            .priority_dependency_state
            .borrow_mut()
            .on_stream_update(stream_id, new_priority.spdy_priority());
        for u in updates {
            self.enqueue_priority_frame(u.id, u.parent_stream_id, u.weight, u.exclusive);
        }
    }

    pub(super) fn get_ssl_info(&self, info: &mut ssl::Info) -> bool {
        self.conn().get_ssl_info(info)
    }

    pub(super) fn close_active_stream(&self, stream_id: u32, status: i32) {
        let Some(stream) = self.active_stream(stream_id) else {
            return;
        };
        self.close_active_stream_iterator(&stream, status);
    }

    pub(super) fn close_created_stream(&self, stream: &Rc<Stream>, status: i32) {
        let created = self
            .created_streams
            .borrow()
            .iter()
            .any(|s| Rc::ptr_eq(s, stream));
        if !created {
            return;
        }
        self.close_created_stream_iterator(stream, status);
    }

    pub(super) fn reset_stream(&self, stream_id: u32, err: i32) {
        let Some(stream) = self.active_stream(stream_id) else {
            return;
        };
        self.reset_stream_iterator(&stream, err);
    }

    pub(super) fn is_stream_active(&self, stream_id: u32) -> bool {
        self.active_streams.borrow().contains_key(&stream_id)
    }

    pub(super) fn send_stream_window_update(&self, stream_id: u32, delta_window_size: u32) {
        let Some(stream) = self.active_stream(stream_id) else {
            return;
        };
        self.send_window_update_frame(stream_id, delta_window_size, stream.priority.get());
    }

    pub(super) fn close_session_on_error(&self, err: NetError, description: &str) {
        self.do_drain_session(err, description);
    }

    pub(super) fn make_unavailable(&self, err: i32) {
        if self.availability_state.get() == AvailabilityState::Available {
            self.availability_state.set(AvailabilityState::GoingAway);
            self.error_on_unavailable.set(err);
            if let Some(pool) = self.pool() {
                pool.make_session_unavailable(self);
            }
        }
    }

    pub(super) fn start_going_away(&self, last: u32, err: i32) {
        while let Some(pending_request) = self.get_next_pending_stream_request() {
            pending_request.on_request_complete_failure(err);
        }
        for stream in self.active_in_order() {
            if stream.stream_id.get() > last && self.is_stream_active(stream.stream_id.get()) {
                self.close_active_stream_iterator(&stream, err);
            }
        }
        loop {
            let stream = self.created_streams.borrow().first().cloned();
            let Some(stream) = stream else {
                break;
            };
            self.close_created_stream_iterator(&stream, err);
        }
        self.write_queue
            .remove_pending_writes_for_streams_after(last);
        self.maybe_finish_going_away();
    }

    pub(super) fn maybe_finish_going_away(&self) {
        if self.availability_state.get() == AvailabilityState::GoingAway && !self.is_active() {
            self.do_drain_session(OK, "Finished going away");
        }
    }

    pub(super) fn has_acceptable_transport_security(&self) -> bool {
        let mut info = ssl::Info::default();
        if !self.get_ssl_info(&mut info) {
            panic!("SpdySession: missing SSL info");
        }
        if ssl::connection_status_to_version(info.connection_status) < ssl::CONNECTION_VERSION_TLS12
        {
            return false;
        }
        ssl::is_tls_cipher_suite_allowed_by_http2(ssl::connection_status_to_cipher_suite(
            info.connection_status,
        ))
    }

    pub(super) fn initialize_internal(&self, pool: &Weak<SessionPool>) {
        self.session_send_window_size
            .set(i64::from(DEFAULT_INITIAL_WINDOW_SIZE));
        self.session_recv_window_size
            .set(i64::from(DEFAULT_INITIAL_WINDOW_SIZE));
        let max_header_list_size = self
            .initial_settings
            .get(&SettingsParameter::MAX_HEADER_LIST_SIZE)
            .copied()
            .unwrap_or(0);
        let framer = BufferedFramer::new(max_header_list_size, self.time_func.borrow().clone());
        framer.update_header_decoder_table_size(self.max_header_table_size);
        self.buffered_spdy_framer.replace(Some(Rc::new(framer)));
        self.send_initial_data();
        self.pool.replace(pool.clone());

        // Bootstrap the read loop after the preface write has been posted.
        self.post_task(|s| s.pump_read_loop(OK));
    }

    pub(super) fn try_create_stream(
        &self,
        request: &StreamRequest,
    ) -> Result<Rc<SpdyProxyClientSocket>, i32> {
        if self.availability_state.get() == AvailabilityState::GoingAway {
            return Err(ERR_FAILED);
        }
        if self.availability_state.get() == AvailabilityState::Draining {
            return Err(ERR_CONNECTION_CLOSED);
        }
        if self.num_streams() < self.max_concurrent_streams.get() {
            return self.create_stream(request);
        }

        let priority = request.priority.get();
        self.pending_create_stream_queues.borrow_mut()[priority as usize]
            .push_back(request.weak_self());
        Err(ERR_IO_PENDING)
    }

    pub(super) fn create_stream(
        &self,
        request: &StreamRequest,
    ) -> Result<Rc<SpdyProxyClientSocket>, i32> {
        if self.availability_state.get() == AvailabilityState::GoingAway {
            return Err(ERR_FAILED);
        }
        if self.availability_state.get() == AvailabilityState::Draining {
            return Err(ERR_CONNECTION_CLOSED);
        }
        if !self.conn().is_connected() {
            self.do_drain_session_async(
                ERR_CONNECTION_CLOSED,
                "Tried to create SPDY stream for a closed socket connection.",
            );
            return Err(ERR_CONNECTION_CLOSED);
        }

        let stream = Stream::new(
            self.weak_self(),
            request.priority.get(),
            self.stream_initial_send_window_size.get(),
            self.stream_max_recv_window_size.get(),
        );
        let socket = SpdyProxyClientSocket::new(self, &stream);
        self.insert_created_stream(stream);
        Ok(socket)
    }

    pub(super) fn cancel_stream_request(&self, request: &StreamRequest) -> bool {
        let priority = request.priority.get();
        let queue = &mut self.pending_create_stream_queues.borrow_mut()[priority as usize];
        for i in 0..queue.size() {
            if std::ptr::eq(queue.at(i).as_ptr(), request) {
                queue.erase(i);
                return true;
            }
        }
        false
    }

    pub(super) fn get_next_pending_stream_request(&self) -> Option<Rc<StreamRequest>> {
        for queue in self
            .pending_create_stream_queues
            .borrow_mut()
            .iter_mut()
            .rev()
        {
            while !queue.empty() {
                // A dropped request has already left the queue.
                if let Some(pending_request) = queue.pop_front().upgrade() {
                    return Some(pending_request);
                }
            }
        }
        None
    }

    pub(super) fn process_pending_stream_requests(&self) {
        // Retain the size_t subtraction: when SETTINGS lowers the limit
        // below the number of streams, post all waiters. CompleteStreamRequest
        // rechecks the limit and can queue them again.
        let max_requests_to_process = self
            .max_concurrent_streams
            .get()
            .wrapping_sub(self.num_streams());
        for _ in 0..max_requests_to_process {
            let Some(pending_request) = self.get_next_pending_stream_request() else {
                break;
            };
            let pending_request = Rc::downgrade(&pending_request);
            self.runner.post_task(Box::new(move || {
                if let Some(pending_request) = pending_request.upgrade() {
                    complete_stream_request(&pending_request);
                }
            }));
        }
    }

    // A stream obtained from the active map or created set corresponds to
    // the iterator overloads. Closing a stream can release queued buffers.
    pub(super) fn close_active_stream_iterator(&self, stream: &Rc<Stream>, status: i32) {
        let stream_id = stream.stream_id.get();
        self.active_streams.borrow_mut().remove(&stream_id);
        self.priority_dependency_state
            .borrow_mut()
            .on_stream_destruction(stream_id);
        self.delete_stream(stream, status);
        if !self.is_active() {
            self.maybe_finish_going_away();
        }
    }

    pub(super) fn close_created_stream_iterator(&self, stream: &Rc<Stream>, status: i32) {
        self.erase_created_stream(stream);
        self.delete_stream(stream, status);
    }

    fn erase_created_stream(&self, stream: &Rc<Stream>) {
        // `stream` keeps it alive past the borrow.
        self.created_streams
            .borrow_mut()
            .retain(|s| !Rc::ptr_eq(s, stream));
    }

    pub(super) fn reset_stream_iterator(&self, stream: &Rc<Stream>, err: i32) {
        let error_code = match err {
            ERR_FAILED => ErrorCode::INTERNAL_ERROR,
            ERR_ABORTED => ErrorCode::CANCEL,
            ERR_HTTP2_FLOW_CONTROL_ERROR => ErrorCode::FLOW_CONTROL_ERROR,
            ERR_TIMED_OUT => ErrorCode::REFUSED_STREAM,
            ERR_HTTP2_STREAM_CLOSED => ErrorCode::STREAM_CLOSED,
            _ => ErrorCode::PROTOCOL_ERROR,
        };
        let stream_id = stream.stream_id.get();
        let priority = stream.priority.get();
        self.enqueue_reset_stream_frame(stream_id, priority, error_code);
        let Some(stream) = self.active_stream(stream_id) else {
            return;
        };
        self.close_active_stream_iterator(&stream, err);
    }

    pub(super) fn enqueue_reset_stream_frame(&self, id: u32, priority: Priority, code: ErrorCode) {
        let mut rst_frame = self.framer().create_rst_stream(id, code);
        if self.session_send_window_size.get() >= 72 {
            const NON_PADDING_SIZE: usize = DATA_FRAME_MINIMUM_SIZE + RST_STREAM_FRAME_SIZE;
            let Ok(n) = rand_int_inclusive(None, 48, 72) else {
                self.abort(ERR_UNEXPECTED);
                return;
            };
            let padding_length = n as usize - NON_PADDING_SIZE;
            let expected_length = NON_PADDING_SIZE + padding_length;
            let mut builder = FrameBuilder::new(expected_length);
            builder.begin_new_frame_with_length(
                FrameType::DATA,
                FLAG_END_STREAM | FLAG_PADDED,
                id,
                padding_length,
            );
            builder.write_uint8((padding_length - 1) as u8);
            let padding = vec![0; padding_length - 1];
            builder.write_bytes(&padding);
            builder.begin_new_frame_with_length(FrameType::RST_STREAM, 0, id, 4);
            builder.write_uint32(code.0);
            rst_frame = builder.take();
            self.decrease_send_window_size(padding_length as i64);
        }
        self.enqueue_session_write(priority, FrameType::RST_STREAM, rst_frame);
    }

    pub(super) fn enqueue_priority_frame(
        &self,
        stream_id: u32,
        dependency_id: u32,
        weight: i32,
        exclusive: bool,
    ) {
        let frame = self
            .framer()
            .create_priority(stream_id, dependency_id, weight, exclusive);
        self.enqueue_write(
            Priority::Highest,
            FrameType::PRIORITY,
            SimpleBufferProducer::new(Buffer::from_frame(frame)),
            None,
        );
    }

    pub(super) fn get_new_stream_id(&self) -> u32 {
        let id = self.stream_hi_water_mark.get();
        self.stream_hi_water_mark.set(id + 2);
        id
    }

    pub(super) fn enqueue_session_write(
        &self,
        priority: Priority,
        frame_type: FrameType,
        frame: Vec<u8>,
    ) {
        if self.write_queue.num_queued_capped_frames.get() > SESSION_MAX_QUEUED_CAPPED_FRAMES {
            self.do_drain_session_async(ERR_CONNECTION_CLOSED, "Exceeded max queued capped frames");
            return;
        }
        let buffer = Buffer::from_frame(frame);
        self.enqueue_write(
            priority,
            frame_type,
            SimpleBufferProducer::new(buffer),
            None,
        );
    }

    pub(super) fn enqueue_write(
        &self,
        priority: Priority,
        frame_type: FrameType,
        producer: Box<dyn BufferProducer>,
        stream: Option<Rc<Stream>>,
    ) {
        if self.availability_state.get() == AvailabilityState::Draining {
            producer.discard();
            return;
        }
        self.write_queue
            .enqueue(priority, frame_type, producer, stream);
        self.maybe_post_write_loop();
    }

    pub(super) fn insert_created_stream(&self, stream: Rc<Stream>) {
        self.created_streams.borrow_mut().push(stream);
    }

    pub(super) fn activate_created_stream(&self, stream: &Rc<Stream>) {
        stream.stream_id.set(self.get_new_stream_id());
        self.erase_created_stream(stream);
    }

    pub(super) fn insert_activated_stream(&self, stream: &Rc<Stream>) {
        self.active_streams
            .borrow_mut()
            .insert(stream.stream_id.get(), stream.clone());
    }

    pub(super) fn delete_stream(&self, stream: &Rc<Stream>, err: i32) {
        if self.is_in_flight_write_stream(stream) {
            self.in_flight_write_stream.replace(None);
        }
        self.write_queue.remove_pending_writes_for_stream(stream);
        stream.on_close(err);
        if self.availability_state.get() == AvailabilityState::Available {
            self.process_pending_stream_requests();
        }
    }

    pub(super) fn do_drain_session(&self, err: NetError, description: &str) {
        if self.availability_state.get() == AvailabilityState::Draining {
            return;
        }
        self.make_unavailable(err);
        if err == ERR_HTTP_1_1_REQUIRED {
            let pair = &self.spdy_session_key.host_port_pair;
            self.properties.set_http11_required(
                &checked_https_origin(&pair.host, pair.port),
                &self.spdy_session_key.network_anonymization_key,
            );
        }

        // A failure of the host socket itself has no writable peer.
        if err != OK
            && err != ERR_ABORTED
            && err != ERR_NETWORK_CHANGED
            && err != ERR_SOCKET_NOT_CONNECTED
            && err != ERR_HTTP_1_1_REQUIRED
            && err != ERR_CONNECTION_CLOSED
            && err != ERR_CONNECTION_RESET
        {
            let goaway_ir = GoAwayIR::new(
                0,
                map_net_error_to_go_away_status(err),
                description.as_bytes(),
            );
            let frame = self.framer().serialize_frame(&goaway_ir);
            self.enqueue_session_write(Priority::Highest, FrameType::GO_AWAY, frame);
        }

        self.availability_state.set(AvailabilityState::Draining);
        self.error_on_close.set(err);
        if err != OK {
            self.start_going_away(0, err);
        }
        self.maybe_post_write_loop();
        self.on_drain();
    }

    pub(super) fn do_drain_session_async(&self, err: NetError, description: &'static str) {
        if self.availability_state.get() == AvailabilityState::Draining || self.drain_pending.get()
        {
            return;
        }
        self.make_unavailable(err);
        self.drain_pending.set(true);
        self.post_task(move |s| s.do_drain_session(err, description));
    }

    /// ActiveStreamMap is a std::map keyed by stream ID. Both a SETTINGS
    /// window change and a GOAWAY can synchronously enqueue further writes.
    pub(super) fn active_in_order(&self) -> Vec<Rc<Stream>> {
        self.active_streams.borrow().values().cloned().collect()
    }
}

/// The request keeps its session alive, so a waiter whose session has closed
/// in the meantime is told so.
pub(super) fn complete_stream_request(pending_request: &StreamRequest) {
    let session = pending_request.session.borrow().clone();
    let Some(session) = session else {
        return;
    };

    match session.try_create_stream(pending_request) {
        Ok(stream) => pending_request.on_request_complete_success(stream),
        Err(ERR_IO_PENDING) => {}
        Err(rv) => pending_request.on_request_complete_failure(rv),
    }
}
