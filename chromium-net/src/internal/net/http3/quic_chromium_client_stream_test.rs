// Rust translation of internal/net/http3/quic_chromium_client_stream_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::io;
use std::ops::Deref;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll};

use super::quic_session_pool_test::test_session_alias_key;
use super::*;
use crate::internal::base::{OnceClosure, SingleThreadTaskExecutor, SingleThreadTaskRunner};
use crate::internal::net::base::{
    CompletionOnceCallback, IOBuffer, ERR_ABORTED, ERR_CONNECTION_CLOSED, ERR_INVALID_RESPONSE, ERR_IO_PENDING,
    ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED, ERR_QUIC_PROTOCOL_ERROR, OK,
};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::spdy::{HeadersCallback, QUICClientStream};
use crate::internal::net::ssl;
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::quic::core::http::{ControlStreamVisitor, RequestSequencer, StreamVisitor};
use crate::internal::quiche::quic::core::qpack::{self, DecodedHeadersVisitor, QuicHeaderList};
use crate::internal::quiche::quic::core::{
    self as quic_core, http as qh, ClientApplication, HostDatagram, HostDatagramConn, QuicError, StreamReadState,
    StreamRequest as _,
};
use crate::internal::testutil::headerblock;
use crate::internal::url::{checked_https_origin, SchemeHostPort};

/// Header-only tests advance the same FIFO explicitly to inspect a
/// stream both before and after its posted callbacks.
#[derive(Default)]
struct ManualRunner {
    tasks: RefCell<VecDeque<OnceClosure>>,
}

impl PostTask for ManualRunner {
    fn post_task(&self, task: OnceClosure) -> bool {
        self.tasks.borrow_mut().push_back(task);
        true
    }
}

/// `&Session{conn: new(core.Session), h3: newTestSpdySession(max), runner: &manualRunner{}}`
pub(super) struct TestSession {
    s: Rc<Session>,
    runner: Rc<ManualRunner>,
}

impl Deref for TestSession {
    type Target = Rc<Session>;
    fn deref(&self) -> &Rc<Session> {
        &self.s
    }
}

impl TestSession {
    pub(super) fn new(max: u64) -> TestSession {
        let runner = Rc::new(ManualRunner::default());
        let s = Session::new(new_transport(), Weak::new(), test_session_alias_key(443), None, runner.clone());
        s.h3.set_max_inbound_header_list_size(max);
        s.h3.initialize(None, None);
        TestSession { s, runner }
    }

    fn pending_tasks(&self) -> usize {
        self.runner.tasks.borrow().len()
    }

    fn run_posted_tasks(&self) {
        loop {
            let task = self.runner.tasks.borrow_mut().pop_front();
            let Some(task) = task else {
                return;
            };
            task();
        }
    }
}

/// The unread end of net.Pipe: a write never completes, and nothing arrives.
struct BlockedDatagram;

impl HostDatagram for BlockedDatagram {
    fn poll_send(&mut self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_recv(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
}

pub(super) fn blocked_datagram() -> HostDatagramConn {
    HostDatagramConn { io: Box::new(BlockedDatagram), local_addr: None, remote_addr: None }
}

thread_local! {
    static STOPPED_EXECUTOR: SingleThreadTaskExecutor = SingleThreadTaskExecutor::new();
}

fn stopped_task_runner() -> Rc<SingleThreadTaskRunner> {
    STOPPED_EXECUTOR.with(|executor| executor.task_runner())
}

fn new_transport() -> Rc<quic_core::Session> {
    let runner = stopped_task_runner();
    let pool = quic_core::QuicSessionPool::new(ServerProperties::new());
    pool.runner.replace(Some(runner.clone()));
    let cfg = ssl::NativeClientContext::new(&runner, Some(ssl::new_naive_config_service()), None)
        .new_quic_crypto_config(HashSet::new())
        .for_server("proxy.example", 443);
    let key = test_session_alias_key(443).session_key;
    quic_core::QuicSessionPool::new_client_session(Some(&pool), blocked_datagram(), key, false, cfg.as_ref()).unwrap()
}

/// Header-only fixtures keep an initialized transport for the handle's
/// FIN and connection state, without starting a TLS handshake.
pub(super) fn new_test_client_stream(s: &Rc<Session>) -> Rc<Stream> {
    let c = new_transport();
    c.initialize(Some(s.clone())).unwrap();
    let st = Stream::new(s, c.open_static_stream(0).unwrap());
    st.create_handle();
    // The transport stays open for as long as the test runs.
    std::mem::forget(c);
    st
}

pub(super) fn activate_test_stream(s: &Session, st: &Rc<Stream>) {
    s.active.borrow_mut().insert(st.raw.id(), st.clone());
}

fn fields(pairs: &[(&str, &str)]) -> QuicHeaderList {
    QuicHeaderList { headers: headerblock::headers(pairs), ..QuicHeaderList::default() }
}

/// A nil callback: the operation has to finish synchronously.
fn no_headers() -> HeadersCallback {
    Box::new(|_, rv| panic!("unexpected header callback {rv}"))
}

fn no_completion() -> CompletionOnceCallback {
    Box::new(|rv| panic!("unexpected completion {rv}"))
}

fn header(block: &HttpHeaderBlock, name: &str) -> String {
    String::from_utf8(headerblock::get(&headerblock::consolidated(block), name.as_bytes())).unwrap()
}

impl Stream {
    /// `st.h3 = qh.NewSpdyStream(s.h3, id, transport, st)`
    fn replace_decoder(self: &Rc<Stream>, id: u64, transport: Rc<dyn RequestSequencer>) {
        let visitor: Weak<dyn StreamVisitor> = Rc::downgrade(&(self.clone() as Rc<dyn StreamVisitor>));
        self.h3.replace(qh::SpdyStream::new(&self.session.h3, id, transport, visitor));
    }
}

#[test]
fn test_perform_action_on_active_streams() {
    let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
    let [first, second, late] = [(); 3].map(|()| new_test_client_stream(&s));
    s.active.borrow_mut().extend([(0, first.clone()), (4, second.clone())]);
    let count = Cell::new(0);
    s.perform_action_on_active_streams(|_| {
        count.set(count.get() + 1);
        false
    });
    assert_eq!(count.get(), 1, "action ran after early exit");
    let seen = RefCell::new(Vec::new());
    s.perform_action_on_active_streams(|stream| {
        s.active.borrow_mut().remove(&0);
        s.active.borrow_mut().remove(&4);
        s.active.borrow_mut().insert(8, late.clone());
        seen.borrow_mut().push(stream.clone());
        true
    });
    let seen = seen.into_inner();
    assert!(
        seen.len() == 2 && Rc::ptr_eq(&seen[0], &first) && Rc::ptr_eq(&seen[1], &second),
        "callbacks must run once per stream active at entry"
    );
}

#[track_caller]
pub(super) fn check_stream_state(stream: &Stream, want_connected: bool, want_idle: bool) {
    let connected = stream.is_open();
    let idle = connected && !stream.has_bytes_to_read();
    assert_eq!((connected, idle), (want_connected, want_idle), "stream {}", stream.raw.id());
}

#[test]
fn test_completed_preamble_handle() {
    let s = TestSession::new(256 << 10);
    // The first GET has finished, but the proxy still owns its handle.
    // A second GOAWAY may lower the boundary to that very stream ID.
    let st = new_test_client_stream(&s);
    activate_test_stream(&s, &st);
    st.read_eof.set(true);
    st.write_closed.set(true);
    check_stream_state(&st, true, true);
    assert!(s.h3.on_http3_go_away(4) && !s.can_open_stream(), "first GOAWAY");
    check_stream_state(&st, true, true);
    assert!(s.h3.on_http3_go_away(0), "second GOAWAY");
    check_stream_state(&st, false, false);

    let s = TestSession::new(256 << 10);
    let st = new_test_client_stream(&s);
    activate_test_stream(&s, &st);
    st.read_eof.set(true);
    st.write_closed.set(true);
    st.on_read_side_closed();
    check_stream_state(&st, false, false);
    let st = new_test_client_stream(&s);
    activate_test_stream(&s, &st);
    s.err.set(ERR_ABORTED);
    s.notify_all_streams_of_error(s.err.get());
    check_stream_state(&st, false, false);
}

#[test]
fn test_detached_handle_writes() {
    let s = TestSession::new(256 << 10);
    let st = new_test_client_stream(&s);
    st.on_error(ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED);
    // WriteHeaders on a detached handle returns zero. The saved error
    // surfaces on the read, while a body writer sees it immediately.
    assert_eq!(st.write_headers(HttpHeaderBlock::new(), false), OK);
    let (response, rv) = st.read_initial_headers(no_headers());
    assert!(response.is_none() && rv == ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED, "{rv}");
    let rv = st.write_stream_data(IOBuffer::from_slice(b"data"), false, no_completion());
    assert_eq!(rv, ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED);
}

#[test]
fn test_detached_socket_does_not_close_decoder() {
    for read in [true, false] {
        let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
        let st = new_test_client_stream(&s);
        activate_test_stream(&s, &st);
        s.h3.on_http3_go_away(0);
        assert_eq!(st.handle_err.get(), ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED);
        // A transport reset can follow GOAWAY. The old proxy handle
        // must not run OnClose on the detached stream.
        st.write_closed.set(true);
        st.read_eof.set(true);
        if read {
            assert_eq!(st.read_body(IOBuffer::new(1), no_completion()), st.handle_err.get());
        } else {
            QUICClientStream::close(&*st);
        }
        assert!(
            !st.stream_closed.get() && s.active.borrow().contains_key(&st.raw.id()),
            "proxy access closed a detached stream"
        );
        st.on_read_side_closed();
        assert!(st.stream_closed.get() && s.active.borrow().is_empty(), "decoder did not close on its own reset");
    }
}

#[test]
fn test_body_callbacks_on_handle_detach() {
    let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
    let st = new_test_client_stream(&s);
    st.replace_decoder(0, Rc::new(HeaderTransport::default()));
    let h3 = st.h3();
    h3.on_headers_decoded(fields(&[(":status", "200")]), false);
    st.handle_read_result(Ok(()));
    assert_eq!(st.read_initial_headers(no_headers()).1, OK);
    // A notification can be spurious. It must neither complete the
    // callback nor reissue ReadBody, which treats a reset as EOF.
    let buf = IOBuffer::from_slice(b"x");
    let calls = Rc::new(Cell::new(0));
    let (counter, reader) = (calls.clone(), Rc::downgrade(&st));
    let rv = st.read_body(
        buf.clone(),
        Box::new(move |rv| {
            assert_eq!(rv, ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED);
            assert!(reader.upgrade().unwrap().read_body_buffer.borrow().is_empty(), "retained body buffer");
            counter.set(counter.get() + 1);
        }),
    );
    assert_eq!(rv, ERR_IO_PENDING);
    st.on_data_available();
    s.run_posted_tasks();
    assert!(calls.get() == 0 && buf.with(|b| b == b"x"), "spurious data notification completed the read");
    st.on_error(ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED);
    s.run_posted_tasks();
    assert_eq!(calls.get(), 1, "detaching the handle did not run the pending callback");
    // The decoder remains alive for the mandatory QPACK acknowledgment.
    // Neither a decoded trailer nor DATA may post a new handle callback.
    h3.on_data_frame_payload(0..4);
    st.on_body_available();
    h3.on_headers_decoded(fields(&[("x-tail", "1")]), false);
    assert!(
        h3.trailers_decompressed() && s.pending_tasks() == 0,
        "late trailers should be decoded without a posted notification"
    );
    st.on_headers_unblocked(Ok(()));
    s.run_posted_tasks();
    assert_eq!(calls.get(), 1, "decoder reawakened a detached handle");
}

#[test]
fn test_posted_stream_callbacks() {
    let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
    let order = Rc::new(RefCell::new(String::new()));
    let open = |id: u64| {
        let st = new_test_client_stream(&s);
        st.replace_decoder(id, Rc::new(HeaderTransport { body: b"body".to_vec(), ..HeaderTransport::default() }));
        let order = order.clone();
        let on_headers: HeadersCallback = Box::new(move |response, rv| {
            let event = match (id, rv) {
                (0, OK) if response.is_some() => "headers ",
                (4, ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED) => "close ",
                _ => panic!("stream {id}: {rv}"),
            };
            order.borrow_mut().push_str(event);
        });
        assert_eq!(st.read_initial_headers(on_headers).1, ERR_IO_PENDING, "unexpected synchronous response");
        st
    };
    let (accepted, rejected) = (open(0), open(4));
    let buf = IOBuffer::new(4);
    let (body, events) = (buf.clone(), order.clone());
    let rv = accepted.read_body(
        buf,
        Box::new(move |rv| {
            assert!(rv == 4 && body.with(|b| b == b"body"), "body {rv}");
            events.borrow_mut().push_str("body");
        }),
    );
    assert_eq!(rv, ERR_IO_PENDING);
    for st in [&accepted, &rejected] {
        st.h3().on_headers_decoded(fields(&[(":status", "200")]), false);
        st.h3().on_data_frame_payload(0..4);
        st.handle_read_result(Ok(()));
    }
    rejected.on_error(ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED);
    // DeliverInitialHeaders posts the body notification after this marker.
    let events = order.clone();
    s.runner.post_task(Box::new(move || events.borrow_mut().push_str("marker ")));
    assert!(
        order.borrow().is_empty()
            && accepted.read_headers_callback.borrow().is_some()
            && rejected.read_headers_callback.borrow().is_some(),
        "read completed before dispatching posted callbacks"
    );
    s.run_posted_tasks();
    assert_eq!(*order.borrow(), "headers close marker body");
    assert!(accepted.headers_delivered.get() && !rejected.headers_delivered.get());
}

#[derive(Default)]
struct HeaderTransport {
    session: Weak<Session>,
    fin: Cell<bool>,
    resets: RefCell<Vec<u64>>,
    decoder: RefCell<Vec<u8>>,
    /// The bytes behind the DATA ranges given to the decoder.
    body: Vec<u8>,
}

impl RequestSequencer for HeaderTransport {
    fn peek_region(&self, _: u64, region: &mut Vec<u8>) -> Result<(), QuicError> {
        region.clear();
        Ok(())
    }
    fn copy_body(&self, offset: u64, dst: &mut [u8]) -> bool {
        dst.copy_from_slice(&self.body[offset as usize..][..dst.len()]);
        true
    }
    fn mark_consumed(&self, _: u64) {}
    fn read_state(&self) -> StreamReadState {
        StreamReadState { sequencer_closed: self.fin.get(), fin_received: self.fin.get(), reset: false }
    }
    fn reset_with_error(&self, code: u64) {
        if self.resets.borrow().is_empty() {
            if let Some(session) = self.session.upgrade() {
                session.maybe_bundle_opportunistically();
            }
        }
        self.resets.borrow_mut().push(code);
    }
}

impl qpack::StreamWriter for HeaderTransport {
    type Error = QuicError;
    type Flusher = ();
    fn write_or_buffer_data(&self, data: &[u8], _: bool) -> Result<(), QuicError> {
        self.decoder.borrow_mut().extend_from_slice(data);
        Ok(())
    }
    fn buffered_data_bytes(&self) -> u64 {
        0
    }
    fn scoped_packet_flusher(&self) {}
}

#[test]
fn test_initial_header_reset_order() {
    // The ARM64 client sends one transport reset, but every ResetWithError
    // before FIN emits another QPACK cancellation. The size check precedes
    // the base stream's field check and Chromium's response validation.
    let status = (":status", "200");
    let invalid = ("x", "\n");
    for (name, list, too_big, fin, first, count) in [
        ("size", vec![status], true, false, qh::HEADERS_TOO_LARGE, 1),
        ("size and status", vec![], true, false, qh::HEADERS_TOO_LARGE, 2),
        ("size and value", vec![status, invalid], true, false, qh::HEADERS_TOO_LARGE, 2),
        ("value and status", vec![invalid], false, false, qh::BAD_APPLICATION_PAYLOAD, 2),
        ("size, value and status", vec![invalid], true, false, qh::HEADERS_TOO_LARGE, 3),
        ("size and status after FIN", vec![], true, true, qh::HEADERS_TOO_LARGE, 2),
    ] {
        let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
        let transport = Rc::new(HeaderTransport {
            session: Rc::downgrade(&s),
            fin: Cell::new(fin),
            ..HeaderTransport::default()
        });
        let decoder = s.h3.decoder().unwrap();
        decoder.set_stream_sender_delegate(Rc::new(qpack::SendStream::new(
            transport.clone(),
            qh::QPACK_DECODER_STREAM,
        )));
        let st = new_test_client_stream(&s);
        st.replace_decoder(4, transport.clone());
        st.h3().on_headers_decoded(fields(&list), too_big);
        let resets = transport.resets.borrow();
        assert!(
            s.pending_tasks() == 0
                && !st.headers_delivered.get()
                && st.h3().reset_code.get() == first
                && resets.len() == count
                && resets[0] == first,
            "{name}: reset {:#x}, calls {resets:x?}, notifications {}",
            st.h3().reset_code.get(),
            s.pending_tasks()
        );
        assert!(resets[1..].iter().all(|code| *code == qh::BAD_APPLICATION_PAYLOAD), "{name}: {resets:x?}");
        if !fin {
            assert_eq!(*transport.decoder.borrow(), [0x03, 0x44], "{name}: first control frame bundled");
        }
        decoder.flush_decoder_stream();
        let mut want = Vec::new();
        if !fin {
            want.push(0x03);
            want.resize(1 + count, 0x44);
        }
        assert_eq!(*transport.decoder.borrow(), want, "{name}");
    }
}

#[test]
fn test_initial_response_headers() {
    let ok = (":status", "200");
    for (name, first, reset, interim, response) in [
        ("missing", vec![("x", "200")], true, false, ""),
        ("invalid", vec![(":status", "ok")], true, false, ""),
        ("duplicate", vec![ok, ok], true, false, ""),
        ("mixed-case", vec![ok, ("X-Upper", "1")], true, false, ""),
        ("differing length", vec![ok, ("content-length", "1"), ("content-length", "2")], true, false, ""),
        ("same length", vec![ok, ("content-length", "1"), ("content-length", "1")], false, false, "200"),
        ("switch", vec![(":status", "101")], true, false, ""),
        ("continue", vec![(":status", "100")], false, true, ""),
        ("processing", vec![(":status", "102")], false, true, ""),
        ("early hints", vec![(":status", "103"), ("link", "</resource>")], false, true, "103"),
        ("auth", vec![(":status", "407")], false, false, "407"),
    ] {
        let s = TestSession::new(256 << 10);
        let st = new_test_client_stream(&s);
        st.replace_decoder(0, Rc::new(HeaderTransport::default()));
        let h3 = st.h3();
        let emit = |list: &[(&str, &str)]| {
            h3.on_headers_decoded(fields(list), false);
            if h3.reset_code.get() == 0 {
                st.handle_read_result(Ok(()));
            }
            s.run_posted_tasks();
        };
        emit(&first);
        if reset {
            assert_eq!(h3.reset_code.get(), qh::BAD_APPLICATION_PAYLOAD, "{name}");
            assert!(st.initial_headers.borrow().is_none(), "{name}");
            continue;
        }
        assert!(h3.reset_code.get() == 0 && h3.finished_reading_headers() != interim, "{name}");
        let r = Rc::new(RefCell::new((None, ERR_IO_PENDING)));
        let result = r.clone();
        let rv = st.read_initial_headers(Box::new(move |h, rv| drop(result.replace((h, rv)))));
        if rv.1 != ERR_IO_PENDING {
            r.replace(rv);
        }
        let status = || r.borrow().0.as_ref().map_or(String::new(), |r| header(r, ":status"));
        if response.is_empty() {
            assert!(r.borrow().1 == ERR_IO_PENDING && r.borrow().0.is_none(), "{name}: expected pending read");
        } else {
            assert_eq!((r.borrow().1, status().as_str()), (OK, response), "{name}");
        }
        if interim {
            // QuicProxyClientSocket issues ReadInitialHeaders once. A 103
            // wakes this read before final response headers are available.
            emit(&[ok]);
            let want = if response.is_empty() { "200" } else { response };
            assert_eq!((r.borrow().1, status().as_str()), (OK, want), "{name}");
            assert!(h3.finished_reading_headers(), "{name}");
        }
    }
}

#[test]
fn test_zero_rtt_rejection_without_alps() {
    let limit = |n| qh::serialize_settings_frame(&qh::SettingsFrame::from([(qh::SETTINGS_MAX_FIELD_SECTION_SIZE, n)]));
    for rejected in [false, true] {
        let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
        assert!(s.resume_application_state(&limit(512)), "failed to restore cached SETTINGS");
        if rejected {
            s.on_zero_rtt_rejected();
        }
        // No ALPS extension. Omission of the cached limit in SETTINGS is
        // only permitted when the peer rejected early data.
        assert_eq!(s.h3.on_settings_frame(&qh::SettingsFrame::new()), rejected, "{:?}", s.h3.err());
        if !rejected {
            assert_eq!(s.h3.err().unwrap().code, qh::HTTP_ZERO_RTT_RESUMPTION_SETTINGS_MISMATCH);
        }
    }

    // The ALPS callback must also preserve a rejection already reported
    // by TLS. A reduced limit uses a different error code.
    let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
    assert!(s.resume_application_state(&limit(512)), "failed to restore cached SETTINGS");
    s.on_zero_rtt_rejected();
    assert_eq!(s.on_alps_data(&limit(511)), "error parsing setting");
    assert_eq!(s.h3.err().unwrap().code, qh::HTTP_ZERO_RTT_REJECTION_SETTINGS_MISMATCH);
}

#[test]
fn test_alps_only_client_hints_and_origins() {
    let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
    let hints = qh::AcceptCHFrame {
        entries: [
            ("https://proxy.example", "first"),
            ("https://proxy.example", "duplicate"),
            ("https://EXAMPLE.org", "not canonical"),
            ("https://a.example:443", "default port"),
            ("https://a.example/", "has path"),
            ("https://b.example:8443", "with port"),
            ("invalid", "invalid"),
            ("custom://proxy.example:443", "unregistered"),
        ]
        .map(|(origin, value)| qh::AcceptCHPair { origin: origin.into(), value: value.into() })
        .into(),
    };
    s.on_accept_ch_frame(hints.clone());
    assert!(
        s.accept_ch_entries_received_via_alps.borrow().is_empty(),
        "client hints accepted from control stream"
    );
    s.on_accept_ch_frame_received_via_alps(hints);
    assert_eq!(s.accept_ch_entries_received_via_alps.borrow().len(), 2);
    assert_eq!(s.get_accept_ch_via_alps(&checked_https_origin("proxy.example", 443)), b"first");
    assert_eq!(s.get_accept_ch_via_alps(&checked_https_origin("b.example", 8443)), b"with port");
    let origins = |list: &[String]| qh::OriginFrame { origins: list.iter().map(|s| s.clone().into()).collect() };
    s.on_origin_frame(origins(
        &[
            "https://proxy.example",
            "https://PROXY.EXAMPLE:443",
            "https://example.org/path",
            "invalid",
            "custom://example.org:443",
        ]
        .map(String::from),
    ));
    let want = SchemeHostPort { scheme: "https".into(), host: "proxy.example".into(), port: 443 };
    assert_eq!(*s.received_origins.borrow(), HashSet::from([want]));
    let list: Vec<_> = (0..25).map(|i| format!("https://a-{i}.example")).collect();
    s.on_origin_frame(origins(&list));
    assert_eq!(s.received_origins.borrow().len(), 20);
}

#[test]
fn test_initial_headers_before_or_after_read() {
    for (pending, with_hints) in [(false, false), (false, true), (true, false), (true, true)] {
        let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
        let st = new_test_client_stream(&s);
        assert!(st.read_headers_callback.borrow().is_none(), "headers requested before ReadInitialHeaders");
        st.replace_decoder(4, Rc::new(HeaderTransport::default()));
        let response: Rc<RefCell<(Option<HttpHeaderBlock>, i32)>> = Rc::new(RefCell::new((None, OK)));
        if pending {
            let result = response.clone();
            let (r, rv) = st.read_initial_headers(Box::new(move |h, rv| drop(result.replace((h, rv)))));
            assert!(
                r.is_none() && rv == ERR_IO_PENDING && st.read_headers_callback.borrow().is_some(),
                "read did not enter pending state: {rv}"
            );
        }
        let emit = |code: &str, marker: &str| {
            let early = || code == "200" && !with_hints && response.borrow().0.is_some();
            st.h3().on_headers_decoded(fields(&[(":status", code), ("x-sequence", marker)]), false);
            assert!(!early(), "final response delivered inside the decoder");
            st.handle_read_result(Ok(()));
            assert!(!early(), "final response delivered before yielding to the task runner");
            s.run_posted_tasks();
        };
        emit("100", "continue");
        if with_hints {
            emit("103", "first");
            emit("103", "second");
        }
        emit("200", "final");
        if !pending {
            assert!(response.borrow().0.is_none(), "unrequested headers were delivered");
            response.replace(st.read_initial_headers(no_headers()));
        }
        let (response, rv) = response.take();
        assert!(
            rv == OK && st.read_headers_callback.borrow().is_none() && st.headers_delivered.get() != with_hints,
            "pending {pending} hints {with_hints} error {rv}"
        );
        let response = response.unwrap();
        if with_hints {
            assert_eq!((header(&response, ":status"), header(&response, "x-sequence")), ("103".into(), "first".into()));
            let early_hints: Vec<_> = st.early_hints.borrow().iter().map(|h| header(h, "x-sequence")).collect();
            assert_eq!(early_hints, ["second"], "103 responses lost their original order");
            assert_eq!(header(st.initial_headers.borrow().as_ref().unwrap(), ":status"), "200");
            for marker in ["second", "final"] {
                let (next, rv) = st.read_initial_headers(no_headers());
                assert_eq!((header(&next.unwrap(), "x-sequence").as_str(), rv), (marker, OK));
            }
        } else {
            assert_eq!((header(&response, ":status"), header(&response, "x-sequence")), ("200".into(), "final".into()));
        }
    }
}

#[test]
fn test_deliver_empty_initial_headers() {
    for pending in [false, true] {
        let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
        let st = new_test_client_stream(&s);
        let calls = Rc::new(RefCell::new(Vec::new()));
        if pending {
            let results = calls.clone();
            let (_, rv) = st.read_initial_headers(Box::new(move |_, rv| results.borrow_mut().push(rv)));
            assert_eq!(rv, ERR_IO_PENDING, "empty request unexpectedly completed");
        }
        st.initial_headers_arrived.set(true);
        st.initial_headers.replace(Some(HttpHeaderBlock::new()));
        let notified = st.clone();
        s.runner.post_task(Box::new(move || notified.notify_handle_of_initial_headers_available()));
        s.run_posted_tasks();
        assert!(s.pending_tasks() == 0 && st.headers_delivered.get() == pending);
        if !pending {
            calls.borrow_mut().push(st.read_initial_headers(no_headers()).1);
        }
        assert!(*calls.borrow() == [ERR_INVALID_RESPONSE] && st.headers_delivered.get(), "pending={pending} {calls:?}");
        st.invoke_callbacks_on_close();
        assert_eq!(calls.borrow().len(), 1);
    }
}

#[test]
fn test_stream_request_states() {
    let request = StreamRequest::new(Weak::new());
    assert_eq!(request.start_request(no_completion()), ERR_CONNECTION_CLOSED, "disconnected request");
    assert_eq!(request.next_state.get(), StreamRequestState::None);
    assert_eq!(request.do_wait_for_confirmation(), OK, "proxy required an extra confirmation");
    assert_eq!(request.next_state.get(), StreamRequestState::WaitForConfirmationComplete);
    assert_eq!(request.do_loop(ERR_CONNECTION_CLOSED), ERR_CONNECTION_CLOSED);
    assert_eq!(request.next_state.get(), StreamRequestState::None, "failed confirmation entered stream allocation");
    assert_eq!(request.do_wait_for_confirmation_complete(OK), OK);
    assert_eq!(request.next_state.get(), StreamRequestState::RequestStream);
    let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
    let stream = new_test_client_stream(&s);
    request.stream.replace(Some(stream.clone()));
    request.next_state.set(StreamRequestState::RequestStreamComplete);
    assert!(
        request.do_loop(OK) == OK
            && request.next_state.get() == StreamRequestState::None
            && Rc::ptr_eq(&request.release_stream(), &stream)
            && request.stream.borrow().is_none(),
        "completed stream was not released exactly once"
    );
}

#[test]
fn test_stream_request_failure_is_posted() {
    let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
    for cancel in [true, false] {
        let h = s.create_handle();
        let result = Rc::new(Cell::new(OK));
        let r = StreamRequest::new(Rc::downgrade(&h));
        let out = result.clone();
        r.callback.replace(Some(Box::new(move |rv| out.set(rv))));
        h.stream_request.replace(Some(r.clone()));
        r.on_request_complete_failure(QuicError::Net(ERR_CONNECTION_CLOSED));
        assert!(result.get() == OK && s.pending_tasks() == 1, "failure reentered the closing session");
        if cancel {
            h.cancel_request();
        }
        s.run_posted_tasks();
        assert_eq!(result.get(), if cancel { OK } else { ERR_CONNECTION_CLOSED }, "cancel {cancel}");
    }
}

struct FinalHeaderTransport {
    base: HeaderTransport,
    wire: Vec<u8>,
    offset: Cell<u64>,
}

impl RequestSequencer for FinalHeaderTransport {
    fn peek_region(&self, n: u64, region: &mut Vec<u8>) -> Result<(), QuicError> {
        region.clear();
        if n < self.wire.len() as u64 {
            region.extend_from_slice(&self.wire[n as usize..]);
        } else if self.read_state().sequencer_closed {
            return Err(QuicError::Eof);
        }
        Ok(())
    }
    fn copy_body(&self, offset: u64, dst: &mut [u8]) -> bool {
        self.base.copy_body(offset, dst)
    }
    fn mark_consumed(&self, n: u64) {
        self.offset.set(self.offset.get() + n);
    }
    fn read_state(&self) -> StreamReadState {
        let fin = self.base.fin.get();
        let sequencer_closed = fin && self.offset.get() == self.wire.len() as u64;
        StreamReadState { fin_received: fin, sequencer_closed, reset: false }
    }
    fn reset_with_error(&self, code: u64) {
        self.base.reset_with_error(code);
    }
}

/// An oversized 103 resets the stream during the header decoder callback.
/// The same input can also end the stream before a final response arrives.
#[test]
fn test_informational_fin_during_reset() {
    for status in [0xd8, 0xd9] {
        for max in [41, 42] {
            for fin in [false, true] {
                let s = TestSession::new(max);
                let stream = new_test_client_stream(&s);
                stream.replace_decoder(
                    4,
                    Rc::new(FinalHeaderTransport {
                        base: HeaderTransport { fin: Cell::new(fin), ..HeaderTransport::default() },
                        wire: vec![1, 3, 0, 0, status],
                        offset: Cell::new(0),
                    }),
                );
                let h3 = stream.h3();
                let result = h3.on_data_available();
                assert!(matches!(result, Ok(()) | Err(QuicError::Eof)), "{result:?}");
                let context = format!("status {status:#x} max {max} FIN {fin}: reset {:#x}", h3.reset_code.get());
                assert_eq!(h3.reset_code.get() == qh::HEADERS_TOO_LARGE, max == 41, "{context}");
                if status == 0xd8 && fin {
                    let code = s.h3.err().map(|err| err.code);
                    assert_eq!(code, Some(qh::HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM), "{context}");
                } else {
                    assert!(s.h3.err().is_none(), "{context}: {:?}", s.h3.err());
                }
            }
        }
    }
}

#[test]
fn test_handle_read_state_at_detach() {
    for fin_before in [false, true] {
        let s = TestSession::new(QUIC_MAX_HEADER_LIST_SIZE);
        let st = new_test_client_stream(&s);
        let transport = Rc::new(HeaderTransport::default());
        st.replace_decoder(0, transport.clone());
        st.h3().on_headers_decoded(fields(&[(":status", "200")]), false);
        // IsClosed can already be true before the packet loop delivers its
        // final OnDataAvailable call. GOAWAY can also precede that FIN.
        transport.fin.set(fin_before);
        assert_eq!(st.is_done_reading(), fin_before, "wrong live read state");
        st.on_error(ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED);
        transport.fin.set(true);
        s.run_posted_tasks();
        assert_eq!(st.is_done_reading(), fin_before, "lost saved read state");
        let want = if fin_before { 0 } else { ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED };
        assert_eq!(st.read_body(IOBuffer::new(1), no_completion()), want, "FIN before detaching {fin_before}");
    }
}

/// Rust only: the errors that Go leaves wrapped inside a ProtocolError.
#[test]
fn test_net_error_of_transport_failure() {
    for (err, want) in [
        (QuicError::Net(ERR_CONNECTION_CLOSED), ERR_CONNECTION_CLOSED),
        (QuicError::Closed, ERR_ABORTED),
        (QuicError::Canceled, ERR_ABORTED),
        (QuicError::Eof, ERR_QUIC_PROTOCOL_ERROR),
        (quic_core::ConnectionError::new(quic_core::QUIC_PROOF_INVALID, "proof").into(), ERR_QUIC_PROTOCOL_ERROR),
    ] {
        assert_eq!(net_error(&err), want, "{err:?}");
    }
}
