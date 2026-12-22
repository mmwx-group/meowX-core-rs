// Rust translation of internal/quiche/quic/core/http/quic_spdy_session_test.go (naiveproxy-go e610e492).

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::super::qpack::{QuicHeaderList, StreamWriter};
use super::super::{HttpStreamPriority, QuicError, StreamReadState};
use super::quic_receive_control_stream_test::{require_session_error, ControlInput};
use super::*;
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::testutil::headerblock;

pub(super) fn new_test_spdy_session(max: u64) -> Rc<SpdySession> {
    let s = SpdySession::new();
    s.set_max_inbound_header_list_size(max);
    s.initialize(None, None);
    s
}

#[derive(Default)]
struct DatagramRecorder {
    calls: RefCell<Vec<(u64, Vec<u8>)>>,
}

impl Http3DatagramVisitor for DatagramRecorder {
    fn on_http3_datagram(&self, id: u64, payload: &[u8]) {
        self.calls.borrow_mut().push((id, payload.to_vec()));
    }
}

#[test]
fn test_http_datagram_dispatch() {
    let s = new_test_spdy_session(1 << 18);
    let invalid = unhex("c000000040000000"); // 1 << 30
    let unreachable = |_: u64| -> Option<Rc<SpdyStream>> { panic!("unexpected stream lookup") };
    s.on_datagram_received(&invalid, &unreachable);
    assert!(!s.supports_h3_datagram() && s.err().is_none(), "inspected datagram before negotiation");
    assert!(
        s.on_settings_frame(&SettingsFrame::from([(SETTINGS_H3_DATAGRAM, 1)])) && s.supports_h3_datagram(),
        "missing negotiated datagram support {:?}",
        s.err()
    );
    let o = HeaderObserver::new();
    let stream = o.new_stream(&s, 4);
    let rec = Rc::new(DatagramRecorder::default());
    stream.datagram_visitor.replace(Some(rec.clone()));
    let ids = RefCell::new(Vec::new());
    let find = |id: u64| {
        ids.borrow_mut().push(id);
        (id == stream.id).then(|| stream.clone())
    };
    for d in [&[][..], &[0x40], &[0xc0, 0], &[2], &[1, b'x']] {
        s.on_datagram_received(d, &find);
    }
    assert!(
        rec.calls.borrow().is_empty() && *ids.borrow() == [8, 4] && s.err().is_none(),
        "malformed, unknown or early datagram was dispatched {ids:?} {:?}",
        s.err()
    );
    stream.headers_decompressed.set(true);
    s.on_datagram_received(&[0x40, 1, b'o', b'k'], &find);
    assert_eq!(*rec.calls.borrow(), [(4, b"ok".to_vec())], "incorrect datagram stream or prefix");
    stream.datagram_visitor.replace(None);
    s.on_datagram_received(&[1, b'x'], &find);
    s.on_datagram_received(&unhex("bfffffff"), &find);
    assert!(
        rec.calls.borrow().len() == 1 && *ids.borrow().last().unwrap() == (1 << 32) - 4 && s.err().is_none(),
        "visitor or stream ID limit {ids:?} {:?}",
        s.err()
    );
    s.on_datagram_received(&invalid, &unreachable);
    require_session_error(
        &s,
        HTTP_FRAME_ERROR,
        "Received HTTP Datagram with invalid quarter stream ID 1073741824",
    );
}

#[derive(Default)]
pub(super) struct CapturedStream {
    pub(super) data: RefCell<Vec<u8>>,
    depth: Rc<FlushDepth>,
    write_depths: RefCell<Vec<usize>>,
}

/// Outlives the borrow of the stream inside the returned flusher.
#[derive(Default)]
struct FlushDepth {
    depth: Cell<usize>,
    write_sizes: RefCell<Vec<usize>>,
    batch_ends: RefCell<Vec<usize>>,
}

struct CapturedFlusher(Rc<FlushDepth>);

impl Drop for CapturedFlusher {
    fn drop(&mut self) {
        self.0.depth.set(self.0.depth.get() - 1);
        if self.0.depth.get() == 0 {
            self.0.batch_ends.borrow_mut().push(self.0.write_sizes.borrow().len());
        }
    }
}

impl CapturedStream {
    fn take(&self) -> Vec<u8> {
        self.data.take()
    }
}

impl StreamWriter for CapturedStream {
    type Error = QuicError;
    type Flusher = Box<dyn Any>;
    fn scoped_packet_flusher(&self) -> Box<dyn Any> {
        self.depth.depth.set(self.depth.depth.get() + 1);
        Box::new(CapturedFlusher(self.depth.clone()))
    }
    fn write_or_buffer_data(&self, data: &[u8], fin: bool) -> Result<(), QuicError> {
        assert!(!fin, "unexpected critical stream FIN");
        assert!(self.depth.depth.get() != 0, "missing packet flusher");
        self.write_depths.borrow_mut().push(self.depth.depth.get());
        self.depth.write_sizes.borrow_mut().push(data.len());
        self.data.borrow_mut().extend_from_slice(data);
        Ok(())
    }
    fn buffered_data_bytes(&self) -> u64 {
        0
    }
}

impl HeadersWriter for CapturedStream {
    type Flusher = Box<dyn Any>;
    fn write_headers_frame(&self, header: &[u8], encoded_headers: &[u8], fin: bool) -> Result<(), QuicError> {
        let want = serialize_headers_frame_header(encoded_headers.len() as u64);
        assert_eq!(header, want, "incorrect HEADERS frame prefix");
        self.write_or_buffer_data(&[header, encoded_headers].concat(), fin)
    }
    fn scoped_packet_flusher(&self) -> Box<dyn Any> {
        StreamWriter::scoped_packet_flusher(self)
    }
}

/// Both the sequencer and the visitor of its stream.
pub(super) struct HeaderObserver {
    weak_self: Weak<HeaderObserver>,
    stream: RefCell<Option<Rc<SpdyStream>>>,
    input: RefCell<Vec<u8>>,
    pub(super) fin: Cell<bool>,
    pub(super) available: Cell<usize>,
    pub(super) consumed: Cell<u64>,
    pub(super) unblocked: Cell<usize>,
    pub(super) block: RefCell<Option<HttpHeaderBlock>>,
    pub(super) trailers: RefCell<Option<HttpHeaderBlock>>,
}

impl HeaderObserver {
    pub(super) fn new() -> Rc<HeaderObserver> {
        Rc::new_cyclic(|weak_self| HeaderObserver {
            weak_self: weak_self.clone(),
            stream: RefCell::new(None),
            input: RefCell::default(),
            fin: Cell::new(false),
            available: Cell::new(0),
            consumed: Cell::new(0),
            unblocked: Cell::new(0),
            block: RefCell::new(None),
            trailers: RefCell::new(None),
        })
    }
    pub(super) fn new_stream(&self, session: &Rc<SpdySession>, id: u64) -> Rc<SpdyStream> {
        let stream = SpdyStream::new(session, id, self.weak_self.upgrade().unwrap(), self.weak_self.clone());
        self.stream.replace(Some(stream.clone()));
        stream
    }
    pub(super) fn stream(&self) -> Rc<SpdyStream> {
        self.stream.borrow().clone().unwrap()
    }
    pub(super) fn deliver(&self, data: &[u8]) -> usize {
        let stream = self.stream();
        let before = stream.sequencer_offset();
        self.input.borrow_mut().extend_from_slice(data);
        let _ = stream.on_data_available();
        (stream.sequencer_offset() - before) as usize
    }
    pub(super) fn on_fin(&self) {
        self.fin.set(true);
        let _ = self.stream().on_data_available();
    }
    fn drained(&self) -> bool {
        self.fin.get() && self.consumed.get() == self.input.borrow().len() as u64
    }
}

impl RequestSequencer for HeaderObserver {
    fn peek_region(&self, offset: u64, region: &mut Vec<u8>) -> Result<(), QuicError> {
        let input = self.input.borrow();
        if offset < input.len() as u64 {
            region.extend_from_slice(&input[offset as usize..]);
            return Ok(());
        }
        if self.drained() {
            return Err(QuicError::Eof);
        }
        Ok(())
    }
    fn copy_body(&self, offset: u64, dst: &mut [u8]) -> bool {
        dst.copy_from_slice(&self.input.borrow()[offset as usize..offset as usize + dst.len()]);
        true
    }
    fn mark_consumed(&self, n: u64) {
        self.consumed.set(self.consumed.get() + n);
    }
    fn read_state(&self) -> StreamReadState {
        StreamReadState { fin_received: self.fin.get(), sequencer_closed: self.drained(), ..Default::default() }
    }
    fn reset_with_error(&self, _: u64) {}
}

impl StreamVisitor for HeaderObserver {
    fn on_body_available(&self) {
        self.available.set(self.available.get() + 1);
    }
    fn on_initial_headers_complete(&self, headers: QuicHeaderList, frame_len: u64) {
        let stream = self.stream();
        stream.on_initial_headers_complete(&headers, frame_len);
        if stream.reset_code.get() != 0 {
            return;
        }
        self.block.replace(Some(headerblock::new(&headers.headers)));
        stream.consume_header_list();
    }
    fn on_trailing_headers_complete(&self, trailers: HttpHeaderBlock, _: u64) {
        self.trailers.replace(Some(trailers));
    }
    fn on_headers_unblocked(&self, _: Result<(), QuicError>) {
        self.unblocked.set(self.unblocked.get() + 1);
    }
}

pub(super) fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Captured on loopback with the original v154.0.8037.49-5 AArch64 client
/// and an aioquic peer advertising capacity 4096 and 16 blocked streams.
/// The original random words used for GREASE and padding values are fixed
/// inputs. Check the full stream type, settings, priority, request headers,
/// and both QPACK instruction streams, including the second CONNECT.
#[test]
fn test_naive_capture() {
    let encoder = Rc::new(CapturedStream::default());
    let decoder = Rc::new(CapturedStream::default());
    let commands = Rc::new(CapturedStream::default());
    let types = RefCell::new(Vec::new());
    let open = |typ: u64| -> Option<Rc<CriticalStreamWriter>> {
        types.borrow_mut().push(typ);
        match typ {
            CONTROL_STREAM => Some(commands.clone()),
            QPACK_DECODER_STREAM => Some(decoder.clone()),
            QPACK_ENCODER_STREAM => Some(encoder.clone()),
            _ => panic!("unexpected stream type {typ}"),
        }
    };
    let s = SpdySession::new();
    assert!(
        s.max_inbound_header_list_size.get() == DEFAULT_MAX_UNCOMPRESSED_HEADER_SIZE && s.settings.borrow().is_empty(),
        "settings initialized before the Chromium header limit"
    );
    s.set_max_inbound_header_list_size(256 * 1024);
    let random = std::io::Cursor::new(unhex("e7a98c426be4e41849c3d393be"));
    s.initialize(Some(&open), Some(Box::new(random)));
    s.maybe_initialize_http3_unidirectional_streams(&open, None);
    assert_eq!(*types.borrow(), [0, 3, 2], "static stream order");
    let check = |got: Vec<u8>, want: &str| {
        assert!(s.err().is_none(), "session {:?}", s.err());
        assert_eq!(got, unhex(want));
    };
    let write_headers = |stream: &SpdyStream, block: &HttpHeaderBlock| -> Vec<u8> {
        let writer = CapturedStream::default();
        let n = stream.write_headers(&writer, block, false).unwrap();
        assert_eq!(n + serialize_headers_frame_header(n as u64).len(), writer.data.borrow().len());
        writer.take()
    };
    s.send_initial_data().unwrap();
    check(commands.take(), "00041b018001000006800400000740643301c00000080f08931a98e4e46bc0000011e6a4a5f801be");
    let check_priority = |st: &SpdyStream, p: HttpStreamPriority, want: &str| {
        commands.take();
        st.maybe_send_priority_update_frame(p).unwrap();
        check(commands.take(), want);
    };
    assert_eq!(*commands.write_depths.borrow(), [2, 2, 2], "nested initial-data and SETTINGS flushers");
    assert_eq!(*commands.depth.write_sizes.borrow(), [1, 29, 10], "control fragments");
    assert_eq!(*commands.depth.batch_ends.borrow(), [3], "control batches");
    let default_tunnel = HttpStreamPriority { urgency: 3, incremental: true };
    let o = HeaderObserver::new();
    let preamble = o.new_stream(&s, 0);
    check_priority(&preamble, default_tunnel, "800f0700020069");
    check_priority(&preamble, HttpStreamPriority { urgency: 0, incremental: true }, "800f07000700753d302c2069");
    let first = headerblock::new(&headerblock::headers(&[
        (":method", "GET"),
        (":authority", "proxy.example:53669"),
        (":scheme", "https"),
        (":path", "/"),
        ("sec-ch-ua", "\"Chromium\";v=\"154\", \"Google Chrome\";v=\"154\", \"Not A(Brand\";v=\"99\""),
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-platform", "\"Linux\""),
        ("upgrade-insecure-requests", "1"),
        ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"),
        ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"),
        ("sec-fetch-site", "none"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-user", "?1"),
        ("sec-fetch-dest", "document"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("accept-language", "en-US,en;q=0.9"),
        ("priority", "u=0, i"),
    ]));
    check(write_headers(&preamble, &first), concat!(
        "0141af0000d1508faec3f9f4b97c8e9ae82dc6d971c7ffd7c12f004148b1275ad1ffb8fe6f4f61e935b4ff3f7de0fe42db5fcfd29fce239e",
        "6a0aa5e9ec3d25fe7efbc1fc85b6bf9fa53f9d274a90ff576c1d527f3f7de0fe5f7ff92f044148b1275ad1ad49e33505023f302f064148b1",
        "275ad1ad5d034ca7b29f07224c696e757822ff1f5f50ced07f66a281b0dae053fafc087ed4ce6aadf2a7979c89c6bfb521aeba0bc8b1e632",
        "586d975765c53facd8f7e8cff4a506ea5531149d4ffda97a7b0f49580b6d2e05c0b814dc394761986d975765cf5f0ee5497ca589d34d1f43",
        "aeba0c41a4c7a98f33a69a3fdf9a68fa1d75d0620d263d4c79a68fbed00177fe8d48e62b03ee697e8d48e62b1e0b1d7f46a4731581d754df",
        "5f2c7cfdf6800bbdf43aeba0c41a4c7a9841a6a8b22c5f249c754c5fbef046cfdf6800bbbf2f034148b4a549275906497f83a8f5172f0341",
        "48b4a549275a93c85f86a87dcd30d25f2f034148b4a549275ad416cf023f312f034148b4a549275a42a13f8690e4b692d49f5f10929bd9ab",
        "fa5242cb40d25fa523b3e94f684c9f5f398b2d4b70ddf45abefb4005df2eaec31ec327d785b6007d286f",
    ));
    check(encoder.data.borrow().clone(), "");
    check(decoder.data.borrow().clone(), "");
    let input = ControlInput::new();
    for typ in [CONTROL_STREAM, QPACK_ENCODER_STREAM, QPACK_DECODER_STREAM] {
        assert!(s.process_read_unidirectional_pending_stream(typ, input.clone()).is_some(), "{:?}", s.err());
    }
    let control = s.receive_control_stream.borrow().clone().unwrap();
    let peer_encoder = s.qpack_encoder_receive_stream.borrow().clone().unwrap();
    let peer_decoder = s.qpack_decoder_receive_stream.borrow().clone().unwrap();
    let session_decoder = s.decoder().unwrap();
    input.deliver(&*control, &unhex("040e0150000710068001000008012101"));
    input.deliver(&*peer_encoder, &unhex("3fe11f"));
    o.deliver(&unhex("01150000d92f07ac72486aa6593eab2ad616ba3d7f0131"));
    o.on_fin();
    session_decoder.flush_decoder_stream();
    check(decoder.data.borrow().clone(), "");
    assert_eq!(parse_header_status_code(o.block.borrow().as_ref().unwrap()), Some(200));

    let o4 = HeaderObserver::new();
    let st = o4.new_stream(&s, 4);
    check_priority(&st, default_tunnel, "800f0700020469");
    check_priority(&st, default_tunnel, "");
    let mut connect = headerblock::new(&headerblock::headers(&[
        (":method", "CONNECT"),
        (":authority", "target.example:443"),
        ("padding", "#,(&>?((!!?*<&#)XXXXXXXX"),
        ("x-test", "value"),
        ("padding-type-request", "1, 0"),
        ("proxy-authorization", "Basic ZGVtbzpwYXNz"),
    ]));
    check(write_headers(&st, &connect), "01080600cf8483828180");
    check(encoder.take(), concat!(
        "023fe11fc08d48ec98a95cbe474d7416e34d3365ac72486aa618232c28263e3f282821213f2a3c262329585858585858585865f2b24a84ff",
        "84ee3a2d2f6fac72486aa6593eab2ad617b5a5427f830fd2806eaec3f9f4b0ed4ce7b0dec6931eaf8fba34188a7ee2e298fdd7e39fe69f7f",
    ));
    input.deliver(&*peer_decoder, &unhex("84"));

    // Deliver the response first to force a blocked section. The decoder
    // stream acknowledgement must wait for the peer's encoder stream.
    o4.deliver(&unhex("01040280d910"));
    assert!(
        st.blocked_on_decoding_headers() && o4.block.borrow().is_none(),
        "response did not block {:?}",
        s.err()
    );
    session_decoder.flush_decoder_stream();
    check(decoder.data.borrow().clone(), "");
    input.deliver(&*peer_encoder, &unhex("6eac72486aa6593eab2ad616ba3d7f0131"));
    assert!(
        !st.blocked_on_decoding_headers() && o4.unblocked.get() == 1 && o4.block.borrow().is_some(),
        "response did not unblock {:?}",
        s.err()
    );
    session_decoder.flush_decoder_stream();
    check(decoder.take(), "0384");
    assert_eq!(*decoder.depth.write_sizes.borrow(), [1, 1], "decoder fragments");
    assert_eq!(*decoder.depth.batch_ends.borrow(), [2], "decoder batches");

    let o8 = HeaderObserver::new();
    let next = o8.new_stream(&s, 8);
    check_priority(&next, default_tunnel, "800f0700020869");
    connect.insert(b"padding", b"&<(!>+@)?;!@?@&,XXXXXXXXXXXX");
    check(write_headers(&next, &connect), "01080700cf8580838281");
    check(encoder.take(), "831c263c28213e2b40293f3b21403f40262c585858585858585858585858");
    input.deliver(&*peer_decoder, &unhex("88"));
    st.reset_with_error(STREAM_CANCELLED);
    session_decoder.flush_decoder_stream();
    check(decoder.take(), "44");
    input.deliver(&*peer_decoder, &unhex("44"));
    o8.deliver(&unhex("01040200d980"));
    session_decoder.flush_decoder_stream();
    check(decoder.take(), "88");
    let consolidated = |o: &HeaderObserver| headerblock::consolidated(o.block.borrow().as_ref().unwrap());
    assert!(
        consolidated(&o) == consolidated(&o4) && consolidated(&o) == consolidated(&o8),
        "decoded response headers differ across QPACK contexts"
    );
}

#[test]
fn test_control_stream_owns_settings() {
    let commands = Rc::new(CapturedStream::default());
    let mut settings = SettingsFrame::from([(SETTINGS_QPACK_BLOCKED_STREAMS, 100)]);
    let control = SendControlStream::new(commands.clone(), &settings, None);
    settings.insert(SETTINGS_QPACK_BLOCKED_STREAMS, 0);
    control.maybe_send_settings_frame().unwrap();
    let mut got = SettingsFrame::new();
    assert!(
        decode_settings(&commands.data.borrow()[1..], &mut got)
            && got[&SETTINGS_QPACK_BLOCKED_STREAMS] == 100
            && got[&0x40] == 20,
        "settings changed after construction: {got:?}"
    );
    assert!(control.settings.len() == 1 && settings.len() == 1, "greasing altered stored settings");
}

#[test]
fn test_stream_error_keeps_first_close_reason() {
    let s = new_test_spdy_session(1 << 18);
    let observer = HeaderObserver::new();
    observer.new_stream(&s, 0);
    // A SETTINGS frame cannot appear on a request stream.
    observer.deliver(&[FrameType::SETTINGS.0 as u8, 0]);
    let first = s.err().unwrap();
    require_session_error(&s, HTTP_FRAME_UNEXPECTED_ON_SPDY_STREAM, "Settings frame received on data stream");
    let control = ReceiveControlStream::new(ControlInput::new(), &s);
    // A second decoder can still issue a callback before the packet loop
    // observes the close. It must not replace the original transport reason.
    control.decoder.raise_error(HTTP_FRAME_ERROR, "second error", &control);
    assert!(
        Rc::ptr_eq(&s.err().unwrap(), &first) && control.decoder.error_code() == HTTP_FRAME_ERROR,
        "subsequent control error replaced the close reason: {:?}",
        s.err()
    );
}

/// Rust only: the receive streams and coders refer back to the session weakly.
#[test]
fn test_session_is_released_without_close() {
    let s = new_test_spdy_session(1 << 18);
    for typ in [CONTROL_STREAM, QPACK_ENCODER_STREAM, QPACK_DECODER_STREAM] {
        assert!(s.process_read_unidirectional_pending_stream(typ, ControlInput::new()).is_some());
    }
    let weak = Rc::downgrade(&s);
    drop(s);
    assert!(weak.upgrade().is_none());
}

