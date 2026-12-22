// Rust translation of internal/net/spdy/protocol_test.go (naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::base::{time_ticks_now, TimeTicks};
use crate::internal::net::base::IOBuffer;
use crate::internal::quiche::common::{Header, HttpHeaderBlock};
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, SettingsParameter, FLAG_END_STREAM,
};
use crate::internal::quiche::http2::hpack::HeadersHandler;
use crate::internal::quiche::http2::{
    AlternativeService, DataIR, Framer, FramerError, HeadersIR, SettingsIR, SettingsMap, UnknownIR,
    ACCEPT_CH,
};
use crate::internal::testutil::headerblock;

#[test]
fn test_header_coalescer() {
    let h = |name: &[u8], value: &[u8]| Header::new(name, value);
    let cases: Vec<(u32, Vec<Header>, bool)> = vec![
        (42, vec![h(b":status", b"200")], false),
        (41, vec![h(b":status", b"200")], true),
        (100, vec![h(b"", b"v")], true),
        (100, vec![h(b":", b"v")], true),
        (100, vec![h(b"x-a", b"2"), h(b":status", b"200")], true),
        (100, vec![h(b"Foo", b"bar")], true),
        (100, vec![h(b"bad name", b"x")], true),
        (100, vec![h(b"tab", b"a\tb")], false),
        (100, vec![h(b"field", b"a\nb")], true),
        (100, vec![h(b"foo", b"\x7f")], true),
        (100, vec![h(b"foo", b"\x80\xff")], false),
    ];
    for (max, headers, invalid) in cases {
        let mut c = HeaderCoalescer::new(max);
        c.on_header_block_start();
        for h in &headers {
            c.on_header(&h.name, &h.value);
        }
        c.on_header_block_end(0, 0);
        assert_eq!(c.error_seen(), invalid, "{headers:?}");
    }
    let mut c = HeaderCoalescer::new(1000);
    for f in headerblock::headers(&[
        (":status", "200"),
        ("set-cookie", "a"),
        ("cookie", "b"),
        ("set-cookie", "c"),
        ("cookie", "d"),
    ]) {
        c.on_header(&f.name, &f.value);
    }
    let block = c.release_headers();
    let want = headerblock::headers(&[
        (":status", "200"),
        ("set-cookie", "a\x00c"),
        ("cookie", "b; d"),
    ]);
    assert_eq!(headerblock::consolidated(&block), want);
}

fn settings_ir(values: &[(SettingsParameter, u32)]) -> SettingsIR {
    SettingsIR {
        values: values.iter().copied().collect(),
        is_ack: false,
    }
}

#[test]
fn test_alps() {
    use AlpsError::*;
    let f = Framer::default();
    let a = f.serialize_settings(&settings_ir(&[(SettingsParameter::MAX_FRAME_SIZE, 16384)]));
    let b = f.serialize_settings(&settings_ir(&[
        (SettingsParameter::MAX_FRAME_SIZE, 65536),
        (SettingsParameter(0xaa), 27),
    ]));
    let accept = f.serialize_unknown(&UnknownIR::new(0, ACCEPT_CH, 0, b"\x00\x01a\x00\x01b"));
    let mut data_ir = DataIR::new(1, &[]);
    data_ir.fin = true;
    let cases: Vec<(Vec<u8>, AlpsError)> = vec![
        (Vec::new(), AlpsNoError),
        (a[..8].to_vec(), AlpsNotOnFrameBoundary),
        (
            f.serialize_settings(&SettingsIR {
                values: SettingsMap::new(),
                is_ack: true,
            }),
            AlpsSettingsWithAck,
        ),
        (f.serialize_data(&data_ir), AlpsForbiddenFrame),
        (
            f.serialize_unknown(&UnknownIR::new(1, ACCEPT_CH, 0, &[])),
            AlpsAcceptCHInvalidStream,
        ),
        (
            f.serialize_unknown(&UnknownIR::new(0, ACCEPT_CH, 4, &[])),
            AlpsAcceptCHWithFlags,
        ),
        (
            f.serialize_unknown(&UnknownIR::new(1, FrameType::CONTINUATION, 4, &[])),
            AlpsFramingError,
        ),
        (
            f.serialize_unknown(&UnknownIR::new(1, FrameType::HEADERS, 4, &[0x88])),
            AlpsForbiddenFrame,
        ),
    ];
    for (data, want) in cases {
        assert_eq!(AlpsDecoder::new().decode(&data), want, "ALPS {data:02x?}");
    }
    let mut d = AlpsDecoder::new();
    let malformed = f.serialize_unknown(&UnknownIR::new(0, ACCEPT_CH, 0, b"\x00\x01x\x00"));
    assert_eq!(d.decode(&[a, accept, b, malformed].concat()), AlpsNoError);
    assert_eq!(d.error_bypass(), AlpsAcceptCHMalformed);
    assert_eq!(d.settings_frame_count(), 2);
    assert_eq!(d.settings()[&SettingsParameter::MAX_FRAME_SIZE], 65536);
    assert_eq!(d.settings()[&SettingsParameter(0xaa)], 27);
    assert_eq!(
        d.accept_ch(),
        [AcceptCH {
            origin: b"a".to_vec(),
            value: b"b".to_vec(),
        }]
    );
}

#[test]
fn test_priority_dependencies() {
    let mut p = PriorityDependencies::new();
    for (id, want_parent, priority, want_weight) in [
        (1, 0, 3, 147),
        (3, 1, 3, 147),
        (5, 0, 0, 256),
        (7, 5, 2, 183),
        (9, 3, 4, 110),
    ] {
        let (mut parent, mut weight, mut exclusive) = (0, 0, false);
        p.on_stream_creation(id, priority, &mut parent, &mut weight, &mut exclusive);
        assert_eq!(
            (parent, weight, exclusive),
            (want_parent, want_weight, true),
            "stream {id}"
        );
    }
    let got = p.on_stream_update(1, 0);
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].id, got[0].parent_stream_id), (3, 7));
    assert_eq!((got[1].id, got[1].parent_stream_id), (1, 5));
    p.on_stream_destruction(3);
    p.on_stream_destruction(1);
    let (mut parent, mut weight, mut exclusive) = (0, 0, false);
    p.on_stream_creation(11, 3, &mut parent, &mut weight, &mut exclusive);
    assert_eq!(parent, 7);
    (parent, weight, exclusive) = (123, 45, false);
    p.on_stream_creation(11, 2, &mut parent, &mut weight, &mut exclusive);
    assert_eq!(
        (parent, weight, exclusive),
        (123, 45, false),
        "duplicate stream changed outputs"
    );
}

#[test]
fn test_read_queue() {
    let q = ReadQueue::new();
    q.enqueue(Buffer::new(b"ab"));
    q.enqueue(Buffer::new(b"cde"));
    let dst = IOBuffer::new(4);
    assert_eq!(q.dequeue(&dst), 4);
    assert_eq!(dst.to_vec(), b"abcd");
    assert_eq!(q.total_size(), 1);
    assert!(!q.is_empty());
    assert_eq!(q.dequeue(&dst), 1);
    assert_eq!(dst.to_vec()[0], b'e');
    assert!(q.is_empty());
    q.clear();
}

/// Not in the Go file. The session answers frames from inside the framer's
/// callbacks, so every serializer method has to work while process_input is
/// on the stack.
#[test]
fn test_visitor_may_serialize_during_process_input() {
    struct Visitor {
        framer: Rc<BufferedFramer>,
        calls: usize,
    }
    impl Visitor {
        fn serialize(&mut self) {
            let f = &self.framer;
            let mut settings = SettingsMap::new();
            settings.insert(SettingsParameter::HEADER_TABLE_SIZE, 100);
            f.create_rst_stream(1, ErrorCode::CANCEL);
            f.create_settings(&settings);
            f.create_ping_frame(1, true);
            f.create_window_update(0, 1);
            f.create_data_frame(1, b"x", FLAG_END_STREAM);
            f.create_priority(1, 0, 16, false);
            f.update_header_encoder_table_size(f.header_encoder_table_size() as u32 + 1);
            f.serialize_frame(&HeadersIR::new(1, HttpHeaderBlock::new()));
            self.calls += 1;
        }
    }
    impl BufferedFramerVisitor for Visitor {
        fn on_error(&mut self, _: FramerError) {
            self.serialize();
        }
        fn on_stream_error(&mut self, _: u32, _: &str) {}
        fn on_headers(
            &mut self,
            _: u32,
            _: bool,
            _: i32,
            _: u32,
            _: bool,
            _: bool,
            _: HttpHeaderBlock,
            _: TimeTicks,
        ) {
            self.serialize();
        }
        fn on_data_frame_header(&mut self, _: u32, _: usize, _: bool) {}
        fn on_stream_frame_data(&mut self, _: u32, _: &[u8]) {
            self.serialize();
        }
        fn on_stream_end(&mut self, _: u32) {}
        fn on_stream_padding(&mut self, _: u32, _: usize) {}
        fn on_settings(&mut self) {
            self.serialize();
        }
        fn on_setting(&mut self, _: SettingsParameter, _: u32) {}
        fn on_settings_ack(&mut self) {}
        fn on_settings_end(&mut self) {}
        fn on_ping(&mut self, _: u64, _: bool) {}
        fn on_rst_stream(&mut self, _: u32, _: ErrorCode) {}
        fn on_go_away(&mut self, _: u32, _: ErrorCode, _: &[u8]) {}
        fn on_window_update(&mut self, _: u32, _: i32) {}
        fn on_push_promise(&mut self, _: u32, _: u32, _: HttpHeaderBlock) {}
        fn on_alt_svc(&mut self, _: u32, _: &[u8], _: &[AlternativeService]) {}
        fn on_unknown_frame(&mut self, _: u32, _: FrameType) -> bool {
            false
        }
    }
    let mut f = Framer::default();
    let input = [
        f.serialize_settings(&SettingsIR::new()),
        f.serialize_headers(&HeadersIR::new(
            1,
            headerblock::new(&headerblock::headers(&[(":status", "200")])),
        )),
        f.serialize_data(&DataIR::new(1, b"abc")),
        f.serialize_unknown(&UnknownIR::new(1, FrameType(0xb), 0, &[])),
    ]
    .concat();
    let framer = Rc::new(BufferedFramer::new(1 << 18, Rc::new(time_ticks_now)));
    let mut visitor = Visitor {
        framer: framer.clone(),
        calls: 0,
    };
    framer.process_input(&input, &mut visitor);
    assert_eq!(visitor.calls, 4);
    assert!(framer.has_error());
}
