// Rust translation of internal/quiche/http2/spdy_framer_test.go (naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::internal::quiche::common::Header;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, PriorityFields, SettingsParameter, DEFAULT_MAX_FRAME_SIZE, FLAG_PADDED,
};
use crate::internal::quiche::http2::hpack::{HeadersHandler, HeadersHandlerRef};
use crate::internal::quiche::internal::reference::{Buffer, Comparison};
use crate::internal::testutil::headerblock;

/// The Go trace embeds a pointer to the comparison's output buffer and is
/// both the visitor and the headers handler. The headers handler outlives a
/// ProcessInput call, so the buffer is shared here; the test swaps it with
/// the comparison's output around each call.
#[derive(Clone)]
struct Trace {
    out: Rc<RefCell<Buffer>>,
    accept: bool,
}

impl Trace {
    fn u8(&self, v: u8) {
        self.out.borrow_mut().u8(v);
    }
    fn u32(&self, v: u32) {
        self.out.borrow_mut().u32(v);
    }
    fn u64(&self, v: u64) {
        self.out.borrow_mut().u64(v);
    }
    fn bool(&self, v: bool) {
        self.out.borrow_mut().bool(v);
    }
    fn data(&self, s: &[u8]) {
        self.out.borrow_mut().data(s);
    }
    fn string_field(&self, s: &[u8]) {
        self.out.borrow_mut().string_field(s);
    }
}

impl FramerVisitor for Trace {
    fn on_error(&mut self, err: FramerError, detail: &str) {
        self.u8(1);
        self.u32(err as u32);
        self.string_field(detail.as_bytes());
    }
    fn on_common_header(&mut self, id: u32, n: usize, kind: FrameType, flags: u8) {
        self.u8(2);
        self.u32(id);
        self.u32(n as u32);
        self.u32(kind.0 as u32);
        self.u32(flags as u32);
    }
    fn on_data_frame_header(&mut self, id: u32, n: usize, fin: bool) {
        self.u8(3);
        self.u32(id);
        self.u32(n as u32);
        self.bool(fin);
    }
    fn on_stream_frame_data(&mut self, id: u32, data: &[u8]) {
        self.u8(4);
        self.u32(id);
        self.data(data);
    }
    fn on_stream_end(&mut self, id: u32) {
        self.u8(5);
        self.u32(id);
    }
    fn on_stream_pad_length(&mut self, id: u32, n: usize) {
        self.u8(6);
        self.u32(id);
        self.u32(n as u32);
    }
    fn on_stream_padding(&mut self, id: u32, n: usize) {
        self.u8(7);
        self.u32(id);
        self.u32(n as u32);
    }
    fn on_header_frame_start(&mut self, id: u32) -> Option<HeadersHandlerRef> {
        self.u8(8);
        self.u32(id);
        Some(Rc::new(RefCell::new(self.clone())))
    }
    fn on_header_frame_end(&mut self, id: u32) {
        self.u8(9);
        self.u32(id);
    }
    fn on_rst_stream(&mut self, id: u32, code: ErrorCode) {
        self.u8(10);
        self.u32(id);
        self.u32(code.0);
    }
    fn on_settings(&mut self) {
        self.u8(11);
    }
    fn on_setting(&mut self, sid: SettingsParameter, value: u32) {
        self.u8(12);
        self.u32(sid.0 as u32);
        self.u32(value);
    }
    fn on_settings_ack(&mut self) {
        self.u8(13);
    }
    fn on_settings_end(&mut self) {
        self.u8(14);
    }
    fn on_ping(&mut self, ping: u64, ack: bool) {
        self.u8(15);
        self.u64(ping);
        self.bool(ack);
    }
    fn on_go_away(&mut self, id: u32, code: ErrorCode) {
        self.u8(16);
        self.u32(id);
        self.u32(code.0);
    }
    fn on_headers(
        &mut self,
        id: u32,
        n: usize,
        pri: bool,
        weight: i32,
        parent: u32,
        exc: bool,
        fin: bool,
        end: bool,
    ) {
        self.u8(17);
        self.u32(id);
        self.u32(n as u32);
        self.bool(pri);
        self.u32(weight as u32);
        self.u32(parent);
        self.bool(exc);
        self.bool(fin);
        self.bool(end);
    }
    fn on_window_update(&mut self, id: u32, delta: i32) {
        self.u8(18);
        self.u32(id);
        self.u32(delta as u32);
    }
    fn on_go_away_frame_data(&mut self, data: &[u8]) -> bool {
        self.u8(19);
        self.data(data);
        self.accept
    }
    fn on_push_promise(&mut self, id: u32, pid: u32, end: bool) {
        self.u8(20);
        self.u32(id);
        self.u32(pid);
        self.bool(end);
    }
    fn on_continuation(&mut self, id: u32, n: usize, end: bool) {
        self.u8(21);
        self.u32(id);
        self.u32(n as u32);
        self.bool(end);
    }
    fn on_alt_svc(&mut self, id: u32, origin: &[u8], services: &[AlternativeService]) {
        self.u8(22);
        self.u32(id);
        self.string_field(origin);
        self.u32(services.len() as u32);
        for s in services {
            self.string_field(&s.protocol_id);
            self.string_field(&s.host);
            self.u32(s.port as u32);
            self.u32(s.max_age_seconds);
            self.u32(s.version.len() as u32);
            for v in &s.version {
                self.u32(*v);
            }
        }
    }
    fn on_priority(&mut self, id: u32, parent: u32, weight: i32, exc: bool) {
        self.u8(23);
        self.u32(id);
        self.u32(parent);
        self.u32(weight as u32);
        self.bool(exc);
    }
    fn on_priority_update(&mut self, id: u32, text: &[u8]) {
        self.u8(24);
        self.u32(id);
        self.string_field(text);
    }
    fn on_unknown_frame(&mut self, id: u32, kind: FrameType) -> bool {
        self.u8(25);
        self.u32(id);
        self.u32(kind.0 as u32);
        self.accept
    }
    fn on_unknown_frame_start(&mut self, id: u32, n: usize, kind: FrameType, flags: u8) {
        self.u8(26);
        self.u32(id);
        self.u32(n as u32);
        self.u32(kind.0 as u32);
        self.u32(flags as u32);
    }
    fn on_unknown_frame_payload(&mut self, id: u32, payload: &[u8]) {
        self.u8(27);
        self.u32(id);
        self.data(payload);
    }
}

impl HeadersHandler for Trace {
    fn on_header_block_start(&mut self) {
        self.u8(28);
    }
    fn on_header(&mut self, name: &[u8], field: &[u8]) {
        self.u8(29);
        self.string_field(name);
        self.string_field(field);
    }
    fn on_header_block_end(&mut self, uncompressed: u64, compressed: u64) {
        self.u8(30);
        self.u64(uncompressed);
        self.u64(compressed);
    }
}

#[test]
fn test_frame_adapter() {
    let mut c = Comparison::new();
    let mut prng = Rand::new(246093);
    let out = Rc::new(RefCell::new(Buffer::default()));
    let mut compare = |accept: bool, max: usize, parts: &[&[u8]]| {
        c.op(b'D');
        c.input.bool(accept);
        c.input.u32(max as u32);
        c.input.u32(parts.len() as u32);
        let mut d = DecoderAdapter::new();
        let mut visitor = Trace {
            out: out.clone(),
            accept,
        };
        d.set_max_frame_size(max);
        for part in parts {
            c.input.data(part);
            // The visitor writes to the comparison's output during the call.
            std::mem::swap(&mut c.output, &mut *out.borrow_mut());
            let n = d.process_input(part, &mut visitor);
            std::mem::swap(&mut c.output, &mut *out.borrow_mut());
            c.output.u8(0);
            c.output.u32(n as u32);
            c.output.u32(d.state() as u32);
            c.output.u32(d.framer_error() as u32);
            c.output.bool(d.probable_http_response());
        }
    };
    let max = DEFAULT_MAX_FRAME_SIZE as usize;
    let f = Framer::default();
    for kind in [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 255] {
        let kind = FrameType(kind);
        for flags in [0u8, 1, 4, 8, 0x20, 0x28, 0xff] {
            for n in 0..=14usize {
                let mut data = vec![0u8; n];
                prng.read(&mut data);
                if n > 0 && flags & FLAG_PADDED != 0 && n % 4 != 0 {
                    data[0] = (n % 3) as u8;
                }
                for id in [0u32, 1] {
                    let frame = f.serialize_unknown(&UnknownIR::new(id, kind, flags, &data));
                    compare(true, max, &[&frame]);
                    for i in [5, 9, 9 + n / 2, frame.len()] {
                        compare(true, max, &[&frame[..i], &frame[i..]]);
                    }
                    compare(false, 5, &[&frame[..9], &frame[9..]]);
                }
            }
        }
    }
    for v in [
        "clear",
        "",
        "h2=\":443\"",
        "hq=\":433\"; quic=1;quic=facd",
        "hq=\":433\";quic=0",
        "foo=\"[::1]:443\"; ma=442; v=\"8,9,211\"",
        "%3fh2=\"a\\\"b:43\" , h3=\"c\\\\d:456\" ; persist=1",
        "h3=\":80\";ma=0",
        "h2=\":65536\"",
        "h3=\":80\";ma=4294967296",
        "h3=\":8080\"; v=\"1,\"",
    ] {
        for i in 0..100 {
            let mut b = v.as_bytes().to_vec();
            if !b.is_empty() && i > 0 {
                let index = prng.intn(b.len());
                b[index] = prng.intn(127) as u8;
            }
            let mut payload = vec![0u8, 2, b'o', b'k'];
            payload.extend_from_slice(&b);
            let frame = f.serialize_unknown(&UnknownIR::new(0, FrameType::ALT_SVC, 0, &payload));
            compare(true, max, &[&frame]);
        }
    }
    for i in 0..2000 {
        let mut data = vec![0u8; prng.intn(14)];
        prng.read(&mut data);
        if i % 2 == 0 {
            data = vec![0x88, 0x40, 1, b'a', 1, b'b', 0xbe];
        }
        let split = prng.intn(data.len() + 1);
        let mut frame =
            f.serialize_unknown(&UnknownIR::new(1, FrameType::HEADERS, 1, &data[..split]));
        let mut id = 1u32;
        if i % 5 == 0 {
            id = 3;
        }
        frame.extend_from_slice(&f.serialize_unknown(&UnknownIR::new(
            id,
            FrameType::CONTINUATION,
            4,
            &data[split..],
        )));
        let mut trailer = DataIR::new(1, b"x");
        trailer.fin = true;
        trailer.set_padding_len(1);
        frame.extend_from_slice(&f.serialize_data(&trailer));
        let cut = prng.intn(frame.len());
        compare(true, max, &[&frame[..cut], &frame[cut..]]);
    }
    compare(true, max, &[b"HTTP/1.1 400\r\n"]);
    compare(
        true,
        max,
        &[
            &f.serialize_unknown(&UnknownIR::new(1, FrameType::HEADERS, 0, &[])),
            &f.serialize_data(&DataIR::new(1, &[])),
        ],
    );
    c.check(
        "QUICHE_FRAMER_REFERENCE",
        "956c22b3e9552e0e41803ab32dd03ec05536d851738ba42074c42cdeb2cf7dc7",
    );
}

#[test]
fn test_frame_encoder() {
    let mut c = Comparison::new();
    let mut prng = Rand::new(12416);
    let mut f = Framer::default();
    for i in 0..2000 {
        let id = (prng.int31() as u32) | 1;
        let fin = prng.intn(2) == 0;
        let mut pad = prng.intn(257);
        if i % 3 == 0 {
            pad = 0;
        }
        let parent = (prng.int31() as u32) | 1;
        let mut weight = prng.intn(256) + 1;
        let exc = prng.intn(2) == 0;
        let mut p = Some(PriorityFields {
            stream_dependency: parent,
            weight: weight as u32,
            is_exclusive: exc,
        });
        let code = ErrorCode(prng.intn(14) as u32);
        let ping = prng.uint64();
        // The Go closure reads `weight` at the time of each call.
        fn put_fields(
            input: &mut Buffer,
            id: u32,
            fin: bool,
            pad: usize,
            parent: u32,
            weight: usize,
            exc: bool,
        ) {
            input.u32(id);
            input.bool(fin);
            input.u32(pad as u32);
            input.u32(parent);
            input.u32(weight as u32);
            input.bool(exc);
        }
        let mut data = vec![0u8; prng.intn(200)];
        prng.read(&mut data);
        c.op(b'E');
        put_fields(&mut c.input, id, fin, pad, parent, weight, exc);
        c.input.u8(code.0 as u8);
        c.input.u64(ping);
        c.input.data(&data);
        let mut data_ir = DataIR::new(id, &data);
        data_ir.fin = fin;
        if pad > 0 {
            data_ir.set_padding_len(pad as i32);
        }
        c.output.data(&f.serialize_data(&data_ir));
        c.output
            .data(&f.serialize_go_away(&GoAwayIR::new(id, code, &data)));
        {
            let p = p.as_ref().unwrap();
            c.output.data(&f.serialize_priority(&PriorityIR::new(
                id,
                p.stream_dependency,
                p.weight as i32,
                p.is_exclusive,
            )));
        }
        c.output
            .data(&f.serialize_priority_update(&PriorityUpdateIR::new(0, id, &data)));
        c.output
            .data(&f.serialize_rst_stream(&RstStreamIR::new(id, code)));
        c.output
            .data(&f.serialize_window_update(&WindowUpdateIR::new(id, parent as i32)));
        c.output.data(&f.serialize_ping(&PingIR {
            id: ping,
            is_ack: fin,
        }));
        let mut settings = SettingsMap::new();
        if !fin {
            settings = SettingsMap::from_iter([
                (ENABLE_CONNECT_PROTOCOL, parent),
                (SettingsParameter::INITIAL_WINDOW_SIZE, id),
                (SettingsParameter::HEADER_TABLE_SIZE, weight as u32),
            ]);
        }
        c.output.data(&f.serialize_settings(&SettingsIR {
            values: settings,
            is_ack: fin,
        }));
        c.output
            .u32(spdy3_priority_to_http2_weight(code.0 as u8) as u32);
        c.output
            .u32(http2_weight_to_spdy3_priority(weight as i32) as u32);
        if i % 10 == 0 {
            c.op(b'S');
            let size = prng.intn(1 << 16) as u32;
            c.input.u32(size);
            f.update_header_encoder_table_size(size);
        }
        if i % 7 == 0 {
            weight = 0;
            p = None;
        }
        if i % 59 == 0 {
            data = vec![0u8; prng.intn(70000) + 16000];
            prng.read(&mut data);
        }
        let h = vec![
            Header::new(b":method", b"CONNECT"),
            Header::new(b":authority", b"example.org:443"),
            Header::new(b"x-variable", &data),
            Header::new(b"x-variable", b"test"),
        ];
        c.op(b'H');
        put_fields(&mut c.input, id, fin, pad, parent, weight, exc);
        c.input.u32(h.len() as u32);
        for line in &h {
            c.input.string_field(&line.name);
            c.input.string_field(&line.value);
        }
        let mut headers = HeadersIR::new(id, headerblock::new(&h));
        headers.fin = fin;
        if let Some(p) = &p {
            headers.has_priority = true;
            headers.weight = p.weight as i32;
            headers.parent_stream_id = p.stream_dependency;
            headers.exclusive = p.is_exclusive;
        }
        if pad > 0 {
            headers.set_padding_len(pad as i32);
        }
        c.output.data(&f.serialize_headers(&headers));
    }
    c.check(
        "QUICHE_FRAMER_REFERENCE",
        "6639ca3abcb5dd34abb089219379aafa6ad08b8f9b5d2428cca5fe5061013c06",
    );
}

#[test]
fn test_alt_svc_round_trip() {
    let values: [&[u8]; 6] = [
        b"clear",
        b"h2=\":443\"",
        b"hq=\":433\"; quic=1; quic=facd",
        b"foo=\"[::1]:443\"; ma=442; v=\"8,9,211\"",
        b"%3Fh2=\"a\\\"b:43\",h3=\"c\\\\d:456\"",
        b"%CFh2=\":444\"",
    ];
    for v in values {
        let (got, ok) = parse_alt_svc_header_field_value(v);
        assert!(
            ok && serialize_alt_svc_header_field_value(&got) == v,
            "round trip {:?}: {:?}",
            String::from_utf8_lossy(v),
            got
        );
    }
}

#[test]
fn test_decoder_adapter_state_numbers() {
    for (i, state) in [
        SpdyState::StateError,
        SpdyState::ReadyForFrame,
        SpdyState::FrameComplete,
        SpdyState::ReadingCommonHeader,
        SpdyState::ControlFramePayload,
        SpdyState::ReadDataFramePaddingLength,
        SpdyState::ConsumePadding,
        SpdyState::IgnoreRemainingPayload,
        SpdyState::ForwardStreamFrame,
        SpdyState::ControlFrameBeforeHeaderBlock,
        SpdyState::ControlFrameHeaderBlock,
        SpdyState::GoAwayFramePayload,
        SpdyState::SettingsFrameHeader,
        SpdyState::SettingsFramePayload,
        SpdyState::AltSvcFramePayload,
        SpdyState::ExtensionFramePayload,
    ]
    .into_iter()
    .enumerate()
    {
        assert!(state as usize == i, "SpdyState {} = {}", i, state as usize);
    }
}
