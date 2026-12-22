// Rust translation of internal/quiche/quic/core/http/http_codec_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};

use super::*;
use crate::internal::quiche::common::DataWriter;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::quiche::internal::reference::{Buffer, Comparison};

pub(super) fn test_frame_header(length: u64, kind: FrameType) -> Vec<u8> {
    let mut buffer = [0u8; 16];
    let mut writer = DataWriter::new(&mut buffer);
    if !write_frame_header(length, kind, &mut writer) {
        return Vec::new();
    }
    writer.data().to_vec()
}

#[derive(Default)]
struct Trace {
    out: RefCell<Buffer>,
    pause: Cell<usize>,
}

impl Trace {
    fn next(&self) -> bool {
        if self.pause.get() == 0 {
            return true;
        }
        self.pause.set(self.pause.get() - 1);
        self.pause.get() != 0
    }
    fn tag(&self, tag: u8, values: &[u64]) -> bool {
        let mut out = self.out.borrow_mut();
        out.u8(tag);
        for &v in values {
            out.u64(v);
        }
        self.next()
    }
    fn data(&self, tag: u8, data: &[u8]) -> bool {
        let mut out = self.out.borrow_mut();
        out.u8(tag);
        out.data(data);
        self.next()
    }
    fn bytes(&self) -> Vec<u8> {
        self.out.borrow().bytes().to_vec()
    }
}

impl Visitor for Trace {
    fn on_error(&self, d: &Decoder) {
        let mut out = self.out.borrow_mut();
        out.u8(1);
        out.u32(d.error_code().0);
        out.string_field(d.error_detail().as_bytes());
    }
    fn on_max_push_id_frame(&self) -> bool {
        self.tag(2, &[])
    }
    fn on_go_away_frame(&self, g: GoAwayFrame) -> bool {
        self.tag(3, &[g.id])
    }
    fn on_settings_frame_start(&self, h: u64) -> bool {
        self.tag(4, &[h])
    }
    fn on_settings_frame(&self, s: SettingsFrame) -> bool {
        self.data(5, &serialize_settings_frame(&s))
    }
    fn on_data_frame_start(&self, h: u64, n: u64) -> bool {
        self.tag(6, &[h, n])
    }
    fn on_data_frame_payload(&self, p: &[u8]) -> bool {
        self.data(7, p)
    }
    fn on_data_frame_end(&self) -> bool {
        self.tag(8, &[])
    }
    fn on_headers_frame_start(&self, h: u64, n: u64) -> bool {
        self.tag(9, &[h, n])
    }
    fn on_headers_frame_payload(&self, p: &[u8]) -> bool {
        self.data(10, p)
    }
    fn on_headers_frame_end(&self) -> bool {
        self.tag(11, &[])
    }
    fn on_priority_update_frame_start(&self, h: u64) -> bool {
        self.tag(12, &[h])
    }
    fn on_priority_update_frame(&self, u: PriorityUpdateFrame) -> bool {
        let mut out = self.out.borrow_mut();
        out.u8(13);
        out.u64(u.prioritized_element_id);
        out.string_field(&u.priority_field_value);
        self.next()
    }
    fn on_origin_frame_start(&self, h: u64) -> bool {
        self.tag(14, &[h])
    }
    fn on_origin_frame(&self, o: OriginFrame) -> bool {
        self.data(15, &serialize_origin_frame(&o))
    }
    fn on_accept_ch_frame_start(&self, h: u64) -> bool {
        self.tag(16, &[h])
    }
    fn on_accept_ch_frame(&self, a: AcceptCHFrame) -> bool {
        self.data(17, &serialize_accept_ch_frame(&a))
    }
    fn on_web_transport_stream_frame_type(&self, h: u64, id: u64) {
        let mut out = self.out.borrow_mut();
        out.u8(18);
        out.u64(h);
        out.u64(id);
    }
    fn on_metadata_frame_start(&self, h: u64, n: u64) -> bool {
        self.tag(19, &[h, n])
    }
    fn on_metadata_frame_payload(&self, p: &[u8]) -> bool {
        self.data(20, p)
    }
    fn on_metadata_frame_end(&self) -> bool {
        self.tag(21, &[])
    }
    fn on_unknown_frame_start(&self, typ: FrameType, h: u64, n: u64) -> bool {
        self.tag(22, &[typ.0, h, n])
    }
    fn on_unknown_frame_payload(&self, p: &[u8]) -> bool {
        self.data(23, p)
    }
    fn on_unknown_frame_end(&self) -> bool {
        self.tag(24, &[])
    }
}

/// io::Read over the test generator, as Go passes *rand.Rand to an io.Reader.
struct RandReader<'a>(&'a mut Rand);

impl std::io::Read for RandReader<'_> {
    fn read(&mut self, p: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(p);
        Ok(p.len())
    }
}

fn check(c: &mut Comparison, pause: usize, web: bool, parts: &[&[u8]]) {
    c.op(b'D');
    c.input.u32(pause as u32);
    c.input.bool(web);
    c.input.u32(parts.len() as u32);
    let trace = Trace { pause: Cell::new(pause), ..Trace::default() };
    let d = Decoder::new();
    if web {
        d.enable_web_transport_stream_parsing();
    }
    let mut pending = Vec::new();
    for b in parts {
        c.input.data(b);
        if d.error_code() != NO_ERROR {
            continue;
        }
        pending.extend_from_slice(b);
        let n = d.process_input(&pending, &trace);
        c.output.write(trace.out.take().bytes());
        c.output.u8(0);
        c.output.u32(n as u32);
        c.output.bool(d.at_frame_boundary());
        pending.drain(..n);
    }
    c.output.u32(d.decoded_frame_types().len() as u32);
    for kind in d.decoded_frame_types() {
        c.output.u64(kind.0);
    }
    let mut settings = SettingsFrame::new();
    c.output.bool(decode_settings(&parts.concat(), &mut settings));
    c.output.data(&serialize_settings_frame(&settings));
}

fn encode(c: &mut Comparison, v: u64, text: &[u8]) {
    c.op(b'E');
    c.input.u64(v);
    c.input.string_field(text);
    c.output.data(&serialize_headers_frame_header(v));
    c.output.data(&serialize_metadata_frame_header(v));
    c.output.data(&serialize_web_transport_stream_frame_header(v));
    c.output.data(&serialize_go_away_frame(GoAwayFrame { id: v }));
    let update = PriorityUpdateFrame { prioritized_element_id: v, priority_field_value: text.to_vec() };
    c.output.data(&serialize_priority_update_frame(&update));
    c.output.data(&serialize_data_frame_header(v));
}

#[test]
fn test_http3_reference() {
    let mut c = Comparison::default();
    let mut random = Rand::new(821909);
    for v in [
        0,
        1,
        62,
        63,
        64,
        65,
        127,
        255,
        1024,
        16383,
        16384,
        (1 << 30) - 1,
        1 << 30,
        (1 << 32) - 1,
        1 << 32,
        (1u64 << 62) - 1,
    ] {
        encode(&mut c, v, b"u=7, i");
        for kind in [
            FrameType::DATA,
            FrameType::HEADERS,
            FrameType::SETTINGS,
            FrameType::GO_AWAY,
            FrameType::ORIGIN,
            FrameType::MAX_PUSH_ID,
            FrameType::PRIORITY_UPDATE_REQUEST_STREAM,
            FrameType::ACCEPT_CH,
            FrameType::METADATA,
            FrameType::WEB_TRANSPORT_STREAM,
            FrameType(1 << 60),
        ] {
            let b = test_frame_header(v, kind);
            for split in 0..=b.len() {
                check(&mut c, 0, false, &[&b[..split], &b[split..]]);
                if kind == FrameType::WEB_TRANSPORT_STREAM {
                    check(&mut c, 0, true, &[&b[..split], &b[split..], &[1]]);
                }
            }
        }
    }
    for kind in [
        FrameType::DATA,
        FrameType::HEADERS,
        FrameType(2),
        FrameType(3),
        FrameType::SETTINGS,
        FrameType(5),
        FrameType(6),
        FrameType::GO_AWAY,
        FrameType(8),
        FrameType(9),
        FrameType::ORIGIN,
        FrameType::MAX_PUSH_ID,
        FrameType::PRIORITY_UPDATE_REQUEST_STREAM,
        FrameType::ACCEPT_CH,
        FrameType::METADATA,
        FrameType::WEB_TRANSPORT_STREAM,
        FrameType(1 << 40),
    ] {
        for n in 0..=18usize {
            let mut payload = vec![0u8; n];
            random.read(&mut payload);
            let b = [test_frame_header(n as u64, kind), payload].concat();
            for split in 0..=b.len() {
                check(&mut c, 0, false, &[&b[..split], &b[split..]]);
            }
        }
    }
    let cases: [&[u8]; 6] = [
        &[4, 4, 1, 2, 1, 3],
        &[4, 2, 1, 64],
        &[4, 1, 64],
        &[4, 0, 0, 0],
        &[0x40, 4, 0x80, 0, 0, 0],
        &[0x40, 0x89, 3, 2, b'a', b'b'],
    ];
    for b in cases {
        check(&mut c, 0, false, &[b]);
    }
    for _ in 0..2000 {
        let v = random.int63n(1 << 62) as u64;
        let mut noise = vec![0u8; random.intn(40)];
        random.read(&mut noise);
        encode(&mut c, v, &noise);
        let greased = serialize_greasing_frame(Some(&mut RandReader(&mut random))).unwrap();
        let pair = |origin: &[u8], value: &[u8]| AcceptCHPair { origin: origin.to_vec(), value: value.to_vec() };
        let stream = [
            serialize_settings_frame(&SettingsFrame::from([(0x1, v), (0x6, 65536), (0x33, 1)])),
            greased.clone(),
            serialize_data_frame_header(noise.len() as u64),
            noise.clone(),
            serialize_headers_frame_header(0),
            serialize_origin_frame(&OriginFrame { origins: vec![noise.clone(), b"https://example.org".to_vec()] }),
            serialize_accept_ch_frame(&AcceptCHFrame { entries: vec![pair(b"a", b"b"), pair(&noise, b"d")] }),
            serialize_priority_update_frame(&PriorityUpdateFrame {
                prioritized_element_id: v,
                priority_field_value: b"i".to_vec(),
            }),
            serialize_metadata_frame_header(0),
            serialize_go_away_frame(GoAwayFrame { id: v }),
            vec![FrameType::MAX_PUSH_ID.0 as u8, 1, 1],
            greased,
            noise,
        ]
        .concat();
        let mut stream = &stream[..];
        let mut parts: Vec<&[u8]> = Vec::new();
        while !stream.is_empty() {
            let n = (random.intn(25) + 1).min(stream.len());
            parts.push(&stream[..n]);
            stream = &stream[n..];
        }
        parts.push(&[]);
        let pause = random.intn(25);
        check(&mut c, pause, false, &parts);
    }
    c.check("QUICHE_HTTP3_REFERENCE", "a243a74a79cd90f6b889cb7ec21f304c9ed784c1d73ff03ca7327cdff31fcb4c");
}

struct PayloadProgress<'a> {
    trace: Trace,
    decoder: &'a Decoder,
    header_length: Cell<u64>,
    remaining_at_callback: Cell<u64>,
}

impl Visitor for PayloadProgress<'_> {
    fn on_data_frame_start(&self, header_length: u64, _: u64) -> bool {
        self.header_length.set(header_length);
        true
    }
    fn on_unknown_frame_start(&self, _: FrameType, header_length: u64, _: u64) -> bool {
        self.header_length.set(header_length);
        true
    }
    fn on_data_frame_payload(&self, _: &[u8]) -> bool {
        self.remaining_at_callback.set(self.decoder.remaining_frame_length.get());
        false
    }
    fn on_unknown_frame_payload(&self, _: &[u8]) -> bool {
        self.remaining_at_callback.set(self.decoder.remaining_frame_length.get());
        false
    }

    fn on_error(&self, d: &Decoder) {
        self.trace.on_error(d)
    }
    fn on_max_push_id_frame(&self) -> bool {
        self.trace.on_max_push_id_frame()
    }
    fn on_go_away_frame(&self, g: GoAwayFrame) -> bool {
        self.trace.on_go_away_frame(g)
    }
    fn on_settings_frame_start(&self, h: u64) -> bool {
        self.trace.on_settings_frame_start(h)
    }
    fn on_settings_frame(&self, s: SettingsFrame) -> bool {
        self.trace.on_settings_frame(s)
    }
    fn on_data_frame_end(&self) -> bool {
        self.trace.on_data_frame_end()
    }
    fn on_headers_frame_start(&self, h: u64, n: u64) -> bool {
        self.trace.on_headers_frame_start(h, n)
    }
    fn on_headers_frame_payload(&self, p: &[u8]) -> bool {
        self.trace.on_headers_frame_payload(p)
    }
    fn on_headers_frame_end(&self) -> bool {
        self.trace.on_headers_frame_end()
    }
    fn on_priority_update_frame_start(&self, h: u64) -> bool {
        self.trace.on_priority_update_frame_start(h)
    }
    fn on_priority_update_frame(&self, u: PriorityUpdateFrame) -> bool {
        self.trace.on_priority_update_frame(u)
    }
    fn on_origin_frame_start(&self, h: u64) -> bool {
        self.trace.on_origin_frame_start(h)
    }
    fn on_origin_frame(&self, o: OriginFrame) -> bool {
        self.trace.on_origin_frame(o)
    }
    fn on_accept_ch_frame_start(&self, h: u64) -> bool {
        self.trace.on_accept_ch_frame_start(h)
    }
    fn on_accept_ch_frame(&self, a: AcceptCHFrame) -> bool {
        self.trace.on_accept_ch_frame(a)
    }
    fn on_web_transport_stream_frame_type(&self, h: u64, id: u64) {
        self.trace.on_web_transport_stream_frame_type(h, id)
    }
    fn on_metadata_frame_start(&self, h: u64, n: u64) -> bool {
        self.trace.on_metadata_frame_start(h, n)
    }
    fn on_metadata_frame_payload(&self, p: &[u8]) -> bool {
        self.trace.on_metadata_frame_payload(p)
    }
    fn on_metadata_frame_end(&self) -> bool {
        self.trace.on_metadata_frame_end()
    }
    fn on_unknown_frame_end(&self) -> bool {
        self.trace.on_unknown_frame_end()
    }
}

#[test]
fn test_decoder_payload_accounting_and_resume() {
    for (frame_type, remaining) in [(FrameType::DATA, 2), (FrameType(0x20), 1)] {
        let d = Decoder::new();
        let v = PayloadProgress {
            trace: Trace::default(),
            decoder: &d,
            header_length: Cell::new(0),
            remaining_at_callback: Cell::new(0),
        };
        // Both fields are deliberately longer than their minimal encoding.
        let wire = [0x40, frame_type.0 as u8, 0x80, 0, 0, 2, b'a', b'b'];
        for (i, &b) in wire.iter().enumerate() {
            let n = d.process_input(&[b], &v);
            assert!(n == 1 && d.error_code() == NO_ERROR, "{frame_type:?} byte {i}: {n} {}", d.error_detail());
            if i == 6 {
                let state = (v.header_length.get(), v.remaining_at_callback.get(), d.remaining_frame_length.get());
                assert_eq!(state, (6, remaining, 1), "{frame_type:?}");
            }
        }
        assert_eq!(d.state.get(), DecoderState::FinishParsing);
        assert!(d.process_input(&[], &v) == 0 && d.at_frame_boundary(), "end callback was not resumed");
        // OnDataFrameEnd or OnUnknownFrameEnd
        let end_type = if frame_type == FrameType::DATA { 8 } else { 24 };
        assert_eq!(v.trace.bytes(), [end_type]);
    }
}

#[test]
fn test_encoder_rejects_invalid_lengths() {
    const OVERFLOW: u64 = 1 << 62;
    let update = PriorityUpdateFrame { prioritized_element_id: OVERFLOW, priority_field_value: b"u=1".to_vec() };
    for frame in [
        serialize_data_frame_header(OVERFLOW),
        serialize_headers_frame_header(OVERFLOW),
        serialize_settings_frame(&SettingsFrame::from([(1, OVERFLOW)])),
        serialize_settings_frame(&SettingsFrame::from([(OVERFLOW, 1)])),
        serialize_go_away_frame(GoAwayFrame { id: OVERFLOW }),
        serialize_priority_update_frame(&update),
        serialize_web_transport_stream_frame_header(OVERFLOW),
        serialize_metadata_frame_header(OVERFLOW),
        serialize_origin_frame(&OriginFrame { origins: vec![vec![0; 65536]] }),
    ] {
        assert!(frame.is_empty(), "encoder accepted an unrepresentable field");
    }
}

#[test]
fn test_decoder_rejects_push_before_length() {
    for kind in [FrameType::CANCEL_PUSH, FrameType::PUSH_PROMISE] {
        let (d, v) = (Decoder::new(), Trace::default());
        // A split, non-minimal type must be rejected before the length byte.
        assert!(d.process_input(&[0x40], &v) == 1 && d.error_code() == NO_ERROR, "{kind:?}");
        let n = d.process_input(&[kind.0 as u8, 1, 0], &v);
        assert!(n == 1 && d.error_code() == HTTP_FRAME_ERROR, "{kind:?}: {n} {}", d.error_detail());
    }
}

#[test]
fn test_decoder_origin_as_unknown_frame() {
    for size in [0u8, 1] {
        let (d, v) = (Decoder::new(), Trace::default());
        d.enable_origin_frame.set(false);
        let wire = &[FrameType::ORIGIN.0 as u8, size, 0][..2 + size as usize];
        let n = d.process_input(wire, &v);
        assert!(n == wire.len() && d.at_frame_boundary() && d.error_code() == NO_ERROR, "{size}: {n}");
        let want = Trace::default();
        want.on_unknown_frame_start(FrameType::ORIGIN, 2, size as u64);
        if size != 0 {
            want.on_unknown_frame_payload(&[0]);
        }
        want.on_unknown_frame_end();
        assert_eq!(v.bytes(), want.bytes(), "size {size}");
    }
}
