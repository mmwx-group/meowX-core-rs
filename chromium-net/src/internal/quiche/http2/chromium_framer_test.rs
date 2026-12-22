// Rust translation of internal/quiche/http2/chromium_framer_test.go (naiveproxy-go e610e492).

// These tests drive internal/net/spdy, so mod.rs compiles the file under
// that package's feature.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::internal::base::{time_ticks_now, TimeTicks};
use crate::internal::net::base::IOBuffer;
use crate::internal::net::spdy;
use crate::internal::quiche::common::{Header, HttpHeaderBlock};
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::quiche::http2::decoder::{
    ErrorCode, FrameType, PriorityFields, SettingsParameter,
};
use crate::internal::quiche::http2::hpack::HeadersHandler;
use crate::internal::quiche::internal::reference::{Buffer, Comparison};
use crate::internal::testutil::headerblock;

struct BufferedTrace<'a> {
    t: &'a mut Buffer,
    accept: bool,
}

impl BufferedTrace<'_> {
    fn dependency(&mut self, p: PriorityFields) {
        self.t.u32(p.stream_dependency);
        self.t.u32(p.weight);
        self.t.bool(p.is_exclusive);
    }

    fn block(&mut self, b: &HttpHeaderBlock) {
        self.t.u32(b.len() as u32);
        for field in headerblock::consolidated(b) {
            self.t.string_field(&field.name);
            self.t.string_field(&field.value);
        }
    }
}

impl spdy::BufferedFramerVisitor for BufferedTrace<'_> {
    fn on_error(&mut self, e: FramerError) {
        self.t.u8(1);
        self.t.u32(e as u32);
    }
    fn on_stream_error(&mut self, id: u32, detail: &str) {
        self.t.u8(2);
        self.t.u32(id);
        self.t.string_field(detail.as_bytes());
    }
    fn on_data_frame_header(&mut self, id: u32, n: usize, fin: bool) {
        self.t.u8(3);
        self.t.u32(id);
        self.t.u32(n as u32);
        self.t.bool(fin);
    }
    fn on_stream_frame_data(&mut self, id: u32, data: &[u8]) {
        self.t.u8(4);
        self.t.u32(id);
        self.t.data(data);
    }
    fn on_stream_end(&mut self, id: u32) {
        self.t.u8(5);
        self.t.u32(id);
    }
    fn on_stream_padding(&mut self, id: u32, n: usize) {
        self.t.u8(6);
        self.t.u32(id);
        self.t.u32(n as u32);
    }
    fn on_rst_stream(&mut self, id: u32, code: ErrorCode) {
        self.t.u8(7);
        self.t.u32(id);
        self.t.u32(code.0);
    }
    fn on_settings(&mut self) {
        self.t.u8(8);
    }
    fn on_setting(&mut self, id: SettingsParameter, v: u32) {
        self.t.u8(9);
        self.t.u32(id.0 as u32);
        self.t.u32(v);
    }
    fn on_settings_ack(&mut self) {
        self.t.u8(10);
    }
    fn on_settings_end(&mut self) {
        self.t.u8(11);
    }
    fn on_ping(&mut self, id: u64, ack: bool) {
        self.t.u8(12);
        self.t.u64(id);
        self.t.bool(ack);
    }
    fn on_go_away(&mut self, id: u32, code: ErrorCode, debug: &[u8]) {
        self.t.u8(13);
        self.t.u32(id);
        self.t.u32(code.0);
        self.t.string_field(debug);
    }
    fn on_headers(
        &mut self,
        id: u32,
        has_priority: bool,
        weight: i32,
        parent_stream_id: u32,
        exclusive: bool,
        fin: bool,
        b: HttpHeaderBlock,
        _: TimeTicks,
    ) {
        self.t.u8(14);
        self.t.u32(id);
        self.t.bool(has_priority);
        if has_priority {
            self.dependency(PriorityFields {
                stream_dependency: parent_stream_id,
                weight: weight as u32,
                is_exclusive: exclusive,
            });
        }
        self.t.bool(fin);
        self.block(&b);
    }
    fn on_window_update(&mut self, id: u32, delta: i32) {
        self.t.u8(15);
        self.t.u32(id);
        self.t.u32(delta as u32);
    }
    fn on_push_promise(&mut self, id: u32, promised: u32, b: HttpHeaderBlock) {
        self.t.u8(16);
        self.t.u32(id);
        self.t.u32(promised);
        self.block(&b);
    }
    fn on_alt_svc(&mut self, id: u32, origin: &[u8], services: &[AlternativeService]) {
        self.t.u8(17);
        self.t.u32(id);
        self.t.string_field(origin);
        self.t.u32(services.len() as u32);
    }
    fn on_unknown_frame(&mut self, id: u32, kind: FrameType) -> bool {
        self.t.u8(18);
        self.t.u32(id);
        self.t.u8(kind.0);
        self.accept
    }
}

fn settings_frame(f: &Framer, values: &[(u16, u32)]) -> Vec<u8> {
    f.serialize_settings(&SettingsIR {
        values: values
            .iter()
            .map(|&(id, value)| (SettingsParameter(id), value))
            .collect(),
        is_ack: false,
    })
}

#[test]
fn test_chromium_buffered_spdy_framer() {
    let mut c = Comparison::new();
    let mut prng = Rand::new(813417);
    let mut compare = |accept: bool, limit: u32, table: u32, parts: &[&[u8]]| {
        c.op(b'B');
        c.input.bool(accept);
        c.input.u32(limit);
        c.input.u32(table);
        c.input.u32(parts.len() as u32);
        let d = spdy::BufferedFramer::new(limit, Rc::new(time_ticks_now));
        d.update_header_decoder_table_size(table);
        for part in parts {
            c.input.data(part);
            let n = d.process_input(
                part,
                &mut BufferedTrace {
                    t: &mut c.output,
                    accept,
                },
            );
            c.output.u8(0);
            c.output.u32(n as u32);
            c.output.u32(d.state() as u32);
            c.output.u32(d.framer_error() as u32);
            c.output.bool(d.has_error());
        }
    };
    let mut f = Framer::default();
    let settings = settings_frame(
        &f,
        &[
            (SettingsParameter::HEADER_TABLE_SIZE.0, 65536),
            (SettingsParameter::INITIAL_WINDOW_SIZE.0, 1 << 26),
        ],
    );
    let priority = PriorityFields {
        weight: 147,
        stream_dependency: 1,
        is_exclusive: true,
    };
    // Go serializes one block twice. A clone would join the repeated values,
    // so each frame gets its own.
    let fields = || {
        headerblock::new(&headerblock::headers(&[
            (":status", "200"),
            ("set-cookie", "first"),
            ("cookie", "one"),
            ("set-cookie", "second"),
            ("cookie", "two"),
        ]))
    };
    let mut headers = HeadersIR::new(3, fields());
    headers.has_priority = true;
    headers.weight = priority.weight as i32;
    headers.parent_stream_id = priority.stream_dependency;
    headers.exclusive = priority.is_exclusive;
    headers.set_padding_len(8);
    let response = f.serialize_headers(&headers);
    let mut headers = HeadersIR::new(5, fields());
    headers.fin = true;
    let repeat = f.serialize_headers(&headers);
    let alt = f.serialize_unknown(&UnknownIR::new(
        0,
        FrameType::ALT_SVC,
        0,
        b"\x00\x02okh2=\":443\"",
    ));
    let push = f.serialize_unknown(&UnknownIR::new(
        1,
        FrameType::PUSH_PROMISE,
        4,
        &[0, 0, 0, 2, 0x82, 0x87, 0x84],
    ));
    let bad_name = f.serialize_unknown(&UnknownIR::new(
        1,
        FrameType::HEADERS,
        4,
        &[0x88, 0x40, 1, b'X', 1, b'v'],
    ));
    let mut data_ir = DataIR::new(3, b"abc");
    data_ir.fin = true;
    data_ir.set_padding_len(8);
    let all = [
        settings,
        f.serialize_settings(&SettingsIR {
            values: SettingsMap::new(),
            is_ack: true,
        }),
        f.serialize_ping(&PingIR {
            id: 17179869184,
            is_ack: true,
        }),
        response,
        f.serialize_data(&data_ir),
        repeat,
        push,
        bad_name,
        f.serialize_rst_stream(&RstStreamIR::new(3, ErrorCode::CANCEL)),
        f.serialize_window_update(&WindowUpdateIR::new(5, 512)),
        alt,
        f.serialize_unknown(&UnknownIR::new(1, FrameType(0xb), 0, b"unknown")),
        f.serialize_go_away(&GoAwayIR::new(
            3,
            ErrorCode::NO_ERROR,
            "debug".repeat(280).as_bytes(),
        )),
    ]
    .concat();
    compare(true, 1 << 18, 65536, &[&all]);
    for i in 0..=all.len() {
        compare(true, 1 << 18, 65536, &[&all[..i], &all[i..]]);
    }
    for i in 0..1200usize {
        let mut data = all[..all.len() - 1400].to_vec();
        for _ in 0..i % 4 {
            let at = prng.intn(data.len());
            data[at] = prng.intn(256) as u8;
        }
        let cut = prng.intn(data.len() + 1);
        compare(
            i % 3 != 0,
            (i % 256 + 1) as u32,
            4096,
            &[&data[..cut], &data[cut..]],
        );
    }
    c.check(
        "QUICHE_SPDY_REFERENCE",
        "df84d165ac6b80f09b3c866ebc587ede3b31c3ae7c363729e605760a17327f8f",
    );
}

#[test]
fn test_chromium_alps() {
    let mut c = Comparison::new();
    let f = Framer::default();
    let mut compare = |data: &[u8]| {
        c.op(b'A');
        c.input.data(data);
        let mut d = spdy::AlpsDecoder::new();
        c.output.u8(d.decode(data) as u8);
        c.output.u8(d.error_bypass() as u8);
        c.output.u32(d.settings_frame_count() as u32);
        c.output.u32(d.settings().len() as u32);
        for param in d.settings().in_order() {
            c.output.u32(param.parameter.0 as u32);
            c.output.u32(param.value);
        }
        c.output.u32(d.accept_ch().len() as u32);
        for hint in d.accept_ch() {
            c.output.string_field(&hint.origin);
            c.output.string_field(&hint.value);
        }
    };
    let a = settings_frame(&f, &[(3, 55), (4, 8192), (8, 1), (0x12, 20)]);
    let b = settings_frame(&f, &[(3, 6), (4, 1024), (9, 1)]);
    let values = b"\x00\x09https://a\x00\x09sec-ch-ua\x00\x09https://b\x00\x00";
    for id in [0, 1] {
        for kind in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, ACCEPT_CH.0, 0xff] {
            for flags in [0, 1, 4, 0x80] {
                for n in 0..=values.len() {
                    let mid = f.serialize_unknown(&UnknownIR::new(
                        id,
                        FrameType(kind),
                        flags,
                        &values[..n],
                    ));
                    compare(&[&a[..], &mid, &b].concat());
                }
            }
        }
    }
    let mid = f.serialize_unknown(&UnknownIR::new(0, ACCEPT_CH, 0, values));
    let packet = [a, mid, b].concat();
    for n in 0..=packet.len() {
        compare(&packet[..n]);
    }
    c.check(
        "QUICHE_SPDY_REFERENCE",
        "3913644bcbe21716e29a90892204804d9f63c4d44fefc420479a02eb66372870",
    );
}

#[test]
fn test_chromium_header_coalescer() {
    let mut c = Comparison::new();
    let mut compare = |limit: u32, fields: &[&Header]| {
        c.op(b'H');
        c.input.u32(limit);
        c.input.u32(fields.len() as u32);
        let mut h = spdy::HeaderCoalescer::new(limit);
        h.on_header_block_start();
        for f in fields {
            c.input.string_field(&f.name);
            c.input.string_field(&f.value);
            h.on_header(&f.name, &f.value);
            c.output.bool(h.error_seen());
        }
        h.on_header_block_end(0, 0);
        BufferedTrace {
            t: &mut c.output,
            accept: true,
        }
        .block(&h.release_headers());
    };
    let status = Header::new(":status", "200");
    let last = Header::new("z", "next");
    for i in 0..256u32 {
        let part = [i as u8];
        compare(
            512,
            &[
                &status,
                &Header::new([b"x", &part[..]].concat(), "v"),
                &last,
            ],
        );
        compare(
            512,
            &[
                &status,
                &Header::new([b":x", &part[..]].concat(), "v"),
                &last,
            ],
        );
        compare(
            512,
            &[
                &status,
                &Header::new("x", [b"a", &part[..], b"b"].concat()),
                &last,
            ],
        );
        compare(
            i,
            &[
                &status,
                &Header::new("cookie", "a"),
                &last,
                &Header::new("cookie", "b"),
                &last,
            ],
        );
        compare(i, &[&last, &status]);
        compare(i, &[&status, &status, &Header::new("", "x")]);
    }
    c.check(
        "QUICHE_SPDY_REFERENCE",
        "05d32213f0990c51030bd9592e885b13e3b7f1c311d7a26501609b08e47a6d8c",
    );
}

#[test]
fn test_chromium_priority_dependencies() {
    let mut c = Comparison::new();
    let mut prng = Rand::new(1173983);
    let mut d = spdy::PriorityDependencies::new();
    for _ in 0..10000 {
        let action = b"CUUD"[prng.intn(4)];
        let id = (2 * prng.intn(63) + 1) as u32;
        let p = prng.intn(8) as u8;
        c.op(action);
        c.input.u32(id);
        if action != b'D' {
            c.input.u8(p);
        }
        match action {
            b'C' => {
                let mut fields = PriorityFields::default();
                let mut weight = 0;
                d.on_stream_creation(
                    id,
                    p,
                    &mut fields.stream_dependency,
                    &mut weight,
                    &mut fields.is_exclusive,
                );
                fields.weight = weight as u32;
                BufferedTrace {
                    t: &mut c.output,
                    accept: true,
                }
                .dependency(fields);
            }
            b'U' => {
                let changes = d.on_stream_update(id, p);
                c.output.u32(changes.len() as u32);
                for change in changes {
                    c.output.u32(change.id);
                    BufferedTrace {
                        t: &mut c.output,
                        accept: true,
                    }
                    .dependency(PriorityFields {
                        stream_dependency: change.parent_stream_id,
                        weight: change.weight as u32,
                        is_exclusive: change.exclusive,
                    });
                }
            }
            _ => d.on_stream_destruction(id),
        }
    }
    c.check(
        "QUICHE_SPDY_REFERENCE",
        "6494a41f1d3915dc4df80c1ced994cfbc7ae031c857a433a0dab1d64ee403d7d",
    );
}

#[test]
fn test_chromium_spdy_read_queue() {
    // Shared with the consume callbacks, which write to the output.
    let c = Rc::new(RefCell::new(Comparison::new()));
    let mut prng = Rand::new(47621);
    for i in 0..320 {
        c.borrow_mut().op(b'Q');
        let q = spdy::ReadQueue::new();
        const STEPS: u32 = 24;
        c.borrow_mut().input.u32(STEPS);
        let consume: spdy::ConsumeCallback = {
            let c = c.clone();
            Rc::new(move |n, _| c.borrow_mut().output.u32(n as u32))
        };
        for step in 0..STEPS {
            let mut data = Vec::new();
            if step == STEPS - 1 || step > 4 && prng.intn(16) == 0 {
                c.borrow_mut().input.u8(b'C');
                q.clear();
            } else if step < 3 || prng.intn(5) < 3 {
                let mut size = 1 + prng.intn(128);
                if i % 23 == 0 && step == 0 {
                    size = 8192;
                }
                let mut payload = vec![0; size];
                prng.read(&mut payload);
                c.borrow_mut().input.u8(b'E');
                c.borrow_mut().input.data(&payload);
                let buffer = spdy::Buffer::new(&payload);
                buffer.add_consume_callback(consume.clone());
                q.enqueue(buffer);
            } else {
                let mut size = 1 + prng.intn(512);
                if i % 23 == 0 {
                    size = 65536;
                }
                c.borrow_mut().input.u8(b'D');
                c.borrow_mut().input.u32(size as u32);
                let out = IOBuffer::new(size);
                let n = q.dequeue(&out);
                data = out.slice(..n).to_vec();
            }
            let output = &mut c.borrow_mut().output;
            output.u32(0);
            output.data(&data);
            output.u32(q.total_size() as u32);
            output.bool(q.is_empty());
        }
    }
    c.borrow().check(
        "QUICHE_SPDY_REFERENCE",
        "0f4e2120727bd30083f2bd3a25c2fecad6e1c7363fe20ffa7093a6f2a495cb4a",
    );
}
