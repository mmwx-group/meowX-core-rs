// Rust translation of internal/quiche/http2/hpack/hpack_codec_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;
use crate::internal::quiche::common::{Header, Headers};
// math/rand of the Go standard library, for the operation sequences of the Go tests.
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::quiche::internal::reference::{hex, Buffer, Comparison};
use crate::internal::testutil::headerblock;

/// The Go listener holds a pointer to the output buffer of the comparison and
/// lives as long as the test. Here one is built around the two pieces of state
/// for each decoder call.
struct RecordListener<'a> {
    out: &'a mut Buffer,
    headers: &'a mut Headers,
}

impl HpackDecoderListener for RecordListener<'_> {
    fn on_header_list_start(&mut self) {
        self.out.u8(b'B');
        self.headers.clear();
    }

    fn on_header(&mut self, name: &[u8], value: &[u8]) {
        self.out.u8(b'H');
        self.out.string_field(name);
        self.out.string_field(value);
        self.headers.push(Header::new(name, value));
    }

    fn on_header_list_end(&mut self) {
        self.out.u8(b'E');
    }

    fn on_header_error_detected(&mut self, msg: &str) {
        self.out.u8(b'!');
        self.out.string_field(msg.as_bytes());
    }
}

#[test]
fn test_encoderator_uses_one_table_policy_per_next() {
    // Encoderator::Next takes a snapshot before the first listener callback.
    // The next invocation sees the changed setting.
    //
    // The Go listener calls e.DisableCompression() itself, from inside the
    // first Next. A Rust listener is owned by the encoder and cannot reach
    // back into it, so it only counts its calls, and the test changes the
    // setting between the two calls; the expected fragments are the same.
    let mut e = HpackEncoder::new();
    let calls = Rc::new(Cell::new(0));
    let seen = calls.clone();
    e.set_header_listener(Box::new(move |_, _| seen.set(seen.get() + 1)));
    let mut enc = e.encode_representations(&headerblock::headers(&[
        (":method", "GET"),
        (":path", "/"),
        (":scheme", "https"),
    ]));
    let got = enc.next(&mut e, 1);
    if got != [0x82] || !enc.has_next() {
        panic!("first fragment {}, more = {}", hex(&got), enc.has_next());
    }
    if calls.get() != 2 {
        panic!("listener ran {} times in the first fragment", calls.get());
    }
    e.disable_compression();
    let want = b"\x84\x00\x07:scheme\x05https";
    let got = enc.next(&mut e, 128);
    if got != want || enc.has_next() {
        panic!(
            "last fragment {}, want {}, more = {}",
            hex(&got),
            hex(want),
            enc.has_next()
        );
    }
}

fn read_int(c: &mut Comparison, prefix: u8, b: &[u8]) {
    c.op(b'v');
    c.input.u8(prefix);
    c.input.data(b);
    let mut d = HpackVarintDecoder::default();
    let mut db = DecodeBuffer::new(b);
    let prefix_value = db.decode_uint8();
    let status = d.start(prefix_value, prefix, &mut db);
    c.output.u8(status as u8);
    c.output.u32(db.offset() as u32);
    if status == DecodeStatus::DecodeDone {
        c.output.u64(d.value());
    }
}

fn read_huffman(c: &mut Comparison, mut data: &[u8], chunk: usize) -> (Vec<u8>, bool) {
    c.op(b'h');
    c.input.u32(chunk as u32);
    c.input.data(data);
    let mut d = HpackHuffmanDecoder::default();
    let mut result = Vec::new();
    let mut ok = true;
    while !data.is_empty() && ok {
        let mut n = chunk;
        if n > data.len() {
            n = data.len();
        }
        ok = d.decode(&data[..n], &mut result);
        data = &data[n..];
    }
    let end = d.input_properly_terminated();
    c.output.bool(ok);
    c.output.bool(end);
    c.output.data(&result);
    (result, ok && end)
}

#[test]
fn test_varints_and_huffman_reference() {
    let mut c = Comparison::new();
    let mut r = Rand::new(89711);
    for prefix in 3u8..=8 {
        let mask = ((1u32 << prefix) - 1) as u8;
        let mut values: Vec<u64> = vec![
            0,
            1,
            mask as u64 - 1,
            mask as u64,
            mask as u64 + 1,
            127,
            128,
            254,
            255,
            256,
            16383,
            16384,
            u32::MAX as u64,
            u64::MAX,
            u64::MAX - 1,
        ];
        for i in 0..400 {
            values.push(r.uint64() >> (i % 64));
        }
        for (i, &v) in values.iter().enumerate() {
            let high = (r.uint32() as u8) & !mask;
            c.op(b'V');
            c.input.u8(high);
            c.input.u8(prefix);
            c.input.u64(v);
            let mut encoded = Vec::new();
            encode_varint(high, prefix, v, &mut encoded);
            c.output.data(&encoded);
            read_int(&mut c, prefix, &encoded);
            if i < 20 && encoded.len() > 1 {
                read_int(&mut c, prefix, &encoded[..encoded.len() - 1]);
            }
            let mut d = HpackVarintDecoder::default();
            let mut frag = DecodeBuffer::new(&[]);
            let mut status = d.start(encoded[0], prefix, &mut frag);
            for x in &encoded[1..] {
                if status != DecodeStatus::DecodeInProgress {
                    panic!("premature end of varint");
                }
                let mut frag = DecodeBuffer::new(std::slice::from_ref(x));
                status = d.resume(&mut frag);
            }
            if status != DecodeStatus::DecodeDone || d.value() != v {
                panic!("varint roundtrip {}", v);
            }
        }
        for last in 0..256 {
            let mut b = vec![0xffu8; 10];
            b.push(last as u8);
            read_int(&mut c, prefix, &b);
            for j in 1..10 {
                b[j] = 0x80;
            }
            read_int(&mut c, prefix, &b);
        }
    }
    for i in 0..256 {
        read_huffman(&mut c, &[i as u8], 1);
        read_huffman(&mut c, &[0xff, 0xff, 0xff, i as u8], 2);
    }
    for i in 0..360 {
        let mut data = vec![0u8; i];
        r.read(&mut data);
        if i == 256 {
            for (j, x) in data.iter_mut().enumerate() {
                *x = j as u8;
            }
        }
        c.op(b'H');
        c.input.data(&data);
        let mut encoded = Vec::new();
        huffman_encode(&data, huffman_size(&data), &mut encoded);
        c.output.data(&encoded);
        for chunk in [1, 7, 4096] {
            let (decoded, ok) = read_huffman(&mut c, &encoded, chunk);
            if !ok || data != decoded {
                panic!(
                    "Huffman roundtrip: i={} chunk={} encoded={}",
                    i,
                    chunk,
                    hex(&encoded)
                );
            }
        }
        read_huffman(&mut c, &data, 5);
        if !encoded.is_empty() {
            let last = encoded.len() - 1;
            encoded[last] ^= 1;
            read_huffman(&mut c, &encoded, 32);
        }
    }
    c.check(
        "QUICHE_HPACK_REFERENCE",
        "c252af1668040efe20cfa822feac8cc5513cdacd13a2df73c7b894cdf456995f",
    );
}

/// The state the closures of TestHpackCodecReference share.
struct CodecReference {
    c: Comparison,
    e: HpackEncoder,
    d: HpackDecoder,
    /// recordListener.headers
    headers: Headers,
}

impl CodecReference {
    fn reset(&mut self, limit: u32) {
        self.c.op(b'R');
        self.c.input.u32(limit);
        self.e = HpackEncoder::new();
        self.d = HpackDecoder::new(limit as u64);
    }

    fn setting(&mut self, size: u32) {
        self.c.op(b'S');
        self.c.input.u32(size);
        self.e.apply_header_table_size_setting(size as u64);
        self.c.op(b's');
        self.c.input.u32(size);
        self.d.apply_header_table_size_setting(size);
    }

    fn encode(&mut self, headers: &Headers, chunk: usize) -> Vec<u8> {
        self.c.op(b'E');
        self.c.input.u32(chunk as u32);
        self.c.input.u32(headers.len() as u32);
        for h in headers {
            self.c.input.string_field(&h.name);
            self.c.input.string_field(&h.value);
        }
        let block = headerblock::new(headers);
        let mut data = Vec::new();
        if chunk == 0 {
            data = self.e.encode_header_block(&block);
            self.c.output.data(&data);
        } else {
            let mut p = self.e.encode_header_set(&block);
            while p.has_next() {
                let buf = p.next(&mut self.e, chunk);
                data.extend_from_slice(&buf);
                self.c.output.data(&buf);
            }
        }
        self.c.output.u32(self.e.get_dynamic_table_size() as u32);
        data
    }

    fn decode(&mut self, mut b: &[u8], chunk: usize) -> bool {
        self.c.op(b'D');
        self.c.input.u32(chunk as u32);
        self.c.input.data(b);
        let mut ok = self.d.start_decoding_block(&mut RecordListener {
            out: &mut self.c.output,
            headers: &mut self.headers,
        });
        while ok {
            let mut n = chunk;
            if n > b.len() {
                n = b.len();
            }
            let mut buf = b[..n].to_vec();
            let mut db = DecodeBuffer::new(&buf);
            ok = self.d.decode_fragment(
                &mut db,
                &mut RecordListener {
                    out: &mut self.c.output,
                    headers: &mut self.headers,
                },
            );
            let offset = db.offset();
            self.c.output.u32(offset as u32);
            self.c.output.bool(ok);
            if ok && db.has_data() {
                panic!("unused bytes");
            }
            // Go overwrites the fragment here to catch a decoder that kept a
            // view of it. The borrow of buf has ended by this point, so no such
            // view can exist in Rust; the step is kept for correspondence.
            buf.fill(0xdd);
            b = &b[offset..];
            if b.is_empty() {
                break;
            }
        }
        if ok {
            ok = self.d.end_decoding_block(&mut RecordListener {
                out: &mut self.c.output,
                headers: &mut self.headers,
            });
        }
        self.c.output.bool(ok);
        self.c.output.u8(self.d.error_code() as u8);
        self.c.output.u32(self.d.get_dynamic_table_size() as u32);
        ok
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    assert!(digits.len() % 2 == 0, "odd hex length");
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn test_hpack_codec_reference() {
    let mut r = Rand::new(86255);
    // Go leaves the encoder and the decoder nil until the first reset.
    let mut t = CodecReference {
        c: Comparison::new(),
        e: HpackEncoder::new(),
        d: HpackDecoder::new(0),
        headers: Headers::new(),
    };
    t.reset(32768);
    for i in 0..800usize {
        if i % 73 == 0 {
            t.setting(0);
            t.setting(8192);
        } else if i % 13 == 0 {
            t.setting(r.intn(16000) as u32);
        }
        if i % 19 == 0 {
            let n = r.intn(5000);
            t.c.op(b'B');
            t.c.input.u32(n as u32);
            t.e.set_header_table_size_bound(n as u64);
        }
        let authority = format!("www.example.{}:443", i % 17);
        let mut headers = headerblock::headers(&[
            ("accept", "*/*"),
            (":method", "CONNECT"),
            (":authority", authority.as_str()),
            ("cookie", "  a=b;  c=d; e=; ;\t"),
            ("cache-control", "no-cache"),
            ("x-1", "v1"),
            ("x-2", "v2"),
            ("X-1", "v3"),
        ]);
        let mut b = vec![0u8; r.intn(270)];
        r.read(&mut b);
        headers.push(Header::new("x-bin", &b));
        let data = t.encode(&headers, [0, 1, 7, 64, 127][i % 5]);
        if !t.decode(&data, [1, 8, 13, 1024][i % 4]) {
            panic!("generated block {} rejected {}", i, t.d.error_code());
        }
        if t.d.get_dynamic_table_size() != t.e.get_dynamic_table_size() {
            panic!("table mismatch {}", i);
        }
    }
    for text in [
        "",
        "80",
        "ff",
        "0080",
        "000000",
        "000000ff",
        "7f7f00",
        "3f813f",
        "2000",
        "8220",
        "202020",
        "4001618100",
        "4081ff00",
        "40016184ffffffff",
        "ffffffffffff7f",
        "00ffffffffffff7f",
        "017fffffffffff7f",
        "0081ffffffffffffffffffff0000",
        "000161ffffffffffffffffffffff01",
    ] {
        let b = unhex(text);
        for chunk in [1, 2, 20] {
            t.reset(250);
            t.decode(&b, chunk);
            t.reset(16);
            t.setting(10);
            t.setting(2000);
            t.decode(&b, chunk);
        }
    }
    for i in 0..4096 {
        t.reset(256);
        let mut b = vec![0u8; 1 + r.intn(140)];
        r.read(&mut b);
        if i < 256 {
            b[0] = i as u8;
        }
        let chunk = 1 + r.intn(48);
        t.decode(&b, chunk);
    }
    t.c.check(
        "QUICHE_HPACK_REFERENCE",
        "582ae0ae3d0bfa17e3908e7b6976e6b46d44fe79a3fadd811554a5149500aa43",
    );
}

#[test]
fn test_rfc7541_requests() {
    let requests = [
        headerblock::headers(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ]),
        headerblock::headers(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
            ("cache-control", "no-cache"),
        ]),
        headerblock::headers(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":path", "/index.html"),
            (":authority", "www.example.com"),
            ("custom-key", "custom-value"),
        ]),
    ];
    let mut e = HpackEncoder::new();
    for (i, expected) in [
        "828684418cf1e3c2e5f23a6ba0ab90f4ff",
        "828684be5886a8eb10649cbf",
        "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
    ]
    .into_iter()
    .enumerate()
    {
        let b = e.encode_header_block(&headerblock::new(&requests[i]));
        if hex(&b) != expected {
            panic!("RFC 7541 C.4.{} got {}", i + 1, hex(&b));
        }
    }
}

#[test]
fn test_entry_type_decoder_first_byte() {
    for (prefix, mask, typ) in [
        (0x00u8, 0x0fu8, HpackEntryType::UnindexedLiteralHeader),
        (0x10, 0x0f, HpackEntryType::NeverIndexedLiteralHeader),
        (0x20, 0x1f, HpackEntryType::DynamicTableSizeUpdate),
        (0x40, 0x3f, HpackEntryType::IndexedLiteralHeader),
        (0x80, 0x7f, HpackEntryType::IndexedHeader),
    ] {
        for i in 0..=mask {
            let b = prefix | i;
            let mut d = HpackEntryTypeDecoder::default();
            let first = [b];
            let mut db = DecodeBuffer::new(&first);
            let mut status = d.start(&mut db);
            if !db.empty() || d.entry_type() != typ {
                panic!("prefix {:02x} type {:?}", b, d.entry_type());
            }
            let mut want = i as u64;
            if i == mask {
                if status != DecodeStatus::DecodeInProgress {
                    panic!("prefix {:02x} did not request another byte", b);
                }
                db = DecodeBuffer::new(&[0x80, 0x01]);
                status = d.resume(&mut db);
                want += 128;
            }
            if status != DecodeStatus::DecodeDone || d.varint() != want || !db.empty() {
                panic!(
                    "prefix {:02x} returned ({:?},{}), want {}",
                    b,
                    status,
                    d.varint(),
                    want
                );
            }
        }
    }
}

#[derive(Debug, Default)]
struct HeaderBlockRecorder {
    starts: i32,
    headers: i32,
    ends: i32,
    compressed: u64,
    uncompressed: u64,
}

impl HeadersHandler for HeaderBlockRecorder {
    fn on_header_block_start(&mut self) {
        self.starts += 1;
    }

    fn on_header(&mut self, _name: &[u8], _value: &[u8]) {
        self.headers += 1;
    }

    fn on_header_block_end(&mut self, uncompressed: u64, compressed: u64) {
        self.ends += 1;
        self.uncompressed = uncompressed;
        self.compressed = compressed;
    }
}

#[test]
fn test_decoder_adapter_restores_no_op_handler() {
    let mut a = HpackDecoderAdapter::new();
    let r = Rc::new(RefCell::new(HeaderBlockRecorder::default()));
    for i in 0..3 {
        if i == 1 {
            let handler: HeadersHandlerRef = r.clone();
            a.handle_control_frame_headers_start(Some(handler));
        }
        if !a.handle_control_frame_headers_data(&[])
            || !a.handle_control_frame_headers_data(&[0x82])
            || !a.handle_control_frame_headers_complete()
        {
            panic!("block {} failed: {}", i, a.error_code());
        }
    }
    let r = r.borrow();
    if r.starts != 1
        || r.headers != 1
        || r.ends != 1
        || r.uncompressed != ":methodGET".len() as u64
        || r.compressed != 1
    {
        panic!("callbacks {:?}", r);
    }
}

#[test]
fn test_decoder_dynamic_table_wrap_and_clear() {
    const SIZE: u64 = HPACK_ENTRY_SIZE_OVERHEAD + 2;
    let mut table = HpackDecoderDynamicTable::default();
    table.dynamic_table_size_update(3 * SIZE);
    for i in 0..20usize {
        table.insert(b"x".to_vec(), (i % 10).to_string().into_bytes());
        let mut j = 0;
        while j < 3 && j <= i {
            let e = table.lookup(j as u64);
            let want = ((i - j) % 10).to_string();
            if e.map(|e| e.value()) != Some(want.as_bytes()) {
                panic!("insert {}, index {} = {:?}", i, j, e);
            }
            j += 1;
        }
        if table.lookup(3).is_some() {
            panic!("retained an evicted entry");
        }
    }
    let capacity = table.table.capacity();
    table.dynamic_table_size_update(SIZE);
    table.insert(b"x".to_vec(), b"10".to_vec());
    if table.lookup(0).is_some() || table.current_size != 0 || table.table.capacity() != capacity {
        panic!("oversized entry should clear the table and retain its storage");
    }
}
