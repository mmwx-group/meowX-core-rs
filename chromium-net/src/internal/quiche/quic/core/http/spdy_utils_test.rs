// Rust translation of internal/quiche/quic/core/http/spdy_utils_test.go (naiveproxy-go e610e492).

use std::ops::Range;

use super::super::qpack::QuicHeaderList;
use super::quic_spdy_session_test::{new_test_spdy_session, HeaderObserver};
use super::quic_spdy_stream_body_manager_test::copy_from;
use super::*;
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::quiche::http2;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::quiche::internal::reference::Comparison;
use crate::internal::testutil::headerblock;

fn check(c: &mut Comparison, list: &QuicHeaderList) {
    c.op(b'U');
    c.input.u32(list.headers.len() as u32);
    for e in &list.headers {
        c.input.string_field(&e.name);
        c.input.string_field(&e.value);
        c.output.bool(http2::is_valid_header_name(&e.name));
    }
    let mut length = -1i64;
    let (mut headers, mut trailers) = (HttpHeaderBlock::new(), HttpHeaderBlock::new());
    c.output.bool(copy_and_validate_headers(list, &mut length, &mut headers));
    c.output.u64(length as u64);
    c.output.bool(copy_and_validate_trailers(list, &mut trailers));
    for block in [&headers, &trailers] {
        c.output.u32(block.len() as u32);
        for e in headerblock::consolidated(block) {
            c.output.string_field(&e.name);
            c.output.string_field(&e.value);
        }
    }
}

#[test]
fn test_header_and_body_reference() {
    let mut c = Comparison::default();
    let mut rng = Rand::new(47003);
    let keys = [
        "content-length",
        "content-length",
        ":status",
        "",
        "status",
        "content-type",
        "set-cookie",
        "cookie",
        "host",
        "connection",
        "a\r\n",
        ":",
        "A",
        "aG",
        "x-a",
        "test",
        "v",
        "v",
    ];
    let values: [&[u8]; 19] = [
        b"",
        b"0",
        b" +1",
        b"001",
        b"-1",
        b"42",
        b"4\x004",
        b"4\x0005",
        b"9223372036854775808",
        b"18446744073709551615",
        b"18446744073709551616",
        b"0xbeef",
        b"a",
        b"b",
        b"c",
        b"status",
        b"\t",
        b"\x00a",
        b"\xff",
    ];
    for i in 0..=255u8 {
        let mut list = QuicHeaderList::default();
        list.on_header(&[i], b"test");
        check(&mut c, &list);
    }
    for i in 0..4096 {
        let mut list = QuicHeaderList::default();
        for _ in 0..rng.intn(10) {
            let mut key = keys[rng.intn(keys.len())];
            if i % 7 == 0 {
                key = "content-length";
            }
            list.on_header(key.as_bytes(), values[rng.intn(values.len())]);
        }
        check(&mut c, &list);
    }
    for _ in 0..512 {
        c.op(b'B');
        let mut m = StreamBodyManager::default();
        // Every body so far. The manager keeps offsets into it.
        let mut source = Vec::new();
        for _ in 0..4 + rng.intn(40) {
            match [0, 0, 0, 1, 1, 1, 1, 2, 3, 3, 3, 4][rng.intn(12)] {
                0 => {
                    let length = rng.uint32();
                    c.output.u64(m.on_non_body(length as u64));
                }
                1 => {
                    let mut body = vec![0u8; 1 + rng.intn(50)];
                    rng.read(&mut body);
                    let start = source.len() as u64;
                    source.extend_from_slice(&body);
                    m.on_body(start..source.len() as u64);
                }
                2 => {
                    let count = rng.intn(m.readable_bytes() + 1);
                    c.output.u64(m.on_body_consumed(count));
                }
                3 => {
                    let mut body = vec![0u8; rng.intn(65)];
                    let mut n = 0;
                    let consumed = m.read_body(copy_from(&source), &mut [&mut body], &mut n);
                    c.output.u64(consumed);
                    c.output.data(&body[..n]);
                }
                _ => m.clear(),
            }
            let mut vec: [Range<u64>; 3] = Default::default();
            let n = m.peek_body(&mut vec);
            c.output.u8(n as u8);
            for b in &vec[..n] {
                c.output.data(&source[b.start as usize..b.end as usize]);
            }
            c.output.u64(m.readable_bytes() as u64);
            c.output.u64(m.total_body_bytes_received());
        }
    }
    c.check("QUICHE_HTTP3_REFERENCE", "e18b3c1b5b620f852abfa820c502424e86f4fcae9dddbbdcf8879ef33c4aa936");
}

#[test]
fn test_initial_headers_have_independent_storage() {
    let o = HeaderObserver::new();
    let stream = o.new_stream(&new_test_spdy_session(1 << 18), 0);
    let mut headers = QuicHeaderList::default();
    headers.on_header(b":status", b"200");
    headers.on_header_block_end(10, 3);
    stream.on_initial_headers_complete(&headers, 3);
    headers.headers[0].value = b"201".to_vec();
    {
        let list = stream.header_list.borrow();
        assert!(
            list.headers[0].value == b"200" && list.uncompressed_header_bytes == 10 && list.compressed_header_bytes == 3,
            "stream headers changed with caller: {list:?}"
        );
    }
    stream.consume_header_list();
    assert!(
        stream.finished_reading_headers() && headers.headers[0].value == b"201",
        "consume affected caller's header list"
    );
}
