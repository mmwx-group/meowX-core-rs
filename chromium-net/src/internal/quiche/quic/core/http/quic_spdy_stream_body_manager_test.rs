// Rust translation of internal/quiche/quic/core/http/quic_spdy_stream_body_manager_test.go (naiveproxy-go e610e492).

use std::ops::Range;

use super::*;

/// The Go test lends slices to the manager. Here `source` plays the part of
/// the sequencer: the body at stream offset i is source[i].
pub(super) fn copy_from(source: &[u8]) -> impl Fn(u64, &mut [u8]) -> bool + '_ {
    |offset, dst| {
        dst.copy_from_slice(&source[offset as usize..offset as usize + dst.len()]);
        true
    }
}

#[test]
fn test_read_body_vector_and_trailing_bytes() {
    let source = b"abcdefgh";
    let mut m = StreamBodyManager::default();
    m.on_body(0..3);
    m.on_non_body(5);
    m.on_body(3..8);
    m.on_non_body(9);
    let (mut a, mut b, mut c) = ([0u8; 2], [0u8; 2], [0u8; 2]);
    let mut n = usize::MAX;
    let credit = m.read_body(copy_from(source), &mut [], &mut n);
    assert!(credit == 0 && n == 0 && m.readable_bytes() == 8, "empty iovec changed body");
    let credit = m.read_body(copy_from(source), &mut [&mut [], &mut a, &mut b, &mut [], &mut c], &mut n);
    assert_eq!((n, credit, &a, &b, &c), (6, 11, b"ab", b"cd", b"ef"));
    let mut vec: [Range<u64>; 1] = [0..0];
    assert_eq!((m.peek_body(&mut vec), &vec[0]), (1, &(6..8)), "remaining body");
    let credits = (m.on_body_consumed(1), m.on_body_consumed(1));
    assert_eq!(credits, (1, 10), "trailing non-body credit did not follow the last byte");
    assert!(m.peek_body(&mut vec) == 0 && vec[0].is_empty(), "empty body retained a stale view");
    assert!(
        m.total_body_bytes_received() == 8 && m.readable_bytes() == 0,
        "received byte count changed during consumption"
    );
}

#[test]
fn test_body_fragments_wrap_and_clear() {
    let mut m = StreamBodyManager::default();
    let src = b"abcdefg";
    for i in 0..3 {
        m.on_body(i..i + 1);
        m.on_non_body(i + 1);
    }
    assert_eq!(m.on_body_consumed(2), 5, "initial credit");
    // Fill across the end of the deque, then grow while wrapped.
    for i in 3..src.len() as u64 {
        m.on_body(i..i + 1);
        m.on_non_body(i + 1);
    }
    let mut spans: [Range<u64>; 5] = Default::default();
    assert_eq!(m.peek_body(&mut spans), spans.len());
    for (i, b) in spans.iter().enumerate() {
        assert_eq!(*b, i as u64 + 2..i as u64 + 3, "fragment {i} was reordered");
    }
    let mut dst = [0u8; 3];
    let mut read = 0;
    let credit = m.read_body(copy_from(src), &mut [&mut dst], &mut read);
    assert_eq!((credit, read, &dst), (15, 3, b"cde"));
    m.clear();
    assert!(
        !m.has_bytes_to_read() && m.readable_bytes() == 0 && m.total_body_bytes_received() == 7,
        "clear must retain only the cumulative body count"
    );
    assert_eq!(m.on_non_body(9), 9, "stale credits after clear");
    m.on_body(0..1);
    let credit = m.on_body_consumed(1);
    assert!(credit == 1 && m.total_body_bytes_received() == 8, "first fragment after clear: credit {credit}");
}

/// Rust only: the sequencer may release its buffer before the stream clears
/// the body, which Go's borrowed slices survive.
#[test]
fn test_read_body_stops_after_release() {
    let mut m = StreamBodyManager::default();
    m.on_body(0..3);
    m.on_non_body(2);
    let mut n = usize::MAX;
    let credit = m.read_body(|_, _| false, &mut [&mut [0u8; 8]], &mut n);
    assert!(credit == 0 && n == 0 && m.readable_bytes() == 3);
}
