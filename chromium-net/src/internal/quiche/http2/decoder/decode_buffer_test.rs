// Rust translation of internal/quiche/http2/decoder/decode_buffer_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_decode_buffer_subset_bounds_borrowed_view() {
    let data = [0u8, 1, 2, 3];
    let mut db = DecodeBuffer::new(&data);
    db.advance_cursor(1);
    let mut sub = db.subset(2);
    let data = sub.cursor();
    // A Rust slice has no capacity beyond its length, so the Go check of
    // cap(data) is covered by the length.
    assert_eq!(data.len(), 2, "subset view has len={}", data.len());
    sub.advance_cursor(data.len());
    sub.commit();
    assert_eq!(db.decode_uint8(), 3, "subset consumed trailing data");
}

#[test]
fn test_decode_buffer_subset_consumes_only_read_bytes() {
    let data = [0u8, 1, 2, 3, 4];
    let mut db = DecodeBuffer::new(&data);
    db.advance_cursor(1);
    let mut sub = db.subset(400);
    // The base buffer is mutably borrowed by the subset until it is committed,
    // so its offset (1 in the Go test) cannot be observed or changed here.
    assert!(
        sub.full_size() == 4 && sub.decode_uint16() == 0x0102,
        "subset={}/{}",
        sub.offset(),
        sub.full_size()
    );
    assert_eq!(sub.offset(), 2);
    sub.commit();
    assert!(
        db.offset() == 3 && db.decode_uint16() == 0x0304 && db.empty(),
        "base={}/{}",
        db.offset(),
        db.full_size()
    );
}
