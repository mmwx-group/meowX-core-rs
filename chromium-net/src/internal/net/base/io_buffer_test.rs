// Rust translation of internal/net/base/io_buffer_test.go (naiveproxy-go e610e492).
// The Go checks on cap() have no counterpart: a view cannot be appended to.

use std::panic::{catch_unwind, AssertUnwindSafe};

use super::*;

#[test]
fn test_drainable_io_buffer_prefix_and_rewind() {
    let original = IOBuffer::from_slice(b"abcdef trailer");
    let mut b = DrainableIOBuffer::new(original.slice(..6));
    b.did_consume(2);
    assert!(
        b.data().to_vec() == b"cdef" && b.bytes_remaining() == 4 && b.bytes_consumed() == 2,
        "{:?} {} {}",
        b.data().to_vec(),
        b.bytes_remaining(),
        b.bytes_consumed()
    );
    b.data().with_mut(|data| data[0] = b'X');
    b.did_consume(4);
    assert!(b.bytes_remaining() == 0 && b.bytes_consumed() == 6, "not fully consumed");
    b.set_offset(1);
    assert!(b.data().to_vec() == b"bXdef" && original.with(|o| o[2]) == b'X', "failed to rewind borrowed bytes");
    for n in [-1, 7] {
        let failed = catch_unwind(AssertUnwindSafe(|| b.set_offset(n))).is_err();
        assert!(failed, "offset {n} did not fail");
        assert_eq!(b.bytes_consumed(), 1, "invalid offset changed cursor");
    }
    let mut empty = DrainableIOBuffer::default();
    empty.did_consume(0);
    assert!(empty.bytes_remaining() == 0 && empty.data().is_null(), "zero-length buffer");
}

#[test]
fn test_growable_io_buffer_resize_and_offset() {
    let mut b = GrowableIOBuffer::new();
    let check = |b: &GrowableIOBuffer, before: &[u8], remaining: &[u8]| {
        assert!(
            b.capacity() as usize == before.len() + remaining.len()
                && b.offset() as usize == before.len()
                && b.remaining_capacity() as usize == remaining.len(),
            "capacity, offset, remaining {} {} {}",
            b.capacity(),
            b.offset(),
            b.remaining_capacity()
        );
        assert_eq!(b.span_before_offset().to_vec(), before, "before");
        assert_eq!(b.data().to_vec(), remaining, "data");
        assert_eq!(b.everything().to_vec(), [before, remaining].concat(), "all");
    };

    check(&b, b"", b"");
    b.set_capacity(7);
    b.data().copy_from(b"abcdefg");
    b.set_offset(5);
    check(&b, b"abcde", b"fg");
    b.set_capacity(10);
    check(&b, b"abcde", b"fg\x00\x00\x00");
    b.set_capacity(3);
    check(&b, b"abc", b"");
    b.set_capacity(7);
    check(&b, b"abc", b"\x00\x00\x00\x00");
    b.data().copy_from(b"tail");
    b.set_offset(0);
    check(&b, b"", b"abctail");
    b.set_capacity(0);
    check(&b, b"", b"");
}
