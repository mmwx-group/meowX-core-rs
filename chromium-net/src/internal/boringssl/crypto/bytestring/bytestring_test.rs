// Rust translation of internal/boringssl/crypto/bytestring/bytestring_test.go (naiveproxy-go e610e492).
// The tests at the end of the file are Rust-only.

use std::rc::Rc;

use super::*;

#[test]
fn test_cbs_ownership() {
    let mut buf = b"a\x00b".to_vec();
    let mut s = Vec::new();
    let mut clone = Vec::new();
    {
        let c = CBS::new(&buf);
        assert!(c.strdup(&mut s) && s == b"a" && c.stow(&mut clone) && c.mem_equal(&clone), "copy");
    }
    buf[0] = b'c';
    let mut c = CBS::new(&buf);
    assert!(!c.mem_equal(&clone) && !c.mem_equal(&clone[..1]), "alias");
    assert!(!c.copy_bytes(&mut [0u8; 4]) && c.len() == 3, "consumed on truncation");
    assert!(
        c.copy_bytes(&mut clone) && clone == buf && c.stow(&mut clone) && clone.is_empty(),
        "empty cursor"
    );
}

#[test]
fn test_asn1_cursor() {
    let mut out = CBS::default();
    let mut tag = Tag(0);
    let mut c = CBS::new(&[0x30, 3, 2, 1, 0, 1]);
    assert!(
        c.get_any_asn1(Some(&mut out), Some(&mut tag))
            && tag == Tag::SEQUENCE
            && out.len() == 3
            && c.len() == 1,
        "header"
    );
    assert!(
        !out.get_asn1(&mut CBS::default(), Tag::BOOLEAN) && out.len() == 0,
        "wrong tag must consume full element"
    );
    assert!(!c.get_any_asn1(None, None) && c.len() == 1, "incomplete header must not advance");
    c.init(&[2, 1]);
    assert!(!c.get_u8_length_prefixed(&mut out) && c.len() == 1, "missing body must consume prefix");
    c.init(&[0x80]);
    assert!(!c.is_valid_asn1_relative_oid(), "nonminimal OID component");
}

#[test]
fn test_cbb_children() {
    let (mut b, mut x, mut y) = (CBB::default(), CBB::default(), CBB::default());
    let mut buf = Vec::new();
    b.init_fixed(vec![255, 255, 255, 255]);
    assert!(
        b.add_u8_length_prefixed(&mut x)
            && x.add_u8_length_prefixed(&mut y)
            && y.add_u16(3)
            && y.len() == 2
            && b.flush(),
        "nested"
    );
    assert!(!x.flush() && !y.flush() && *b.as_span() == [3, 2, 0, 3], "flushed children");
    assert!(!b.add_u8(1) && !b.flush() && !b.finish(&mut buf), "overflow must stick");
    b.init(8);
    assert!(!b.did_write(9) && b.flush(), "did_write error must not stick");
    b.add_u8_length_prefixed(&mut x);
    assert!(!b.did_write(1) && !x.finish(&mut buf), "active child");
    b.discard_child();
    assert!(b.add_u16(5) && b.finish_array(&mut buf) && buf == [0, 5], "discard");
}

#[test]
fn test_legacy_cursor() {
    let mut input: &[u8] = &[1, 2, 3];
    let mut out: Option<Rc<u8>> = None;
    let fail = |c: &mut CBS<'_>| -> Option<Rc<u8>> {
        c.skip(1);
        None
    };
    assert!(d2i_from_cbs(Some(&mut out), &mut input, 2, fail).is_none(), "failed d2i");
    assert!(input.len() == 3 && out.is_none(), "failed d2i advanced input");
    assert!(d2i_from_cbs(Some(&mut out), &mut input, -1, fail).is_none(), "negative length");
    let parse = |c: &mut CBS<'_>| -> Option<Rc<u8>> {
        let mut v = 0u8;
        if !c.get_u8(&mut v) {
            return None;
        }
        Some(Rc::new(v))
    };
    let ret = d2i_from_cbs(Some(&mut out), &mut input, 2, parse).unwrap();
    assert!(Rc::ptr_eq(&ret, out.as_ref().unwrap()) && *ret == 1 && input.len() == 2, "wrong d2i cursor");
    let encode = |b: &mut CBB| b.add_u8(7);
    assert_eq!(i2d_from_cbb(0, None, encode), 1, "length query");
    let mut storage = [2u8, 3];
    let mut next = I2DOutput::Buffer(&mut storage);
    assert_eq!(i2d_from_cbb(1, Some(&mut next), encode), 1, "advancing i2d");
    assert!(matches!(&next, I2DOutput::Buffer(rest) if rest.len() == 1), "advancing i2d");
    assert_eq!(storage, [7, 3], "advancing i2d");
}

#[test]
fn test_unicode() {
    for v in [0, 127, 128, 0x7ff, 0x800, 0xd7ff, 0xe000, 0x10000, 0x10fffd] {
        let mut b = CBB::default();
        b.init(0);
        assert!(b.add_utf8(v) && b.len() == get_utf8_len(v), "{v:x}");
    }
}

#[test]
fn test_implicit_string_storage() {
    let mut storage = vec![0xffu8];
    let primitive = [0x80, 2, 1, 2];
    {
        let mut out = CBS::default();
        let mut c = CBS::new(&primitive);
        assert!(
            c.get_asn1_implicit_string(&mut out, &mut storage, Tag::CONTEXT_SPECIFIC, Tag::OCTET_STRING)
                && c.len() == 0
                && out.mem_equal(&[1, 2]),
            "primitive string"
        );
        // Go modifies the input and looks at `out`; the borrow checker rules that out here,
        // so compare addresses instead.
        assert_eq!(out.data().as_ptr(), primitive[2..].as_ptr(), "primitive string was copied");
    }
    assert!(storage.is_empty(), "primitive string");

    let constructed = [0xa0, 6, 4, 1, 1, 4, 1, 2];
    let out_ptr;
    {
        let mut out = CBS::default();
        let mut c = CBS::new(&constructed);
        assert!(
            c.get_asn1_implicit_string(&mut out, &mut storage, Tag::CONTEXT_SPECIFIC, Tag::OCTET_STRING)
                && c.len() == 0
                && out.mem_equal(&[1, 2]),
            "constructed string"
        );
        out_ptr = out.data().as_ptr();
    }
    assert_eq!(storage, [1, 2], "constructed string");
    assert_eq!(out_ptr, storage.as_ptr(), "constructed string does not reference the combined storage");

    let mut out = CBS::new(&[1, 9]);
    let mut c = CBS::new(&[0xa0, 6, 4, 1, 1, 2, 1, 2]);
    assert!(
        !c.get_asn1_implicit_string(&mut out, &mut storage, Tag::CONTEXT_SPECIFIC, Tag::OCTET_STRING)
            && out.mem_equal(&[1, 9]),
        "invalid inner tag changed the output"
    );
    assert_eq!(storage, [1, 2], "invalid inner tag changed the storage");
}

#[test]
fn test_flush_set_of_child() {
    let (mut outer, mut set) = (CBB::default(), CBB::default());
    assert!(
        outer.init(0)
            && outer.add_asn1(&mut set, Tag::SET)
            && set.add_asn1_uint64(2)
            && set.add_asn1_uint64(1)
            && set.flush_asn1_set_of()
            && outer.flush(),
        "building set"
    );
    assert_eq!(*outer.as_span(), [0x31, 6, 2, 1, 1, 2, 1, 2], "DER ordering");
}

// The tests below are Rust-only: naiveproxy-go has no counterpart.

#[test]
fn test_nested_length_prefixes() {
    // Every level is open at once; the single flush of the root fills in all lengths.
    let mut root = CBB::default();
    let (mut a, mut b, mut c, mut d) = (CBB::default(), CBB::default(), CBB::default(), CBB::default());
    assert!(root.init(0) && root.add_u8(0xee));
    assert!(root.add_u24_length_prefixed(&mut a) && a.add_u8(1));
    assert!(a.add_u16_length_prefixed(&mut b) && b.add_u8(2));
    assert!(b.add_u8_length_prefixed(&mut c) && c.add_u8(3));
    assert!(c.add_asn1(&mut d, Tag::OCTET_STRING) && d.add_bytes(&[4, 5]));
    assert_eq!((d.len(), &*d.data()), (2, &[4u8, 5][..]));
    assert!(root.flush());
    let want = [0xee, 0, 0, 10, 1, 0, 7, 2, 5, 3, 4, 2, 4, 5];
    assert_eq!(*root.data(), want);

    // Every handle below the root died with the flush.
    for child in [&mut a, &mut b, &mut c, &mut d] {
        assert!(!child.flush() && !child.add_u8(9) && !child.add_bytes(&[]) && !child.did_write(0));
        assert!(child.add_space(1).is_none() && child.reserve(1).is_none());
    }
    assert_eq!(*root.data(), want, "write through a dead handle");

    // The next operation on the parent flushes too, and a handle can be used again.
    assert!(root.add_u8_length_prefixed(&mut a) && a.add_u8(6) && root.add_u8(7));
    assert!(!a.add_u8(8), "first use of the handle ended with the write to the parent");
    assert!(root.add_u8_length_prefixed(&mut a) && a.add_u8(8));
    let mut out = Vec::new();
    assert!(root.finish(&mut out));
    assert_eq!(out, [&want[..], &[1, 6, 7, 1, 8]].concat());
}

#[test]
fn test_length_prefix_overflow() {
    for (len_len, max) in [(1usize, 0xffusize), (2, 0xffff), (3, 0xffffff)] {
        for n in [max, max + 1] {
            let (mut b, mut child) = (CBB::default(), CBB::default());
            assert!(b.init(0));
            assert!(match len_len {
                1 => b.add_u8_length_prefixed(&mut child),
                2 => b.add_u16_length_prefixed(&mut child),
                _ => b.add_u24_length_prefixed(&mut child),
            });
            assert!(child.add_zeros(n));
            assert_eq!(b.flush(), n <= max, "{len_len}-byte prefix, {n} bytes");
            // The error sticks.
            assert_eq!(b.add_u8(0), n <= max, "{len_len}-byte prefix, {n} bytes");
        }
    }
}

#[test]
fn test_asn1_length_boundaries() {
    let header = |n: usize| -> &'static [u8] {
        match n {
            0 => &[4, 0],
            127 => &[4, 127],
            128 => &[4, 0x81, 0x80],
            255 => &[4, 0x81, 0xff],
            256 => &[4, 0x82, 1, 0],
            65535 => &[4, 0x82, 0xff, 0xff],
            65536 => &[4, 0x83, 1, 0, 0],
            0xffffff => &[4, 0x83, 0xff, 0xff, 0xff],
            0x1000000 => &[4, 0x84, 1, 0, 0, 0],
            _ => unreachable!(),
        }
    };
    for n in [0, 127, 128, 255, 256, 65535, 65536, 0xffffff, 0x1000000] {
        let contents: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        // Moving the contents to make room for a longer length must keep what comes before
        // the element and what is written after it.
        let mut b = CBB::default();
        let mut child = CBB::default();
        assert!(b.init(1) && b.add_u8(0xaa));
        assert!(b.add_asn1(&mut child, Tag::OCTET_STRING) && child.add_bytes(&contents));
        assert!(b.add_u8(0xbb));
        let mut out = Vec::new();
        assert!(b.finish(&mut out));
        assert!(out == [&[0xaa], header(n), &contents[..], &[0xbb]].concat(), "length {n}");

        let mut c = CBS::new(&out[1..]);
        let mut body = CBS::default();
        assert!(c.get_asn1(&mut body, Tag::OCTET_STRING) && body.data() == contents && c.data() == [0xbb]);
    }
}

#[test]
fn test_nested_asn1_length_boundaries() {
    // The inner length grows by a byte, which pushes the outer one over its own boundary.
    for (n, want) in [
        (125usize, &[0x30u8, 127, 4, 125][..]),
        (126, &[0x30, 0x81, 128, 4, 126]),
        (127, &[0x30, 0x81, 129, 4, 127]),
        (128, &[0x30, 0x81, 131, 4, 0x81, 128]),
        (252, &[0x30, 0x81, 255, 4, 0x81, 252]),
        (253, &[0x30, 0x82, 1, 0, 4, 0x81, 253]),
        (65531, &[0x30, 0x82, 0xff, 0xff, 4, 0x82, 0xff, 0xfb]),
        (65532, &[0x30, 0x83, 1, 0, 0, 4, 0x82, 0xff, 0xfc]),
    ] {
        let (mut b, mut seq, mut string) = (CBB::default(), CBB::default(), CBB::default());
        assert!(b.init(0) && b.add_asn1(&mut seq, Tag::SEQUENCE));
        assert!(seq.add_asn1(&mut string, Tag::OCTET_STRING));
        let contents = vec![0x5a; n];
        assert!(string.add_bytes(&contents) && b.flush());
        assert!(*b.data() == *[want, &contents[..]].concat(), "length {n}");
    }
}

#[test]
fn test_add_space_and_reserve() {
    let (mut b, mut child) = (CBB::default(), CBB::default());
    assert!(b.init(0) && b.add_u16_length_prefixed(&mut child));
    let mut space = child.add_space(3).unwrap();
    space.copy_from_slice(&[1, 2, 3]);
    drop(space);
    let mut space = child.reserve(4).unwrap();
    space[..2].copy_from_slice(&[4, 5]);
    drop(space);
    assert_eq!(child.len(), 3, "reserve must not append");
    assert!(child.did_write(2) && b.flush());
    assert_eq!(*b.data(), [0, 5, 1, 2, 3, 4, 5]);

    // The zero value is a fixed buffer of size zero, and errors stick.
    let mut zero = CBB::default();
    assert!(zero.flush() && zero.len() == 0 && zero.add_bytes(&[]) && !zero.add_u8(1) && !zero.flush());
}

#[test]
#[should_panic(expected = "unflushed child")]
fn test_data_with_pending_child() {
    let (mut b, mut child) = (CBB::default(), CBB::default());
    b.init(0);
    b.add_u8_length_prefixed(&mut child);
    let _ = b.data();
}
