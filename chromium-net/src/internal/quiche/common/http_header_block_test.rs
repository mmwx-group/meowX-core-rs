// Rust translation of internal/quiche/common/http_header_block_test.go (naiveproxy-go e610e492).
//
// The Go test file also defines the helper `(*HttpHeaderBlock).Lines`; it is
// `HttpHeaderBlock::lines` in http_header_block.rs here, since other packages'
// tests use it too.

use super::*;

fn headers(pairs: &[(&[u8], &[u8])]) -> Headers {
    pairs.iter().map(|&(n, v)| Header::new(n, v)).collect()
}

#[test]
fn test_header_value_fragments() {
    let mut block = HttpHeaderBlock::new();
    block.insert(b"cookie", b"a");
    block.append_value_or_add_header(b"x", b"1");
    block.append_value_or_add_header(b"cookie", b"b");
    match block.find(b"COOKIE") {
        Some(it) if it.value() == b"a; b" => {}
        it => panic!("consolidated cookie {:?}", it),
    }
    block.append_value_or_add_header(b"cookie", b"");
    block.append_value_or_add_header(b"X", b"2");
    let want = headers(&[(b"cookie", b"a; b; "), (b"x", b"1\x002")]);
    for _ in 0..2 {
        let mut got = Headers::new();
        let mut it = block.begin();
        while it != block.end() {
            got.push(it.header());
            it.next();
        }
        if got != want {
            panic!("consolidated headers {:?}, want {:?}", got, want);
        }
    }
    let got = block.lines();
    if got
        != headers(&[
            (b"cookie", b"a"),
            (b"cookie", b"b"),
            (b"cookie", b""),
            (b"x", b"1"),
            (b"x", b"2"),
        ])
    {
        panic!("field lines {:?}", got);
    }
    if block.insert(b"COOKIE", b"new") || block.total_bytes_used() != b"cookienewx1\x002".len() {
        panic!("replacement size {}", block.total_bytes_used());
    }
    match block.find(b"cookie") {
        Some(it) if it.value() == b"new" => {}
        it => panic!("stale cookie after replacement {:?}", it),
    }
    block.clear();
    if block.len() != 0 || block.total_bytes_used() != 0 || block.contains(b"cookie") {
        panic!("block retains cleared headers");
    }
}

#[test]
fn test_header_name_case_folding() {
    for n in [
        HEADER_NAME_INLINE_STORAGE - 1,
        HEADER_NAME_INLINE_STORAGE,
        HEADER_NAME_INLINE_STORAGE + 1,
    ] {
        let mut b = HttpHeaderBlock::new();
        let suffix = vec![b'x'; n - 3];
        let key = [&b"AZ\xC0"[..], &suffix].concat();
        b.insert(&key, b"1");
        let it = b.find(&[&b"az\xC0"[..], &suffix].concat());
        if it.is_none()
            || it.unwrap().value() != b"1"
            || it.unwrap().as_pair().name != key
            || b.find(&[&b"az\xE0"[..], &suffix].concat()).is_some()
        {
            panic!(
                "case folding changed the stored key or a non-ASCII byte at size {}",
                n
            );
        }
    }
}

#[test]
fn test_clone_consolidates_and_owns_header_entries() {
    let mut block = HttpHeaderBlock::new();
    for pair in headers(&[
        (b"cookie", b"a"),
        (b"cookie", b"b"),
        (b"x", b"1"),
        (b"x", b"2"),
    ]) {
        block.append_value_or_add_header(&pair.name, &pair.value);
    }
    let clone = block.clone();
    block.clear();
    let want = headers(&[(b"cookie", b"a; b"), (b"x", b"1\x002")]);
    let got = clone.lines();
    if got != want {
        panic!("cloned lines {:?}, want {:?}", got, want);
    }
    if clone.total_bytes_used() != b"cookiex".len() {
        panic!("cloned byte count {}", clone.total_bytes_used());
    }
}

#[test]
fn test_header_iterator_consolidates_on_dereference() {
    let mut b = HttpHeaderBlock::new();
    b.insert(b"x", b"a");
    b.insert(b"cookie", b"a");
    b.append_value_or_add_header(b"cookie", b"b");
    let mut it = b.begin();
    if it == b.end() || it.header().name != b"x" {
        panic!("first field");
    }
    it.next();
    if b.find(b"missing").is_some()
        || !b
            .find(b"cookie")
            .is_some_and(|found| std::ptr::eq(found, &b.entries[1]))
    {
        panic!("wrong entry returned by Find");
    }
    // An unset cell is the Go baseline's empty `consolidated` string.
    if b.entries[1].consolidated.get().is_some() {
        panic!("iteration joined unread values");
    }
    let got = it.header();
    if got.name != b"cookie" || got.value != b"a; b" {
        panic!("cookie field {:?}", got);
    }
    it.next();
    if it != b.end() {
        panic!("expected end of block");
    }
}
