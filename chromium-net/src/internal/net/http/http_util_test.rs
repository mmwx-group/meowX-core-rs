// Rust translation of naiveproxy-go e610e492 internal/net/http/http_util_test.go.

use super::*;

#[test]
fn test_name_value_pairs_retain_raw_values() {
    let mut it = NameValuePairsIterator::new(br#"a="a,b", b="x\"y", c="", d="missing"#, b',');
    let tests: [(&[u8], &[u8], &[u8], bool); 4] = [
        (b"a", br#""a,b""#, b"a,b", true),
        (b"b", br#""x\"y""#, br#"x"y"#, true),
        (b"c", br#""""#, b"", true),
        (b"d", b"missing", b"missing", false),
    ];
    for (i, (name, raw, value, quoted)) in tests.into_iter().enumerate() {
        assert!(it.get_next(), "parameter {i}");
        assert_eq!(it.name(), name, "parameter {i}");
        assert_eq!(it.raw_value, raw, "parameter {i}");
        assert_eq!(it.value(), value, "parameter {i}");
        assert_eq!(it.value_is_quoted, quoted, "parameter {i}");
    }
    assert!(!it.get_next());
    assert!(it.valid && !it.value_is_quoted, "{it:?}");
    assert!(
        it.raw_value.is_empty() && it.unquoted_value.is_empty() && it.name.is_empty(),
        "uncleared iterator: {it:?}"
    );
    for invalid in ["bare", "=name", "name=", "a\"b=c"] {
        let mut it = NameValuePairsIterator::new(invalid.as_bytes(), b',');
        assert!(
            !it.get_next() && !it.valid && it.name.is_empty() && it.value().is_empty(),
            "accepted {invalid:?}"
        );
    }
}

#[test]
fn test_values_iterator_single_byte_delimiter() {
    let mut it = ValuesIterator::new(b"a\xff\xff\xc3b", 0xff, false);
    let want: [&[u8]; 3] = [b"a", b"", b"\xc3b"];
    for (i, want) in want.into_iter().enumerate() {
        assert!(it.get_next(), "value {i}");
        assert_eq!(it.value(), want, "value {i}");
    }
    assert!(!it.get_next(), "extra value");
}

#[test]
fn test_assemble_raw_headers_continuation() {
    let raw = b"junkHTTP/1.1 200 OK\r\nx: a\r\n \t\r\n\tb\n\ninvalid\n line\ny\x00: v\r\n";
    let want = b"HTTP/1.1 200 OK\x00x: a  b\x00invalid\x00 line\x00y: v\x00\x00";
    let got = assemble_raw_headers(raw);
    assert_eq!(
        got.escape_ascii().to_string(),
        want.escape_ascii().to_string()
    );
}
