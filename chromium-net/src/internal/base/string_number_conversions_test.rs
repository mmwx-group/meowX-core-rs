use super::*;

#[test]
fn test_string_to_int_value_on_failure() {
    let cases: &[(&[u8], i32, bool)] = &[
        (b"", 0, false),
        (b"+", 0, false),
        (b"-", 0, false),
        (b"+0042", 42, true),
        (b"-0", 0, true),
        (b"12x34", 12, false),
        (b"--1", 0, false),
        (b"0x20", 0, false),
        (b"  -37", -37, false),
        (b"\t\r\n\x0b\x0c+16", 16, false),
        (b"123 ", 123, false),
        // U+00A0 is not ASCII whitespace.
        (b"\xc2\xa012", 0, false),
        (b"198\x00", 198, false),
        (b"2147483647", i32::MAX, true),
        (b"2147483648", i32::MAX, false),
        (b"-2147483648", i32::MIN, true),
        (b"-2147483649", i32::MIN, false),
        (b"999999999999999999999", i32::MAX, false),
        (b"-9999999999999999", i32::MIN, false),
    ];
    for &(input, value, valid) in cases {
        let (got, ok) = string_to_int(input);
        assert!(
            got == value && ok == valid,
            "{:?} got {},{} want {},{}",
            String::from_utf8_lossy(input),
            got,
            ok,
            value,
            valid
        );
    }
}

#[test]
fn test_string_to_uint_value_on_failure() {
    let cases: &[(&[u8], u32, bool)] = &[
        (b"", 0, false),
        (b"+", 0, false),
        (b"-0", 0, false),
        (b"-1", 0, false),
        (b" -37", 0, false),
        (b"000", 0, true),
        (b"+0042", 42, true),
        (b" 42", 42, false),
        (b"42x", 42, false),
        (b"12\x003", 12, false),
        (b"4294967295", u32::MAX, true),
        (b"+4294967295", u32::MAX, true),
        (b"4294967296", u32::MAX, false),
        (b"99999999999999999999", u32::MAX, false),
    ];
    for &(input, value, valid) in cases {
        let (got, ok) = string_to_uint(input);
        assert!(
            got == value && ok == valid,
            "{:?} got {},{} want {},{}",
            String::from_utf8_lossy(input),
            got,
            ok,
            value,
            valid
        );
    }
}

#[test]
fn test_string_to_int64_signed_boundaries() {
    let cases: &[(&[u8], i64, bool)] = &[
        (b"9223372036854775807", i64::MAX, true),
        (b"9223372036854775808", i64::MAX, false),
        (b"-9223372036854775808", i64::MIN, true),
        (b"-9223372036854775809", i64::MIN, false),
        (b"+4294967296", 4294967296, true),
        (b" 123", 123, false),
        (b"42e9", 42, false),
    ];
    for &(input, value, valid) in cases {
        let (got, ok) = string_to_int64(input);
        assert!(
            got == value && ok == valid,
            "{:?} got {},{} want {},{}",
            String::from_utf8_lossy(input),
            got,
            ok,
            value,
            valid
        );
    }
}

#[test]
fn test_number_to_string() {
    // The Go int is 64 bits wide.
    for v in [i64::MIN, -125, -1, 0, 8, 909, 65535, i64::MAX] {
        let got = number_to_string(v);
        assert!(got == v.to_string(), "NumberToString({}) = {:?}", v, got);
    }
    let got = number_to_string(u32::MAX);
    assert!(got == "4294967295", "max unsigned component = {:?}", got);
    // The other widths of the C++ overloads.
    for v in [i32::MIN, -1, 0, i32::MAX] {
        assert_eq!(number_to_string(v), v.to_string());
    }
    assert_eq!(number_to_string(u64::MAX), u64::MAX.to_string());
    assert_eq!(number_to_string(isize::MIN), isize::MIN.to_string());
    assert_eq!(number_to_string(65535u16), "65535");
}

#[test]
fn test_append_hex_encoded_byte() {
    let cases: [(u8, &str, &str); 4] = [
        (0, "%00", "%00"),
        (0x0f, "%0F", "%0f"),
        (0xa2, "%A2", "%a2"),
        (0xfe, "%FE", "%fe"),
    ];
    for (b, upper, lower) in cases {
        let mut buf: Vec<u8> = Vec::with_capacity(4);
        buf.push(b'%');
        append_hex_encoded_byte(b, &mut buf, true);
        assert!(buf == upper.as_bytes(), "uppercase {:02x} = {:?}", b, buf);
        buf.truncate(1);
        append_hex_encoded_byte(b, &mut buf, false);
        assert!(buf == lower.as_bytes(), "lowercase {:02x} = {:?}", b, buf);
    }
}
