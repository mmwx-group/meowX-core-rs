// Rust translation of internal/quiche/common/numbers_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_simple_atoi_widths() {
    let cases: &[(&[u8], i64, bool)] = &[
        (b"", 0, false),
        (b" \r\n\x0b", 0, false),
        (b"+", 0, false),
        (b"- 1", 0, false),
        (b" -0 ", 0, true),
        (b"+0034 ", 34, true),
        (b"12\x003", 12, false),
        (b"-3X", -3, false),
        (b"0x34", 0, false),
        (b" \x0c-42\t\x0b\n", -42, true),
        ("1\u{00a0}".as_bytes(), 1, false),
        (b"9223372036854775807", i64::MAX, true),
        (b"9223372036854775808", i64::MAX, false),
        (b"-9223372036854775808", i64::MIN, true),
        (b"-9223372036854775809", i64::MIN, false),
        (b"999999999999999999999", i64::MAX, false),
        (b"-999999999999999999999", i64::MIN, false),
    ];
    for &(text, want, want_ok) in cases {
        let mut got: i64 = 1337;
        let ok = simple_atoi(text, &mut got);
        if ok != want_ok || got != want {
            panic!(
                "{:?} got {},{} want {},{}",
                String::from_utf8_lossy(text),
                got,
                ok,
                want,
                want_ok
            );
        }
    }
    let cases: &[(&[u8], i32, bool)] = &[
        (b"2147483647", i32::MAX, true),
        (b"2147483648", i32::MAX, false),
        (b"-2147483648", i32::MIN, true),
        (b"-2147483649", i32::MIN, false),
        (b" 200 \r", 200, true),
        (b"-54s", -54, false),
    ];
    for &(text, want, want_ok) in cases {
        let mut got: i32 = 1337;
        let ok = simple_atoi(text, &mut got);
        if ok != want_ok || got != want {
            panic!(
                "{:?} got {},{} want {},{}",
                String::from_utf8_lossy(text),
                got,
                ok,
                want,
                want_ok
            );
        }
    }
    let cases: &[(&[u8], u64, bool)] = &[
        (b"-0", 0, false),
        (b"-1", 0, false),
        (b"  +42 ", 42, true),
        (b"43X", 43, false),
        (b"18446744073709551615", u64::MAX, true),
        (b"18446744073709551616", u64::MAX, false),
        (b"999999999999999999999", u64::MAX, false),
    ];
    for &(text, want, want_ok) in cases {
        let mut got: u64 = 1337;
        let ok = simple_atoi(text, &mut got);
        if ok != want_ok || got != want {
            panic!(
                "{:?} got {},{} want {},{}",
                String::from_utf8_lossy(text),
                got,
                ok,
                want,
                want_ok
            );
        }
    }
}
