// Rust translation of internal/boringssl/crypto/mem/mem_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_ascii() {
    const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    for c in 0..=255u8 {
        let alpha = UPPER.contains(&c) || LOWER.contains(&c);
        let digit = b"0123456789".contains(&c);
        let xdigit = b"0123456789abcdefABCDEF".contains(&c);
        let mut want = c;
        if let Some(j) = UPPER.iter().position(|&u| u == c) {
            want = LOWER[j];
        }
        assert!(
            is_alpha(c) == alpha
                && is_digit(c) == digit
                && is_xdigit(c) == xdigit
                && is_alnum(c) == (alpha || digit)
                && to_lower(c) == want,
            "bad ASCII classification for {c:02x}"
        );
    }
}

#[test]
fn test_duplicates() {
    for input in [&b""[..], b"\x00", b"word", b"a\x00b", b"\xff\x00\x7f"] {
        let mut data = input.to_vec();
        let full = memdup(&data);
        let short = strndup(&data);
        if !data.is_empty() {
            data[0] ^= 0xff;
        }
        let want = input.split(|&b| b == 0).next().unwrap();
        assert!(
            full == input && short == want && !(input.is_empty() && full.capacity() != 0),
            "input {input:?}: memdup {full:?}, strndup {short:?}"
        );
    }
}
