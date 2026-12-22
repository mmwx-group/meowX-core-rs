// Rust translation of internal/quiche/common/ascii_test.go (naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::internal::reference::hex;

/// ValidateAsciiCasefold in absl/strings/ascii.cc, including the short path.
#[test]
fn test_validate_ascii_casefold() {
    let mut chars = [0u8; 256];
    let mut lowered = [0u8; 256];
    for i in 0..chars.len() {
        let c = i as u8;
        chars[i] = c;
        lowered[i] = c;
        if b'A' <= c && c <= b'Z' {
            lowered[i] = c + (b'a' - b'A');
        }
        let got = to_lower(&chars[i..i + 1]);
        if got != lowered[i..i + 1] {
            panic!("short input {:x} produced {}", c, hex(&got));
        }
    }
    let got = to_lower(&chars[..]);
    if got != lowered[..] {
        panic!("long input produced {}", hex(&got));
    }
}

/// Not in the Go baseline: ascii.rs answers the character-class queries with
/// the standard library instead of indexing kPropertyBits (the table lives
/// behind a feature switch). Check that the two agree for every byte.
#[test]
fn test_ascii_classes_match_property_bits() {
    for i in 0..256usize {
        let c = i as u8;
        assert_eq!(
            ascii_is_alpha(c),
            PROPERTY_BITS[i] & 0x01 != 0,
            "alpha {:#04x}",
            c
        );
        assert_eq!(
            ascii_is_space(c),
            PROPERTY_BITS[i] & 0x08 != 0,
            "space {:#04x}",
            c
        );
    }
}
