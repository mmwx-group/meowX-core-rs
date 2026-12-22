// Rust translation of internal/quiche/common/quiche_hostname_utils_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_is_valid_sni() {
    let long_label = "a".repeat(64) + ".test";
    for (name, valid) in [
        ("", false),
        ("LOCALHOST", true),
        ("%61.example", true),
        ("a..example", false),
        ("0x7f.1", false),
        ("[::ffff:192.0.2.1]", false),
        ("name.1", false),
        ("例子.test", false),
        // QUICHE does not apply net::IsCanonicalizedHostCompliant's DNS label limit.
        (long_label.as_str(), true),
    ] {
        let got = is_valid_sni(name.as_bytes());
        if got != valid {
            panic!("IsValidSNI({:?}) = {}, want {}", name, got, valid);
        }
    }
}
