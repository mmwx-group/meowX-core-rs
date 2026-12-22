// Rust translation of internal/boringssl/crypto/hkdf/reference_test.go (naiveproxy-go e610e492).
//
// The branch that pipes the inputs to an external BoringSSL executable (BORINGSSL_TLS_REFERENCE) is
// not translated; the digest below is of the same output.

use super::*;
use crate::internal::boringssl::crypto::digest::*;
use crate::internal::boringssl::crypto::fipsmodule::sha::{sha256, SHA256_DIGEST_LENGTH};
use go_math_rand::Rand;

// Go's math/rand, shared with the HTTP/2 reference tests. Included by path because that module is
// behind another feature.
#[path = "../../../quiche/http2/decoder/go_math_rand.rs"]
mod go_math_rand;

#[test]
fn test_hkdf_reference() {
    let mut rng = Rand::new(154);
    let mut output: Vec<u8> = Vec::new();

    for digest in [new_sha256 as HashFunc, new_sha384] {
        assert!(expand(digest, &[], &[], 255 * digest().size() + 1).is_none(), "oversize expansion accepted");
        assert!(
            expand_label(digest, &[], &"\0".repeat(250), &[], 1).is_none()
                && expand_label(digest, &[], "", &[0; 256], 1).is_none(),
            "oversize label accepted"
        );
        for n in [0, 1, 12, 16, 20, 32, 33, 48, 49, 64, 80, 121, 255, 1024, 255 * digest().size()] {
            for i in 0..16 {
                let (mut secret, mut salt, mut info) = (vec![0u8; 8 * i], vec![0u8; i * 4], vec![0u8; i * 17]);
                for data in [&mut secret, &mut salt, &mut info] {
                    rng.read(data);
                }
                output.extend(extract(digest, &secret, &salt));
                output.extend(hkdf(digest, &secret, &salt, &info, n).unwrap());
                output.extend(expand_label(digest, &secret, "c hs traffic", &info, n).unwrap());
                output.extend(tls1_prf(digest, &secret, "c hs traffic", &salt, &info, n));
            }
        }
    }

    let digest: String = sha256(&output).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(digest, "a41e083a8cdd481fb1d0634c2d692aae91adc318ac83c2b15814f5f43a4b3780", "reference digest");
}

#[test]
fn test_expand_label_bounds() {
    let secret = b"test secret";
    let label = "x".repeat(249);
    let context = [0x80u8; 255];
    let mut encoded = [&[0, 32, 255][..], b"tls13 "].concat();
    encoded.extend_from_slice(label.as_bytes());
    encoded.push(255);
    encoded.extend_from_slice(&context);
    let want = expand(new_sha256, secret, &encoded, 32).unwrap();
    let got = expand_label(new_sha256, secret, &label, &context, 32).unwrap();
    assert!(got.len() == 32 && got == want, "maximum length label and context");
    // Go also passes -1; the length is unsigned here.
    for n in [255 * SHA256_DIGEST_LENGTH + 1, 65536] {
        assert!(expand_label(new_sha256, secret, "", &[], n).is_none(), "accepted output length {n}");
    }
}
