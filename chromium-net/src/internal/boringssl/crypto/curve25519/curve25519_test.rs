// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of naiveproxy-go internal/boringssl/crypto/curve25519/curve25519_test.go (e610e492).

use super::*;

fn decode(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64, "bad X25519 test vector");
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("bad X25519 test vector"))
}

#[test]
fn test_x25519_rfc7748() {
    let private = decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let public = decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let mut peer = decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let want = decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    let mut out = [0u8; 32];
    public_from_private(&mut out, &private);
    assert_eq!(out, public, "wrong public key");
    assert!(x25519(&mut out, &private, &peer) && out == want, "wrong shared secret");
    peer = [0; 32];
    assert!(!x25519(&mut out, &private, &peer) && out == [0; 32], "accepted all-zero shared secret");
}

#[test]
fn test_x25519_key_pair() {
    let (mut public, mut private, mut check) = ([0u8; 32], [0u8; 32], [0u8; 32]);
    key_pair(&mut public, &mut private);
    assert!(
        private[0] & 7 == 7 && private[31] & 192 == 128,
        "key pair did not preserve BoringSSL's inverted clamping bits"
    );
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
    public_from_private(&mut check, &private);
    assert_eq!(public, check, "discarded bits changed the public key");
}
