// Rust translation of internal/boringssl/crypto/tlscbc/sha1_test.go (naiveproxy-go e610e492).
//
// Go checks its own copy of SHA-1 against crypto/sha1. There is one SHA-1 here (`fipsmodule::sha`),
// so the expected digests come from ring.

use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha::*;

fn sum(data: &[u8]) -> [u8; SHA_DIGEST_LENGTH] {
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    digest.as_ref().try_into().unwrap()
}

#[test]
fn test_sha1_md32() {
    let mut in_ = [0u8; 3 * SHA_CBLOCK + 1];
    for i in 0..in_.len() {
        in_[i] = i as u8;
    }
    for n in [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 191, 192, 193] {
        let expected = sum(&in_[..n]);
        for split in 0..=n {
            let mut s = ShaCtx::default();
            let mut out = [0u8; SHA_DIGEST_LENGTH];
            sha1_init(&mut s);
            sha1_update(&mut s, &in_[..split]);
            sha1_update(&mut s, &[]);
            sha1_update(&mut s, &in_[split..n]);
            sha1_final(&mut out, &mut s);
            assert!(
                out == expected && s.num == 0 && s.data == [0u8; SHA_CBLOCK],
                "n={n} split={split} got {out:x?}, expected {expected:x?}"
            );
        }
    }
}

#[test]
fn test_sha1_md32_length_carry() {
    let mut s = ShaCtx::default();
    sha1_init(&mut s);
    s.nl = 0xfffffff8;
    sha1_update(&mut s, &[1]);
    assert!(s.nl == 0 && s.nh == 1, "length words {:x} {:x}", s.nh, s.nl);
}

#[test]
fn test_sha1_secret_suffix_length_limit() {
    let mut s = ShaCtx::default();
    let mut out = [0u8; SHA_DIGEST_LENGTH];
    sha1_init(&mut s);
    s.nl = 0xfffffff8;
    assert!(
        !sha1_final_with_secret_suffix(&mut s, &mut out, &[1], 0),
        "accepted a public maximum length past UINT32_MAX"
    );
    (s.nh, s.nl) = (1, 0);
    assert!(!sha1_final_with_secret_suffix(&mut s, &mut out, &[], 0), "accepted a nonzero high length word");
    (s.nh, s.nl) = (0, 0);
    let data = b"test trailer";
    for i in 0..=data.len() {
        sha1_init(&mut s);
        assert!(
            sha1_final_with_secret_suffix(&mut s, &mut out, data, i) && out == sum(&data[..i]),
            "length {i}"
        );
    }
}

/// Not in Go: every (buffered prefix, secret length) pair around the block boundaries, including
/// the 256-byte window the record code uses.
#[test]
fn test_sha1_secret_suffix_all_lengths() {
    let mut data = [0u8; 64 + 256];
    for i in 0..data.len() {
        data[i] = (i * 7 + 3) as u8;
    }
    for prefix in 0..64 {
        for len in 0..=256 {
            let mut s = ShaCtx::default();
            let mut out = [0u8; SHA_DIGEST_LENGTH];
            sha1_init(&mut s);
            sha1_update(&mut s, &data[..prefix]);
            assert!(
                sha1_final_with_secret_suffix(&mut s, &mut out, &data[prefix..prefix + 256], len)
                    && out == sum(&data[..prefix + len]),
                "prefix {prefix} length {len}"
            );
        }
    }
}
