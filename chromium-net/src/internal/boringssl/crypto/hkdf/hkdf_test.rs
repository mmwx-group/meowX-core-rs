// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
//
// Rust-only file: known answers from RFC 5869, appendix A, and a comparison with `ring`. The Go tests
// are in reference_test.rs.

use super::*;
use crate::internal::boringssl::crypto::digest::*;
use crate::internal::boringssl::crypto::internal::rand_bytes;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn random_vec(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rand_bytes(&mut v);
    v
}

struct Kat {
    digest: HashFunc,
    ikm: Vec<u8>,
    salt: Vec<u8>,
    info: Vec<u8>,
    prk: &'static str,
    okm: &'static str,
}

#[test]
fn test_rfc5869() {
    let tests = [
        // A.1
        Kat {
            digest: new_sha256,
            ikm: vec![0x0b; 22],
            salt: (0x00..=0x0c).collect(),
            info: (0xf0..=0xf9).collect(),
            prk: "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            okm: concat!(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            ),
        },
        // A.2
        Kat {
            digest: new_sha256,
            ikm: (0x00..=0x4f).collect(),
            salt: (0x60..=0xaf).collect(),
            info: (0xb0..=0xff).collect(),
            prk: "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            okm: concat!(
                "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c",
                "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71",
                "cc30c58179ec3e87c14c01d5c1f3434f1d87"
            ),
        },
        // A.3
        Kat {
            digest: new_sha256,
            ikm: vec![0x0b; 22],
            salt: vec![],
            info: vec![],
            prk: "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            okm: concat!(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
                "9d201395faa4b61a96c8"
            ),
        },
        // A.4
        Kat {
            digest: new_sha1,
            ikm: vec![0x0b; 11],
            salt: (0x00..=0x0c).collect(),
            info: (0xf0..=0xf9).collect(),
            prk: "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243",
            okm: concat!(
                "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2",
                "c22e422478d305f3f896"
            ),
        },
    ];
    for (i, t) in tests.iter().enumerate() {
        let (prk, okm) = (hex(t.prk), hex(t.okm));
        assert_eq!(extract(t.digest, &t.ikm, &t.salt), prk, "test {i}");
        assert_eq!(expand(t.digest, &prk, &t.info, okm.len()).unwrap(), okm, "test {i}");
        assert_eq!(hkdf(t.digest, &t.ikm, &t.salt, &t.info, okm.len()).unwrap(), okm, "test {i}");
    }
}

struct Len(usize);

impl ring::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

#[test]
fn test_against_ring() {
    let algs: [(HashFunc, ring::hkdf::Algorithm, usize); 2] =
        [(new_sha256, ring::hkdf::HKDF_SHA256, 32), (new_sha384, ring::hkdf::HKDF_SHA384, 48)];
    for (digest, ring_alg, size) in algs {
        for n in [0, 1, 12, 16, size - 1, size, size + 1, 2 * size, 100, 255 * size] {
            for in_len in [0, 1, 32, 64, 128, 129, 300] {
                let (secret, salt, info) = (random_vec(in_len), random_vec(in_len / 2), random_vec(in_len));
                let mut want = vec![0u8; n];
                let ring_prk = ring::hkdf::Salt::new(ring_alg, &salt).extract(&secret);
                ring_prk.expand(&[&info[..]], Len(n)).unwrap().fill(&mut want).unwrap();
                assert_eq!(hkdf(digest, &secret, &salt, &info, n).unwrap(), want, "{n} bytes, input {in_len}");

                // ring does not reveal the PRK, so feed ours to its expand step.
                let prk = extract(digest, &secret, &salt);
                let ring_prk = ring::hkdf::Prk::new_less_safe(ring_alg, &prk);
                ring_prk.expand(&[&info[..]], Len(n)).unwrap().fill(&mut want).unwrap();
                assert_eq!(expand(digest, &prk, &info, n).unwrap(), want, "{n} bytes, input {in_len}");
            }
        }
        assert!(expand(digest, &[], &[], 255 * size + 1).is_none());
        assert!(expand(digest, &[], &[], usize::MAX).is_none());
    }
}

/// The TLS 1.2 PRF (P_SHA256) test vector posted to the TLS working group list, as used by other
/// implementations.
#[test]
fn test_tls1_prf_sha256() {
    let secret = hex("9bbe436ba940f017b17652849a71db35");
    let seed = hex("a0ba9f936cda311827a6f796ffd5198c");
    let want = hex(concat!(
        "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a",
        "6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab",
        "4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701",
        "87347b66"
    ));
    for n in 0..=want.len() {
        assert_eq!(tls1_prf(new_sha256, &secret, "test label", &seed, &[], n), want[..n], "{n} bytes");
        let split = tls1_prf(new_sha256, &secret, "test label", &seed[..5], &seed[5..], n);
        assert_eq!(split, want[..n], "{n} bytes");
    }
}
