// Rust-only file: cross-checks the AEADs behind the `Context` interface, which are ring's, against
// the translated AES-GCM and ChaCha20-Poly1305.

use super::*;
use crate::internal::boringssl::crypto::chacha::AeadChaCha20Poly1305;
use crate::internal::boringssl::crypto::fipsmodule::aes::*;
use crate::internal::boringssl::crypto::internal::rand_bytes;

fn random(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rand_bytes(&mut v);
    v
}

enum Translated {
    AesGcm(Box<Gcm128Key>),
    ChaCha20Poly1305(AeadChaCha20Poly1305),
}

impl Translated {
    fn new(chacha: bool, key: &[u8]) -> Translated {
        if chacha {
            Translated::ChaCha20Poly1305(AeadChaCha20Poly1305::new(key).unwrap())
        } else {
            Translated::AesGcm(Box::new(Gcm128Key::new(key).unwrap()))
        }
    }

    fn seal(&self, nonce: &[u8; 12], in_: &[u8], ad: &[u8]) -> Vec<u8> {
        let mut out = vec![0; in_.len() + 16];
        match self {
            Translated::AesGcm(key) => {
                let (body, tag) = out.split_at_mut(in_.len());
                assert!(aes_gcm_seal(key, nonce, ad, in_, body, tag));
            }
            Translated::ChaCha20Poly1305(key) => assert_eq!(key.seal_into(&mut out, nonce, in_, ad), Ok(in_.len() + 16)),
        }
        out
    }

    fn open(&self, nonce: &[u8; 12], in_: &[u8], ad: &[u8]) -> Option<Vec<u8>> {
        let (body, tag) = in_.split_at(in_.len() - 16);
        let mut out = vec![0; body.len()];
        let ok = match self {
            Translated::AesGcm(key) => aes_gcm_open(key, nonce, ad, body, tag, &mut out),
            Translated::ChaCha20Poly1305(key) => key.open_into(&mut out, nonce, in_, ad).is_ok(),
        };
        ok.then_some(out)
    }
}

#[test]
fn test_seal_open_against_translation() {
    for (name, alg) in [
        ("AES-128-GCM", aes_128_gcm()),
        ("AES-256-GCM", aes_256_gcm()),
        ("AES-128-GCM TLS 1.2", aes_128_gcm_tls12()),
        ("AES-256-GCM TLS 1.2", aes_256_gcm_tls12()),
        ("AES-128-GCM TLS 1.3", aes_128_gcm_tls13()),
        ("AES-256-GCM TLS 1.3", aes_256_gcm_tls13()),
        ("ChaCha20-Poly1305", chacha20_poly1305()),
    ] {
        for n in [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1200, 16384] {
            for extra_len in [0, 1, 17] {
                for ad_len in [0, 5, 13, 16, 40] {
                    let what = format!("{name}, input {n}, extra {extra_len}, ad {ad_len}");
                    let key = random(alg.key_length());
                    let mut nonce = [0u8; 12];
                    rand_bytes(&mut nonce);
                    // The TLS 1.2 AEADs refuse the counter 2^64-1.
                    nonce[4] &= 0x7f;
                    let (in_, extra, ad) = (random(n), random(extra_len), random(ad_len));
                    let translated = Translated::new(std::ptr::eq(alg, chacha20_poly1305()), &key);

                    let mut all = in_.clone();
                    all.extend_from_slice(&extra);
                    let want = translated.seal(&nonce, &all, &ad);

                    // The TLS AEADs accept a nonce once, so every seal has its own context.
                    let seal_ctx = || alg.init_with_direction(&key, Direction::Seal).unwrap();
                    let mut out = vec![0u8; want.len()];
                    assert_eq!(seal_ctx().seal_into(&mut out, &nonce, &all, &ad), Ok(want.len()), "{what}");
                    assert!(out == want, "{what}: seal_into");

                    out.fill(0);
                    out[..all.len()].copy_from_slice(&all);
                    let written = seal_ctx().seal_into_in_place(&mut out, &nonce, all.len(), &ad);
                    assert!(written == Ok(want.len()) && out == want, "{what}: seal_into_in_place");

                    out.fill(0);
                    let suffix = seal_scatter(&mut *seal_ctx(), &mut out, &nonce, &in_, &extra, &ad);
                    assert!(suffix == Ok(extra_len + 16) && out == want, "{what}: seal_scatter");

                    out.fill(0);
                    out[..n].copy_from_slice(&in_);
                    let suffix = seal_scatter_in_place(&mut *seal_ctx(), &mut out, &nonce, n, &extra, &ad);
                    assert!(suffix == Ok(extra_len + 16) && out == want, "{what}: seal_scatter_in_place");
                    assert!(translated.open(&nonce, &out, &ad).as_ref() == Some(&all), "{what}: translated open");

                    let mut open = alg.init_with_direction(&key, Direction::Open).unwrap();
                    let got = open_in_place(&mut *open, &nonce, &mut out, &ad).map(|pt| pt.to_vec());
                    assert!(got.as_ref() == Ok(&all), "{what}: open_in_place");

                    // Any change is rejected and leaves nothing behind.
                    let mut bad = want.clone();
                    let i = random(1)[0] as usize * bad.len() / 256;
                    bad[i] ^= 1;
                    assert!(open_in_place(&mut *open, &nonce, &mut bad, &ad).is_err(), "{what}: bad byte {i}");
                    assert!(bad.iter().all(|&b| b == 0), "{what}: not cleared");
                    let mut bad_ad = ad.clone();
                    bad_ad.push(0);
                    out.copy_from_slice(&want);
                    let got = open_in_place(&mut *open, &nonce, &mut out, &bad_ad);
                    assert!(got.is_err(), "{what}: bad ad");
                }
            }
        }
    }
}

/// On error the whole output is cleared, plaintext included, whichever entry point is used.
#[test]
fn test_seal_clears_failed_output() {
    for alg in [
        aes_128_gcm(),
        aes_128_gcm_tls12(),
        aes_128_gcm_tls13(),
        chacha20_poly1305(),
        aes_128_cbc_sha1_tls(),
    ] {
        let mut ctx = alg.init_with_direction(&vec![7u8; alg.key_length()], Direction::Seal).unwrap();
        let nonce = vec![0u8; alg.nonce_length()];
        let (in_, ad) = ([0x42u8; 40], [0u8; 11]);
        // Too short for the tag, then a bad nonce length.
        for (nonce, len) in [(&nonce[..], 45), (&nonce[1..], 80)] {
            let mut out = vec![0x42u8; len];
            assert!(ctx.seal_into(&mut out, nonce, &in_, &ad).is_err());
            assert!(out.iter().all(|&b| b == 0));
            out.fill(0x42);
            assert!(ctx.seal_into_in_place(&mut out, nonce, 40, &ad).is_err());
            assert!(out.iter().all(|&b| b == 0));
            out.fill(0x42);
            assert!(seal_scatter(&mut *ctx, &mut out, nonce, &in_, &[1], &ad).is_err());
            assert!(out.iter().all(|&b| b == 0));
            out.fill(0x42);
            assert!(seal_scatter_in_place(&mut *ctx, &mut out, nonce, 40, &[1], &ad).is_err());
            assert!(out.iter().all(|&b| b == 0));
        }
    }
}
