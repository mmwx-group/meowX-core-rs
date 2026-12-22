// Rust-only file: cross-checks the AEADs behind the `Context` interface against ring.

use super::*;
use crate::internal::boringssl::crypto::internal::rand_bytes;
use ring::aead as ring_aead;

fn random(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rand_bytes(&mut v);
    v
}

fn ring_key(alg: &'static ring_aead::Algorithm, key: &[u8]) -> ring_aead::LessSafeKey {
    ring_aead::LessSafeKey::new(ring_aead::UnboundKey::new(alg, key).unwrap())
}

fn ring_seal(key: &ring_aead::LessSafeKey, nonce: &[u8; 12], in_: &[u8], ad: &[u8]) -> Vec<u8> {
    let mut out = in_.to_vec();
    let nonce = ring_aead::Nonce::assume_unique_for_key(*nonce);
    key.seal_in_place_append_tag(nonce, ring_aead::Aad::from(ad), &mut out).unwrap();
    out
}

fn ring_open(key: &ring_aead::LessSafeKey, nonce: &[u8; 12], in_: &[u8], ad: &[u8]) -> Option<Vec<u8>> {
    let mut out = in_.to_vec();
    let nonce = ring_aead::Nonce::assume_unique_for_key(*nonce);
    let n = key.open_in_place(nonce, ring_aead::Aad::from(ad), &mut out).ok()?.len();
    out.truncate(n);
    Some(out)
}

#[test]
fn test_seal_open_against_ring() {
    for (name, alg, ring_alg) in [
        ("AES-128-GCM", aes_128_gcm(), &ring_aead::AES_128_GCM),
        ("AES-256-GCM", aes_256_gcm(), &ring_aead::AES_256_GCM),
        ("AES-128-GCM TLS 1.2", aes_128_gcm_tls12(), &ring_aead::AES_128_GCM),
        ("AES-256-GCM TLS 1.2", aes_256_gcm_tls12(), &ring_aead::AES_256_GCM),
        ("AES-128-GCM TLS 1.3", aes_128_gcm_tls13(), &ring_aead::AES_128_GCM),
        ("AES-256-GCM TLS 1.3", aes_256_gcm_tls13(), &ring_aead::AES_256_GCM),
        ("ChaCha20-Poly1305", chacha20_poly1305(), &ring_aead::CHACHA20_POLY1305),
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
                    let ring = ring_key(ring_alg, &key);

                    let mut all = in_.clone();
                    all.extend_from_slice(&extra);
                    let want = ring_seal(&ring, &nonce, &all, &ad);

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
                    assert!(ring_open(&ring, &nonce, &out, &ad).as_ref() == Some(&all), "{what}: ring open");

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
