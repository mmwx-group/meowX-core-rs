// Rust-only file: naiveproxy-go has no such test. Cross-checks this package against `ring`
// (dev-dependency only) with random inputs, and against the known answers of RFC 8439.

use super::*;
use crate::internal::boringssl::crypto::internal::rand_bytes;
use ring::aead::{quic, Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

const LENGTHS: [usize; 12] = [0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 1000, 16384];

fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand_bytes(&mut v);
    v
}

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.chars().filter_map(|c| c.to_digit(16)).map(|d| d as u8).collect();
    digits.chunks(2).map(|c| c[0] << 4 | c[1]).collect()
}

fn poly1305(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut state = Poly1305State::default();
    let mut tag = [0u8; 16];
    state.init(key.try_into().unwrap());
    state.update(msg);
    state.finish(&mut tag);
    tag
}

#[test]
fn test_aead_matches_ring() {
    for n in LENGTHS {
        for ad_len in LENGTHS {
            let (key, nonce, ad, msg) = (random(32), random(12), random(ad_len), random(n));
            let a = AeadChaCha20Poly1305::new(&key).unwrap();
            let r = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key).unwrap());
            let mut want = msg.clone();
            let ring_nonce = Nonce::try_assume_unique_for_key(&nonce).unwrap();
            r.seal_in_place_append_tag(ring_nonce, Aad::from(&ad), &mut want).unwrap();

            // Every seal entry point.
            let mut sealed = b"prefix".to_vec();
            a.seal(&mut sealed, &nonce, &msg, &ad);
            assert!(sealed[..6] == *b"prefix" && sealed[6..] == want, "seal {n} {ad_len}");
            let mut out = vec![0xaa; n + 17];
            assert_eq!(a.seal_into(&mut out, &nonce, &msg, &ad), Ok(n + 16));
            assert!(out[..n + 16] == want && out[n + 16] == 0xaa, "seal_into {n} {ad_len}");
            let mut out = msg.clone();
            out.resize(n + 16, 0xaa);
            assert_eq!(a.seal_into_in_place(&mut out, &nonce, n, &ad), Ok(n + 16));
            assert!(out == want, "seal_into_in_place {n} {ad_len}");
            for extra_len in [0, 1, n / 2, n] {
                if extra_len > n {
                    continue;
                }
                let (body, extra) = msg.split_at(n - extra_len);
                let mut out = vec![0xaa; n + 16];
                assert_eq!(a.seal_scatter(&mut out, &nonce, body, extra, &ad), Ok(extra_len + 16));
                assert!(out == want, "seal_scatter {n} {extra_len} {ad_len}");
                let mut out = body.to_vec();
                out.resize(n + 16, 0xaa);
                let got = a.seal_scatter_in_place(&mut out, &nonce, body.len(), extra, &ad);
                assert_eq!(got, Ok(extra_len + 16));
                assert!(out == want, "seal_scatter_in_place {n} {extra_len} {ad_len}");
            }

            // Every open entry point, on ring's ciphertext.
            let mut opened = b"prefix".to_vec();
            assert_eq!(a.open(&mut opened, &nonce, &want, &ad), Ok(()));
            assert!(opened[..6] == *b"prefix" && opened[6..] == msg, "open {n} {ad_len}");
            let mut out = vec![0xaa; n + 1];
            assert_eq!(a.open_into(&mut out, &nonce, &want, &ad), Ok(n));
            assert!(out[..n] == msg && out[n] == 0xaa, "open_into {n} {ad_len}");
            let mut out = want.clone();
            assert_eq!(a.open_in_place(&mut out, &nonce, &ad), Ok(n));
            assert!(out[..n] == msg, "open_in_place {n} {ad_len}");

            // Corruption of the ciphertext, the tag and the additional data.
            let reject = |ct: &[u8], ad: &[u8], what: &str| {
                let mut opened = b"prefix".to_vec();
                assert_eq!(a.open(&mut opened, &nonce, ct, ad), Err(ERR_BAD_DECRYPT), "{what} {n} {ad_len}");
                assert_eq!(opened, b"prefix");
                let mut out = vec![0xaa; n];
                assert_eq!(a.open_into(&mut out, &nonce, ct, ad), Err(ERR_BAD_DECRYPT), "{what} {n} {ad_len}");
                assert!(out.iter().all(|&b| b == 0), "{what} {n} {ad_len}: plaintext released");
                let mut out = ct.to_vec();
                assert_eq!(a.open_in_place(&mut out, &nonce, ad), Err(ERR_BAD_DECRYPT), "{what} {n} {ad_len}");
                assert!(out[..n].iter().all(|&b| b == 0), "{what} {n} {ad_len}: plaintext released");
            };
            let bit = 1 << (random(1)[0] % 8);
            for i in [0, n / 2, n.wrapping_sub(1)] {
                if i < n {
                    let mut ct = want.clone();
                    ct[i] ^= bit;
                    reject(&ct, &ad, "ciphertext");
                }
            }
            for i in 0..16 {
                let mut ct = want.clone();
                ct[n + i] ^= bit;
                reject(&ct, &ad, "tag");
            }
            for i in [0, ad_len / 2, ad_len.wrapping_sub(1)] {
                if i < ad_len {
                    let mut ad = ad.clone();
                    ad[i] ^= bit;
                    reject(&want, &ad, "additional data");
                }
            }
        }
    }
}

#[test]
fn test_open_size_errors() {
    let a = AeadChaCha20Poly1305::new(&[0; 32]).unwrap();
    for n in 0..16 {
        assert_eq!(a.open(&mut Vec::new(), &[0; 12], &vec![0; n], &[]), Err(ERR_BAD_DECRYPT));
        assert_eq!(a.open_into(&mut [0; 16], &[0; 12], &vec![0; n], &[]), Err(ERR_BAD_DECRYPT));
        assert_eq!(a.open_in_place(&mut vec![0; n], &[0; 12], &[]), Err(ERR_BAD_DECRYPT));
    }
    let mut sealed = Vec::new();
    a.seal(&mut sealed, &[0; 12], &[1; 20], &[]);
    assert!(a.open_into(&mut [0; 19], &[0; 12], &sealed, &[]).is_err());
}

// The QUIC header protection use of raw ChaCha20 (RFC 9001 §5.4.4): the
// sample holds the counter and the nonce, the mask is the key stream.
#[test]
fn test_header_protection_matches_ring() {
    for _ in 0..1000 {
        let (key, sample) = (random(32), random(16));
        let want = quic::HeaderProtectionKey::new(&quic::CHACHA20, &key).unwrap().new_mask(&sample).unwrap();
        let counter = u32::from_le_bytes(sample[..4].try_into().unwrap());
        let mut mask = [0u8; 5];
        chacha20(&mut mask, &[0; 5], &key, &sample[4..], counter);
        assert_eq!(mask, want);
        let mut mask = [0u8; 5];
        chacha20_in_place(&mut mask, &key, &sample[4..], counter);
        assert_eq!(mask, want);
    }
}

// The 32-bit counter wraps to zero, as the C code guarantees.
#[test]
fn test_chacha20_counter_wraps() {
    let (key, nonce) = (random(32), random(12));
    let mut got = [0u8; 128];
    chacha20_in_place(&mut got, &key, &nonce, u32::MAX);
    let mut want = [0u8; 128];
    chacha20_in_place(&mut want[..64], &key, &nonce, u32::MAX);
    chacha20_in_place(&mut want[64..], &key, &nonce, 0);
    assert_eq!(got, want);
}

// RFC 8439, section 2.3.2.
#[test]
fn test_chacha20_block_rfc8439() {
    let key: Vec<u8> = (0..32).collect();
    let mut block = [0u8; 64];
    chacha20(&mut block, &[0; 64], &key, &hex("000000090000004a00000000"), 1);
    let want = hex(
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
         d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
    );
    assert_eq!(block[..], want);
}

// RFC 8439, section 2.4.2.
#[test]
fn test_chacha20_encrypt_rfc8439() {
    let key: Vec<u8> = (0..32).collect();
    let nonce = hex("000000000000004a00000000");
    let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, \
                sunscreen would be it.";
    let want = hex(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
         f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
         07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
         5af90bbf74a35be6b40b8eedf2785e42874d",
    );
    let mut out = vec![0u8; msg.len()];
    chacha20(&mut out, msg, &key, &nonce, 1);
    assert_eq!(out, want);
    let mut out = msg.to_vec();
    chacha20_in_place(&mut out, &key, &nonce, 1);
    assert_eq!(out, want);
}

// RFC 8439, section 2.5.2, and test vectors 7 to 11 of section A.3. The
// latter reach the carries and the final reduction that random inputs
// practically never do.
#[test]
fn test_poly1305_rfc8439() {
    assert_eq!(
        poly1305(
            &hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
            b"Cryptographic Forum Research Group"
        )[..],
        hex("a8061dc1305136c6c22b8baf0c0127a9")
    );
    for (key, msg, want) in [
        (
            "0200000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffff",
            "03000000000000000000000000000000",
        ),
        (
            "02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
            "02000000000000000000000000000000",
            "03000000000000000000000000000000",
        ),
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff\
             11000000000000000000000000000000",
            "05000000000000000000000000000000",
        ),
        (
            "0100000000000000000000000000000000000000000000000000000000000000",
            "fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe\
             01010101010101010101010101010101",
            "00000000000000000000000000000000",
        ),
        (
            "0200000000000000000000000000000000000000000000000000000000000000",
            "fdffffffffffffffffffffffffffffff",
            "faffffffffffffffffffffffffffffff",
        ),
    ] {
        assert_eq!(poly1305(&hex(key), &hex(msg))[..], hex(want), "{msg}");
    }
}

// The buffering in `update` must not depend on how the input is cut.
#[test]
fn test_poly1305_split_updates() {
    let (key, msg) = (random(32), random(1000));
    let want = poly1305(&key, &msg);
    for step in 1..70 {
        let mut state = Poly1305State::default();
        let mut tag = [0u8; 16];
        state.init(key[..].try_into().unwrap());
        for part in msg.chunks(step) {
            state.update(part);
        }
        state.finish(&mut tag);
        assert_eq!(tag, want, "step {step}");
    }
}
