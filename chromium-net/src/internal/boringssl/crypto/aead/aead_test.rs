// Rust translation of internal/boringssl/crypto/aead/aead_test.go (naiveproxy-go e610e492).

use super::*;
use sha2::{Digest, Sha256};

fn is(a: &'static Algorithm, b: &'static Algorithm) -> bool {
    std::ptr::eq(a, b)
}

fn emit(transcript: &mut Vec<u8>, ok: bool, n: usize, out: &[u8]) {
    if ok {
        transcript.push(1);
    } else {
        transcript.push(0);
    }
    transcript.push(n as u8);
    transcript.extend_from_slice(out);
}

// Transcript generated with EVP_AEAD_CTX_init_with_direction,
// EVP_AEAD_CTX_seal_scatter and EVP_AEAD_CTX_open in the pinned libcrypto.
// Each operation includes the success flag, output length and, for record
// operations, the entire output buffer (including its untouched suffix).
#[test]
fn test_evp_aead_reference() {
    let mut transcript: Vec<u8> = Vec::new();
    for (i, a) in [
        aes_128_gcm_tls12(),
        aes_256_gcm_tls12(),
        aes_128_gcm_tls13(),
        aes_256_gcm_tls13(),
        chacha20_poly1305(),
        aes_128_cbc_sha1_tls(),
        aes_256_cbc_sha1_tls(),
    ]
    .into_iter()
    .enumerate()
    {
        let mut key = [0u8; MAX_KEY_LENGTH];
        for j in 0..key.len() {
            key[j] = (5 + i + 3 * j) as u8;
        }
        for dir in [Direction::Open, Direction::Seal] {
            for k in 0..=key.len() {
                let ctx = a.init_with_direction(&key[..k], dir);
                emit(&mut transcript, ctx.is_ok(), 0, &[]);
                assert_eq!(
                    ctx.is_ok(),
                    k == a.key_length(),
                    "algorithm {i}, direction {dir:?}, key size {k}, err {:?}",
                    ctx.err()
                );
            }
        }
        let mut enc = a.init_with_direction(&key[..a.key_length()], Direction::Seal).unwrap();
        let mut dec = a.init_with_direction(&key[..a.key_length()], Direction::Open).unwrap();
        key.fill(0);
        let in_ = [0x53u8; 20];
        let ad = [0x4fu8; 11];
        let mut extra: &[u8] = &[];
        let mut mask = 0u64;
        if (2..=4).contains(&i) {
            mask = 0x9af0abdccf5df875;
            extra = &[23];
        }
        for seq in [0, 1, 2, 6, 7, 8, 9, 10, 15, 16, 17, 18, 19, 20, 90, u64::MAX - 1, u64::MAX] {
            let mut nonce = vec![0x37u8; a.nonce_length()];
            let nonce_len = nonce.len();
            nonce[nonce_len - 8..].copy_from_slice(&(seq ^ mask).to_be_bytes());
            let transcript = &mut transcript;
            // Go returns data[:len(in)+n]; the array and the length are needed separately here.
            let seal = |transcript: &mut Vec<u8>, ctx: &mut dyn Context, cap_tag: usize, iv: &[u8]| {
                let mut data = [0x2cu8; 64];
                let n = seal_scatter(ctx, &mut data[..in_.len() + cap_tag], iv, &in_, extra, &ad);
                emit(transcript, n.is_ok(), n.unwrap_or(0), &data);
                n.ok().map(|n| (data, in_.len() + n))
            };
            if seq == 2 {
                seal(transcript, &mut *enc, 44, &nonce[..nonce_len - 1]);
            }
            if seq == 7 {
                seal(transcript, &mut *enc, 11, &nonce);
            }
            if let Some((ct, ct_len)) = seal(transcript, &mut *enc, 44, &nonce) {
                let mut open = |ctx: &mut dyn Context, corrupt: bool| {
                    let mut buf = ct;
                    if corrupt {
                        buf[ct_len - 1] ^= 1;
                    }
                    let pt = open_in_place(ctx, &nonce, &mut buf[..ct_len], &ad).map(|pt| pt.len());
                    emit(transcript, pt.is_ok(), pt.unwrap_or(0), &buf);
                };
                open(&mut *dec, false);
                open(&mut *dec, true);
                if i >= 5 {
                    open(&mut *enc, false);
                }
            }
            if i >= 5 {
                seal(transcript, &mut *dec, 44, &nonce);
            }
            if i < 4 && seq == 10 {
                seal(transcript, &mut *enc, 44, &nonce);
            }
        }
    }
    let got: String = Sha256::digest(&transcript).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        got,
        "cce8038cd93146016765539ea64a157b2c8ac8d37342764baa4ef55649841bac",
        "EVP_AEAD transcript mismatch ({} bytes)",
        transcript.len()
    );
}

#[test]
fn test_tag_length() {
    for a in [
        aes_128_cbc_sha1_tls(),
        aes_256_cbc_sha1_tls(),
        aes_128_gcm_tls12(),
        aes_256_gcm_tls13(),
        chacha20_poly1305(),
    ] {
        let ctx = a.init_with_direction(&vec![0u8; a.key_length()], Direction::Seal).unwrap();
        let is_cbc = is(a, aes_128_cbc_sha1_tls()) || is(a, aes_256_cbc_sha1_tls());
        for n in 0..=48 {
            for extra in [0, 1, 2, 17] {
                let mut want = extra + 16;
                if is_cbc {
                    want = extra + 20 + 16 - (n + extra + 20) % 16;
                }
                assert_eq!(tag_length(&*ctx, n, extra), Some(want), "in {n} extra {extra}");
            }
        }
        // Go's MaxInt; the lengths are size_t here and in C.
        assert_eq!(tag_length(&*ctx, 0, usize::MAX), None, "tag length overflow");
        if is_cbc {
            assert_eq!(tag_length(&*ctx, usize::MAX, 1), None, "input length overflow");
        }
    }
}

#[test]
fn test_chacha_scatter() {
    let alg = chacha20_poly1305();
    let mut ctx = alg.init_with_direction(&vec![0x43u8; alg.key_length()], Direction::Seal).unwrap();
    let mut nonce = vec![0u8; alg.nonce_length()];
    let ad = b"additional data";
    for n in [0usize, 1, 31, 63, 64, 65, 127, 128, 129, 16384] {
        for x in [0usize, 1, 31, 63, 64, 65, 137] {
            nonce[4..].copy_from_slice(&((n as u64) << 16 | x as u64).to_be_bytes());
            let in_ = vec![0x41u8; n];
            let extra = vec![0x23u8; x];
            let mut all = in_.clone();
            all.extend_from_slice(&extra);
            let mut want = vec![0u8; all.len() + ctx.overhead()];
            let want_len = want.len();
            let got = ctx.seal_into(&mut want, &nonce, &all, ad);
            assert_eq!(got, Ok(want_len), "contiguous length");
            for in_place in [false, true] {
                let mut out = vec![0xaau8; want_len + 1];
                let suffix = if in_place {
                    out[..n].copy_from_slice(&in_);
                    seal_scatter_in_place(&mut *ctx, &mut out, &nonce, n, &extra, ad)
                } else {
                    seal_scatter(&mut *ctx, &mut out, &nonce, &in_, &extra, ad)
                };
                assert!(
                    suffix == Ok(x + ctx.overhead()) && out[want_len] == 0xaa && out[..want_len] == want,
                    "input {n} extra {x} in-place {in_place} suffix {suffix:?}"
                );
            }
        }
    }
}

#[test]
fn test_open_short_tag() {
    for alg in [chacha20_poly1305(), aes_128_gcm_tls12(), aes_256_gcm_tls13()] {
        let mut ctx = alg.init_with_direction(&vec![0u8; alg.key_length()], Direction::Open).unwrap();
        let nonce = vec![0u8; alg.nonce_length()];
        for n in 0..ctx.overhead() {
            let mut buf = vec![0xaau8; n + 2];
            assert!(open_in_place(&mut *ctx, &nonce, &mut buf[1..n + 1], &[]).is_err());
            assert!(
                buf[0] == 0xaa && buf[n + 1] == 0xaa && buf[1..n + 1] == vec![0u8; n][..],
                "wrong cleared range, size {n}"
            );
        }
    }
}
