// Rust translation of internal/boringssl/crypto/tlscbc/reference_test.go (naiveproxy-go e610e492).
//
// The branch that pipes the inputs to an external BoringSSL executable
// (BORINGSSL_TLS_REFERENCE) is not translated; the digest below is of the same
// output.

use super::e_tls_test::test_context;
use super::*;
use crate::internal::boringssl::crypto::digest::{new_sha1, Hash};
use crate::internal::boringssl::crypto::fipsmodule::aes::*;
use crate::internal::boringssl::crypto::fipsmodule::hmac::HmacCtx;
use crate::internal::boringssl::crypto::fipsmodule::sha::SHA_DIGEST_LENGTH;
use go_math_rand::Rand;
use sha2::{Digest, Sha256};

// Go's math/rand, shared with the HTTP/2 reference tests. Included by path
// because that module is behind another feature.
#[path = "../../../quiche/http2/decoder/go_math_rand.rs"]
mod go_math_rand;

#[test]
fn test_cbc_reference() {
    let mut rng = Rand::new(154);
    let mut output: Vec<u8> = Vec::new();

    for key_len in [16, 32] {
        for n in 0..660 {
            let mut msg_len = n;
            if n >= 640 {
                msg_len = 16384 - (n - 640);
            }
            let (mut key, mut iv, mut ad, mut msg) =
                (vec![0u8; key_len + 20], [0u8; 16], [0u8; 11], vec![0u8; msg_len]);
            rng.read(&mut key);
            rng.read(&mut iv);
            rng.read(&mut ad);
            rng.read(&mut msg);
            let mut enc = test_context(&key, true);
            let mut c = test_context(&key, false);
            let mut ct = enc.seal_for_test(&iv, &msg, &ad);
            output.extend_from_slice(&ct);
            assert_eq!(ct.len(), msg_len + enc.tag_len(msg_len), "tag length");
            let mut pt = ct.clone();
            let opened = c.open_in_place(&mut pt, &iv, &ad);
            assert!(opened == Ok(msg_len) && pt[..msg_len] == msg, "open len {msg_len}: {opened:?}");
            *ct.last_mut().unwrap() ^= 1;
            assert!(c.open_in_place(&mut ct, &iv, &ad).is_err(), "bad ciphertext accepted");
        }
    }

    let digest: String = Sha256::digest(&output).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(digest, "4a18607818e4747b458c7b01472450a58510a9355a59d0ce3e71c95faa96c11a");
}

/// Encrypts a 512-byte record that is already padded, as a peer choosing its own padding would.
fn encrypt_record(record: &[u8; 512], iv: &[u8; 16]) -> [u8; 512] {
    let mut key = AesKey::default();
    assert!(aes_set_encrypt_key(&[0u8; 16], &mut key));
    let mut in_ = *record;
    let mut ivec = *iv;
    aes_cbc_encrypt_in_place(&mut in_, &key, &mut ivec, AES_ENCRYPT);
    in_
}

/// A plaintext record of zeros with `n` bytes of valid padding, and its data length.
fn padded_record(n: usize, ad: &[u8]) -> ([u8; 512], usize) {
    let data_len = 512 - n - SHA_DIGEST_LENGTH;
    let mut record = [0u8; 512];
    let mut h = HmacCtx::new(new_sha1, &[0u8; SHA_DIGEST_LENGTH]);
    h.write(ad);
    h.write(&[(data_len >> 8) as u8, data_len as u8]);
    h.write(&record[..data_len]);
    h.sum_into(&mut record[data_len..]);
    record[512 - n..].fill((n - 1) as u8);
    (record, data_len)
}

// Verify every valid pad size, including non-minimal TLS padding.
#[test]
fn test_padding_lengths() {
    let mut c = test_context(&[0u8; SHA_DIGEST_LENGTH + 16], false);
    let (iv, ad) = ([0u8; 16], [0u8; 11]);
    for n in 1..=256 {
        let (mut record, data_len) = padded_record(n, &ad);
        for good in [true, false] {
            if !good {
                record[512 - n] ^= 1;
            }
            let mut in_ = encrypt_record(&record, &iv);
            let msg = c.open_in_place(&mut in_, &iv, &ad);
            assert!(
                msg.is_ok() == good && (!good || msg == Ok(data_len)),
                "padding {n} expected {good}, got {msg:?}"
            );
        }
    }
}

/// Not in Go: any single wrong padding byte, any wrong MAC byte and any partial block is rejected,
/// and the record is cleared.
#[test]
fn test_bad_records() {
    let mut c = test_context(&[0u8; SHA_DIGEST_LENGTH + 16], false);
    let (iv, ad) = ([0u8; 16], [0u8; 11]);
    let mut check = |record: &[u8; 512], len: usize, what: &str| {
        let mut in_ = encrypt_record(record, &iv);
        assert_eq!(c.open_in_place(&mut in_[..len], &iv, &ad), Err(Error::BadDecrypt), "{what}");
        assert_eq!(in_[..len], [0u8; 512][..len], "{what}: not cleared");
    };
    for n in [1, 2, 15, 16, 17, 128, 255, 256] {
        let (record, data_len) = padded_record(n, &ad);
        for i in 512 - n..512 {
            let mut bad = record;
            bad[i] ^= 0x80;
            check(&bad, 512, &format!("padding {n}, wrong byte {i}"));
        }
        for i in data_len..data_len + SHA_DIGEST_LENGTH {
            let mut bad = record;
            bad[i] ^= 1;
            check(&bad, 512, &format!("padding {n}, wrong MAC byte {i}"));
        }
        let mut bad = record;
        bad[data_len - 1] ^= 1;
        check(&bad, 512, &format!("padding {n}, wrong data"));
        for len in 512 - 15..512 {
            check(&record, len, &format!("padding {n}, record length {len}"));
        }
    }
    // Padding that would extend past the start of the record.
    for len in [32, 48, 256] {
        check(&[255u8; 512], len, &format!("oversized padding, record length {len}"));
    }
}
