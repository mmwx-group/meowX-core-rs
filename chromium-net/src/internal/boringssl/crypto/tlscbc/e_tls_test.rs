// Rust translation of internal/boringssl/crypto/tlscbc/e_tls_test.go (naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::fipsmodule::aes::AES_BLOCK_SIZE;
use crate::internal::boringssl::crypto::fipsmodule::sha::SHA_DIGEST_LENGTH;

pub(super) fn test_context(key: &[u8], encrypt: bool) -> Context {
    Context::new(key, encrypt).unwrap()
}

impl Context {
    /// Go's sealForTest(nil, nonce, in, ad).
    pub(super) fn seal_for_test(&mut self, nonce: &[u8], in_: &[u8], ad: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; in_.len() + self.tag_len(in_.len())];
        let written = self.seal_into(&mut dst, nonce, in_, ad).unwrap();
        dst.truncate(written);
        dst
    }
}

// Exercise the exact buffer supplied by the record layer, including
// the prefix that is outside the encrypted data.
#[test]
fn test_seal_and_open_in_place() {
    let mut enc = test_context(&[0u8; SHA_DIGEST_LENGTH + 16], true);
    let mut c = test_context(&[0u8; SHA_DIGEST_LENGTH + 16], false);
    let (iv, mut ad) = ([0u8; AES_BLOCK_SIZE], [0u8; 11]);
    let prefix = b"prefix";
    for n in 0..3 * AES_BLOCK_SIZE {
        let plain = vec![0x42u8; n];
        let want = enc.seal_for_test(&iv, &plain, &ad);
        let mut out = vec![0u8; prefix.len() + want.len() + 1];
        out[..prefix.len()].copy_from_slice(prefix);
        out[prefix.len()..prefix.len() + n].copy_from_slice(&plain);
        *out.last_mut().unwrap() = 0xaa;
        let end = prefix.len() + want.len();
        let written = enc.seal_into_in_place(&mut out[prefix.len()..end], &iv, n, &ad);
        assert!(
            written == Ok(want.len())
                && out[..prefix.len()] == prefix[..]
                && out[prefix.len()..end] == want[..]
                && out[end] == 0xaa,
            "in-place seal damaged a buffer at length {n}"
        );
        let sealed = &mut out[..end];
        let got = c.open_in_place(&mut sealed[prefix.len()..], &iv, &ad);
        assert!(
            got == Ok(n)
                && sealed[..prefix.len()] == prefix[..]
                && sealed[prefix.len()..prefix.len() + n] == plain[..],
            "open at length {n}: {got:?}"
        );
        sealed[prefix.len()..].copy_from_slice(&want);
        ad[0] ^= 1;
        assert!(
            c.open_in_place(&mut sealed[prefix.len()..], &iv, &ad).is_err()
                && sealed[..prefix.len()] == prefix[..]
                && sealed[prefix.len()..] == vec![0u8; want.len()][..],
            "authentication failure did not clear just the output at length {n}"
        );
        ad[0] ^= 1;
    }
}

#[test]
fn test_seal_separate_tag() {
    let mut c = test_context(&[0u8; SHA_DIGEST_LENGTH + 32], true);
    let (iv, ad) = ([0u8; AES_BLOCK_SIZE], [0u8; 11]);
    for n in 0..=2 * AES_BLOCK_SIZE {
        let in_ = vec![0x42u8; n];
        let want = c.seal_for_test(&iv, &in_, &ad);
        let mut out = vec![0u8; n];
        let mut tag = vec![0xaau8; c.overhead() + 1];
        let tag_len = c.tag_len(n);
        assert_eq!(
            c.seal_v(&mut out, &mut tag[..tag_len - 1], &iv, Some(&in_), &ad),
            Err(Error::OutputTagTooSmall),
            "accepted a short tag buffer at length {n}"
        );
        let written = c.seal_v(&mut out, &mut tag, &iv, Some(&in_), &ad);
        assert!(
            written == Ok(tag_len) && tag[tag_len] == 0xaa && out == want[..n] && tag[..tag_len] == want[n..],
            "seal length {n}, {written:?}"
        );
    }
}

#[test]
fn test_open_clears_malformed_records() {
    let mut c = test_context(&[0u8; SHA_DIGEST_LENGTH + 16], false);
    let (iv, ad) = ([0u8; AES_BLOCK_SIZE], [0u8; 11]);
    for (size, iv, ad) in [
        (SHA_DIGEST_LENGTH - 1, &iv[..], &ad[..]),
        (2 * AES_BLOCK_SIZE - 1, &iv[..], &ad[..]),
        (2 * AES_BLOCK_SIZE, &iv[..15], &ad[..]),
        (2 * AES_BLOCK_SIZE, &iv[..], &ad[..10]),
    ] {
        let mut storage = vec![0xaau8; size + 2];
        let got = c.open_in_place(&mut storage[1..1 + size], iv, ad);
        assert_eq!(got, Err(Error::BadDecrypt), "malformed record returned {got:?}");
        assert!(
            storage[0] == 0xaa && storage[1..1 + size] == vec![0u8; size][..] && storage[size + 1] == 0xaa,
            "wrong cleared range for input size {size}"
        );
    }
}

#[test]
fn test_seal_clears_failed_output() {
    let mut c = test_context(&[0u8; SHA_DIGEST_LENGTH + 16], true);
    let in_ = [0u8; 23];
    let (iv, ad) = ([0u8; AES_BLOCK_SIZE], [0u8; 11]);
    for n in [0, in_.len() - 1, in_.len(), in_.len() + c.tag_len(in_.len()) - 1] {
        let mut buf = vec![0xaau8; n + 2];
        let got = c.seal_into(&mut buf[1..1 + n], &iv, &in_, &ad);
        assert!(
            got.is_err() && buf[0] == 0xaa && buf[n + 1] == 0xaa && buf[1..n + 1] == vec![0u8; n][..],
            "wrong cleared range, size {n}"
        );
    }
}
