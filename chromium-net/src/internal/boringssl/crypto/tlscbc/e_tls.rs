// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/cipher/e_tls.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::fmt;

use super::*;
use crate::internal::boringssl::crypto::digest::{new_sha1, Hash};
use crate::internal::boringssl::crypto::fipsmodule::aes::*;
use crate::internal::boringssl::crypto::fipsmodule::hmac::HmacCtx;
use crate::internal::boringssl::crypto::fipsmodule::sha::SHA_DIGEST_LENGTH;
use crate::internal::boringssl::crypto::internal::*;

/// The errors Go creates with `errors.New` in this package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidKeySize,
    OutputTooSmall,
    InvalidOperation,
    OutputTagTooSmall,
    InvalidNonceSize,
    InvalidAdditionalDataSize,
    BadDecrypt,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidKeySize => "TLS CBC: invalid key size",
            Error::OutputTooSmall => "TLS CBC: output too small",
            Error::InvalidOperation => "TLS CBC: invalid operation",
            Error::OutputTagTooSmall => "TLS CBC: output tag too small",
            Error::InvalidNonceSize => "TLS CBC: invalid nonce size",
            Error::InvalidAdditionalDataSize => "TLS CBC: invalid additional data size",
            Error::BadDecrypt => "TLS CBC: bad decrypt",
        })
    }
}

impl std::error::Error for Error {}

/// Context is the explicit-IV AES-CBC-SHA1 variant used in TLS 1.2.
pub struct Context {
    // Go's cipher.Block works in both directions. An AesKey is expanded for one, like
    // EVP_CIPHER_CTX in the C code: `encrypt` says which.
    block: AesKey,
    hmac: HmacCtx,
    // mac_key is the portion of the key used for the MAC. It is retained
    // separately for the constant-time CBC code.
    mac_key: [u8; SHA_DIGEST_LENGTH],
    encrypt: bool,
}

// The C code keeps this in memory that OPENSSL_free cleanses.
impl Drop for Context {
    fn drop(&mut self) {
        openssl_cleanse(&mut self.mac_key);
    }
}

impl Context {
    /// The explicit-IV suites use the default SHA-1 tag and a composite
    /// MAC key followed by the AES key. There is no implicit IV.
    pub fn new(key: &[u8], encrypt: bool) -> Result<Context, Error> {
        if key.len() != SHA_DIGEST_LENGTH + 16 && key.len() != SHA_DIGEST_LENGTH + 32 {
            return Err(Error::InvalidKeySize);
        }
        let mut mac_key = [0u8; SHA_DIGEST_LENGTH];
        mac_key.copy_from_slice(&key[..SHA_DIGEST_LENGTH]);
        let mut block = AesKey::default();
        let ok = if encrypt {
            aes_set_encrypt_key(&key[SHA_DIGEST_LENGTH..], &mut block)
        } else {
            aes_set_decrypt_key(&key[SHA_DIGEST_LENGTH..], &mut block)
        };
        if !ok {
            return Err(Error::InvalidKeySize);
        }
        let hmac = HmacCtx::new(new_sha1, &mac_key);
        Ok(Context { block, hmac, mac_key, encrypt })
    }

    pub fn nonce_size(&self) -> usize {
        AES_BLOCK_SIZE
    }

    pub fn overhead(&self) -> usize {
        SHA_DIGEST_LENGTH + AES_BLOCK_SIZE
    }

    /// tag_len returns the length of the MAC and padding for `n` bytes of input.
    pub fn tag_len(&self, n: usize) -> usize {
        let mac_len = self.hmac.size();
        let block_size = AES_BLOCK_SIZE;
        // An overflow of `n + mac_len` doesn't affect the result mod
        // `block_size`, provided that `block_size` is a smaller power of two.
        let pad_len = block_size - (n.wrapping_add(mac_len) & (block_size - 1));
        mac_len + pad_len
    }

    /// `out` has the length of the input. `in_` is `None` when the input is `out`
    /// itself.
    pub(super) fn seal_v(
        &mut self,
        out: &mut [u8],
        out_tag: &mut [u8],
        nonce: &[u8],
        in_: Option<&[u8]>,
        ad: &[u8],
    ) -> Result<usize, Error> {
        if !self.encrypt {
            // Unlike a normal AEAD, a TLS AEAD may only be used in one direction.
            return Err(Error::InvalidOperation);
        }
        let in_len = out.len();
        if out_tag.len() < self.tag_len(in_len) {
            return Err(Error::OutputTagTooSmall);
        }
        let Ok(mut iv) = <[u8; AES_BLOCK_SIZE]>::try_from(nonce) else {
            return Err(Error::InvalidNonceSize);
        };
        if ad.len() != 13 - 2 {
            return Err(Error::InvalidAdditionalDataSize);
        }
        // To allow for CBC mode which changes cipher length, `ad` doesn't include the
        // length for legacy ciphers.
        let ad_extra = (in_len as u16).to_be_bytes();

        // Compute the MAC. This must be first in case the operation is being done
        // in-place.
        let mut mac = [0u8; SHA_DIGEST_LENGTH];
        let h = &mut self.hmac;
        h.reset();
        h.write(ad);
        h.write(&ad_extra);
        h.write(in_.unwrap_or(out));
        h.sum_into(&mut mac);

        const BLOCK_SIZE: usize = AES_BLOCK_SIZE;
        let mut full = in_len & !(BLOCK_SIZE - 1);
        if full > 0 {
            match in_ {
                Some(in_) => {
                    aes_cbc_encrypt(&in_[..full], &mut out[..full], &self.block, &mut iv, AES_ENCRYPT)
                }
                None => aes_cbc_encrypt_in_place(&mut out[..full], &self.block, &mut iv, AES_ENCRYPT),
            }
        }

        let mut tag_len = 0;
        let remaining = in_len - full;
        if remaining != 0 {
            // EVP_EncryptUpdate buffers the partial block until the first
            // MAC bytes complete it. Its output straddles the two vectors.
            let early_mac_len = BLOCK_SIZE - remaining;
            let mut block = [0u8; BLOCK_SIZE];
            block[..remaining].copy_from_slice(&in_.unwrap_or(out)[full..]);
            block[remaining..].copy_from_slice(&mac[..early_mac_len]);
            aes_cbc_encrypt_in_place(&mut block, &self.block, &mut iv, AES_ENCRYPT);
            out[full..].copy_from_slice(&block[..remaining]);
            out_tag[..early_mac_len].copy_from_slice(&block[remaining..]);
            tag_len = early_mac_len;
        }

        // Emit complete MAC blocks, then finish the last block with explicit
        // TLS padding. There is no automatic padding in EVP_EncryptFinal.
        full = (mac.len() - tag_len) & !(BLOCK_SIZE - 1);
        if full > 0 {
            aes_cbc_encrypt(
                &mac[tag_len..tag_len + full],
                &mut out_tag[tag_len..tag_len + full],
                &self.block,
                &mut iv,
                AES_ENCRYPT,
            );
            tag_len += full;
        }
        out_tag[tag_len..mac.len()].copy_from_slice(&mac[tag_len..]);
        let padding_len = BLOCK_SIZE - ((in_len + mac.len()) & (BLOCK_SIZE - 1));
        for i in 0..padding_len {
            out_tag[mac.len() + i] = (padding_len - 1) as u8;
        }
        let block = &mut out_tag[tag_len..tag_len + BLOCK_SIZE];
        aes_cbc_encrypt_in_place(block, &self.block, &mut iv, AES_ENCRYPT);
        Ok(tag_len + BLOCK_SIZE)
    }

    /// Decrypts `data` in place and returns the plaintext length, or `None` if the
    /// record is invalid. The contents of `data` are only public after success.
    pub(super) fn open_v(&mut self, data: &mut [u8], nonce: &[u8], ad: &[u8]) -> Option<usize> {
        if self.encrypt {
            // Unlike a normal AEAD, a TLS AEAD may only be used in one direction.
            return None;
        }
        let in_len = data.len();
        if in_len < SHA_DIGEST_LENGTH {
            return None;
        }
        let Ok(mut iv) = <[u8; AES_BLOCK_SIZE]>::try_from(nonce) else {
            return None;
        };
        if ad.len() != 13 - 2 {
            return None;
        }

        // Decrypt to get the plaintext + MAC + padding.
        //
        // EVP_DecryptUpdate must produce exactly as many bytes as its input.
        // aes_cbc_encrypt_in_place requires checking for a partial block before
        // calling it.
        if in_len % AES_BLOCK_SIZE != 0 {
            return None;
        }
        aes_cbc_encrypt_in_place(data, &self.block, &mut iv, AES_DECRYPT);
        let total = data.len();
        const MAC_LEN: usize = SHA_DIGEST_LENGTH;

        // Split the decrypted record into `body` and `trailer`, based on the public
        // lower bound of where the plaintext ends. The plaintext is followed by
        // `MAC_LEN` and then at most 256 bytes of padding.
        let mut trailer_len = MAC_LEN + 256;
        if in_len < trailer_len {
            trailer_len = in_len;
        }
        let (body, trailer) = data.split_at(total - trailer_len);

        // Remove CBC padding. Code from here on is timing-sensitive with respect to
        // `padding_ok`, `trailer_minus_padding`, and derived values.
        //
        // `None` is publicly invalid. This can be rejected in non-constant time.
        let (padding_ok, trailer_minus_padding) = remove_padding(trailer)?;

        // If the padding is valid, `trailer[..trailer_minus_padding]` is the
        // last bytes of plaintext and the MAC. Otherwise, it is still large enough to
        // extract a MAC, but it will be irrelevant. Note that `trailer_minus_padding`
        // is secret.
        debug_assert!(trailer_minus_padding >= MAC_LEN);
        let data_in_trailer_len = trailer_minus_padding.wrapping_sub(MAC_LEN);
        let max_data_in_trailer_len = trailer_len - MAC_LEN;
        let data_len = (total - trailer_len).wrapping_add(data_in_trailer_len);

        // To allow for CBC mode which changes cipher length, `ad` doesn't
        // include the length for legacy ciphers.
        let ad_extra = (data_len as u16).to_be_bytes();

        // Compute the MAC and extract the one in the record. `None` depends on public
        // lengths only.
        let mac = digest_record_sha1(
            &ad_extra,
            ad,
            body,
            &trailer[..max_data_in_trailer_len],
            data_in_trailer_len,
            &self.mac_key,
        )?;
        let record_mac = copy_mac(trailer, trailer_minus_padding);

        // Perform the MAC check and the padding check in constant-time. It should be
        // safe to simply perform the padding check first, but it would not be under a
        // different choice of MAC location on padding failure. See
        // remove_padding. The value barrier seems to be necessary to
        // prevent a branch in Clang.
        let mut good = value_barrier_w(constant_time_eq_int(crypto_memcmp(&record_mac, &mac), 0));
        good &= padding_ok;
        if constant_time_declassify_w(good) == 0 {
            return None;
        }

        // End of timing-sensitive code.
        Some(data_len)
    }
}
