// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/ssl_aead_ctx.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::ops::Range;

use super::*;
use crate::internal::boringssl::crypto::aead;
use crate::internal::boringssl::crypto::internal::rand_bytes;

/// SSLAEADContext. The default value is the null cipher.
#[derive(Default)]
pub(super) struct AeadContext {
    pub(super) suite: Option<&'static CipherSuite>,
    pub(super) aead: Option<Box<dyn aead::Context>>,
    pub(super) fixed_nonce: Vec<u8>,
    pub(super) variable_nonce_len: usize,
    pub(super) variable_nonce_included_in_record: bool,
    pub(super) random_variable_nonce: bool,
    pub(super) xor_fixed_nonce: bool,
    pub(super) omit_length_in_ad: bool,
    pub(super) ad_is_header: bool,
}

pub(super) fn create_aead(
    direction: aead::Direction,
    version: u16,
    suite: &'static CipherSuite,
    enc_key: &[u8],
    mac_key: &[u8],
    fixed_iv: &[u8],
) -> Result<AeadContext, Error> {
    let (algorithm, expected_mac_key_len, expected_fixed_iv_len) = suite.get_evp_aead(version);
    let Some(algorithm) = algorithm else {
        return Err(ERR_R_INTERNAL_ERROR.into());
    };
    if expected_fixed_iv_len != fixed_iv.len() || expected_mac_key_len != mac_key.len() {
        return Err(ERR_R_INTERNAL_ERROR.into());
    }

    let mut aead_ctx = AeadContext { suite: Some(suite), ..Default::default() };
    aead_ctx.variable_nonce_len = algorithm.nonce_length();
    let mut enc_key = enc_key;
    let merged_key;
    if mac_key.is_empty() {
        aead_ctx.fixed_nonce = fixed_iv.to_vec();
        if version >= TLS13 || suite.enc & CHACHA20_POLY1305 != 0 {
            aead_ctx.xor_fixed_nonce = true;
            aead_ctx.variable_nonce_len = 8;
        } else {
            aead_ctx.variable_nonce_len -= fixed_iv.len();
            aead_ctx.variable_nonce_included_in_record = true;
        }
        if version >= TLS13 {
            aead_ctx.ad_is_header = true;
        }
    } else {
        if enc_key.len() + mac_key.len() + fixed_iv.len() > aead::MAX_KEY_LENGTH {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        merged_key = SecretBytes::from([mac_key, enc_key, fixed_iv].concat());
        enc_key = &merged_key;
        aead_ctx.variable_nonce_included_in_record = true;
        aead_ctx.random_variable_nonce = true;
        aead_ctx.omit_length_in_ad = true;
    }

    aead_ctx.aead = Some(algorithm.init_with_direction(enc_key, direction)?);
    Ok(aead_ctx)
}

pub(super) fn create_placeholder_for_quic(suite: &'static CipherSuite) -> AeadContext {
    AeadContext { suite: Some(suite), ..Default::default() }
}

impl AeadContext {
    pub(super) fn is_null(&self) -> bool {
        self.suite.is_none()
    }

    /// The cipher suite of a context which is not the null cipher.
    pub(super) fn suite(&self) -> &'static CipherSuite {
        self.suite.expect("TLS: null cipher")
    }

    /// The AEAD of a context which is neither the null cipher nor a QUIC placeholder.
    fn aead(&self) -> &dyn aead::Context {
        self.aead.as_deref().expect("TLS: missing AEAD")
    }

    pub(super) fn explicit_nonce_len(&self) -> usize {
        if self.variable_nonce_included_in_record {
            return self.variable_nonce_len;
        }
        0
    }

    pub(super) fn suffix_len(&self, n: usize, extra: usize) -> Option<usize> {
        if self.is_null() {
            return Some(extra);
        }
        aead::tag_length(self.aead(), n, extra)
    }

    pub(super) fn ciphertext_len(&self, in_len: usize, extra_in_len: usize) -> Result<usize, Error> {
        let Some(mut length) = self.suffix_len(in_len, extra_in_len) else {
            return Err(ERR_R_OVERFLOW.into());
        };
        length = length.wrapping_add(self.explicit_nonce_len());
        length = length.wrapping_add(in_len);
        if length < in_len || length >= 0xffff {
            return Err(ERR_R_OVERFLOW.into());
        }
        Ok(length)
    }

    pub(super) fn max_overhead(&self) -> usize {
        if self.is_null() {
            return 0;
        }
        self.explicit_nonce_len() + self.aead().overhead()
    }

    pub(super) fn get_additional_data<'a>(
        &self,
        storage: &'a mut [u8; 13],
        typ: u8,
        version: u16,
        seq: u64,
        n: usize,
        header: &'a [u8],
    ) -> &'a [u8] {
        if self.ad_is_header {
            return header;
        }
        storage[..8].copy_from_slice(&seq.to_be_bytes());
        let mut length = 8;
        storage[length] = typ;
        length += 1;
        storage[length..length + 2].copy_from_slice(&version.to_be_bytes());
        length += 2;
        if !self.omit_length_in_ad {
            storage[length..length + 2].copy_from_slice(&(n as u16).to_be_bytes());
            length += 2;
        }
        &storage[..length]
    }

    /// Decrypts `in_` in place and returns the range of it that holds the plaintext.
    pub(super) fn open(
        &mut self,
        typ: u8,
        version: u16,
        seq: u64,
        header: &[u8],
        in_: &mut [u8],
    ) -> Result<Range<usize>, Error> {
        if self.is_null() {
            return Ok(0..in_.len());
        }
        let mut n = 0;
        if !self.omit_length_in_ad {
            let overhead = self.max_overhead();
            if in_.len() < overhead {
                return Err(fail(SSL_AD_BAD_RECORD_MAC, SSL_R_BAD_PACKET_LENGTH));
            }
            n = in_.len() - overhead;
        }
        let mut ad_storage = [0; 13];
        let ad = self.get_additional_data(&mut ad_storage, typ, version, seq, n, header);
        let mut nonce = [0; aead::MAX_NONCE_LENGTH];
        let mut nonce_len;
        if self.xor_fixed_nonce {
            nonce_len = self.fixed_nonce.len() - self.variable_nonce_len;
        } else {
            nonce_len = self.fixed_nonce.len();
            nonce[..nonce_len].copy_from_slice(&self.fixed_nonce);
        }
        let mut start = 0;
        if self.variable_nonce_included_in_record {
            if in_.len() < self.variable_nonce_len {
                return Err(fail(SSL_AD_BAD_RECORD_MAC, SSL_R_BAD_PACKET_LENGTH));
            }
            nonce[nonce_len..nonce_len + self.variable_nonce_len]
                .copy_from_slice(&in_[..self.variable_nonce_len]);
            start = self.variable_nonce_len;
        } else {
            nonce[nonce_len..nonce_len + 8].copy_from_slice(&seq.to_be_bytes());
        }
        nonce_len += self.variable_nonce_len;
        if self.xor_fixed_nonce {
            for (i, b) in self.fixed_nonce.iter().enumerate() {
                nonce[i] ^= b;
            }
        }
        let aead = self.aead.as_deref_mut().expect("TLS: missing AEAD");
        let out = aead::open_in_place(aead, &nonce[..nonce_len], &mut in_[start..], ad)?;
        Ok(start..start + out.len())
    }

    /// seal_scatter writes the prefix, body and tag to consecutive slices of out.
    /// TLS 1.3's inner content type is passed separately as extra.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn seal_scatter(
        &mut self,
        out: &mut [u8],
        typ: u8,
        version: u16,
        seq: u64,
        header: &[u8],
        in_: &[u8],
        extra: &[u8],
    ) -> Result<(), Error> {
        let mut out = out;
        let prefix_len = self.explicit_nonce_len();
        let Some(suffix_len) = self.suffix_len(in_.len(), extra.len()) else {
            return Err(SSL_R_RECORD_TOO_LARGE.into());
        };
        if out.len() != prefix_len + in_.len() + suffix_len {
            return Err(internal_error("incorrect TLS ciphertext length"));
        }
        if self.is_null() {
            out[..in_.len()].copy_from_slice(in_);
            out[in_.len()..].copy_from_slice(extra);
            return Ok(());
        }
        let mut ad_storage = [0; 13];
        let ad = self.get_additional_data(&mut ad_storage, typ, version, seq, in_.len(), header);
        let mut nonce = [0; aead::MAX_NONCE_LENGTH];
        let mut nonce_len;
        if self.xor_fixed_nonce {
            nonce_len = self.fixed_nonce.len() - self.variable_nonce_len;
        } else {
            nonce_len = self.fixed_nonce.len();
            nonce[..nonce_len].copy_from_slice(&self.fixed_nonce);
        }
        if self.random_variable_nonce {
            rand_bytes(&mut nonce[nonce_len..nonce_len + self.variable_nonce_len]);
        } else {
            nonce[nonce_len..nonce_len + 8].copy_from_slice(&seq.to_be_bytes());
        }
        nonce_len += self.variable_nonce_len;
        if self.variable_nonce_included_in_record {
            let prefix;
            (prefix, out) = out.split_at_mut(self.variable_nonce_len);
            prefix.copy_from_slice(&nonce[self.fixed_nonce.len()..nonce_len]);
        }
        if self.xor_fixed_nonce {
            for (i, b) in self.fixed_nonce.iter().enumerate() {
                nonce[i] ^= b;
            }
        }
        let aead = self.aead.as_deref_mut().expect("TLS: missing AEAD");
        let written = aead::seal_scatter(aead, out, &nonce[..nonce_len], in_, extra, ad)?;
        if written != suffix_len {
            return Err(internal_error("incorrect TLS ciphertext length"));
        }
        Ok(())
    }
}
