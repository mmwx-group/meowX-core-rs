// Copyright 2014 The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of the TLS methods in crypto/cipher/e_tls.cc and
// crypto/cipher/e_chacha20poly1305.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::chacha::AeadChaCha20Poly1305;
use crate::internal::boringssl::crypto::fipsmodule::aes::AES_BLOCK_SIZE;
use crate::internal::boringssl::crypto::fipsmodule::sha::SHA_DIGEST_LENGTH;
use crate::internal::boringssl::crypto::tlscbc;

// Go's tlscbc.Context and chacha.AEADChaCha20Poly1305 satisfy the Context interface as they are.
// These wrappers carry the trait implementation, so that its methods cannot shadow the inherent
// methods of the same name.

struct AesCbcHmacSha1(tlscbc::Context);

impl Context for AesCbcHmacSha1 {
    fn nonce_size(&self) -> usize {
        self.0.nonce_size()
    }

    fn overhead(&self) -> usize {
        self.0.overhead()
    }

    fn open_in_place(&mut self, in_out: &mut [u8], nonce: &[u8], ad: &[u8]) -> Result<usize, Error> {
        self.0.open_in_place(in_out, nonce, ad).map_err(Error::TlsCbc)
    }

    fn seal_into_impl(
        &mut self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        in_: Option<&[u8]>,
        ad: &[u8],
    ) -> Result<usize, Error> {
        match in_ {
            Some(in_) => self.0.seal_into(out, nonce, in_, ad),
            None => self.0.seal_into_in_place(out, nonce, in_len, ad),
        }
        .map_err(Error::TlsCbc)
    }

    fn tag_len(&self, n: usize) -> Option<usize> {
        Some(self.0.tag_len(n))
    }
}

fn init_aes_cbc_hmac_sha1(key: &[u8], direction: Direction) -> Result<Box<dyn Context>, Error> {
    let ctx = tlscbc::Context::new(key, direction == Direction::Seal).map_err(Error::TlsCbc)?;
    Ok(Box::new(AesCbcHmacSha1(ctx)))
}

static AES_128_CBC_SHA1_TLS: Algorithm = Algorithm {
    key_len: SHA_DIGEST_LENGTH + 16,
    nonce_len: AES_BLOCK_SIZE,
    init: Init::InitWithDirection(init_aes_cbc_hmac_sha1),
};
static AES_256_CBC_SHA1_TLS: Algorithm = Algorithm {
    key_len: SHA_DIGEST_LENGTH + 32,
    nonce_len: AES_BLOCK_SIZE,
    init: Init::InitWithDirection(init_aes_cbc_hmac_sha1),
};

pub fn aes_128_cbc_sha1_tls() -> &'static Algorithm {
    &AES_128_CBC_SHA1_TLS
}

pub fn aes_256_cbc_sha1_tls() -> &'static Algorithm {
    &AES_256_CBC_SHA1_TLS
}

struct ChaCha20Poly1305(AeadChaCha20Poly1305);

impl Context for ChaCha20Poly1305 {
    fn nonce_size(&self) -> usize {
        self.0.nonce_size()
    }

    fn overhead(&self) -> usize {
        self.0.overhead()
    }

    fn open_in_place(&mut self, in_out: &mut [u8], nonce: &[u8], ad: &[u8]) -> Result<usize, Error> {
        // The primitive panics, like Go's.
        if nonce.len() != self.nonce_size() {
            return Err(Error::InvalidNonceSize);
        }
        self.0.open_in_place(in_out, nonce, ad).map_err(Error::ChaCha20Poly1305)
    }

    fn seal_into_impl(
        &mut self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        in_: Option<&[u8]>,
        ad: &[u8],
    ) -> Result<usize, Error> {
        match in_ {
            Some(in_) => self.0.seal_into(out, nonce, in_, ad),
            None => self.0.seal_into_in_place(out, nonce, in_len, ad),
        }
        .map_err(Error::ChaCha20Poly1305)
    }

    fn seal_scatter(
        &mut self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        in_: Option<&[u8]>,
        extra: &[u8],
        ad: &[u8],
    ) -> Option<Result<usize, Error>> {
        let result = match in_ {
            Some(in_) => self.0.seal_scatter(out, nonce, in_, extra, ad),
            None => self.0.seal_scatter_in_place(out, nonce, in_len, extra, ad),
        };
        Some(result.map_err(Error::ChaCha20Poly1305))
    }
}

fn init_chacha20_poly1305(key: &[u8]) -> Result<Box<dyn Context>, Error> {
    let c = AeadChaCha20Poly1305::new(key).map_err(Error::ChaCha20Poly1305)?;
    Ok(Box::new(ChaCha20Poly1305(c)))
}

static CHACHA20_POLY1305: Algorithm =
    Algorithm { key_len: 32, nonce_len: 12, init: Init::Init(init_chacha20_poly1305) };

pub fn chacha20_poly1305() -> &'static Algorithm {
    &CHACHA20_POLY1305
}
