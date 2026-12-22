// Copyright 2001-2016 The OpenSSL Project Authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/cipher/e_aes.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::fipsmodule::aes::Gcm128Key;

const GCM_NONCE_LENGTH: usize = 12;

fn init_aes_gcm(key: &[u8]) -> Result<Primitive, Error> {
    let key = Gcm128Key::new(key).ok_or(Error::UnsupportedKeySize)?;
    Ok(Primitive { key })
}

fn init_aes_gcm_context(key: &[u8]) -> Result<Box<dyn Context>, Error> {
    Ok(Box::new(init_aes_gcm(key)?))
}

static AES_128_GCM: Algorithm =
    Algorithm { key_len: 16, nonce_len: GCM_NONCE_LENGTH, init: Init::Init(init_aes_gcm_context) };
static AES_256_GCM: Algorithm =
    Algorithm { key_len: 32, nonce_len: GCM_NONCE_LENGTH, init: Init::Init(init_aes_gcm_context) };

pub fn aes_128_gcm() -> &'static Algorithm {
    &AES_128_GCM
}

pub fn aes_256_gcm() -> &'static Algorithm {
    &AES_256_GCM
}

fn load_counter(nonce: &[u8; GCM_NONCE_LENGTH]) -> u64 {
    let mut counter = [0u8; 8];
    counter.copy_from_slice(&nonce[GCM_NONCE_LENGTH - 8..]);
    u64::from_be_bytes(counter)
}

struct AesGcmTls12 {
    primitive: Primitive,
    min_next_nonce: u64,
}

fn init_aes_gcm_tls12(key: &[u8]) -> Result<Box<dyn Context>, Error> {
    Ok(Box::new(AesGcmTls12 { primitive: init_aes_gcm(key)?, min_next_nonce: 0 }))
}

impl Context for AesGcmTls12 {
    fn nonce_size(&self) -> usize {
        self.primitive.nonce_size()
    }

    fn overhead(&self) -> usize {
        self.primitive.overhead()
    }

    fn open_in_place(&mut self, in_out: &mut [u8], nonce: &[u8], ad: &[u8]) -> Result<usize, Error> {
        self.primitive.open_in_place(in_out, nonce, ad)
    }

    fn seal_into_impl(
        &mut self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        in_: Option<&[u8]>,
        ad: &[u8],
    ) -> Result<usize, Error> {
        let Ok(nonce) = <&[u8; GCM_NONCE_LENGTH]>::try_from(nonce) else {
            return Err(Error::InvalidNonceSize);
        };
        // The given nonces must be strictly monotonically increasing.
        let counter = load_counter(nonce);
        if counter == u64::MAX || counter < self.min_next_nonce {
            return Err(Error::InvalidNonce);
        }
        self.min_next_nonce = counter + 1;
        self.primitive.seal_into_impl(out, nonce, in_len, in_, ad)
    }
}

static AES_128_GCM_TLS12: Algorithm =
    Algorithm { key_len: 16, nonce_len: GCM_NONCE_LENGTH, init: Init::Init(init_aes_gcm_tls12) };
static AES_256_GCM_TLS12: Algorithm =
    Algorithm { key_len: 32, nonce_len: GCM_NONCE_LENGTH, init: Init::Init(init_aes_gcm_tls12) };

struct AesGcmTls13 {
    primitive: Primitive,
    min_next_nonce: u64,
    mask: u64,
}

fn init_aes_gcm_tls13(key: &[u8]) -> Result<Box<dyn Context>, Error> {
    Ok(Box::new(AesGcmTls13 { primitive: init_aes_gcm(key)?, min_next_nonce: 0, mask: 0 }))
}

impl Context for AesGcmTls13 {
    fn nonce_size(&self) -> usize {
        self.primitive.nonce_size()
    }

    fn overhead(&self) -> usize {
        self.primitive.overhead()
    }

    fn open_in_place(&mut self, in_out: &mut [u8], nonce: &[u8], ad: &[u8]) -> Result<usize, Error> {
        self.primitive.open_in_place(in_out, nonce, ad)
    }

    fn seal_into_impl(
        &mut self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        in_: Option<&[u8]>,
        ad: &[u8],
    ) -> Result<usize, Error> {
        let Ok(nonce) = <&[u8; GCM_NONCE_LENGTH]>::try_from(nonce) else {
            return Err(Error::InvalidNonceSize);
        };
        // The given nonces must be strictly monotonically increasing. See
        // https://tools.ietf.org/html/rfc8446#section-5.3 for details of the TLS 1.3
        // nonce construction.
        let mut counter = load_counter(nonce);
        if self.min_next_nonce == 0 {
            // TLS 1.3 starts at sequence number zero, so this is the mask.
            self.mask = counter;
            self.min_next_nonce = 1;
        } else {
            counter ^= self.mask;
            if counter == u64::MAX || counter < self.min_next_nonce {
                return Err(Error::InvalidNonce);
            }
            self.min_next_nonce = counter + 1;
        }
        self.primitive.seal_into_impl(out, nonce, in_len, in_, ad)
    }
}

static AES_128_GCM_TLS13: Algorithm =
    Algorithm { key_len: 16, nonce_len: GCM_NONCE_LENGTH, init: Init::Init(init_aes_gcm_tls13) };
static AES_256_GCM_TLS13: Algorithm =
    Algorithm { key_len: 32, nonce_len: GCM_NONCE_LENGTH, init: Init::Init(init_aes_gcm_tls13) };

pub fn aes_128_gcm_tls12() -> &'static Algorithm {
    &AES_128_GCM_TLS12
}

pub fn aes_256_gcm_tls12() -> &'static Algorithm {
    &AES_256_GCM_TLS12
}

pub fn aes_128_gcm_tls13() -> &'static Algorithm {
    &AES_128_GCM_TLS13
}

pub fn aes_256_gcm_tls13() -> &'static Algorithm {
    &AES_256_GCM_TLS13
}
