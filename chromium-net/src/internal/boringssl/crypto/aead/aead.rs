// Copyright 2014 The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/cipher/aead.cc.inc and
// include/openssl/aead.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::fmt;

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};

use crate::internal::boringssl::crypto::tlscbc;

pub const MAX_KEY_LENGTH: usize = 80;
pub const MAX_NONCE_LENGTH: usize = 24;

/// The errors Go creates with `errors.New` in this package, and those of the primitives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnsupportedKeySize,
    OutputTooSmall,
    InvalidNonceSize,
    /// The nonce does not increase, as TLS 1.2 and 1.3 require of AES-GCM.
    InvalidNonce,
    /// The input is longer than the AEAD allows. (Go panics for AES-GCM.)
    TooLarge,
    BadDecrypt,
    TlsCbc(tlscbc::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::UnsupportedKeySize => "AEAD: unsupported key size",
            Error::OutputTooSmall => "AEAD: output too small",
            Error::InvalidNonceSize => "AEAD: invalid nonce size",
            Error::InvalidNonce => "AEAD: invalid nonce",
            Error::TooLarge => "AEAD: input too large",
            Error::BadDecrypt => "AEAD: bad decrypt",
            Error::TlsCbc(err) => return err.fmt(f),
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Open,
    Seal,
}

/// Go has two function fields, of which one is nil.
pub(super) enum Init {
    Init(fn(key: &[u8]) -> Result<Box<dyn Context>, Error>),
    InitWithDirection(fn(key: &[u8], direction: Direction) -> Result<Box<dyn Context>, Error>),
}

/// Algorithm describes the EVP_AEAD methods used by TLS. The only tag
/// length requested by SSLAEADContext::Create is EVP_AEAD_DEFAULT_TAG_LENGTH.
pub struct Algorithm {
    pub(super) key_len: usize,
    pub(super) nonce_len: usize,
    pub(super) init: Init,
}

impl Algorithm {
    pub fn key_length(&self) -> usize {
        self.key_len
    }

    pub fn nonce_length(&self) -> usize {
        self.nonce_len
    }
}

/// Context owns one TLS traffic key. The record layer serializes seals on
/// that key. A key update installs a fresh context, including nonce state.
///
/// Go's `SealInto(out, nonce, in, ad)` and `Open(dst, nonce, in, ad)` accept an input that is the
/// output buffer itself, which two Rust slices cannot express. As in crypto/chacha, sealing has the
/// Go signature for disjoint buffers and a `*_in_place` form. Everything that opens through this
/// interface does so in place (`Open(in[:0], nonce, in, ad)`), so that is the only form.
pub trait Context {
    fn nonce_size(&self) -> usize;

    fn overhead(&self) -> usize;

    /// open_in_place decrypts `in_out`, which holds the ciphertext and the tag, onto itself and
    /// returns the plaintext length. Use the function [`open_in_place`], which also checks the
    /// lengths and clears `in_out` on every error.
    fn open_in_place(&mut self, in_out: &mut [u8], nonce: &[u8], ad: &[u8]) -> Result<usize, Error>;

    /// The implementation of `seal_into` and `seal_into_in_place`. `in_` is `None` when the input
    /// is `out[..in_len]`, and has the length `in_len` otherwise.
    fn seal_into_impl(
        &mut self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        in_: Option<&[u8]>,
        ad: &[u8],
    ) -> Result<usize, Error>;

    /// seal_into writes the ciphertext of `in_` and the tag to the start of `out` and returns their
    /// total length. On error all of `out` is cleared, as in EVP_AEAD_CTX_seal.
    fn seal_into(&mut self, out: &mut [u8], nonce: &[u8], in_: &[u8], ad: &[u8]) -> Result<usize, Error> {
        let result = self.seal_into_impl(out, nonce, in_.len(), Some(in_), ad);
        if result.is_err() {
            out.fill(0);
        }
        result
    }

    /// [`Self::seal_into`] with the plaintext in `out[..in_len]`.
    fn seal_into_in_place(
        &mut self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        ad: &[u8],
    ) -> Result<usize, Error> {
        let result = self.seal_into_impl(out, nonce, in_len, None, ad);
        if result.is_err() {
            out.fill(0);
        }
        result
    }

    /// Go's type assertion `ctx.(interface{ TagLen(int) int })`: the tag length for `n` bytes of
    /// input if it varies, or `None` if it is always `overhead()`.
    fn tag_len(&self, _n: usize) -> Option<usize> {
        None
    }
}

impl Algorithm {
    pub fn init_with_direction(&self, key: &[u8], direction: Direction) -> Result<Box<dyn Context>, Error> {
        if key.len() != self.key_len {
            return Err(Error::UnsupportedKeySize);
        }
        match self.init {
            Init::Init(init) => init(key),
            Init::InitWithDirection(init_with_direction) => init_with_direction(key, direction),
        }
    }
}

/// TLS uses adjacent output vectors. A TLS 1.3 content type in extra
/// occupies the start of the suffix, followed by the authentication tag.
///
/// Returns the length of the suffix written after the first `in_.len()` bytes of `out`. On error
/// all of `out` is cleared.
pub fn seal_scatter(
    ctx: &mut dyn Context,
    out: &mut [u8],
    nonce: &[u8],
    in_: &[u8],
    extra: &[u8],
    ad: &[u8],
) -> Result<usize, Error> {
    let result = seal_scatter_impl(ctx, out, nonce, in_.len(), Some(in_), extra, ad);
    if result.is_err() {
        out.fill(0);
    }
    result
}

/// [`seal_scatter`] with the plaintext in `out[..in_len]`.
pub fn seal_scatter_in_place(
    ctx: &mut dyn Context,
    out: &mut [u8],
    nonce: &[u8],
    in_len: usize,
    extra: &[u8],
    ad: &[u8],
) -> Result<usize, Error> {
    let result = seal_scatter_impl(ctx, out, nonce, in_len, None, extra, ad);
    if result.is_err() {
        out.fill(0);
    }
    result
}

fn seal_scatter_impl(
    ctx: &mut dyn Context,
    out: &mut [u8],
    nonce: &[u8],
    in_len: usize,
    in_: Option<&[u8]>,
    extra: &[u8],
    ad: &[u8],
) -> Result<usize, Error> {
    let n = in_len;
    if n > out.len() || extra.len() > out.len() - n {
        return Err(Error::OutputTooSmall);
    }
    if !extra.is_empty() {
        // The primitives take one contiguous input, which is encrypted in place.
        if let Some(in_) = in_ {
            out[..n].copy_from_slice(in_);
        }
        out[n..n + extra.len()].copy_from_slice(extra);
        let written = ctx.seal_into_impl(out, nonce, n + extra.len(), None, ad)?;
        return Ok(written - n);
    }
    let written = ctx.seal_into_impl(out, nonce, in_len, in_, ad)?;
    Ok(written - n)
}

/// SSLAEADContext::Open supplies one in-place vector with max_out_len
/// equal to in_len. On error cleanup includes the tag bytes.
pub fn open_in_place<'a>(
    ctx: &mut dyn Context,
    nonce: &[u8],
    in_: &'a mut [u8],
    ad: &[u8],
) -> Result<&'a mut [u8], Error> {
    let dynamic = ctx.tag_len(0).is_some();
    let result = if !dynamic && in_.len() < ctx.overhead() {
        Err(Error::BadDecrypt)
    } else if nonce.len() != ctx.nonce_size() {
        Err(Error::InvalidNonceSize)
    } else {
        ctx.open_in_place(in_, nonce, ad)
    };
    match result {
        Ok(n) => Ok(&mut in_[..n]),
        Err(err) => {
            in_.fill(0);
            Err(err)
        }
    }
}

/// Primitive is AES-GCM or ChaCha20-Poly1305 from ring, the one primitive of this port that is not
/// a translation: the user chose it for its assembly. The translated ones in fipsmodule/aes and
/// crypto/chacha are what the tests compare it with.
pub(super) struct Primitive {
    key: LessSafeKey,
}

const NONCE_LEN: usize = ring::aead::NONCE_LEN;
/// All three algorithms have a tag of this length.
const TAG_LEN: usize = ring::aead::MAX_TAG_LEN;

impl Primitive {
    pub(super) fn new(algorithm: &'static ring::aead::Algorithm, key: &[u8]) -> Result<Primitive, Error> {
        let key = UnboundKey::new(algorithm, key).map_err(|_| Error::UnsupportedKeySize)?;
        Ok(Primitive { key: LessSafeKey::new(key) })
    }
}

impl Context for Primitive {
    fn nonce_size(&self) -> usize {
        NONCE_LEN
    }

    fn overhead(&self) -> usize {
        TAG_LEN
    }

    fn open_in_place(&mut self, in_out: &mut [u8], nonce: &[u8], ad: &[u8]) -> Result<usize, Error> {
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::InvalidNonceSize)?;
        let plaintext = self.key.open_in_place(nonce, Aad::from(ad), in_out).map_err(|_| Error::BadDecrypt)?;
        Ok(plaintext.len())
    }

    fn seal_into_impl(
        &mut self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        in_: Option<&[u8]>,
        ad: &[u8],
    ) -> Result<usize, Error> {
        if in_len > out.len() || TAG_LEN > out.len() - in_len {
            return Err(Error::OutputTooSmall);
        }
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| Error::InvalidNonceSize)?;
        let sealed_len = in_len + TAG_LEN;
        let (body, tag) = out[..sealed_len].split_at_mut(in_len);
        if let Some(in_) = in_ {
            body.copy_from_slice(in_);
        }
        let sealed = self.key.seal_in_place_separate_tag(nonce, Aad::from(ad), body);
        tag.copy_from_slice(sealed.map_err(|_| Error::TooLarge)?.as_ref());
        Ok(sealed_len)
    }
}

/// CBC has a variable-length tag. The extra input occupies the start of
/// the output tag buffer even when the authentication tag has fixed size.
pub fn tag_length(ctx: &dyn Context, in_len: usize, extra_in_len: usize) -> Option<usize> {
    let n = if let Some(n) = ctx.tag_len(in_len.wrapping_add(extra_in_len)) {
        if in_len.wrapping_add(extra_in_len) < in_len {
            return None;
        }
        n
    } else {
        ctx.overhead()
    };
    if extra_in_len.wrapping_add(n) < extra_in_len {
        return None;
    }
    Some(extra_in_len + n)
}
