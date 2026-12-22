// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/cipher/e_chacha20poly1305.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::internal::{crypto_memcmp, openssl_cleanse};

pub struct AeadChaCha20Poly1305 {
    key: [u8; 32],
}

// OPENSSL_free clears what it frees.
impl Drop for AeadChaCha20Poly1305 {
    fn drop(&mut self) {
        openssl_cleanse(&mut self.key);
    }
}

/// Go's `errBadDecrypt`.
pub(super) const ERR_BAD_DECRYPT: &str = "ChaCha20-Poly1305: bad decrypt";

impl Poly1305State {
    fn update_length(&mut self, mut data_len: usize) {
        let mut length_bytes = [0u8; 8];
        for i in 0..length_bytes.len() {
            length_bytes[i] = data_len as u8;
            data_len >>= 8;
        }
        self.update(&length_bytes);
    }
}

fn calc_tag_pre(s: &mut Poly1305State, key: &[u8], nonce: &[u8], ad: &[u8]) -> usize {
    let mut poly1305_key = [0u8; 32];
    chacha20_in_place(&mut poly1305_key, key, nonce, 0);
    s.init(&poly1305_key);
    let ad_len = ad.len();
    s.update(ad);
    if ad_len % 16 != 0 {
        let padding = [0u8; 16];
        s.update(&padding[..16 - ad_len % 16]);
    }
    ad_len
}

fn calc_tag_post(s: &mut Poly1305State, tag: &mut [u8; 16], ciphertext_total: usize, ad_len: usize) {
    if ciphertext_total % 16 != 0 {
        let padding = [0u8; 16];
        s.update(&padding[..16 - ciphertext_total % 16]);
    }
    s.update_length(ad_len);
    s.update_length(ciphertext_total);
    s.finish(tag);
}

// Go's SealInto, SealScatter and Open accept an input that is the output buffer
// itself, which two Rust slices cannot express. They come in two forms here:
// the Go signature for disjoint buffers, and `*_in_place`.
impl AeadChaCha20Poly1305 {
    /// Go's `NewPoly1305`.
    pub fn new(key: &[u8]) -> Result<AeadChaCha20Poly1305, &'static str> {
        if key.len() != 32 {
            return Err("ChaCha20-Poly1305: invalid key size");
        }
        let mut a = AeadChaCha20Poly1305 { key: [0; 32] };
        a.key.copy_from_slice(key);
        Ok(a)
    }

    pub fn overhead(&self) -> usize {
        16
    }

    pub fn nonce_size(&self) -> usize {
        12
    }

    /// Seal appends the ciphertext and the tag to `dst`.
    pub fn seal(&self, dst: &mut Vec<u8>, nonce: &[u8], plaintext: &[u8], ad: &[u8]) {
        if nonce.len() != 12 {
            panic!("ChaCha20-Poly1305: invalid nonce size");
        }
        if plaintext.len() as u64 >= (1 << 32) * 64 - 64 {
            panic!("ChaCha20-Poly1305: invalid size");
        }
        let n = dst.len();
        dst.resize(n + plaintext.len() + 16, 0);
        if let Err(err) = self.seal_into(&mut dst[n..], nonce, plaintext, ad) {
            panic!("{err}");
        }
    }

    /// SealInto writes the ciphertext and the tag to the start of `out` and
    /// returns their total length. On error all of `out` is cleared.
    pub fn seal_into(
        &self,
        out: &mut [u8],
        nonce: &[u8],
        in_: &[u8],
        ad: &[u8],
    ) -> Result<usize, &'static str> {
        self.seal_into_impl(out, nonce, in_.len(), Some(in_), ad)
    }

    /// [`Self::seal_into`] with the plaintext in `out[..in_len]`.
    pub fn seal_into_in_place(
        &self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        ad: &[u8],
    ) -> Result<usize, &'static str> {
        self.seal_into_impl(out, nonce, in_len, None, ad)
    }

    fn seal_into_impl(
        &self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        in_: Option<&[u8]>,
        ad: &[u8],
    ) -> Result<usize, &'static str> {
        let result = (|| {
            if out.len() < in_len {
                return Err("ChaCha20-Poly1305: output too small");
            }
            let (body, tag) = out.split_at_mut(in_len);
            let mut vecs = [IoVec { out: body, in_ }];
            let n = self.seal_v(&mut vecs, tag, nonce, ad)?;
            Ok(in_len + n)
        })();
        if result.is_err() {
            out.fill(0);
        }
        result
    }

    /// SealScatter keeps the extra plaintext (the TLS 1.3 content type) in a
    /// second input vector. The caller supplies adjacent output and tag space.
    ///
    /// Returns the length of the suffix (`extra` and the tag) written after
    /// the first `in_.len()` bytes. On error all of `out` is cleared.
    pub fn seal_scatter(
        &self,
        out: &mut [u8],
        nonce: &[u8],
        in_: &[u8],
        extra: &[u8],
        ad: &[u8],
    ) -> Result<usize, &'static str> {
        self.seal_scatter_impl(out, nonce, in_.len(), Some(in_), extra, ad)
    }

    /// [`Self::seal_scatter`] with the plaintext in `out[..in_len]`.
    pub fn seal_scatter_in_place(
        &self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        extra: &[u8],
        ad: &[u8],
    ) -> Result<usize, &'static str> {
        self.seal_scatter_impl(out, nonce, in_len, None, extra, ad)
    }

    fn seal_scatter_impl(
        &self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        in_: Option<&[u8]>,
        extra: &[u8],
        ad: &[u8],
    ) -> Result<usize, &'static str> {
        let result = (|| {
            let n = in_len;
            if n > out.len() || extra.len() > out.len() - n {
                return Err("ChaCha20-Poly1305: output too small");
            }
            let (body, suffix) = out.split_at_mut(n);
            let (extra_out, tag) = suffix.split_at_mut(extra.len());
            let mut vecs = [
                IoVec { out: body, in_ },
                IoVec { out: extra_out, in_: Some(extra) },
            ];
            let tag_len = self.seal_v(&mut vecs, tag, nonce, ad)?;
            Ok(extra.len() + tag_len)
        })();
        if result.is_err() {
            out.fill(0);
        }
        result
    }
}

// Captured state of the whole and final callbacks passed to
// ForEachBlockRange by the portable seal and open implementations.
pub(super) struct BlockRange<'a> {
    ctx: &'a mut Poly1305State,
    key: &'a [u8],
    nonce: &'a [u8],
    total: usize,
    block: u32,
    open: bool,
}

impl BlockRange<'_> {
    /// `in_` is `None` when the input is `out` itself.
    pub(super) fn run(&mut self, in_: Option<&[u8]>, out: &mut [u8], final_: bool) {
        if self.open {
            self.ctx.update(in_.unwrap_or(out));
        }
        chacha20_xor(out, in_, self.key, self.nonce, self.block);
        if !self.open {
            self.ctx.update(out);
        }
        self.total += out.len();
        if !final_ {
            self.block = self.block.wrapping_add((out.len() / 64) as u32);
        }
    }
}

impl AeadChaCha20Poly1305 {
    pub(super) fn seal_v(
        &self,
        vecs: &mut [IoVec<'_>],
        out_tag: &mut [u8],
        nonce: &[u8],
        ad: &[u8],
    ) -> Result<usize, &'static str> {
        if out_tag.len() < 16 {
            return Err("ChaCha20-Poly1305: output tag too small");
        }
        if nonce.len() != 12 {
            return Err("ChaCha20-Poly1305: invalid nonce size");
        }
        if !is_valid(vecs) || total_length(vecs) as u64 >= (1 << 32) * 64 - 64 {
            return Err("ChaCha20-Poly1305: invalid size");
        }
        let mut ctx = Poly1305State::default();
        let ad_len = calc_tag_pre(&mut ctx, &self.key, nonce, ad);
        let mut b = BlockRange { ctx: &mut ctx, key: &self.key, nonce, total: 0, block: 1, open: false };
        b.for_each_block_range(vecs);
        let total = b.total;
        let mut tag = [0u8; 16];
        calc_tag_post(&mut ctx, &mut tag, total, ad_len);
        out_tag[..tag.len()].copy_from_slice(&tag);
        Ok(tag.len())
    }

    /// Open appends the plaintext to `dst`. On error `dst` is left as it was.
    pub fn open(
        &self,
        dst: &mut Vec<u8>,
        nonce: &[u8],
        ciphertext: &[u8],
        ad: &[u8],
    ) -> Result<(), &'static str> {
        if nonce.len() != 12 {
            panic!("ChaCha20-Poly1305: invalid nonce size");
        }
        if ciphertext.len() < 16 {
            return Err(ERR_BAD_DECRYPT);
        }
        let n = dst.len();
        dst.resize(n + ciphertext.len() - 16, 0);
        if let Err(err) = self.open_into(&mut dst[n..], nonce, ciphertext, ad) {
            dst.truncate(n);
            return Err(err);
        }
        Ok(())
    }

    /// Go's `Open(out[:0], nonce, ciphertext, ad)` for an `out` that is
    /// disjoint from `ciphertext`: writes the plaintext to the start of `out`
    /// and returns its length. Go allocates when `out` is too short; here that
    /// is an error, as in EVP_AEAD_CTX_open.
    pub fn open_into(
        &self,
        out: &mut [u8],
        nonce: &[u8],
        ciphertext: &[u8],
        ad: &[u8],
    ) -> Result<usize, &'static str> {
        if nonce.len() != 12 {
            panic!("ChaCha20-Poly1305: invalid nonce size");
        }
        if ciphertext.len() < 16 {
            return Err(ERR_BAD_DECRYPT);
        }
        let (in_, in_tag) = ciphertext.split_at(ciphertext.len() - 16);
        if out.len() < in_.len() {
            return Err("ChaCha20-Poly1305: output too small");
        }
        self.open_impl(&mut out[..in_.len()], Some(in_), nonce, in_tag, ad)
    }

    /// Go's `Open(in[:0], nonce, in, ad)`: decrypts `in_out`, which holds the
    /// ciphertext and the tag, onto itself and returns the plaintext length.
    pub fn open_in_place(&self, in_out: &mut [u8], nonce: &[u8], ad: &[u8]) -> Result<usize, &'static str> {
        if nonce.len() != 12 {
            panic!("ChaCha20-Poly1305: invalid nonce size");
        }
        if in_out.len() < 16 {
            return Err(ERR_BAD_DECRYPT);
        }
        let (in_, in_tag) = in_out.split_at_mut(in_out.len() - 16);
        self.open_impl(in_, None, nonce, in_tag, ad)
    }

    /// The part of Go's Open after the length checks. `out` has the length of
    /// the plaintext; `in_` is `None` when the input is `out` itself.
    fn open_impl(
        &self,
        out: &mut [u8],
        in_: Option<&[u8]>,
        nonce: &[u8],
        in_tag: &[u8],
        ad: &[u8],
    ) -> Result<usize, &'static str> {
        if out.len() as u64 >= (1 << 32) * 64 - 64 {
            return Err(ERR_BAD_DECRYPT);
        }
        let mut vecs = [IoVec { out: &mut *out, in_ }];
        if !self.open_v_detached(&mut vecs, nonce, in_tag, ad) {
            out.fill(0);
            return Err(ERR_BAD_DECRYPT);
        }
        Ok(out.len())
    }

    pub(super) fn open_v_detached(
        &self,
        vecs: &mut [IoVec<'_>],
        nonce: &[u8],
        in_tag: &[u8],
        ad: &[u8],
    ) -> bool {
        if nonce.len() != 12 || in_tag.len() != 16 {
            return false;
        }
        if !is_valid(vecs) || total_length(vecs) as u64 >= (1 << 32) * 64 - 64 {
            return false;
        }
        let mut ctx = Poly1305State::default();
        let ad_len = calc_tag_pre(&mut ctx, &self.key, nonce, ad);
        let mut b = BlockRange { ctx: &mut ctx, key: &self.key, nonce, total: 0, block: 1, open: true };
        b.for_each_block_range(vecs);
        let total = b.total;
        let mut tag = [0u8; 16];
        calc_tag_post(&mut ctx, &mut tag, total, ad_len);
        crypto_memcmp(&tag, in_tag) == 0
    }
}
