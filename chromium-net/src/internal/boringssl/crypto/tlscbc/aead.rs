// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/cipher/aead.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

// Go's SealInto and Open accept an input that is the output buffer itself, which two Rust slices
// cannot express. As in crypto/chacha, there are two forms: the Go signature for disjoint
// buffers, and `*_in_place`. Nothing opens a CBC record into another buffer, so Open only has the
// latter.
impl Context {
    /// CBC uses a single input vector. The caller provides contiguous
    /// output and tag storage. Clear both on failure.
    ///
    /// Returns the total length written to the start of `out`.
    pub fn seal_into(&mut self, out: &mut [u8], nonce: &[u8], in_: &[u8], ad: &[u8]) -> Result<usize, Error> {
        self.seal_into_impl(out, nonce, in_.len(), Some(in_), ad)
    }

    /// [`Self::seal_into`] with the plaintext in `out[..in_len]`.
    pub fn seal_into_in_place(
        &mut self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        ad: &[u8],
    ) -> Result<usize, Error> {
        self.seal_into_impl(out, nonce, in_len, None, ad)
    }

    fn seal_into_impl(
        &mut self,
        out: &mut [u8],
        nonce: &[u8],
        in_len: usize,
        in_: Option<&[u8]>,
        ad: &[u8],
    ) -> Result<usize, Error> {
        if out.len() < in_len {
            out.fill(0);
            return Err(Error::OutputTooSmall);
        }
        let (body, tag) = out.split_at_mut(in_len);
        match self.seal_v(body, tag, nonce, in_, ad) {
            Ok(n) => Ok(in_len + n),
            Err(err) => {
                out.fill(0);
                Err(err)
            }
        }
    }

    /// A variable-length tag uses EVP_AEAD_CTX_openv with the entire input
    /// vector. Its cleanup covers every failure, including malformed records
    /// rejected before decryption.
    ///
    /// Decrypts `in_out` onto itself and returns the plaintext length.
    pub fn open_in_place(&mut self, in_out: &mut [u8], nonce: &[u8], ad: &[u8]) -> Result<usize, Error> {
        if in_out.len() > 65535 {
            return Err(Error::BadDecrypt);
        }
        let Some(n) = self.open_v(in_out, nonce, ad) else {
            in_out.fill(0);
            return Err(Error::BadDecrypt);
        };
        Ok(n)
    }
}
