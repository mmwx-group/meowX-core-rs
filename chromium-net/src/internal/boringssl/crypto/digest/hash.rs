// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/digest/digests.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package digest selects SHA primitives for certificate and TLS verification.
//
// The Go file takes `hash.Hash` and the SHA constructors from its standard library. The `Hash`
// trait and the types implementing it below are their counterparts, on top of `fipsmodule::sha`.

use std::any::Any;

use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha::*;

pub const MAX_MD_SIZE: usize = 64; // EVP_MAX_MD_SIZE from include/openssl/digest.h.

/// EVP_MAX_MD_BLOCK_SIZE from include/openssl/digest.h. (Go's crypto/hmac does not need it.)
pub const MAX_MD_BLOCK_SIZE: usize = 128;

/// Hash is the counterpart of Go's `hash.Hash`, the common interface implemented by all hash
/// functions, HMAC included. `Any` identifies the concrete hash function behind a `dyn Hash`.
pub trait Hash: Any {
    /// write adds more data to the running hash. It cannot fail.
    fn write(&mut self, data: &[u8]);

    /// sum_into writes the current hash to the first `size()` bytes of `out`, which must be at
    /// least that long, and leaves the rest alone. It does not change the underlying hash state.
    /// This is Go's `Sum(out[:0])`.
    fn sum_into(&self, out: &mut [u8]);

    /// sum appends the current hash to `b` and returns the resulting buffer. It does not change
    /// the underlying hash state. Go's `Sum(nil)` is `sum(Vec::new())`.
    fn sum(&self, mut b: Vec<u8>) -> Vec<u8> {
        let n = b.len();
        b.resize(n + self.size(), 0);
        self.sum_into(&mut b[n..]);
        b
    }

    /// reset resets the hash to its initial state.
    fn reset(&mut self);

    /// size returns the number of bytes `sum` will append.
    fn size(&self) -> usize;

    /// block_size returns the hash's underlying block size.
    fn block_size(&self) -> usize;

    /// clone_box returns an independent copy of the hash state. Go code gets this from
    /// `encoding.BinaryMarshaler` and `encoding.BinaryUnmarshaler`.
    fn clone_box(&self) -> Box<dyn Hash>;
}

impl Clone for Box<dyn Hash> {
    fn clone(&self) -> Self {
        (**self).clone_box()
    }
}

/// HashFunc is Go's `func() hash.Hash`: a constructor such as `new_sha256`.
pub type HashFunc = fn() -> Box<dyn Hash>;

macro_rules! sha_hash {
    ($name:ident, $new:ident, $ctx:ident, $init:ident, $update:ident, $finish:ident,
     $size:ident, $block_size:ident) => {
        #[derive(Clone)]
        struct $name($ctx);

        #[doc = concat!("Returns a new hash computing the checksum of `", stringify!($init), "`.")]
        pub fn $new() -> Box<dyn Hash> {
            let mut ctx = $ctx::default();
            $init(&mut ctx);
            Box::new($name(ctx))
        }

        impl Hash for $name {
            fn write(&mut self, data: &[u8]) {
                $update(&mut self.0, data);
            }

            fn sum_into(&self, out: &mut [u8]) {
                // Make a copy of the context so that the caller can keep writing and summing.
                let mut copy = self.clone();
                let out: &mut [u8; $size] = (&mut out[..$size]).try_into().unwrap();
                $finish(out, &mut copy.0);
            }

            fn reset(&mut self) {
                // `EVP_DigestFinal_ex` cleanses the state; `Context::final_ex` gets there by
                // calling this.
                self.0.cleanse();
                $init(&mut self.0);
            }

            fn size(&self) -> usize {
                $size
            }

            fn block_size(&self) -> usize {
                $block_size
            }

            fn clone_box(&self) -> Box<dyn Hash> {
                Box::new(self.clone())
            }
        }

        // The C code cleanses digest states in `OPENSSL_free`, `HMAC_CTX_cleanup` and
        // `EVP_DigestFinal_ex`.
        impl Drop for $name {
            fn drop(&mut self) {
                self.0.cleanse();
            }
        }
    };
}

sha_hash!(Sha1, new_sha1, ShaCtx, sha1_init, sha1_update, sha1_final, SHA_DIGEST_LENGTH, SHA_CBLOCK);
sha_hash!(
    Sha224,
    new_sha224,
    Sha256Ctx,
    sha224_init,
    sha224_update,
    sha224_final,
    SHA224_DIGEST_LENGTH,
    SHA224_CBLOCK
);
sha_hash!(
    Sha256,
    new_sha256,
    Sha256Ctx,
    sha256_init,
    sha256_update,
    sha256_final,
    SHA256_DIGEST_LENGTH,
    SHA256_CBLOCK
);
sha_hash!(
    Sha384,
    new_sha384,
    Sha512Ctx,
    sha384_init,
    sha384_update,
    sha384_final,
    SHA384_DIGEST_LENGTH,
    SHA384_CBLOCK
);
sha_hash!(
    Sha512,
    new_sha512,
    Sha512Ctx,
    sha512_init,
    sha512_update,
    sha512_final,
    SHA512_DIGEST_LENGTH,
    SHA512_CBLOCK
);
sha_hash!(
    Sha512_256,
    new_sha512_256,
    Sha512Ctx,
    sha512_256_init,
    sha512_256_update,
    sha512_256_final,
    SHA512_256_DIGEST_LENGTH,
    SHA512_CBLOCK
);

// Each EVP_MD binds a fixed output size and its init, update and final
// primitives. The latter two are methods on the returned hash.
pub(super) struct Method {
    pub(super) nid: NID,
    pub(super) md_size: usize,
    pub(super) init: Option<HashFunc>,
}

pub(super) static SHA1_METHOD: Method =
    Method { nid: NID::SHA1, md_size: SHA_DIGEST_LENGTH, init: Some(new_sha1) };
pub(super) static SHA224_METHOD: Method =
    Method { nid: NID::SHA224, md_size: SHA224_DIGEST_LENGTH, init: Some(new_sha224) };
pub(super) static SHA256_METHOD: Method =
    Method { nid: NID::SHA256, md_size: SHA256_DIGEST_LENGTH, init: Some(new_sha256) };
pub(super) static SHA384_METHOD: Method =
    Method { nid: NID::SHA384, md_size: SHA384_DIGEST_LENGTH, init: Some(new_sha384) };
pub(super) static SHA512_METHOD: Method =
    Method { nid: NID::SHA512, md_size: SHA512_DIGEST_LENGTH, init: Some(new_sha512) };
pub(super) static SHA512_256_METHOD: Method =
    Method { nid: NID::SHA512_256, md_size: SHA512_256_DIGEST_LENGTH, init: Some(new_sha512_256) };

impl NID {
    /// hash_func returns the SHA constructor used by the HMAC primitive.
    pub fn hash_func(self) -> Option<HashFunc> {
        let m = method_for_nid(self)?;
        m.init
    }
}
