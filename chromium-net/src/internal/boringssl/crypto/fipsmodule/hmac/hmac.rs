// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/hmac/hmac.cc.inc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/hmac here.
//
// The C functions select the hash with an `EVP_MD` pointer and keep three `EVP_MD_CTX`. Here these
// are a `digest::HashFunc` and three `Box<dyn digest::Hash>`, the types Go's crypto/hmac works with.

use crate::internal::boringssl::crypto::digest::{Hash, HashFunc, MAX_MD_BLOCK_SIZE, MAX_MD_SIZE};

/// HmacCtx is `HMAC_CTX`. `HmacCtx::default()` is `HMAC_CTX_init`; dropping it is
/// `HMAC_CTX_cleanup`, because every `Hash` cleanses its state when dropped.
#[derive(Clone, Default)]
pub struct HmacCtx {
    md: Option<HashFunc>,
    // md_ctx is `None` until `hmac_init_ex` and after `hmac_final`.
    md_ctx: Option<Box<dyn Hash>>,
    i_ctx: Option<Box<dyn Hash>>,
    o_ctx: Option<Box<dyn Hash>>,
}

/// hmac calculates the HMAC of `data`, using the given key and hash function,
/// and writes the result to `out`. On entry, `out` must contain at least
/// `evp_md().size()` bytes of space. The actual length of the result is written
/// to `out_len`. An output size of `MAX_MD_SIZE` will always be large enough.
/// It returns false on error.
pub fn hmac(evp_md: HashFunc, key: &[u8], data: &[u8], out: &mut [u8], out_len: Option<&mut usize>) -> bool {
    let mut ctx = HmacCtx::default();
    hmac_init_ex(&mut ctx, Some(key), Some(evp_md))
        && hmac_update(&mut ctx, data)
        && hmac_final(&mut ctx, out, out_len)
}

/// hmac_init_ex sets up an initialised `HmacCtx` to use `md` as the hash
/// function and `key` as the key. For a non-initial call, `md` may be `None`, in
/// which case the previous hash function will be used. If the hash function has
/// not changed and `key` is `None`, `ctx` reuses the previous key. It returns
/// false if there is no hash function to use.
///
/// WARNING: `None` and empty keys are ambiguous on non-initial calls. Passing
/// `None` for `key` but repeating the previous `md` reuses the previous key
/// rather than the empty key.
pub fn hmac_init_ex(ctx: &mut HmacCtx, key: Option<&[u8]>, md: Option<HashFunc>) -> bool {
    let md_changed = match (md, &ctx.i_ctx) {
        // The C code compares `EVP_MD` pointers. Function pointers have no
        // reliable identity in Rust, so compare the types of the hashes instead.
        (Some(md), Some(i_ctx)) => (*md()).type_id() != (**i_ctx).type_id(),
        (Some(_), None) => true,
        (None, _) => false,
    };
    let Some(md) = md.or(ctx.md) else {
        return false;
    };

    // If either `key` is given or `md` has changed, initialize with a new key
    // rather than rewinding the previous one.
    //
    // TODO(davidben,eroman): Passing the previous `md` with a NULL `key` is
    // ambiguous between using the empty key and reusing the previous key. There
    // exist callers which intend the latter, but the former is an awkward edge
    // case. Fix to API to avoid this.
    if md_changed || key.is_some() {
        let key = key.unwrap_or(&[]);
        let mut pad = [0u8; MAX_MD_BLOCK_SIZE];
        let mut key_block = [0u8; MAX_MD_BLOCK_SIZE];
        let key_block_len;

        let mut md_ctx = md();
        let block_size = md_ctx.block_size();
        debug_assert!(block_size <= key_block.len());
        debug_assert!(md_ctx.size() <= block_size);
        if block_size < key.len() {
            // Long keys are hashed.
            md_ctx.write(key);
            md_ctx.sum_into(&mut key_block);
            key_block_len = md_ctx.size();
        } else {
            debug_assert!(key.len() <= key_block.len());
            key_block[..key.len()].copy_from_slice(key);
            key_block_len = key.len();
        }
        // Keys are then padded with zeros.
        key_block[key_block_len..block_size].fill(0);

        for i in 0..block_size {
            pad[i] = 0x36 ^ key_block[i];
        }
        let mut i_ctx = md();
        i_ctx.write(&pad[..block_size]);
        ctx.i_ctx = Some(i_ctx);

        for i in 0..block_size {
            pad[i] = 0x5c ^ key_block[i];
        }
        let mut o_ctx = md();
        o_ctx.write(&pad[..block_size]);
        ctx.o_ctx = Some(o_ctx);

        ctx.md = Some(md);
    }

    ctx.md_ctx = ctx.i_ctx.clone();
    ctx.md_ctx.is_some()
}

/// hmac_update hashes `data` into the current HMAC operation in `ctx`. It
/// returns false if there is none.
pub fn hmac_update(ctx: &mut HmacCtx, data: &[u8]) -> bool {
    let Some(md_ctx) = &mut ctx.md_ctx else {
        return false;
    };
    md_ctx.write(data);
    true
}

/// hmac_final completes the HMAC operation in `ctx` and writes the result to
/// `out`. If `out_len` is given then it writes the length of the result to it.
/// On entry, `out` must contain at least `hmac_size` bytes of space. An output
/// size of `MAX_MD_SIZE` will always be large enough. It returns false if there
/// is no operation to complete or `out` is too short.
pub fn hmac_final(ctx: &mut HmacCtx, out: &mut [u8], mut out_len: Option<&mut usize>) -> bool {
    let mut buf = [0u8; MAX_MD_SIZE];

    if let Some(out_len) = out_len.as_deref_mut() {
        *out_len = 0;
    }
    let (Some(md_ctx), Some(o_ctx)) = (&ctx.md_ctx, &ctx.o_ctx) else {
        return false;
    };
    let i = md_ctx.size();
    if out.len() < i {
        return false;
    }
    md_ctx.sum_into(&mut buf);
    let mut md_ctx = o_ctx.clone();
    md_ctx.write(&buf[..i]);
    md_ctx.sum_into(out);
    ctx.md_ctx = None;
    if let Some(out_len) = out_len {
        *out_len = i;
    }
    true
}

/// hmac_size returns the size, in bytes, of the HMAC that will be produced by
/// `ctx`, or zero if `ctx` has not been set up with `hmac_init_ex`.
pub fn hmac_size(ctx: &HmacCtx) -> usize {
    ctx.i_ctx.as_ref().map_or(0, |h| h.size())
}

/// hmac_ctx_get_md returns `ctx`'s hash function.
pub fn hmac_ctx_get_md(ctx: &HmacCtx) -> Option<HashFunc> {
    ctx.md
}

/// hmac_ctx_copy_ex sets `dest` equal to `src`. It returns false if `src` has not
/// been set up with `hmac_init_ex`.
pub fn hmac_ctx_copy_ex(dest: &mut HmacCtx, src: &HmacCtx) -> bool {
    if src.i_ctx.is_none() {
        return false;
    }
    *dest = src.clone();
    true
}

/// hmac_ctx_reset calls `HMAC_CTX_cleanup` followed by `HMAC_CTX_init`.
pub fn hmac_ctx_reset(ctx: &mut HmacCtx) {
    *ctx = HmacCtx::default();
}

impl HmacCtx {
    /// new is Go's `hmac.New(h, key)`: it returns a new HMAC hash using the given
    /// hash function and key.
    pub fn new(h: HashFunc, key: &[u8]) -> HmacCtx {
        let mut ctx = HmacCtx::default();
        hmac_init_ex(&mut ctx, Some(key), Some(h));
        ctx
    }
}

/// The methods Go's `hmac.New` result has. They require a context with an operation in progress,
/// which `HmacCtx::new` sets up, and panic otherwise rather than dropping data silently.
impl Hash for HmacCtx {
    fn write(&mut self, data: &[u8]) {
        assert!(hmac_update(self, data), "HmacCtx is not initialized");
    }

    fn sum_into(&self, out: &mut [u8]) {
        let mut copy =
            HmacCtx { md: self.md, md_ctx: self.md_ctx.clone(), i_ctx: None, o_ctx: self.o_ctx.clone() };
        assert!(hmac_final(&mut copy, out, None), "HmacCtx is not initialized or the output is too short");
    }

    /// reset starts a new operation with the same key.
    fn reset(&mut self) {
        assert!(hmac_init_ex(self, None, None), "HmacCtx is not initialized");
    }

    fn size(&self) -> usize {
        hmac_size(self)
    }

    fn block_size(&self) -> usize {
        self.i_ctx.as_ref().map_or(0, |h| h.block_size())
    }

    fn clone_box(&self) -> Box<dyn Hash> {
        Box::new(self.clone())
    }
}
