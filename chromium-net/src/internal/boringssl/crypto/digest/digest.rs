// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/digest/digest.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// Context holds the digest portion of EVP_MD_CTX. The signature-specific
/// PKEY context is stored with it in evp::MDContext.
#[derive(Default)]
pub struct Context {
    pub(super) md: Option<&'static Method>,
    pub(super) hash: Option<Box<dyn Hash>>,
    pub(super) active: bool,
}

/// size returns the digest size of `md`, or zero if it is not a usable digest.
pub fn size(md: NID) -> usize {
    let Some(m) = method_for_nid(md) else {
        return 0;
    };
    m.md_size
}

impl Context {
    /// copy_ex copies the digest state for callers which will append more data.
    pub fn copy_ex(&mut self, input: &Context) -> bool {
        // `self` and `input` cannot be the same context here, which Go checks for.
        let (Some(md), Some(hash)) = (input.md, &input.hash) else {
            return false;
        };
        *self = Context { md: Some(md), hash: Some(hash.clone()), active: input.active };
        true
    }

    pub fn init_ex(&mut self, md: NID) -> bool {
        let Some(m) = method_for_nid(md) else {
            return false;
        };
        let Some(init) = m.init else {
            return false;
        };
        match &mut self.hash {
            Some(hash) if self.md.is_some_and(|md| std::ptr::eq(md, m)) => hash.reset(),
            _ => {
                self.md = Some(m);
                self.hash = Some(init());
            }
        }
        self.active = true;
        true
    }

    pub fn init(&mut self, md: NID) -> bool {
        *self = Context::default();
        self.init_ex(md)
    }

    pub fn update(&mut self, data: &[u8]) -> bool {
        if !self.active {
            return false;
        }
        let Some(hash) = &mut self.hash else {
            return false;
        };
        hash.write(data);
        true
    }

    /// copy_and_final implements EVP_MD_CTX_copy_ex immediately followed by
    /// EVP_DigestFinal_ex. Hash::sum_into takes the snapshot and finishes it
    /// without changing the original. Use copy_ex for an independently writable
    /// branch of the digest.
    pub fn copy_and_final(&self, md_out: &mut [u8], size: Option<&mut usize>) -> bool {
        let (Some(md), Some(hash)) = (self.md, &self.hash) else {
            return false;
        };
        if !self.active || md_out.len() < md.md_size {
            return false;
        }
        hash.sum_into(md_out);
        if let Some(size) = size {
            *size = md.md_size;
        }
        true
    }

    pub fn final_ex(&mut self, md_out: &mut [u8], size: Option<&mut usize>) -> bool {
        if !self.copy_and_final(md_out, size) {
            return false;
        }
        // reset drops the accumulated digest state. Keep the method and
        // primitive for the next init_ex on this context.
        if let Some(hash) = &mut self.hash {
            hash.reset();
        }
        self.active = false;
        true
    }

    /// final_ is Go's `Final` (EVP_DigestFinal); `final` is a reserved word in Rust.
    pub fn final_(&mut self, out: &mut [u8], size: Option<&mut usize>) -> bool {
        let ok = self.final_ex(out, size);
        *self = Context::default();
        ok
    }

    pub fn get0_md(&self) -> NID {
        let Some(md) = self.md else {
            return NID::UNDEF;
        };
        md.nid
    }
}

/// digest hashes `data` with `md` in one shot (EVP_Digest).
pub fn digest(data: &[u8], out: &mut [u8], size: Option<&mut usize>, md: NID) -> bool {
    let mut ctx = Context::default();
    ctx.init_ex(md) && ctx.update(data) && ctx.final_ex(out, size)
}
