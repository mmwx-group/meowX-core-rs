// Copyright 2006-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/digestsign/digestsign.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::digest::{self, NID};

#[derive(Default)]
pub struct MDContext {
    pub(super) hash: digest::Context,
    pub(super) pctx: Option<PKeyContext>,
}

pub(super) fn uses_prehash(pctx: &PKeyContext) -> bool {
    pctx.pmeth.verify.is_some()
}

impl MDContext {
    fn do_sigver_init(&mut self, md: NID, key: &PKey) -> bool {
        let Some(mut pctx) = new_pkey_context(key) else {
            return false;
        };
        if !pctx.verify_init() {
            return false;
        }
        if md != NID::UNDEF && !pctx.set_signature_md(md) {
            return false;
        }

        if uses_prehash(&pctx) {
            if md == NID::UNDEF {
                return false;
            }
            if !self.hash.init_ex(md) {
                return false;
            }
        } else {
            *self = MDContext::default();
        }
        self.pctx = Some(pctx);
        true
    }

    /// EVP_DigestVerifyInit. `md` is `NID::UNDEF` for key types that sign the
    /// message itself. C and Go also return the context for setting parameters
    /// through an output argument; here it is `pkey_context`. The context is
    /// unchanged on failure.
    pub fn digest_verify_init(&mut self, md: NID, key: &PKey) -> bool {
        self.do_sigver_init(md, key)
    }

    /// The context that belongs to this one since `digest_verify_init`, for
    /// `set_rsa_padding` and `set_rsa_pss_salt_len`.
    pub fn pkey_context(&mut self) -> Option<&mut PKeyContext> {
        self.pctx.as_mut()
    }

    // The functions below fail if there was no `digest_verify_init`, where C and
    // Go dereference a null pointer.

    pub fn digest_verify_update(&mut self, data: &[u8]) -> bool {
        let Some(pctx) = &self.pctx else { return false };
        if !uses_prehash(pctx) {
            return false;
        }
        self.hash.update(data)
    }

    /// Does not consume the input: more can be added, and checked, afterwards.
    pub fn digest_verify_final(&mut self, sig: &[u8]) -> bool {
        let Some(pctx) = &self.pctx else { return false };
        if !uses_prehash(pctx) {
            return false;
        }
        let mut md = [0u8; digest::MAX_MD_SIZE];
        let mut md_len = 0;
        self.hash.copy_and_final(&mut md, Some(&mut md_len)) && pctx.verify(sig, &md[..md_len])
    }

    pub fn digest_verify(&mut self, sig: &[u8], data: &[u8]) -> bool {
        let Some(pctx) = &self.pctx else { return false };
        if uses_prehash(pctx) {
            return self.digest_verify_update(data) && self.digest_verify_final(sig);
        }
        let Some(verify_message) = pctx.pmeth.verify_message else {
            return false;
        };
        verify_message(pctx, sig, data)
    }
}
