// Copyright 2006-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/evp/evp_ctx.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::digest::NID;
use crate::internal::boringssl::crypto::rsa;

/// EVP_PKEY_CTX_METHOD entries used by the signature verifier.
pub(super) struct PKeyMethod {
    pub(super) pkey_id: KeyID,
    pub(super) init: Option<fn(&mut PKeyContext) -> bool>,
    pub(super) verify: Option<fn(&PKeyContext, &[u8], &[u8]) -> bool>,
    pub(super) verify_message: Option<fn(&PKeyContext, &[u8], &[u8]) -> bool>,
    pub(super) ctrl: Option<fn(&mut PKeyContext, PKeyControl, i32, NID) -> bool>,
}

/// crypto/evp/internal.h. In the verifier the only pointer-valued
/// parameter passed to ctrl is a digest descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PKeyControl {
    MD = 1,
    RSAPadding = 0x1000 + 1,
    RSAPSSSaltLen = 0x1000 + 3,
}

/// A bit mask.
pub(super) type PKeyOperation = i32;

pub(super) const OP_UNDEFINED: PKeyOperation = 0;
pub(super) const OP_SIGN: PKeyOperation = 1 << 3;
pub(super) const OP_VERIFY: PKeyOperation = 1 << 4;
pub(super) const OP_VERIFY_RECOVER: PKeyOperation = 1 << 5;
pub(super) const OP_ENCRYPT: PKeyOperation = 1 << 6;
pub(super) const OP_DECRYPT: PKeyOperation = 1 << 7;
pub(super) const OP_TYPE_SIG: PKeyOperation = OP_SIGN | OP_VERIFY | OP_VERIFY_RECOVER;
pub(super) const OP_TYPE_CRYPT: PKeyOperation = OP_ENCRYPT | OP_DECRYPT;

pub struct PKeyContext {
    pub(super) pmeth: &'static PKeyMethod,
    pub(super) key: PKey,
    pub(super) operation: PKeyOperation,
    pub(super) padding: rsa::Padding,
    pub(super) md: NID,
    pub(super) mgf1_md: NID,
    pub(super) salt_len: i32,
}

pub(super) fn new_pkey_context(key: &PKey) -> Option<PKeyContext> {
    let ameth = key.ameth?;
    if let PKeyData::None = key.pkey_data {
        return None;
    }
    let method = ameth.pkey_method?;
    evp_pkey_ctx_new(key, method)
}

fn evp_pkey_ctx_new(key: &PKey, method: &'static PKeyMethod) -> Option<PKeyContext> {
    let mut ctx = PKeyContext {
        pmeth: method,
        key: key.clone(),
        operation: OP_UNDEFINED,
        padding: rsa::Padding::default(),
        md: NID::UNDEF,
        mgf1_md: NID::UNDEF,
        salt_len: 0,
    };
    if let Some(init) = method.init {
        if !init(&mut ctx) {
            return None;
        }
    }
    Some(ctx)
}

impl PKeyContext {
    pub(super) fn verify_init(&mut self) -> bool {
        if self.pmeth.verify.is_none() && self.pmeth.verify_message.is_none() {
            return false;
        }
        self.operation = OP_VERIFY;
        true
    }

    pub(super) fn verify(&self, sig: &[u8], md: &[u8]) -> bool {
        let Some(verify) = self.pmeth.verify else {
            return false;
        };
        if self.operation != OP_VERIFY {
            return false;
        }
        verify(self, sig, md)
    }

    pub(super) fn ctrl(
        &mut self,
        key_type: KeyID,
        op_type: PKeyOperation,
        cmd: PKeyControl,
        p1: i32,
        p2: NID,
    ) -> bool {
        let Some(ctrl) = self.pmeth.ctrl else {
            return false;
        };
        if key_type != KeyID(-1) && self.pmeth.pkey_id != key_type {
            return false;
        }
        if self.operation == OP_UNDEFINED {
            return false;
        }
        if op_type != -1 && (self.operation & op_type) == 0 {
            return false;
        }
        ctrl(self, cmd, p1, p2)
    }

    pub(super) fn set_signature_md(&mut self, md: NID) -> bool {
        self.ctrl(KeyID(-1), OP_TYPE_SIG, PKeyControl::MD, 0, md)
    }
}
