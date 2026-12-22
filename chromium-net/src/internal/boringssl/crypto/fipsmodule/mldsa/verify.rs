// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/mldsa/mldsa.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBS;
use crate::internal::boringssl::crypto::fipsmodule::keccak::{self, Config};

impl Params {
    // FIPS 204, Algorithm 8 (`ML-DSA.Verify_internal`), using a pre-computed mu.
    fn verify_mu_no_self_test(&self, r#pub: &PublicKey, encoded: &[u8], mu: &[u8; 64]) -> bool {
        // BoringSSL puts the large intermediates in one Values object.
        // Slice a single backing array in field order. The supported K values are
        // 4, 6 and 8.
        let (k, l) = (self.k, self.l);
        let mut storage: Vec<Scalar> = vec![[0; DEGREE]; l + k + k * l + l + k + k];
        let mut storage = &mut storage[..];
        let mut take = |n: usize| {
            let (v, rest) = std::mem::take(&mut storage).split_at_mut(n);
            storage = rest;
            v
        };
        let mut challenge = [0u8; 2 * 32];
        let mut sign = Signature { c_tilde: &mut challenge[..2 * self.lambda_bytes], z: take(l), h: take(k) };
        let a_ntt = take(k * l);
        let z_ntt = take(l);
        let az_ntt = take(k);
        let ct1_ntt = take(k);

        let mut cbs = CBS::default();
        cbs.init(encoded);
        if !self.parse_signature(&mut sign, &mut cbs) {
            return false;
        }

        self.matrix_expand(a_ntt, &r#pub.rho);
        let mut c_ntt: Scalar = [0; DEGREE];
        scalar_sample_in_ball_vartime(&mut c_ntt, sign.c_tilde, self.tau);
        scalar_ntt(&mut c_ntt);
        z_ntt.copy_from_slice(sign.z);
        vector_ntt(z_ntt);
        matrix_mult_montgomery(az_ntt, a_ntt, z_ntt);

        vector_scale_power2_round(ct1_ntt, &r#pub.t1);
        vector_ntt(ct1_ntt);
        vector_mult_scalar_montgomery(ct1_ntt, &c_ntt);
        let w1 = az_ntt;
        vector_sub(w1, ct1_ntt);
        vector_inverse_ntt_montgomery(w1);
        self.vector_use_hint_vartime(w1, sign.h);

        // The largest w1 and challenge encodings are those of ML-DSA-87.
        let mut w1_encoded = [0u8; 4 * DEGREE / 8 * 8];
        let encoded_w1 = &mut w1_encoded[..self.w1_bits * DEGREE / 8 * k];
        self.w1_encode(encoded_w1, w1);
        let mut c_tilde_buf = [0u8; 2 * 32];
        let c_tilde = &mut c_tilde_buf[..2 * self.lambda_bytes];
        let mut ctx = keccak::State::new();
        ctx.init(Config::SHAKE256);
        ctx.absorb(mu);
        ctx.absorb(encoded_w1);
        ctx.squeeze(c_tilde);
        let z_max = vector_max(sign.z);
        z_max < (1 << self.gamma1_bits) - self.beta && c_tilde == sign.c_tilde
    }

    // FIPS 204, Algorithm 8 (`ML-DSA.Verify_internal`).
    pub(super) fn verify_internal_no_self_test(
        &self,
        r#pub: &PublicKey,
        sig: &[u8],
        msg: &[u8],
        prefix: &[u8],
        context: &[u8],
    ) -> bool {
        let mut mu = [0u8; 64];
        let mut ctx = keccak::State::new();
        ctx.init(Config::SHAKE256);
        ctx.absorb(&r#pub.public_key_hash);
        ctx.absorb(prefix);
        ctx.absorb(context);
        ctx.absorb(msg);
        ctx.squeeze(&mut mu);
        self.verify_mu_no_self_test(r#pub, sig, &mu)
    }
}

/// verify combines the MLDSA{44,65,87}_verify entry points in crypto/mldsa/mldsa.cc.
/// The parameter set is that of `pub`.
pub fn verify(r#pub: &PublicKey, sig: &[u8], msg: &[u8], context: &[u8]) -> bool {
    let p = match r#pub.t1.len() {
        4 => &PARAMS_44,
        6 => &PARAMS_65,
        8 => &PARAMS_87,
        _ => return false,
    };
    if context.len() > 255 || sig.len() != p.signature_bytes {
        return false;
    }
    p.verify(r#pub, sig, msg, context)
}

impl Params {
    fn verify(&self, r#pub: &PublicKey, sig: &[u8], msg: &[u8], context: &[u8]) -> bool {
        if context.len() > 255 {
            panic!("ML-DSA: context too long");
        }
        let context_prefix = [0, context.len() as u8];
        self.verify_internal_no_self_test(r#pub, sig, msg, &context_prefix, context)
    }
}
