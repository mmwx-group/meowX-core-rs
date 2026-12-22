// Copyright 2015 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL ssl/ssl_key_share.cc (the elliptic curve arithmetic of ECKeyShare) at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/ecdh here.

use super::*;
use crate::internal::boringssl::crypto::bn::{bn_cleanse_words, bn_num_bytes};

/// A private key for ECDH, like Go's `ecdh.PrivateKey`.
pub struct EcdhPrivateKey {
    group: &'static Group,
    // On the heap, like the `BIGNUM` in C: moving the key must not leave copies of
    // the scalar behind that `drop` does not know of.
    scalar: Box<EcScalar>,
}

impl EcdhPrivateKey {
    /// Generates a private key from system entropy.
    pub fn generate(group: &'static Group) -> EcdhPrivateKey {
        let mut key = EcdhPrivateKey { group, scalar: Box::default() };
        // This only fails if 100 random numbers in a row were not below the order,
        // which leaves no safe way to continue either.
        assert!(ec_random_nonzero_scalar(group.curve(), &mut key.scalar));
        key
    }

    /// Returns the key for a big-endian private scalar, which must be as long as
    /// the order and in the range [1, order).
    pub fn from_bytes(group: &'static Group, input: &[u8]) -> Option<EcdhPrivateKey> {
        let mut key = EcdhPrivateKey { group, scalar: Box::default() };
        if !ec_scalar_from_bytes(group.curve(), &mut key.scalar, input)
            || ec_scalar_is_zero(group.curve(), &key.scalar)
        {
            return None;
        }
        Some(key)
    }

    pub fn group(&self) -> &'static Group {
        self.group
    }

    /// Computes the corresponding public key and serializes it as an X9.62
    /// uncompressed point.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        let group = self.group.curve();
        // The scalar is in [1, order), so the result is never infinity.
        let public_key = ec_point_mul_scalar_base(group, &self.scalar)
            .and_then(|point| ec_jacobian_to_affine(group, &point))
            .expect("EC scalar multiplication failed");
        let mut out = vec![0; 1 + 2 * bn_num_bytes(&group.field.n) as usize];
        let len = ec_point_to_bytes(group, &public_key, &mut out);
        debug_assert_eq!(len, out.len());
        out
    }

    /// Returns the x-coordinate of `peer` times this key, left-padded with zeros
    /// to the size of the field. `peer` must be an uncompressed point on the
    /// curve; `None` means that it is not.
    pub fn ecdh(&self, peer: &[u8]) -> Option<Vec<u8>> {
        let group = self.group.curve();
        // Uncompressed points cannot represent infinity.
        let peer_point = ec_affine_to_jacobian(group, &ec_point_from_uncompressed(group, peer)?);

        // Compute the x-coordinate of `peer` * `scalar`. The curves have prime order
        // and the scalar is in [1, order), so this only fails if the computation went
        // wrong.
        let mut result = ec_point_mul_scalar(group, &peer_point, &self.scalar)?;
        let mut secret = vec![0; bn_num_bytes(&group.field.n) as usize];
        let mut len = 0;
        let ok = ec_get_x_coordinate_as_bytes(group, &mut secret, &mut len, &result);
        // C keeps `result` in an `EC_POINT`, which is cleansed when it is freed.
        for felem in [&mut result.x, &mut result.y, &mut result.z] {
            bn_cleanse_words(&mut felem.words);
        }
        if !ok {
            return None;
        }
        Some(secret)
    }
}

impl Drop for EcdhPrivateKey {
    fn drop(&mut self) {
        bn_cleanse_words(&mut self.scalar.words);
    }
}
