// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/curve25519/curve25519.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

// This file implements the X25519 entry points used by SSL. The Go baseline hands scalar
// multiplication to crypto/ecdh; here it comes from curve25519.cc itself (curve25519_fe.rs and
// curve25519_ge.rs).

use super::curve25519_fe::*;
use super::curve25519_ge::*;
use crate::internal::boringssl::crypto::internal::{constant_time_declassify_int, crypto_memcmp, rand_bytes};

pub const PRIVATE_KEY_LEN: usize = 32;
pub const PUBLIC_VALUE_LEN: usize = 32;
pub const SHARED_KEY_LEN: usize = 32;

fn x25519_scalar_mult(out: &mut [u8; 32], scalar: &[u8; 32], point: &[u8; 32]) {
    // The C code dispatches to x25519_NEON or x25519_scalar_mult_adx here when the CPU supports
    // them. There is no assembly in this port.
    x25519_scalar_mult_generic(out, scalar, point);
}

/// Sets `out_public` and `out_private` to a freshly generated, random key pair.
///
/// `rand_bytes` cannot fail (it aborts, as `RAND_bytes` does), so unlike Go there is no error to
/// return.
pub fn key_pair(out_public: &mut [u8; PUBLIC_VALUE_LEN], out_private: &mut [u8; PRIVATE_KEY_LEN]) {
    rand_bytes(out_private);

    // All X25519 implementations should decode scalars correctly (see
    // https://tools.ietf.org/html/rfc7748#section-5). However, if an
    // implementation doesn't then it might interoperate with random keys a
    // fraction of the time because they'll, randomly, happen to be correctly
    // formed.
    //
    // Thus we do the opposite of the masking here to make sure that our private
    // keys are never correctly masked and so, hopefully, any incorrect
    // implementations are deterministically broken.
    //
    // This does not affect security because, although we're throwing away
    // entropy, a valid implementation of scalarmult should throw away the exact
    // same bits anyway.
    out_private[0] |= !248;
    out_private[31] &= !64;
    out_private[31] |= !127;

    public_from_private(out_public, out_private);
}

/// Writes a shared key to `out` that is calculated from the given private key and the peer's
/// public value. It returns true on success and false on error.
///
/// The error case is a peer value of small order: `out` is then all zeros.
pub fn x25519(
    out: &mut [u8; SHARED_KEY_LEN],
    private: &[u8; PRIVATE_KEY_LEN],
    peer: &[u8; PUBLIC_VALUE_LEN],
) -> bool {
    const ZEROS: [u8; 32] = [0; 32];
    x25519_scalar_mult(out, private, peer);
    // The all-zero output results when the input is a point of small order.
    constant_time_declassify_int(crypto_memcmp(&ZEROS, out)) != 0
}

/// Calculates a Diffie-Hellman public value from the given private key and writes it to `out`.
///
/// Go returns an error for a private key of the wrong length, which the type rules out here.
pub fn public_from_private(out: &mut [u8; PUBLIC_VALUE_LEN], private: &[u8; PRIVATE_KEY_LEN]) {
    let mut e: [u8; 32] = *private;
    e[0] &= 248;
    e[31] &= 127;
    e[31] |= 64;

    let a = x25519_ge_scalarmult_base(&e);

    // We only need the u-coordinate of the curve25519 point. The map is
    // u=(y+1)/(1-y). Since y=Y/Z, this gives u=(Z+Y)/(Z-Y).
    let zplusy = fe_add(&a.z, &a.y);
    let zminusy = fe_sub(&a.z, &a.y);
    let zminusy_inv = fe_loose_invert(&zminusy);
    let zminusy_inv = fe_mul_tlt(&zplusy, &zminusy_inv);
    fe_tobytes(out, &zminusy_inv);
}
