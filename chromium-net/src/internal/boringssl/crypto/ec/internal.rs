// Copyright 2001-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/ec/internal.h at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/elliptic and crypto/ecdh here.

use crate::internal::boringssl::crypto::bn::{BnMontCtx, BnUlong, BN_BYTES, BN_SMALL_MAX_WORDS};

/// Cap the size of all field elements and scalars to 66 bytes, large enough to
/// fit secp521r1.
pub const EC_MAX_BYTES: usize = 66;
pub const EC_MAX_WORDS: usize = (EC_MAX_BYTES + BN_BYTES - 1) / BN_BYTES;
pub const EC_MAX_UNCOMPRESSED: usize = 2 * EC_MAX_BYTES + 1;

const _: () = assert!(EC_MAX_WORDS <= BN_SMALL_MAX_WORDS, "bn_*_small functions not usable");

// None of the types below has `Debug` or `PartialEq`: they may hold secrets.

/// An EC_SCALAR is an integer fully reduced modulo the order. Only the first
/// `order.n.width` words are used. An `EcScalar` is specific to an `EcGroup`
/// and must not be mixed between groups.
#[derive(Clone, Copy, Default)]
pub struct EcScalar {
    pub words: [BnUlong; EC_MAX_WORDS],
}

/// An EC_FELEM represents a field element. Only the first `field.n.width` words
/// are used. An `EcFelem` is specific to an `EcGroup` and must not be mixed
/// between groups. Unless otherwise stated, all inputs and outputs are in
/// Montgomery form.
#[derive(Clone, Copy, Default)]
pub struct EcFelem {
    pub words: [BnUlong; EC_MAX_WORDS],
}

// Points may represented in affine coordinates as `EcAffine` or Jacobian
// coordinates as `EcJacobian`. Affine coordinates directly represent a
// point on the curve, but point addition over affine coordinates requires
// costly field inversions, so arithmetic is done in Jacobian coordinates.
// Converting from affine to Jacobian is cheap, while converting from Jacobian
// to affine costs a field inversion. (Jacobian coordinates amortize the field
// inversions needed in a sequence of point operations.)

/// An EC_JACOBIAN represents an elliptic curve point in Jacobian coordinates.
/// It is specific to an `EcGroup` and must not be mixed between groups.
///
/// `x`, `y`, and `z` are Jacobian projective coordinates. They represent
/// (x/z^2, y/z^3) if z != 0 and the point at infinity otherwise.
#[derive(Clone, Copy, Default)]
pub struct EcJacobian {
    pub x: EcFelem,
    pub y: EcFelem,
    pub z: EcFelem,
}

/// An EC_AFFINE represents an elliptic curve point in affine coordinates. Note
/// the point at infinity cannot be represented in affine coordinates.
#[derive(Clone, Copy, Default)]
pub struct EcAffine {
    pub x: EcFelem,
    pub y: EcFelem,
}

/// EC_GROUP. Only the built-in curves P-256, P-384 and P-521 exist here, which
/// settles the C fields that are left out: the method table is always
/// `EC_GFp_mont_method`, a = -3, field = 3 (mod 4) and field > order. All curves
/// have cofactor 1.
pub struct EcGroup {
    /// z is guaranteed to be one, so x and y are suitable for use as an
    /// `EcAffine`.
    pub generator: EcJacobian,

    pub order: BnMontCtx,
    pub field: BnMontCtx,

    // Curve coefficients.
    pub a: EcFelem,
    pub b: EcFelem,
}
