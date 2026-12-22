// Copyright 2011-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/ec/oct.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/ecdh here. (oct.rs is the translation of the Go
// file, which works on public big integers.) Only the uncompressed form is needed.

use super::*;
use crate::internal::boringssl::crypto::bn::bn_num_bytes;

/// ec_point_to_bytes encodes `point` in uncompressed form and writes the result
/// to the front of `buf`. It returns the size of the output on success or zero
/// if `buf` is too small.
pub fn ec_point_to_bytes(group: &EcGroup, point: &EcAffine, buf: &mut [u8]) -> usize {
    let field_len = bn_num_bytes(&group.field.n) as usize;
    // Uncompressed points have a type byte and two coordinates.
    let output_len = 1 + 2 * field_len;
    if buf.len() < output_len {
        return 0;
    }

    ec_felem_to_bytes(group, &mut buf[1..], &point.x);
    ec_felem_to_bytes(group, &mut buf[1 + field_len..], &point.y);
    buf[0] = POINT_CONVERSION_UNCOMPRESSED;

    output_len
}

/// ec_point_from_uncompressed parses `input` as a point in uncompressed form. It
/// returns `None` if the input was invalid.
pub fn ec_point_from_uncompressed(group: &EcGroup, input: &[u8]) -> Option<EcAffine> {
    let field_len = bn_num_bytes(&group.field.n) as usize;
    if input.len() != 1 /* form */ + 2 * field_len || input[0] != POINT_CONVERSION_UNCOMPRESSED {
        return None;
    }

    let x = ec_felem_from_bytes(group, &input[1..1 + field_len])?;
    let y = ec_felem_from_bytes(group, &input[1 + field_len..])?;
    ec_point_set_affine_coordinates(group, &x, &y)
}
