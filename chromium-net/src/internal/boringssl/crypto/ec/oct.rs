// Copyright 2011-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/ec/oct.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bn::*;

pub const POINT_CONVERSION_COMPRESSED: u8 = 2;
pub const POINT_CONVERSION_UNCOMPRESSED: u8 = 4;

// The SPKI encoder always requests POINT_CONVERSION_UNCOMPRESSED.
fn point_byte_len(group: &Group) -> usize {
    let field_len = num_bytes(&group.params().p);
    1 + 2 * field_len
}

fn point_to_bytes(group: &Group, x: &BigNum, y: &BigNum, out: &mut [u8]) -> usize {
    let output_len = point_byte_len(group);
    if out.len() < output_len {
        return 0;
    }
    let field_len = num_bytes(&group.params().p);
    // Go's FillBytes panics if the number does not fit.
    assert!(to_bin_padded(&mut out[1..1 + field_len], x));
    assert!(to_bin_padded(&mut out[1 + field_len..output_len], y));
    out[0] = POINT_CONVERSION_UNCOMPRESSED;
    output_len
}

fn point_from_uncompressed(group: &Group, input: &[u8]) -> Option<(BigNum, BigNum)> {
    let field_len = num_bytes(&group.params().p);
    if input.len() != 1 + 2 * field_len || input[0] != POINT_CONVERSION_UNCOMPRESSED {
        return None;
    }
    let x = felem_from_bytes(group, &input[1..1 + field_len])?;
    let y = felem_from_bytes(group, &input[1 + field_len..])?;
    point_set_affine_coordinates(group, x, y)
}

fn point_from_compressed(group: &Group, input: &[u8]) -> Option<(BigNum, BigNum)> {
    let field_len = num_bytes(&group.params().p);
    if input.len() != 1 + field_len || input[0] & !1 != POINT_CONVERSION_COMPRESSED {
        return None;
    }
    let y_bit = (input[0] & 1) as u32;
    let x = felem_from_bytes(group, &input[1..])?;
    point_set_compressed_coordinates(group, x, y_bit)
}

fn simple_oct_to_point(g: &Group, input: &[u8]) -> Option<(BigNum, BigNum)> {
    if input.is_empty() {
        return None;
    }
    if input[0] == POINT_CONVERSION_UNCOMPRESSED {
        return point_from_uncompressed(g, input);
    }
    point_from_compressed(g, input)
}

/// Returns the length of the encoding if `buf` is `None`, otherwise writes it to
/// `buf` and returns its length. Returns zero on error.
pub(super) fn point_to_oct(key: &PublicKey, buf: Option<&mut [u8]>) -> usize {
    let (Some(group), Some(x), Some(y)) = (key.group, &key.x, &key.y) else { return 0 };
    if bn_is_zero(x) && bn_is_zero(y) {
        return 0;
    }
    let Some(buf) = buf else { return point_byte_len(group) };
    point_to_bytes(group, x, y, buf)
}

/// EC_KEY_oct2key in fipsmodule/ec/ec_key.cc.inc uses a fresh point.
pub fn oct_to_key(key: &mut PublicKey, input: &[u8]) -> bool {
    let Some(group) = key.group else { return false };
    let Some((x, y)) = simple_oct_to_point(group, input) else { return false };
    (key.x, key.y) = (Some(x), Some(y));
    true
}
