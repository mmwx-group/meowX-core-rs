// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/bn/convert.cc and crypto/fipsmodule/bn/{bn,bytes}.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
#[cfg(feature = "p_bssl_bytes")]
use crate::internal::boringssl::crypto::bytestring as bs;

pub fn num_bytes(n: &BigNum) -> usize {
    bn_num_bytes(n) as usize
}

/// to_bin_padded writes the magnitude of `n` in big-endian order, padding with
/// leading zero bytes. The output is unchanged if `n` does not fit.
pub fn to_bin_padded(out: &mut [u8], n: &BigNum) -> bool {
    // Go compares `NumBytes(n)` with the output length first. `BN_bn2bin_padded`
    // makes the same check without revealing the value's length.
    bn_bn2bin_padded(out, n)
}

#[cfg(feature = "p_bssl_bytes")]
pub(super) fn to_cbb_padded(out: &mut bs::CBB, size: usize, n: &BigNum) -> bool {
    match out.add_space(size) {
        Some(mut ptr) => to_bin_padded(&mut ptr, n),
        None => false,
    }
}
