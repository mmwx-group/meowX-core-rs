// Copyright 2018 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/ec/scalar.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bn::*;

pub fn scalar_from_bytes(group: &Group, out: &mut BigNum, input: &[u8]) -> bool {
    let order = &group.params().n;
    if input.len() != num_bytes(order) {
        return false;
    }
    if !bn_bin2bn(input, out) || bn_cmp(out, order) >= 0 {
        return false;
    }
    true
}
