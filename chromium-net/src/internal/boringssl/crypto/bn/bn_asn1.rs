// Copyright 2015 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/bn/bn_asn1.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Unsigned ASN.1 integers for public keys and signatures.

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;

pub fn parse_asn1_unsigned(c: &mut bs::CBS<'_>, out: &mut BigNum) -> bool {
    let mut child = bs::CBS::default();
    let mut is_negative = false;
    if !c.get_asn1(&mut child, bs::Tag::INTEGER) || !child.is_valid_asn1_integer(Some(&mut is_negative)) {
        return false;
    }
    if is_negative {
        return false;
    }
    bn_bin2bn(child.data(), out)
}

pub fn marshal_asn1(b: &mut bs::CBB, n: &BigNum) -> bool {
    // Negative numbers are unsupported.
    if bn_is_negative(n) {
        return false;
    }
    let mut child = bs::CBB::default();
    if !b.add_asn1(&mut child, bs::Tag::INTEGER)
        // The number must be padded with a leading zero if the high bit would
        // otherwise be set or if `n` is zero.
        || (bn_num_bits(n) % 8 == 0 && !child.add_u8(0))
        || !to_cbb_padded(&mut child, num_bytes(n), n)
        || !b.flush()
    {
        return false;
    }
    true
}
