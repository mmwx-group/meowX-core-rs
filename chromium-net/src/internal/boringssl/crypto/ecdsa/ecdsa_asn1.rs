// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/ecdsa/ecdsa_asn1.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::ec;

#[derive(Clone, Debug, Default)]
pub struct Signature {
    pub r: BigNum,
    pub s: BigNum,
}

pub(super) fn sig_to_fixed(key: &ec::PublicKey, out: &mut [u8], out_len: &mut usize, sig: &Signature) -> bool {
    let Some(group) = key.group else { return false };
    let scalar_len = num_bytes(&group.params().n);
    if out.len() < 2 * scalar_len {
        return false;
    }
    if bn_is_negative(&sig.r)
        || !to_bin_padded(&mut out[..scalar_len], &sig.r)
        || bn_is_negative(&sig.s)
        || !to_bin_padded(&mut out[scalar_len..2 * scalar_len], &sig.s)
    {
        return false;
    }
    *out_len = 2 * scalar_len;
    true
}

pub fn verify(digest: &[u8], encoded: &[u8], key: &ec::PublicKey) -> bool {
    let Some(s) = sig_from_bytes(encoded) else {
        return false;
    };
    // Defend against potential laxness in the DER parser.
    match sig_to_bytes(&s) {
        Some(der) if der == encoded => {}
        _ => return false,
    }
    let mut fixed = [0u8; MAX_FIXED_LEN];
    let mut fixed_len = 0;
    sig_to_fixed(key, &mut fixed, &mut fixed_len, &s) && verify_fixed(digest, &fixed[..fixed_len], key)
}

/// size returns the maximum length of a DER signature by `key`, or zero if it
/// has no group.
pub fn size(key: &ec::PublicKey) -> usize {
    let Some(group) = key.group else { return 0 };
    let order_size = num_bytes(&group.params().n);
    sig_max_len(order_size)
}

pub fn sig_parse(c: &mut bs::CBS<'_>) -> Option<Signature> {
    let mut ret = Signature::default();
    let mut child = bs::CBS::default();
    if !c.get_asn1(&mut child, bs::Tag::SEQUENCE)
        || !parse_asn1_unsigned(&mut child, &mut ret.r)
        || !parse_asn1_unsigned(&mut child, &mut ret.s)
        || child.len() != 0
    {
        return None;
    }
    Some(ret)
}

pub fn sig_from_bytes(input: &[u8]) -> Option<Signature> {
    let mut c = bs::CBS::new(input);
    let ret = sig_parse(&mut c)?;
    if c.len() != 0 {
        return None;
    }
    Some(ret)
}

pub fn sig_marshal(b: &mut bs::CBB, sig: &Signature) -> bool {
    let mut child = bs::CBB::default();
    if !b.add_asn1(&mut child, bs::Tag::SEQUENCE)
        || !marshal_asn1(&mut child, &sig.r)
        || !marshal_asn1(&mut child, &sig.s)
        || !b.flush()
    {
        return false;
    }
    true
}

pub fn sig_to_bytes(sig: &Signature) -> Option<Vec<u8>> {
    let mut b = bs::CBB::default();
    let mut out = Vec::new();
    if !b.init(0) || !sig_marshal(&mut b, sig) || !b.finish(&mut out) {
        return None;
    }
    Some(out)
}

pub(super) fn der_len_len(length: usize) -> usize {
    let mut length = length;
    if length < 0x80 {
        return 1;
    }
    let mut ret = 1;
    while length > 0 {
        ret += 1;
        length >>= 8;
    }
    ret
}

/// ECDSA_SIG_max_len returns zero if the length overflows.
pub(super) fn sig_max_len(order_len: usize) -> usize {
    // Compute the maximum length of an `order_len` byte integer. Defensively
    // assume that the leading 0x00 is included.
    let integer_len = 1usize
        .wrapping_add(der_len_len(order_len.wrapping_add(1)))
        .wrapping_add(1)
        .wrapping_add(order_len);
    if integer_len < order_len {
        return 0;
    }
    // An ECDSA signature is two INTEGERs.
    let value_len = 2usize.wrapping_mul(integer_len);
    if value_len < integer_len {
        return 0;
    }
    // Add the header.
    let ret = 1usize.wrapping_add(der_len_len(value_len)).wrapping_add(value_len);
    if ret < value_len {
        return 0;
    }
    ret
}
