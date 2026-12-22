// Copyright 2000-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/rsa/rsa_asn1.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::bytestring as bs;

/// Only public keys without RSA_FLAG_LARGE_PUBLIC_EXPONENT are used by
/// RSA_parse_public_key. Keep the exponent as a BIGNUM even on 32-bit hosts.
#[derive(Clone, Debug, Default)]
pub struct PublicKey {
    pub n: Option<BigNum>,
    pub e: Option<BigNum>,
}

fn parse_integer(c: &mut bs::CBS<'_>, out: &mut Option<BigNum>) -> bool {
    parse_asn1_unsigned(c, out.insert(BigNum::new()))
}

fn marshal_integer(b: &mut bs::CBB, n: &Option<BigNum>) -> bool {
    let Some(n) = n else {
        // An RSA object may be missing some components.
        return false;
    };
    marshal_asn1(b, n)
}

pub fn parse_public_key(c: &mut bs::CBS<'_>) -> Option<PublicKey> {
    let mut ret = PublicKey::default();
    let mut child = bs::CBS::default();
    if !c.get_asn1(&mut child, bs::Tag::SEQUENCE)
        || !parse_integer(&mut child, &mut ret.n)
        || !parse_integer(&mut child, &mut ret.e)
        || child.len() != 0
    {
        return None;
    }
    if !check_key(&ret) {
        return None;
    }
    Some(ret)
}

pub fn public_key_from_bytes(input: &[u8]) -> Option<PublicKey> {
    let mut c = bs::CBS::new(input);
    let ret = parse_public_key(&mut c)?;
    if c.len() != 0 {
        return None;
    }
    Some(ret)
}

pub fn marshal_public_key(b: &mut bs::CBB, key: &PublicKey) -> bool {
    let mut child = bs::CBB::default();
    if !b.add_asn1(&mut child, bs::Tag::SEQUENCE)
        || !marshal_integer(&mut child, &key.n)
        || !marshal_integer(&mut child, &key.e)
        || !b.flush()
    {
        return false;
    }
    true
}
