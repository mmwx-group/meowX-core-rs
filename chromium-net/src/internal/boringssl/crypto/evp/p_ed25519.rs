// Copyright 2017 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/evp/p_ed25519.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;

// 1.3.101.112
const OID_ED25519: &[u8] = b"\x2b\x65\x70";

static ED25519_ASN1_METHOD: PKeyAsn1Method = PKeyAsn1Method {
    id: KeyID::ED25519,
    oid: OID_ED25519,
    pkey_method: None,
    pub_decode: Some(ed25519_pub_decode),
    pub_encode: Some(ed25519_pub_encode),
    pkey_size: Some(ed25519_size),
    pkey_bits: Some(ed25519_bits),
    ml_dsa: MLDSATraits::NONE,
};

/// Ed25519 participates in the peer SPKI decoder from ssl/ssl_privkey.cc.
/// The PKI chain verifier and NaiveProxy's signature preferences have their
/// own, narrower algorithm lists.
pub static ED25519: PKeyAlgorithm = PKeyAlgorithm { method: &ED25519_ASN1_METHOD, group: None };

fn ed25519_set_pub_raw(alg: &PKeyAlgorithm, out: &mut PKey, input: &[u8]) -> bool {
    let Ok(pub_key) = <[u8; 32]>::try_from(input) else {
        return false;
    };
    out.set0(alg.method, PKeyData::Ed25519(Arc::new(pub_key)));
    true
}

fn ed25519_pub_decode(
    alg: &PKeyAlgorithm,
    out: &mut PKey,
    params: &mut bs::CBS<'_>,
    key: &mut bs::CBS<'_>,
) -> DecodeResult {
    // See RFC 8410, section 4.

    // The parameters must be omitted. Public keys have length 32.
    if params.len() != 0 {
        return DecodeResult::Error;
    }
    if ed25519_set_pub_raw(alg, out, key.data()) {
        return DecodeResult::OK;
    }
    DecodeResult::Error
}

fn ed25519_pub_encode(out: &mut bs::CBB, key: &PKey) -> bool {
    let PKeyData::Ed25519(pub_key) = &key.pkey_data else { return false };
    let (mut spki, mut algorithm, mut key_bitstring) = Default::default();
    // See RFC 8410, section 4.
    if !out.add_asn1(&mut spki, bs::Tag::SEQUENCE)
        || !spki.add_asn1(&mut algorithm, bs::Tag::SEQUENCE)
        || !algorithm.add_asn1_element(bs::Tag::OBJECT, OID_ED25519)
        || !spki.add_asn1(&mut key_bitstring, bs::Tag::BIT_STRING)
        || !key_bitstring.add_u8(0) // padding
        || !key_bitstring.add_bytes(&pub_key[..])
        || !out.flush()
    {
        return false;
    }
    true
}

fn ed25519_size(_: &PKey) -> usize {
    64
}

fn ed25519_bits(_: &PKey) -> usize {
    253
}
