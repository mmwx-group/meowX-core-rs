// Copyright 2025 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/evp/p_mldsa.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::fipsmodule::mldsa;

pub(super) struct MLDSATraits {
    k: usize,
    public_key_bytes: usize,
    signature_bytes: usize,
}

impl MLDSATraits {
    /// For the methods of other key types.
    pub(super) const NONE: MLDSATraits = MLDSATraits { k: 0, public_key_bytes: 0, signature_bytes: 0 };
}

const fn ml_dsa_method(id: KeyID) -> PKeyMethod {
    PKeyMethod {
        pkey_id: id,
        init: None,
        verify: None,
        verify_message: Some(PKeyContext::ml_dsa_verify_message),
        ctrl: None,
    }
}

const fn ml_dsa_asn1_method(
    id: KeyID,
    oid: &'static [u8],
    pkey_method: &'static PKeyMethod,
    ml_dsa: MLDSATraits,
) -> PKeyAsn1Method {
    PKeyAsn1Method {
        id,
        oid,
        pkey_method: Some(pkey_method),
        pub_decode: Some(ml_dsa_decode_public),
        pub_encode: Some(ml_dsa_encode_public),
        pkey_size: Some(ml_dsa_pkey_size),
        pkey_bits: Some(ml_dsa_pkey_bits),
        ml_dsa,
    }
}

static MLDSA44_METHOD: PKeyMethod = ml_dsa_method(KeyID::MLDSA44);
static MLDSA65_METHOD: PKeyMethod = ml_dsa_method(KeyID::MLDSA65);
static MLDSA87_METHOD: PKeyMethod = ml_dsa_method(KeyID::MLDSA87);

// 2.16.840.1.101.3.4.3.17
static MLDSA44_ASN1_METHOD: PKeyAsn1Method = ml_dsa_asn1_method(
    KeyID::MLDSA44,
    b"\x60\x86\x48\x01\x65\x03\x04\x03\x11",
    &MLDSA44_METHOD,
    MLDSATraits {
        k: 4,
        public_key_bytes: mldsa::PUBLIC_KEY_BYTES_44,
        signature_bytes: mldsa::SIGNATURE_BYTES_44,
    },
);
// 2.16.840.1.101.3.4.3.18
static MLDSA65_ASN1_METHOD: PKeyAsn1Method = ml_dsa_asn1_method(
    KeyID::MLDSA65,
    b"\x60\x86\x48\x01\x65\x03\x04\x03\x12",
    &MLDSA65_METHOD,
    MLDSATraits {
        k: 6,
        public_key_bytes: mldsa::PUBLIC_KEY_BYTES_65,
        signature_bytes: mldsa::SIGNATURE_BYTES_65,
    },
);
// 2.16.840.1.101.3.4.3.19
static MLDSA87_ASN1_METHOD: PKeyAsn1Method = ml_dsa_asn1_method(
    KeyID::MLDSA87,
    b"\x60\x86\x48\x01\x65\x03\x04\x03\x13",
    &MLDSA87_METHOD,
    MLDSATraits {
        k: 8,
        public_key_bytes: mldsa::PUBLIC_KEY_BYTES_87,
        signature_bytes: mldsa::SIGNATURE_BYTES_87,
    },
);

pub static MLDSA44: PKeyAlgorithm = PKeyAlgorithm { method: &MLDSA44_ASN1_METHOD, group: None };
pub static MLDSA65: PKeyAlgorithm = PKeyAlgorithm { method: &MLDSA65_ASN1_METHOD, group: None };
pub static MLDSA87: PKeyAlgorithm = PKeyAlgorithm { method: &MLDSA87_ASN1_METHOD, group: None };

fn ml_dsa_set_raw_public(alg: &PKeyAlgorithm, out: &mut PKey, input: &[u8]) -> bool {
    let mut pub_key = mldsa::PublicKey::new();
    let mut c = bs::CBS::new(input);
    if !mldsa::parse_public_key(&mut pub_key, &mut c, alg.method.ml_dsa.k) || c.len() != 0 {
        return false;
    }
    out.set0(alg.method, PKeyData::MLDSA(Arc::new(pub_key)));
    true
}

fn ml_dsa_decode_public(
    alg: &PKeyAlgorithm,
    out: &mut PKey,
    params: &mut bs::CBS<'_>,
    key: &mut bs::CBS<'_>,
) -> DecodeResult {
    // The parameters must be omitted. See RFC 9881, Section 2.
    if params.len() != 0 {
        return DecodeResult::Error;
    }
    if ml_dsa_set_raw_public(alg, out, key.data()) {
        return DecodeResult::OK;
    }
    DecodeResult::Error
}

fn ml_dsa_encode_public(out: &mut bs::CBB, key: &PKey) -> bool {
    let (PKeyData::MLDSA(pub_key), Some(ameth)) = (&key.pkey_data, key.ameth) else { return false };
    let (mut spki, mut algorithm, mut key_bitstring) = Default::default();
    // See RFC 9881, Sections 2 and 4.
    if !out.add_asn1(&mut spki, bs::Tag::SEQUENCE)
        || !spki.add_asn1(&mut algorithm, bs::Tag::SEQUENCE)
        || !algorithm.add_asn1_element(bs::Tag::OBJECT, ameth.oid)
        || !spki.add_asn1(&mut key_bitstring, bs::Tag::BIT_STRING)
        || !key_bitstring.add_u8(0) // padding
        || !mldsa::marshal_public_key(&mut key_bitstring, pub_key)
        || !out.flush()
    {
        return false;
    }
    true
}

fn ml_dsa_pkey_size(key: &PKey) -> usize {
    key.ameth.map_or(0, |ameth| ameth.ml_dsa.signature_bytes)
}

fn ml_dsa_pkey_bits(key: &PKey) -> usize {
    key.ameth.map_or(0, |ameth| ameth.ml_dsa.public_key_bytes * 8)
}

impl PKeyContext {
    fn ml_dsa_verify_message(&self, sig: &[u8], tbs: &[u8]) -> bool {
        let PKeyData::MLDSA(pub_key) = &self.key.pkey_data else { return false };
        mldsa::verify(pub_key, sig, tbs, &[])
    }
}
