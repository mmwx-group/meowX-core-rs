// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/evp/evp_asn1.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package evp dispatches public key parsing and signature verification by
// algorithm.

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::ec;
use crate::internal::boringssl::crypto::fipsmodule::mldsa;
use crate::internal::boringssl::crypto::rsa;

/// EVP_PKEY_* from include/openssl/evp.h.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyID(pub i32);

impl KeyID {
    /// The type of a key that was never set.
    pub const NONE: KeyID = KeyID(0);
    pub const RSA: KeyID = KeyID(6);
    pub const EC: KeyID = KeyID(408);
    pub const ED25519: KeyID = KeyID(949);
    pub const MLDSA44: KeyID = KeyID(967);
    pub const MLDSA65: KeyID = KeyID(968);
    pub const MLDSA87: KeyID = KeyID(969);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DecodeResult {
    Error,
    OK,
    Unsupported,
}

/// The SPKI decoder selects an ASN.1 method and, for EC, a named group.
/// A verification context takes its operation method from the decoded key.
pub struct PKeyAlgorithm {
    pub(super) method: &'static PKeyAsn1Method,
    pub(super) group: Option<&'static ec::Group>,
}

pub(super) struct PKeyAsn1Method {
    pub(super) id: KeyID,
    pub(super) oid: &'static [u8],
    pub(super) pkey_method: Option<&'static PKeyMethod>,
    pub(super) pub_decode:
        Option<fn(&PKeyAlgorithm, &mut PKey, &mut bs::CBS<'_>, &mut bs::CBS<'_>) -> DecodeResult>,
    pub(super) pub_encode: Option<fn(&mut bs::CBB, &PKey) -> bool>,
    pub(super) pkey_size: Option<fn(&PKey) -> usize>,
    pub(super) pkey_bits: Option<fn(&PKey) -> usize>,
    pub(super) ml_dsa: MLDSATraits,
}

/// PKeyData represents the single type-specific pointer in EvpPkey.
/// set0 replaces the entire value when installing a key.
#[derive(Clone, Default)]
pub enum PKeyData {
    #[default]
    None,
    RSA(Arc<rsa::PublicKey>),
    EC(Arc<ec::PublicKey>),
    Ed25519(Arc<[u8; 32]>),
    MLDSA(Arc<mldsa::PublicKey>),
}

/// PKey is a public key. It does not change once the parser returned it. Clones
/// share the key material and can be sent to other threads.
#[derive(Clone, Default)]
pub struct PKey {
    pub(super) pkey_data: PKeyData,
    pub(super) ameth: Option<&'static PKeyAsn1Method>,
}

impl PKey {
    /// Go reads the embedded `pkeyData` fields, such as `key.Ed25519`, instead.
    pub fn data(&self) -> &PKeyData {
        &self.pkey_data
    }
}

pub fn pkey_from_subject_public_key_info(input: &[u8], algs: &[&PKeyAlgorithm]) -> Option<PKey> {
    let mut cbs = bs::CBS::new(input);
    let (mut spki, mut algorithm, mut oid, mut key) = Default::default();
    if !cbs.get_asn1(&mut spki, bs::Tag::SEQUENCE)
        || !spki.get_asn1(&mut algorithm, bs::Tag::SEQUENCE)
        || !algorithm.get_asn1(&mut oid, bs::Tag::OBJECT)
        || !spki.get_asn1(&mut key, bs::Tag::BIT_STRING)
        || spki.len() != 0
        || cbs.len() != 0
    {
        return None;
    }
    let mut ret = PKey::default();
    for alg in algs {
        let Some(pub_decode) = alg.method.pub_decode else { continue };
        if alg.method.oid != oid.data() {
            continue;
        }
        // Every key type we support encodes the key as a byte string with the same
        // conversion to BIT STRING, so perform that common conversion ahead of
        // time, but only after the OID is recognized as supported.
        let mut key_bytes = key;
        let mut padding = 0u8;
        if !key_bytes.get_u8(&mut padding) || padding != 0 {
            return None;
        }
        let mut params = algorithm;
        match pub_decode(alg, &mut ret, &mut params, &mut key_bytes) {
            DecodeResult::Error => return None,
            DecodeResult::OK => return Some(ret),
            DecodeResult::Unsupported => continue,
        }
    }
    None
}

pub fn marshal_public_key(b: &mut bs::CBB, key: &PKey) -> bool {
    let Some(PKeyAsn1Method { pub_encode: Some(pub_encode), .. }) = key.ameth else {
        return false;
    };
    if let PKeyData::None = key.pkey_data {
        return false;
    }
    pub_encode(b, key)
}

/// GetDefaultEVPAlgorithms in crypto/evp/internal.h, restricted to the SPKI
/// algorithms in the TLS peer and PKI paths. The PKI signature verifier passes
/// its own narrower list to `pkey_from_subject_public_key_info`.
fn get_default_evp_algorithms() -> [&'static PKeyAlgorithm; 8] {
    [&EC_P256, &EC_P384, &EC_P521, &ED25519, &RSA, &MLDSA44, &MLDSA65, &MLDSA87]
}

/// Parses the SubjectPublicKeyInfo at the front of `input` and advances past it.
pub fn parse_public_key(input: &mut bs::CBS<'_>) -> Option<PKey> {
    let mut elem = bs::CBS::default();
    if !input.get_asn1_element(&mut elem, bs::Tag::SEQUENCE) {
        return None;
    }
    let algs = get_default_evp_algorithms();
    pkey_from_subject_public_key_info(elem.data(), &algs)
}
