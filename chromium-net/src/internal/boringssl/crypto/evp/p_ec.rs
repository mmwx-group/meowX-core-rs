// Copyright 2006-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/evp/p_ec.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::bn::bn_num_bits;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::digest::NID;
use crate::internal::boringssl::crypto::ec;
use crate::internal::boringssl::crypto::ecdsa;

// 1.2.840.10045.2.1
const OID_EC_PUBLIC_KEY: &[u8] = b"\x2a\x86\x48\xce\x3d\x02\x01";

static EC_METHOD: PKeyMethod = PKeyMethod {
    pkey_id: KeyID::EC,
    init: None,
    verify: Some(PKeyContext::pkey_ec_verify),
    verify_message: None,
    ctrl: Some(PKeyContext::pkey_ec_ctrl),
};
static EC_ASN1_METHOD: PKeyAsn1Method = PKeyAsn1Method {
    id: KeyID::EC,
    oid: OID_EC_PUBLIC_KEY,
    pkey_method: Some(&EC_METHOD),
    pub_decode: Some(ec_key_pub_decode),
    pub_encode: Some(ec_key_pub_encode),
    pkey_size: Some(int_ec_size),
    pkey_bits: Some(ec_bits),
    ml_dsa: MLDSATraits::NONE,
};
pub static EC_P256: PKeyAlgorithm = PKeyAlgorithm { method: &EC_ASN1_METHOD, group: Some(&ec::P256) };
pub static EC_P384: PKeyAlgorithm = PKeyAlgorithm { method: &EC_ASN1_METHOD, group: Some(&ec::P384) };
pub static EC_P521: PKeyAlgorithm = PKeyAlgorithm { method: &EC_ASN1_METHOD, group: Some(&ec::P521) };

fn ec_key_pub_encode(out: &mut bs::CBB, key: &PKey) -> bool {
    let PKeyData::EC(ec_key) = &key.pkey_data else { return false };
    let Some(group) = ec_key.group else { return false };
    let (mut spki, mut algorithm, mut key_bitstring) = Default::default();
    // See RFC 5480, section 2.
    if !out.add_asn1(&mut spki, bs::Tag::SEQUENCE)
        || !spki.add_asn1(&mut algorithm, bs::Tag::SEQUENCE)
        || !algorithm.add_asn1_element(bs::Tag::OBJECT, OID_EC_PUBLIC_KEY)
        || !ec::marshal_curve_name(&mut algorithm, group)
        || !spki.add_asn1(&mut key_bitstring, bs::Tag::BIT_STRING)
        || !key_bitstring.add_u8(0) // padding
        || !ec::point_to_cbb(&mut key_bitstring, ec_key)
        || !out.flush()
    {
        return false;
    }
    true
}

fn ec_key_pub_decode(
    alg: &PKeyAlgorithm,
    out: &mut PKey,
    params: &mut bs::CBS<'_>,
    key: &mut bs::CBS<'_>,
) -> DecodeResult {
    // See RFC 5480, section 2.
    let Some(alg_group) = alg.group else {
        return DecodeResult::Unsupported;
    };
    let (group, unknown) = ec::parse_curve_name(params, &[alg_group]);
    if group.is_none() {
        if unknown {
            return DecodeResult::Unsupported;
        }
        return DecodeResult::Error;
    }
    if params.len() != 0 {
        return DecodeResult::Error;
    }
    // EC_KEY_oct2key sets the public point without changing the default
    // EC_KEY conversion form, even for a compressed input point.
    let mut pub_key =
        ec::PublicKey { group, conv_form: ec::POINT_CONVERSION_UNCOMPRESSED, ..Default::default() };
    if !ec::oct_to_key(&mut pub_key, key.data()) {
        return DecodeResult::Error;
    }
    out.assign_ec_key(alg.method, Arc::new(pub_key));
    DecodeResult::OK
}

fn int_ec_size(key: &PKey) -> usize {
    let PKeyData::EC(ec_key) = &key.pkey_data else { return 0 };
    ecdsa::size(ec_key)
}

fn ec_bits(key: &PKey) -> usize {
    let PKeyData::EC(ec_key) = &key.pkey_data else { return 0 };
    let Some(group) = ec_key.group else { return 0 };
    bn_num_bits(&group.params().n) as usize
}

impl PKeyContext {
    fn pkey_ec_verify(&self, sig: &[u8], tbs: &[u8]) -> bool {
        let PKeyData::EC(ec_key) = &self.key.pkey_data else { return false };
        ecdsa::verify(tbs, sig, ec_key)
    }

    fn pkey_ec_ctrl(&mut self, cmd: PKeyControl, _: i32, md: NID) -> bool {
        if cmd != PKeyControl::MD {
            return false;
        }
        if md != NID::SHA1 && md != NID::SHA224 && md != NID::SHA256 && md != NID::SHA384 && md != NID::SHA512 {
            return false;
        }
        self.md = md;
        true
    }
}

impl PKey {
    pub(super) fn assign_ec_key(&mut self, method: &'static PKeyAsn1Method, pub_key: Arc<ec::PublicKey>) {
        self.set0(method, PKeyData::EC(pub_key));
    }

    fn get0_ec_key(&self) -> Option<&ec::PublicKey> {
        if self.id() != KeyID::EC {
            return None;
        }
        match &self.pkey_data {
            PKeyData::EC(ec_key) => Some(ec_key),
            _ => None,
        }
    }

    /// The named group object represents the curve NID. `None` is NID_undef.
    pub fn get_ec_curve_nid(&self) -> Option<&'static ec::Group> {
        self.get0_ec_key()?.group
    }

    /// Zero if this is not an EC key.
    pub fn get_ec_point_conv_form(&self) -> u8 {
        let Some(ec_key) = self.get0_ec_key() else { return 0 };
        ec_key.conv_form
    }
}
