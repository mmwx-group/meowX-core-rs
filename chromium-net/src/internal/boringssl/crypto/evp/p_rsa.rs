// Copyright 2006-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/evp/p_rsa.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::digest::NID;
use crate::internal::boringssl::crypto::internal::crypto_memcmp;
use crate::internal::boringssl::crypto::rsa;

// 1.2.840.113549.1.1.1
const OID_RSA_ENCRYPTION: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";

static RSA_METHOD: PKeyMethod = PKeyMethod {
    pkey_id: KeyID::RSA,
    init: Some(PKeyContext::pkey_rsa_init),
    verify: Some(PKeyContext::pkey_rsa_verify),
    verify_message: None,
    ctrl: Some(PKeyContext::pkey_rsa_ctrl),
};
static RSA_ASN1_METHOD: PKeyAsn1Method = PKeyAsn1Method {
    id: KeyID::RSA,
    oid: OID_RSA_ENCRYPTION,
    pkey_method: Some(&RSA_METHOD),
    pub_decode: Some(rsa_pub_decode),
    pub_encode: Some(rsa_pub_encode),
    pkey_size: Some(int_rsa_size),
    pkey_bits: Some(rsa_bits),
    ml_dsa: MLDSATraits::NONE,
};
pub static RSA: PKeyAlgorithm = PKeyAlgorithm { method: &RSA_ASN1_METHOD, group: None };

fn rsa_pub_encode(out: &mut bs::CBB, key: &PKey) -> bool {
    let PKeyData::RSA(rsa_key) = &key.pkey_data else { return false };
    // See RFC 3279, section 2.3.1.
    let (mut spki, mut algorithm, mut null, mut key_bitstring) = Default::default();
    if !out.add_asn1(&mut spki, bs::Tag::SEQUENCE)
        || !spki.add_asn1(&mut algorithm, bs::Tag::SEQUENCE)
        || !algorithm.add_asn1_element(bs::Tag::OBJECT, OID_RSA_ENCRYPTION)
        || !algorithm.add_asn1(&mut null, bs::Tag::NULL)
        || !spki.add_asn1(&mut key_bitstring, bs::Tag::BIT_STRING)
        || !key_bitstring.add_u8(0) // padding
        || !rsa::marshal_public_key(&mut key_bitstring, rsa_key)
        || !out.flush()
    {
        return false;
    }
    true
}

fn rsa_pub_decode(
    alg: &PKeyAlgorithm,
    out: &mut PKey,
    params: &mut bs::CBS<'_>,
    key: &mut bs::CBS<'_>,
) -> DecodeResult {
    // See RFC 3279, section 2.3.1.

    // The parameters must be NULL.
    let mut null = bs::CBS::default();
    if !params.get_asn1(&mut null, bs::Tag::NULL) || null.len() != 0 || params.len() != 0 {
        return DecodeResult::Error;
    }
    let Some(pub_key) = rsa::public_key_from_bytes(key.data()) else {
        return DecodeResult::Error;
    };
    out.assign_rsa(alg.method, Arc::new(pub_key));
    DecodeResult::OK
}

fn int_rsa_size(key: &PKey) -> usize {
    let PKeyData::RSA(rsa_key) = &key.pkey_data else { return 0 };
    rsa_key.size()
}

fn rsa_bits(key: &PKey) -> usize {
    let PKeyData::RSA(rsa_key) = &key.pkey_data else { return 0 };
    rsa_key.bits()
}

fn check_padding_md(md: NID, padding: rsa::Padding) -> bool {
    if md == NID::UNDEF {
        return true;
    }
    if padding == rsa::NO_PADDING {
        return false;
    }
    true
}

fn is_known_padding(mode: rsa::Padding) -> bool {
    match mode {
        rsa::PKCS1_PADDING | rsa::NO_PADDING | rsa::PKCS1_OAEP_PADDING | rsa::PKCS1_PSS_PADDING => true,
        _ => false,
    }
}

impl PKeyContext {
    // Defaults in RSA_PKEY_CTX for the unrestricted rsaEncryption key type.
    fn pkey_rsa_init(&mut self) -> bool {
        self.padding = rsa::PKCS1_PADDING;
        self.salt_len = rsa::PSS_SALT_LEN_DIGEST;
        true
    }

    fn pkey_rsa_verify(&self, sig: &[u8], tbs: &[u8]) -> bool {
        let PKeyData::RSA(key) = &self.key.pkey_data else { return false };
        if self.md != NID::UNDEF {
            return match self.padding {
                rsa::PKCS1_PADDING => rsa::verify(self.md, tbs, sig, key),
                rsa::PKCS1_PSS_PADDING => {
                    rsa::verify_pss_mgf1(key, tbs, self.md, self.mgf1_md, self.salt_len, sig)
                }
                _ => false,
            };
        }
        let mut rs_len = 0;
        let key_len = self.key.size();
        let mut tbuf = vec![0u8; key_len];
        if !rsa::verify_raw(key, &mut rs_len, &mut tbuf, sig, self.padding) {
            return false;
        }
        if rs_len != tbs.len() || crypto_memcmp(tbs, &tbuf[..rs_len]) != 0 {
            return false;
        }
        true
    }

    // pkey_rsa_ctrl for EVP_PKEY_OP_VERIFY and unrestricted RSA keys.
    fn pkey_rsa_ctrl(&mut self, cmd: PKeyControl, p1: i32, md: NID) -> bool {
        match cmd {
            PKeyControl::RSAPadding => {
                let mode = rsa::Padding(p1);
                if !is_known_padding(mode)
                    || !check_padding_md(self.md, mode)
                    || (mode == rsa::PKCS1_PSS_PADDING && self.operation & (OP_SIGN | OP_VERIFY) == 0)
                    || (mode == rsa::PKCS1_OAEP_PADDING && self.operation & OP_TYPE_CRYPT == 0)
                {
                    return false;
                }
                if mode == rsa::PKCS1_OAEP_PADDING && self.md == NID::UNDEF {
                    self.md = NID::SHA1;
                }
                self.padding = mode;
                true
            }
            PKeyControl::RSAPSSSaltLen => {
                if self.padding != rsa::PKCS1_PSS_PADDING {
                    return false;
                }
                // Negative salt lengths are special values.
                if p1 < 0 {
                    if p1 != rsa::PSS_SALT_LEN_DIGEST && p1 != rsa::PSS_SALT_LEN_AUTO {
                        return false;
                    }
                }
                self.salt_len = p1;
                true
            }
            PKeyControl::MD => {
                if !check_padding_md(md, self.padding) {
                    return false;
                }
                self.md = md;
                true
            }
        }
    }

    // The client's RSA public key parser accepts rsaEncryption keys.
    fn rsa_or_rsa_pss_ctrl(&mut self, op_type: PKeyOperation, cmd: PKeyControl, p1: i32) -> bool {
        if self.pmeth.ctrl.is_none() {
            return false;
        }
        if self.pmeth.pkey_id != KeyID::RSA {
            return false;
        }
        self.ctrl(KeyID(-1), op_type, cmd, p1, NID::UNDEF)
    }

    pub fn set_rsa_padding(&mut self, mode: rsa::Padding) -> bool {
        self.rsa_or_rsa_pss_ctrl(-1, PKeyControl::RSAPadding, mode.0)
    }

    /// `n` is a length, `rsa::PSS_SALT_LEN_DIGEST` or `rsa::PSS_SALT_LEN_AUTO`.
    pub fn set_rsa_pss_salt_len(&mut self, n: i32) -> bool {
        self.rsa_or_rsa_pss_ctrl(OP_SIGN | OP_VERIFY, PKeyControl::RSAPSSSaltLen, n)
    }
}

impl PKey {
    pub(super) fn assign_rsa(&mut self, method: &'static PKeyAsn1Method, pub_key: Arc<rsa::PublicKey>) {
        self.set0(method, PKeyData::RSA(pub_key));
    }

    /// This client accepts rsaEncryption keys. RSA-PSS is a signature algorithm,
    /// not an additional SPKI key type in the configured algorithm list.
    pub fn get0_rsa(&self) -> Option<&rsa::PublicKey> {
        if self.id() != KeyID::RSA {
            return None;
        }
        match &self.pkey_data {
            PKeyData::RSA(rsa_key) => Some(rsa_key),
            _ => None,
        }
    }
}
