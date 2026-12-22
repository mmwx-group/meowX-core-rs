// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/ssl_privkey.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::digest::{self, NID};
use crate::internal::boringssl::crypto::ec;
use crate::internal::boringssl::crypto::evp::{self, KeyID};
use crate::internal::boringssl::crypto::rsa;

pub(super) const SIGN_RSA_PKCS1_MD5_SHA1: u16 = 0xff01;

pub const SIGN_RSA_PKCS1_SHA1: u16 = 0x0201;
pub const SIGN_RSA_PKCS1_SHA256: u16 = 0x0401;
pub const SIGN_RSA_PKCS1_SHA384: u16 = 0x0501;
pub const SIGN_RSA_PKCS1_SHA512: u16 = 0x0601;
pub const SIGN_ECDSA_P256_SHA256: u16 = 0x0403;
pub const SIGN_ECDSA_P384_SHA384: u16 = 0x0503;
pub const SIGN_ECDSA_P521_SHA512: u16 = 0x0603;
pub const SIGN_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
pub const SIGN_RSA_PSS_RSAE_SHA384: u16 = 0x0805;
pub const SIGN_RSA_PSS_RSAE_SHA512: u16 = 0x0806;
pub const SIGN_MLDSA44: u16 = 0x0904;
pub const SIGN_MLDSA65: u16 = 0x0905;
pub const SIGN_MLDSA87: u16 = 0x0906;

pub(super) struct SignatureAlgorithm {
    pub(super) sigalg: u16,
    pub(super) key_type: KeyID,
    pub(super) curve: Option<&'static ec::Group>,
    pub(super) md: NID,
    pub(super) is_rsa_pss: bool,
    pub(super) tls12_ok: bool,
    pub(super) tls13_ok: bool,
}

const fn algorithm(
    sigalg: u16,
    key_type: KeyID,
    curve: Option<&'static ec::Group>,
    md: NID,
    is_rsa_pss: bool,
    tls12_ok: bool,
    tls13_ok: bool,
) -> SignatureAlgorithm {
    SignatureAlgorithm { sigalg, key_type, curve, md, is_rsa_pss, tls12_ok, tls13_ok }
}

/// kSignatureAlgorithms restricted to the algorithms enabled by the two
/// client contexts. Neither advertises Ed25519 or legacy client signatures.
#[rustfmt::skip]
pub(super) static SIGNATURE_ALGORITHMS: [SignatureAlgorithm; 13] = [
    algorithm(SIGN_RSA_PKCS1_SHA1, KeyID::RSA, None, NID::SHA1, false, true, false),
    algorithm(SIGN_RSA_PKCS1_SHA256, KeyID::RSA, None, NID::SHA256, false, true, false),
    algorithm(SIGN_RSA_PKCS1_SHA384, KeyID::RSA, None, NID::SHA384, false, true, false),
    algorithm(SIGN_RSA_PKCS1_SHA512, KeyID::RSA, None, NID::SHA512, false, true, false),
    algorithm(SIGN_RSA_PSS_RSAE_SHA256, KeyID::RSA, None, NID::SHA256, true, true, true),
    algorithm(SIGN_RSA_PSS_RSAE_SHA384, KeyID::RSA, None, NID::SHA384, true, true, true),
    algorithm(SIGN_RSA_PSS_RSAE_SHA512, KeyID::RSA, None, NID::SHA512, true, true, true),
    algorithm(SIGN_ECDSA_P256_SHA256, KeyID::EC, Some(&ec::P256), NID::SHA256, false, true, true),
    algorithm(SIGN_ECDSA_P384_SHA384, KeyID::EC, Some(&ec::P384), NID::SHA384, false, true, true),
    algorithm(SIGN_ECDSA_P521_SHA512, KeyID::EC, Some(&ec::P521), NID::SHA512, false, true, true),
    algorithm(SIGN_MLDSA44, KeyID::MLDSA44, None, NID::UNDEF, false, false, true),
    algorithm(SIGN_MLDSA65, KeyID::MLDSA65, None, NID::UNDEF, false, false, true),
    algorithm(SIGN_MLDSA87, KeyID::MLDSA87, None, NID::UNDEF, false, false, true),
];

pub(super) fn get_signature_algorithm(id: u16) -> Option<&'static SignatureAlgorithm> {
    SIGNATURE_ALGORITHMS.iter().find(|alg| alg.sigalg == id)
}

pub(super) fn parse_peer_subject_public_key_info(spki: &[u8]) -> Option<evp::PKey> {
    evp::pkey_from_subject_public_key_info(
        spki,
        &[
            &evp::RSA,
            &evp::EC_P256,
            &evp::EC_P384,
            &evp::EC_P521,
            &evp::ED25519,
            &evp::MLDSA44,
            &evp::MLDSA65,
            &evp::MLDSA87,
        ],
    )
}

/// Without a key this is false.
pub(super) fn pkey_supports_algorithm(version: u16, key: Option<&evp::PKey>, id: u16) -> bool {
    let (Some(alg), Some(key)) = (get_signature_algorithm(id), key) else {
        return false;
    };
    if key.id() != alg.key_type {
        return false;
    }
    if alg.is_rsa_pss && key.size() < 2 * digest::size(alg.md) + 2 {
        return false;
    }
    if version >= TLS13 {
        if !alg.tls13_ok {
            return false;
        }
        if alg.key_type == KeyID::EC && (alg.curve.is_none() || key.get_ec_curve_nid() != alg.curve) {
            return false;
        }
    } else if !alg.tls12_ok {
        return false;
    }
    true
}

pub(super) fn setup_ctx(version: u16, ctx: &mut evp::MDContext, key: Option<&evp::PKey>, id: u16) -> bool {
    if !pkey_supports_algorithm(version, key, id) {
        return false;
    }
    let (Some(alg), Some(key)) = (get_signature_algorithm(id), key) else {
        return false;
    };
    if !ctx.digest_verify_init(alg.md, key) {
        return false;
    }
    if alg.is_rsa_pss {
        let Some(pctx) = ctx.pkey_context() else {
            return false;
        };
        if !pctx.set_rsa_padding(rsa::PKCS1_PSS_PADDING)
            || !pctx.set_rsa_pss_salt_len(rsa::PSS_SALT_LEN_DIGEST)
        {
            return false;
        }
    }
    true
}

pub(super) fn public_key_verify(
    version: u16,
    signature: &[u8],
    id: u16,
    key: Option<&evp::PKey>,
    in_: &[u8],
) -> bool {
    let mut ctx = evp::MDContext::default();
    setup_ctx(version, &mut ctx, key, id) && ctx.digest_verify(signature, in_)
}

pub(super) fn sig_algs_unique(in_: &[u16]) -> Result<(), Error> {
    let mut sig_algs = in_.to_vec();
    sig_algs.sort_unstable();
    if sig_algs.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(SSL_R_DUPLICATE_SIGNATURE_ALGORITHM.into());
    }
    Ok(())
}

pub(super) fn set_sig_alg_prefs(out: &mut Vec<u16>, prefs: &[u16]) -> Result<(), Error> {
    sig_algs_unique(prefs)?;
    let mut filtered = Vec::with_capacity(prefs.len());
    for &pref in prefs {
        if pref == SIGN_RSA_PKCS1_MD5_SHA1 {
            continue;
        }
        if get_signature_algorithm(pref).is_none() {
            return Err(SSL_R_INVALID_SIGNATURE_ALGORITHM.into());
        }
        filtered.push(pref);
    }
    if !prefs.is_empty() && filtered.is_empty() {
        return Err(SSL_R_INVALID_SIGNATURE_ALGORITHM.into());
    }
    *out = filtered;
    Ok(())
}

impl Config {
    pub fn set_verify_algorithm_prefs(&mut self, prefs: &[u16]) -> Result<(), Error> {
        set_sig_alg_prefs(&mut self.verify_sig_algs, prefs)
    }
}
