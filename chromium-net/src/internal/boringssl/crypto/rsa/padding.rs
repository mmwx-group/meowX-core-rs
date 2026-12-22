// Copyright 2005-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/rsa/padding.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::digest::{self, NID};

/// Selects a salt as long as the digest.
pub const PSS_SALT_LEN_DIGEST: i32 = -1;
/// Accepts any salt length when verifying.
pub const PSS_SALT_LEN_AUTO: i32 = -2;

pub(super) fn padding_check_pkcs1_type1(out: &mut [u8], out_len: &mut usize, from: &[u8]) -> bool {
    if from.len() < 2 {
        return false;
    }
    // Check the header byte.
    if from[0] != 0 || from[1] != 1 {
        return false;
    }
    // Scan over padded data, looking for the 00.
    let mut pad = 2;
    while pad < from.len() {
        if from[pad] == 0 {
            break;
        }
        if from[pad] != 0xff {
            return false;
        }
        pad += 1;
    }
    if pad == from.len() {
        return false;
    }
    if pad < 2 + 8 {
        return false;
    }
    // Skip over the 00.
    pad += 1;
    if from.len() - pad > out.len() {
        return false;
    }
    out[..from.len() - pad].copy_from_slice(&from[pad..]);
    *out_len = from.len() - pad;
    true
}

pub fn pkcs1_mgf1(out: &mut [u8], seed: &[u8], md: NID) -> bool {
    let mut out = out;
    let mut ctx = digest::Context::default();
    let md_len = digest::size(md);
    if md_len == 0 {
        return false;
    }
    let mut i: u32 = 0;
    while !out.is_empty() {
        let counter = i.to_be_bytes();
        if !ctx.init_ex(md) || !ctx.update(seed) || !ctx.update(&counter) {
            return false;
        }
        if md_len <= out.len() {
            if !ctx.final_ex(out, None) {
                return false;
            }
            out = &mut out[md_len..];
        } else {
            let mut tail = [0u8; digest::MAX_MD_SIZE];
            if !ctx.final_ex(&mut tail, None) {
                return false;
            }
            out.copy_from_slice(&tail[..out.len()]);
            out = &mut [];
        }
        i = i.wrapping_add(1);
    }
    true
}

/// `mgf1_md` may be `NID::UNDEF`, which selects `md`.
pub fn verify_pkcs1_pss_mgf1(
    key: &PublicKey,
    m_hash: &[u8],
    md: NID,
    mgf1_md: NID,
    em: &[u8],
    salt_len: i32,
) -> bool {
    let (mut mgf1_md, mut em, mut salt_len) = (mgf1_md, em, salt_len);
    if mgf1_md == NID::UNDEF {
        mgf1_md = md;
    }
    let mut ctx = digest::Context::default();
    let h_len = digest::size(md);
    if h_len == 0 || m_hash.len() != h_len {
        return false;
    }
    match salt_len {
        PSS_SALT_LEN_DIGEST => salt_len = h_len as i32,
        // Leave `salt_len` negative, which will trigger the logic below to recover
        // and allow any salt length.
        PSS_SALT_LEN_AUTO => {}
        _ => {
            // Other negative values are reserved.
            if salt_len < 0 {
                return false;
            }
        }
    }
    let ms_bits = (key.bits().wrapping_sub(1) & 7) as u32;
    let mut em_len = key.size();
    if em.len() != em_len || em_len == 0 {
        return false;
    }
    if em[0] & (0xffu8 << ms_bits) != 0 {
        return false;
    }
    if ms_bits == 0 {
        em = &em[1..];
        em_len -= 1;
    }
    // `salt_len` may be negative for the non-standard salt length recovery mode.
    if em_len < h_len + 2 || (salt_len >= 0 && salt_len as usize > em_len - h_len - 2) {
        return false;
    }
    if em[em_len - 1] != 0xbc {
        return false;
    }
    let masked_db_len = em_len - h_len - 1;
    let h = &em[masked_db_len..em_len - 1];
    let mut db = vec![0u8; masked_db_len];
    if !pkcs1_mgf1(&mut db, h, mgf1_md) {
        return false;
    }
    for i in 0..db.len() {
        db[i] ^= em[i];
    }
    if ms_bits != 0 {
        db[0] &= 0xffu8 >> (8 - ms_bits);
    }
    // This step differs slightly from EMSA-PSS-VERIFY (RFC 8017) step 10 because
    // it accepts a non-standard salt recovery flow. DB should be some number of
    // zeros, a one, then the salt.
    let mut salt_start = 0;
    while db[salt_start] == 0 && salt_start < masked_db_len - 1 {
        salt_start += 1;
    }
    if db[salt_start] != 1 {
        return false;
    }
    salt_start += 1;
    // If a salt length was specified, check it matches.
    if salt_len >= 0 && masked_db_len - salt_start != salt_len as usize {
        return false;
    }
    let mut h_prime = [0u8; digest::MAX_MD_SIZE];
    let zeros = [0u8; 8];
    if !ctx.init_ex(md)
        || !ctx.update(&zeros)
        || !ctx.update(m_hash)
        || !ctx.update(&db[salt_start..])
        || !ctx.final_ex(&mut h_prime, None)
    {
        return false;
    }
    if h_prime[..h_len] != *h {
        return false;
    }
    true
}
