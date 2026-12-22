// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/rsa/rsa.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package rsa parses RSA public keys and implements the client RSA operations.

use super::*;
use crate::internal::boringssl::crypto::bn::*;
use crate::internal::boringssl::crypto::digest::{self, NID};

impl PublicKey {
    /// bits returns the size of the modulus in bits, or zero if there is none.
    pub fn bits(&self) -> usize {
        self.n.as_ref().map_or(0, |n| bn_num_bits(n) as usize)
    }

    /// size returns the size of the modulus, and of a signature or ciphertext, in
    /// bytes. It is zero if there is no modulus.
    pub fn size(&self) -> usize {
        self.n.as_ref().map_or(0, num_bytes)
    }
}

const SSL_SIG_LENGTH: usize = 36;

struct Pkcs1SigPrefix {
    /// nid identifies the hash function.
    nid: NID,
    /// hash_len is the expected length of the hash function.
    hash_len: usize,
    /// prefix is the DER encoding of the DigestInfo up to the digest.
    prefix: &'static [u8],
}

static PKCS1_SIG_PREFIXES: [Pkcs1SigPrefix; 6] = [
    Pkcs1SigPrefix {
        nid: NID::MD5,
        hash_len: 16,
        prefix: b"\x30\x20\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x05\x05\x00\x04\x10",
    },
    Pkcs1SigPrefix {
        nid: NID::SHA1,
        hash_len: 20,
        prefix: b"\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14",
    },
    Pkcs1SigPrefix {
        nid: NID::SHA224,
        hash_len: 28,
        prefix: b"\x30\x2d\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x04\x05\x00\x04\x1c",
    },
    Pkcs1SigPrefix {
        nid: NID::SHA256,
        hash_len: 32,
        prefix: b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20",
    },
    Pkcs1SigPrefix {
        nid: NID::SHA384,
        hash_len: 48,
        prefix: b"\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30",
    },
    Pkcs1SigPrefix {
        nid: NID::SHA512,
        hash_len: 64,
        prefix: b"\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40",
    },
];

fn check_digest_size(nid: NID, digest_len: usize) -> bool {
    if nid == NID::MD5SHA1 {
        if digest_len != SSL_SIG_LENGTH {
            return false;
        }
        return true;
    }
    for sig_prefix in &PKCS1_SIG_PREFIXES {
        if sig_prefix.nid == nid {
            if digest_len != sig_prefix.hash_len {
                return false;
            }
            return true;
        }
    }
    false
}

pub fn add_pkcs1_prefix(nid: NID, hash: &[u8]) -> Option<Vec<u8>> {
    if !check_digest_size(nid, hash.len()) {
        return None;
    }
    if nid == NID::MD5SHA1 {
        // The length should already have been checked.
        return Some(hash.to_vec());
    }
    for sig_prefix in &PKCS1_SIG_PREFIXES {
        if sig_prefix.nid != nid {
            continue;
        }
        return Some([sig_prefix.prefix, hash].concat());
    }
    None
}

fn verify_no_self_test(nid: NID, hash: &[u8], sig: &[u8], key: &PublicKey) -> bool {
    if key.n.is_none() || key.e.is_none() {
        return false;
    }
    let rsa_size = key.size();
    if nid == NID::MD5SHA1 && hash.len() != SSL_SIG_LENGTH {
        return false;
    }
    let mut buf = vec![0u8; rsa_size];
    let mut n = 0;
    if !verify_raw_no_self_test(key, &mut n, &mut buf, sig, PKCS1_PADDING) {
        return false;
    }
    let Some(signed_msg) = add_pkcs1_prefix(nid, hash) else {
        return false;
    };
    // Check that no other information follows the hash value (FIPS 186-5 Section
    // 5.4) and it matches the expected hash.
    if buf[..n] != signed_msg[..] {
        return false;
    }
    true
}

pub fn verify(nid: NID, hash: &[u8], sig: &[u8], key: &PublicKey) -> bool {
    verify_no_self_test(nid, hash, sig, key)
}

/// `mgf1_md` may be `NID::UNDEF`, which selects `md`.
pub fn verify_pss_mgf1(
    key: &PublicKey,
    hash: &[u8],
    md: NID,
    mgf1_md: NID,
    salt_len: i32,
    sig: &[u8],
) -> bool {
    let md_size = digest::size(md);
    if md_size == 0 || hash.len() != md_size {
        return false;
    }
    if key.n.is_none() {
        return false;
    }
    let mut em_len = key.size();
    let mut em = vec![0u8; em_len];
    if !verify_raw(key, &mut em_len, &mut em, sig, NO_PADDING) {
        return false;
    }
    if em_len != key.size() {
        return false;
    }
    verify_pkcs1_pss_mgf1(key, hash, md, mgf1_md, &em, salt_len)
}
