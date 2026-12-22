// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of ssl/ssl_cipher.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::digest::NID;
use crate::internal::boringssl::crypto::fipsmodule::sha::SHA_DIGEST_LENGTH;
use crate::internal::boringssl::crypto::{aead, evp};

pub(super) type KeyExchange = u32;
pub(super) type AuthType = u32;
pub(super) type CipherType = u32;
pub(super) type CipherMAC = u32;
pub(super) type HandshakeMAC = u32;

pub(super) const K_RSA: KeyExchange = 1 << 0;
pub(super) const K_ECDHE: KeyExchange = 1 << 1;
pub(super) const K_PSK: KeyExchange = 1 << 2;
pub(super) const K_GENERIC: KeyExchange = 1 << 3;

pub(super) const A_RSA_SIGN: AuthType = 1 << 0;
pub(super) const A_RSA_DECRYPT: AuthType = 1 << 1;
pub(super) const A_ECDSA: AuthType = 1 << 2;
pub(super) const A_PSK: AuthType = 1 << 3;
pub(super) const A_GENERIC: AuthType = 1 << 4;
pub(super) const A_CERT: AuthType = A_RSA_SIGN | A_RSA_DECRYPT | A_ECDSA;

pub(super) const TRIPLE_DES: CipherType = 1 << 0;
pub(super) const AES128_CBC: CipherType = 1 << 1;
pub(super) const AES256_CBC: CipherType = 1 << 2;
pub(super) const AES128_GCM: CipherType = 1 << 3;
pub(super) const AES256_GCM: CipherType = 1 << 4;
pub(super) const CHACHA20_POLY1305: CipherType = 1 << 5;
pub(super) const AES_ALL: CipherType = AES128_CBC | AES256_CBC | AES128_GCM | AES256_GCM;

pub(super) const MAC_SHA1: CipherMAC = 1 << 0;
pub(super) const MAC_SHA256: CipherMAC = 1 << 1;
pub(super) const MAC_AEAD: CipherMAC = 1 << 2;

pub(super) const PRF_DEFAULT: HandshakeMAC = 1 << 0;
pub(super) const PRF_SHA256: HandshakeMAC = 1 << 1;
pub(super) const PRF_SHA384: HandshakeMAC = 1 << 2;

pub(super) const SSL3_VERSION: u16 = 0x0300;

/// An SSL_CIPHER. The only instances are the entries of `CIPHERS`.
#[derive(Debug, PartialEq, Eq)]
pub struct CipherSuite {
    pub(super) name: &'static str,
    pub(super) standard_name: &'static str,
    pub(super) id: u16,
    pub(super) mkey: KeyExchange,
    pub(super) auth: AuthType,
    pub(super) enc: CipherType,
    pub(super) mac: CipherMAC,
    pub(super) prf: HandshakeMAC,
}

#[allow(clippy::too_many_arguments)]
const fn cipher(
    name: &'static str,
    standard_name: &'static str,
    id: u16,
    mkey: KeyExchange,
    auth: AuthType,
    enc: CipherType,
    mac: CipherMAC,
    prf: HandshakeMAC,
) -> CipherSuite {
    CipherSuite { name, standard_name, id, mkey, auth, enc, mac, prf }
}

/// kCiphers is ordered by wire ID for SSL_get_cipher_by_value. Chromium's
/// strict cipher command operates on the full list before sending ClientHello.
#[rustfmt::skip]
pub(super) static CIPHERS: [CipherSuite; 25] = [
    cipher("DES-CBC3-SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x000a, K_RSA, A_RSA_DECRYPT, TRIPLE_DES, MAC_SHA1, PRF_DEFAULT),
    cipher("AES128-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", 0x002f, K_RSA, A_RSA_DECRYPT, AES128_CBC, MAC_SHA1, PRF_DEFAULT),
    cipher("AES256-SHA", "TLS_RSA_WITH_AES_256_CBC_SHA", 0x0035, K_RSA, A_RSA_DECRYPT, AES256_CBC, MAC_SHA1, PRF_DEFAULT),
    cipher("PSK-AES128-CBC-SHA", "TLS_PSK_WITH_AES_128_CBC_SHA", 0x008c, K_PSK, A_PSK, AES128_CBC, MAC_SHA1, PRF_DEFAULT),
    cipher("PSK-AES256-CBC-SHA", "TLS_PSK_WITH_AES_256_CBC_SHA", 0x008d, K_PSK, A_PSK, AES256_CBC, MAC_SHA1, PRF_DEFAULT),
    cipher("AES128-GCM-SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009c, K_RSA, A_RSA_DECRYPT, AES128_GCM, MAC_AEAD, PRF_SHA256),
    cipher("AES256-GCM-SHA384", "TLS_RSA_WITH_AES_256_GCM_SHA384", 0x009d, K_RSA, A_RSA_DECRYPT, AES256_GCM, MAC_AEAD, PRF_SHA384),
    cipher("TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", 0x1301, K_GENERIC, A_GENERIC, AES128_GCM, MAC_AEAD, PRF_SHA256),
    cipher("TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", 0x1302, K_GENERIC, A_GENERIC, AES256_GCM, MAC_AEAD, PRF_SHA384),
    cipher("TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256", 0x1303, K_GENERIC, A_GENERIC, CHACHA20_POLY1305, MAC_AEAD, PRF_SHA256),
    cipher("ECDHE-ECDSA-AES128-SHA", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xc009, K_ECDHE, A_ECDSA, AES128_CBC, MAC_SHA1, PRF_DEFAULT),
    cipher("ECDHE-ECDSA-AES256-SHA", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", 0xc00a, K_ECDHE, A_ECDSA, AES256_CBC, MAC_SHA1, PRF_DEFAULT),
    cipher("ECDHE-RSA-AES128-SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xc013, K_ECDHE, A_RSA_SIGN, AES128_CBC, MAC_SHA1, PRF_DEFAULT),
    cipher("ECDHE-RSA-AES256-SHA", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", 0xc014, K_ECDHE, A_RSA_SIGN, AES256_CBC, MAC_SHA1, PRF_DEFAULT),
    cipher("ECDHE-ECDSA-AES128-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xc023, K_ECDHE, A_ECDSA, AES128_CBC, MAC_SHA256, PRF_SHA256),
    cipher("ECDHE-RSA-AES128-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xc027, K_ECDHE, A_RSA_SIGN, AES128_CBC, MAC_SHA256, PRF_SHA256),
    cipher("ECDHE-ECDSA-AES128-GCM-SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xc02b, K_ECDHE, A_ECDSA, AES128_GCM, MAC_AEAD, PRF_SHA256),
    cipher("ECDHE-ECDSA-AES256-GCM-SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xc02c, K_ECDHE, A_ECDSA, AES256_GCM, MAC_AEAD, PRF_SHA384),
    cipher("ECDHE-RSA-AES128-GCM-SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xc02f, K_ECDHE, A_RSA_SIGN, AES128_GCM, MAC_AEAD, PRF_SHA256),
    cipher("ECDHE-RSA-AES256-GCM-SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0xc030, K_ECDHE, A_RSA_SIGN, AES256_GCM, MAC_AEAD, PRF_SHA384),
    cipher("ECDHE-PSK-AES128-CBC-SHA", "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", 0xc035, K_ECDHE, A_PSK, AES128_CBC, MAC_SHA1, PRF_DEFAULT),
    cipher("ECDHE-PSK-AES256-CBC-SHA", "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", 0xc036, K_ECDHE, A_PSK, AES256_CBC, MAC_SHA1, PRF_DEFAULT),
    cipher("ECDHE-RSA-CHACHA20-POLY1305", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca8, K_ECDHE, A_RSA_SIGN, CHACHA20_POLY1305, MAC_AEAD, PRF_SHA256),
    cipher("ECDHE-ECDSA-CHACHA20-POLY1305", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca9, K_ECDHE, A_ECDSA, CHACHA20_POLY1305, MAC_AEAD, PRF_SHA256),
    cipher("ECDHE-PSK-CHACHA20-POLY1305", "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", 0xccac, K_ECDHE, A_PSK, CHACHA20_POLY1305, MAC_AEAD, PRF_SHA256),
];

impl CipherSuite {
    /// TLS 1.0 implicit IVs, 3DES and CBC-SHA256 are outside the client cipher list.
    ///
    /// Returns the algorithm, the length of the MAC secret and that of the fixed IV.
    pub(super) fn get_evp_aead(&self, version: u16) -> (Option<&'static aead::Algorithm>, usize, usize) {
        if !method_supports_version(version) || version < self.min_version() || version > self.max_version() {
            return (None, 0, 0);
        }

        let algorithm;
        let mut mac_secret_len = 0;
        let mut fixed_iv_len = 0;
        if self.mac == MAC_AEAD {
            if self.enc == AES128_GCM {
                if version < TLS13 {
                    algorithm = aead::aes_128_gcm_tls12();
                } else {
                    algorithm = aead::aes_128_gcm_tls13();
                }
                fixed_iv_len = 4;
            } else if self.enc == AES256_GCM {
                if version < TLS13 {
                    algorithm = aead::aes_256_gcm_tls12();
                } else {
                    algorithm = aead::aes_256_gcm_tls13();
                }
                fixed_iv_len = 4;
            } else if self.enc == CHACHA20_POLY1305 {
                algorithm = aead::chacha20_poly1305();
                fixed_iv_len = 12;
            } else {
                return (None, 0, 0);
            }
            if version >= TLS13 {
                fixed_iv_len = algorithm.nonce_length();
            }
        } else if self.mac == MAC_SHA1 {
            if self.enc == AES128_CBC {
                algorithm = aead::aes_128_cbc_sha1_tls();
            } else if self.enc == AES256_CBC {
                algorithm = aead::aes_256_cbc_sha1_tls();
            } else {
                return (None, 0, 0);
            }
            mac_secret_len = SHA_DIGEST_LENGTH;
        } else {
            return (None, 0, 0);
        }
        (Some(algorithm), mac_secret_len, fixed_iv_len)
    }

    pub(super) fn handshake_digest(&self) -> NID {
        match self.prf {
            PRF_DEFAULT | PRF_SHA256 => NID::SHA256, // The proxy minimum is TLS 1.2.
            PRF_SHA384 => NID::SHA384,
            _ => NID::UNDEF,
        }
    }

    pub(super) fn uses_certificate_auth(&self) -> bool {
        self.auth & A_CERT != 0
    }

    pub(super) fn requires_server_key_exchange(&self) -> bool {
        self.mkey & K_ECDHE != 0
    }

    pub fn protocol_id(&self) -> u16 {
        self.id
    }

    pub fn is_aead(&self) -> bool {
        self.mac & MAC_AEAD != 0
    }

    pub fn key_exchange_nid(&self) -> i32 {
        match self.mkey {
            K_RSA => NID_KX_RSA,
            K_ECDHE => NID_KX_ECDHE,
            K_PSK => NID_KX_PSK,
            K_GENERIC => NID_KX_ANY,
            _ => 0,
        }
    }

    pub(super) fn min_version(&self) -> u16 {
        if self.mkey == K_GENERIC || self.auth == A_GENERIC {
            return TLS13;
        }
        if self.prf != PRF_DEFAULT {
            return TLS12;
        }
        SSL3_VERSION
    }

    pub(super) fn max_version(&self) -> u16 {
        if self.mkey == K_GENERIC || self.auth == A_GENERIC {
            return TLS13;
        }
        TLS12
    }

    pub(super) fn bits(&self) -> i32 {
        match self.enc {
            AES128_CBC | AES128_GCM => 128,
            AES256_CBC | AES256_GCM | CHACHA20_POLY1305 => 256,
            TRIPLE_DES => 112,
            _ => 0,
        }
    }
}

pub(super) fn cipher_auth_mask_for_key(key: &evp::PKey, sign_ok: bool) -> AuthType {
    match key.id() {
        evp::KeyID::RSA => {
            if sign_ok {
                return A_RSA_SIGN | A_RSA_DECRYPT;
            }
            A_RSA_DECRYPT
        }
        evp::KeyID::EC | evp::KeyID::ED25519 if sign_ok => A_ECDSA,
        _ => 0,
    }
}

/// GetCipherByValue returns the read-only cipher entry for a protocol ID.
pub fn get_cipher_by_value(id: u16) -> Option<&'static CipherSuite> {
    let i = CIPHERS.partition_point(|cipher| cipher.id < id);
    CIPHERS.get(i).filter(|cipher| cipher.id == id)
}

// Key exchange NIDs from include/openssl/nid.h.
pub const NID_KX_RSA: i32 = 951;
pub(super) const NID_KX_ECDHE: i32 = 952;
pub(super) const NID_KX_PSK: i32 = 953;
pub(super) const NID_KX_ANY: i32 = 957;
