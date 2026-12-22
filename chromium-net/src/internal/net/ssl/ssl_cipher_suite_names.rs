// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/ssl/ssl_cipher_suite_names.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

type ObsoleteSSLMask = u8;

const OBSOLETE_SSL_NONE: ObsoleteSSLMask = 0;
const OBSOLETE_SSL_MASK_KEY_EXCHANGE: ObsoleteSSLMask = 1 << 1;
const OBSOLETE_SSL_MASK_CIPHER: ObsoleteSSLMask = 1 << 2;

// The two properties this file reads from BoringSSL's cipher table
// (SSL_get_cipher_by_value, SSL_CIPHER_get_kx_nid, SSL_CIPHER_is_aead). The
// rows are those of kCiphers in ssl/ssl_cipher.cc, in the same order; the
// Go baseline carries the full table in internal/boringssl/ssl/ssl_cipher.go,
// which this port does not translate.
struct CipherSuite {
    id: u16,
    key_exchange_is_rsa: bool,
    is_aead: bool,
}

const fn cipher(id: u16, key_exchange_is_rsa: bool, is_aead: bool) -> CipherSuite {
    CipherSuite { id, key_exchange_is_rsa, is_aead }
}

static CIPHERS: [CipherSuite; 25] = [
    cipher(0x000a, true, false),  // TLS_RSA_WITH_3DES_EDE_CBC_SHA
    cipher(0x002f, true, false),  // TLS_RSA_WITH_AES_128_CBC_SHA
    cipher(0x0035, true, false),  // TLS_RSA_WITH_AES_256_CBC_SHA
    cipher(0x008c, false, false), // TLS_PSK_WITH_AES_128_CBC_SHA
    cipher(0x008d, false, false), // TLS_PSK_WITH_AES_256_CBC_SHA
    cipher(0x009c, true, true),   // TLS_RSA_WITH_AES_128_GCM_SHA256
    cipher(0x009d, true, true),   // TLS_RSA_WITH_AES_256_GCM_SHA384
    cipher(0x1301, false, true),  // TLS_AES_128_GCM_SHA256
    cipher(0x1302, false, true),  // TLS_AES_256_GCM_SHA384
    cipher(0x1303, false, true),  // TLS_CHACHA20_POLY1305_SHA256
    cipher(0xc009, false, false), // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    cipher(0xc00a, false, false), // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    cipher(0xc013, false, false), // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    cipher(0xc014, false, false), // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    cipher(0xc023, false, false), // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
    cipher(0xc027, false, false), // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
    cipher(0xc02b, false, true),  // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    cipher(0xc02c, false, true),  // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    cipher(0xc02f, false, true),  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    cipher(0xc030, false, true),  // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    cipher(0xc035, false, false), // TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA
    cipher(0xc036, false, false), // TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA
    cipher(0xcca8, false, true),  // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    cipher(0xcca9, false, true),  // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    cipher(0xccac, false, true),  // TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256
];

fn get_cipher_by_value(id: u16) -> Option<&'static CipherSuite> {
    CIPHERS.binary_search_by_key(&id, |c| c.id).ok().map(|i| &CIPHERS[i])
}

fn obsolete_ssl_status_for_cipher_suite(id: u16) -> ObsoleteSSLMask {
    let mut status = OBSOLETE_SSL_NONE;
    let Some(cipher) = get_cipher_by_value(id) else {
        status |= OBSOLETE_SSL_MASK_KEY_EXCHANGE;
        status |= OBSOLETE_SSL_MASK_CIPHER;
        return status;
    };
    if cipher.key_exchange_is_rsa {
        status |= OBSOLETE_SSL_MASK_KEY_EXCHANGE;
    }
    if !cipher.is_aead {
        status |= OBSOLETE_SSL_MASK_CIPHER;
    }
    status
}

pub fn is_tls_cipher_suite_allowed_by_http2(id: u16) -> bool {
    obsolete_ssl_status_for_cipher_suite(id) == OBSOLETE_SSL_NONE
}
