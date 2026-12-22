// Rust translation of internal/net/ssl/ssl_connection_status_flags_test.go (naiveproxy-go e610e492).

use super::*;

#[test]
fn test_ssl_connection_status() {
    for version in CONNECTION_VERSION_TLS1..=CONNECTION_VERSION_QUIC {
        for suite in 0..=0xffffi32 {
            let mut status = -1;
            connection_status_set_cipher_suite(suite as u16, &mut status);
            assert!(status == !0xffff | suite, "cipher overwrite changed other fields: {status:#x}");
            connection_status_set_version(version, &mut status);
            assert!(
                status == !0x70ffff | version << 20 | suite
                    && connection_status_to_version(status) == version
                    && connection_status_to_cipher_suite(status) == suite as u16,
                "status for version {version}, suite {suite:#x}: {status:#x}"
            );
        }
    }
}

#[test]
fn test_is_tls_cipher_suite_allowed_by_http2() {
    // RFC 9113 Appendix A in Chromium's terms: no RSA key exchange and an AEAD.
    for id in [0x1301u16, 0x1302, 0x1303, 0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9, 0xccac] {
        assert!(is_tls_cipher_suite_allowed_by_http2(id), "{id:#x}");
    }
    for id in [0x000au16, 0x002f, 0x009c, 0x009d, 0xc013, 0xc027, 0x0000, 0xffff] {
        assert!(!is_tls_cipher_suite_allowed_by_http2(id), "{id:#x}");
    }
}
