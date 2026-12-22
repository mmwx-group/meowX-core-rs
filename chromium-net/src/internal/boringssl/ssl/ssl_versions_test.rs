// Rust translation of internal/boringssl/ssl/ssl_versions_test.go (naiveproxy-go e610e492).

use std::rc::Rc;

use super::extensions_test::ext_handshake;
use super::ssl_lib_test::{test_client_connection, TestOptions};
use super::ssl_session_test::QuicTestCallbacks;
use super::*;
use crate::internal::boringssl::crypto::bytestring::CBB;

/// Calls `f` with a connection, the bounds to expect and the error for every combination of
/// `quic`, the minimum and the maximum.
fn for_each_version_range(f: impl Fn(Conn, (u16, u16), Option<Error>)) {
    for quic in [false, true] {
        for min in [TLS12, TLS13, 0xffff] {
            for max in [TLS12, TLS13, 0xffff] {
                let mut c = test_client_connection(&TestOptions::default(), None, None);
                if quic {
                    c.quic = Some(Rc::new(QuicTestCallbacks::default()));
                }
                let config = c.config_mut().unwrap();
                (config.min_version, config.max_version) = (min, max);
                let h = c.hs.as_mut().unwrap();
                (h.min_version, h.max_version) = (1, 2);
                let lo = if quic { TLS13 } else { min };
                if min == 0xffff || max == 0xffff {
                    f(c, (1, 2), Some(ERR_R_INTERNAL_ERROR.into()));
                } else if lo > max {
                    f(c, (1, 2), Some(SSL_R_NO_SUPPORTED_VERSIONS_ENABLED.into()));
                } else {
                    f(c, (lo, max), None);
                }
            }
        }
    }
}

// Go also calls the setters on a nil config, which cannot be expressed here.
#[test]
fn test_version_range() {
    let mut cfg = Config { min_version: TLS13, max_version: TLS12, ..Default::default() };
    assert_eq!((cfg.set_min_proto_version(0), cfg.set_max_proto_version(0)), (Ok(()), Ok(())));
    assert_eq!((cfg.min_version, cfg.max_version), (TLS12, TLS13), "failed to restore the default bounds");
    for_each_version_range(|mut c, want, err| {
        let mut h = c.hs.take().unwrap();
        assert_eq!(h.get_version_range(&c).err(), err);
        assert_eq!((h.min_version, h.max_version), want);
    });
}

// The part of Go's TestVersionRange that runs the handshake.
#[test]
fn test_version_range_handshake() {
    for_each_version_range(|mut c, want, err| {
        if err.is_some() {
            assert_eq!(c.do_handshake().err(), err);
            assert_eq!(c.do_handshake().err(), err);
            let h = c.hs.as_ref().unwrap();
            assert_eq!((h.min_version, h.max_version), want);
        }
    });
}

#[test]
fn test_verify_signature_algorithms() {
    let (mut c, h) = ext_handshake(TLS13);
    let defaults = [4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1];
    let check = |c: &Conn, want: &[u8]| {
        let mut out = CBB::default();
        assert!(out.init(0) && h.add_verify_sig_algs(c, &mut out));
        assert_eq!(&*out.data(), want, "signature algorithms");
    };
    check(&c, &defaults);
    let prefs = [SIGN_MLDSA65, SIGN_ECDSA_P256_SHA256];
    assert_eq!(c.config_mut().unwrap().set_verify_algorithm_prefs(&prefs), Ok(()));
    check(&c, &[9, 5, 4, 3]);
    assert_eq!(c.config_mut().unwrap().set_verify_algorithm_prefs(&[]), Ok(()));
    check(&c, &defaults);
}
