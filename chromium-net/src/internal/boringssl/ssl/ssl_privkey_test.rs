// Rust translation of internal/boringssl/ssl/ssl_privkey_test.go (naiveproxy-go e610e492).

use std::rc::Rc;

use super::extensions_test::{ext_handshake, test_certificate};
use super::tls_record_test::expect_alert;
use super::*;
use crate::internal::boringssl::crypto::bn::to_bin_padded;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::ec;
use crate::internal::boringssl::crypto::evp::{self, KeyID, PKeyData};

/// Only the SPKI and the fields preceding it are inspected by the TLS leaf
/// parser. The chain verifier is a separate consumer of the original DER.
pub(super) fn ed25519_spki(n: usize, pad: u8, params: &[u8]) -> Vec<u8> {
    let oid = [6, 3, 0x2b, 0x65, 0x70];
    let alg = [&[0x30, (oid.len() + params.len()) as u8], &oid[..], params].concat();
    let key = [&[3, (n + 1) as u8, pad], &vec![0xd0; n][..]].concat();
    [&[0x30, (alg.len() + key.len()) as u8], &alg[..], &key].concat()
}

pub(super) fn leaf_with_spki(spki: &[u8]) -> Vec<u8> {
    let fields = [2, 1, 1, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0];
    let n = (fields.len() + spki.len()) as u8;
    [&[0x30, n + 2, 0x30, n], &fields[..], spki].concat()
}

#[test]
fn test_ed25519_peer_key() {
    let mut valid = ed25519_spki(32, 0, &[]);
    let pub_key = parse_peer_subject_public_key_info(&valid).expect("missing Ed25519 peer key");
    assert_eq!((pub_key.id(), pub_key.size(), pub_key.bits()), (KeyID::ED25519, 64, 253));
    assert!(matches!(pub_key.data(), PKeyData::Ed25519(_)));
    let expected = valid.clone();
    *valid.last_mut().unwrap() = 0;
    let (mut out, mut encoded) = (CBB::default(), Vec::new());
    assert!(out.init(64) && evp::marshal_public_key(&mut out, &pub_key) && out.finish_array(&mut encoded));
    assert_eq!(encoded, expected, "SPKI round trip");
    for bad in [
        ed25519_spki(0, 0, &[]),
        ed25519_spki(31, 0, &[]),
        ed25519_spki(33, 0, &[]),
        ed25519_spki(32, 1, &[]),
        ed25519_spki(32, 0, &[5, 0]),
    ] {
        assert!(parse_peer_subject_public_key_info(&bad).is_none(), "accepted {bad:02x?}");
    }
    // TLS can parse this SPKI while PKI's list and Naive's signature
    // preferences exclude it.
    #[cfg(feature = "p_pki")]
    {
        use crate::internal::boringssl::pki;
        assert!(pki::parse_public_key(&expected.into()).is_none(), "changed issuer algorithm policy");
    }
    let (c, mut h) = ext_handshake(TLS12);
    h.peer_pub_key = Some(pub_key);
    h.new_cipher = get_cipher_by_value(0xc02b);
    assert_eq!(h.check_leaf_certificate(&c), Ok(()), "TLS 1.2 ECDSA authentication mask excludes Ed25519");
    h.new_cipher = get_cipher_by_value(0xc02f);
    assert_eq!(h.check_leaf_certificate(&c), Err(SSL_R_WRONG_CERTIFICATE_TYPE.into()));
    expect_alert(&h.check_peer_sig_alg(&c, &mut 0, 0x0807).unwrap_err(), SSL_AD_ILLEGAL_PARAMETER);
}

// Go then sets `key.EC.ConvForm` to the compressed form and expects SSL_R_BAD_ECC_CERT. A
// `PKey` cannot be modified here, and the parser never returns one with that form.
#[test]
fn test_ec_leaf_uses_key_conversion_form() {
    let (mut generator, x_len) = (vec![0; 65], 32);
    generator[0] = ec::POINT_CONVERSION_UNCOMPRESSED;
    let params = ec::P256.params();
    assert!(to_bin_padded(&mut generator[1..1 + x_len], &params.gx));
    assert!(to_bin_padded(&mut generator[1 + x_len..], &params.gy));
    let y_bit = generator[2 * x_len] & 1;
    let compressed = [&[ec::POINT_CONVERSION_COMPRESSED | y_bit], &generator[1..1 + x_len]].concat();
    for point in [compressed, generator] {
        let alg =
            [0x30, 19, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
        let n = point.len() as u8;
        let spki = [&[0x30, 24 + n][..], &alg, &[3, n + 1, 0], &point].concat();
        let key = parse_peer_subject_public_key_info(&spki).unwrap();
        assert!(matches!(key.data(), PKeyData::EC(_)));
        let form = key.get_ec_point_conv_form();
        assert_eq!(form, ec::POINT_CONVERSION_UNCOMPRESSED, "EC_KEY_oct2key changed conv_form");
        let (c, mut h) = ext_handshake(TLS12);
        h.peer_pub_key = Some(key);
        h.new_cipher = get_cipher_by_value(0xc02b);
        h.new_session_mut().certs = Rc::new(vec![leaf_with_spki(&spki)]);
        let result = h.check_leaf_certificate(&c);
        assert_eq!(result, Ok(()), "leaf check read the wire encoding instead of EC_KEY_get_conv_form");
    }
}

#[test]
fn test_server_signature_algorithms() {
    // ssl_pkey_supports_algorithm checks the modulus size before initializing
    // EVP. A SHA-256 PSS signature with digest-sized salt requires 66 bytes.
    for n in [65, 66] {
        #[rustfmt::skip]
        let header = [
            0x30, 27 + n, 0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0,
            3, 10 + n, 0, 0x30, 7 + n, 2, n,
        ];
        let spki = [&header[..], &vec![0x7f; n as usize], &[2, 3, 1, 0, 1]].concat();
        let key = parse_peer_subject_public_key_info(&spki).expect("invalid RSA fixture");
        assert_eq!(key.id(), KeyID::RSA, "invalid RSA fixture");
        for version in [TLS12, TLS13] {
            let (c, mut h) = ext_handshake(version);
            h.peer_pub_key = Some(key.clone());
            let mut ctx = evp::MDContext::default();
            let mut supported = |id| setup_ctx(version, &mut ctx, Some(&key), id);
            assert_eq!(supported(SIGN_RSA_PSS_RSAE_SHA256), n >= 66, "version {version:#x}, size {n}");
            assert_eq!(supported(SIGN_RSA_PKCS1_SHA256), version == TLS12, "version {version:#x}, size {n}");
            // Legacy client-only and internal MD5-SHA1 schemes must not be
            // accepted in a ServerKeyExchange or CertificateVerify.
            for id in [0x0420, 0xff01] {
                expect_alert(&h.check_peer_sig_alg(&c, &mut 0, id).unwrap_err(), SSL_AD_ILLEGAL_PARAMETER);
            }
        }
    }
    let leaf = test_certificate();
    let key = cert_parse_pubkey(CBS::new(&leaf)).expect("invalid EC fixture");
    assert!(key.id() == KeyID::EC && key.get_ec_curve_nid() == Some(&ec::P256), "invalid EC fixture");
    let supports = |version, id| pkey_supports_algorithm(version, Some(&key), id);
    assert!(
        supports(TLS12, SIGN_ECDSA_P384_SHA384)
            && !supports(TLS13, SIGN_ECDSA_P384_SHA384)
            && supports(TLS13, SIGN_ECDSA_P256_SHA256),
        "ECDSA signature scheme curve restriction"
    );
}
