// Rust translation of naiveproxy-go internal/net/ssl/x509_cert_types_test.go (e610e492).
//
// The QUIC halves are in quic_proof_test.rs, the QUIC-only tests in
// quic_crypto_config_test.rs.

use std::rc::Rc;
use std::sync::Arc;

use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

use super::reference_test::{from_hex, tlv, HOST};
use super::ssl_client_socket_impl_native_test::*;
use super::*;
use crate::internal::base::Time;
use crate::internal::boringssl::pki::{self, der::Input};
use crate::internal::boringssl::ssl::{ErrWantCertificateVerify, Error};
use crate::internal::net::base::*;
use crate::internal::net::cert;
use crate::internal::testutil::{on_sequence, result_cell};

/// 2026-12-19, when the fixture is valid.
pub(super) fn fixture_clock() -> cert::Clock {
    Arc::new(|| Time::from_unix_microseconds(1_797_638_400 * 1_000_000))
}

/// The content and the whole of the first element in `der`.
fn element(der: &[u8]) -> (&[u8], &[u8]) {
    let (header, len) = match der[1] {
        n if n < 0x80 => (2, n as usize),
        0x81 => (3, der[2] as usize),
        _ => (4, u16::from_be_bytes([der[2], der[3]]) as usize),
    };
    (&der[header..header + len], &der[..header + len])
}

fn find(data: &[u8], needle: &[u8]) -> Vec<usize> {
    (0..data.len() - needle.len()).filter(|&i| data[i..].starts_with(needle)).collect()
}

// Issue a leaf with a valid DNS SAN and signature, but with an OCTET STRING
// in the CN. BoringSSL's path builder keeps this attribute as raw DER.
// Chromium requires the leaf's CN to decode as a string first.
pub(super) fn signed_bad_principal() -> (Vec<u8>, Vec<u8>) {
    let raw = pki::pem_decode_single(include_bytes!("../cert/testdata/proxy.pem"), "CERTIFICATE").expect("missing fixture");
    let (certificate, _) = element(&raw);
    let tbs = element(certificate).1.to_vec();
    let signature_algorithm = element(&certificate[tbs.len()..]).1.to_vec();
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let sign = |tbs: &[u8]| {
        let signature = key.sign(&rng, tbs).unwrap();
        let bits = tlv(3, &[&[0], signature.as_ref()]);
        tlv(0x30, &[tbs, &signature_algorithm, &bits])
    };
    let mut tbs = tbs;
    // SubjectPublicKeyInfo of an uncompressed P-256 point.
    let point = [&from_hex("06082a8648ce3d030107034200")[..], &[4]].concat();
    let [at] = find(&tbs, &point)[..] else { panic!("bad fixture") };
    tbs[at + point.len() - 1..][..65].copy_from_slice(key.public_key().as_ref());
    let root = sign(&tbs);
    // The issuer comes first, then the subject.
    let [_, common_name] = find(&tbs, &[6, 3, 0x55, 4, 3, 12])[..] else { panic!("missing CN") };
    tbs[common_name + 5] = 4;
    // SEQUENCE, [0] version, then the serial number.
    let fields = tbs.len() - element(&tbs).0.len();
    let serial = fields + 5;
    assert_eq!(tbs[serial], 2);
    let end = serial + element(&tbs[serial..]).1.len();
    tbs[end - 1] ^= 1;
    (root, sign(&tbs))
}

#[tokio::test]
async fn test_certificate_entry_before_verify() {
    on_sequence(|runner| async move {
        let (root, bad) = signed_bad_principal();
        let v = cert::Verifier::new(Some(&root)).unwrap();
        // Pass the raw chain directly to the verifier to isolate the entry check.
        let certificate =
            cert::X509Certificate { cert_buffers: vec![Input::copy_from_slice(&bad)], ..Default::default() };
        let params = cert::RequestParams::new(Some(Arc::new(certificate)), HOST, &[], &[]);
        let slot = cert::ResultSlot::default();
        let mut request = None;
        let rv = await_rv(|callback| {
            let (pending, rv) = v.verify(&runner, &params, &slot, callback, Some(fixture_clock()));
            assert_eq!(rv, ERR_IO_PENDING, "cache miss");
            request = pending;
            rv
        })
        .await;
        assert_eq!(rv, OK, "certificate must pass ordinary signature, name and trust checks");
        drop(request);

        let client = NativeClientContext::new_with(&runner, Some(new_naive_config_service()), Some(v), |c| {
            c.certificate_time = Some(fixture_clock());
        });
        let verify = |c: &Rc<SslClientSocketImpl>, chain: &[Vec<u8>]| {
            let verify_peer = c.with_tls(|tls| tls.config_mut().unwrap().verify_peer.clone().unwrap());
            verify_peer(chain, &[], &[], None)
        };
        let tcp = tls_config(&client, None, HOST, 443, false);
        for chain in [vec![], vec![vec![1]], vec![bad]] {
            assert_eq!(verify(&tcp, &chain), Err(Error::Net(ERR_SSL_SERVER_CERT_BAD_FORMAT)));
        }
        // A malformed extra issuer must not invalidate a good leaf at this stage.
        let chain = [root, vec![1]];
        assert_eq!(verify(&tcp, &chain), Err(ErrWantCertificateVerify.into()));
        for _ in 0..1000 {
            if tcp.cert_verification_result.get() != ERR_IO_PENDING {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(tcp.cert_verification_result.get(), OK);
        // The next one verifies inline from the shared cache.
        assert_eq!(verify(&tls_config(&client, None, HOST, 443, false), &chain), Ok(()));
    })
    .await;
}

#[tokio::test]
async fn test_disconnect_during_shared_verification() {
    on_sequence(|runner| async move {
        let (root, _) = signed_bad_principal();
        let verifier = cert::Verifier::new(Some(&root)).unwrap();
        let client = NativeClientContext::new_with(&runner, Some(new_naive_config_service()), Some(verifier.clone()), |c| {
            c.certificate_time = Some(fixture_clock());
        });
        // Both requests join the job before its worker reply can run. Go's
        // second request is a QUIC proof.
        let tcp = tls_config(&client, None, HOST, 443, false);
        assert_eq!(tcp.verify_cert(&[root.clone()], &[], &[], None), Err(ErrWantCertificateVerify.into()));
        assert!(tcp.cert_verifier_request.borrow().is_some());
        let peer = cert::create_x509_certificate_from_buffers(&[Input::copy_from_slice(&root)]);
        let params = cert::RequestParams::new(peer, HOST, &[], &[]);
        let slot = cert::ResultSlot::default();
        let (done, callback) = result_cell();
        let (_request, rv) = verifier.verify(&runner, &params, &slot, callback, Some(fixture_clock()));
        assert_eq!(rv, ERR_IO_PENDING);
        tcp.close();
        assert!(tcp.cert_verifier_request.borrow().is_none(), "disconnected socket retained its request");
        for _ in 0..1000 {
            if done.get().is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(done.get(), Some(OK), "disconnect canceled another verification request");
        assert_eq!(tcp.cert_verification_result.get(), ERR_IO_PENDING, "delivered to a closed socket");
    })
    .await;
}
