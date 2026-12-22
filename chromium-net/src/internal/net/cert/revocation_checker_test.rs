// Rust translation of internal/net/cert/revocation_checker_test.go (naiveproxy-go e610e492).

use std::collections::HashMap;
use std::sync::Arc;

use super::cert_verify_proc_test::test_certificate;
use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha::sha256;
use crate::internal::boringssl::pki::{self, der::Input};

#[test]
fn test_check_chain_revocation_using_crl_set() {
    let (_, leaf) = test_certificate("proxy");
    let (_, root) = test_certificate("second");
    let mut certs =
        vec![parse_certificate_from_buffer(&leaf, None).unwrap(), parse_certificate_from_buffer(&root, None).unwrap()];
    let set_serial = |certs: &mut pki::ParsedCertificateList, serial: &[u8]| {
        Arc::get_mut(&mut certs[0]).unwrap().tbs.serial_number = Input::copy_from_slice(serial);
    };
    set_serial(&mut certs, &[0, 0, 0x81]);
    let issuer = sha256(&certs[1].tbs.spki_tlv);
    let subject = sha256(&certs[0].tbs.subject_tlv);
    let leaf_hash = sha256(&certs[0].tbs.spki_tlv);
    let mut set = CRLSet::default();
    #[track_caller]
    fn check(set: &CRLSet, certs: &pki::ParsedCertificateList, want: CRLSetResult, bad: Option<usize>) {
        let mut errs = pki::CertPathErrors::new();
        assert_eq!(check_chain_revocation_using_crl_set(set, certs, &mut errs), want);
        for i in 0..certs.len() {
            let revoked = errs.get_errors_for_cert(i).contains_error(pki::ERR_CERTIFICATE_REVOKED);
            assert_eq!(revoked, bad == Some(i), "wrong revocation status at {i}");
        }
    }
    check(&set, &certs, CRLSetResult::Unknown, None);
    set.crls = HashMap::from([(issuer, vec![vec![0x81]])]);
    check(&set, &certs, CRLSetResult::Revoked, Some(0));
    set_serial(&mut certs, &[0x81]);
    check(&set, &certs, CRLSetResult::Unknown, None);
    set_serial(&mut certs, &[1]);
    check(&set, &certs, CRLSetResult::Good, None);
    set.not_after = 1;
    check(&set, &certs, CRLSetResult::Unknown, None);
    set.not_after = 0;
    set.limited_subjects = HashMap::from([(subject, vec![issuer])]);
    check(&set, &certs, CRLSetResult::Revoked, Some(0));
    set.limited_subjects.insert(subject, vec![issuer, leaf_hash]);
    check(&set, &certs, CRLSetResult::Good, None);
    set.blocked_spkis = Input::copy_from_slice(&issuer);
    check(&set, &certs, CRLSetResult::Revoked, Some(1));
}

#[test]
fn test_offline_crl_distribution_points() {
    let (_, leaf) = test_certificate("proxy");
    let mut certs = vec![parse_certificate_from_buffer(&leaf, None).unwrap()];
    let oid = Input::from_static(b"\x55\x1d\x1f");
    let tlv = |tag: u8, data: &[u8]| [&[tag, data.len() as u8], data].concat();
    let point = |uri: &str, extra: &[u8]| {
        tlv(0x30, &[&tlv(0xa0, &tlv(0xa0, &tlv(0x86, uri.as_bytes())))[..], extra].concat())
    };
    const URI: &str = "http://proxy.example/crl";
    for (points, allowed, want) in [
        (point(URI, b""), false, pki::ERR_NO_REVOCATION_MECHANISM),
        (point("https://proxy.example/crl", b""), true, pki::ERR_NO_REVOCATION_MECHANISM),
        (point(URI, &tlv(0xa2, &tlv(0x82, b"issuer.example"))), true, pki::ERR_NO_REVOCATION_MECHANISM),
        (point(URI, &tlv(0x81, b"\x06\x40")), true, pki::ERR_NO_REVOCATION_MECHANISM),
        ([point(URI, b""), tlv(0x30, b"")].concat(), true, pki::ERR_NO_REVOCATION_MECHANISM),
        (point(URI, b""), true, pki::ERR_UNABLE_TO_CHECK_REVOCATION),
        ([point("invalid", b""), point(URI, b"")].concat(), true, pki::ERR_UNABLE_TO_CHECK_REVOCATION),
    ] {
        let extension = pki::ParsedExtension { oid: oid.clone(), value: Input::from(tlv(0x30, &points)), critical: false };
        Arc::get_mut(&mut certs[0]).unwrap().extensions.insert(oid.clone(), extension);
        let policy = RevocationPolicy { check_revocation: true, crl_allowed: allowed, ..Default::default() };
        let mut errs = pki::CertErrors::new();
        assert!(
            !check_cert_revocation(&certs, 0, policy, &Input::default(), None, 0, &mut errs, None)
                && errs.contains_error(want),
            "points {points:x?} allowed {allowed}, want {want:?}"
        );
    }
}
