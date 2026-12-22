// Rust translation of internal/net/cert/trust_store_chrome_test.go (naiveproxy-go e610e492).

use std::collections::BTreeSet;
use std::sync::Arc;

use super::cert_verify_proc_test::{compiled_roots, test_certificate, test_delegate};
use super::*;
use crate::internal::base;
use crate::internal::base::version_info;
use crate::internal::boringssl::crypto::fipsmodule::sha::sha256;
use crate::internal::boringssl::pki::{self, der::Input, CertIssuerSource, TrustStore};

fn info(root_cert_der: &Input) -> ChromeRootCertInfo {
    ChromeRootCertInfo {
        root_cert_der: root_cert_der.clone(),
        constraints: &[],
        enforce_anchor_expiry: false,
        enforce_anchor_constraints: false,
        trust_anchor_id: &[],
        crs_root_id: 0,
    }
}

#[test]
fn test_compiled_chrome_root_store_data() {
    let mut compiled = ChromeRootStoreData::default();
    assert!(compiled.create_from_compiled_root_store(), "could not parse the compiled trust anchors");
    for (i, anchor) in compiled.trust_anchors.iter().enumerate() {
        assert_eq!(
            anchor.certificate.cert.as_ptr(),
            CHROME_ROOT_CERT_LIST[i].root_cert_der.as_ptr(),
            "copied static DER for anchor {i}"
        );
    }

    let roots = compiled_roots();
    let rows = |n: usize| -> Vec<ChromeRootCertInfo> {
        (0..n)
            .map(|i| ChromeRootCertInfo {
                enforce_anchor_expiry: i & 1 != 0,
                enforce_anchor_constraints: i & 2 != 0,
                ..info(&roots[i])
            })
            .collect()
    };
    let mut data = ChromeRootStoreData::default();
    assert!(data.init(&rows(4), 42) && data.trust_anchors.len() == 4, "could not parse the trust anchors");
    let store = TrustStoreChrome::new(&data);
    assert_eq!(store.version, 42, "lost the supplied version");
    for (i, anchor) in data.trust_anchors.iter().enumerate() {
        let trust = store.anchors.get_trust(&anchor.certificate);
        assert!(
            trust.is_trust_anchor()
                && trust.enforce_anchor_expiry == (i & 1 != 0)
                && trust.enforce_anchor_constraints == (i & 2 != 0),
            "incorrect trust for row {i}: {trust:?}"
        );
    }

    static BAD_CONSTRAINT: [StaticChromeRootCertConstraints; 1] = [constraint(0, "01.0", "")];
    let mut bad_der = rows(4);
    bad_der.push(info(&Input::from_static(&[1])));
    let mut bad_constraint = rows(4);
    bad_constraint.push(ChromeRootCertInfo { constraints: &BAD_CONSTRAINT, ..info(&roots[4]) });
    for bad in [Vec::new(), bad_der, bad_constraint] {
        let mut bad_data = ChromeRootStoreData::default();
        assert!(!bad_data.init(&bad, 0) && bad_data.trust_anchors.is_empty(), "partially initialized a bad compiled store");
    }
}

#[test]
fn test_chrome_anchor_extra_data() {
    let roots = compiled_roots();
    static CONSTRAINTS: [StaticChromeRootCertConstraints; 1] = [constraint(0, "150", "")];
    // A second buffer with the bytes of the first root.
    let duplicate = Input::copy_from_slice(&roots[0]);
    let rows = [
        ChromeRootCertInfo { crs_root_id: 1, ..info(&roots[0]) },
        ChromeRootCertInfo { constraints: &CONSTRAINTS, ..info(&roots[1]) },
        ChromeRootCertInfo { crs_root_id: 3, ..info(&duplicate) },
        info(&roots[2]),
    ];
    let mut data = ChromeRootStoreData::default();
    assert!(data.init(&rows, 42), "could not parse test anchors");
    let store = TrustStoreChrome::new(&data);
    assert_eq!(store.anchor_extra_data.len(), 2, "expected two distinct keys");
    let anchors = &data.trust_anchors;
    let (key, _) = store.anchor_extra_data.get_key_value(&roots[0]).unwrap();
    assert!(
        key.as_ptr() == anchors[0].certificate.cert.as_ptr()
            && key.as_ptr() != anchors[2].certificate.cert.as_ptr()
            && store.get_crs_root_id_for_classical_cert(&anchors[2].certificate) == 3,
        "a duplicate must preserve the first DER view and replace its value"
    );
    let got = store.get_constraints_for_classical_cert(&anchors[1].certificate);
    assert!(
        got.len() == 1 && got[0].min_version.compare_to(&base::Version::new(b"150")) == 0,
        "lost constraints on an anchor without a CRS root ID"
    );
    assert!(store.get_anchor_data(&anchors[3].certificate).is_none(), "unexpected entry for an anchor without metadata");
    let mut other = parse_certificate_from_buffer(&roots[0], None).unwrap();
    for miss in [&[][..], &[0xff], &roots[0][..roots[0].len() - 1], &[&roots[0][..], &[0]].concat()] {
        Arc::get_mut(&mut other).unwrap().cert = Input::copy_from_slice(miss);
        assert!(store.get_anchor_data(&other).is_none(), "matched a different DER value");
    }
}

#[test]
fn test_compiled_root_constraints() {
    let v = Verifier::new(None).unwrap();
    let chrome = v.verify_proc.store.chrome;
    assert_eq!(chrome.anchor_extra_data.len(), CHROME_ROOT_CERT_LIST.len(), "missing compiled root entries");
    let mut constrained = 0;
    let trust = CertVerifyProcTrustStore::new(&v.verify_proc.store, &v.verify_proc.additional_trust_store);
    let delegate = test_delegate(&trust, 0);
    for info in &CHROME_ROOT_CERT_LIST {
        // Look up a separate copy of the DER, as on a path supplied by a peer.
        let cert = parse_certificate_from_buffer(&Input::copy_from_slice(&info.root_cert_der), None).unwrap();
        let mut path = pki::CertPathBuilderResultPath { certs: vec![cert.clone()], ..Default::default() };
        let (key, extra) = chrome.anchor_extra_data.get_key_value(&cert.cert).expect("missing root metadata");
        assert_eq!(key.as_ptr(), info.root_cert_der.as_ptr(), "root {} did not retain its static DER", info.crs_root_id);
        assert!(
            extra.crs_root_id != 0
                && extra.crs_root_id == info.crs_root_id
                && trust.get_crs_root_id_for_cert(&path) == info.crs_root_id,
            "missing root metadata"
        );
        delegate.check_chrome_root_constraints(&mut path);
        assert!(
            !path.errors.contains_high_severity_errors(),
            "rejected compiled version constraints on {}",
            info.crs_root_id
        );
        let constraints = trust.get_chrome_root_constraints(&path);
        if !constraints.is_empty() {
            constrained += 1;
            assert!(
                constraints.len() == 2
                    && constraints[0].sct_not_after != 0
                    && constraints[0].min_version.is_valid()
                    && constraints[1].max_version_exclusive.is_valid()
                    && delegate.check_path_satisfies_chrome_root_constraint(&mut path, &constraints[0])
                    && !delegate.check_path_satisfies_chrome_root_constraint(&mut path, &constraints[1]),
                "lost constraints on root {}",
                info.crs_root_id
            );
        }
    }
    assert_eq!((chrome.version, constrained), (39, 47));
}

#[test]
fn test_chrome_root_constraint_boundaries() {
    let v = Verifier::new(None).unwrap();
    let trust = CertVerifyProcTrustStore::new(&v.verify_proc.store, &v.verify_proc.additional_trust_store);
    let d = test_delegate(&trust, 0);
    let mut path = pki::CertPathBuilderResultPath::default();
    let ver = version_info::get_version().clone();
    for (min_version, max_version_exclusive, want) in [
        (ver.clone(), base::Version::default(), true),
        (base::Version::default(), ver, false),
        (base::Version::new(b"155"), base::Version::default(), false),
        (base::Version::default(), base::Version::new(b"155"), true),
    ] {
        let constraint = ChromeRootCertConstraints { sct_not_after: 0, min_version, max_version_exclusive };
        assert_eq!(d.check_path_satisfies_chrome_root_constraint(&mut path, &constraint), want, "{constraint:?}");
    }
}

#[test]
fn test_compiled_trust_anchor_ids_are_copies() {
    let mut ids = get_trust_anchor_ids_from_compiled_in_root_store();
    assert!(ids.len() == 28 && !ids[0].is_empty(), "missing compiled trust anchor IDs");
    let first = ids[0].clone();
    ids[0][0] ^= 1;
    assert_eq!(get_trust_anchor_ids_from_compiled_in_root_store()[0], first, "caller modified an embedded trust anchor ID");
}

#[test]
fn test_ev_root_ca_metadata() {
    let ev = get_ev_root_ca_metadata();
    assert_eq!((ev.ev_policy.len(), ev.policy_oids.len()), (58, 3), "wrong compiled EV metadata");
    let cab_forum_ev = Input::from_static(b"\x67\x81\x0c\x01\x01");
    assert!(
        oid_string_to_der("2.23.140.1.1") == cab_forum_ev && ev.is_ev_policy_oid(&cab_forum_ev),
        "missing CA/Browser Forum EV policy"
    );
    let mut two = 0;
    for (fingerprint, oids) in &ev.ev_policy {
        assert!(ev.has_ev_policy_oid(fingerprint, &cab_forum_ev), "missing policy on an EV root");
        if oids.len() == 2 {
            two += 1;
        }
    }
    assert_eq!(two, 2, "lost a second EV policy");

    // A bad OID in one entry does not remove its other policies or
    // invalidate the corresponding trust anchor for DV verification.
    let fingerprint = sha256(&compiled_roots()[0]);
    let custom = EVRootCAMetadata::new(&[EVMetadataEntry { fingerprint, policy_oids: ["bad", "2.23.140.1.1"] }]);
    assert!(
        custom.has_ev_policy_oid(&fingerprint, &cab_forum_ev)
            && !custom.is_ev_policy_oid(&Input::default())
            && !custom.has_ev_policy_oid(&[0; 32], &cab_forum_ev),
        "failed to isolate bad EV metadata"
    );
    // Every EV entry names a root of the compiled store.
    let known: BTreeSet<[u8; 32]> = compiled_roots().iter().map(|root| sha256(root)).collect();
    assert!(EV_ROOT_CA_METADATA_LIST.iter().all(|entry| known.contains(&entry.fingerprint)));
}

#[test]
fn test_verification_trust_store() {
    let v = Verifier::new(None).unwrap();
    let chrome = v.verify_proc.store.chrome;
    let defaults = CertVerifyProcTrustStore::new(&v.verify_proc.store, &v.verify_proc.additional_trust_store);
    let roots = compiled_roots();
    let explicit = Verifier::new(Some(&roots[0])).unwrap();
    let local = CertVerifyProcTrustStore::new(&explicit.verify_proc.store, &explicit.verify_proc.additional_trust_store);
    for (i, raw) in roots.iter().enumerate() {
        let c = parse_certificate_from_buffer(raw, None).unwrap();
        assert!(
            defaults.is_known_root(&c) && local.is_known_root(&c) && !defaults.is_non_chrome_root_store_trust_anchor(&c),
            "wrong root classification at {i}"
        );
        assert_eq!(defaults.trust_store().get_trust(&c), chrome.get_trust(&c), "Chrome root constraints lost at {i}");
        assert!(
            local.is_non_chrome_root_store_trust_anchor(&c) == (i == 0)
                && local.trust_store().get_trust(&c).is_trust_anchor() == (i == 0),
            "wrong explicit root membership at {i}"
        );
        let (mut got, mut want) = (Vec::new(), Vec::new());
        defaults.trust_store().sync_get_issuers_of(&c, &mut got);
        chrome.anchors.sync_get_issuers_of(&c, &mut want);
        assert_eq!(got.len(), want.len(), "issuer count at {i}");
        assert!(got.iter().zip(&want).all(|(got, want)| Arc::ptr_eq(got, want)), "issuer order at {i}");
    }
    // The per-verification collection must retain an explicit distrust
    // decision even when the later Chrome store contains the same root.
    let c = parse_certificate_from_buffer(&roots[0], None).unwrap();
    let mut additional = pki::TrustStoreInMemory::default();
    additional.add_distrusted_certificate_by_spki(c.tbs.spki_tlv.clone());
    let combined = CertVerifyProcTrustStore::new(&v.verify_proc.store, &additional);
    assert!(
        combined.trust_store().get_trust(&c).is_distrusted() && defaults.trust_store().get_trust(&c).is_trust_anchor(),
        "distrust decision was lost or escaped its verification"
    );
    let (_, private_raw) = test_certificate("proxy");
    let private = parse_certificate_from_buffer(&private_raw, None).unwrap();
    additional.add_trust_anchor(private.clone());
    let combined = CertVerifyProcTrustStore::new(&v.verify_proc.store, &additional);
    assert!(
        combined.is_non_chrome_root_store_trust_anchor(&private)
            && !combined.is_known_root(&private)
            && combined.trust_store().get_trust(&private).is_trust_anchor()
            && !defaults.trust_store().get_trust(&private).is_trust_anchor(),
        "additional trust anchor classification or isolation"
    );
}
