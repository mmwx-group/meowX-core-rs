// Rust translation of internal/boringssl/pki/verify_certificate_chain_test.go (naiveproxy-go e610e492).

use super::chain_test::*;
use super::fixtures_test::*;
use super::reference_test::*;
use super::*;
use crate::internal::boringssl::pki::der;

impl Trace {
    pub(super) fn policy(&mut self, data: &[u8]) {
        let options = ParseCertificateOptions { allow_invalid_serial_numbers: true };
        let c = create_parsed_certificate_from_der(data, options, None);
        self.flag(c.is_some());
        let Some(c) = c else {
            return;
        };
        let mut errors = CertErrors::new();
        self.flag(is_self_issued(&c));
        self.flag(verify_certificate_is_self_signed(&c, None, Some(&mut errors)));
        self.flag(verify_signature_algorithms_match(&c, &mut errors));
        let now = der::GeneralizedTime { year: 2026, month: 12, day: 18, ..Default::default() };
        for time in [c.tbs.validity_not_before, c.tbs.validity_not_after, now] {
            verify_time_validity(&c, &time, &mut errors);
        }
        let key = parse_public_key(&c.tbs.spki_tlv);
        self.flag(key.is_some());
        for mode in [DigestPolicy::Strong, DigestPolicy::WeakAllowSha1] {
            let delegate = SimplePathBuilderDelegate { min_rsa_modulus_length_bits: 3072, digest_policy: mode };
            if let Some(algorithm) = c.signature_algorithm {
                self.flag(delegate.is_signature_algorithm_acceptable(algorithm, &mut errors));
            }
            if let Some(key) = &key {
                self.flag(delegate.is_public_key_acceptable(key, &mut errors));
            }
        }
        self.dump(errors.to_debug_string());
        for purpose in KEY_PURPOSES {
            let mut usage = CertErrors::new();
            verify_no_unconsumed_critical_extensions(&c, &mut usage, false, purpose);
            verify_no_unconsumed_critical_extensions(&c, &mut usage, true, purpose);
            verify_extended_key_usage(&c, purpose, &mut usage, true, false);
            verify_extended_key_usage(&c, purpose, &mut usage, false, true);
            verify_extended_key_usage(&c, purpose, &mut usage, false, false);
            self.dump(usage.to_debug_string());
        }
    }
}

#[test]
fn test_certificate_checks_reference() {
    let mut cases = Cases(Vec::new());
    let name = rdn(attr(&K_TYPE_COMMON_NAME_OID, 12, "sample ca"));
    let sig = seq(oid(&K_OID_SHA1_WITH_RSA_ENCRYPTION));
    for id in [
        &K_OID_SHA1_WITH_RSA_ENCRYPTION[..],
        &K_OID_SHA1_WITH_RSA_SIGNATURE,
        &K_OID_SHA256_WITH_RSA_ENCRYPTION,
        &K_OID_ECDSA_WITH_SHA1,
        &K_OID_ECDSA_WITH_SHA256,
        &K_OID_RSA_SSA_PSS,
        &K_OID_ALG_MLDSA44,
        &K_OID_ALG_MLDSA65,
        &K_OID_ALG_MLDSA87,
        &K_OID_ALG_MTC_PROOF_DRAFT_PLANTS04,
        b"\x2a",
    ] {
        cases.add(b'D', fixture("A", &name, seq(oid(id)), ""));
    }
    let tbs = |algorithm: &[u8]| {
        let issuer = seq(&name);
        let validity = seq(cat!(tlv(23, "290101000000Z"), tlv(23, "260101000000Z")));
        seq(cat!(tlv(2, "A"), algorithm, issuer, validity, issuer, seq("")))
    };
    for a in [
        sig.clone(),
        seq(oid(&K_OID_SHA1_WITH_RSA_SIGNATURE)),
        seq(oid(&K_OID_SHA256_WITH_RSA_ENCRYPTION)),
        seq(""),
    ] {
        for b in [sig.clone(), seq(cat!(oid(&K_OID_SHA1_WITH_RSA_ENCRYPTION), b"\x05\x00")), seq("")] {
            cases.add(b'D', seq(cat!(tbs(&a), b, tlv(3, b"\x00\x01"))));
        }
    }
    for eku in [
        cat!(),
        oid(&K_ANY_EKU),
        oid(&K_SERVER_AUTH),
        oid(&K_CLIENT_AUTH),
        cat!(oid(&K_SERVER_AUTH), oid(&K_CLIENT_AUTH)),
        cat!(oid(&K_CODE_SIGNING), oid(&K_OCSP_SIGNING), oid(&K_TIME_STAMPING)),
        oid(&K_RCS_MLS_CLIENT),
        oid(&K_TIME_STAMPING),
        oid(&K_DOCUMENT_SIGNING),
        oid(&K_EMAIL_PROTECTION),
        cat!(oid(&K_ANY_EKU), oid(&K_EMAIL_PROTECTION)),
        oid(b"\x2a"),
    ] {
        for usage in [cat!(), tlv(3, b"\x07\x80"), tlv(3, b"\x06\x40"), tlv(3, b"\x00\x80")] {
            let mut extensions = Vec::new();
            if !usage.is_empty() {
                extensions = cat!(extensions, ext(&K_KEY_USAGE_OID, true, usage));
            }
            if !eku.is_empty() {
                extensions = cat!(extensions, ext(&K_EXT_KEY_USAGE_OID, true, seq(&eku)));
            }
            cases.add(b'D', fixture("A", &name, &sig, &extensions));
            for id in [
                &K_CT_POISON_OID[..],
                &K_MS_APPLICATION_POLICIES_OID,
                &K_RCS_MLS_PARTICIPANT_INFORMATION,
                &K_RCS_MLS_ACS_PARTICIPANT_INFORMATION,
                b"\x2a",
            ] {
                extensions = cat!(extensions, ext(id, true, "unknown"));
            }
            cases.add(b'D', fixture("A", &name, &sig, &extensions));
        }
    }
    for q in [&K_USER_NOTICE_ID[..], b"\x2a"] {
        let policies = seq(seq(cat!(oid(b"\x2a"), seq(seq(cat!(oid(q), tlv(22, "url")))))));
        cases.add(b'D', fixture("A", &name, &sig, ext(&K_CERTIFICATE_POLICIES_OID, true, policies)));
    }
    cases.add(b'D', fixture("A", "", &sig, ""));
    compare_pki(&cases.0, "32c05737b3e9e10c46db0d9198629afb645d47e23b4a9db9d07d8a4d14064067");
}
