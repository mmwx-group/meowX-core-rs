// Rust translation of internal/boringssl/pki/digest_reference_test.go (naiveproxy-go e610e492).

use sha2::{Digest, Sha256};

use super::chain_test::*;
use super::fixtures_test::*;
use super::reference_test::*;
use super::string_util::index;
use super::*;
use crate::internal::boringssl::crypto::{digest, evp};
use crate::internal::boringssl::pki::der::Input;

impl Trace {
    pub(super) fn digests(&mut self, data: &[u8]) {
        for md in [
            digest::NID::SHA1,
            digest::NID::SHA224,
            digest::NID::SHA256,
            digest::NID::SHA384,
            digest::NID::SHA512,
            digest::NID::SHA512_256,
        ] {
            let mut out = [0; digest::MAX_MD_SIZE];
            let mut size = 0;
            self.num(digest::size(md));
            assert!(digest::digest(data, &mut out, Some(&mut size), md), "EVP_Digest");
            self.dump(&out[..size]);
            let mut ctx = digest::Context::default();
            let (first, second) = data.split_at(data.len() / 2);
            assert!(
                ctx.init(md) && ctx.update(first) && ctx.update(second) && ctx.final_(&mut out, Some(&mut size)),
                "EVP_DigestFinal"
            );
            self.dump(&out[..size]);
        }
    }

    pub(super) fn mtc_entry(&mut self, data: &[u8]) {
        let (hash, cert) = data.split_first_chunk().unwrap();
        let cert = create_parsed_certificate_from_der(cert, ParseCertificateOptions::default(), None);
        self.flag(cert.is_some());
        let Some(cert) = cert else {
            return;
        };
        let trusted_subtrees = vec![TrustedSubtree { range: Subtree { start: 0, end: 1 }, hash: *hash }];
        let logs = vec![LogTrustedSubtrees { log_number: 1, trusted_subtrees }];
        let anchor = MTCAnchor::new(&[1, 2, 3], SignatureAlgorithm::EcdsaSha256, Input::default(), logs);
        let delegate = SimplePathBuilderDelegate { min_rsa_modulus_length_bits: 2048, digest_policy: DigestPolicy::Strong };
        self.flag(verify_mtc(&cert, Some(&anchor), &delegate));
    }
}

#[test]
fn test_digest_reference() {
    let cases: Vec<PkiCase> = [0usize, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 255, 256, 1025]
        .map(|n| PkiCase { kind: b'H', data: vec![n as u8; n] })
        .into();
    compare_pki(&cases, "96e1e7d3f670ca36aa525111ca0229f8049ddbcd6548cf11a44120be9e582d1f");
}

#[test]
fn test_mtc_entry_reference() {
    // A single-leaf subtree has no proof nodes. Build the committed entry
    // independently from the DER components, before parsing the certificate.
    let issuer = seq(rdn(attr(&K_TYPE_COMMON_NAME_OID, 12, "Issuer")));
    let subject = seq(rdn(attr(&K_TYPE_COMMON_NAME_OID, 12, "Target")));
    let validity = seq(cat!(tlv(23, "240101000000Z"), tlv(23, "300101000000Z")));
    let algorithm = seq(oid(&K_OID_ALG_MTC_PROOF_DRAFT_PLANTS04));
    let serial = tlv(2, b"\x01\x00\x00\x00\x00\x00\x00");
    let spki = fixture_spki(1);
    let key_alg = seq(cat!(oid(b"\x2a\x86\x48\xce\x3d\x02\x01"), oid(b"\x2a\x86\x48\xce\x3d\x03\x01\x07")));
    let spki_hash = Sha256::digest(&spki);
    let mut cases = Vec::new();
    for version in [cat!(), tlv(0xa0, tlv(2, b"\x02"))] {
        let after_spki = if version.is_empty() { cat!() } else { tlv(0xa3, seq(&*FIXTURE_LEAF)) };
        let tbs = seq(cat!(version, serial, algorithm, issuer, validity, subject, spki, after_spki));
        for extension in [cat!(), cat!("opaque"), vec![b'A'; 256]] {
            let extensions = cat!((extension.len() as u16).to_be_bytes(), extension);
            let entry =
                cat!([0], extensions, [0, 1], version, issuer, validity, subject, key_alg, tlv(4, spki_hash), after_spki);
            let hash = Sha256::digest(entry);
            let proof = cat!(extensions, [0; 11], b"\x01\x00\x00\x00\x00");
            let cert = seq(cat!(tbs, algorithm, tlv(3, cat!([0], proof))));
            let good = cat!(hash, cert);
            let good_case = PkiCase { kind: b'J', data: good.clone() };
            assert_eq!(good_case.run(), "1;1;", "valid MTC entry did not verify");
            cases.push(good_case);
            for at in [
                0,
                hash.len() + index(&cert, b"Target").unwrap(),
                hash.len() + index(&cert, &spki).unwrap() + spki.len() - 1,
                good.len() - 5,
            ] {
                let mut bad = PkiCase { kind: b'J', data: good.clone() };
                bad.data[at] ^= 1;
                assert_eq!(bad.run(), "1;0;", "MTC mutation at offset {at}");
                cases.push(bad);
            }
        }
    }
    compare_pki(&cases, "1954c1383192cf5926faafc284c1e23a9185ff1c452c7ef32579dacce31ffe6f");
}

#[test]
fn test_digest_verify_final_preserves_context() {
    let key = parse_public_key(&Input::from(fixture_spki(1))).unwrap();
    let mut ctx = evp::MDContext::default();
    assert!(ctx.digest_verify_init(digest::NID::SHA256, &key), "initializing ECDSA verification");
    let sig = fixture_sign("complete", 1);
    assert!(ctx.digest_verify_update(b"comp") && !ctx.digest_verify_final(&sig), "partial message verified");
    assert!(
        ctx.digest_verify_update(b"lete") && ctx.digest_verify_final(&sig) && ctx.digest_verify_final(&sig),
        "EVP_DigestVerifyFinal consumed the input"
    );
}
