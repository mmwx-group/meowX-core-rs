// Rust translation of internal/boringssl/pki/chain_test.go (naiveproxy-go e610e492).

use std::hash::BuildHasher;
use std::sync::Arc;
use std::sync::LazyLock;

use sha2::{Digest, Sha256};

use super::fixtures_test::*;
use super::reference_test::*;
use super::*;
use crate::internal::boringssl::pki::der::{self, Input};

pub(super) const TRUST_TYPES: [CertificateTrustType; 5] = [
    CertificateTrustType::Distrusted,
    CertificateTrustType::Unspecified,
    CertificateTrustType::TrustedAnchor,
    CertificateTrustType::TrustedAnchorOrLeaf,
    CertificateTrustType::TrustedLeaf,
];

pub(super) const KEY_PURPOSES: [KeyPurpose; 10] = [
    KeyPurpose::AnyEKU,
    KeyPurpose::ServerAuth,
    KeyPurpose::ClientAuth,
    KeyPurpose::ServerAuthStrict,
    KeyPurpose::ServerAuthStrictLeaf,
    KeyPurpose::ClientAuthStrict,
    KeyPurpose::ClientAuthStrictLeaf,
    KeyPurpose::RcsMlsClientAuth,
    KeyPurpose::C2PATimestamping,
    KeyPurpose::C2PAManifest,
];

const TEST_A: &[u8] = b"\x2a\x03";
const TEST_B: &[u8] = b"\x2a\x04";

impl Trace {
    pub(super) fn tree(&mut self, data: &[u8]) {
        let mut tree = MerkleTreeInMemory::new(&[]);
        for i in 0..data[0] {
            tree.append(&[i]);
        }
        let s = Subtree { start: u64::from(data[1]), end: u64::from(data[2]) };
        self.flag(s.is_valid());
        self.num(s.split() as i64);
        self.num(s.left().size() as i64);
        self.num(s.right().size() as i64);
        if !s.is_valid() || s.end > tree.size() {
            return;
        }
        let hash = tree.subtree_hash(s);
        self.dump(hash);
        for i in s.start..s.end {
            let mut p = tree.subtree_inclusion_proof(i, s);
            self.dump(&p);
            let h = tree.get_node(0, i);
            let root = evaluate_merkle_subtree_inclusion_proof(&p, i, h, s);
            self.flag(root.is_some());
            if let Some(root) = root {
                self.dump(root);
            }
            p.push(1);
            self.flag(evaluate_merkle_subtree_inclusion_proof(&p, i, h, s).is_some());
        }
        let logs = vec![LogTrustedSubtrees { log_number: 1, trusted_subtrees: vec![TrustedSubtree { range: s, hash }] }];
        let a = Arc::new(MTCAnchor::new(&[1, 2, 3], SignatureAlgorithm::EcdsaSha256, Input::default(), logs));
        let mut store = TrustStoreInMemory::default();
        self.flag(a.is_valid());
        self.dump(a.trusted_subtrees_debug_string());
        self.flag(store.add_mtc_trust_anchor(a.clone()));
        self.flag(store.add_mtc_trust_anchor(a.clone()));
        self.flag(store.contains_mtc_anchor(&a));
        self.dump(&a.as_cert().cert);
        self.dump(a.normalized_subject());
        self.dump(a.subtree_hash(1, s).unwrap());
    }

    pub(super) fn chain(&mut self, kind: u8, data: &[u8]) {
        let trust = CertificateTrust {
            r#type: TRUST_TYPES[usize::from(data[0])],
            enforce_anchor_expiry: data[1] & 1 != 0,
            enforce_anchor_constraints: data[1] & 2 != 0,
            require_anchor_basic_constraints: data[1] & 4 != 0,
            require_leaf_self_signed: data[1] & 8 != 0,
        };
        self.dump(trust.to_debug_string());
        self.dump(certificate_trust_from_debug_string(&trust.to_debug_string()).unwrap().to_debug_string());
        let purpose = KEY_PURPOSES[usize::from(data[2])];
        let (explicit, mapping, any) = (data[3] & 1 != 0, data[3] & 2 != 0, data[3] & 4 != 0);
        let mut initial = PolicySet::new();
        for (i, id) in [TEST_A, TEST_B, &K_ANY_POLICY_OID].iter().enumerate() {
            if data[4] & (1 << i) != 0 {
                initial.insert(Input::copy_from_slice(id));
            }
        }
        let time = der::GeneralizedTime { year: 2000 + u16::from(data[5]), month: 1, day: 1, ..Default::default() };
        let delegate = SimplePathBuilderDelegate { min_rsa_modulus_length_bits: 2048, digest_policy: DigestPolicy::Strong };
        let mut certs = ParsedCertificateList::new();
        let mut store = TrustStoreInMemory::default();
        let mut source = CertIssuerSourceStatic::default();
        let mut pos = 9;
        while pos < data.len() {
            let role = data[pos];
            let n = usize::from(u16::from_be_bytes([data[pos + 1], data[pos + 2]]));
            pos += 3;
            let mut errors = CertErrors::new();
            let Some(c) = create_parsed_certificate_from_der(&data[pos..pos + n], Default::default(), Some(&mut errors)) else {
                panic!("{}", errors.to_debug_string());
            };
            pos += n;
            certs.push(c.clone());
            match role {
                1 => store.add_certificate(c, trust),
                2 => store.add_certificate_with_unspecified_trust(c),
                3 => store.add_distrusted_certificate_for_test(c),
                5 => {
                    source.add_cert(c.clone());
                    source.add_cert(c);
                }
                4 => source.add_cert(c),
                _ => {}
            }
        }
        if kind == b'T' {
            let mut other = TrustStoreInMemory::default();
            other.add_trust_anchor_with_constraints(certs[0].clone());
            {
                let mut stores = TrustStoreCollection::default();
                stores.add_trust_store(&store);
                stores.add_trust_store(&other);
                for c in &certs {
                    self.flag(store.contains(c));
                    self.dump(stores.get_trust(c).to_debug_string());
                    let mut found = ParsedCertificateList::new();
                    stores.sync_get_issuers_of(c, &mut found);
                    source.sync_get_issuers_of(c, &mut found);
                    self.num(found.len());
                    for issuer in &found {
                        self.dump(&issuer.tbs.serial_number);
                    }
                }
            }
            store.add_distrusted_certificate_by_spki(certs[0].tbs.spki_tlv.clone());
            store.clear();
            // The collection borrows its stores, so it is built again here.
            let mut stores = TrustStoreCollection::default();
            stores.add_trust_store(&store);
            stores.add_trust_store(&other);
            self.flag(store.is_empty());
            self.dump(stores.get_trust(&certs[0]).to_debug_string());
            return;
        }
        if kind == b'X' {
            let mut errors = CertPathErrors::new();
            let mut policies = PolicySet::from([Input::copy_from_slice(TEST_B)]);
            verify_certificate_chain(
                &certs,
                &TrustAnchor { trust, mtc: None },
                &delegate,
                &time,
                purpose,
                explicit,
                &initial,
                mapping,
                any,
                Some(&mut policies),
                &mut errors,
            );
            self.flag(errors.contains_high_severity_errors());
            self.dump(errors.to_debug_string(&certs));
            self.list(&policies);
            return;
        }
        let mut builder =
            CertPathBuilder::new(certs[0].clone(), &store, &delegate, time, purpose, explicit, &initial, mapping, any);
        builder.add_cert_issuer_source(&source);
        builder.set_iteration_limit(u32::from(data[6]));
        builder.set_depth_limit(u32::from(data[7]));
        builder.set_valid_path_limit(usize::from(data[8]));
        let result = builder.run();
        let status = |t: &mut Trace, v: VerifyError| {
            t.num(v.code as i64);
            t.num(v.index as i64);
            t.dump(v.diagnostic_string);
        };
        self.flag(result.has_valid_path());
        status(self, result.get_best_path_verify_error());
        self.num(result.best_result_index);
        self.num(result.iteration_count);
        self.num(result.max_depth_seen);
        self.flag(result.exceeded_iteration_limit);
        self.flag(result.exceeded_deadline);
        self.num(result.paths.len());
        for p in &result.paths {
            self.flag(p.is_valid());
            status(self, p.get_verify_error());
            self.dump(p.last_cert_trust.to_debug_string());
            self.num(p.certs.len());
            for cert in &p.certs {
                self.dump(&cert.tbs.serial_number);
            }
            self.dump(p.errors.to_debug_string(&p.certs));
            self.list(&p.user_constrained_policy_set);
        }
    }
}

/// P-256 arithmetic for the fixtures (Go uses crypto/elliptic and math/big).
mod p256 {
    use crate::internal::boringssl::crypto::{bn::*, ec};

    /// scalar * G, uncompressed.
    pub fn base_mult(scalar: &[u8]) -> Vec<u8> {
        let mut padded = [0; 32];
        padded[32 - scalar.len()..].copy_from_slice(scalar);
        ec::EcdhPrivateKey::from_bytes(&ec::P256, &padded).unwrap().public_key_bytes()
    }

    /// (r mod n, (r * signer + digest) / k mod n), big-endian and minimal.
    pub fn signature(r: &[u8], signer: u8, digest: &[u8], k: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let n = &ec::P256.params().n;
        let mod_n = |a: &BigNum| {
            let mut out = BigNum::new();
            assert!(bn_nnmod(&mut out, a, n));
            out
        };
        let bn = |b: &[u8]| {
            let mut out = BigNum::new();
            assert!(bn_bin2bn(b, &mut out));
            mod_n(&out)
        };
        let mul = |a: &BigNum, b: &BigNum| {
            let mut out = BigNum::new();
            assert!(bn_mul(&mut out, a, b));
            mod_n(&out)
        };
        let bytes = |n: &BigNum| {
            let mut out = vec![0; num_bytes(n)];
            assert!(to_bin_padded(&mut out, n));
            out
        };
        // n is prime, so 1/k = k^(n-2).
        let (mut two, mut exponent, mut inverse) = (BigNum::new(), BigNum::new(), BigNum::new());
        assert!(bn_set_word(&mut two, 2) && bn_sub(&mut exponent, n, &two));
        assert!(bn_mod_exp_mont(&mut inverse, &bn(k), &exponent, n, None));
        let (r, mut sum) = (bn(r), BigNum::new());
        assert!(bn_add(&mut sum, &mul(&r, &bn(&[signer])), &bn(digest)));
        (bytes(&r), bytes(&mul(&mod_n(&sum), &inverse)))
    }
}

/// The scalars are small, public fixture identifiers. The deterministic
/// signature calculation is only for generating repeatable signed test paths.
pub(super) fn fixture_sign(tbs: impl AsRef<[u8]>, signer: u8) -> Vec<u8> {
    let integer = |s: Vec<u8>| tlv(2, if s[0] >= 0x80 { cat!([0], s) } else { s });
    let digest = Sha256::digest(tbs.as_ref());
    let nonce = Sha256::digest(cat!([signer], digest));
    let point = p256::base_mult(&nonce);
    let (r, s) = p256::signature(&point[1..33], signer, &digest, &nonce);
    seq(cat!(integer(r), integer(s)))
}

pub(super) fn fixture_spki(key: u8) -> Vec<u8> {
    seq(cat!(
        seq(cat!(oid(b"\x2a\x86\x48\xce\x3d\x02\x01"), oid(b"\x2a\x86\x48\xce\x3d\x03\x01\x07"))),
        tlv(3, cat!([0], p256::base_mult(&[key])))
    ))
}

pub(super) fn signed_cert(serial: u8, subject: &str, issuer: &str, key: u8, signer: u8, extensions: impl AsRef<[u8]>) -> Vec<u8> {
    let name = |s: &str| seq(rdn(attr(&K_TYPE_COMMON_NAME_OID, 12, s)));
    let validity = seq(cat!(tlv(23, "240101000000Z"), tlv(23, "300101000000Z")));
    let alg = seq(oid(&K_OID_ECDSA_WITH_SHA256));
    let mut extensions = extensions.as_ref().to_vec();
    if !extensions.is_empty() {
        extensions = tlv(0xa3, seq(extensions));
    }
    let spki = if key != 0 { fixture_spki(key) } else { seq("") };
    let tbs = seq(cat!(
        tlv(0xa0, tlv(2, b"\x02")),
        tlv(2, [serial]),
        alg,
        name(issuer),
        validity,
        name(subject),
        spki,
        extensions
    ));
    let signature = tlv(3, cat!([0], fixture_sign(&tbs, signer)));
    seq(cat!(tbs, alg, signature))
}

fn path_input(kind: u8, header: &[u8], roles: &[u8], certs: &[&Vec<u8>]) -> PkiCase {
    let mut data = header.to_vec();
    for (i, cert) in certs.iter().enumerate() {
        data.push(roles.get(i).copied().unwrap_or(0));
        data.extend_from_slice(&(cert.len() as u16).to_be_bytes());
        data.extend_from_slice(cert);
    }
    PkiCase { kind, data }
}

pub(super) static FIXTURE_CA: LazyLock<Vec<u8>> = LazyLock::new(|| ext(&K_BASIC_CONSTRAINTS_OID, true, seq(b"\x01\x01\xff")));
pub(super) static FIXTURE_LEAF: LazyLock<Vec<u8>> = LazyLock::new(|| {
    cat!(
        ext(&K_EXT_KEY_USAGE_OID, false, seq(oid(&K_SERVER_AUTH))),
        ext(&K_SUBJECT_ALT_NAME_OID, false, seq(tlv(0x82, "www.example.org")))
    )
});

#[test]
fn test_chain_reference() {
    let mut cases = Vec::new();
    let (ca, leaf_ext) = (&*FIXTURE_CA, &*FIXTURE_LEAF);
    let root = signed_cert(1, "Root", "Root", 1, 1, ca);
    let inter = signed_cert(2, "Issuer", "Root", 2, 1, ca);
    let leaf = signed_cert(3, "Leaf", "Issuer", 3, 2, leaf_ext);
    let no_ca = signed_cert(4, "Issuer", "Root", 2, 1, "");
    fn case(trust: u8, flags: u8, purpose: u8, policy: u8, initial: u8, year: u8, certs: &[&Vec<u8>]) -> PkiCase {
        path_input(b'X', &[trust, flags, purpose, policy, initial, year, 0, 0, 0], &[], certs)
    }
    for trust in 0..5 {
        cases.push(case(trust, 0, 1, 0, 4, 26, &[]));
        for flags in 0..16 {
            cases.push(case(trust, flags, 1, 0, 4, 26, &[&root]));
            cases.push(case(trust, flags, 1, 0, 4, 23, &[&leaf]));
            cases.push(case(trust, flags, 1, 0, 4, 31, &[&leaf, &inter, &root]));
            cases.push(path_input(
                b'T',
                &[trust, flags, 1, 0, 4, 26, 0, 0, 0],
                &[1, 1, 3, 4, 5, 2],
                &[&leaf, &inter, &root, &inter, &root, &no_ca],
            ));
        }
    }
    for key in 0..KEY_PURPOSES.len() as u8 {
        cases.push(case(2, 7, key, 0, 4, 26, &[&leaf, &inter, &root]));
        cases.push(case(2, 7, key, 0, 4, 26, &[&inter, &root]));
    }
    let any = &K_ANY_POLICY_OID[..];
    let policy = |ids: &[&[u8]]| {
        let p: Vec<u8> = ids.iter().flat_map(|id| seq(oid(id))).collect();
        ext(&K_CERTIFICATE_POLICIES_OID, true, seq(p))
    };
    let mapping = |a: &[u8], b: &[u8]| ext(&K_POLICY_MAPPINGS_OID, true, seq(seq(cat!(oid(a), oid(b)))));
    let (a, b, all) = (policy(&[TEST_A]), policy(&[TEST_B]), policy(&[any]));
    for ca_policy in [
        cat!(),
        a.clone(),
        all.clone(),
        cat!(a, mapping(TEST_A, TEST_B)),
        cat!(all, mapping(TEST_A, TEST_B)),
        cat!(a, mapping(any, TEST_B)),
        cat!(b, mapping(TEST_A, TEST_B)),
        cat!(policy(&[TEST_A, TEST_B]), mapping(TEST_A, TEST_B)),
        cat!(all, ext(&K_INHIBIT_ANY_POLICY_OID, true, tlv(2, b"\x00"))),
        cat!(a, ext(&K_POLICY_CONSTRAINTS_OID, true, seq(cat!(tlv(0x80, b"\x00"), tlv(0x81, b"\x00"))))),
    ] {
        let issuer = signed_cert(2, "Issuer", "Root", 2, 1, cat!(ca, ca_policy));
        for l in [
            cat!(),
            a.clone(),
            b.clone(),
            all.clone(),
            policy(&[TEST_A, any]),
            cat!(b, ext(&K_POLICY_CONSTRAINTS_OID, true, seq(tlv(0x80, b"\x00")))),
        ] {
            let end = signed_cert(3, "Leaf", "Issuer", 3, 2, cat!(leaf_ext, l));
            for flags in 0..8 {
                for initial in [0, 1, 2, 3, 4, 7] {
                    cases.push(case(2, 7, 1, flags, initial, 26, &[&end, &issuer, &root]));
                }
            }
        }
    }
    for extensions in [
        cat!(),
        ext(&K_BASIC_CONSTRAINTS_OID, true, seq("")),
        ext(&K_BASIC_CONSTRAINTS_OID, true, seq(b"\x01\x01\xff\x02\x01\x00")),
        cat!(ca, ext(&K_KEY_USAGE_OID, true, tlv(3, b"\x07\x80"))),
        cat!(ca, ext(&K_KEY_USAGE_OID, true, tlv(3, b"\x02\x04"))),
        cat!(ca, ext(&K_NAME_CONSTRAINTS_OID, true, seq(tlv(0xa0, seq(tlv(0x82, "example.net")))))),
        cat!(ca, ext(&K_NAME_CONSTRAINTS_OID, true, seq(tlv(0xa1, seq(tlv(0x82, "example.org")))))),
        cat!(ca, ext(b"\x2a\x03\x04", true, seq(""))),
        cat!(ca, ext(&K_CT_POISON_OID, true, tlv(5, ""))),
        cat!(ca, ext(&K_EXT_KEY_USAGE_OID, false, seq(oid(&K_CLIENT_AUTH)))),
    ] {
        cases.push(case(2, 7, 1, 0, 4, 26, &[&leaf, &signed_cert(2, "Issuer", "Root", 2, 1, &extensions), &root]));
        cases.push(case(2, 7, 1, 0, 4, 26, &[&leaf, &inter, &signed_cert(1, "Root", "Root", 1, 1, &extensions)]));
        cases.push(case(2, 7, 1, 0, 4, 26, &[&signed_cert(3, "Leaf", "Issuer", 3, 2, &extensions), &inter, &root]));
    }
    for end in [
        signed_cert(3, "Leaf", "Wrong", 3, 2, leaf_ext),
        signed_cert(3, "Leaf", "Issuer", 0, 2, leaf_ext),
        signed_cert(3, "Leaf", "Issuer", 3, 1, leaf_ext),
    ] {
        cases.push(case(2, 7, 1, 0, 4, 26, &[&end, &inter, &root]));
    }
    cases.push(case(2, 7, 1, 0, 4, 26, &[&leaf, &signed_cert(2, "Issuer", "Root", 0, 1, ca), &root]));
    cases.push(case(2, 7, 1, 0, 4, 26, &[&leaf, &inter, &signed_cert(1, "Root", "Root", 0, 1, ca)]));
    compare_pki(&cases, "1fc6d4d9f3bacebdb034c4525d699be14d4f0b1b0d47dde2285c435494bcd544");
}

#[test]
fn test_tree_reference() {
    let mut cases = Vec::new();
    for i in 0..17 {
        for j in i..20 {
            cases.push(PkiCase { kind: b'L', data: vec![17, i, j] });
        }
    }
    compare_pki(&cases, "a0a3b36f2140fc375f9cc7650e666fe6567e5a3c9a21c7119eb06eb34b50bef4");
}

#[test]
fn test_path_reference() {
    let mut cases = Vec::new();
    let (ca, leaf_ext) = (&*FIXTURE_CA, &*FIXTURE_LEAF);
    let root = &signed_cert(1, "Root", "Root", 1, 1, ca);
    let inter = &signed_cert(2, "Issuer", "Root", 2, 1, ca);
    let leaf = &signed_cert(3, "Leaf", "Issuer", 3, 2, leaf_ext);
    let second = &signed_cert(4, "Root 2", "Root 2", 4, 4, ca);
    let cross = &signed_cert(5, "Issuer", "Root 2", 2, 4, ca);
    let bad = &signed_cert(6, "Issuer", "Root", 6, 1, ca);
    let looped = &signed_cert(7, "Issuer", "Issuer", 2, 2, ca);
    let missing = &signed_cert(8, "Issuer", "Missing", 2, 2, ca);
    let aki_ext = ext(&K_AUTHORITY_KEY_IDENTIFIER_OID, false, seq(tlv(0x80, "match")));
    let aki = &signed_cert(9, "Leaf", "Issuer", 3, 2, cat!(leaf_ext, aki_ext));
    let ski_ext = |id: &str| cat!(ca, ext(&K_SUBJECT_KEY_IDENTIFIER_OID, false, tlv(4, id)));
    let ski = &signed_cert(10, "Issuer", "Root", 2, 1, ski_ext("match"));
    let mismatch = &signed_cert(11, "Issuer", "Root", 6, 1, ski_ext("wrong"));
    for trust in 0..5 {
        for options in [
            [0, 20, 0, 1],
            [8, 20, 0, 1],
            [7, 1, 0, 1],
            [15, 2, 0, 0],
            [0, 0, 0, 0],
            [0, 20, 1, 1],
            [6, 20, 2, 0],
            [0, 20, 3, 2],
        ] {
            let mut add = |roles: &[u8], certs: &[&Vec<u8>]| {
                let header = [trust, options[0], 1, 0, 4, 26, options[1], options[2], options[3]];
                cases.push(path_input(b'I', &header, roles, certs));
            };
            add(&[1], &[root]);
            add(&[1], &[leaf]);
            add(&[0, 4, 1], &[leaf, inter, root]);
            add(&[0, 1, 1], &[leaf, inter, root]);
            add(&[0, 1, 4], &[leaf, looped, root]);
            add(&[0, 4, 4, 1, 4, 1], &[leaf, inter, bad, root, cross, second]);
            add(&[0, 5, 5, 1, 2, 3], &[leaf, inter, looped, root, cross, second]);
            add(&[0, 4, 4, 4, 1, 4, 1], &[leaf, inter, looped, missing, root, cross, second]);
            add(&[0, 4, 1, 4, 1, 4, 1], &[aki, ski, mismatch, inter, root, cross, second]);
            add(&[0, 3, 3, 4, 1, 1], &[aki, ski, mismatch, inter, root, second]);
            add(&[0, 2, 2, 1, 2, 1], &[aki, inter, missing, root, ski, mismatch]);
            add(&[0, 4, 4, 1, 4, 3], &[aki, ski, mismatch, root, inter, second]);
        }
    }
    compare_pki(&cases, "65cb8c89214bd980d5544a99ccda1c71ea0f998d6753e762b1c770c069c43905");
}

#[test]
fn test_issuer_order_reference() {
    // The first matching DER wins for repeated trust entries. Equal issuer
    // candidates keep the source's registration order through the stable sort.
    let ca = &*FIXTURE_CA;
    let root = &signed_cert(1, "Root", "Root", 1, 1, ca);
    let first = &signed_cert(2, "Issuer", "Root", 2, 1, ca);
    let second = &signed_cert(3, "Issuer", "Root", 2, 1, ca);
    let leaf = &signed_cert(4, "Leaf", "Issuer", 3, 2, &*FIXTURE_LEAF);
    let header = [CertificateTrustType::TrustedAnchor as u8, 0, 1, 0, 4, 26, 20, 0, 1];
    let mut cases = Vec::new();
    for roles in [[0, 1, 2, 3], [0, 3, 2, 1], [0, 4, 5, 4]] {
        cases.push(path_input(b'T', &header, &roles, &[leaf, first, second, first]));
    }
    for roles in [[0, 4, 4, 1], [0, 2, 2, 1]] {
        cases.push(path_input(b'I', &header, &roles, &[leaf, first, second, root]));
        cases.push(path_input(b'I', &header, &roles, &[leaf, second, first, root]));
    }
    compare_pki(&cases, "01fdcd1a8018251c66a2aa407233f8b085e0a37ad3c3e3781664adeeb948638c");
}

#[test]
fn test_policy_mapping_path_reference() {
    // Exercise a shared child of two policy parents and a self-issued CA.
    // The latter carries anyPolicy even when the inhibit counter is zero.
    const CHILD: &[u8] = b"\x2a\x05";
    let policies = |ids: &[&[u8]]| {
        let list: Vec<u8> = ids.iter().flat_map(|id| seq(oid(id))).collect();
        ext(&K_CERTIFICATE_POLICIES_OID, true, seq(list))
    };
    let mappings = ext(
        &K_POLICY_MAPPINGS_OID,
        true,
        seq(cat!(seq(cat!(oid(TEST_A), oid(CHILD))), seq(cat!(oid(TEST_B), oid(CHILD))))),
    );
    let parents = cat!(policies(&[TEST_A, TEST_B]), mappings);
    let ca = &*FIXTURE_CA;
    let root = signed_cert(1, "Root", "Root", 1, 1, ca);
    let require = ext(&K_POLICY_CONSTRAINTS_OID, true, seq(tlv(0x80, b"\x00")));
    let inhibit = ext(&K_INHIBIT_ANY_POLICY_OID, true, tlv(2, b"\x00"));
    let mut cases = Vec::new();
    for constraints in [cat!(), require.clone(), inhibit.clone(), cat!(require, inhibit)] {
        let upper = signed_cert(2, "Issuer", "Root", 2, 1, cat!(ca, parents, constraints));
        for subject in ["Issuer", "Intermediate"] {
            let lower = signed_cert(3, subject, "Issuer", 3, 2, cat!(ca, policies(&[&K_ANY_POLICY_OID])));
            for leaf_policies in [policies(&[CHILD]), policies(&[TEST_A]), policies(&[&K_ANY_POLICY_OID])] {
                let leaf = signed_cert(4, "Leaf", subject, 4, 3, cat!(*FIXTURE_LEAF, leaf_policies));
                for flags in [0, 1, 2, 4, 7] {
                    for initial in [1, 2, 3, 4] {
                        cases.push(path_input(
                            b'X',
                            &[2, 7, 1, flags, initial, 26, 0, 0, 0],
                            &[],
                            &[&leaf, &lower, &upper, &root],
                        ));
                    }
                }
            }
        }
    }
    compare_pki(&cases, "db70178104f7282357c9f86ccd3e95ce56d6cf9afe8f0191d359899089c4b931");
}

#[test]
fn test_issuer_set_collision() {
    let mut it = CertIssuersIter::new(Arc::default());
    let der_cert = Input::copy_from_slice(&[0x30, 1, 2]);
    // Reserve the first slot for a different DER to exercise a collision.
    let slot = it.issuer_seed.hash_one(&der_cert);
    it.present_issuers.insert(slot, Input::copy_from_slice(&[0x30, 1, 3]));
    assert!(
        it.remember_issuer(&der_cert) && !it.remember_issuer(&Input::copy_from_slice(&der_cert)),
        "issuer deduplication must compare all DER bytes"
    );
    assert_eq!(it.present_issuers.len(), 2);
    assert_eq!(
        it.present_issuers[&slot.wrapping_add(1)].as_ptr(),
        der_cert.as_ptr(),
        "issuer set did not preserve both borrowed inputs"
    );
}

#[test]
fn test_path_loop_key_reference() {
    // The candidate set compares complete DER. Loop detection only compares
    // the normalized subject, encoded SAN extension and SPKI of the current path.
    let san = |name: &str| ext(&K_SUBJECT_ALT_NAME_OID, false, seq(tlv(0x82, name)));
    let ca = &*FIXTURE_CA;
    let root = signed_cert(1, "Root", "Root", 1, 1, ca);
    let leaf = signed_cert(2, "Leaf", "Issuer", 3, 2, &*FIXTURE_LEAF);
    let mut cases = Vec::new();
    for key in [2, 4] {
        let first = signed_cert(3, "Issuer", "Issuer", 2, key, cat!(ca, san("ca.example")));
        for names in [cat!(), san("ca.example"), san("CA.example")] {
            let next = signed_cert(4, "issuer", "Root", key, 1, cat!(ca, names));
            for limit in [0, 1] {
                cases.push(path_input(
                    b'I',
                    &[CertificateTrustType::TrustedAnchor as u8, 0, 1, 0, 4, 26, 20, 0, limit],
                    &[0, 4, 4, 5, 1],
                    &[&leaf, &first, &first, &next, &root],
                ));
            }
        }
    }
    compare_pki(&cases, "329a142aa88d2fc866b589f185724e6ccf92d30fcb13962a7c7fa3b7ea821522");
}

#[test]
fn test_cert_path_error_buckets() {
    const TEST_ERROR: CertErrorID = CertErrorID("test-error");
    let mut errors = CertPathErrors::new();
    let data = Input::copy_from_slice(&[0x10, 0xff, 0x12]);
    errors.get_errors_for_cert(0).add_warning_with_params(
        CertErrorID("test-warning"),
        create_cert_error_params2_der("encoded", &data.first(2), "part", &data.last(1)),
    );
    errors
        .get_errors_for_cert(3)
        .add_error_with_params(TEST_ERROR, create_cert_error_params2_size_t("actual", 15, "minimum", 31));
    errors.get_other_errors().add_error_with_params(TEST_ERROR, create_cert_error_params1_size_t("offset", 140));
    let mut depth = 42;
    assert_eq!(errors.find_single_high_severity_error(&mut depth), Some(TEST_ERROR));
    assert_eq!(depth, -1);
    assert!(errors.lookup_errors_for_cert(1).is_some() && errors.lookup_errors_for_cert(4).is_none());
    // CertPathErrors::ToDebugString, including the blank line after each group.
    let want = "----- Certificate i=0 -----
WARNING: test-warning
  encoded: 10FF
  part: 12

----- Certificate i=3 -----
ERROR: test-error
  actual: 15
  minimum: 31

----- Other errors (not certificate specific) -----
ERROR: test-error
  offset: 140

";
    assert_eq!(errors.to_debug_string(&ParsedCertificateList::new()), want);
}
