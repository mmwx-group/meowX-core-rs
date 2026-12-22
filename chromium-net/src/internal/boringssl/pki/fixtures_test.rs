// Rust translation of internal/boringssl/pki/fixtures_test.go (naiveproxy-go e610e492).

use super::reference_test::*;
use super::*;
use crate::internal::boringssl::pki::der::Input;

/// Go concatenates strings of arbitrary bytes with `+`.
macro_rules! cat {
    ($($v:expr),* $(,)?) => {{
        #[allow(unused_mut)]
        let mut out: Vec<u8> = Vec::new();
        $( out.extend_from_slice(AsRef::<[u8]>::as_ref(&$v)); )*
        out
    }};
}
pub(super) use cat;

// Independent fixture builder. The test certificates deliberately have no
// cryptographic signature. ParsedCertificate::Create only parses the fields.
pub(super) fn tlv(tag: u8, value: impl AsRef<[u8]>) -> Vec<u8> {
    let value = value.as_ref();
    let n = value.len();
    if n < 128 {
        cat!([tag, n as u8], value)
    } else if n < 256 {
        cat!([tag, 0x81, n as u8], value)
    } else if n < 65536 {
        cat!([tag, 0x82, (n >> 8) as u8, n as u8], value)
    } else {
        panic!("oversized fixture")
    }
}

pub(super) fn seq(v: impl AsRef<[u8]>) -> Vec<u8> {
    tlv(0x30, v)
}

pub(super) fn oid(v: impl AsRef<[u8]>) -> Vec<u8> {
    tlv(6, v)
}

pub(super) fn attr(typ: impl AsRef<[u8]>, tag: u8, v: impl AsRef<[u8]>) -> Vec<u8> {
    seq(cat!(oid(typ), tlv(tag, v)))
}

pub(super) fn rdn(v: impl AsRef<[u8]>) -> Vec<u8> {
    tlv(0x31, v)
}

pub(super) fn ext(typ: impl AsRef<[u8]>, critical: bool, v: impl AsRef<[u8]>) -> Vec<u8> {
    let flag: &[u8] = if critical { b"\x01\x01\xff" } else { b"" };
    seq(cat!(oid(typ), flag, tlv(4, v)))
}

pub(super) fn fixture(serial: impl AsRef<[u8]>, subject: impl AsRef<[u8]>, alg: impl AsRef<[u8]>, extensions: impl AsRef<[u8]>) -> Vec<u8> {
    let (alg, mut extensions) = (alg.as_ref(), extensions.as_ref().to_vec());
    let version = tlv(0xa0, tlv(2, b"\x02"));
    let issuer = seq(rdn(attr(&K_TYPE_COMMON_NAME_OID, 19, " Sample   CA ")));
    let validity = seq(cat!(tlv(23, "240229000000Z"), tlv(24, "20500101000000Z")));
    if !extensions.is_empty() {
        extensions = tlv(0xa3, seq(extensions));
    }
    let body = cat!(version, tlv(2, serial), alg, issuer, validity, seq(subject), seq(""), extensions);
    seq(cat!(seq(body), alg, tlv(3, b"\x00\x12\x34")))
}

pub(super) struct Cases(pub(super) Vec<PkiCase>);

impl Cases {
    pub(super) fn add(&mut self, kind: u8, data: impl AsRef<[u8]>) {
        self.0.push(PkiCase { kind, data: data.as_ref().to_vec() });
    }

    fn mutate(&mut self, kind: u8, data: impl AsRef<[u8]>) {
        let data = data.as_ref();
        self.add(kind, data);
        for i in 0..data.len() {
            let mut b = data.to_vec();
            b[i] ^= 0x80;
            self.add(kind, &b);
            b[i] = 0;
            self.add(kind, &b);
            self.add(kind, &data[..i]);
        }
        self.add(kind, cat!(data, b"\x00"));
    }
}

fn pki_cases() -> Vec<PkiCase> {
    let mut cases = Cases(Vec::new());

    for s in ["", "Zg==", "Zh==", "Zg==Zg==", "Z==Y", "AA=A", "ABCD \n", " AB==\t", "AAAA\r\nA===", &"ABCD".repeat(48)] {
        cases.add(b'B', s);
    }
    for i in 0..=160usize {
        let b: Vec<u8> = (0..i).map(|j| (j * 113 + i) as u8).collect();
        cases.add(b'B', b);
    }
    for i in 0..=255u8 {
        for j in 0..4 {
            let mut s = *b"ABCD";
            s[j] = i;
            cases.add(b'B', s);
        }
    }
    let pem = "-----BEGIN CERTIFICATE-----\n Q U\tJ\rD\n-----END CERTIFICATE-----\n";
    let other = "-----BEGIN TEST-----QQ==-----END TEST-----";
    cases.mutate(b'B', cat!(other, pem));
    for s in [
        cat!(pem, pem),
        cat!(pem, other),
        cat!("garbage", pem),
        cat!(pem.replace('J', "!"), pem),
        cat!("-----BEGIN BAD-----", pem),
        cat!("-----BEGIN CERTIFICATE-----"),
    ] {
        cases.add(b'B', s);
    }

    const NULL: &[u8] = b"\x05\x00";
    let sig = seq(cat!(oid(&K_OID_SHA256_WITH_RSA_ENCRYPTION), NULL));
    let ids: [&[u8]; 17] = [
        &K_OID_SHA1_WITH_RSA_ENCRYPTION,
        &K_OID_SHA1_WITH_RSA_SIGNATURE,
        &K_OID_SHA256_WITH_RSA_ENCRYPTION,
        &K_OID_SHA384_WITH_RSA_ENCRYPTION,
        &K_OID_SHA512_WITH_RSA_ENCRYPTION,
        &K_OID_ECDSA_WITH_SHA1,
        &K_OID_ECDSA_WITH_SHA256,
        &K_OID_ECDSA_WITH_SHA384,
        &K_OID_ECDSA_WITH_SHA512,
        &K_OID_RSA_SSA_PSS,
        &K_OID_ALG_MLDSA44,
        &K_OID_ALG_MLDSA65,
        &K_OID_ALG_MLDSA87,
        &K_OID_ALG_MTC_PROOF_DRAFT_PLANTS04,
        b"\x2a\x86\x48\x86\xf7\x0d\x02\x04",
        b"\x2a\x86\x48\x86\xf7\x0d\x02\x05",
        b"\x2b\x0e\x03\x02\x1a",
    ];
    for id in ids {
        for param in [cat!(), cat!(NULL), cat!(NULL, NULL), cat!(b"\x05\x01\x00"), seq("")] {
            cases.add(b'A', seq(cat!(oid(id), param)));
        }
    }
    let hash = |id: u8| seq(cat!(oid(cat!(b"\x60\x86\x48\x01\x65\x03\x04\x02", [id])), NULL));
    for i in 0..6u8 {
        cases.mutate(b'A', hash(i));
        for j in 1..=4u8 {
            for salt in [0u8, 20, 32, 48, 64, 65] {
                let params =
                    cat!(tlv(0xa0, hash(i)), tlv(0xa1, seq(cat!(oid(&K_OID_MGF1), hash(j)))), tlv(0xa2, tlv(2, [salt])));
                let value = seq(cat!(oid(&K_OID_RSA_SSA_PSS), seq(params)));
                if i == 1 && j == 1 && salt == 32 {
                    cases.mutate(b'A', value);
                } else {
                    cases.add(b'A', value);
                }
            }
        }
    }

    let cn = rdn(attr(&K_TYPE_COMMON_NAME_OID, 12, "  EXample. COM  "));
    let mail = rdn(attr(&K_TYPE_EMAIL_ADDRESS_OID, 22, "Bad@example.com"));
    let subject = cat!(cn, mail);
    let multi = rdn(cat!(attr(&K_TYPE_ORGANIZATION_NAME_OID, 19, "ACME"), attr(&K_TYPE_COUNTRY_NAME_OID, 12, "US")));
    cases.mutate(b'M', cat!(subject, multi));
    let types: [&[u8]; 9] = [
        &K_TYPE_COMMON_NAME_OID,
        &K_TYPE_EMAIL_ADDRESS_OID,
        &K_TYPE_SURNAME_OID,
        &K_TYPE_LOCALITY_NAME_OID,
        &K_TYPE_STATE_OR_PROVINCE_NAME_OID,
        &K_TYPE_ORGANIZATION_UNIT_NAME_OID,
        &K_TYPE_GIVEN_NAME_OID,
        b"\x2a\x03",
        b"\x80",
    ];
    for typ in types {
        for tag in [4, 12, 19, 20, 22, 28, 30] {
            let values: [&[u8]; 7] = [b"", b" A   B ", b"#a+<b>,;\"\\", b"\xff", b"\x00A", b"\x00\x00\x00Z", b"\xd8\x00"];
            for s in values {
                cases.add(b'M', rdn(attr(typ, tag, s)));
            }
        }
    }

    let san = seq(cat!(
        tlv(0x82, "a.example.com"),
        tlv(0x81, "bad@example.com"),
        tlv(0x87, b"\x0a\x00\x00\x01"),
        tlv(0xa4, seq(&cn)),
        tlv(0x86, "https://example.com"),
        tlv(0x88, b"\x2a"),
        tlv(0xa0, "x"),
        tlv(0xa3, "y"),
        tlv(0xa5, "z"),
    ));
    cases.mutate(b'G', &san);
    let pm = cat!(
        seq(tlv(0x82, "example.com")),
        seq(tlv(0x81, "example.com")),
        seq(tlv(0x87, b"\x0a\x00\x00\x00\xff\x00\x00\x00"))
    );
    let ex = cat!(
        seq(tlv(0x82, "bad.example.com")),
        seq(tlv(0x81, "Bad@example.com")),
        seq(tlv(0x87, b"\x0a\x03\x00\x00\xff\xff\x00\x00"))
    );
    let nc = seq(cat!(tlv(0xa0, pm), tlv(0xa1, ex)));
    cases.mutate(b'N', &nc);
    for s in [
        tlv(0x82, ".example.com"),
        tlv(0x82, ""),
        tlv(0x81, ".example.com"),
        tlv(0x81, "x@@example.com"),
        tlv(0x81, ""),
        tlv(0x86, "uri"),
        tlv(0xa4, seq(&cn)),
        tlv(0x87, [0; 32]),
    ] {
        for tag in [0xa0, 0xa1] {
            for kind in [b'N', b'n'] {
                cases.add(kind, seq(tlv(tag, seq(&s))));
            }
        }
    }

    let policy = |id: &[u8], qual: &[u8]| seq(cat!(oid(id), seq(seq(cat!(oid(qual), tlv(22, "https://example.com/cps"))))));
    let policies = seq(cat!(policy(b"\x2a\x04", &K_CPS_POINTER_ID), seq(oid(b"\x2a\x03"))));
    cases.mutate(b'P', &policies);
    for id in [&K_ANY_POLICY_OID[..], b"\x2a\x03"] {
        for q in [&K_CPS_POINTER_ID[..], &K_USER_NOTICE_ID, b"\x2a\x01"] {
            cases.add(b'P', seq(policy(id, q)));
        }
        for extra in [
            seq(""),
            seq(seq(oid(&K_USER_NOTICE_ID))),
            seq(seq(cat!(oid(&K_CPS_POINTER_ID), NULL, NULL))),
            cat!(seq(""), NULL),
        ] {
            cases.add(b'P', seq(seq(cat!(oid(id), extra))));
        }
        cases.add(b'P', seq(cat!(seq(oid(id)), seq(oid(id)))));
    }
    cases.mutate(
        b'R',
        seq(seq(cat!(
            tlv(0xa0, tlv(0xa0, tlv(0x86, "https://example.com/crl"))),
            tlv(0x81, b"\x01\x80"),
            tlv(0xa2, tlv(0x82, "issuer"))
        ))),
    );
    cases.add(b'R', seq(seq(tlv(0xa0, tlv(0xa1, attr(&K_TYPE_COMMON_NAME_OID, 12, "issuer"))))));
    let aia = seq(cat!(
        seq(cat!(oid(&K_AD_CA_ISSUERS_OID), tlv(0x86, "http://example.com/ca"))),
        seq(cat!(oid(&K_AD_OCSP_OID), tlv(0x86, "http://example.com/ocsp")))
    ));
    let mut extensions = Vec::new();
    let list: [(&Input, Vec<u8>); 12] = [
        (&K_BASIC_CONSTRAINTS_OID, seq(b"\x01\x01\xff\x02\x01\x03")),
        (&K_KEY_USAGE_OID, tlv(3, b"\x01\x86")),
        (&K_EXT_KEY_USAGE_OID, seq(cat!(oid(&K_SERVER_AUTH), oid(&K_CLIENT_AUTH)))),
        (&K_SUBJECT_ALT_NAME_OID, san.clone()),
        (&K_NAME_CONSTRAINTS_OID, nc.clone()),
        (&K_AUTHORITY_INFO_ACCESS_OID, aia),
        (&K_CERTIFICATE_POLICIES_OID, policies),
        (&K_POLICY_CONSTRAINTS_OID, seq(cat!(tlv(0x80, b"\x01"), tlv(0x81, b"\x00")))),
        (&K_POLICY_MAPPINGS_OID, seq(seq(cat!(oid(b"\x2a\x01"), oid(b"\x2a\x02"))))),
        (&K_INHIBIT_ANY_POLICY_OID, tlv(2, b"\x04")),
        (&K_SUBJECT_KEY_IDENTIFIER_OID, tlv(4, "ski")),
        (
            &K_AUTHORITY_KEY_IDENTIFIER_OID,
            seq(cat!(tlv(0x80, "aki"), tlv(0xa1, tlv(0x82, "example.com")), tlv(0x82, b"\x01"))),
        ),
    ];
    for (id, value) in &list {
        extensions = cat!(extensions, ext(id, true, value));
        for bad in [cat!(), cat!(NULL), seq(""), cat!(value, NULL)] {
            cases.add(b'C', fixture(b"\x01", &subject, &sig, ext(id, true, bad)));
        }
    }
    cases.mutate(b'C', fixture(b"\x01", &subject, &sig, &extensions));
    let serials: [&[u8]; 8] = [b"", b"\x00", b"\x00\x01", b"\x80", b"\xff", b"\xff\xff", b"\x7f", &[b'A'; 21]];
    for s in serials {
        for kind in [b'C', b'c'] {
            cases.add(kind, fixture(s, &subject, &sig, ""));
        }
    }
    for s in [cat!(), subject.clone(), mail.clone(), multi.clone(), rdn(attr(&K_TYPE_COMMON_NAME_OID, 19, b"\xff"))] {
        for e in [
            cat!(),
            ext(&K_SUBJECT_ALT_NAME_OID, false, &san),
            ext(&K_SUBJECT_ALT_NAME_OID, true, &san),
            ext(&K_NAME_CONSTRAINTS_OID, true, &nc),
            cat!(extensions, extensions),
        ] {
            cases.add(b'C', fixture(b"\x01", &s, seq(oid(b"\x2a\x03")), e));
        }
    }
    cases.0
}

#[test]
fn test_pki_reference() {
    compare_pki(&pki_cases(), "23bb018c4043a2d5e4f05bffb45264881301a482a148091acf6a75428d593543");
}

#[test]
fn test_parsed_certificate_ownership() {
    let mut data = fixture(
        "A",
        rdn(attr(&K_TYPE_COMMON_NAME_OID, 12, "  Sample  ")),
        seq(oid(b"\x2a")),
        ext(&K_SUBJECT_KEY_IDENTIFIER_OID, false, tlv(4, "id")),
    );
    let cert = create_parsed_certificate_from_der(&data, ParseCertificateOptions::default(), None)
        .expect("unknown algorithm should survive parsing");
    assert!(cert.subject_key_identifier.is_some() && cert.signature_algorithm.is_none());
    data.fill(0);
    assert_eq!(cert.subject_key_identifier.as_deref(), Some(&b"id"[..]));
    assert_eq!(cert.tbs.serial_number, b"A", "retained mutable input");
    let mut unconsumed = cert.extensions.clone();
    let mut v = ParsedExtension::default();
    assert!(consume_extension(&K_SUBJECT_KEY_IDENTIFIER_OID, &mut unconsumed, &mut v));
    assert!(!consume_extension(&K_SUBJECT_KEY_IDENTIFIER_OID, &mut unconsumed, &mut v), "consume once");
}

#[test]
fn test_name_check_limit() {
    let nc = create_name_constraints_from_permitted_subtrees(GeneralNames {
        dns_names: vec![String::new(); 1024],
        present_name_types: GENERAL_NAME_DNS_NAME,
        ..GeneralNames::default()
    });
    let mut errors = CertErrors::new();
    let names = GeneralNames { dns_names: vec![String::new(); 1025], ..GeneralNames::default() };
    nc.is_permitted_cert(&Input::default(), Some(&names), &mut errors);
    assert!(errors.contains_error(K_TOO_MANY_NAME_CONSTRAINT_CHECKS), "{}", errors.to_debug_string());
}
