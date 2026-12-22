// Rust translation of internal/boringssl/pki/ocsp_test.go (naiveproxy-go e610e492).

use super::chain_test::*;
use super::fixtures_test::*;
use super::ocsp_verify::*;
use super::reference_test::*;
use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha::sha1;
use crate::internal::boringssl::pki::der::Input;

impl Trace {
    pub(super) fn ocsp(&mut self, data: &Input) {
        let mut data = data.clone();
        let mut read = || {
            let n = usize::from(u16::from_be_bytes([data[0], data[1]]));
            let cert = ocsp_parse_certificate(&data.subspan(2, n)).unwrap();
            data = data.last(data.len() - 2 - n);
            cert
        };
        let (cert, issuer) = (read(), read());
        let mut req = Vec::new();
        self.flag(create_ocsp_request(&cert, &issuer, &mut req));
        self.dump(req);
        self.dump(create_ocsp_get_url(&cert, &issuer, "http://a").expect("URL failed"));
        for max_age in [None, Some(0), Some(86400)] {
            let mut details = OCSPResponseStatus::default();
            let status = check_ocsp(&data, &cert, &issuer, 1767225600, max_age, &mut details);
            self.num(status as i64);
            self.num(details as i64);
        }
    }
}

#[test]
fn test_ocsp_reference() {
    let leaf_ext = &*FIXTURE_LEAF;
    let leaf = signed_cert(3, "Leaf", "Root", 3, 1, leaf_ext);
    let root = signed_cert(1, "Root", "Root", 1, 1, &*FIXTURE_CA);
    let delegated = signed_cert(2, "Responder", "Root", 2, 1, ext(&K_EXT_KEY_USAGE_OID, false, seq(oid(&K_OCSP_SIGNING))));
    let wrong = signed_cert(2, "Responder", "Root", 2, 1, leaf_ext);
    let mut header = Vec::new();
    for c in [&leaf, &root] {
        header = cat!(header, (c.len() as u16).to_be_bytes(), c);
    }
    let mut cases = Vec::new();
    let mut add = |s: &[u8]| cases.push(PkiCase { kind: b'O', data: cat!(header, s) });
    let key_hash = |id: u8| {
        let spki = fixture_spki(id);
        let mut key: &[u8] = &[];
        assert!(get_subject_public_key_bytes(&spki, &mut key), "key");
        tlv(4, sha1(key))
    };
    let issuer = seq(rdn(attr(&K_TYPE_COMMON_NAME_OID, 12, "Root")));
    let cert_id = seq(cat!(
        seq(cat!(oid(b"\x2b\x0e\x03\x02\x1a"), tlv(5, ""))),
        tlv(4, sha1(&issuer)),
        key_hash(1),
        tlv(2, b"\x03")
    ));
    let (now, old, next) = (tlv(24, "20260101000000Z"), tlv(24, "20251231000000Z"), tlv(24, "20260102000000Z"));
    let (good, unknown, revoked) = (tlv(0x80, ""), tlv(0x82, ""), tlv(0xa1, &old));
    // An empty optional field is left out, otherwise it gets its explicit tag.
    let optional = |tag: u8, value: Vec<u8>| if value.is_empty() { value } else { tlv(tag, value) };
    let extensions = |exts: &[u8]| if exts.is_empty() { cat!() } else { tlv(0xa1, seq(exts)) };
    let single = |status: &[u8], at: &[u8], until: &[u8], exts: &[u8]| {
        seq(cat!(cert_id, status, at, optional(0xa0, until.to_vec()), extensions(exts)))
    };
    let response = |id: &[u8], produced: &[u8], items: &[u8], exts: &[u8], cert: &[u8], key: u8| {
        let data = seq(cat!(id, produced, seq(items), extensions(exts)));
        let cert = if cert.is_empty() { cat!() } else { tlv(0xa0, seq(cert)) };
        let signature = tlv(3, cat!([0], fixture_sign(&data, key)));
        let basic = seq(cat!(data, seq(oid(&K_OID_ECDSA_WITH_SHA256)), signature, cert));
        seq(cat!(tlv(10, b"\x00"), tlv(0xa0, seq(cat!(oid(&K_BASIC_OCSP_RESPONSE_OID), tlv(4, basic))))))
    };
    add(b"");
    for i in 0..=8 {
        add(&seq(tlv(10, [i])));
    }
    let valid = single(&good, &old, &next, b"");
    let bad = single(&revoked, &now, b"", b"");
    let id = tlv(0xa1, &issuer);
    let by_key = tlv(0xa2, key_hash(1));
    let by_other = tlv(0xa2, key_hash(2));
    let other_serial = {
        let at = index(&valid, &tlv(2, b"\x03")).unwrap();
        cat!(valid[..at], tlv(2, b"\x02"), valid[at + 3..])
    };
    for items in [
        valid.clone(),
        bad.clone(),
        cat!(valid, bad),
        cat!(bad, valid),
        cat!(single(&unknown, &now, b"", b""), valid),
        single(&good, &next, b"", b""),
        single(&revoked, &old, &now, b""),
        other_serial,
        seq(""),
        cat!(),
    ] {
        for produced in [&old, &now, &tlv(24, "20230101000000Z")] {
            for (id, cert, key) in [
                (&id, cat!(), 1),
                (&by_key, cat!(), 1),
                (&by_other, delegated.clone(), 2),
                (&by_other, wrong.clone(), 2),
                (&by_other, cat!(root, delegated), 2),
                (&by_key, cat!(), 2),
            ] {
                add(&response(id, produced, &items, b"", &cert, key));
            }
        }
    }
    for i in 0..13 {
        let status = tlv(0xa1, cat!(old, tlv(0xa0, tlv(10, [i]))));
        add(&response(&id, &now, &single(&status, &now, &next, b""), b"", b"", 1));
    }
    for exts in [
        ext(b"\x2a\x03", true, ""),
        ext(b"\x2a\x03", false, ""),
        ext(b"\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x05", true, ""),
        cat!("bad"),
    ] {
        add(&response(&id, &now, &single(&revoked, &now, &next, &exts), b"", b"", 1));
        add(&response(&id, &now, &valid, &exts, b"", 1));
    }
    let original = response(&id, &now, &bad, b"", b"", 1);
    for i in 0..original.len() {
        let mut b = original.clone();
        b[i] ^= 0x80;
        add(&b);
        add(&original[..i]);
    }
    for (raw, want) in [
        (original.clone(), OCSPRevocationStatus::Revoked),
        (response(&by_other, &now, &valid, b"", &delegated, 2), OCSPRevocationStatus::Good),
        (response(&by_other, &now, &bad, b"", &wrong, 2), OCSPRevocationStatus::Unknown),
    ] {
        let mut details = OCSPResponseStatus::default();
        let got = check_ocsp_with_der(
            &Input::from(raw),
            &Input::copy_from_slice(&leaf),
            &Input::copy_from_slice(&root),
            1767225600,
            None,
            &mut details,
        );
        assert_eq!(got, want, "details {details:?}");
    }
    compare_pki(&cases, "0dc7668dd152a9320bb46ad86776c50521073fbebf14bee7b6b3dd226c564803");
}
