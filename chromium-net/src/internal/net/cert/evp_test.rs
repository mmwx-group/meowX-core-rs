// Rust translation of internal/net/cert/evp_test.go (naiveproxy-go e610e492).

use super::cert_verify_proc_test::test_certificate;
use super::*;
use crate::internal::boringssl::crypto::{bytestring as bs, evp};
use crate::internal::boringssl::pki::{self, der::Input};

#[test]
fn test_get_public_key_info() {
    let (_, raw) = test_certificate("proxy");
    assert_eq!(get_public_key_info(&raw), (256, PublicKeyType::ECDSA));
    // For the other SPKIs only the fields skipped by SeekToSPKI are needed.
    for (oid, n, bits) in [
        (&b"\x2b\x65\x70"[..], 32, 253),
        (b"\x2b\x65\x70", 31, 0),
        (b"\x60\x86\x48\x01\x65\x03\x04\x03\x11", 1312, 1312 * 8),
        (b"\x60\x86\x48\x01\x65\x03\x04\x03\x12", 1952, 1952 * 8),
        (b"\x60\x86\x48\x01\x65\x03\x04\x03\x13", 2592, 2592 * 8),
    ] {
        let mut out = bs::CBB::default();
        let [mut cert, mut tbs, mut spki, mut alg, mut key] = std::array::from_fn(|_| bs::CBB::default());
        let mut buf = Vec::new();
        assert!(
            out.init(0)
                && out.add_asn1(&mut cert, bs::Tag::SEQUENCE)
                && cert.add_asn1(&mut tbs, bs::Tag::SEQUENCE)
                && tbs.add_bytes(&[2, 1, 1, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0])
                && tbs.add_asn1(&mut spki, bs::Tag::SEQUENCE)
                && spki.add_asn1(&mut alg, bs::Tag::SEQUENCE)
                && alg.add_asn1_element(bs::Tag::OBJECT, oid)
                && spki.add_asn1(&mut key, bs::Tag::BIT_STRING)
                && key.add_u8(0)
                && key.add_bytes(&vec![0xa5; n])
                && out.finish_array(&mut buf),
            "failed to build SPKI fixture"
        );
        let buf = Input::from(buf);
        assert_eq!(get_public_key_info(&buf), (bits, PublicKeyType::Unknown), "OID {oid:x?} size {n}");
        if bits == 253 {
            let mut elem = Input::default();
            assert!(
                extract_spki_from_der_cert(&buf, &mut elem) && pki::parse_public_key(&elem).is_none(),
                "Ed25519 is excluded from the issuer key list"
            );
            let trailing = [&elem[..], &[0]].concat();
            let mut cbs = bs::CBS::new(&trailing);
            assert!(
                evp::parse_public_key(&mut cbs).is_some() && cbs.len() == 1 && public_key_from_bytes(&trailing).is_none(),
                "only the Chromium wrapper requires an exact SPKI"
            );
        }
    }
}
