// Rust translation of internal/boringssl/crypto/pkcs7/pkcs7_test.go (naiveproxy-go e610e492).

use super::pkcs7::parse_header;
use super::*;
use crate::internal::boringssl::crypto::bytestring::CBS;

#[test]
fn test_get_raw_certificates_rollback() {
    // SignedData with an empty SEQUENCE followed by an OCTET STRING in the
    // certificates set. Raw extraction checks each outer tag only.
    let mut message = vec![
        0x30, 28, 0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, //
        0xa0, 15, 0x30, 13, 0x02, 1, 1, 0x31, 0, 0x30, 0, //
        0xa0, 4, 0x30, 0, 0x04, 0,
    ];
    let mut out = vec![b"prior certificate".to_vec()];
    assert!(!get_raw_certificates(&mut out, &mut CBS::new(&message)), "accepted non-certificate member");
    assert_eq!(out, [b"prior certificate".to_vec()], "failed to roll back certificate list");

    let n = message.len();
    message[n - 2] = 0x30;
    let mut source = CBS::new(&message);
    assert!(
        get_raw_certificates(&mut out, &mut source)
            && source.len() == 0
            && out.len() == 3
            && out[1] == [0x30, 0]
            && out[2] == [0x30, 0],
        "failed to append raw certificates: {out:x?}"
    );
}

#[test]
fn test_header_storage() {
    // The SignedData still contains a set with a single empty SEQUENCE.
    let contents = [
        0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, //
        0xa0, 13, 0x30, 11, 0x02, 1, 1, 0x31, 0, 0x30, 0, //
        0xa0, 2, 0x30, 0,
    ];
    let der = [&[0x30, contents.len() as u8][..], &contents].concat();
    let mut ber = [&[0x30, 0x80][..], &contents, &[0, 0]].concat();
    let mut storage = vec![1u8];
    {
        let mut signed_data = CBS::default();
        let mut source = CBS::new(&der);
        assert!(
            parse_header(&mut storage, &mut signed_data, &mut source)
                && source.len() == 0
                && signed_data.mem_equal(&[0xa0, 2, 0x30, 0]),
            "unexpected cursor for DER"
        );
        assert_eq!(signed_data.data().as_ptr(), der[der.len() - 4..].as_ptr(), "unexpected copy for DER");
    }
    assert!(storage.is_empty(), "unexpected copy for DER");
    {
        let mut signed_data = CBS::default();
        let mut source = CBS::new(&ber);
        assert!(
            parse_header(&mut storage, &mut signed_data, &mut source)
                && source.len() == 0
                && signed_data.mem_equal(&[0xa0, 2, 0x30, 0]),
            "missing converted DER storage"
        );
    }
    assert_eq!(storage, der, "missing converted DER storage");
    ber[12] = 1; // ContentInfo carries a different content type.
    assert!(!parse_header(&mut storage, &mut CBS::default(), &mut CBS::new(&ber)));
    assert!(storage.is_empty(), "failed parse retained temporary DER");
}
