// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
//
// Rust-only file: naiveproxy-go covers these functions only through its pki package.

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};

const SHA256_NULL: &[u8] = b"\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00";
const SHA256_ABSENT: &[u8] = b"\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01";
const SHA1_NULL: &[u8] = b"\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00";

fn marshal(f: fn(&mut CBB, NID) -> bool, md: NID) -> Option<Vec<u8>> {
    let mut cbb = CBB::default();
    let mut out = Vec::new();
    if !cbb.init(0) || !f(&mut cbb, md) || !cbb.finish(&mut out) {
        cbb.cleanup();
        return None;
    }
    Some(out)
}

#[test]
fn test_digest_algorithm() {
    assert_eq!(marshal(marshal_digest_algorithm, NID::SHA256).unwrap(), SHA256_NULL);
    assert_eq!(marshal(marshal_digest_algorithm_no_params, NID::SHA256).unwrap(), SHA256_ABSENT);
    assert_eq!(marshal(marshal_digest_algorithm, NID::SHA1).unwrap(), SHA1_NULL);

    for md in [NID::MD4, NID::MD5, NID::SHA1, NID::SHA224, NID::SHA256, NID::SHA384, NID::SHA512] {
        for f in [marshal_digest_algorithm, marshal_digest_algorithm_no_params] {
            let mut der = marshal(f, md).unwrap();
            der.extend_from_slice(b"rest");
            let mut cbs = CBS::new(&der);
            assert_eq!(parse_digest_algorithm_nid(&mut cbs), md);
            assert_eq!(cbs.data(), b"rest");
            assert_eq!(parse_digest_algorithm(&mut CBS::new(&der)), md);
        }
    }
    // These have no OID in the table.
    for md in [NID::UNDEF, NID::SHA512_256, NID::MD5SHA1] {
        assert!(marshal(marshal_digest_algorithm, md).is_none(), "{md:?}");
    }

    let invalid: [&[u8]; 6] = [
        b"",
        // Truncated.
        &SHA256_NULL[..SHA256_NULL.len() - 1],
        // An unknown OID.
        b"\x30\x07\x06\x05\x2b\x0e\x03\x02\x1b",
        // The parameter is an OCTET STRING, a NULL with contents, or has data after it.
        b"\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x04\x00",
        b"\x30\x0a\x06\x05\x2b\x0e\x03\x02\x1a\x05\x01\x00",
        b"\x30\x0b\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x05\x00",
    ];
    for der in invalid {
        assert_eq!(parse_digest_algorithm_nid(&mut CBS::new(der)), NID::UNDEF, "{der:02x?}");
        assert_eq!(parse_digest_algorithm(&mut CBS::new(der)), NID::UNDEF, "{der:02x?}");
    }
}
