// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/digest/digest_extra.cc at ac39ea6853833c1f18fd23614091d11855e71752
// (NaiveProxy v154.0.8037.49-5, via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::{Tag, CBB, CBS};

/// NIDs from include/openssl/nid.h. Only algorithm identity is needed here.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct NID(pub i32);

impl NID {
    pub const UNDEF: NID = NID(0);
    pub const MD4: NID = NID(257);
    pub const MD5: NID = NID(4);
    pub const SHA1: NID = NID(64);
    pub const SHA224: NID = NID(675);
    pub const SHA256: NID = NID(672);
    pub const SHA384: NID = NID(673);
    pub const SHA512: NID = NID(674);
    pub const SHA512_256: NID = NID(962);
    pub const MD5SHA1: NID = NID(114);
}

// The certificate parser recognizes the legacy algorithm identifiers.
// Only the six SHA methods are used for client digest operations.
static MD4_METHOD: Method = Method { nid: NID::MD4, md_size: 0, init: None };
static MD5_METHOD: Method = Method { nid: NID::MD5, md_size: 0, init: None };
static MD5SHA1_METHOD: Method = Method { nid: NID::MD5SHA1, md_size: 0, init: None };

static NID_TO_DIGEST_MAPPING: [&Method; 9] = [
    &MD4_METHOD,
    &MD5_METHOD,
    &SHA1_METHOD,
    &SHA224_METHOD,
    &SHA256_METHOD,
    &SHA384_METHOD,
    &SHA512_METHOD,
    &SHA512_256_METHOD,
    &MD5SHA1_METHOD,
];

pub(super) fn method_for_nid(nid: NID) -> Option<&'static Method> {
    if nid == NID::UNDEF {
        return None;
    }
    for md in NID_TO_DIGEST_MAPPING {
        if md.nid == nid {
            return Some(md);
        }
    }
    None
}

pub fn get_digest_by_nid(nid: NID) -> NID {
    let Some(md) = method_for_nid(nid) else {
        return NID::UNDEF;
    };
    md.nid
}

struct MdOid {
    oid: &'static [u8],
    nid: NID,
}

static MD_OIDS: [MdOid; 7] = [
    MdOid { oid: b"\x2a\x86\x48\x86\xf7\x0d\x02\x04", nid: NID::MD4 },
    MdOid { oid: b"\x2a\x86\x48\x86\xf7\x0d\x02\x05", nid: NID::MD5 },
    MdOid { oid: b"\x2b\x0e\x03\x02\x1a", nid: NID::SHA1 },
    MdOid { oid: b"\x60\x86\x48\x01\x65\x03\x04\x02\x01", nid: NID::SHA256 },
    MdOid { oid: b"\x60\x86\x48\x01\x65\x03\x04\x02\x02", nid: NID::SHA384 },
    MdOid { oid: b"\x60\x86\x48\x01\x65\x03\x04\x02\x03", nid: NID::SHA512 },
    MdOid { oid: b"\x60\x86\x48\x01\x65\x03\x04\x02\x04", nid: NID::SHA224 },
];

fn cbs_to_digest_nid(c: &CBS<'_>) -> NID {
    for md in &MD_OIDS {
        if c.data() == md.oid {
            return md.nid;
        }
    }
    NID::UNDEF
}

pub fn parse_digest_algorithm_nid(c: &mut CBS<'_>) -> NID {
    let mut algorithm = CBS::default();
    let mut oid = CBS::default();
    if !c.get_asn1(&mut algorithm, Tag::SEQUENCE) || !algorithm.get_asn1(&mut oid, Tag::OBJECT) {
        return NID::UNDEF;
    }
    let ret = cbs_to_digest_nid(&oid);
    if ret == NID::UNDEF {
        return NID::UNDEF;
    }
    if algorithm.len() > 0 {
        let mut param = CBS::default();
        if !algorithm.get_asn1(&mut param, Tag::NULL) || param.len() != 0 || algorithm.len() != 0 {
            return NID::UNDEF;
        }
    }
    ret
}

pub fn parse_digest_algorithm(c: &mut CBS<'_>) -> NID {
    let nid = parse_digest_algorithm_nid(c);
    if nid == NID::UNDEF {
        return NID::UNDEF;
    }
    get_digest_by_nid(nid)
}

fn marshal_digest_algorithm_impl(b: &mut CBB, md: NID, with_null: bool) -> bool {
    let mut algorithm = CBB::default();
    let mut oid = CBB::default();
    let mut null = CBB::default();
    if !b.add_asn1(&mut algorithm, Tag::SEQUENCE) || !algorithm.add_asn1(&mut oid, Tag::OBJECT) {
        return false;
    }
    let mut found = false;
    for entry in &MD_OIDS {
        if md == entry.nid {
            if !oid.add_bytes(entry.oid) {
                return false;
            }
            found = true;
            break;
        }
    }
    if !found {
        return false;
    }
    if (with_null && !algorithm.add_asn1(&mut null, Tag::NULL)) || !b.flush() {
        return false;
    }
    true
}

pub fn marshal_digest_algorithm(b: &mut CBB, md: NID) -> bool {
    marshal_digest_algorithm_impl(b, md, true)
}

pub fn marshal_digest_algorithm_no_params(b: &mut CBB, md: NID) -> bool {
    marshal_digest_algorithm_impl(b, md, false)
}
