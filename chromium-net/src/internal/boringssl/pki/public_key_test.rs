// Rust translation of internal/boringssl/pki/public_key_test.go (naiveproxy-go e610e492).

use super::fixtures_test::*;
use super::reference_test::*;
use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::fipsmodule::keccak::{self, Config};
use crate::internal::boringssl::crypto::{bn, ec, evp};
use crate::internal::boringssl::pki::der::Input;

impl Trace {
    pub(super) fn public_key(&mut self, data: &Input) {
        let key = parse_public_key(data);
        self.flag(key.is_some());
        let Some(key) = key else {
            return;
        };
        self.num(key.id().0);
        self.num(key.size());
        self.num(key.bits());
        if key.id() == evp::KeyID::RSA {
            let rsa = key.get0_rsa().unwrap();
            self.num(rsa.bits());
            self.num(rsa.size());
        } else if key.id() == evp::KeyID::EC {
            // include/openssl/nid.h maps named groups to these curve NIDs.
            let nids = [(&ec::P256, 415), (&ec::P384, 715), (&ec::P521, 716)];
            let group = key.get_ec_curve_nid().unwrap();
            self.num(nids.iter().find(|(g, _)| *g == group).unwrap().1);
            self.num(key.get_ec_point_conv_form());
        }
        let mut b = bs::CBB::default();
        assert!(b.init(128) && evp::marshal_public_key(&mut b, &key), "public key marshal failed");
        self.dump(&*b.data());
    }

    pub(super) fn sponge(&mut self, data: &[u8]) {
        for config in [
            Config::SHA3_256,
            Config::SHA3_512,
            Config::SHAKE128,
            Config::SHAKE256,
            Config::TurboSHAKE128,
            Config::TurboSHAKE256,
        ] {
            let size = match config {
                Config::SHA3_256 => 32,
                Config::SHA3_512 => 64,
                _ => 345,
            };
            let mut out = vec![0; size];
            let mut state = keccak::State::new();
            state.init(config);
            for chunk in data.chunks(71) {
                state.absorb(chunk);
            }
            if size > 64 {
                let (first, second) = out.split_at_mut(137);
                state.squeeze(first);
                state.squeeze(second);
            } else {
                state.squeeze(&mut out);
            }
            self.dump(&out);
            let mut whole = vec![0; size];
            keccak::keccak(&mut whole, data, config);
            assert_eq!(whole, out, "streaming Keccak differs from one-shot");
        }
    }
}

/// The base point of `group`, uncompressed and compressed.
fn generator(group: &ec::Group) -> (Vec<u8>, Vec<u8>) {
    let params = group.params();
    let size = params.bit_size.div_ceil(8);
    let bytes = |n: &bn::BigNum| {
        let mut out = vec![0; size];
        assert!(bn::to_bin_padded(&mut out, n));
        out
    };
    let (x, y) = (bytes(&params.gx), bytes(&params.gy));
    (cat!([4], x, y), cat!([2 | (y[size - 1] & 1)], x))
}

#[test]
fn test_public_key_reference() {
    let mut cases: Vec<PkiCase> = Vec::new();
    let mut add = |s: &[u8]| cases.push(PkiCase { kind: b'K', data: s.to_vec() });
    let spki = |alg: &[u8], params: &[u8], key: &[u8]| seq(cat!(seq(cat!(oid(alg), params)), tlv(3, cat!([0], key))));
    fn mutate(add: &mut impl FnMut(&[u8]), s: &[u8]) {
        add(s);
        for i in 0..s.len() {
            let mut b = s.to_vec();
            b[i] ^= 0x80;
            add(&b);
            add(&s[..i]);
        }
        add(&cat!(s, [0]));
    }
    const RSA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    const EC_KEY: &[u8] = b"\x2a\x86\x48\xce\x3d\x02\x01";
    const NULL: &[u8] = b"\x05\x00";
    const EXPONENT: &[u8] = b"\x01\x00\x01";
    let modulus = cat!([0], [0xff; 64]);
    let pk = |n: &[u8], e: &[u8]| seq(cat!(tlv(2, n), tlv(2, e)));
    mutate(&mut add, &spki(RSA, NULL, &pk(&modulus, EXPONENT)));
    for param in [cat!(), cat!(NULL, NULL), seq(""), tlv(5, [0])] {
        add(&spki(RSA, &param, &pk(&modulus, EXPONENT)));
    }
    let exponents: [&[u8]; 10] = [
        b"",
        b"\x00",
        b"\x01",
        b"\x02",
        b"\x03",
        b"\x04",
        b"\xff",
        b"\x00\x03",
        b"\x01\xff\xff\xff\xff",
        b"\x02\x00\x00\x00\x01",
    ];
    for e in exponents {
        add(&spki(RSA, NULL, &pk(&modulus, e)));
    }
    for n in [
        modulus[..64].to_vec(),
        modulus[1..].to_vec(),
        cat!([1], [0xff; 64]),
        cat!([1], [0xff; 65]),
        cat!(modulus[..64], [0xfe]),
        cat!([0], [0xff; 2048]),
        cat!([1], [0xff; 2048]),
    ] {
        add(&spki(RSA, NULL, &pk(&n, EXPONENT)));
    }
    for group in [&ec::P256, &ec::P384, &ec::P521] {
        let (point, compressed) = generator(group);
        let curve = oid(group.oid);
        mutate(&mut add, &spki(EC_KEY, &curve, &point));
        mutate(&mut add, &spki(EC_KEY, &curve, &compressed));
        for params in [cat!(), NULL.to_vec(), seq(""), oid("\x2a"), cat!(curve, NULL)] {
            add(&spki(EC_KEY, &params, &point));
        }
        for bad in [cat!(), cat!([0]), cat!([6], point[1..]), cat!([2], vec![0xff; compressed.len() - 1])] {
            add(&spki(EC_KEY, &curve, &bad));
        }
    }
    for (i, alg) in [&K_OID_ALG_MLDSA44, &K_OID_ALG_MLDSA65, &K_OID_ALG_MLDSA87].into_iter().enumerate() {
        let data: Vec<u8> = (0..32 + 320 * (4 + 2 * i)).map(|j| (j * 113 + 17) as u8).collect();
        let mut add = |s: &[u8]| cases.push(PkiCase { kind: b'K', data: s.to_vec() });
        for n in [0, 31, 32, data.len() - 1, data.len()] {
            add(&spki(alg, b"", &data[..n]));
        }
        add(&spki(alg, b"", &cat!(data, "x")));
        add(&spki(alg, NULL, &data));
        add(&spki(alg, b"", &vec![0xff; data.len()]));
        cases.push(PkiCase { kind: b'S', data });
    }
    for n in [0, 1, 70, 71, 72, 73, 135, 136, 137, 167, 168, 169, 272, 336, 513, 2048] {
        cases.push(PkiCase { kind: b'S', data: vec![0xa3; n] });
    }
    compare_pki(&cases, "3009da902fd0c273f593b890f7724fceb0aec4be28e77121d32d9de7cce99b84");
}
