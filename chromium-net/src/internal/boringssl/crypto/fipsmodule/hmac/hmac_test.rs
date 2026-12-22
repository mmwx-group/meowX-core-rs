// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
//
// Rust-only file: naiveproxy-go uses Go's crypto/hmac, which has its own tests. The known answers are
// from RFC 2202 (SHA-1) and RFC 4231 (SHA-2); random inputs are compared with `ring`.

use super::*;
use crate::internal::boringssl::crypto::digest::*;
use crate::internal::boringssl::crypto::internal::rand_bytes;

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}

fn random_vec(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rand_bytes(&mut v);
    v
}

/// one_shot computes the MAC with `hmac` into an oversized buffer.
fn one_shot(md: HashFunc, key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = [0xaa; MAX_MD_SIZE + 1];
    let mut n = usize::MAX;
    assert!(hmac(md, key, data, &mut out, Some(&mut n)));
    assert_eq!(n, md().size());
    assert!(out[n..].iter().all(|&b| b == 0xaa));
    out[..n].to_vec()
}

struct Kat {
    key: &'static [u8],
    data: &'static [u8],
    /// The MACs with SHA-224, SHA-256, SHA-384 and SHA-512.
    macs: [&'static str; 4],
}

const KEY4: [u8; 25] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
    0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
];

// RFC 4231, section 4, test cases 1-4, 6 and 7. (Case 5 is about truncation.)
const RFC4231: [Kat; 6] = [
    Kat {
        key: &[0x0b; 20],
        data: b"Hi There",
        macs: [
            "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            concat!(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c",
                "faea9ea9076ede7f4af152e8b2fa9cb6",
            ),
            concat!(
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde",
                "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ),
        ],
    },
    Kat {
        key: b"Jefe",
        data: b"what do ya want for nothing?",
        macs: [
            "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            concat!(
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e",
                "8e2240ca5e69e2c78b3239ecfab21649",
            ),
            concat!(
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554",
                "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ),
        ],
    },
    Kat {
        key: &[0xaa; 20],
        data: &[0xdd; 50],
        macs: [
            "7fb3cb3588c6c1f6ffa9694d7d6ad2649365b0c1f65d69d1ec8333ea",
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            concat!(
                "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b",
                "2a5ab39dc13814b94e3ab6e101a34f27",
            ),
            concat!(
                "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39",
                "bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
            ),
        ],
    },
    Kat {
        key: &KEY4,
        data: &[0xcd; 50],
        macs: [
            "6c11506874013cac6a2abc1bb382627cec6a90d86efc012de7afec5a",
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            concat!(
                "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e",
                "6801dd23c4a7d679ccf8a386c674cffb",
            ),
            concat!(
                "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db",
                "a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
            ),
        ],
    },
    Kat {
        key: &[0xaa; 131],
        data: b"Test Using Larger Than Block-Size Key - Hash Key First",
        macs: [
            "95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            concat!(
                "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c6",
                "0c2ef6ab4030fe8296248df163f44952",
            ),
            concat!(
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352",
                "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ),
        ],
    },
    Kat {
        key: &[0xaa; 131],
        data: b"This is a test using a larger than block-size key and a larger than block-size data. \
           The key needs to be hashed before being used by the HMAC algorithm.",
        macs: [
            "3a854166ac5d9f023f54d517d0b39dbd946770db9c2b95c9f6f565d1",
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            concat!(
                "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5",
                "a678cc31e799176d3860e6110c46523e",
            ),
            concat!(
                "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944",
                "b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
            ),
        ],
    },
];

#[test]
fn test_rfc2202_sha1() {
    // RFC 2202, section 3, test cases 1, 2 and 6.
    let tests: [(&[u8], &[u8], &str); 3] = [
        (
            &[0x0b; 20],
            b"Hi There",
            "b617318655057264e28bc0b6fb378c8ef146be00",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        ),
        (
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "aa4ae5e15272d00e95705637ce8a3b55ed402112",
        ),
    ];
    for (key, data, want) in tests {
        assert_eq!(to_hex(&one_shot(new_sha1, key, data)), want);
    }
}

#[test]
fn test_rfc4231() {
    for (i, kat) in RFC4231.iter().enumerate() {
        for (md, want) in [new_sha224, new_sha256, new_sha384, new_sha512].into_iter().zip(kat.macs) {
            assert_eq!(to_hex(&one_shot(md, kat.key, kat.data)), want, "test {i}");
        }
    }
}

#[test]
fn test_against_ring() {
    let algs: [(HashFunc, ring::hmac::Algorithm); 4] = [
        (new_sha1, ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
        (new_sha256, ring::hmac::HMAC_SHA256),
        (new_sha384, ring::hmac::HMAC_SHA384),
        (new_sha512, ring::hmac::HMAC_SHA512),
    ];
    for (md, ring_alg) in algs {
        // Shorter than, equal to and longer than the block and digest sizes.
        for key_len in [0, 1, 20, 32, 48, 63, 64, 65, 127, 128, 129, 200, 1000] {
            for data_len in [0, 1, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 1000] {
                let key = random_vec(key_len);
                let data = random_vec(data_len);
                let want = ring::hmac::sign(&ring::hmac::Key::new(ring_alg, &key), &data);
                assert_eq!(one_shot(md, &key, &data), want.as_ref(), "key {key_len}, data {data_len}");

                let mut mac = HmacCtx::new(md, &key);
                for piece in data.chunks(1 + data_len / 3) {
                    mac.write(piece);
                }
                assert_eq!(mac.sum(Vec::new()), want.as_ref(), "key {key_len}, data {data_len}");
            }
        }
    }
}

#[test]
fn test_hash_trait() {
    for md in [new_sha1, new_sha224, new_sha256, new_sha384, new_sha512, new_sha512_256] {
        let key = random_vec(33);
        let mut mac = HmacCtx::new(md, &key);
        assert_eq!((mac.size(), mac.block_size()), (md().size(), md().block_size()));
        assert_eq!(mac.sum(Vec::new()), one_shot(md, &key, b""));

        // sum does not change the state, and appends.
        mac.write(b"first");
        assert_eq!(mac.sum(b"x".to_vec()), [b"x".to_vec(), one_shot(md, &key, b"first")].concat());
        let copy = mac.clone_box();
        mac.write(b"second");
        assert_eq!(mac.sum(Vec::new()), one_shot(md, &key, b"firstsecond"));
        assert_eq!(copy.sum(Vec::new()), one_shot(md, &key, b"first"));

        // reset keeps the key.
        mac.reset();
        mac.write(b"third");
        assert_eq!(mac.sum(Vec::new()), one_shot(md, &key, b"third"));
    }
}

/// The key and hash function rules of `HMAC_Init_ex`.
#[test]
fn test_init_ex() {
    let mut ctx = HmacCtx::default();
    let mut out = [0u8; MAX_MD_SIZE];
    let mut n = usize::MAX;
    assert!(!hmac_init_ex(&mut ctx, None, None) && !hmac_init_ex(&mut ctx, Some(b"key"), None));
    assert!(!hmac_update(&mut ctx, b"data") && !hmac_final(&mut ctx, &mut out, Some(&mut n)) && n == 0);
    assert!(hmac_size(&ctx) == 0 && hmac_ctx_get_md(&ctx).is_none());
    let mut copy = HmacCtx::default();
    assert!(!hmac_ctx_copy_ex(&mut copy, &ctx));

    let mut check = |ctx: &mut HmacCtx, want: Vec<u8>| {
        assert!(hmac_update(ctx, b"da") && hmac_update(ctx, b"ta"));
        // A short buffer is refused and does not finish the operation.
        assert!(!hmac_final(ctx, &mut out[..want.len() - 1], Some(&mut n)) && n == 0);
        assert!(hmac_final(ctx, &mut out, Some(&mut n)));
        assert_eq!((hmac_size(ctx), &out[..n]), (want.len(), &want[..]));
        // The operation is over.
        assert!(!hmac_update(ctx, b"data") && !hmac_final(ctx, &mut out, None));
    };
    assert!(hmac_init_ex(&mut ctx, Some(b"key"), Some(new_sha256)));
    check(&mut ctx, one_shot(new_sha256, b"key", b"data"));
    // Neither: same key and hash.
    assert!(hmac_init_ex(&mut ctx, None, None));
    check(&mut ctx, one_shot(new_sha256, b"key", b"data"));
    // The same hash without a key: the previous key, not the empty one.
    assert!(hmac_init_ex(&mut ctx, None, Some(new_sha256)));
    check(&mut ctx, one_shot(new_sha256, b"key", b"data"));
    // Only a key: same hash.
    assert!(hmac_init_ex(&mut ctx, Some(b"other key"), None));
    check(&mut ctx, one_shot(new_sha256, b"other key", b"data"));
    // Another hash without a key: the empty key. SHA-224 has the same context type as SHA-256.
    assert!(hmac_init_ex(&mut ctx, None, Some(new_sha224)));
    check(&mut ctx, one_shot(new_sha224, b"", b"data"));

    assert!(hmac_init_ex(&mut ctx, Some(b"key"), Some(new_sha384)) && hmac_update(&mut ctx, b"da"));
    assert!(hmac_ctx_copy_ex(&mut copy, &ctx));
    for c in [&mut ctx, &mut copy] {
        let mut out = [0u8; 48];
        assert!(hmac_update(c, b"ta") && hmac_final(c, &mut out, None));
        assert_eq!(out[..], one_shot(new_sha384, b"key", b"data"));
    }
    hmac_ctx_reset(&mut ctx);
    assert!(!hmac_init_ex(&mut ctx, None, None));
}
