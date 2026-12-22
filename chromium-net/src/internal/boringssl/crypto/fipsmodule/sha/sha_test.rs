// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
//
// Rust-only file: naiveproxy-go uses Go's crypto/sha1, crypto/sha256 and crypto/sha512, which have
// their own tests. The known answers are the FIPS 180-4 examples (the empty string, "abc", the
// 448-bit and 896-bit messages and one million "a"s); random inputs are compared with `ring`.

use super::*;
use crate::internal::boringssl::crypto::internal::rand_bytes;

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}

fn random_vec(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rand_bytes(&mut v);
    v
}

fn random_below(n: usize) -> usize {
    let mut b = [0u8; 8];
    rand_bytes(&mut b);
    (u64::from_le_bytes(b) % n as u64) as usize
}

fn kat_messages() -> [Vec<u8>; 5] {
    [
        b"".to_vec(),
        b"abc".to_vec(),
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".to_vec(),
        concat!(
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn",
            "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        )
        .as_bytes()
        .to_vec(),
        vec![b'a'; 1_000_000],
    ]
}

const SHA1_KATS: [&str; 5] = [
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "a9993e364706816aba3e25717850c26c9cd0d89d",
    "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
    "a49b2446a02c645bf419f995b67091253a04a259",
    "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
];

const SHA224_KATS: [&str; 5] = [
    "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
    "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525",
    "c97ca9a559850ce97a04a96def6d99a9e0e0e2ab14e6b8df265fc0b3",
    "20794655980c91d8bbb4c1ea97618a4bf03f42581948b2ee4ee7ad67",
];

const SHA256_KATS: [&str; 5] = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
];

const SHA384_KATS: [&str; 5] = [
    "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6b0455a8520bc4e6f5fe95b1fe3c8452b",
    "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
    "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985",
];

const SHA512_KATS: [&str; 5] = [
    concat!(
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce",
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    ),
    concat!(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    ),
    concat!(
        "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c335",
        "96fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
    ),
    concat!(
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018",
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    ),
    concat!(
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb",
        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
    ),
];

const SHA512_256_KATS: [&str; 5] = [
    "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
    "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
    "bde8e1f9f19bb9fd3406c90ec6bc47bd36d8ada9f11880dbc8a22a7078b6a461",
    "3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a",
    "9a59a052930187a97038cae692f30708aa6491923ef5194394dc68d56c74fb21",
];

const CROSS_CHECK_LENGTHS: [usize; 16] =
    [0, 1, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 1000, 100_000];

/// Alg describes one hash function through its C-style entry points.
struct Alg<Ctx> {
    kats: &'static [&'static str; 5],
    init: fn(&mut Ctx),
    update: fn(&mut Ctx, &[u8]),
    finish: fn(&mut Ctx) -> Vec<u8>,
    one_shot: fn(&[u8]) -> Vec<u8>,
    ring: Option<&'static ring::digest::Algorithm>,
}

/// hash_in_pieces splits `data` at random places, empty pieces included.
fn hash_in_pieces<Ctx: Default>(alg: &Alg<Ctx>, data: &[u8]) -> Vec<u8> {
    let mut ctx = Ctx::default();
    (alg.init)(&mut ctx);
    let max_piece = [2, 17, 64, 65, 128, 200, 4096][random_below(7)];
    let mut rest = data;
    while !rest.is_empty() {
        let n = random_below(max_piece + 1).min(rest.len());
        (alg.update)(&mut ctx, &rest[..n]);
        rest = &rest[n..];
    }
    (alg.finish)(&mut ctx)
}

fn run<Ctx: Default>(alg: &Alg<Ctx>) {
    for (msg, want) in kat_messages().iter().zip(alg.kats) {
        assert_eq!(to_hex(&(alg.one_shot)(msg)), *want, "one-shot, {} bytes", msg.len());
        assert_eq!(to_hex(&hash_in_pieces(alg, msg)), *want, "streaming, {} bytes", msg.len());
    }

    for len in CROSS_CHECK_LENGTHS {
        let iterations = if len > 1000 { 4 } else { 32 };
        for _ in 0..iterations {
            let data = random_vec(len);
            let got = (alg.one_shot)(&data);
            assert_eq!(hash_in_pieces(alg, &data), got, "streaming, {len} bytes");
            if let Some(ring_alg) = alg.ring {
                assert_eq!(ring::digest::digest(ring_alg, &data).as_ref(), &got[..], "ring, {len} bytes");
            }
        }
    }
}

macro_rules! finish {
    ($f:ident, $len:expr) => {
        |ctx| {
            let mut out = [0u8; $len];
            $f(&mut out, ctx);
            out.to_vec()
        }
    };
}

#[test]
fn test_sha1() {
    run(&Alg::<ShaCtx> {
        kats: &SHA1_KATS,
        init: sha1_init,
        update: sha1_update,
        finish: finish!(sha1_final, SHA_DIGEST_LENGTH),
        one_shot: |d| sha1(d).to_vec(),
        ring: Some(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY),
    });
}

#[test]
fn test_sha224() {
    // ring has no SHA-224.
    run(&Alg::<Sha256Ctx> {
        kats: &SHA224_KATS,
        init: sha224_init,
        update: sha224_update,
        finish: finish!(sha224_final, SHA224_DIGEST_LENGTH),
        one_shot: |d| sha224(d).to_vec(),
        ring: None,
    });
}

#[test]
fn test_sha224_against_sha2_crate() {
    use sha2::Digest;
    for len in CROSS_CHECK_LENGTHS {
        let data = random_vec(len);
        assert_eq!(sha224(&data)[..], sha2::Sha224::digest(&data)[..], "{len} bytes");
    }
}

#[test]
fn test_sha256() {
    run(&Alg::<Sha256Ctx> {
        kats: &SHA256_KATS,
        init: sha256_init,
        update: sha256_update,
        finish: finish!(sha256_final, SHA256_DIGEST_LENGTH),
        one_shot: |d| sha256(d).to_vec(),
        ring: Some(&ring::digest::SHA256),
    });
}

#[test]
fn test_sha384() {
    run(&Alg::<Sha512Ctx> {
        kats: &SHA384_KATS,
        init: sha384_init,
        update: sha384_update,
        finish: finish!(sha384_final, SHA384_DIGEST_LENGTH),
        one_shot: |d| sha384(d).to_vec(),
        ring: Some(&ring::digest::SHA384),
    });
}

#[test]
fn test_sha512() {
    run(&Alg::<Sha512Ctx> {
        kats: &SHA512_KATS,
        init: sha512_init,
        update: sha512_update,
        finish: finish!(sha512_final, SHA512_DIGEST_LENGTH),
        one_shot: |d| sha512(d).to_vec(),
        ring: Some(&ring::digest::SHA512),
    });
}

#[test]
fn test_sha512_256() {
    run(&Alg::<Sha512Ctx> {
        kats: &SHA512_256_KATS,
        init: sha512_256_init,
        update: sha512_256_update,
        finish: finish!(sha512_256_final, SHA512_256_DIGEST_LENGTH),
        one_shot: |d| sha512_256(d).to_vec(),
        ring: Some(&ring::digest::SHA512_256),
    });
}

/// `sha256_final` and `sha512_final` take the output size from the init function.
#[test]
fn test_final_uses_init_size() {
    let mut ctx = Sha256Ctx::default();
    sha224_init(&mut ctx);
    sha256_update(&mut ctx, b"abc");
    let mut out = [0xaa; SHA256_DIGEST_LENGTH];
    sha256_final(&mut out, &mut ctx);
    assert_eq!(out[..SHA224_DIGEST_LENGTH], sha224(b"abc"));
    assert_eq!(out[SHA224_DIGEST_LENGTH..], [0xaa; 4]);

    let mut ctx = Sha512Ctx::default();
    sha384_init(&mut ctx);
    sha512_update(&mut ctx, b"abc");
    let mut out = [0xaa; SHA512_DIGEST_LENGTH];
    sha512_final(&mut out, &mut ctx);
    assert_eq!(out[..SHA384_DIGEST_LENGTH], sha384(b"abc"));
    assert_eq!(out[SHA384_DIGEST_LENGTH..], [0xaa; 16]);
}

/// The transform functions run the block function without touching the buffered data or the length.
#[test]
fn test_transform() {
    let block = random_vec(128);

    let block64: &[u8; 64] = block[..64].try_into().unwrap();
    let (mut a, mut b) = (ShaCtx::default(), ShaCtx::default());
    sha1_init(&mut a);
    sha1_init(&mut b);
    sha1_transform(&mut a, block64);
    sha1_update(&mut b, block64);
    assert_eq!(a.h, b.h);
    assert_eq!((a.nl, a.nh, a.num), (0, 0, 0));

    let (mut a, mut b) = (Sha256Ctx::default(), Sha256Ctx::default());
    sha256_init(&mut a);
    sha256_init(&mut b);
    let mut state = a.h;
    sha256_transform(&mut a, block64);
    sha256_transform(&mut a, block[64..].try_into().unwrap());
    sha256_update(&mut b, &block);
    assert_eq!(a.h, b.h);
    assert_eq!((a.nl, a.nh, a.num), (0, 0, 0));
    sha256_transform_blocks(&mut state, &[], 0);
    sha256_transform_blocks(&mut state, &block, 2);
    assert_eq!(state, b.h);

    let (mut a, mut b) = (Sha512Ctx::default(), Sha512Ctx::default());
    sha512_init(&mut a);
    sha512_init(&mut b);
    sha512_transform(&mut a, block[..].try_into().unwrap());
    sha512_update(&mut b, &block);
    assert_eq!(a.h, b.h);
    assert_eq!((a.bytes_so_far_low, a.bytes_so_far_high, a.num), (0, 0, 0));
}

/// The bit count carries from the low word into the high word. Hashing 2^29 bytes is too slow
/// here, so start just below the limit and compare the padding block that `final` builds.
#[test]
fn test_length_carry() {
    let mut ctx = Sha256Ctx::default();
    sha256_init(&mut ctx);
    let mut state = ctx.h;
    ctx.nl = 0u32.wrapping_sub(64 * 8);
    sha256_update(&mut ctx, &[0x5a; 65]);
    assert_eq!((ctx.nh, ctx.nl, ctx.num), (1, 8, 1));
    let mut out = [0u8; SHA256_DIGEST_LENGTH];
    sha256_final(&mut out, &mut ctx);

    let mut blocks = [0u8; 128];
    blocks[..65].fill(0x5a);
    blocks[65] = 0x80;
    blocks[120..].copy_from_slice(&((1u64 << 32) + 8).to_be_bytes());
    sha256_transform_blocks(&mut state, &blocks, 2);
    let want: Vec<u8> = state.iter().flat_map(|w| w.to_be_bytes()).collect();
    assert_eq!(out[..], want[..]);

    // SHA-512 counts bytes in 64 + 32 bits and shifts them into bits at the end.
    let mut ctx = Sha512Ctx::default();
    sha512_init(&mut ctx);
    let mut want_ctx = ctx;
    ctx.bytes_so_far_low = 0u64.wrapping_sub(128);
    sha512_update(&mut ctx, &[0x5a; 129]);
    assert_eq!((ctx.bytes_so_far_high, ctx.bytes_so_far_low, ctx.num), (1, 1, 1));
    let mut out = [0u8; SHA512_DIGEST_LENGTH];
    sha512_final(&mut out, &mut ctx);

    let mut block = [0u8; 128];
    sha512_transform(&mut want_ctx, &[0x5a; 128]);
    block[0] = 0x5a;
    block[1] = 0x80;
    block[112..].copy_from_slice(&((1u128 << 67) + 8).to_be_bytes());
    sha512_transform(&mut want_ctx, &block);
    let want: Vec<u8> = want_ctx.h.iter().flat_map(|w| w.to_be_bytes()).collect();
    assert_eq!(out[..], want[..]);
}

/// A context can be copied in the middle of a message, and `cleanse` wipes it.
#[test]
fn test_copy_and_cleanse() {
    let data = random_vec(300);
    let mut ctx = Sha512Ctx::default();
    sha512_init(&mut ctx);
    sha512_update(&mut ctx, &data[..200]);
    let mut copy = ctx;
    sha512_update(&mut ctx, &data[200..]);
    let (mut out, mut out_copy) = ([0u8; 64], [0u8; 64]);
    sha512_final(&mut out, &mut ctx);
    sha512_final(&mut out_copy, &mut copy);
    assert_eq!(out, sha512(&data));
    assert_eq!(out_copy, sha512(&data[..200]));

    ctx.cleanse();
    assert_eq!((ctx.h, ctx.p, ctx.md_len), ([0; 8], [0; 128], 0));
}

/// NIST's worked example for the FIPS 186-2, change notice 1 general purpose random number generator.
#[test]
fn test_fips_186_2_prf() {
    let xkey: [u8; SHA_DIGEST_LENGTH] = [
        0xbd, 0x02, 0x9b, 0xbe, 0x7f, 0x51, 0x96, 0x0b, 0xcf, 0x9e, 0xdb, 0x2b, 0x61, 0xf0, 0x6f, 0x0f, 0xeb, 0x5a,
        0x38, 0xb6,
    ];
    let mut want = [0u8; 40];
    want.copy_from_slice(&[
        0x20, 0x70, 0xb3, 0x22, 0x3d, 0xba, 0x37, 0x2f, 0xde, 0x1c, 0x0f, 0xfc, 0x7b, 0x2e, 0x3b, 0x49, 0x8b, 0x26,
        0x06, 0x14, 0x3c, 0x6c, 0x18, 0xba, 0xcb, 0x0f, 0x6c, 0x55, 0xba, 0xbb, 0x13, 0x78, 0x8e, 0x20, 0xd7, 0x37,
        0xa3, 0x27, 0x51, 0x16,
    ]);
    for len in 0..=want.len() {
        let mut out = vec![0u8; len];
        crypto_fips_186_2_prf(&mut out, &xkey);
        assert_eq!(out, want[..len], "{len} bytes");
    }
}
