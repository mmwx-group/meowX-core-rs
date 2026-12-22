// Copyright 2016 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust-only file: known-answer tests for the GCM code translated from BoringSSL C, and
// cross-checks against `ring` (a dev-dependency only).

use super::aes_test::{hex, rand_vec};
use super::*;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM};

struct GcmTestCase {
    name: &'static str,
    key: &'static str,
    iv: &'static str,
    plaintext: &'static str,
    aad: &'static str,
    ciphertext: &'static str,
    tag: &'static str,
}

const ZERO_16: &str = "00000000000000000000000000000000";
const KEY_128: &str = "feffe9928665731c6d6a8f9467308308";
const KEY_192: &str = "feffe9928665731c6d6a8f9467308308feffe9928665731c";
const KEY_256: &str = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
const IV_96: &str = "cafebabefacedbaddecaf888";
const IV_64: &str = "cafebabefacedbad";
const IV_480: &str = "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728\
                      c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b";
const PLAINTEXT_64: &str = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                            1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
const PLAINTEXT_60: &str = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                            1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
const AAD_20: &str = "feedfacedeadbeeffeedfacedeadbeefabaddad2";

// "The Galois/Counter Mode of Operation (GCM)", McGrew and Viega (the submission to NIST),
// appendix B. (BoringSSL's own GCM test vectors are not part of the NaiveProxy tree.)
const GCM_TEST_CASES: &[GcmTestCase] = &[
    GcmTestCase {
        name: "Test Case 1",
        key: ZERO_16,
        iv: "000000000000000000000000",
        plaintext: "",
        aad: "",
        ciphertext: "",
        tag: "58e2fccefa7e3061367f1d57a4e7455a",
    },
    GcmTestCase {
        name: "Test Case 2",
        key: ZERO_16,
        iv: "000000000000000000000000",
        plaintext: ZERO_16,
        aad: "",
        ciphertext: "0388dace60b6a392f328c2b971b2fe78",
        tag: "ab6e47d42cec13bdf53a67b21257bddf",
    },
    GcmTestCase {
        name: "Test Case 3",
        key: KEY_128,
        iv: IV_96,
        plaintext: PLAINTEXT_64,
        aad: "",
        ciphertext: "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                     21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        tag: "4d5c2af327cd64a62cf35abd2ba6fab4",
    },
    GcmTestCase {
        name: "Test Case 4",
        key: KEY_128,
        iv: IV_96,
        plaintext: PLAINTEXT_60,
        aad: AAD_20,
        ciphertext: "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                     21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        tag: "5bc94fbc3221a5db94fae95ae7121a47",
    },
    GcmTestCase {
        name: "Test Case 5",
        key: KEY_128,
        iv: IV_64,
        plaintext: PLAINTEXT_60,
        aad: AAD_20,
        ciphertext: "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423\
                     73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",
        tag: "3612d2e79e3b0785561be14aaca2fccb",
    },
    GcmTestCase {
        name: "Test Case 6",
        key: KEY_128,
        iv: IV_480,
        plaintext: PLAINTEXT_60,
        aad: AAD_20,
        ciphertext: "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7\
                     01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
        tag: "619cc5aefffe0bfa462af43c1699d050",
    },
    GcmTestCase {
        name: "Test Case 7",
        key: "000000000000000000000000000000000000000000000000",
        iv: "000000000000000000000000",
        plaintext: "",
        aad: "",
        ciphertext: "",
        tag: "cd33b28ac773f74ba00ed1f312572435",
    },
    GcmTestCase {
        name: "Test Case 8",
        key: "000000000000000000000000000000000000000000000000",
        iv: "000000000000000000000000",
        plaintext: ZERO_16,
        aad: "",
        ciphertext: "98e7247c07f0fe411c267e4384b0f600",
        tag: "2ff58d80033927ab8ef4d4587514f0fb",
    },
    GcmTestCase {
        name: "Test Case 10",
        key: KEY_192,
        iv: IV_96,
        plaintext: PLAINTEXT_60,
        aad: AAD_20,
        ciphertext: "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c\
                     7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710",
        tag: "2519498e80f1478f37ba55bd6d27618c",
    },
    GcmTestCase {
        name: "Test Case 13",
        key: "0000000000000000000000000000000000000000000000000000000000000000",
        iv: "000000000000000000000000",
        plaintext: "",
        aad: "",
        ciphertext: "",
        tag: "530f8afbc74536b9a963b4f1c4cb738b",
    },
    GcmTestCase {
        name: "Test Case 14",
        key: "0000000000000000000000000000000000000000000000000000000000000000",
        iv: "000000000000000000000000",
        plaintext: ZERO_16,
        aad: "",
        ciphertext: "cea7403d4d606b6e074ec5d3baf39d18",
        tag: "d0d1c8a799996bf0265b98b5d48ab919",
    },
    GcmTestCase {
        name: "Test Case 15",
        key: KEY_256,
        iv: IV_96,
        plaintext: PLAINTEXT_64,
        aad: "",
        ciphertext: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                     8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        tag: "b094dac5d93471bdec1a502270e3cc6c",
    },
    GcmTestCase {
        name: "Test Case 16",
        key: KEY_256,
        iv: IV_96,
        plaintext: PLAINTEXT_60,
        aad: AAD_20,
        ciphertext: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                     8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        tag: "76fc6ece0f4e1768cddf8853bb2d551b",
    },
    GcmTestCase {
        name: "Test Case 17",
        key: KEY_256,
        iv: IV_64,
        plaintext: PLAINTEXT_60,
        aad: AAD_20,
        ciphertext: "c3762df1ca787d32ae47c13bf19844cbaf1ae14d0b976afac52ff7d79bba9de0\
                     feb582d33934a4f0954cc2363bc73f7862ac430e64abe499f47c9b1f",
        tag: "3a337dbf46a792c45e454913fe2ea8f2",
    },
    GcmTestCase {
        name: "Test Case 18",
        key: KEY_256,
        iv: IV_480,
        plaintext: PLAINTEXT_60,
        aad: AAD_20,
        ciphertext: "5a8def2f0c9e53f1f75d7853659e2a20eeb2b22aafde6419a058ab4f6f746bf4\
                     0fc0c3b780f244452da3ebf1c5d82cdea2418997200ef82e44ae7e3f",
        tag: "a44a8266ee1c8eb0c8b5d4cf5ae9f19a",
    },
];

#[test]
fn test_gcm_known_answers() {
    for t in GCM_TEST_CASES {
        let key = Gcm128Key::new(&hex(t.key)).unwrap();
        let (iv, aad) = (hex(t.iv), hex(t.aad));
        let (plaintext, ciphertext, tag) = (hex(t.plaintext), hex(t.ciphertext), hex(t.tag));

        let mut out = vec![0; plaintext.len()];
        let mut out_tag = [0; 16];
        assert!(aes_gcm_seal(&key, &iv, &aad, &plaintext, &mut out, &mut out_tag), "{}", t.name);
        assert_eq!(out, ciphertext, "{}", t.name);
        assert_eq!(out_tag[..], tag[..], "{}", t.name);

        assert!(aes_gcm_open(&key, &iv, &aad, &ciphertext, &tag, &mut out), "{}", t.name);
        assert_eq!(out, plaintext, "{}", t.name);
    }
}

// `crypto_gcm128_aad` gives the same result however the AAD is split. (`test_gcm_against_ring`
// covers passing it all at once.)
#[test]
fn test_gcm_split_aad() {
    let key = Gcm128Key::new(&rand_vec(16)).unwrap();
    let nonce = rand_vec(12);
    for aad_len in [1, 15, 16, 17, 40, 64] {
        let aad = rand_vec(aad_len);
        let mut expected = [0; 16];
        assert!(aes_gcm_seal(&key, &nonce, &aad, &[], &mut [], &mut expected));
        for i in 0..=aad_len {
            for j in i..=aad_len {
                let mut ctx = Gcm128Context::default();
                crypto_gcm128_init_ctx(&key, &mut ctx, &nonce);
                assert!(crypto_gcm128_aad(&key, &mut ctx, &aad[..i]));
                assert!(crypto_gcm128_aad(&key, &mut ctx, &aad[i..j]));
                assert!(crypto_gcm128_aad(&key, &mut ctx, &aad[j..]));
                assert!(crypto_gcm128_finish(&key, &mut ctx, &expected));
            }
        }
    }
}

const AAD_LENS: [usize; 6] = [0, 1, 13, 16, 17, 100];
// 3072 is GHASH_CHUNK.
const PLAINTEXT_LENS: [usize; 21] = [
    0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1000, 3071, 3072, 3073, 16384,
];

#[test]
fn test_gcm_against_ring() {
    for (algorithm, key_len) in [(&AES_128_GCM, 16), (&AES_256_GCM, 32)] {
        for aad_len in AAD_LENS {
            for len in PLAINTEXT_LENS {
                let raw_key = rand_vec(key_len);
                let nonce: [u8; 12] = rand_vec(12).try_into().unwrap();
                let aad = rand_vec(aad_len);
                let plaintext = rand_vec(len);
                let ring_key = LessSafeKey::new(UnboundKey::new(algorithm, &raw_key).unwrap());
                let ring_nonce = || Nonce::assume_unique_for_key(nonce);

                let mut expected = plaintext.clone();
                let expected_tag = ring_key
                    .seal_in_place_separate_tag(ring_nonce(), Aad::from(&aad), &mut expected)
                    .unwrap();

                // Our seal matches ring's, with separate buffers and in place.
                let key = Gcm128Key::new(&raw_key).unwrap();
                let mut ciphertext = vec![0; len];
                let mut tag = [0; 16];
                assert!(aes_gcm_seal(&key, &nonce, &aad, &plaintext, &mut ciphertext, &mut tag));
                assert_eq!(ciphertext, expected);
                assert_eq!(tag, expected_tag.as_ref());
                let mut buf = plaintext.clone();
                let mut tag2 = [0; 16];
                assert!(aes_gcm_seal_in_place(&key, &nonce, &aad, &mut buf, &mut tag2));
                assert_eq!(buf, expected);
                assert_eq!(tag2, tag);

                // We open what ring sealed.
                let mut out = vec![0; len];
                assert!(aes_gcm_open(&key, &nonce, &aad, &expected, expected_tag.as_ref(), &mut out));
                assert_eq!(out, plaintext);
                assert!(aes_gcm_open_in_place(&key, &nonce, &aad, &mut buf, &tag));
                assert_eq!(buf, plaintext);

                // ring opens what we sealed.
                let mut sealed = [&ciphertext[..], &tag[..]].concat();
                assert_eq!(
                    ring_key.open_in_place(ring_nonce(), Aad::from(&aad), &mut sealed).unwrap(),
                    plaintext
                );
            }
        }
    }
}

#[test]
fn test_gcm_tampering() {
    for key_len in [16, 24, 32] {
        let key = Gcm128Key::new(&rand_vec(key_len)).unwrap();
        for len in [0, 1, 16, 33, 100] {
            let nonce = rand_vec(12);
            let aad = rand_vec(13);
            let plaintext = rand_vec(len);
            let mut ciphertext = vec![0; len];
            let mut tag = [0; 16];
            assert!(aes_gcm_seal(&key, &nonce, &aad, &plaintext, &mut ciphertext, &mut tag));

            let check_fails = |nonce: &[u8], aad: &[u8], ciphertext: &[u8], tag: &[u8]| {
                // No plaintext is released.
                let mut out = vec![0xaa; ciphertext.len()];
                assert!(!aes_gcm_open(&key, nonce, aad, ciphertext, tag, &mut out));
                assert!(out.iter().all(|b| *b == 0));
                let mut buf = ciphertext.to_vec();
                assert!(!aes_gcm_open_in_place(&key, nonce, aad, &mut buf, tag));
                assert!(buf.iter().all(|b| *b == 0));
            };
            let flip = |data: &[u8], bit: usize| {
                let mut data = data.to_vec();
                data[bit / 8] ^= 1 << (bit % 8);
                data
            };

            for bit in 0..8 * len {
                check_fails(&nonce, &aad, &flip(&ciphertext, bit), &tag);
            }
            for bit in 0..8 * tag.len() {
                check_fails(&nonce, &aad, &ciphertext, &flip(&tag, bit));
            }
            for bit in 0..8 * aad.len() {
                check_fails(&nonce, &flip(&aad, bit), &ciphertext, &tag);
            }
            check_fails(&flip(&nonce, 0), &aad, &ciphertext, &tag);
            check_fails(&nonce, &aad[..12], &ciphertext, &tag);
            check_fails(&nonce, &[], &ciphertext, &tag);
            if len != 0 {
                check_fails(&nonce, &aad, &ciphertext[..len - 1], &tag);
            }
            // Bad lengths.
            check_fails(&[], &aad, &ciphertext, &tag);
            check_fails(&nonce, &aad, &ciphertext, &tag[..15]);
            check_fails(&nonce, &aad, &ciphertext, &[]);
        }
    }
}

// Invalid lengths make sealing fail with everything zeroed.
#[test]
fn test_gcm_seal_bad_lengths() {
    let key = Gcm128Key::new(&rand_vec(16)).unwrap();
    let input = rand_vec(20);
    for (nonce_len, out_len, tag_len) in
        [(0, 20, 16), (12, 19, 16), (12, 21, 16), (12, 20, 15), (12, 20, 17)]
    {
        let mut out = vec![0xaa; out_len];
        let mut tag = vec![0xaa; tag_len];
        assert!(!aes_gcm_seal(&key, &vec![1; nonce_len], b"ad", &input, &mut out, &mut tag));
        assert!(out.iter().chain(&tag).all(|b| *b == 0));
    }
    let mut out = [0xaa; 19];
    assert!(!aes_gcm_open(&key, &[1; 12], b"ad", &input, &[0; 16], &mut out));
    assert_eq!(out, [0; 19]);
}

// Encrypting or decrypting in randomly-sized pieces gives the same result as doing it at once.
#[test]
fn test_gcm_random_splits() {
    let split = |mut data: &[u8]| -> Vec<Vec<u8>> {
        let mut pieces = Vec::new();
        while !data.is_empty() {
            let r = rand_vec(3);
            // A mix of small and large pieces, sometimes empty.
            let max = [5, 40, 5000][r[0] as usize % 3];
            let n = (u16::from_le_bytes([r[1], r[2]]) as usize % max).min(data.len());
            pieces.push(data[..n].to_vec());
            data = &data[n..];
        }
        pieces
    };
    for key_len in [16, 24, 32] {
        for i in 0..40 {
            let key = Gcm128Key::new(&rand_vec(key_len)).unwrap();
            // Non-96-bit nonces also start the 32-bit counter at a random value.
            let nonce = rand_vec([12, 12, 1, 16, 33][i % 5]);
            let aad = rand_vec(rand_vec(1)[0] as usize);
            let plaintext = rand_vec(u16::from_le_bytes(rand_vec(2).try_into().unwrap()) as usize % 8000);
            let mut ciphertext = vec![0; plaintext.len()];
            let mut tag = [0; 16];
            assert!(aes_gcm_seal(&key, &nonce, &aad, &plaintext, &mut ciphertext, &mut tag));

            let mut ctx = Gcm128Context::default();
            crypto_gcm128_init_ctx(&key, &mut ctx, &nonce);
            for piece in split(&aad) {
                assert!(crypto_gcm128_aad(&key, &mut ctx, &piece));
            }
            let mut dec_ctx = ctx.clone();

            let mut out = Vec::new();
            for piece in split(&plaintext) {
                let mut piece_out = vec![0; piece.len()];
                assert!(crypto_gcm128_encrypt(&key, &mut ctx, &piece, &mut piece_out));
                out.extend_from_slice(&piece_out);
            }
            assert_eq!(out, ciphertext);
            let mut out_tag = [0; 16];
            crypto_gcm128_tag(&key, &mut ctx, &mut out_tag);
            assert_eq!(out_tag, tag);

            let mut out = Vec::new();
            for piece in split(&ciphertext) {
                let mut piece_out = vec![0; piece.len()];
                assert!(crypto_gcm128_decrypt(&key, &mut dec_ctx, &piece, &mut piece_out));
                out.extend_from_slice(&piece_out);
            }
            assert_eq!(out, plaintext);
            assert!(crypto_gcm128_finish(&key, &mut dec_ctx, &tag));
        }
    }
}

#[test]
fn test_gcm_context_limits() {
    let key = Gcm128Key::new(&rand_vec(16)).unwrap();
    let new_ctx = || {
        let mut ctx = Gcm128Context::default();
        crypto_gcm128_init_ctx(&key, &mut ctx, &[1; 12]);
        ctx
    };

    // The AAD must come before the message.
    let mut ctx = new_ctx();
    assert!(crypto_gcm128_encrypt(&key, &mut ctx, &[1], &mut [0]));
    assert!(!crypto_gcm128_aad(&key, &mut ctx, b"ad"));

    // At most 2^61 bytes of AAD and 2^36 - 32 bytes of plaintext.
    let mut ctx = new_ctx();
    ctx.len.aad = (1 << 61) - 1;
    assert!(crypto_gcm128_aad(&key, &mut ctx, &[1]));
    assert!(!crypto_gcm128_aad(&key, &mut ctx, &[1]));
    let mut ctx = new_ctx();
    ctx.len.msg = (1 << 36) - 32 - 5;
    let mut dec_ctx = ctx.clone();
    let mut out = [0xaa; 6];
    assert!(!crypto_gcm128_encrypt(&key, &mut ctx, &[1; 6], &mut out));
    assert_eq!(out, [0; 6]);
    assert!(crypto_gcm128_encrypt(&key, &mut ctx, &[1; 5], &mut [0; 5]));
    out = [0xaa; 6];
    assert!(!crypto_gcm128_decrypt(&key, &mut dec_ctx, &[1; 6], &mut out));
    assert_eq!(out, [0; 6]);
    assert!(crypto_gcm128_decrypt(&key, &mut dec_ctx, &[1; 5], &mut [0; 5]));

    // `crypto_gcm128_finish` compares a prefix, but never accepts an empty or overlong tag.
    let mut tag = [0; 17];
    crypto_gcm128_tag(&key, &mut new_ctx(), &mut tag);
    for len in 0..=17 {
        assert_eq!(crypto_gcm128_finish(&key, &mut new_ctx(), &tag[..len]), (1..=16).contains(&len));
    }
}

// cargo test --release ... -- --ignored --nocapture
#[test]
#[ignore = "benchmark"]
fn bench_aes_128_gcm_seal_1mb() {
    let key = Gcm128Key::new(&rand_vec(16)).unwrap();
    let mut buf = rand_vec(1 << 20);
    let mut tag = [0; 16];
    let mut times: Vec<_> = (0..20u8)
        .map(|i| {
            let start = std::time::Instant::now();
            assert!(aes_gcm_seal_in_place(&key, &[i; 12], b"", &mut buf, &mut tag));
            start.elapsed()
        })
        .collect();
    times.sort();
    println!("AES-128-GCM seal 1 MiB: min {:?}, median {:?}", times[0], times[times.len() / 2]);
}
