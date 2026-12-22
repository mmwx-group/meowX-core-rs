// Copyright 2016 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust-only file: known-answer tests for the AES block and mode functions translated from
// BoringSSL C, and cross-checks against `ring` (a dev-dependency only).

use super::cbc::{crypto_cbc128_decrypt, crypto_cbc128_encrypt};
use super::*;
use crate::internal::boringssl::crypto::internal::rand_bytes;

pub(super) fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().map(|c| (c as char).to_digit(16).unwrap() as u8).collect();
    assert!(digits.len() % 2 == 0);
    digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
}

pub(super) fn rand_vec(len: usize) -> Vec<u8> {
    let mut v = vec![0; len];
    rand_bytes(&mut v);
    v
}

fn encrypt_key(key: &[u8]) -> AesKey {
    let mut aes_key = AesKey::default();
    assert!(aes_set_encrypt_key(key, &mut aes_key));
    aes_key
}

fn decrypt_key(key: &[u8]) -> AesKey {
    let mut aes_key = AesKey::default();
    assert!(aes_set_decrypt_key(key, &mut aes_key));
    aes_key
}

// FIPS-197 appendix C.1 - C.3.
#[test]
fn test_fips197_single_block() {
    let plaintext = hex("00112233445566778899aabbccddeeff");
    for (key, ciphertext) in [
        ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
        ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
    ] {
        let (key, ciphertext) = (hex(key), hex(ciphertext));
        let mut block = [0u8; 16];

        aes_encrypt(plaintext[..].try_into().unwrap(), &mut block, &encrypt_key(&key));
        assert_eq!(block[..], ciphertext[..]);
        // In place, by copying the input block.
        let input = block;
        aes_decrypt(&input, &mut block, &decrypt_key(&key));
        assert_eq!(block[..], plaintext[..]);

        aes_ecb_encrypt(plaintext[..].try_into().unwrap(), &mut block, &encrypt_key(&key), AES_ENCRYPT);
        assert_eq!(block[..], ciphertext[..]);
        aes_ecb_encrypt(ciphertext[..].try_into().unwrap(), &mut block, &decrypt_key(&key), AES_DECRYPT);
        assert_eq!(block[..], plaintext[..]);
    }
}

#[test]
fn test_invalid_key_size() {
    let mut aes_key = AesKey::default();
    for len in [0, 1, 15, 17, 23, 25, 31, 33, 64] {
        assert!(!aes_set_encrypt_key(&vec![0; len], &mut aes_key));
        assert!(!aes_set_decrypt_key(&vec![0; len], &mut aes_key));
        assert!(Gcm128Key::new(&vec![0; len]).is_none());
    }
}

// The plaintext and keys shared by all examples in NIST SP 800-38A appendix F.
const SP800_38A_PLAINTEXT: &str = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
                                   30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
const SP800_38A_KEY128: &str = "2b7e151628aed2a6abf7158809cf4f3c";
const SP800_38A_KEY192: &str = "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b";
const SP800_38A_KEY256: &str = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";

// NIST SP 800-38A appendix F.2.1 - F.2.6.
#[test]
fn test_sp800_38a_cbc() {
    let plaintext = hex(SP800_38A_PLAINTEXT);
    let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    for (key, ciphertext) in [
        (
            SP800_38A_KEY128,
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2\
             73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7",
        ),
        (
            SP800_38A_KEY192,
            "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a\
             571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd",
        ),
        (
            SP800_38A_KEY256,
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d\
             39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b",
        ),
    ] {
        let (key, ciphertext) = (hex(key), hex(ciphertext));
        let mut out = vec![0; plaintext.len()];

        let mut ivec = iv;
        aes_cbc_encrypt(&plaintext, &mut out, &encrypt_key(&key), &mut ivec, AES_ENCRYPT);
        assert_eq!(out, ciphertext);
        assert_eq!(ivec[..], ciphertext[48..]);

        let mut ivec = iv;
        aes_cbc_encrypt(&ciphertext, &mut out, &decrypt_key(&key), &mut ivec, AES_DECRYPT);
        assert_eq!(out, plaintext);
        assert_eq!(ivec[..], ciphertext[48..]);
    }
}

// NIST SP 800-38A appendix F.5.1 - F.5.6.
#[test]
fn test_sp800_38a_ctr() {
    let plaintext = hex(SP800_38A_PLAINTEXT);
    for (key, ciphertext) in [
        (
            SP800_38A_KEY128,
            "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff\
             5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee",
        ),
        (
            SP800_38A_KEY192,
            "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e94\
             1e36b26bd1ebc670d1bd1d665620abf74f78a7f6d29809585a97daec58c6b050",
        ),
        (
            SP800_38A_KEY256,
            "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5\
             2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6",
        ),
    ] {
        let (key, ciphertext) = (encrypt_key(&hex(key)), hex(ciphertext));
        // Every split point, to exercise `ecount_buf` and `num`.
        for split in 0..=plaintext.len() {
            let mut ivec: [u8; 16] = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
            let mut ecount_buf = [0; 16];
            let mut num = 0;
            let mut out = vec![0; plaintext.len()];
            let (out1, out2) = out.split_at_mut(split);
            aes_ctr128_encrypt(&plaintext[..split], out1, &key, &mut ivec, &mut ecount_buf, &mut num);
            assert_eq!(num as usize, split % 16);
            aes_ctr128_encrypt(&plaintext[split..], out2, &key, &mut ivec, &mut ecount_buf, &mut num);
            assert_eq!(out, ciphertext);
            assert_eq!(num, 0);
            assert_eq!(ivec[..], hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdff03"));
        }
    }
}

// The batched CBC functions, the generic block-at-a-time ones, and a direct evaluation of the
// definition must agree, in one call or several.
#[test]
fn test_cbc_random() {
    for key_len in [16, 24, 32] {
        for blocks in 0..=17 {
            let key = rand_vec(key_len);
            let (enc_key, dec_key) = (encrypt_key(&key), decrypt_key(&key));
            let iv: [u8; 16] = rand_vec(16).try_into().unwrap();
            let plaintext = rand_vec(16 * blocks);

            let mut expected = Vec::new();
            let mut prev = iv;
            for block in plaintext.chunks(16) {
                let input: [u8; 16] = std::array::from_fn(|i| block[i] ^ prev[i]);
                aes_encrypt(&input, &mut prev, &enc_key);
                expected.extend_from_slice(&prev);
            }

            let mut buf = plaintext.clone();
            let mut ivec = iv;
            aes_cbc_encrypt_in_place(&mut buf, &enc_key, &mut ivec, AES_ENCRYPT);
            assert_eq!(buf, expected);
            assert_eq!(ivec, prev);

            let mut ivec = iv;
            aes_cbc_encrypt_in_place(&mut buf, &dec_key, &mut ivec, AES_DECRYPT);
            assert_eq!(buf, plaintext);
            assert_eq!(ivec, prev);

            let mut ivec = iv;
            crypto_cbc128_encrypt(&mut buf, 16 * blocks, &enc_key, &mut ivec, aes_encrypt);
            assert_eq!(buf, expected);
            assert_eq!(ivec, prev);

            let mut ivec = iv;
            crypto_cbc128_decrypt(&mut buf, 16 * blocks, &dec_key, &mut ivec, aes_decrypt);
            assert_eq!(buf, plaintext);
            assert_eq!(ivec, prev);

            for split in 0..=blocks {
                let mut out = expected.clone();
                let (out1, out2) = out.split_at_mut(16 * split);
                let mut ivec = iv;
                aes_cbc_encrypt_in_place(out1, &dec_key, &mut ivec, AES_DECRYPT);
                aes_cbc_encrypt_in_place(out2, &dec_key, &mut ivec, AES_DECRYPT);
                assert_eq!(out, plaintext);
            }
        }
    }
}

// CRYPTO_cbc128_* also define the result for a partial final block.
#[test]
fn test_cbc128_partial_block() {
    let key = rand_vec(16);
    let (enc_key, dec_key) = (encrypt_key(&key), decrypt_key(&key));
    let iv: [u8; 16] = rand_vec(16).try_into().unwrap();
    for len in 1..=48usize {
        let padded_len = len.div_ceil(16) * 16;
        let mut plaintext = rand_vec(len);
        plaintext.resize(padded_len, 0);
        let mut expected = plaintext.clone();
        aes_cbc_encrypt_in_place(&mut expected, &enc_key, &mut iv.clone(), AES_ENCRYPT);

        // Whatever is after `len` is ignored and replaced by zero padding.
        let mut buf = plaintext.clone();
        buf[len..].fill(0xaa);
        let mut ivec = iv;
        crypto_cbc128_encrypt(&mut buf, len, &enc_key, &mut ivec, aes_encrypt);
        assert_eq!(buf, expected);
        assert_eq!(ivec[..], expected[padded_len - 16..]);

        // Only `len` bytes are written.
        let mut ivec = iv;
        crypto_cbc128_decrypt(&mut buf, len, &dec_key, &mut ivec, aes_decrypt);
        assert_eq!(buf[..len], plaintext[..len]);
        assert_eq!(buf[len..], expected[len..]);
        assert_eq!(ivec[..], expected[padded_len - 16..]);
    }
}

// The counter is 128 bits in `aes_ctr128_encrypt`, but only the low 32 bits are incremented by
// `aes_nohw_ctr32_encrypt_blocks`.
#[test]
fn test_ctr_wraparound() {
    let key = encrypt_key(&rand_vec(32));
    let zeros = [0u8; 16 * 11];
    for counter in [u128::MAX - 3, (7 << 32) - 1, (7 << 32) - 5, u64::MAX as u128 - 8, 1 << 96] {
        let mut expected128 = Vec::new();
        let mut expected32 = Vec::new();
        for i in 0..11u32 {
            let mut block = [0; 16];
            aes_encrypt(&counter.wrapping_add(i as u128).to_be_bytes(), &mut block, &key);
            expected128.extend_from_slice(&block);
            let ctr32 = (counter as u32).wrapping_add(i) as u128;
            aes_encrypt(&((counter >> 32 << 32) | ctr32).to_be_bytes(), &mut block, &key);
            expected32.extend_from_slice(&block);
        }

        let mut out = zeros;
        let mut ivec = counter.to_be_bytes();
        aes_ctr128_encrypt_in_place(&mut out, &key, &mut ivec, &mut [0; 16], &mut 0);
        assert_eq!(out[..], expected128);
        assert_eq!(ivec, counter.wrapping_add(11).to_be_bytes());

        for blocks in 0..=11 {
            let mut out = zeros;
            aes_nohw_ctr32_encrypt_blocks(&mut out, blocks, &key, &counter.to_be_bytes());
            assert_eq!(out[..16 * blocks], expected32[..16 * blocks]);
            assert!(out[16 * blocks..].iter().all(|b| *b == 0));
        }
    }
}

// `ring` only exposes the raw block cipher as QUIC header protection, which returns the first
// five bytes of the encrypted sample.
#[test]
fn test_single_block_against_ring() {
    use ring::aead::quic::{HeaderProtectionKey, AES_128, AES_256};
    for (algorithm, key_len) in [(&AES_128, 16), (&AES_256, 32)] {
        for _ in 0..200 {
            let key = rand_vec(key_len);
            let sample = rand_vec(16);
            let mask = HeaderProtectionKey::new(algorithm, &key).unwrap().new_mask(&sample).unwrap();
            let mut block = [0; 16];
            aes_encrypt(sample[..].try_into().unwrap(), &mut block, &encrypt_key(&key));
            assert_eq!(block[..5], mask);

            let input = block;
            aes_decrypt(&input, &mut block, &decrypt_key(&key));
            assert_eq!(block[..], sample[..]);
        }
    }
}
