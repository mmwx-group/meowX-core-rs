// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/constant_time_test.cc at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go has no test for Go's crypto/subtle.

use super::internal::*;

fn from_bool8(b: bool) -> u8 {
    if b {
        CONSTTIME_TRUE_8
    } else {
        CONSTTIME_FALSE_8
    }
}

fn from_boolw(b: bool) -> CryptoWord {
    if b {
        CONSTTIME_TRUE_W
    } else {
        CONSTTIME_FALSE_W
    }
}

const TEST_VALUES_W: &[CryptoWord] = &[
    0,
    1,
    1024,
    12345,
    32000,
    #[cfg(target_pointer_width = "64")]
    0x7fff_ffff,
    #[cfg(target_pointer_width = "64")]
    0x8000_0000,
    #[cfg(target_pointer_width = "64")]
    0xffff_ffff,
    CryptoWord::MAX / 2 - 1,
    CryptoWord::MAX / 2,
    CryptoWord::MAX / 2 + 1,
    CryptoWord::MAX - 1,
    CryptoWord::MAX,
];

const TEST_VALUES_8: &[u8] = &[0, 1, 2, 20, 32, 127, 128, 129, 255];

const TEST_VALUES_INT: &[i32] = &[
    i32::MIN,
    i32::MIN + 1,
    -32000,
    -12345,
    -1024,
    -1,
    0,
    1,
    1024,
    12345,
    32000,
    i32::MAX - 1,
    i32::MAX,
];

#[test]
fn test_constant_time() {
    for &a in TEST_VALUES_W {
        assert_eq!(from_boolw(a == 0), constant_time_is_zero_w(a), "a = {a}");
        assert_eq!(from_bool8(a == 0), constant_time_is_zero_8(a), "a = {a}");

        for &b in TEST_VALUES_W {
            assert_eq!(from_boolw(a < b), constant_time_lt_w(a, b), "a = {a}, b = {b}");
            assert_eq!(from_bool8(a < b), constant_time_lt_8(a, b), "a = {a}, b = {b}");

            assert_eq!(from_boolw(a >= b), constant_time_ge_w(a, b), "a = {a}, b = {b}");
            assert_eq!(from_bool8(a >= b), constant_time_ge_8(a, b), "a = {a}, b = {b}");

            assert_eq!(from_boolw(a == b), constant_time_eq_w(a, b), "a = {a}, b = {b}");
            assert_eq!(from_bool8(a == b), constant_time_eq_8(a, b), "a = {a}, b = {b}");

            assert_eq!(a, constant_time_select_w(CONSTTIME_TRUE_W, a, b));
            assert_eq!(b, constant_time_select_w(CONSTTIME_FALSE_W, a, b));
        }
    }

    for &a in TEST_VALUES_INT {
        for &b in TEST_VALUES_INT {
            assert_eq!(from_boolw(a == b), constant_time_eq_int(a, b), "a = {a}, b = {b}");
            assert_eq!(from_bool8(a == b), constant_time_eq_int_8(a, b), "a = {a}, b = {b}");

            assert_eq!(a, constant_time_select_int(CONSTTIME_TRUE_W, a, b));
            assert_eq!(b, constant_time_select_int(CONSTTIME_FALSE_W, a, b));
        }
    }

    for &a in TEST_VALUES_8 {
        for &b in TEST_VALUES_8 {
            assert_eq!(a, constant_time_select_8(CONSTTIME_TRUE_W, a, b));
            assert_eq!(b, constant_time_select_8(CONSTTIME_FALSE_W, a, b));
        }
    }
}

#[test]
fn test_value_barrier() {
    for &a in TEST_VALUES_W {
        assert_eq!(a, value_barrier_w(a));
        assert_eq!(a, constant_time_declassify_w(a));
    }
    for &a in TEST_VALUES_INT {
        assert_eq!(a as u32, value_barrier_u32(a as u32));
        assert_eq!(a, constant_time_declassify_int(a));
    }
    for &a in &[0u64, 1, 0xffff_ffff, 0x1_0000_0000, 0x0123_4567_89ab_cdef, u64::MAX] {
        assert_eq!(a, value_barrier_u64(a));
    }
}

#[test]
fn test_conditional_memcpy_and_memxor() {
    let src: Vec<u8> = (0..100u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
    let orig: Vec<u8> = (0..100u8).map(|i| i.wrapping_mul(101).wrapping_add(3)).collect();

    let mut dst = orig.clone();
    constant_time_conditional_memcpy(&mut dst, &src, CONSTTIME_FALSE_W);
    assert_eq!(dst, orig);
    constant_time_conditional_memcpy(&mut dst, &src, CONSTTIME_TRUE_W);
    assert_eq!(dst, src);

    let mut dst = orig.clone();
    constant_time_conditional_memxor(&mut dst, &src, CONSTTIME_FALSE_W);
    assert_eq!(dst, orig);
    constant_time_conditional_memxor(&mut dst, &src, CONSTTIME_TRUE_W);
    let want: Vec<u8> = orig.iter().zip(&src).map(|(a, b)| a ^ b).collect();
    assert_eq!(dst, want);
}

#[test]
fn test_crypto_memcmp_and_cleanse() {
    assert_eq!(0, crypto_memcmp(b"", b""));
    assert_eq!(0, crypto_memcmp(b"abc", b"abc"));
    assert_ne!(0, crypto_memcmp(b"abc", b"abd"));
    assert_ne!(0, crypto_memcmp(b"\x00bc", b"\x80bc"));

    let mut buf = [0xa5u8; 64];
    openssl_cleanse(&mut buf);
    assert_eq!(buf, [0u8; 64]);
}

#[test]
fn test_rand_bytes() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    rand_bytes(&mut a);
    rand_bytes(&mut b);
    assert_ne!(a, b);
    rand_bytes(&mut []);
}
