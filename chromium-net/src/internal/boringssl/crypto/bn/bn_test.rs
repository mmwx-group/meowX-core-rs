// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of parts of BoringSSL crypto/fipsmodule/bn/bn_test.cc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5),
// followed by comparisons with a schoolbook implementation.
//
// Rust-only file: naiveproxy-go uses Go's math/big here.
//
// NaiveProxy strips bn_test.cc, so the tests marked "bn_test.cc" were taken from the copy in the
// boring-sys 5.6.1 crate. The vector files under bn/test/*.txt are in neither.

use super::*;

// ---- A schoolbook implementation -------------------------------------------------------------

/// Nat is a non-negative integer as little-endian base-256 digits, without leading zeros. Its
/// operations are slow and meant to be obviously correct.
#[derive(Clone, Debug, PartialEq)]
struct Nat(Vec<u8>);

impl Nat {
    fn new(mut digits: Vec<u8>) -> Nat {
        while digits.last() == Some(&0) {
            digits.pop();
        }
        Nat(digits)
    }

    fn from_u64(v: u64) -> Nat {
        Nat::new(v.to_le_bytes().to_vec())
    }

    fn from_hex(s: &str) -> Nat {
        let mut n = Nat(vec![]);
        for c in s.chars() {
            n = n.mul(&Nat::from_u64(16)).add(&Nat::from_u64(c.to_digit(16).unwrap() as u64));
        }
        n
    }

    fn from_words(words: &[BnUlong]) -> Nat {
        Nat::new(words.iter().flat_map(|w| w.to_le_bytes()).collect())
    }

    fn from_bn(bn: &BigNum) -> Nat {
        assert!(!bn.neg);
        Nat::from_words(&bn.d[..bn.width])
    }

    fn pow2(n: usize) -> Nat {
        let mut digits = vec![0; n / 8 + 1];
        digits[n / 8] = 1 << (n % 8);
        Nat(digits)
    }

    fn bits(&self) -> usize {
        (0..self.0.len() * 8).rev().find(|&i| self.bit(i)).map_or(0, |i| i + 1)
    }

    fn bit(&self, i: usize) -> bool {
        self.0[i / 8] >> (i % 8) & 1 == 1
    }

    fn to_words(&self, num: usize) -> Vec<BnUlong> {
        assert!(self.0.len() <= num * BN_BYTES);
        let mut digits = self.0.clone();
        digits.resize(num * BN_BYTES, 0);
        digits.chunks(BN_BYTES).map(|c| BnUlong::from_le_bytes(c.try_into().unwrap())).collect()
    }

    fn to_bn(&self) -> BigNum {
        let num = self.0.len().div_ceil(BN_BYTES);
        BigNum { d: self.to_words(num), width: num, neg: false }
    }

    fn less_than(&self, other: &Nat) -> bool {
        if self.0.len() != other.0.len() {
            return self.0.len() < other.0.len();
        }
        self.0.iter().rev().lt(other.0.iter().rev())
    }

    fn add(&self, other: &Nat) -> Nat {
        let mut out = vec![];
        let mut carry = 0;
        for i in 0..self.0.len().max(other.0.len()) + 1 {
            let sum = *self.0.get(i).unwrap_or(&0) as u32 + *other.0.get(i).unwrap_or(&0) as u32 + carry;
            out.push(sum as u8);
            carry = sum >> 8;
        }
        Nat::new(out)
    }

    fn sub(&self, other: &Nat) -> Nat {
        let mut out = vec![];
        let mut borrow = 0;
        for i in 0..self.0.len().max(other.0.len()) {
            let diff = *self.0.get(i).unwrap_or(&0) as i32 - *other.0.get(i).unwrap_or(&0) as i32 - borrow;
            out.push(diff as u8);
            borrow = (diff < 0) as i32;
        }
        assert_eq!(borrow, 0, "negative result");
        Nat::new(out)
    }

    fn mul(&self, other: &Nat) -> Nat {
        let mut out = vec![0u8; self.0.len() + other.0.len()];
        for i in 0..self.0.len() {
            let mut carry = 0;
            for j in 0..other.0.len() {
                let t = self.0[i] as u32 * other.0[j] as u32 + out[i + j] as u32 + carry;
                out[i + j] = t as u8;
                carry = t >> 8;
            }
            out[i + other.0.len()] = carry as u8;
        }
        Nat::new(out)
    }

    // div_rem is binary long division, one bit of the dividend at a time.
    fn div_rem(&self, m: &Nat) -> (Nat, Nat) {
        assert!(!m.0.is_empty());
        let mut q = vec![0u8; self.0.len()];
        let mut r = Nat(vec![]);
        for i in (0..self.bits()).rev() {
            // r = 2*r + bit
            let mut carry = self.bit(i) as u8;
            for d in r.0.iter_mut() {
                let next = *d >> 7;
                *d = *d << 1 | carry;
                carry = next;
            }
            if carry != 0 {
                r.0.push(carry);
            }
            if !r.less_than(m) {
                r = r.sub(m);
                q[i / 8] |= 1 << (i % 8);
            }
        }
        (Nat::new(q), r)
    }

    fn rem(&self, m: &Nat) -> Nat {
        self.div_rem(m).1
    }

    fn mod_mul(&self, other: &Nat, m: &Nat) -> Nat {
        self.mul(other).rem(m)
    }

    fn mod_exp(&self, e: &Nat, m: &Nat) -> Nat {
        let mut out = Nat::from_u64(1).rem(m);
        for i in (0..e.bits()).rev() {
            out = out.mod_mul(&out, m);
            if e.bit(i) {
                out = out.mod_mul(self, m);
            }
        }
        out
    }
}

/// Rng is SplitMix64, so that every run tests the same values.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    // nat returns a number of exactly `bits` bits.
    fn nat(&mut self, bits: usize) -> Nat {
        if bits == 0 {
            return Nat(vec![]);
        }
        let mut digits: Vec<u8> = (0..bits.div_ceil(8)).map(|_| self.next() as u8).collect();
        let top = (bits - 1) % 8;
        let last = digits.last_mut().unwrap();
        *last = (*last & ((1u16 << top) - 1) as u8) | 1 << top;
        Nat(digits)
    }

    // corner_words returns words which are likely to exercise carries.
    fn corner_words(&mut self, num: usize) -> Vec<BnUlong> {
        const TOP: BnUlong = 1 << (BN_BITS2 - 1);
        (0..num)
            .map(|_| match self.below(8) {
                0 | 1 => 0,
                2 | 3 => BN_MASK2,
                4 => 1,
                5 => BN_MASK2 - 1,
                6 => TOP,
                _ => self.next() as BnUlong,
            })
            .collect()
    }
}

const P224: &str = "ffffffffffffffffffffffffffffffff000000000000000000000001";
const P256: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P384: &str =
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";
const P384_ORDER: &str =
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
const P521: &str =
    "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
     fffffffffffffffffffffffffffffffffffffffff";
const P521_ORDER: &str =
    "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc014\
     8f709a5d03bb5c9b8899c47aebb6fb71e91386409";

// A prime of the form k * 2^192 + 1: subtracting two borrows through several words.
const PROTH: &str = "8000000000000025000000000000000000000000000000000000000000000001";

// Every modulus the `_small` functions are used with, and two primes whose low word is one.
const SMALL_PRIMES: [&str; 8] = [P256, P256_ORDER, P384, P384_ORDER, P521, P521_ORDER, P224, PROTH];

// residues returns corner cases and random values below `m`.
fn residues(rng: &mut Rng, m: &Nat, random: usize) -> Vec<Nat> {
    let one = Nat::from_u64(1);
    let num = m.0.len().div_ceil(BN_BYTES);
    let mut out = vec![Nat(vec![]), one.clone(), m.sub(&one), m.sub(&Nat::from_u64(2))];
    out.push(Nat::pow2(m.bits() - 1));
    out.push(Nat::pow2(m.bits() - 1).sub(&one));
    for _ in 0..random {
        out.push(Nat::from_words(&rng.corner_words(num)).rem(m));
        out.push(rng.nat(m.bits() + 8).rem(m));
    }
    out
}

fn mont(m: &Nat) -> BnMontCtx {
    bn_mont_ctx_new_for_modulus(&m.to_bn()).unwrap()
}

fn word(value: BnUlong) -> BigNum {
    let mut bn = BigNum::new();
    assert!(bn_set_word(&mut bn, value));
    bn
}

// ---- bn_test.cc ------------------------------------------------------------------------------

#[test]
fn test_bn2bin_padded() {
    let test_decode = |input: &[u8], expected: &BigNum| {
        // `BN_bin2bn` should correctly override an existing value.
        let mut decoded = BigNum { d: vec![BN_MASK2; 128 / BN_BITS2], width: 128 / BN_BITS2, neg: true };
        assert!(bn_bin2bn(input, &mut decoded));
        assert_eq!(bn_cmp(expected, &decoded), 0);
    };

    // Test edge case at 0.
    let mut n = BigNum::new();
    assert!(bn_bn2bin_padded(&mut [], &n));
    test_decode(&[], &n);

    let mut out = [0xff; 256];
    assert!(bn_bn2bin_padded(&mut out, &n));
    assert_eq!(out, [0; 256]);
    test_decode(&out, &n);

    // Test a random numbers at various byte lengths.
    let mut rng = Rng(1);
    for bytes in 128 - 7..=128 {
        let want = rng.nat(bytes * 8);
        let mut reference: Vec<u8> = want.0.clone();
        reference.reverse();
        assert!(bn_bin2bn(&reference, &mut n));
        assert_eq!(Nat::from_bn(&n), want);
        assert_eq!(bn_num_bytes(&n) as usize, bytes);
        assert_eq!(bn_bn2bin(&n, &mut out), bytes);
        assert_eq!(out[..bytes], reference);

        // Empty buffer should fail.
        assert!(!bn_bn2bin_padded(&mut [], &n));

        // One byte short should fail.
        assert!(!bn_bn2bin_padded(&mut out[..bytes - 1], &n));

        // Exactly right size should encode.
        assert!(bn_bn2bin_padded(&mut out[..bytes], &n));
        assert_eq!(out[..bytes], reference);
        test_decode(&out[..bytes], &n);

        // Pad up one byte extra.
        assert!(bn_bn2bin_padded(&mut out[..bytes + 1], &n));
        assert_eq!(out[0], 0);
        assert_eq!(out[1..bytes + 1], reference);
        test_decode(&out[..bytes + 1], &n);

        // Pad up to 256.
        assert!(bn_bn2bin_padded(&mut out, &n));
        assert!(out[..256 - bytes].iter().all(|&b| b == 0));
        assert_eq!(out[256 - bytes..], reference);
        test_decode(&out, &n);

        // Repeat some tests with a non-minimal `BIGNUM`.
        assert!(bn_resize_words(&mut n, 32));

        assert!(!bn_bn2bin_padded(&mut out[..bytes - 1], &n));

        assert!(bn_bn2bin_padded(&mut out[..bytes + 1], &n));
        assert_eq!(out[0], 0);
        assert_eq!(out[1..bytes + 1], reference);
    }
}

#[test]
fn test_rand_range() {
    let six = word(6);

    // Generate 1,000 random numbers and ensure they all stay in range. This check
    // may flakily pass when it should have failed but will not flakily fail.
    let mut seen = [false; 6];
    for _ in 0..1000 {
        let mut bn = BigNum::new();
        assert!(bn_rand_range_ex(&mut bn, 1, &six));

        let mut word = 0;
        assert!(bn_get_u64(&bn, &mut word) && !bn_is_negative(&bn) && (1..6).contains(&word));
        seen[word as usize] = true;
    }

    // Test that all numbers were accounted for. Note this test is probabilistic
    // and may flakily fail when it should have passed. As an upper-bound on the
    // failure probability, we'll never see any one number with probability
    // (4/5)^1000, so the probability of failure is at most 5*(4/5)^1000. This is
    // around 1 in 2^320.
    assert_eq!(seen, [false, true, true, true, true, true]);
}

#[cfg(feature = "p_bssl_bytes")]
#[test]
fn test_asn1() {
    use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};

    for (value, der) in [
        ("0", &b"\x02\x01\x00"[..]),
        ("1", b"\x02\x01\x01"),
        ("7f", b"\x02\x01\x7f"),
        ("80", b"\x02\x02\x00\x80"),
        ("deadbeef", b"\x02\x05\x00\xde\xad\xbe\xef"),
        ("0102030405060708", b"\x02\x08\x01\x02\x03\x04\x05\x06\x07\x08"),
        ("ffffffffffffffff", b"\x02\x09\x00\xff\xff\xff\xff\xff\xff\xff\xff"),
    ] {
        let bn = Nat::from_hex(value).to_bn();

        // Test that the input is correctly parsed.
        let mut bn2 = BigNum::new();
        let mut cbs = CBS::new(der);
        assert!(parse_asn1_unsigned(&mut cbs, &mut bn2), "{value}");
        assert_eq!(cbs.len(), 0);
        assert_eq!(bn_cmp(&bn, &bn2), 0);

        // Test the value serializes correctly.
        let mut cbb = CBB::default();
        let mut out = Vec::new();
        assert!(cbb.init(0) && marshal_asn1(&mut cbb, &bn) && cbb.finish(&mut out), "{value}");
        assert_eq!(out, der);
    }

    for der in [
        // Bad tag.
        &b"\x03\x01\x00"[..],
        // Empty contents.
        b"\x02\x00",
        // Negative numbers.
        b"\x02\x01\x80",
        b"\x02\x01\xff",
        // Unnecessary leading zeros.
        b"\x02\x02\x00\x01",
    ] {
        assert!(!parse_asn1_unsigned(&mut CBS::new(der), &mut BigNum::new()), "{der:x?}");
    }

    // Serializing negative numbers is not supported.
    let mut bn = word(1);
    bn_set_negative(&mut bn, true);
    let mut cbb = CBB::default();
    assert!(cbb.init(0) && !marshal_asn1(&mut cbb, &bn));
}

#[test]
fn test_bad_modulus() {
    let mut a = BigNum::new();
    let mut b = BigNum::new();
    let one = word(1);
    let zero = BigNum::new();

    assert!(!bn_div(Some(&mut a), Some(&mut b), &one, &zero));
    assert!(!bn_nnmod(&mut a, &one, &zero));
    assert!(!bn_mod_exp_mont(&mut a, &one, &one, &zero, None));
    assert!(bn_mont_ctx_new_for_modulus(&zero).is_none());
    assert!(bn_mont_ctx_new_consttime(&zero).is_none());

    // Some operations also may not be used with an even modulus.
    b = word(16);
    assert!(bn_mont_ctx_new_for_modulus(&b).is_none());
    assert!(bn_mont_ctx_new_consttime(&b).is_none());
    assert!(!bn_mod_exp_mont(&mut a, &one, &one, &b, None));

    // Rust-only: nor with a negative one, and the base must be reduced.
    b = word(15);
    assert!(!bn_mod_exp_mont(&mut a, &b, &one, &b, None));
    bn_set_negative(&mut b, true);
    assert!(bn_mont_ctx_new_for_modulus(&b).is_none());
    assert!(!bn_mod_exp_mont(&mut a, &one, &one, &b, None));
}

#[test]
fn test_exp_zero_mod_one() {
    // `BN_mod_exp_mont` requires fully-reduced inputs, so a**0 mod 1 is not a
    // valid call. 0**0 mod 1 is valid, however.
    let zero = BigNum::new();
    let mut r = word(5);
    assert!(bn_mod_exp_mont(&mut r, &zero, &zero, &word(1), None));
    assert!(bn_is_zero(&r));

    // Rust-only: a**0 mod m is one for any other m.
    assert!(bn_mod_exp_mont(&mut r, &zero, &zero, &word(3), None));
    assert!(bn_abs_is_word(&r, 1));
}

#[test]
fn test_num_bits_word() {
    // 2^(N-1) takes N bits.
    for i in 1..=BN_BITS2 {
        assert_eq!(bn_num_bits_word(1 << (i - 1)) as usize, i);
    }

    // 2^N - 1 takes N bits.
    for i in 0..BN_BITS2 {
        assert_eq!(bn_num_bits_word(((1 as BnUlong) << i) - 1) as usize, i);
    }

    let mut rng = Rng(2);
    for _ in 0..100 {
        // Generate a random value of a random length.
        let num_bits = rng.below(BN_BITS2 + 1);
        let w = rng.nat(num_bits).to_words(1)[0];
        assert_eq!(bn_num_bits_word(w) as usize, num_bits, "{w:x}");
    }
}

#[test]
fn test_less_than_words() {
    // TEST_VECTORS is an array of 256-bit values in sorted order, most significant
    // digit first.
    const TEST_VECTORS: [&str; 24] = [
        "0",
        "1",
        "2",
        "ffff",
        "83339914",
        "fffffffe",
        "ffffffff",
        "ed17ac8583339914",
        "ffffffffffffffff",
        "10000000083339914",
        "ffffffffffffffffffffffffffffffff",
        "ffffffffffffffffffffffffffffffffffffffffffffffff",
        "b504f333f9de6484597d89b3754abe9f1d6f60ba893ba84c0000000000000000",
        "b504f333f9de6484597d89b3754abe9f1d6f60ba893ba84c0000000083339915",
        "b504f333f9de6484597d89b3754abe9f1d6f60ba893ba84ced17ac8500000000",
        "b504f333f9de6484597d89b3754abe9f1d6f60ba893ba84ced17ac8583339915",
        "b504f333f9de6484597d89b3754abe9f1d6f60ba893ba84ced17ac85ffffffff",
        "b504f333f9de6484597d89b3754abe9f1d6f60ba893ba84cffffffff83339915",
        "b504f333f9de6484597d89b3754abe9f1d6f60ba893ba84cffffffffffffffff",
        "ffffffffffffffff000000000000000000000000000000000000000000000000",
        "ffffffffffffffffffffffffffffffff00000000000000000000000000000000",
        "ffffffffffffffffffffffffffffffff00000000000000000000000000000001",
        "ffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];
    let num = 256 / BN_BITS2;
    let vectors: Vec<Vec<BnUlong>> = TEST_VECTORS.iter().map(|v| Nat::from_hex(v).to_words(num)).collect();

    // Determine where the single-word values stop.
    let one_word = vectors.iter().position(|v| v[1..].iter().any(|&w| w != 0)).unwrap();

    for i in 0..vectors.len() {
        for j in 0..vectors.len() {
            assert_eq!(bn_less_than_words(&vectors[i], &vectors[j], num), (i < j) as BnUlong, "{i} {j}");
            for k in 0..one_word {
                assert_eq!(
                    bn_in_range_words(&vectors[i], vectors[k][0], &vectors[j], num),
                    (k <= i && i < j) as BnUlong,
                    "{i} {j} {k}"
                );
            }
        }
    }

    assert_eq!(bn_less_than_words(&[], &[], 0), 0);
    assert_eq!(bn_in_range_words(&[], 0, &[], 0), 0);
}

#[test]
fn test_non_minimal() {
    let mut ten = word(10);
    let ten_copy = ten.clone();
    let eight = word(8);
    let forty_two = word(42);
    let mut two_exp_256 = BigNum::new();
    assert!(bn_lshift(&mut two_exp_256, &word(1), 256));
    let mut zero = BigNum::new();

    for width in 1..10 {
        // Make `ten` and `zero` wider.
        assert!(bn_resize_words(&mut ten, width));
        assert_eq!(ten.width, width);
        assert!(bn_resize_words(&mut zero, width));
        assert_eq!(zero.width, width);
        assert!(bn_is_zero(&zero));

        assert!(bn_abs_is_word(&ten, 10));
        let mut v = 0;
        assert!(bn_get_u64(&ten, &mut v));
        assert_eq!(v, 10);

        assert_eq!(bn_cmp(&ten, &ten_copy), 0);
        assert_eq!(bn_cmp(&ten_copy, &ten), 0);
        assert!(bn_cmp(&eight, &ten) < 0);
        assert!(bn_cmp(&ten, &eight) > 0);
        assert!(bn_cmp(&forty_two, &ten) > 0);
        assert!(bn_cmp(&ten, &forty_two) < 0);
        assert!(bn_cmp(&two_exp_256, &ten) > 0);
        assert!(bn_cmp(&ten, &two_exp_256) < 0);

        assert_eq!(bn_num_bits(&ten), 4);
        assert_eq!(bn_num_bytes(&ten), 1);
    }

    // `ten` may be resized back down to one word.
    assert!(bn_resize_words(&mut ten, 1));
    assert_eq!(ten.width, 1);

    // But not to zero words, which it does not fit.
    assert!(!bn_resize_words(&mut ten, 0));

    // `BN_MONT_CTX` is always stored minimally and uses the same R independent of
    // input width. Additionally, mont->RR is always the same width as mont->N,
    // even if it fits in a smaller value.
    let mut p = Nat::pow2(256).sub(&Nat::from_u64(255)).to_bn();

    // Test both the constant-time and variable-time functions at both minimal and
    // non-minimal `p`.
    let mont = bn_mont_ctx_new_for_modulus(&p).unwrap();
    let mont2 = bn_mont_ctx_new_consttime(&p).unwrap();
    assert!(bn_resize_words(&mut p, 32));
    let mont3 = bn_mont_ctx_new_for_modulus(&p).unwrap();
    let mont4 = bn_mont_ctx_new_consttime(&p).unwrap();

    for other in [&mont, &mont2, &mont3, &mont4] {
        assert_eq!(other.n.width, 256 / BN_BITS2);
        assert_eq!(other.rr.width, 256 / BN_BITS2);
        assert_eq!(bn_cmp(&mont.rr, &other.rr), 0);
    }
}

#[test]
fn test_montgomery_large() {
    let mut large_bignum = BigNum::new();
    assert!(bn_bin2bn(&[0xff; 16 * 1024], &mut large_bignum));
    assert!(bn_mont_ctx_new_for_modulus(&large_bignum).is_none());

    // The same limit should apply when `BN_mod_exp_mont` internally constructs a
    // `BN_MONT_CTX`.
    assert!(!bn_mod_exp_mont(&mut BigNum::new(), &word(1), &large_bignum, &large_bignum, None));
}

// ---- Known answers ---------------------------------------------------------------------------

// The N0 and 64-bit RR constants of crypto/fipsmodule/ec/builtin_curves.h.
#[test]
fn test_builtin_curve_constants() {
    for (n, n0, rr) in [
        (P256, 0x0000000000000001, "4fffffffdfffffffffffffffefffffffbffffffff0000000000000003"),
        (P256_ORDER, 0xccd1c8aaee00bc4f, "66e12d94f3d956202845b2392b6bec594699799c49bd6fa683244c95be79eea2"),
        (
            P384,
            0x0000000100000001,
            "10000000200000000fffffffe000000000000000200000000fffffffe00000001",
        ),
        (
            P384_ORDER,
            0x6ed46089e88fdc45,
            "c84ee012b39bf213fb05b7a28266895d40d49174aab1cc5bc3e483afcb82947ff3d81e5df1aa4192d319b2419b409a9",
        ),
        (P521, 0x0000000000000001, "4000000000000000000000000000"),
        (
            P521_ORDER,
            0x1d2f5ccd79a995c7,
            "3d2d8e03d1492d0d455bcc6d61a8e567bccff3d142b7756e3edd6e23d82e49c7dbd3721ef557f75e0612a78d38794573\
             fff707badce5547ea3137cd04dcf15dd04",
        ),
    ] {
        let n = Nat::from_hex(n).to_bn();
        assert_eq!(bn_mont_n0(&n), n0);
        if BN_BITS2 == 64 {
            assert_eq!(Nat::from_bn(&bn_mont_ctx_new_for_modulus(&n).unwrap().rr), Nat::from_hex(rr));
            assert_eq!(Nat::from_bn(&bn_mont_ctx_new_consttime(&n).unwrap().rr), Nat::from_hex(rr));
        }
    }
}

// The 2048-bit RS256 example of RFC 7515, appendix A.2.
#[test]
fn test_rsa_known_answer() {
    const N: &str = "\
        a1f8160ae2e3c9b465ce8d2d656263362b927dbe29e1f02477fc1625cc90a136e38bd93497c5b6ea63dd7711e67c7429\
        f956b0fb8a8f089adc4b69893cc1333f53edd019b87784252fec914fe4857769594bea4280d32c0f55bf62944f130396\
        bc6e9bdf6ebdd2bda3678eeca0c668f701b38dbffb38c8342ce2fe6d27fade4a5a4874979dd4b9cf9adec4c75b05852c\
        2c0f5ef8a5c1750392f944e8ed64c110c6b647609aa4783aeb9c6c9ad755313050638b83665c6f6f7a82a396702a1f64\
        1b82d3ebf2392219491fb686872c5716f50af8358d9a8b9d17c340728f7f87d89a18d8fcab67ad84590c2ecf75933936\
        3c07034d6f606f9e21e05456cae5e9a1";
    const SIG: &str = "\
        702e218943e88fd11eb5d82dbf7845f34106ae1b81fff7731116add1717d83656d420afd3c96eedd73a2663e5166687b\
        000b87226e0187ed1073f945e582adfcef16d85a798ee8c66ddb3db8975b17d09402beedd5d9d97007108db28160d5f8\
        040ca7445762b81fbe7ff9d92e0ae76f24f25b33bbe6f44ae61eb1040acb20044d3ef9128ed40130795bd4bd3b41eeca\
        d066ab651981fde48df77f372dc38b9fafdd3befb18b5da3cc3c2eb02f9e3a41d612caad15911273a05f23b9e838faaf\
        849d698429ef5a1e88798236c3d40e604522a544c8f27a7a2db80663d16cf7caea56de405cb2215a45b2c25566b55ac1\
        a748a070dfc8a32a469543d019eefb47";
    let n = Nat::from_hex(N).to_bn();
    let sig = Nat::from_hex(SIG).to_bn();
    let e = word(65537);

    // EMSA-PKCS1-v1_5 with the SHA-256 of the JWS signing input.
    let mut want = vec![0x00, 0x01];
    want.resize(256 - 52, 0xff);
    want.extend(b"\x00\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20");
    want.extend([
        0xc8, 0x8a, 0x34, 0x84, 0x7b, 0x4f, 0xfb, 0x12, 0xa9, 0x32, 0x6e, 0x54, 0x0f, 0x14, 0x4b, 0x3d,
        0xcc, 0x4d, 0x55, 0x15, 0xf1, 0x87, 0x01, 0xe7, 0xd6, 0xe0, 0xee, 0x78, 0x66, 0xc9, 0xc7, 0x05,
    ]);

    let mont = bn_mont_ctx_new_for_modulus(&n).unwrap();
    for mont in [None, Some(&mont)] {
        let mut result = BigNum::new();
        assert!(bn_mod_exp_mont(&mut result, &sig, &e, &n, mont));
        let mut em = [0; 256];
        assert!(bn_bn2bin_padded(&mut em, &result));
        assert_eq!(em[..], want);
    }
}

// ---- Comparisons with the schoolbook implementation ------------------------------------------

#[test]
fn test_nat() {
    // The reference itself, where u128 can check it.
    let mut rng = Rng(3);
    let nat = |v: u128| Nat::new(v.to_le_bytes().to_vec());
    for _ in 0..500 {
        let a = rng.next() >> rng.below(64);
        let b = rng.next() >> rng.below(64);
        let m = (rng.next() >> rng.below(64)) | 1;
        let (a, b, m) = (a as u128, b as u128, m as u128);
        assert_eq!(nat(a).add(&nat(b)), nat(a + b));
        assert_eq!(nat(a.max(b)).sub(&nat(a.min(b))), nat(a.max(b) - a.min(b)));
        assert_eq!(nat(a).mul(&nat(b)), nat(a * b));
        assert_eq!(nat(a * b).div_rem(&nat(m)), (nat(a * b / m), nat(a * b % m)));
        assert_eq!(nat(a).less_than(&nat(b)), a < b);
        assert_eq!(nat(a).bits() as u32, 128 - a.leading_zeros());
    }
    // 3^200 mod 1000007, by repeated multiplication.
    let want = (0..200).fold(1, |acc, _| acc * 3 % 1000007);
    assert_eq!(nat(3).mod_exp(&nat(200), &nat(1000007)), nat(want));
    assert_eq!(Nat::from_hex("0123456789abcdef01"), nat(0x123456789abcdef01));
}

#[test]
fn test_word_arithmetic() {
    let mut rng = Rng(4);
    for iter in 0..2000 {
        let num = iter % 19;
        let (a, b) = (rng.corner_words(num), rng.corner_words(num));
        let w = rng.corner_words(1)[0];
        let (na, nb, nw) = (Nat::from_words(&a), Nat::from_words(&b), Nat::from_words(&[w]));
        let join = |low: &[BnUlong], high: BnUlong| Nat::from_words(&[low, &[high]].concat());
        // Functions given longer arrays must leave the excess alone.
        const EXCESS: BnUlong = 0xa5;
        let fresh = || vec![EXCESS; num + 1];

        let mut r = fresh();
        let carry = bn_add_words(&mut r, &a, &b, num);
        assert_eq!(r[num], EXCESS);
        assert_eq!(join(&r[..num], carry), na.add(&nb));
        let mut r2 = a.clone();
        assert_eq!(bn_add_words_in_place(&mut r2, &b, num), carry);
        assert_eq!(r2, r[..num]);

        let mut r = a.clone();
        let carry = bn_double_words_in_place(&mut r, num);
        assert_eq!(join(&r, carry), na.add(&na));

        for bit in 0..2 {
            let mut r = fresh();
            let carry = bn_add_carry_words(&mut r, &a, bit, num);
            assert_eq!(r[num], EXCESS);
            assert_eq!(join(&r[..num], carry), na.add(&Nat::from_words(&[bit])));
        }

        // a - b + borrow * 2^k == a - b
        let mut r = fresh();
        let borrow = bn_sub_words(&mut r, &a, &b, num);
        assert_eq!(r[num], EXCESS);
        assert_eq!(borrow, na.less_than(&nb) as BnUlong);
        assert_eq!(Nat::from_words(&r[..num]).add(&nb), join(&a, borrow));
        let mut r2 = a.clone();
        assert_eq!(bn_sub_words_in_place(&mut r2, &b, num), borrow);
        assert_eq!(r2, r[..num]);

        let mut r = fresh();
        let carry = bn_mul_words(&mut r, &a, num, w);
        assert_eq!(r[num], EXCESS);
        assert_eq!(join(&r[..num], carry), na.mul(&nw));

        let mut r = b.clone();
        let carry = bn_mul_add_words(&mut r, &a, num, w);
        assert_eq!(join(&r, carry), na.mul(&nw).add(&nb));

        let shift = rng.below(num * BN_BITS2 + BN_BITS2);
        let mut r = fresh();
        bn_rshift_words(&mut r, &a, shift as u32, num);
        assert_eq!(r[num], EXCESS);
        assert_eq!(Nat::from_words(&r[..num]), na.div_rem(&Nat::pow2(shift)).0);
        assert_eq!(bn_is_bit_set_words(&a, num, shift), r[0] & 1 & if num == 0 { 0 } else { 1 });

        let mut r = fresh();
        bn_select_words(&mut r, BN_MASK2, &a, &b, num);
        assert_eq!(r[..num], a);
        bn_select_words(&mut r, 0, &a, &b, num);
        assert_eq!(r[..num], b);
        assert_eq!(r[num], EXCESS);
    }
}

#[test]
fn test_mul() {
    let mut rng = Rng(5);
    for iter in 0..1500 {
        let na = iter % 18;
        // Equal sizes, including the comba sizes, every other time.
        let nb = if iter % 36 < 18 { na } else { rng.below(18) };
        let (a, b) = (rng.corner_words(na), rng.corner_words(nb));
        let want = Nat::from_words(&a).mul(&Nat::from_words(&b));
        let want_sqr = Nat::from_words(&a).mul(&Nat::from_words(&a));

        let mut r = vec![BN_MASK2; na + nb];
        bn_mul_small(&mut r, &a, &b);
        assert_eq!(Nat::from_words(&r), want, "{na} {nb}");
        let mut r = vec![BN_MASK2; 2 * na];
        bn_sqr_small(&mut r, &a);
        assert_eq!(Nat::from_words(&r), want_sqr, "{na}");

        let a = BigNum { d: a, width: na, neg: false };
        let b = BigNum { d: b, width: nb, neg: false };
        let mut r = BigNum::new();
        assert!(bn_mul_consttime(&mut r, &a, &b));
        assert_eq!(Nat::from_bn(&r), want);
        // The width must not depend on the values.
        assert_eq!(r.width, if na == 0 || nb == 0 { 0 } else { na + nb });
        assert!(bn_sqr_consttime(&mut r, &a));
        assert_eq!(Nat::from_bn(&r), want_sqr);
        assert_eq!(r.width, 2 * na);
        assert!(bn_mul(&mut r, &a, &b));
        assert_eq!(Nat::from_bn(&r), want);
        assert_eq!(r.width, bn_minimal_width(&r));
    }
}

#[test]
fn test_add_sub_shift() {
    let mut rng = Rng(6);
    let value = |bn: &BigNum| (Nat::from_words(&bn.d[..bn.width]), bn.neg);
    // signed_add is a + b on (magnitude, sign) pairs.
    let signed_add = |a: &(Nat, bool), b: &(Nat, bool)| {
        if a.1 == b.1 {
            let sum = a.0.add(&b.0);
            let neg = a.1 && !sum.0.is_empty();
            (sum, neg)
        } else if a.0.less_than(&b.0) {
            (b.0.sub(&a.0), b.1)
        } else {
            let diff = a.0.sub(&b.0);
            let neg = a.1 && !diff.0.is_empty();
            (diff, neg)
        }
    };
    for iter in 0..2000 {
        let random = |rng: &mut Rng, neg: bool| {
            let width = rng.below(6);
            let mut bn = BigNum { d: rng.corner_words(width), width, neg: false };
            bn_set_negative(&mut bn, neg);
            bn
        };
        let a = random(&mut rng, iter & 1 != 0);
        let b = random(&mut rng, iter & 2 != 0);
        let (va, vb) = (value(&a), value(&b));
        let mut r = random(&mut rng, iter & 4 != 0); // The old value must not matter.

        assert!(bn_add(&mut r, &a, &b));
        let (mag, neg) = value(&r);
        let want = signed_add(&va, &vb);
        assert_eq!(mag, want.0);
        // As in C, 0 - x with equal magnitudes yields a non-negative zero.
        assert_eq!(neg, want.1);
        assert!(bn_sub(&mut r, &a, &b));
        let want = signed_add(&va, &(vb.0.clone(), !vb.1));
        assert_eq!(value(&r), want);

        let ok = bn_usub(&mut r, &a, &b);
        assert_eq!(ok, !va.0.less_than(&vb.0));
        if ok {
            assert_eq!(value(&r), (va.0.sub(&vb.0), false));
        }

        let n = rng.below(300);
        assert!(bn_lshift(&mut r, &a, n as i32));
        assert_eq!(value(&r).0, va.0.mul(&Nat::pow2(n)));
        assert!(bn_rshift(&mut r, &a, n as i32));
        assert_eq!(value(&r).0, va.0.div_rem(&Nat::pow2(n)).0);

        let mut with_bit = a.clone();
        assert!(bn_set_bit(&mut with_bit, n as i32));
        assert!(bn_is_bit_set(&with_bit, n as i32));
        let had_bit = bn_is_bit_set(&a, n as i32);
        assert_eq!(had_bit, n < va.0.bits() && va.0.bit(n));
        let want = if had_bit { va.0.clone() } else { va.0.add(&Nat::pow2(n)) };
        assert_eq!(value(&with_bit).0, want);
    }
    let one = word(1);
    let mut r = BigNum::new();
    assert!(!bn_lshift(&mut r, &one, -1) && !bn_rshift(&mut r, &one, -1) && !bn_set_bit(&mut r, -1));
    assert!(!bn_is_bit_set(&one, -1));
    // Too large for a `BIGNUM`.
    assert!(!bn_lshift(&mut r, &one, i32::MAX));
}

#[test]
fn test_div() {
    let mut rng = Rng(7);
    for _ in 0..4000 {
        let (wa, wb) = (rng.below(8), 1 + rng.below(4));
        let a = BigNum { d: rng.corner_words(wa), width: wa, neg: false };
        let b = BigNum { d: rng.corner_words(wb), width: wb, neg: false };
        if bn_is_zero(&b) {
            continue;
        }
        let want = Nat::from_bn(&a).div_rem(&Nat::from_bn(&b));
        let (mut q, mut r) = (word(7), word(8));
        assert!(bn_div(Some(&mut q), Some(&mut r), &a, &b));
        assert_eq!((Nat::from_bn(&q), Nat::from_bn(&r)), want, "{a:x?} / {b:x?}");
        assert!(bn_mod(&mut r, &a, &b));
        assert_eq!(Nat::from_bn(&r), want.1);
    }

    // The quotient is rounded towards zero; `BN_nnmod` is never negative.
    let int = |v: i32| {
        let mut bn = word(v.unsigned_abs() as BnUlong);
        bn_set_negative(&mut bn, v < 0);
        bn
    };
    for (a, b) in [(7, 2), (-7, 2), (7, -2), (-7, -2), (-6, 2), (1, -2), (-1, 2), (0, -3)] {
        let (mut q, mut r) = (BigNum::new(), BigNum::new());
        assert!(bn_div(Some(&mut q), Some(&mut r), &int(a), &int(b)));
        assert_eq!((bn_cmp(&q, &int(a / b)), bn_cmp(&r, &int(a % b))), (0, 0), "{a} / {b}");
        assert!(bn_nnmod(&mut r, &int(a), &int(b)));
        assert_eq!(bn_cmp(&r, &int(a.rem_euclid(b))), 0, "{a} mod {b}");
    }
}

#[test]
fn test_mod_words() {
    let mut rng = Rng(8);
    for m in SMALL_PRIMES.map(Nat::from_hex) {
        let num = m.0.len().div_ceil(BN_BYTES);
        let mw = m.to_words(num);
        let values = residues(&mut rng, &m, 6);
        for a in &values {
            for b in &values {
                let (aw, bw) = (a.to_words(num), b.to_words(num));
                let (mut r, mut tmp) = (vec![0; num], vec![0; num]);
                let sum = a.add(b);
                bn_mod_add_words(&mut r, &aw, &bw, &mw, &mut tmp, num);
                assert_eq!(Nat::from_words(&r), sum.rem(&m));
                bn_mod_sub_words(&mut r, &aw, &bw, &mw, &mut tmp, num);
                assert_eq!(Nat::from_words(&r), a.add(&m).sub(b).rem(&m));

                // 0 <= a + b < 2*m, as one word more.
                let wide = sum.to_words(num + 1);
                let mask = if sum.less_than(&m) { BN_MASK2 } else { 0 };
                assert_eq!(bn_reduce_once(&mut r, &wide, wide[num], &mw, num), mask);
                assert_eq!(Nat::from_words(&r), sum.rem(&m));
                r.copy_from_slice(&wide[..num]);
                assert_eq!(bn_reduce_once_in_place(&mut r, wide[num], &mw, &mut tmp, num), mask);
                assert_eq!(Nat::from_words(&r), sum.rem(&m));
            }
        }
        for n in [0, 1, 3, 70] {
            let mut r = BigNum::new();
            assert!(bn_mod_lshift_consttime(&mut r, &values[2].to_bn(), n, &m.to_bn()));
            assert_eq!(Nat::from_bn(&r), values[2].mul(&Nat::pow2(n as usize)).rem(&m));
            assert_eq!(r.width, num);
        }
    }
}

#[test]
fn test_mont_ctx() {
    let mut rng = Rng(9);
    let mut moduli: Vec<Nat> = SMALL_PRIMES.map(Nat::from_hex).to_vec();
    moduli.extend([1, 3, 5, 0xffffffff, 0xffffffffffffffff, 0x8000000000000001].map(Nat::from_u64));
    for bits in [63, 64, 65, 127, 128, 129, 511, 512, 1024, 2048, 4096] {
        let mut m = rng.nat(bits);
        m.0[0] |= 1;
        moduli.push(m);
    }
    for m in moduli {
        // n0 * m == -1 (mod 2^64)
        let r64 = Nat::pow2(64);
        let n0 = bn_mont_n0(&m.to_bn());
        assert_eq!(Nat::from_u64(n0).mul(&m).add(&Nat::from_u64(1)).rem(&r64), Nat(vec![]));

        let num = m.0.len().div_ceil(BN_BYTES);
        let rr = Nat::pow2(2 * num * BN_BITS2).rem(&m);
        for ctx in [bn_mont_ctx_new_for_modulus(&m.to_bn()), bn_mont_ctx_new_consttime(&m.to_bn())] {
            let ctx = ctx.unwrap();
            assert_eq!(Nat::from_bn(&ctx.n), m);
            assert_eq!(Nat::from_bn(&ctx.rr), rr);
            assert_eq!((ctx.n.width, ctx.rr.width), (num, num));
            assert_eq!(ctx.n0[0], n0 as BnUlong);
        }
    }
}

#[test]
fn test_mod_mul_montgomery() {
    let mut rng = Rng(10);
    let mut moduli: Vec<(Nat, usize)> = SMALL_PRIMES.map(|m| (Nat::from_hex(m), 4)).to_vec();
    for (bits, random) in [(64, 4), (65, 4), (512, 3), (1024, 2), (2048, 1), (4096, 0)] {
        let mut m = rng.nat(bits);
        m.0[0] |= 1;
        moduli.push((m, random));
    }
    for (m, random) in moduli {
        let mont = mont(&m);
        let num = mont.n.width;
        let big_r = Nat::pow2(num * BN_BITS2);
        let mut values = residues(&mut rng, &m, random);
        if m.bits() >= 2048 {
            values.drain(..2);
        }
        for a in &values {
            let mut a_mont = BigNum::new();
            assert!(bn_to_montgomery(&mut a_mont, &a.to_bn(), &mont));
            assert_eq!(Nat::from_bn(&a_mont), a.mod_mul(&big_r, &m));
            assert_eq!(a_mont.width, num);
            let mut back = BigNum::new();
            assert!(bn_from_montgomery(&mut back, &a_mont, &mont));
            assert_eq!(Nat::from_bn(&back), *a);
            // The width must not depend on the value.
            assert_eq!(back.width, num);

            // Squaring takes a different path.
            let mut r = BigNum::new();
            assert!(bn_mod_mul_montgomery(&mut r, &a_mont, &a_mont, &mont));
            assert!(bn_from_montgomery(&mut back, &r, &mont));
            assert_eq!(Nat::from_bn(&back), a.mod_mul(a, &m));

            for b in &values {
                // a*R * b * R^-1 == a*b
                assert!(bn_mod_mul_montgomery(&mut r, &a_mont, &b.to_bn(), &mont));
                let want = a.mod_mul(b, &m);
                assert_eq!(Nat::from_bn(&r), want);
                assert_eq!(r.width, num);

                if num > BN_SMALL_MAX_WORDS {
                    continue;
                }
                let (aw, bw) = (a.to_words(num), b.to_words(num));
                let (mut am, mut s) = (vec![0; num], vec![0; num]);
                bn_to_montgomery_small(&mut am, &aw, num, &mont);
                assert_eq!(am, a_mont.d[..num]);
                bn_mod_mul_montgomery_small(&mut s, &am, &bw, num, &mont);
                assert_eq!(Nat::from_words(&s), want);
                s.copy_from_slice(&am);
                bn_mod_mul_montgomery_small_in_place(&mut s, &bw, num, &mont);
                assert_eq!(Nat::from_words(&s), want);

                bn_mod_mul_montgomery_small(&mut s, &am, &am, num, &mont);
                let mut sqr = am.clone();
                bn_mod_sqr_montgomery_small_in_place(&mut sqr, num, &mont);
                assert_eq!(s, sqr);
                let mut out = vec![0; num];
                bn_from_montgomery_small(&mut out, &sqr, &mont);
                assert_eq!(Nat::from_words(&out), a.mod_mul(a, &m));

                // `bn_from_montgomery_small` also reduces double-width products:
                // a*b * R^-1 * R == a*b
                bn_from_montgomery_small(&mut s, &a.mul(b).to_words(2 * num), &mont);
                bn_to_montgomery_small(&mut out, &s, num, &mont);
                assert_eq!(Nat::from_words(&out), want);
            }
        }
    }
}

#[test]
fn test_mod_exp_mont() {
    let mut rng = Rng(11);
    let m = Nat::from_hex(P256_ORDER);
    let mont_m = mont(&m);
    // One exponent per window size, and the edges between them.
    for bits in [1, 2, 3, 17, 23, 24, 79, 80, 239, 240, 671, 672] {
        let e = rng.nat(bits);
        let a = rng.nat(256).rem(&m);
        let want = a.mod_exp(&e, &m);
        let mut r = word(3);
        assert!(bn_mod_exp_mont(&mut r, &a.to_bn(), &e.to_bn(), &m.to_bn(), Some(&mont_m)));
        assert_eq!(Nat::from_bn(&r), want, "{bits}");
        assert!(bn_mod_exp_mont(&mut r, &a.to_bn(), &e.to_bn(), &m.to_bn(), None));
        assert_eq!(Nat::from_bn(&r), want, "{bits}");
    }

    // RSA public operations.
    for bits in [1024, 2048, 4096] {
        let mut m = rng.nat(bits);
        m.0[0] |= 1;
        for e in [3, 65537] {
            let a = rng.nat(bits - 1);
            let mut r = BigNum::new();
            assert!(bn_mod_exp_mont(&mut r, &a.to_bn(), &word(e), &m.to_bn(), Some(&mont(&m))));
            assert_eq!(Nat::from_bn(&r), a.mod_exp(&Nat::from_u64(e as u64), &m), "{bits} {e}");
            // The width must not depend on the value.
            assert_eq!(r.width, bits / BN_BITS2);
        }
    }

    // Zero and one as the base, and a modulus of one.
    let e = word(65537);
    let mut r = BigNum::new();
    assert!(bn_mod_exp_mont(&mut r, &BigNum::new(), &e, &m.to_bn(), None) && bn_is_zero(&r));
    assert!(bn_mod_exp_mont(&mut r, &word(1), &e, &m.to_bn(), None) && bn_abs_is_word(&r, 1));
    assert!(bn_mod_exp_mont(&mut r, &BigNum::new(), &e, &word(1), None) && bn_is_zero(&r));
}

#[test]
fn test_mod_exp_mont_small() {
    let mut rng = Rng(12);
    for m in [P256, P384, P521_ORDER, P224].map(Nat::from_hex) {
        let mont = mont(&m);
        let num = mont.n.width;
        for bits in [0, 1, 20, 24, 80, 240, m.bits()] {
            let e = rng.nat(bits);
            let a = rng.nat(m.bits()).rem(&m);
            let mut am = vec![0; num];
            bn_to_montgomery_small(&mut am, &a.to_words(num), num, &mont);
            // Leading zeros in the exponent are allowed.
            let (mut r, mut out) = (vec![0; num], vec![0; num]);
            bn_mod_exp_mont_small(&mut r, &am, num, &e.to_words(num + 1), &mont);
            bn_from_montgomery_small(&mut out, &r, &mont);
            assert_eq!(Nat::from_words(&out), a.mod_exp(&e, &m), "{bits}");
        }
    }
}

#[test]
fn test_mod_inverse0_prime_mont_small() {
    let mut rng = Rng(13);
    for m in SMALL_PRIMES.map(Nat::from_hex) {
        let mont = mont(&m);
        let num = mont.n.width;
        for a in residues(&mut rng, &m, 2) {
            let (mut am, mut r, mut out) = (vec![0; num], vec![BN_MASK2; num], vec![0; num]);
            bn_to_montgomery_small(&mut am, &a.to_words(num), num, &mont);
            bn_mod_inverse0_prime_mont_small(&mut r, &am, num, &mont);
            bn_from_montgomery_small(&mut out, &r, &mont);
            let inverse = Nat::from_words(&out);
            assert!(inverse.less_than(&m));
            let want = if a.0.is_empty() { 0 } else { 1 };
            assert_eq!(inverse.mod_mul(&a, &m), Nat::from_u64(want));
            if a.0.is_empty() {
                assert_eq!(inverse, a);
            }
        }
    }
}

#[test]
fn test_words_and_bignums() {
    let mut rng = Rng(14);
    for num in 0..10 {
        let words = rng.corner_words(num);
        let mut bn = word(9);
        bn_set_negative(&mut bn, true);
        assert!(bn_set_words(&mut bn, &words));
        assert_eq!((bn.width, bn.neg), (num, false));
        let mut copy = BigNum::new();
        assert!(bn_copy(&mut copy, &bn) && bn_cmp(&bn, &copy) == 0 && copy.width == num);

        let mut out = vec![BN_MASK2; num + 2];
        assert!(bn_copy_words(&mut out, &bn));
        assert_eq!(out, [&words[..], &[0, 0]].concat());
        let min = bn_minimal_width(&bn);
        assert!(bn_copy_words(&mut out[..min], &bn));
        if min > 0 {
            assert!(bn_fits_in_words(&bn, min) && !bn_fits_in_words(&bn, min - 1));
            assert!(!bn_copy_words(&mut out[..min - 1], &bn));
            bn_set_negative(&mut bn, true);
            assert!(!bn_copy_words(&mut out, &bn));
        }

        let nat = Nat::from_words(&words);
        let mut be = vec![0xff; num * BN_BYTES + 3];
        bn_words_to_big_endian(&mut be, &words);
        let mut le = be.clone();
        le.reverse();
        assert_eq!((be[0], Nat::new(le)), (0, nat.clone()));
        let mut back = vec![BN_MASK2; num + 1];
        bn_big_endian_to_words(&mut back, &be);
        assert_eq!(Nat::from_words(&back), nat);
    }

    for value in [0, 1, u32::MAX as u64, u32::MAX as u64 + 1, u64::MAX] {
        let mut bn = BigNum::new();
        let mut got = 1;
        assert!(bn_set_u64(&mut bn, value) && bn_get_u64(&bn, &mut got) && got == value);
        assert_eq!(Nat::from_bn(&bn), Nat::from_u64(value));
        assert_eq!(bn_is_odd(&bn), value & 1 == 1);
    }
    let mut got = 0;
    assert!(!bn_get_u64(&Nat::pow2(64).to_bn(), &mut got));

    // `BN_set_negative` does not produce a negative zero.
    let mut zero = BigNum::new();
    bn_set_negative(&mut zero, true);
    assert!(!bn_is_negative(&zero));
    let mut one = BigNum::new();
    assert!(bn_one(&mut one));
    let mut minus_one = one.clone();
    bn_set_negative(&mut minus_one, true);
    assert!(bn_cmp(&minus_one, &one) < 0 && bn_cmp(&one, &minus_one) > 0 && bn_cmp(&minus_one, &zero) < 0);
    assert_eq!(bn_ucmp(&minus_one, &one), 0);
    let mut minus_two = word(2);
    bn_set_negative(&mut minus_two, true);
    assert!(bn_cmp(&minus_two, &minus_one) < 0);
}

#[test]
fn test_rand_range_words() {
    for order in [P256_ORDER, P384_ORDER, P521_ORDER, "1", "3", "10000000000000000", "8000000000000001"] {
        let n = Nat::from_hex(order);
        // One word of leading zeros must not matter.
        let num = n.0.len().div_ceil(BN_BYTES) + 1;
        let max = n.to_words(num);
        let mut seen = Vec::new();
        for _ in 0..200 {
            let mut out = vec![BN_MASK2; num];
            assert!(bn_rand_range_words(&mut out, 0, &max, num));
            let out = Nat::from_words(&out);
            assert!(out.less_than(&n), "{order}");
            if !seen.contains(&out) {
                seen.push(out);
            }
        }
        assert_eq!(seen.len(), match order { "1" => 1, "3" => 3, _ => 200 }, "{order}");
    }

    // Empty ranges.
    let mut out = [0; 2];
    assert!(!bn_rand_range_words(&mut out, 0, &[0, 0], 2));
    assert!(!bn_rand_range_words(&mut out, 5, &[5, 0], 2));
    assert!(bn_rand_range_words(&mut out, 5, &[6, 0], 2) && out == [5, 0]);
}

#[test]
fn test_rand_secret_range() {
    // Just above a power of two, almost half of the attempts are out of range.
    let max = Nat::pow2(255).add(&Nat::from_u64(3));
    let mut seen = [0, 0];
    for _ in 0..200 {
        let mut r = BigNum::new();
        let mut is_uniform = 2;
        assert!(bn_rand_secret_range(&mut r, &mut is_uniform, 1, &max.to_bn()));
        let r = Nat::from_bn(&r);
        assert!(r.less_than(&max) && !r.0.is_empty());
        seen[is_uniform as usize] += 1;
    }
    assert!(seen[0] > 0 && seen[1] > 0, "{seen:?}");

    // The range must be large enough to fix up values.
    assert!(!bn_rand_secret_range(&mut BigNum::new(), &mut 0, 2, &word(3)));
}
