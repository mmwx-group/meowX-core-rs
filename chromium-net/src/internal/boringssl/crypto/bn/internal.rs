// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/internal.h, and the CRYPTO_addc_w /
// CRYPTO_subc_w helpers of crypto/internal.h, at ac39ea6853833c1f18fd23614091d11855e71752
// (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

use super::BigNum;
use crate::internal::boringssl::crypto::internal::CryptoWord;

/// BN_ULONG is the native word type when working with big integers.
pub type BnUlong = CryptoWord;

/// BN_ULLONG is a two-word integer.
#[cfg(target_pointer_width = "64")]
pub type BnUllong = u128;
#[cfg(target_pointer_width = "32")]
pub type BnUllong = u64;

#[cfg(target_pointer_width = "64")]
pub const BN_BITS2: usize = 64;
#[cfg(target_pointer_width = "32")]
pub const BN_BITS2: usize = 32;
#[cfg(target_pointer_width = "64")]
pub const BN_BITS2_LG: usize = 6;
#[cfg(target_pointer_width = "32")]
pub const BN_BITS2_LG: usize = 5;
pub const BN_BYTES: usize = BN_BITS2 / 8;
pub const BN_MASK2: BnUlong = !0;

/// On some 32-bit platforms, Montgomery multiplication is done using 64-bit
/// arithmetic with SIMD instructions. On such platforms, `BN_MONT_CTX::n0`
/// needs to be two words long. Only certain 32-bit platforms actually make use
/// of n0[1] and shorter R value would suffice for the others. However,
/// currently only the assembly files know which is which.
#[cfg(target_pointer_width = "64")]
pub const BN_MONT_CTX_N0_LIMBS: usize = 1;
#[cfg(target_pointer_width = "32")]
pub const BN_MONT_CTX_N0_LIMBS: usize = 2;

/// BN_MONTGOMERY_MAX_WORDS is the maximum number of words allowed in a `BIGNUM`
/// used with Montgomery reduction. Ideally this limit would be applied to all
/// `BIGNUM`s, in `bn_wexpand`, but the exactfloat library needs to create 8 MiB
/// values for other operations.
///
/// This limit is set so that one number fits within 2 KiB, giving room to
/// allocate a few of them on the stack. It is also set to limit the DoS impact
/// of large RSA, DH, and DSA keys, which scale cubically.
pub const BN_MONTGOMERY_MAX_WORDS: usize = 16384 / BN_BITS2;

/// BN_SMALL_MAX_WORDS is the largest size input the `_small` functions handle.
/// This limit allows temporaries to be more easily stack-allocated. This limit
/// is set to accommodate P-521.
#[cfg(target_pointer_width = "64")]
pub const BN_SMALL_MAX_WORDS: usize = 9;
#[cfg(target_pointer_width = "32")]
pub const BN_SMALL_MAX_WORDS: usize = 17;

/// BN_MONT_CTX
#[derive(Clone, Debug, Default)]
pub struct BnMontCtx {
    /// RR is R^2, reduced modulo `N`. It is used to convert to Montgomery form. It
    /// is guaranteed to have the same width as `N`.
    pub rr: BigNum,
    /// N is the modulus. It is always stored in minimal form, so `N.width`
    /// determines R.
    pub n: BigNum,
    /// least significant words of (R*Ri-1)/N
    pub n0: [BnUlong; BN_MONT_CTX_N0_LIMBS],
}

/// CRYPTO_addc_w returns `x + y + carry`, and sets `*out_carry` to the carry
/// bit. `carry` must be zero or one.
///
/// This is the expansion of `__builtin_addcll`, which BoringSSL uses wherever
/// the compiler has it (all Chromium builds).
#[inline(always)]
pub fn crypto_addc_w(x: BnUlong, y: BnUlong, carry: BnUlong, out_carry: &mut BnUlong) -> BnUlong {
    debug_assert!(carry <= 1);
    let (sum, carry1) = x.overflowing_add(y);
    let (sum, carry2) = sum.overflowing_add(carry);
    *out_carry = (carry1 | carry2) as BnUlong;
    sum
}

/// CRYPTO_subc_w returns `x - y - borrow`, and sets `*out_borrow` to the borrow
/// bit. `borrow` must be zero or one.
///
/// This is the expansion of `__builtin_subcll`; see `crypto_addc_w`.
#[inline(always)]
pub fn crypto_subc_w(x: BnUlong, y: BnUlong, borrow: BnUlong, out_borrow: &mut BnUlong) -> BnUlong {
    debug_assert!(borrow <= 1);
    let (diff, borrow1) = x.overflowing_sub(y);
    let (diff, borrow2) = diff.overflowing_sub(borrow);
    *out_borrow = (borrow1 | borrow2) as BnUlong;
    diff
}

/// `OPENSSL_cleanse` for an array of words. It stores whole words because the
/// `_small` functions run it on every field multiplication, where a byte-wise
/// volatile loop would cost as much as the multiplication itself.
#[inline]
pub fn bn_cleanse_words(words: &mut [BnUlong]) {
    for w in words.iter_mut() {
        // SAFETY: `w` is a valid, aligned, exclusive reference.
        unsafe { core::ptr::write_volatile(w, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
