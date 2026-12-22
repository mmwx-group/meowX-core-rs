// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/internal.h (constant-time utilities), crypto/mem.cc
// (CRYPTO_memcmp, OPENSSL_cleanse) and the RAND_bytes entry point at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/subtle and crypto/rand here.

// Constant-time utility functions.
//
// The following methods return a bitmask of all ones (0xff...f) for true and 0
// for false. This is useful for choosing a value based on the result of a
// conditional in constant time. For example,
//
// if (a < b) {
//   c = a;
// } else {
//   c = b;
// }
//
// can be written as
//
// let lt = constant_time_lt_w(a, b);
// c = constant_time_select_w(lt, a, b);

/// crypto_word_t is the type that most constant-time functions use: an unsigned
/// value with the native word length (the same width as `BN_ULONG`).
#[cfg(target_pointer_width = "64")]
pub type CryptoWord = u64;
#[cfg(target_pointer_width = "32")]
pub type CryptoWord = u32;

pub const CONSTTIME_TRUE_W: CryptoWord = !0;
pub const CONSTTIME_FALSE_W: CryptoWord = 0;
pub const CONSTTIME_TRUE_8: u8 = 0xff;
pub const CONSTTIME_FALSE_8: u8 = 0;

// The C code hides a value from the optimizer with `__asm__("" : "+r"(a) :)`. The Rust
// equivalent is an inline-asm block whose template is only a comment: the value goes in and
// comes back out through a register the compiler must treat as rewritten. `pure` + `nomem`
// keep the C semantics (no side effects, same output for the same input), so dead code can
// still be removed and loops can still be vectorized.
//
// Architectures without stable inline asm fall back to `core::hint::black_box`, which is
// only a best-effort barrier; see PORTING-boringssl.md「常数时间」.
macro_rules! value_barrier_reg {
    ($a:ident) => {
        #[cfg(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "loongarch64",
        ))]
        // SAFETY: the template contains no instructions; the operand is returned unchanged.
        unsafe {
            core::arch::asm!("/* {0} */", inout(reg) $a, options(pure, nomem, nostack, preserves_flags));
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "loongarch64",
        )))]
        {
            $a = core::hint::black_box($a);
        }
    };
}

/// value_barrier_w returns `a`, but prevents the compiler from reasoning about
/// the returned value. This is used to mitigate compilers undoing constant-time
/// code, until we can express our requirements directly in the language.
#[inline(always)]
#[allow(unused_mut, unused_assignments)]
pub fn value_barrier_w(mut a: CryptoWord) -> CryptoWord {
    value_barrier_reg!(a);
    a
}

/// value_barrier_u32 behaves like `value_barrier_w` but takes a `u32`.
#[inline(always)]
pub fn value_barrier_u32(a: u32) -> u32 {
    // Sent through a full-width register: a 32-bit operand would name a
    // sub-register on 64-bit targets.
    value_barrier_w(a as CryptoWord) as u32
}

/// value_barrier_u64 behaves like `value_barrier_w` but takes a `u64`.
#[inline(always)]
#[allow(unused_mut, unused_assignments)]
pub fn value_barrier_u64(a: u64) -> u64 {
    #[cfg(target_pointer_width = "64")]
    {
        let mut a = a;
        value_barrier_reg!(a);
        a
    }
    // A 64-bit value does not fit one general-purpose register on 32-bit targets; send the
    // two halves through the barrier separately.
    #[cfg(target_pointer_width = "32")]
    {
        let lo = value_barrier_u32(a as u32);
        let hi = value_barrier_u32((a >> 32) as u32);
        ((hi as u64) << 32) | (lo as u64)
    }
}

/// constant_time_msb_w returns the given value with the MSB copied to all the
/// other bits.
#[inline(always)]
pub fn constant_time_msb_w(a: CryptoWord) -> CryptoWord {
    (0 as CryptoWord).wrapping_sub(a >> (CryptoWord::BITS - 1))
}

/// constant_time_lt_w returns 0xff..f if a < b and 0 otherwise.
#[inline(always)]
pub fn constant_time_lt_w(a: CryptoWord, b: CryptoWord) -> CryptoWord {
    // Consider the two cases of the problem:
    //   msb(a) == msb(b): a < b iff the MSB of a - b is set.
    //   msb(a) != msb(b): a < b iff the MSB of b is set.
    //
    // If msb(a) == msb(b) then the following evaluates as:
    //   msb(a^((a^b)|((a-b)^a))) ==
    //   msb(a^((a-b) ^ a))       ==   (because msb(a^b) == 0)
    //   msb(a^a^(a-b))           ==   (rearranging)
    //   msb(a-b)                      (because ∀x. x^x == 0)
    //
    // Else, if msb(a) != msb(b) then the following evaluates as:
    //   msb(a^((a^b)|((a-b)^a))) ==
    //   msb(a^(𝟙 | ((a-b)^a)))   ==   (because msb(a^b) == 1 and 𝟙
    //                                  represents a value s.t. msb(𝟙) = 1)
    //   msb(a^𝟙)                 ==   (because ORing with 1 results in 1)
    //   msb(b)
    constant_time_msb_w(a ^ ((a ^ b) | (a.wrapping_sub(b) ^ a)))
}

/// constant_time_lt_8 acts like `constant_time_lt_w` but returns an 8-bit mask.
#[inline(always)]
pub fn constant_time_lt_8(a: CryptoWord, b: CryptoWord) -> u8 {
    constant_time_lt_w(a, b) as u8
}

/// constant_time_ge_w returns 0xff..f if a >= b and 0 otherwise.
#[inline(always)]
pub fn constant_time_ge_w(a: CryptoWord, b: CryptoWord) -> CryptoWord {
    !constant_time_lt_w(a, b)
}

/// constant_time_ge_8 acts like `constant_time_ge_w` but returns an 8-bit mask.
#[inline(always)]
pub fn constant_time_ge_8(a: CryptoWord, b: CryptoWord) -> u8 {
    constant_time_ge_w(a, b) as u8
}

/// constant_time_is_zero_w returns 0xff..f if a == 0 and 0 otherwise.
#[inline(always)]
pub fn constant_time_is_zero_w(a: CryptoWord) -> CryptoWord {
    constant_time_msb_w(!a & a.wrapping_sub(1))
}

/// constant_time_is_zero_8 acts like `constant_time_is_zero_w` but returns an
/// 8-bit mask.
#[inline(always)]
pub fn constant_time_is_zero_8(a: CryptoWord) -> u8 {
    constant_time_is_zero_w(a) as u8
}

/// constant_time_eq_w returns 0xff..f if a == b and 0 otherwise.
#[inline(always)]
pub fn constant_time_eq_w(a: CryptoWord, b: CryptoWord) -> CryptoWord {
    constant_time_is_zero_w(a ^ b)
}

/// constant_time_eq_8 acts like `constant_time_eq_w` but returns an 8-bit mask.
#[inline(always)]
pub fn constant_time_eq_8(a: CryptoWord, b: CryptoWord) -> u8 {
    constant_time_eq_w(a, b) as u8
}

/// constant_time_eq_int acts like `constant_time_eq_w` but works on int values.
#[inline(always)]
pub fn constant_time_eq_int(a: i32, b: i32) -> CryptoWord {
    // The C code converts `int` to `crypto_word_t`, which sign-extends.
    constant_time_eq_w(a as CryptoWord, b as CryptoWord)
}

/// constant_time_eq_int_8 acts like `constant_time_eq_int` but returns an 8-bit
/// mask.
#[inline(always)]
pub fn constant_time_eq_int_8(a: i32, b: i32) -> u8 {
    constant_time_eq_8(a as CryptoWord, b as CryptoWord)
}

/// constant_time_select_w returns (mask & a) | (~mask & b). When `mask` is all
/// 1s or all 0s (as returned by the methods above), the select methods return
/// either `a` (if `mask` is nonzero) or `b` (if `mask` is zero).
#[inline(always)]
pub fn constant_time_select_w(mask: CryptoWord, a: CryptoWord, b: CryptoWord) -> CryptoWord {
    // The compiler recognizes this pattern as a select. While it usually
    // transforms it to a cmov, it sometimes further transforms it into a branch,
    // which we do not want.
    //
    // Hiding the value of the mask from the compiler evades this transformation.
    let mask = value_barrier_w(mask);
    (mask & a) | (!mask & b)
}

/// constant_time_select_8 acts like `constant_time_select` but operates on
/// 8-bit values.
#[inline(always)]
pub fn constant_time_select_8(mask: CryptoWord, a: u8, b: u8) -> u8 {
    // `mask` is a word instead of `u8` to avoid materializing 0x000..0MM.
    // `m` is cast to `u8` after the value barrier but before the bitwise
    // operations, because vectorization of bitwise operations works better on
    // `u8` than on a mix of words and `u8`.
    let m = value_barrier_w(mask) as u8;
    (m & a) | (!m & b)
}

/// constant_time_select_int acts like `constant_time_select` but operates on
/// ints.
#[inline(always)]
pub fn constant_time_select_int(mask: CryptoWord, a: i32, b: i32) -> i32 {
    constant_time_select_w(mask, a as CryptoWord, b as CryptoWord) as i32
}

/// constant_time_select_32 acts like `constant_time_select` but operates on
/// 32-bit values.
#[inline(always)]
pub fn constant_time_select_32(mask: CryptoWord, a: u32, b: u32) -> u32 {
    constant_time_select_w(mask, a as CryptoWord, b as CryptoWord) as u32
}

/// constant_time_conditional_memcpy copies `src` to `dst` if `mask` is 0xff..ff
/// and does nothing if `mask` is 0. `dst` and `src` must have the same length.
#[inline]
pub fn constant_time_conditional_memcpy(dst: &mut [u8], src: &[u8], mask: CryptoWord) {
    assert_eq!(dst.len(), src.len());
    for i in 0..dst.len() {
        dst[i] = constant_time_select_8(mask, src[i], dst[i]);
    }
}

/// constant_time_conditional_memxor xors `src` into `dst` if `mask` is 0xff..ff
/// and does nothing if `mask` is 0. `dst` and `src` must have the same length.
#[inline]
pub fn constant_time_conditional_memxor(dst: &mut [u8], src: &[u8], mask: CryptoWord) {
    assert_eq!(dst.len(), src.len());
    // The C code hand-vectorizes the bulk of this loop with a GCC vector
    // extension; the scalar tail loop below is the portable form of the same
    // computation.
    for i in 0..dst.len() {
        dst[i] ^= (value_barrier_w(mask) as u8) & src[i];
    }
}

/// constant_time_declassify_w returns `v` through a value barrier. In the C
/// code this is also where valgrind-based constant-time validation is told the
/// value is public; that tooling does not exist here.
#[inline(always)]
pub fn constant_time_declassify_w(v: CryptoWord) -> CryptoWord {
    value_barrier_w(v)
}

/// constant_time_declassify_int acts like `constant_time_declassify_w` but
/// operates on ints.
#[inline(always)]
pub fn constant_time_declassify_int(v: i32) -> i32 {
    value_barrier_u32(v as u32) as i32
}

/// CRYPTO_memcmp returns zero iff the `a` and `b` are equal. It takes an amount
/// of time dependent on the length, but independent of the contents. Unlike
/// memcmp, it cannot be used to put elements into a defined order as the return
/// value when a != b is undefined, other than to be non-zero.
///
/// `a` and `b` must have the same length (the C function takes one `len`).
#[inline(never)]
pub fn crypto_memcmp(a: &[u8], b: &[u8]) -> i32 {
    assert_eq!(a.len(), b.len());
    let mut x: u8 = 0;
    for i in 0..a.len() {
        x |= a[i] ^ b[i];
    }
    x as i32
}

/// OPENSSL_cleanse zeros out `buf` and tries to keep the compiler from
/// optimizing the store away.
#[inline(never)]
pub fn openssl_cleanse(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusive reference.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// cleanse_words is `openssl_cleanse` for arrays of integers.
///
/// In C, freeing a key structure clears it (`OPENSSL_free`). Here the key types call this
/// from `Drop`.
#[inline(never)]
pub fn cleanse_words<T: Copy + Default>(words: &mut [T]) {
    for w in words.iter_mut() {
        // SAFETY: `w` is a valid, aligned, exclusive reference.
        unsafe { core::ptr::write_volatile(w, T::default()) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// RAND_bytes writes `buf.len()` bytes of system entropy to `buf`. As in
/// BoringSSL, it never returns failure: if the system entropy source fails,
/// there is no safe way to continue and the process aborts.
pub fn rand_bytes(buf: &mut [u8]) {
    if getrandom::fill(buf).is_err() {
        std::process::abort();
    }
}
