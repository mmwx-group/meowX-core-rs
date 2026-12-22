// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/mul.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

use super::*;

fn bn_mul_normal(r: &mut [BnUlong], a: &[BnUlong], b: &[BnUlong]) {
    let (mut a, mut b) = (a, b);
    if a.len() < b.len() {
        std::mem::swap(&mut a, &mut b);
    }
    let na = a.len();
    let mut nb = b.len();
    if nb == 0 {
        r[..na].fill(0);
        return;
    }
    // C advances `r`, `rr` = `r` + `na` and `b` together; `o` is how far.
    let mut o = 0;
    r[na] = bn_mul_words(r, a, na, b[0]);

    loop {
        nb -= 1;
        if nb == 0 {
            return;
        }
        r[na + o + 1] = bn_mul_add_words(&mut r[o + 1..], a, na, b[o + 1]);
        nb -= 1;
        if nb == 0 {
            return;
        }
        r[na + o + 2] = bn_mul_add_words(&mut r[o + 2..], a, na, b[o + 2]);
        nb -= 1;
        if nb == 0 {
            return;
        }
        r[na + o + 3] = bn_mul_add_words(&mut r[o + 3..], a, na, b[o + 3]);
        nb -= 1;
        if nb == 0 {
            return;
        }
        r[na + o + 4] = bn_mul_add_words(&mut r[o + 4..], a, na, b[o + 4]);
        o += 4;
    }
}

// as_array and as_array_mut view the first `N` words of a slice as an array.
fn as_array<const N: usize>(a: &[BnUlong]) -> &[BnUlong; N] {
    a[..N].try_into().unwrap()
}

fn as_array_mut<const N: usize>(a: &mut [BnUlong]) -> &mut [BnUlong; N] {
    (&mut a[..N]).try_into().unwrap()
}

fn bn_mul_impl(r: &mut BigNum, a: &BigNum, b: &BigNum) -> bool {
    let al = a.width;
    let bl = b.width;
    if al == 0 || bl == 0 {
        bn_zero(r);
        return true;
    }

    // C computes into a temporary if `r` is `a` or `b`, which cannot happen here.
    r.neg = a.neg ^ b.neg;

    if al == bl {
        if al == 8 {
            if !bn_wexpand(r, 16) {
                return false;
            }
            r.width = 16;
            bn_mul_comba8(as_array_mut(&mut r.d), as_array(&a.d), as_array(&b.d));
            return true;
        }
    }

    let top = al + bl;
    if !bn_wexpand(r, top) {
        return false;
    }
    r.width = top;
    bn_mul_normal(&mut r.d, &a.d[..al], &b.d[..bl]);
    true
}

/// BN_mul sets `r` = `a` * `b`.
pub fn bn_mul(r: &mut BigNum, a: &BigNum, b: &BigNum) -> bool {
    if !bn_mul_impl(r, a, b) {
        return false;
    }

    // This additionally fixes any negative zeros created by `bn_mul_impl`.
    bn_set_minimal_width(r);
    true
}

/// bn_mul_consttime behaves like `BN_mul`, but it rejects negative inputs and
/// pessimally sets `r.width` to `a.width` + `b.width`, to avoid leaking
/// information about `a` and `b`.
pub fn bn_mul_consttime(r: &mut BigNum, a: &BigNum, b: &BigNum) -> bool {
    // Prevent negative zeros.
    if a.neg || b.neg {
        return false;
    }

    bn_mul_impl(r, a, b)
}

/// bn_mul_small sets `r` to `a`*`b`. `r.len()` must be `a.len()` + `b.len()`.
pub fn bn_mul_small(r: &mut [BnUlong], a: &[BnUlong], b: &[BnUlong]) {
    assert!(r.len() == a.len() + b.len());
    // TODO(davidben): Should this call `bn_mul_comba4` too? `BN_mul` does not
    // hit that code.
    if a.len() == 8 && b.len() == 8 {
        bn_mul_comba8(as_array_mut(r), as_array(a), as_array(b));
    } else {
        bn_mul_normal(r, a, b);
    }
}

fn bn_sqr_normal(r: &mut [BnUlong], a: &[BnUlong], n: usize) {
    if n == 0 {
        return;
    }

    let max = n * 2;
    // `ap` and `rp` are C's pointers, as offsets into `a` and `r`.
    let mut ap = 0;
    let mut rp = 0;
    r[max - 1] = 0;
    r[rp] = 0;
    rp += 1;

    // Compute the contribution of a[i] * a[j] for all i < j.
    if n > 1 {
        ap += 1;
        r[rp + n - 1] = bn_mul_words(&mut r[rp..], &a[ap..], n - 1, a[ap - 1]);
        rp += 2;
    }
    if n > 2 {
        for i in (1..=n - 2).rev() {
            ap += 1;
            r[rp + i] = bn_mul_add_words(&mut r[rp..], &a[ap..], i, a[ap - 1]);
            rp += 2;
        }
    }

    // The final result fits in `max` words, so none of the following operations
    // will overflow.

    // Double `r`, giving the contribution of a[i] * a[j] for all i != j.
    bn_double_words_in_place(r, max);

    // Add in the contribution of a[i] * a[i] for all i.
    bn_sqr_add_words(r, a, n);
}

/// bn_sqr_consttime behaves like `BN_sqr`, but it pessimally sets `r.width`
/// to 2*`a.width`, to avoid leaking information about `a`.
pub fn bn_sqr_consttime(r: &mut BigNum, a: &BigNum) -> bool {
    let al = a.width;
    if al == 0 {
        r.width = 0;
        r.neg = false;
        return true;
    }

    let max = 2 * al; // Non-zero (from above)
    if !bn_wexpand(r, max) {
        return false;
    }

    if al == 4 {
        bn_sqr_comba4(as_array_mut(&mut r.d), as_array(&a.d));
    } else if al == 8 {
        bn_sqr_comba8(as_array_mut(&mut r.d), as_array(&a.d));
    } else {
        bn_sqr_normal(&mut r.d, &a.d, al);
    }

    r.neg = false;
    r.width = max;
    true
}

/// bn_sqr_small sets `r` to `a`^2. `r.len()` must be `a.len()`*2.
pub fn bn_sqr_small(r: &mut [BnUlong], a: &[BnUlong]) {
    let num_a = a.len();
    assert!(r.len() == 2 * num_a);
    if num_a == 4 {
        bn_sqr_comba4(as_array_mut(r), as_array(a));
    } else if num_a == 8 {
        bn_sqr_comba8(as_array_mut(r), as_array(a));
    } else {
        bn_sqr_normal(r, a, num_a);
    }
}
