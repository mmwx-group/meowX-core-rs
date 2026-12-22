// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/bn/add.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's math/big here.

use super::*;

/// bn_add_carry_words adds `carry` to `ap` and places the result in `rp`. `ap`
/// and `rp` are `num` words long. `carry` must be 0 or 1. It returns the carry
/// bit, which is one if the operation overflowed and zero otherwise.
pub fn bn_add_carry_words(rp: &mut [BnUlong], ap: &[BnUlong], carry: BnUlong, num: usize) -> BnUlong {
    let mut carry = carry;
    for i in 0..num {
        rp[i] = crypto_addc_w(ap[i], 0, carry, &mut carry);
    }
    carry
}

/// BN_add sets `r` = `a` + `b`. It returns true on success and false if the
/// result is too large.
pub fn bn_add(r: &mut BigNum, a: &BigNum, b: &BigNum) -> bool {
    let (mut a, mut b) = (a, b);
    let a_neg = a.neg;

    //  a +  b	a+b
    //  a + -b	a-b
    // -a +  b	b-a
    // -a + -b	-(a+b)
    if a_neg ^ b.neg {
        // only one is negative
        if a_neg {
            std::mem::swap(&mut a, &mut b);
        }

        // we are now a - b
        if bn_ucmp(a, b) < 0 {
            if !bn_usub(r, b, a) {
                return false;
            }
            r.neg = true;
        } else {
            if !bn_usub(r, a, b) {
                return false;
            }
            r.neg = false;
        }
        return true;
    }

    let ret = bn_uadd(r, a, b);
    r.neg = a_neg;
    ret
}

/// bn_uadd_consttime behaves like `BN_uadd`, but it pessimally sets
/// `r.width` = max(`a.width`, `b.width`) + 1.
pub fn bn_uadd_consttime(r: &mut BigNum, a: &BigNum, b: &BigNum) -> bool {
    let (mut a, mut b) = (a, b);
    // Widths are public, so we normalize to make `a` the larger one.
    if a.width < b.width {
        std::mem::swap(&mut a, &mut b);
    }

    let max = a.width;
    let min = b.width;
    if !bn_wexpand(r, max + 1) {
        return false;
    }
    r.width = max + 1;

    let mut carry = bn_add_words(&mut r.d, &a.d, &b.d, min);
    carry = bn_add_carry_words(&mut r.d[min..], &a.d[min..], carry, max - min);
    r.d[max] = carry;
    true
}

/// BN_uadd sets `r` = `a` + `b`, considering only the absolute values of `a` and
/// `b`. As in C, it does not touch `r.neg`.
pub fn bn_uadd(r: &mut BigNum, a: &BigNum, b: &BigNum) -> bool {
    if !bn_uadd_consttime(r, a, b) {
        return false;
    }
    bn_set_minimal_width(r);
    true
}

/// BN_sub sets `r` = `a` - `b`. It returns true on success and false if the
/// result is too large.
pub fn bn_sub(r: &mut BigNum, a: &BigNum, b: &BigNum) -> bool {
    let (mut a, mut b) = (a, b);
    let mut add = false;
    let mut neg = false;

    //  a -  b	a-b
    //  a - -b	a+b
    // -a -  b	-(a+b)
    // -a - -b	b-a
    if a.neg {
        if b.neg {
            std::mem::swap(&mut a, &mut b);
        } else {
            add = true;
            neg = true;
        }
    } else if b.neg {
        add = true;
        neg = false;
    }

    if add {
        if !bn_uadd(r, a, b) {
            return false;
        }

        r.neg = neg;
        return true;
    }

    if bn_ucmp(a, b) < 0 {
        if !bn_usub(r, b, a) {
            return false;
        }
        r.neg = true;
    } else {
        if !bn_usub(r, a, b) {
            return false;
        }
        r.neg = false;
    }

    true
}

/// bn_usub_consttime behaves like `BN_usub`, but it pessimally sets
/// `r.width` = `a.width`.
pub fn bn_usub_consttime(r: &mut BigNum, a: &BigNum, b: &BigNum) -> bool {
    // `b` may have more words than `a` given non-minimal inputs, but all words
    // beyond `a.width` must then be zero.
    let mut b_width = b.width;
    if b_width > a.width {
        if !bn_fits_in_words(b, a.width) {
            return false;
        }
        b_width = a.width;
    }

    if !bn_wexpand(r, a.width) {
        return false;
    }

    let mut borrow = bn_sub_words(&mut r.d, &a.d, &b.d, b_width);
    for i in b_width..a.width {
        r.d[i] = crypto_subc_w(a.d[i], 0, borrow, &mut borrow);
    }

    if borrow != 0 {
        return false;
    }

    r.width = a.width;
    r.neg = false;
    true
}

/// BN_usub sets `r` = `a` - `b`, considering only the absolute values of `a` and
/// `b`. It returns false if |b| > |a|.
pub fn bn_usub(r: &mut BigNum, a: &BigNum, b: &BigNum) -> bool {
    if !bn_usub_consttime(r, a, b) {
        return false;
    }
    bn_set_minimal_width(r);
    true
}
