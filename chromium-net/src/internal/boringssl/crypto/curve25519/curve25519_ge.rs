// Copyright 2020 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/curve25519/curve25519.cc (fixed-base scalar multiplication) and
// crypto/curve25519/internal.h (ge types) at ac39ea6853833c1f18fd23614091d11855e71752
// (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/ecdh here.

// Only the group operations on the path of X25519_public_from_private are here. As in
// curve25519_fe.rs, results are returned instead of written through an output pointer.

use super::curve25519_fe::*;
use super::curve25519_tables::K25519_PRECOMP;
use super::fiat::FeLimb;
use crate::internal::boringssl::crypto::internal::{
    constant_time_conditional_memxor, constant_time_eq_w, constant_time_is_zero_w, constant_time_msb_w,
    CryptoWord,
};

// ge means group element.
//
// Here the group is the set of pairs (x,y) of field elements (see fe.h)
// satisfying -x^2 + y^2 = 1 + d x^2y^2
// where d = -121665/121666.
//
// Representations:
//   ge_p2 (projective): (X:Y:Z) satisfying x=X/Z, y=Y/Z
//   ge_p3 (extended): (X:Y:Z:T) satisfying x=X/Z, y=Y/Z, XY=ZT
//   ge_p1p1 (completed): ((X:Z),(Y:T)) satisfying x=X/Z, y=Y/T
//   ge_precomp (Duif): (y+x,y-x,2dxy)

pub(super) struct GeP2 {
    pub(super) x: Fe,
    pub(super) y: Fe,
    pub(super) z: Fe,
}

pub(super) struct GeP3 {
    pub(super) x: Fe,
    pub(super) y: Fe,
    pub(super) z: Fe,
    pub(super) t: Fe,
}

pub(super) struct GeP1p1 {
    pub(super) x: FeLoose,
    pub(super) y: FeLoose,
    pub(super) z: FeLoose,
    pub(super) t: FeLoose,
}

pub(super) struct GePrecomp {
    pub(super) yplusx: FeLoose,
    pub(super) yminusx: FeLoose,
    pub(super) xy2d: FeLoose,
}

fn ge_p3_0() -> GeP3 {
    GeP3 { x: fe_0(), y: fe_1(), z: fe_1(), t: fe_0() }
}

// r = p
fn ge_p3_to_p2(p: &GeP3) -> GeP2 {
    GeP2 { x: p.x, y: p.y, z: p.z }
}

// r = p
fn x25519_ge_p1p1_to_p2(p: &GeP1p1) -> GeP2 {
    GeP2 { x: fe_mul_tll(&p.x, &p.t), y: fe_mul_tll(&p.y, &p.z), z: fe_mul_tll(&p.z, &p.t) }
}

// r = p
fn x25519_ge_p1p1_to_p3(p: &GeP1p1) -> GeP3 {
    GeP3 {
        x: fe_mul_tll(&p.x, &p.t),
        y: fe_mul_tll(&p.y, &p.z),
        z: fe_mul_tll(&p.z, &p.t),
        t: fe_mul_tll(&p.x, &p.y),
    }
}

// r = 2 * p
fn ge_p2_dbl(p: &GeP2) -> GeP1p1 {
    let tr_x = fe_sq_tt(&p.x);
    let mut tr_z = fe_sq_tt(&p.y);
    let tr_t = fe_sq2_tt(&p.z);
    let mut r_y = fe_add(&p.x, &p.y);
    let t0 = fe_sq_tl(&r_y);

    r_y = fe_add(&tr_z, &tr_x);
    let r_z = fe_sub(&tr_z, &tr_x);
    tr_z = fe_carry(&r_y);
    let r_x = fe_sub(&t0, &tr_z);
    tr_z = fe_carry(&r_z);
    let r_t = fe_sub(&tr_t, &tr_z);
    GeP1p1 { x: r_x, y: r_y, z: r_z, t: r_t }
}

// r = 2 * p
fn ge_p3_dbl(p: &GeP3) -> GeP1p1 {
    let q = ge_p3_to_p2(p);
    ge_p2_dbl(&q)
}

// r = p + q
fn ge_madd(p: &GeP3, q: &GePrecomp) -> GeP1p1 {
    let mut r_x = fe_add(&p.y, &p.x);
    let mut r_y = fe_sub(&p.y, &p.x);
    let mut tr_z = fe_mul_tll(&r_x, &q.yplusx);
    let tr_y = fe_mul_tll(&r_y, &q.yminusx);
    let tr_t = fe_mul_tlt(&q.xy2d, &p.t);
    let mut r_t = fe_add(&p.z, &p.z);
    r_x = fe_sub(&tr_z, &tr_y);
    r_y = fe_add(&tr_z, &tr_y);
    tr_z = fe_carry(&r_t);
    let r_z = fe_add(&tr_z, &tr_t);
    r_t = fe_sub(&tr_z, &tr_t);
    GeP1p1 { x: r_x, y: r_y, z: r_z, t: r_t }
}

fn cmov(t: &mut GePrecomp, u: &GePrecomp, b: u8) {
    fe_cmov(&mut t.yplusx, &u.yplusx, b as FeLimb);
    fe_cmov(&mut t.yminusx, &u.yminusx, b as FeLimb);
    fe_cmov(&mut t.xy2d, &u.xy2d, b as FeLimb);
}

// `pos` is public, `b` is secret and between -8 and 8.
fn table_select(pos: usize, b: i8) -> GePrecomp {
    // C converts `signed char` to `crypto_word_t` and to `int`; both sign-extend.
    let bnegative: u8 = constant_time_msb_w(b as CryptoWord) as u8;
    let babs: u8 = (b as i32).wrapping_sub(((bnegative as i32) & (b as i32)) << 1) as u8;

    let mut t_bytes: [[u8; 32]; 3] = [[0; 32]; 3];
    t_bytes[0][0] = (constant_time_is_zero_w(b as CryptoWord) & 1) as u8;
    t_bytes[1][0] = (constant_time_is_zero_w(b as CryptoWord) & 1) as u8;
    // The C code passes t_bytes through an empty asm statement here, purely to help Clang
    // vectorize the loop.
    for i in 0..8 {
        constant_time_conditional_memxor(
            t_bytes.as_flattened_mut(),
            K25519_PRECOMP[pos][i].as_flattened(),
            constant_time_eq_w(babs as CryptoWord, (1 + i) as CryptoWord),
        );
    }

    let yplusx = fe_frombytes_strict(&t_bytes[0]);
    let yminusx = fe_frombytes_strict(&t_bytes[1]);
    let xy2d = fe_frombytes_strict(&t_bytes[2]);

    let mut t = GePrecomp {
        yplusx: fe_copy_lt(&yplusx),
        yminusx: fe_copy_lt(&yminusx),
        xy2d: fe_copy_lt(&xy2d),
    };

    let minust = GePrecomp {
        yplusx: fe_copy_lt(&yminusx),
        yminusx: fe_copy_lt(&yplusx),
        xy2d: fe_neg(&xy2d),
    };
    cmov(&mut t, &minust, bnegative >> 7);
    t
}

// h = a * B
// where a = a[0]+256*a[1]+...+256^31 a[31]
// B is the Ed25519 base point (x,4/5) with x positive.
//
// Preconditions:
//   a[31] <= 127
pub(super) fn x25519_ge_scalarmult_base(a: &[u8; 32]) -> GeP3 {
    // The C code dispatches to x25519_ge_scalarmult_base_adx here when the CPU supports it. There
    // is no assembly in this port.
    let mut e: [i8; 64] = [0; 64];
    let mut carry: i8;
    let mut r: GeP1p1;
    let mut s: GeP2;
    let mut t: GePrecomp;

    for i in 0..32 {
        e[2 * i + 0] = ((a[i] >> 0) & 15) as i8;
        e[2 * i + 1] = ((a[i] >> 4) & 15) as i8;
    }
    // each e[i] is between 0 and 15
    // e[63] is between 0 and 7

    carry = 0;
    for i in 0..63 {
        e[i] += carry;
        carry = e[i] + 8;
        carry >>= 4;
        e[i] -= carry << 4;
    }
    e[63] += carry;
    // each e[i] is between -8 and 8

    let mut h = ge_p3_0();
    for i in (1..64).step_by(2) {
        t = table_select(i / 2, e[i]);
        r = ge_madd(&h, &t);
        h = x25519_ge_p1p1_to_p3(&r);
    }

    r = ge_p3_dbl(&h);
    s = x25519_ge_p1p1_to_p2(&r);
    r = ge_p2_dbl(&s);
    s = x25519_ge_p1p1_to_p2(&r);
    r = ge_p2_dbl(&s);
    s = x25519_ge_p1p1_to_p2(&r);
    r = ge_p2_dbl(&s);
    h = x25519_ge_p1p1_to_p3(&r);

    for i in (0..64).step_by(2) {
        t = table_select(i / 2, e[i]);
        r = ge_madd(&h, &t);
        h = x25519_ge_p1p1_to_p3(&r);
    }
    h
}
