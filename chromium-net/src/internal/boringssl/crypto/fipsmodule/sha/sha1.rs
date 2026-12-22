// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/sha/sha1.cc.inc, crypto/sha/sha1.cc and the SHA-1
// part of include/openssl/sha.h at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/sha1 here.

use super::internal::{cleanse_context, crypto_load_u32_be, crypto_store_u32_be, PlainContext};
use super::md32_common::{crypto_md32_final, crypto_md32_update, HashTraits, Md32State};

/// SHA_CBLOCK is the block size of SHA-1.
pub const SHA_CBLOCK: usize = 64;

/// SHA_DIGEST_LENGTH is the length of a SHA-1 digest.
pub const SHA_DIGEST_LENGTH: usize = 20;

/// ShaCtx is `SHA_CTX`. As in C, it must be set up with `sha1_init` before use;
/// `ShaCtx::default()` is only the zeroed storage.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct ShaCtx {
    pub h: [u32; 5],
    pub nl: u32,
    pub nh: u32,
    pub data: [u8; SHA_CBLOCK],
    pub num: u32,
}

// SAFETY: plain integers; the assertion below rules out padding.
unsafe impl PlainContext for ShaCtx {}
const _: () = assert!(core::mem::size_of::<ShaCtx>() == 5 * 4 + 4 + 4 + SHA_CBLOCK + 4);

impl Default for ShaCtx {
    fn default() -> Self {
        ShaCtx { h: [0; 5], nl: 0, nh: 0, data: [0; SHA_CBLOCK], num: 0 }
    }
}

impl ShaCtx {
    /// cleanse is `OPENSSL_cleanse(&ctx, sizeof(ctx))`.
    pub fn cleanse(&mut self) {
        cleanse_context(self);
    }
}

/// sha1_init initialises `sha`.
pub fn sha1_init(sha: &mut ShaCtx) {
    *sha = ShaCtx::default();
    sha.h[0] = 0x6745_2301;
    sha.h[1] = 0xefcd_ab89;
    sha.h[2] = 0x98ba_dcfe;
    sha.h[3] = 0x1032_5476;
    sha.h[4] = 0xc3d2_e1f0;
}

/// sha1_transform is a low-level function that performs a single, SHA-1 block
/// transformation using the state from `c` and `SHA_CBLOCK` bytes from `data`.
pub fn sha1_transform(c: &mut ShaCtx, data: &[u8; SHA_CBLOCK]) {
    sha1_block_data_order(&mut c.h, data, 1);
}

impl HashTraits<5, SHA_CBLOCK> for ShaCtx {
    #[inline(always)]
    fn state(&mut self) -> Md32State<'_, 5, SHA_CBLOCK> {
        Md32State {
            h: &mut self.h,
            nl: &mut self.nl,
            nh: &mut self.nh,
            data: &mut self.data,
            num: &mut self.num,
        }
    }

    #[inline(always)]
    fn hash_blocks(state: &mut [u32; 5], data: &[u8], num_blocks: usize) {
        sha1_block_data_order(state, data, num_blocks);
    }
}

/// sha1_update adds `data` to `c`.
pub fn sha1_update(c: &mut ShaCtx, data: &[u8]) {
    crypto_md32_update(c, data);
}

fn sha1_output_state(out: &mut [u8; SHA_DIGEST_LENGTH], ctx: &ShaCtx) {
    crypto_store_u32_be(&mut out[..], ctx.h[0]);
    crypto_store_u32_be(&mut out[4..], ctx.h[1]);
    crypto_store_u32_be(&mut out[8..], ctx.h[2]);
    crypto_store_u32_be(&mut out[12..], ctx.h[3]);
    crypto_store_u32_be(&mut out[16..], ctx.h[4]);
}

/// sha1_final adds the final padding to `c` and writes the resulting digest to
/// `out`.
pub fn sha1_final(out: &mut [u8; SHA_DIGEST_LENGTH], c: &mut ShaCtx) {
    crypto_md32_final(c);
    sha1_output_state(out, c);
}

/// sha1 returns the digest of `data`.
pub fn sha1(data: &[u8]) -> [u8; SHA_DIGEST_LENGTH] {
    let mut out = [0u8; SHA_DIGEST_LENGTH];
    let mut ctx = ShaCtx::default();
    sha1_init(&mut ctx);
    sha1_update(&mut ctx, data);
    sha1_final(&mut out, &mut ctx);
    ctx.cleanse();
    out
}

/// CRYPTO_addc_u32 returns `x + y + carry` and sets `out_carry` to the carry
/// bit.
#[inline(always)]
fn crypto_addc_u32(x: u32, y: u32, carry: u32, out_carry: &mut u32) -> u32 {
    debug_assert!(carry <= 1);
    let mut ret = carry as u64;
    ret += x as u64 + y as u64;
    *out_carry = (ret >> 32) as u32;
    ret as u32
}

/// crypto_fips_186_2_prf fills `out` with bytes derived from `xkey` using the PRF
/// defined in FIPS 186-2, Appendix 3.1, with change notice 1 applied. The b
/// parameter is 160 and seed, XKEY, is also 160 bits. The optional XSEED user
/// input is all zeros.
///
/// The PRF generates a sequence of 320-bit numbers. Each number is encoded as a
/// 40-byte string in big-endian and then concatenated to form `out`. If
/// `out.len()` is not a multiple of 40, the result is truncated. This matches the
/// construction used in Section 7 of RFC 4186 and Section 7 of RFC 4187.
///
/// This PRF is based on SHA-1, a weak hash function, and should not be used
/// in new protocols. It is provided for compatibility with some legacy EAP
/// methods.
pub fn crypto_fips_186_2_prf(mut out: &mut [u8], xkey: &[u8; SHA_DIGEST_LENGTH]) {
    // XKEY and XVAL are 160-bit values, but are internally right-padded up to
    // block size. See FIPS 186-2, Appendix 3.3. This buffer maintains both the
    // current value of XKEY and the padding.
    let mut block = [0u8; SHA_CBLOCK];
    block[..SHA_DIGEST_LENGTH].copy_from_slice(xkey);

    while !out.is_empty() {
        // We always use a zero XSEED, so we can merge the inner and outer loops.
        // XVAL is also always equal to XKEY.
        let mut ctx = ShaCtx::default();
        sha1_init(&mut ctx);
        sha1_transform(&mut ctx, &block);

        // XKEY = (1 + XKEY + w_i) mod 2^b
        let mut carry: u32 = 1;
        for i in (0..=4).rev() {
            let mut tmp = crypto_load_u32_be(&block[i * 4..]);
            tmp = crypto_addc_u32(tmp, ctx.h[i], carry, &mut carry);
            crypto_store_u32_be(&mut block[i * 4..], tmp);
        }

        // Output w_i.
        let mut buf = [0u8; SHA_DIGEST_LENGTH];
        sha1_output_state(&mut buf, &ctx);
        if out.len() < SHA_DIGEST_LENGTH {
            let out_len = out.len();
            out.copy_from_slice(&buf[..out_len]);
            break;
        }
        let (head, tail) = out.split_at_mut(SHA_DIGEST_LENGTH);
        head.copy_from_slice(&buf);
        out = tail;
    }
}

macro_rules! xupdate {
    ($a:ident, $ix:expr, $ia:expr, $ib:expr, $ic:expr, $id:expr) => {
        $a = $ia ^ $ib ^ $ic ^ $id;
        $a = $a.rotate_left(1);
        $ix = $a;
    };
}

const K_00_19: u32 = 0x5a82_7999;
const K_20_39: u32 = 0x6ed9_eba1;
const K_40_59: u32 = 0x8f1b_bcdc;
const K_60_79: u32 = 0xca62_c1d6;

// As  pointed out by Wei Dai <weidai@eskimo.com>, F() below can be simplified
// to the code in F_00_19.  Wei attributes these optimisations to Peter
// Gutmann's SHS code, and he attributes it to Rich Schroeppel. #define
// F(x,y,z) (((x) & (y))  |  ((~(x)) & (z))) I've just become aware of another
// tweak to be made, again from Wei Dai, in F_40_59, (x&a)|(y&a) -> (x|y)&a
#[inline(always)]
fn f_00_19(b: u32, c: u32, d: u32) -> u32 {
    ((c ^ d) & b) ^ d
}
#[inline(always)]
fn f_20_39(b: u32, c: u32, d: u32) -> u32 {
    b ^ c ^ d
}
#[inline(always)]
fn f_40_59(b: u32, c: u32, d: u32) -> u32 {
    (b & c) | ((b | c) & d)
}
#[inline(always)]
fn f_60_79(b: u32, c: u32, d: u32) -> u32 {
    f_20_39(b, c, d)
}

macro_rules! body_00_15 {
    ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $xi:expr) => {
        $f = $xi
            .wrapping_add($e)
            .wrapping_add(K_00_19)
            .wrapping_add($a.rotate_left(5))
            .wrapping_add(f_00_19($b, $c, $d));
        $b = $b.rotate_left(30);
    };
}

macro_rules! body_16_19 {
    ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident,
     $xi:expr, $xa:expr, $xb:expr, $xc:expr, $xd:expr) => {
        xupdate!($f, $xi, $xa, $xb, $xc, $xd);
        $f = $f
            .wrapping_add($e)
            .wrapping_add(K_00_19)
            .wrapping_add($a.rotate_left(5))
            .wrapping_add(f_00_19($b, $c, $d));
        $b = $b.rotate_left(30);
    };
}

macro_rules! body_20_31 {
    ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident,
     $xi:expr, $xa:expr, $xb:expr, $xc:expr, $xd:expr) => {
        xupdate!($f, $xi, $xa, $xb, $xc, $xd);
        $f = $f
            .wrapping_add($e)
            .wrapping_add(K_20_39)
            .wrapping_add($a.rotate_left(5))
            .wrapping_add(f_20_39($b, $c, $d));
        $b = $b.rotate_left(30);
    };
}

macro_rules! body_32_39 {
    ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident,
     $xa:expr, $xb:expr, $xc:expr, $xd:expr) => {
        xupdate!($f, $xa, $xa, $xb, $xc, $xd);
        $f = $f
            .wrapping_add($e)
            .wrapping_add(K_20_39)
            .wrapping_add($a.rotate_left(5))
            .wrapping_add(f_20_39($b, $c, $d));
        $b = $b.rotate_left(30);
    };
}

macro_rules! body_40_59 {
    ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident,
     $xa:expr, $xb:expr, $xc:expr, $xd:expr) => {
        xupdate!($f, $xa, $xa, $xb, $xc, $xd);
        $f = $f
            .wrapping_add($e)
            .wrapping_add(K_40_59)
            .wrapping_add($a.rotate_left(5))
            .wrapping_add(f_40_59($b, $c, $d));
        $b = $b.rotate_left(30);
    };
}

macro_rules! body_60_79 {
    ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident,
     $xa:expr, $xb:expr, $xc:expr, $xd:expr) => {
        xupdate!($f, $xa, $xa, $xb, $xc, $xd);
        $f = $xa
            .wrapping_add($e)
            .wrapping_add(K_60_79)
            .wrapping_add($a.rotate_left(5))
            .wrapping_add(f_60_79($b, $c, $d));
        $b = $b.rotate_left(30);
    };
}

// The C code spells X[] as sixteen separate variables to help old compilers
// keep it in registers. An array with constant indices is equivalent.
fn sha1_block_data_order_nohw(state: &mut [u32; 5], mut data: &[u8], mut num: usize) {
    let mut a: u32;
    let mut b: u32;
    let mut c: u32;
    let mut d: u32;
    let mut e: u32;
    let mut t: u32;
    let mut x = [0u32; 16];

    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];

    loop {
        x[0] = crypto_load_u32_be(data);
        data = &data[4..];
        x[1] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(0, a, b, c, d, e, t, x[0]);
        x[2] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(1, t, a, b, c, d, e, x[1]);
        x[3] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(2, e, t, a, b, c, d, x[2]);
        x[4] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(3, d, e, t, a, b, c, x[3]);
        x[5] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(4, c, d, e, t, a, b, x[4]);
        x[6] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(5, b, c, d, e, t, a, x[5]);
        x[7] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(6, a, b, c, d, e, t, x[6]);
        x[8] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(7, t, a, b, c, d, e, x[7]);
        x[9] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(8, e, t, a, b, c, d, x[8]);
        x[10] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(9, d, e, t, a, b, c, x[9]);
        x[11] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(10, c, d, e, t, a, b, x[10]);
        x[12] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(11, b, c, d, e, t, a, x[11]);
        x[13] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(12, a, b, c, d, e, t, x[12]);
        x[14] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(13, t, a, b, c, d, e, x[13]);
        x[15] = crypto_load_u32_be(data);
        data = &data[4..];
        body_00_15!(14, e, t, a, b, c, d, x[14]);
        body_00_15!(15, d, e, t, a, b, c, x[15]);

        body_16_19!(16, c, d, e, t, a, b, x[0], x[0], x[2], x[8], x[13]);
        body_16_19!(17, b, c, d, e, t, a, x[1], x[1], x[3], x[9], x[14]);
        body_16_19!(18, a, b, c, d, e, t, x[2], x[2], x[4], x[10], x[15]);
        body_16_19!(19, t, a, b, c, d, e, x[3], x[3], x[5], x[11], x[0]);

        body_20_31!(20, e, t, a, b, c, d, x[4], x[4], x[6], x[12], x[1]);
        body_20_31!(21, d, e, t, a, b, c, x[5], x[5], x[7], x[13], x[2]);
        body_20_31!(22, c, d, e, t, a, b, x[6], x[6], x[8], x[14], x[3]);
        body_20_31!(23, b, c, d, e, t, a, x[7], x[7], x[9], x[15], x[4]);
        body_20_31!(24, a, b, c, d, e, t, x[8], x[8], x[10], x[0], x[5]);
        body_20_31!(25, t, a, b, c, d, e, x[9], x[9], x[11], x[1], x[6]);
        body_20_31!(26, e, t, a, b, c, d, x[10], x[10], x[12], x[2], x[7]);
        body_20_31!(27, d, e, t, a, b, c, x[11], x[11], x[13], x[3], x[8]);
        body_20_31!(28, c, d, e, t, a, b, x[12], x[12], x[14], x[4], x[9]);
        body_20_31!(29, b, c, d, e, t, a, x[13], x[13], x[15], x[5], x[10]);
        body_20_31!(30, a, b, c, d, e, t, x[14], x[14], x[0], x[6], x[11]);
        body_20_31!(31, t, a, b, c, d, e, x[15], x[15], x[1], x[7], x[12]);

        body_32_39!(32, e, t, a, b, c, d, x[0], x[2], x[8], x[13]);
        body_32_39!(33, d, e, t, a, b, c, x[1], x[3], x[9], x[14]);
        body_32_39!(34, c, d, e, t, a, b, x[2], x[4], x[10], x[15]);
        body_32_39!(35, b, c, d, e, t, a, x[3], x[5], x[11], x[0]);
        body_32_39!(36, a, b, c, d, e, t, x[4], x[6], x[12], x[1]);
        body_32_39!(37, t, a, b, c, d, e, x[5], x[7], x[13], x[2]);
        body_32_39!(38, e, t, a, b, c, d, x[6], x[8], x[14], x[3]);
        body_32_39!(39, d, e, t, a, b, c, x[7], x[9], x[15], x[4]);

        body_40_59!(40, c, d, e, t, a, b, x[8], x[10], x[0], x[5]);
        body_40_59!(41, b, c, d, e, t, a, x[9], x[11], x[1], x[6]);
        body_40_59!(42, a, b, c, d, e, t, x[10], x[12], x[2], x[7]);
        body_40_59!(43, t, a, b, c, d, e, x[11], x[13], x[3], x[8]);
        body_40_59!(44, e, t, a, b, c, d, x[12], x[14], x[4], x[9]);
        body_40_59!(45, d, e, t, a, b, c, x[13], x[15], x[5], x[10]);
        body_40_59!(46, c, d, e, t, a, b, x[14], x[0], x[6], x[11]);
        body_40_59!(47, b, c, d, e, t, a, x[15], x[1], x[7], x[12]);
        body_40_59!(48, a, b, c, d, e, t, x[0], x[2], x[8], x[13]);
        body_40_59!(49, t, a, b, c, d, e, x[1], x[3], x[9], x[14]);
        body_40_59!(50, e, t, a, b, c, d, x[2], x[4], x[10], x[15]);
        body_40_59!(51, d, e, t, a, b, c, x[3], x[5], x[11], x[0]);
        body_40_59!(52, c, d, e, t, a, b, x[4], x[6], x[12], x[1]);
        body_40_59!(53, b, c, d, e, t, a, x[5], x[7], x[13], x[2]);
        body_40_59!(54, a, b, c, d, e, t, x[6], x[8], x[14], x[3]);
        body_40_59!(55, t, a, b, c, d, e, x[7], x[9], x[15], x[4]);
        body_40_59!(56, e, t, a, b, c, d, x[8], x[10], x[0], x[5]);
        body_40_59!(57, d, e, t, a, b, c, x[9], x[11], x[1], x[6]);
        body_40_59!(58, c, d, e, t, a, b, x[10], x[12], x[2], x[7]);
        body_40_59!(59, b, c, d, e, t, a, x[11], x[13], x[3], x[8]);

        body_60_79!(60, a, b, c, d, e, t, x[12], x[14], x[4], x[9]);
        body_60_79!(61, t, a, b, c, d, e, x[13], x[15], x[5], x[10]);
        body_60_79!(62, e, t, a, b, c, d, x[14], x[0], x[6], x[11]);
        body_60_79!(63, d, e, t, a, b, c, x[15], x[1], x[7], x[12]);
        body_60_79!(64, c, d, e, t, a, b, x[0], x[2], x[8], x[13]);
        body_60_79!(65, b, c, d, e, t, a, x[1], x[3], x[9], x[14]);
        body_60_79!(66, a, b, c, d, e, t, x[2], x[4], x[10], x[15]);
        body_60_79!(67, t, a, b, c, d, e, x[3], x[5], x[11], x[0]);
        body_60_79!(68, e, t, a, b, c, d, x[4], x[6], x[12], x[1]);
        body_60_79!(69, d, e, t, a, b, c, x[5], x[7], x[13], x[2]);
        body_60_79!(70, c, d, e, t, a, b, x[6], x[8], x[14], x[3]);
        body_60_79!(71, b, c, d, e, t, a, x[7], x[9], x[15], x[4]);
        body_60_79!(72, a, b, c, d, e, t, x[8], x[10], x[0], x[5]);
        body_60_79!(73, t, a, b, c, d, e, x[9], x[11], x[1], x[6]);
        body_60_79!(74, e, t, a, b, c, d, x[10], x[12], x[2], x[7]);
        body_60_79!(75, d, e, t, a, b, c, x[11], x[13], x[3], x[8]);
        body_60_79!(76, c, d, e, t, a, b, x[12], x[14], x[4], x[9]);
        body_60_79!(77, b, c, d, e, t, a, x[13], x[15], x[5], x[10]);
        body_60_79!(78, a, b, c, d, e, t, x[14], x[0], x[6], x[11]);
        body_60_79!(79, t, a, b, c, d, e, x[15], x[1], x[7], x[12]);

        state[0] = state[0].wrapping_add(e);
        state[1] = state[1].wrapping_add(t);
        state[2] = state[2].wrapping_add(a);
        state[3] = state[3].wrapping_add(b);
        state[4] = state[4].wrapping_add(c);

        num -= 1;
        if num == 0 {
            break;
        }

        a = state[0];
        b = state[1];
        c = state[2];
        d = state[3];
        e = state[4];
    }
}

fn sha1_block_data_order(state: &mut [u32; 5], data: &[u8], num: usize) {
    sha1_block_data_order_nohw(state, data, num);
}
