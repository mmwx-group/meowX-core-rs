// Copyright 2004-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/sha/sha256.cc.inc, crypto/sha/sha256.cc and the
// SHA-224 / SHA-256 part of include/openssl/sha2.h at ac39ea6853833c1f18fd23614091d11855e71752
// (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/sha256 here.

use super::internal::{cleanse_context, crypto_load_u32_be, crypto_store_u32_be, PlainContext};
use super::md32_common::{crypto_md32_final, crypto_md32_update, HashTraits, Md32State};

/// SHA224_CBLOCK is the block size of SHA-224.
pub const SHA224_CBLOCK: usize = 64;

/// SHA224_DIGEST_LENGTH is the length of a SHA-224 digest.
pub const SHA224_DIGEST_LENGTH: usize = 28;

/// SHA256_CBLOCK is the block size of SHA-256.
pub const SHA256_CBLOCK: usize = 64;

/// SHA256_DIGEST_LENGTH is the length of a SHA-256 digest.
pub const SHA256_DIGEST_LENGTH: usize = 32;

/// Sha256Ctx is `SHA256_CTX`, shared by SHA-224 and SHA-256. As in C, it must be
/// set up with `sha224_init` or `sha256_init` before use; `Sha256Ctx::default()`
/// is only the zeroed storage.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Sha256Ctx {
    pub h: [u32; 8],
    pub nl: u32,
    pub nh: u32,
    pub data: [u8; SHA256_CBLOCK],
    pub num: u32,
    pub md_len: u32,
}

// SAFETY: plain integers; the assertion below rules out padding.
unsafe impl PlainContext for Sha256Ctx {}
const _: () = assert!(core::mem::size_of::<Sha256Ctx>() == 8 * 4 + 4 + 4 + SHA256_CBLOCK + 4 + 4);

impl Default for Sha256Ctx {
    fn default() -> Self {
        Sha256Ctx { h: [0; 8], nl: 0, nh: 0, data: [0; SHA256_CBLOCK], num: 0, md_len: 0 }
    }
}

impl Sha256Ctx {
    /// cleanse is `OPENSSL_cleanse(&ctx, sizeof(ctx))`.
    pub fn cleanse(&mut self) {
        cleanse_context(self);
    }
}

/// sha224_init initialises `sha` for SHA-224.
pub fn sha224_init(sha: &mut Sha256Ctx) {
    *sha = Sha256Ctx::default();
    sha.h[0] = 0xc105_9ed8;
    sha.h[1] = 0x367c_d507;
    sha.h[2] = 0x3070_dd17;
    sha.h[3] = 0xf70e_5939;
    sha.h[4] = 0xffc0_0b31;
    sha.h[5] = 0x6858_1511;
    sha.h[6] = 0x64f9_8fa7;
    sha.h[7] = 0xbefa_4fa4;
    sha.md_len = SHA224_DIGEST_LENGTH as u32;
}

/// sha256_init initialises `sha` for SHA-256.
pub fn sha256_init(sha: &mut Sha256Ctx) {
    *sha = Sha256Ctx::default();
    sha.h[0] = 0x6a09_e667;
    sha.h[1] = 0xbb67_ae85;
    sha.h[2] = 0x3c6e_f372;
    sha.h[3] = 0xa54f_f53a;
    sha.h[4] = 0x510e_527f;
    sha.h[5] = 0x9b05_688c;
    sha.h[6] = 0x1f83_d9ab;
    sha.h[7] = 0x5be0_cd19;
    sha.md_len = SHA256_DIGEST_LENGTH as u32;
}

/// sha256_transform is a low-level function that performs a single, SHA-256
/// block transformation using the state from `c` and `SHA256_CBLOCK` bytes from
/// `data`.
pub fn sha256_transform(c: &mut Sha256Ctx, data: &[u8; SHA256_CBLOCK]) {
    sha256_block_data_order(&mut c.h, data, 1);
}

impl HashTraits<8, SHA256_CBLOCK> for Sha256Ctx {
    #[inline(always)]
    fn state(&mut self) -> Md32State<'_, 8, SHA256_CBLOCK> {
        Md32State {
            h: &mut self.h,
            nl: &mut self.nl,
            nh: &mut self.nh,
            data: &mut self.data,
            num: &mut self.num,
        }
    }

    #[inline(always)]
    fn hash_blocks(state: &mut [u32; 8], data: &[u8], num_blocks: usize) {
        sha256_block_data_order(state, data, num_blocks);
    }
}

/// sha256_update adds `data` to `c`.
pub fn sha256_update(c: &mut Sha256Ctx, data: &[u8]) {
    crypto_md32_update(c, data);
}

/// sha224_update adds `data` to `ctx`.
pub fn sha224_update(ctx: &mut Sha256Ctx, data: &[u8]) {
    sha256_update(ctx, data);
}

fn sha256_final_impl(out: &mut [u8], md_len: usize, c: &mut Sha256Ctx) {
    crypto_md32_final(c);

    assert!(md_len <= SHA256_DIGEST_LENGTH);

    debug_assert!(md_len % 4 == 0);
    let out_words = md_len / 4;
    for i in 0..out_words {
        crypto_store_u32_be(&mut out[4 * i..], c.h[i]);
    }
}

/// sha256_final adds the final padding to `c` and writes the resulting digest to
/// `out`. If `c` was set up with `sha224_init`, only the first
/// `SHA224_DIGEST_LENGTH` bytes are written.
pub fn sha256_final(out: &mut [u8; SHA256_DIGEST_LENGTH], c: &mut Sha256Ctx) {
    // Ideally we would assert `sha->md_len` is `SHA256_DIGEST_LENGTH` tomatch the
    // size hint, but calling code often pairs `SHA224_Init` with `SHA256_Final`
    // and expects `sha->md_len` to carry the size over.
    //
    // TODO(davidben): Add an assert and fix code to match them up.
    sha256_final_impl(out, c.md_len as usize, c);
}

/// sha224_final adds the final padding to `ctx` and writes the resulting digest
/// to `out`.
pub fn sha224_final(out: &mut [u8; SHA224_DIGEST_LENGTH], ctx: &mut Sha256Ctx) {
    // This function must be paired with `sha224_init`, which sets `ctx.md_len`
    // to `SHA224_DIGEST_LENGTH`.
    debug_assert!(ctx.md_len as usize == SHA224_DIGEST_LENGTH);
    sha256_final_impl(out, SHA224_DIGEST_LENGTH, ctx);
}

/// sha224 returns the SHA-224 digest of `data`.
pub fn sha224(data: &[u8]) -> [u8; SHA224_DIGEST_LENGTH] {
    let mut out = [0u8; SHA224_DIGEST_LENGTH];
    let mut ctx = Sha256Ctx::default();
    sha224_init(&mut ctx);
    sha224_update(&mut ctx, data);
    sha224_final(&mut out, &mut ctx);
    ctx.cleanse();
    out
}

/// sha256 returns the SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; SHA256_DIGEST_LENGTH] {
    let mut out = [0u8; SHA256_DIGEST_LENGTH];
    let mut ctx = Sha256Ctx::default();
    sha256_init(&mut ctx);
    sha256_update(&mut ctx, data);
    sha256_final(&mut out, &mut ctx);
    ctx.cleanse();
    out
}

const K256: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

// See FIPS 180-4, section 4.1.2.
#[inline(always)]
fn upper_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}
#[inline(always)]
fn upper_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}
#[inline(always)]
fn sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
#[inline(always)]
fn sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

#[inline(always)]
fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}
#[inline(always)]
fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

macro_rules! round_00_15 {
    ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $t1:ident) => {
        $t1 = $t1
            .wrapping_add($h)
            .wrapping_add(upper_sigma1($e))
            .wrapping_add(ch($e, $f, $g))
            .wrapping_add(K256[$i]);
        $h = upper_sigma0($a).wrapping_add(maj($a, $b, $c));
        $d = $d.wrapping_add($t1);
        $h = $h.wrapping_add($t1);
    };
}

macro_rules! round_16_63 {
    ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident,
     $x:ident, $t1:ident) => {
        let mut s0 = $x[($i + 1) & 0x0f];
        s0 = sigma0(s0);
        let mut s1 = $x[($i + 14) & 0x0f];
        s1 = sigma1(s1);
        $x[$i & 0x0f] = $x[$i & 0x0f].wrapping_add(s0).wrapping_add(s1).wrapping_add($x[($i + 9) & 0x0f]);
        $t1 = $x[$i & 0x0f];
        round_00_15!($i, $a, $b, $c, $d, $e, $f, $g, $h, $t1);
    };
}

fn sha256_block_data_order_nohw(state: &mut [u32; 8], mut data: &[u8], mut num: usize) {
    let mut t1: u32;
    let mut x = [0u32; 16];

    while num != 0 {
        num -= 1;
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];

        x[0] = crypto_load_u32_be(data);
        t1 = x[0];
        data = &data[4..];
        round_00_15!(0, a, b, c, d, e, f, g, h, t1);
        x[1] = crypto_load_u32_be(data);
        t1 = x[1];
        data = &data[4..];
        round_00_15!(1, h, a, b, c, d, e, f, g, t1);
        x[2] = crypto_load_u32_be(data);
        t1 = x[2];
        data = &data[4..];
        round_00_15!(2, g, h, a, b, c, d, e, f, t1);
        x[3] = crypto_load_u32_be(data);
        t1 = x[3];
        data = &data[4..];
        round_00_15!(3, f, g, h, a, b, c, d, e, t1);
        x[4] = crypto_load_u32_be(data);
        t1 = x[4];
        data = &data[4..];
        round_00_15!(4, e, f, g, h, a, b, c, d, t1);
        x[5] = crypto_load_u32_be(data);
        t1 = x[5];
        data = &data[4..];
        round_00_15!(5, d, e, f, g, h, a, b, c, t1);
        x[6] = crypto_load_u32_be(data);
        t1 = x[6];
        data = &data[4..];
        round_00_15!(6, c, d, e, f, g, h, a, b, t1);
        x[7] = crypto_load_u32_be(data);
        t1 = x[7];
        data = &data[4..];
        round_00_15!(7, b, c, d, e, f, g, h, a, t1);
        x[8] = crypto_load_u32_be(data);
        t1 = x[8];
        data = &data[4..];
        round_00_15!(8, a, b, c, d, e, f, g, h, t1);
        x[9] = crypto_load_u32_be(data);
        t1 = x[9];
        data = &data[4..];
        round_00_15!(9, h, a, b, c, d, e, f, g, t1);
        x[10] = crypto_load_u32_be(data);
        t1 = x[10];
        data = &data[4..];
        round_00_15!(10, g, h, a, b, c, d, e, f, t1);
        x[11] = crypto_load_u32_be(data);
        t1 = x[11];
        data = &data[4..];
        round_00_15!(11, f, g, h, a, b, c, d, e, t1);
        x[12] = crypto_load_u32_be(data);
        t1 = x[12];
        data = &data[4..];
        round_00_15!(12, e, f, g, h, a, b, c, d, t1);
        x[13] = crypto_load_u32_be(data);
        t1 = x[13];
        data = &data[4..];
        round_00_15!(13, d, e, f, g, h, a, b, c, t1);
        x[14] = crypto_load_u32_be(data);
        t1 = x[14];
        data = &data[4..];
        round_00_15!(14, c, d, e, f, g, h, a, b, t1);
        x[15] = crypto_load_u32_be(data);
        t1 = x[15];
        data = &data[4..];
        round_00_15!(15, b, c, d, e, f, g, h, a, t1);

        for i in (16..64).step_by(8) {
            round_16_63!(i + 0, a, b, c, d, e, f, g, h, x, t1);
            round_16_63!(i + 1, h, a, b, c, d, e, f, g, x, t1);
            round_16_63!(i + 2, g, h, a, b, c, d, e, f, x, t1);
            round_16_63!(i + 3, f, g, h, a, b, c, d, e, x, t1);
            round_16_63!(i + 4, e, f, g, h, a, b, c, d, x, t1);
            round_16_63!(i + 5, d, e, f, g, h, a, b, c, x, t1);
            round_16_63!(i + 6, c, d, e, f, g, h, a, b, x, t1);
            round_16_63!(i + 7, b, c, d, e, f, g, h, a, x, t1);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

fn sha256_block_data_order(state: &mut [u32; 8], data: &[u8], num: usize) {
    sha256_block_data_order_nohw(state, data, num);
}

/// sha256_transform_blocks is a low-level function that takes `num_blocks` *
/// `SHA256_CBLOCK` bytes of data and performs SHA-256 transforms on it to update
/// `state`.
pub fn sha256_transform_blocks(state: &mut [u32; 8], data: &[u8], num_blocks: usize) {
    if num_blocks > 0 {
        sha256_block_data_order(state, data, num_blocks);
    }
}
