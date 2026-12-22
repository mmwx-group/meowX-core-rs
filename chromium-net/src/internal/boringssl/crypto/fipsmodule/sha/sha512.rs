// Copyright 2004-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/sha/sha512.cc.inc, crypto/sha/sha512.cc and the
// SHA-384 / SHA-512 / SHA-512/256 part of include/openssl/sha2.h at
// ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
//
// Rust-only file: naiveproxy-go uses Go's crypto/sha512 here.

use super::internal::{cleanse_context, crypto_load_u64_be, crypto_store_u64_be, PlainContext};

// The 32-bit hash algorithms share a common byte-order neutral collector and
// padding function implementations that operate on unaligned data,
// ../digest/md32_common.h. SHA-512 is the only 64-bit hash algorithm, as of
// this writing, so there is no need for a common collector/padding
// implementation yet.

/// SHA384_CBLOCK is the block size of SHA-384.
pub const SHA384_CBLOCK: usize = 128;

/// SHA384_DIGEST_LENGTH is the length of a SHA-384 digest.
pub const SHA384_DIGEST_LENGTH: usize = 48;

/// SHA512_CBLOCK is the block size of SHA-512.
pub const SHA512_CBLOCK: usize = 128;

/// SHA512_DIGEST_LENGTH is the length of a SHA-512 digest.
pub const SHA512_DIGEST_LENGTH: usize = 64;

/// SHA512_256_DIGEST_LENGTH is the length of a SHA-512/256 digest.
pub const SHA512_256_DIGEST_LENGTH: usize = 32;

/// Sha512Ctx is `SHA512_CTX`, shared by SHA-384, SHA-512 and SHA-512/256. As in
/// C, it must be set up with one of the init functions before use;
/// `Sha512Ctx::default()` is only the zeroed storage.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Sha512Ctx {
    pub h: [u64; 8],
    pub num: u16,
    pub md_len: u16,
    pub bytes_so_far_high: u32,
    pub bytes_so_far_low: u64,
    pub p: [u8; SHA512_CBLOCK],
}

// SAFETY: plain integers; the assertion below rules out padding.
unsafe impl PlainContext for Sha512Ctx {}
const _: () = assert!(core::mem::size_of::<Sha512Ctx>() == 8 * 8 + 2 + 2 + 4 + 8 + SHA512_CBLOCK);

impl Default for Sha512Ctx {
    fn default() -> Self {
        Sha512Ctx {
            h: [0; 8],
            num: 0,
            md_len: 0,
            bytes_so_far_high: 0,
            bytes_so_far_low: 0,
            p: [0; SHA512_CBLOCK],
        }
    }
}

impl Sha512Ctx {
    /// cleanse is `OPENSSL_cleanse(&ctx, sizeof(ctx))`.
    pub fn cleanse(&mut self) {
        cleanse_context(self);
    }
}

/// sha384_init initialises `sha` for SHA-384.
pub fn sha384_init(sha: &mut Sha512Ctx) {
    sha.h[0] = 0xcbbb_9d5d_c105_9ed8;
    sha.h[1] = 0x629a_292a_367c_d507;
    sha.h[2] = 0x9159_015a_3070_dd17;
    sha.h[3] = 0x152f_ecd8_f70e_5939;
    sha.h[4] = 0x6733_2667_ffc0_0b31;
    sha.h[5] = 0x8eb4_4a87_6858_1511;
    sha.h[6] = 0xdb0c_2e0d_64f9_8fa7;
    sha.h[7] = 0x47b5_481d_befa_4fa4;

    sha.bytes_so_far_low = 0;
    sha.bytes_so_far_high = 0;
    sha.num = 0;
    sha.md_len = SHA384_DIGEST_LENGTH as u16;
}

/// sha512_init initialises `sha` for SHA-512.
pub fn sha512_init(sha: &mut Sha512Ctx) {
    sha.h[0] = 0x6a09_e667_f3bc_c908;
    sha.h[1] = 0xbb67_ae85_84ca_a73b;
    sha.h[2] = 0x3c6e_f372_fe94_f82b;
    sha.h[3] = 0xa54f_f53a_5f1d_36f1;
    sha.h[4] = 0x510e_527f_ade6_82d1;
    sha.h[5] = 0x9b05_688c_2b3e_6c1f;
    sha.h[6] = 0x1f83_d9ab_fb41_bd6b;
    sha.h[7] = 0x5be0_cd19_137e_2179;

    sha.bytes_so_far_low = 0;
    sha.bytes_so_far_high = 0;
    sha.num = 0;
    sha.md_len = SHA512_DIGEST_LENGTH as u16;
}

/// sha512_256_init initialises `sha` for SHA-512/256.
pub fn sha512_256_init(sha: &mut Sha512Ctx) {
    sha.h[0] = 0x2231_2194_fc2b_f72c;
    sha.h[1] = 0x9f55_5fa3_c84c_64c2;
    sha.h[2] = 0x2393_b86b_6f53_b151;
    sha.h[3] = 0x9638_7719_5940_eabd;
    sha.h[4] = 0x9628_3ee2_a88e_ffe3;
    sha.h[5] = 0xbe5e_1e25_5386_3992;
    sha.h[6] = 0x2b01_99fc_2c85_b8aa;
    sha.h[7] = 0x0eb7_2ddc_81c5_2ca2;

    sha.bytes_so_far_low = 0;
    sha.bytes_so_far_high = 0;
    sha.num = 0;
    sha.md_len = SHA512_256_DIGEST_LENGTH as u16;
}

/// sha384_final adds the final padding to `sha` and writes the resulting digest
/// to `out`.
pub fn sha384_final(out: &mut [u8; SHA384_DIGEST_LENGTH], sha: &mut Sha512Ctx) {
    // This function must be paired with `sha384_init`, which sets
    // `sha.md_len` to `SHA384_DIGEST_LENGTH`.
    debug_assert!(sha.md_len as usize == SHA384_DIGEST_LENGTH);
    sha512_final_impl(out, SHA384_DIGEST_LENGTH, sha);
}

/// sha384_update adds `data` to `sha`.
pub fn sha384_update(sha: &mut Sha512Ctx, data: &[u8]) {
    sha512_update(sha, data);
}

/// sha512_256_update adds `data` to `sha`.
pub fn sha512_256_update(sha: &mut Sha512Ctx, data: &[u8]) {
    sha512_update(sha, data);
}

/// sha512_256_final adds the final padding to `sha` and writes the resulting
/// digest to `out`.
pub fn sha512_256_final(out: &mut [u8; SHA512_256_DIGEST_LENGTH], sha: &mut Sha512Ctx) {
    // This function must be paired with `sha512_256_init`, which sets
    // `sha.md_len` to `SHA512_256_DIGEST_LENGTH`.
    debug_assert!(sha.md_len as usize == SHA512_256_DIGEST_LENGTH);
    sha512_final_impl(out, SHA512_256_DIGEST_LENGTH, sha);
}

/// sha512_transform is a low-level function that performs a single, SHA-512
/// block transformation using the state from `c` and `SHA512_CBLOCK` bytes from
/// `block`.
pub fn sha512_transform(c: &mut Sha512Ctx, block: &[u8; SHA512_CBLOCK]) {
    sha512_block_data_order(&mut c.h, block, 1);
}

/// sha512_update adds `data` to `c`.
pub fn sha512_update(c: &mut Sha512Ctx, mut data: &[u8]) {
    if data.is_empty() {
        return;
    }

    c.bytes_so_far_low = c.bytes_so_far_low.wrapping_add(data.len() as u64);
    if c.bytes_so_far_low < data.len() as u64 {
        c.bytes_so_far_high = c.bytes_so_far_high.wrapping_add(1);
    }

    if c.num != 0 {
        let num = c.num as usize;
        let n = c.p.len() - num;

        if data.len() < n {
            c.p[num..num + data.len()].copy_from_slice(data);
            c.num += data.len() as u16;
            return;
        } else {
            c.p[num..].copy_from_slice(&data[..n]);
            c.num = 0;
            data = &data[n..];
            sha512_block_data_order(&mut c.h, &c.p, 1);
        }
    }

    if data.len() >= c.p.len() {
        let num_blocks = data.len() / c.p.len();
        sha512_block_data_order(&mut c.h, data, num_blocks);
        data = &data[num_blocks * c.p.len()..];
    }

    if !data.is_empty() {
        c.p[..data.len()].copy_from_slice(data);
        c.num = data.len() as u16;
    }
}

/// sha512_final adds the final padding to `sha` and writes the resulting digest
/// to `out`. If `sha` was set up with `sha384_init` or `sha512_256_init`, only
/// the first `SHA384_DIGEST_LENGTH` or `SHA512_256_DIGEST_LENGTH` bytes are
/// written.
pub fn sha512_final(out: &mut [u8; SHA512_DIGEST_LENGTH], sha: &mut Sha512Ctx) {
    // Ideally we would assert `sha->md_len` is `SHA512_DIGEST_LENGTH` to match
    // the size hint, but calling code often pairs `BCM_sha384_init` with
    // `BCM_sha512_final` and expects `sha->md_len` to carry the size over.
    //
    // TODO(davidben): Add an assert and fix code to match them up.
    sha512_final_impl(out, sha.md_len as usize, sha);
}

fn sha512_final_impl(out: &mut [u8], md_len: usize, sha: &mut Sha512Ctx) {
    let mut n = sha.num as usize;

    sha.p[n] = 0x80; // There always is a room for one
    n += 1;
    if n > SHA512_CBLOCK - 16 {
        sha.p[n..].fill(0);
        n = 0;
        sha512_block_data_order(&mut sha.h, &sha.p, 1);
    }

    sha.p[n..SHA512_CBLOCK - 16].fill(0);
    let nh = ((sha.bytes_so_far_high as u64) << 3) | (sha.bytes_so_far_low >> (64 - 3));
    let nl = sha.bytes_so_far_low << 3;
    crypto_store_u64_be(&mut sha.p[SHA512_CBLOCK - 16..], nh);
    crypto_store_u64_be(&mut sha.p[SHA512_CBLOCK - 8..], nl);

    sha512_block_data_order(&mut sha.h, &sha.p, 1);

    debug_assert!(md_len % 8 == 0);
    let out_words = md_len / 8;
    for i in 0..out_words {
        crypto_store_u64_be(&mut out[8 * i..], sha.h[i]);
    }
}

/// sha384 returns the SHA-384 digest of `data`.
pub fn sha384(data: &[u8]) -> [u8; SHA384_DIGEST_LENGTH] {
    let mut out = [0u8; SHA384_DIGEST_LENGTH];
    let mut ctx = Sha512Ctx::default();
    sha384_init(&mut ctx);
    sha384_update(&mut ctx, data);
    sha384_final(&mut out, &mut ctx);
    ctx.cleanse();
    out
}

/// sha512 returns the SHA-512 digest of `data`.
pub fn sha512(data: &[u8]) -> [u8; SHA512_DIGEST_LENGTH] {
    let mut out = [0u8; SHA512_DIGEST_LENGTH];
    let mut ctx = Sha512Ctx::default();
    sha512_init(&mut ctx);
    sha512_update(&mut ctx, data);
    sha512_final(&mut out, &mut ctx);
    ctx.cleanse();
    out
}

/// sha512_256 returns the SHA-512/256 digest of `data`.
pub fn sha512_256(data: &[u8]) -> [u8; SHA512_256_DIGEST_LENGTH] {
    let mut out = [0u8; SHA512_256_DIGEST_LENGTH];
    let mut ctx = Sha512Ctx::default();
    sha512_256_init(&mut ctx);
    sha512_256_update(&mut ctx, data);
    sha512_256_final(&mut out, &mut ctx);
    ctx.cleanse();
    out
}

const K512: [u64; 80] = [
    0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
];

#[inline(always)]
fn upper_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}
#[inline(always)]
fn upper_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}
#[inline(always)]
fn sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}
#[inline(always)]
fn sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

#[inline(always)]
fn ch(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (!x & z)
}
#[inline(always)]
fn maj(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (x & z) ^ (y & z)
}

// The C code has a second, functionally identical `sha512_block_data_order_nohw`
// tuned for the register count of 32-bit x86. Only the general one is ported.

macro_rules! round_00_15 {
    ($i:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $t1:ident) => {
        $t1 = $t1
            .wrapping_add($h)
            .wrapping_add(upper_sigma1($e))
            .wrapping_add(ch($e, $f, $g))
            .wrapping_add(K512[$i]);
        $h = upper_sigma0($a).wrapping_add(maj($a, $b, $c));
        $d = $d.wrapping_add($t1);
        $h = $h.wrapping_add($t1);
    };
}

macro_rules! round_16_80 {
    ($i:expr, $j:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident,
     $x:ident, $t1:ident) => {
        let mut s0 = $x[($j + 1) & 0x0f];
        s0 = sigma0(s0);
        let mut s1 = $x[($j + 14) & 0x0f];
        s1 = sigma1(s1);
        $x[$j & 0x0f] = $x[$j & 0x0f].wrapping_add(s0).wrapping_add(s1).wrapping_add($x[($j + 9) & 0x0f]);
        $t1 = $x[$j & 0x0f];
        round_00_15!($i + $j, $a, $b, $c, $d, $e, $f, $g, $h, $t1);
    };
}

fn sha512_block_data_order_nohw(state: &mut [u64; 8], mut data: &[u8], mut num: usize) {
    let mut t1: u64;
    let mut x = [0u64; 16];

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

        x[0] = crypto_load_u64_be(data);
        t1 = x[0];
        round_00_15!(0, a, b, c, d, e, f, g, h, t1);
        x[1] = crypto_load_u64_be(&data[8..]);
        t1 = x[1];
        round_00_15!(1, h, a, b, c, d, e, f, g, t1);
        x[2] = crypto_load_u64_be(&data[2 * 8..]);
        t1 = x[2];
        round_00_15!(2, g, h, a, b, c, d, e, f, t1);
        x[3] = crypto_load_u64_be(&data[3 * 8..]);
        t1 = x[3];
        round_00_15!(3, f, g, h, a, b, c, d, e, t1);
        x[4] = crypto_load_u64_be(&data[4 * 8..]);
        t1 = x[4];
        round_00_15!(4, e, f, g, h, a, b, c, d, t1);
        x[5] = crypto_load_u64_be(&data[5 * 8..]);
        t1 = x[5];
        round_00_15!(5, d, e, f, g, h, a, b, c, t1);
        x[6] = crypto_load_u64_be(&data[6 * 8..]);
        t1 = x[6];
        round_00_15!(6, c, d, e, f, g, h, a, b, t1);
        x[7] = crypto_load_u64_be(&data[7 * 8..]);
        t1 = x[7];
        round_00_15!(7, b, c, d, e, f, g, h, a, t1);
        x[8] = crypto_load_u64_be(&data[8 * 8..]);
        t1 = x[8];
        round_00_15!(8, a, b, c, d, e, f, g, h, t1);
        x[9] = crypto_load_u64_be(&data[9 * 8..]);
        t1 = x[9];
        round_00_15!(9, h, a, b, c, d, e, f, g, t1);
        x[10] = crypto_load_u64_be(&data[10 * 8..]);
        t1 = x[10];
        round_00_15!(10, g, h, a, b, c, d, e, f, t1);
        x[11] = crypto_load_u64_be(&data[11 * 8..]);
        t1 = x[11];
        round_00_15!(11, f, g, h, a, b, c, d, e, t1);
        x[12] = crypto_load_u64_be(&data[12 * 8..]);
        t1 = x[12];
        round_00_15!(12, e, f, g, h, a, b, c, d, t1);
        x[13] = crypto_load_u64_be(&data[13 * 8..]);
        t1 = x[13];
        round_00_15!(13, d, e, f, g, h, a, b, c, t1);
        x[14] = crypto_load_u64_be(&data[14 * 8..]);
        t1 = x[14];
        round_00_15!(14, c, d, e, f, g, h, a, b, t1);
        x[15] = crypto_load_u64_be(&data[15 * 8..]);
        t1 = x[15];
        round_00_15!(15, b, c, d, e, f, g, h, a, t1);

        for i in (16..80).step_by(16) {
            round_16_80!(i, 0, a, b, c, d, e, f, g, h, x, t1);
            round_16_80!(i, 1, h, a, b, c, d, e, f, g, x, t1);
            round_16_80!(i, 2, g, h, a, b, c, d, e, f, x, t1);
            round_16_80!(i, 3, f, g, h, a, b, c, d, e, x, t1);
            round_16_80!(i, 4, e, f, g, h, a, b, c, d, x, t1);
            round_16_80!(i, 5, d, e, f, g, h, a, b, c, x, t1);
            round_16_80!(i, 6, c, d, e, f, g, h, a, b, x, t1);
            round_16_80!(i, 7, b, c, d, e, f, g, h, a, x, t1);
            round_16_80!(i, 8, a, b, c, d, e, f, g, h, x, t1);
            round_16_80!(i, 9, h, a, b, c, d, e, f, g, x, t1);
            round_16_80!(i, 10, g, h, a, b, c, d, e, f, x, t1);
            round_16_80!(i, 11, f, g, h, a, b, c, d, e, x, t1);
            round_16_80!(i, 12, e, f, g, h, a, b, c, d, x, t1);
            round_16_80!(i, 13, d, e, f, g, h, a, b, c, x, t1);
            round_16_80!(i, 14, c, d, e, f, g, h, a, b, x, t1);
            round_16_80!(i, 15, b, c, d, e, f, g, h, a, x, t1);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);

        data = &data[16 * 8..];
    }
}

fn sha512_block_data_order(state: &mut [u64; 8], data: &[u8], num: usize) {
    sha512_block_data_order_nohw(state, data, num);
}
