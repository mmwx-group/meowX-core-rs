// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/mldsa/mldsa.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBS;
use crate::internal::boringssl::crypto::fipsmodule::keccak::{self, Config};

/* Bit packing */

// FIPS 204, Algorithm 16 (`SimpleBitPack`). Specialized to bitlen(b) = 4.
fn scalar_encode4(out: &mut [u8], s: &Scalar) {
    // Every two elements lands on a byte boundary.
    for i in 0..DEGREE / 2 {
        let a = s[2 * i];
        let b = s[2 * i + 1];
        debug_assert!(a < 16);
        debug_assert!(b < 16);
        out[i] = (a | (b << 4)) as u8;
    }
}

// FIPS 204, Algorithm 16 (`SimpleBitPack`). Specialized to bitlen(b) = 6.
fn scalar_encode6(out: &mut [u8], s: &Scalar) {
    // Every four elements lands on a byte boundary.
    for i in 0..DEGREE / 4 {
        let (a, b, c, d) = (s[4 * i], s[4 * i + 1], s[4 * i + 2], s[4 * i + 3]);
        debug_assert!(a < 64);
        debug_assert!(b < 64);
        debug_assert!(c < 64);
        debug_assert!(d < 64);
        out[3 * i] = (a | b << 6) as u8;
        out[3 * i + 1] = (b >> 2 | c << 4) as u8;
        out[3 * i + 2] = (c >> 4 | d << 2) as u8;
    }
}

// FIPS 204, Algorithm 19 (`BitUnpack`). Specialized to bitlen(a+b) = 18 and b =
// 2^17.
fn scalar_decode_signed18(out: &mut Scalar, r#in: &[u8]) -> bool {
    const MAX: u32 = 1 << 17;
    for i in 0..DEGREE / 4 {
        let b = &r#in[9 * i..];
        let v0 = b[0] as u32 | (b[1] as u32) << 8 | ((b[2] & 3) as u32) << 16;
        let v1 = b[2] as u32 >> 2 | (b[3] as u32) << 6 | ((b[4] & 15) as u32) << 14;
        let v2 = b[4] as u32 >> 4 | (b[5] as u32) << 4 | ((b[6] & 63) as u32) << 12;
        let v3 = b[6] as u32 >> 6 | (b[7] as u32) << 2 | (b[8] as u32) << 10;
        out[4 * i] = mod_sub(MAX, v0);
        out[4 * i + 1] = mod_sub(MAX, v1);
        out[4 * i + 2] = mod_sub(MAX, v2);
        out[4 * i + 3] = mod_sub(MAX, v3);
    }
    true
}

// FIPS 204, Algorithm 19 (`BitUnpack`). Specialized to bitlen(a+b) = 20 and b =
// 2^19.
fn scalar_decode_signed20(out: &mut Scalar, r#in: &[u8]) -> bool {
    const MAX: u32 = 1 << 19;
    const MASK: u32 = (1 << 20) - 1;
    for i in 0..DEGREE / 4 {
        let a = u32::from_le_bytes(r#in[10 * i..10 * i + 4].try_into().unwrap());
        let b = u32::from_le_bytes(r#in[10 * i + 4..10 * i + 8].try_into().unwrap());
        let c = u16::from_le_bytes(r#in[10 * i + 8..10 * i + 10].try_into().unwrap());
        // It's not possible for a 20-bit number to be out of range when the max is
        // 2^19.
        out[4 * i] = mod_sub(MAX, a & MASK);
        out[4 * i + 1] = mod_sub(MAX, a >> 20 | (b & 255) << 12);
        out[4 * i + 2] = mod_sub(MAX, (b >> 8) & MASK);
        out[4 * i + 3] = mod_sub(MAX, b >> 28 | (c as u32) << 4);
    }
    true
}

/* Expansion functions */

// FIPS 204, Algorithm 30 (`RejNTTPoly`).
//
// Rejection samples a Keccak stream to get uniformly distributed elements. This
// is used for matrix expansion and only operates on public inputs.
fn scalar_from_keccak_block_vartime(out: &mut Scalar, done: &mut usize, block: &[u8; 168]) {
    let mut i = 0;
    while i < 168 && *done < DEGREE {
        // FIPS 204, Algorithm 14 (`CoeffFromThreeBytes`).
        let v = block[i] as u32 | (block[i + 1] as u32) << 8 | ((block[i + 2] & 0x7f) as u32) << 16;
        if v < PRIME {
            out[*done] = v;
            *done += 1;
        }
        i += 3;
    }
}

fn scalar_from_keccak_vartime(out: &mut Scalar, ctx: &mut keccak::State) {
    let mut done = 0;
    while done < DEGREE {
        let mut block = [0u8; 168];
        ctx.squeeze(&mut block);
        scalar_from_keccak_block_vartime(out, &mut done, &block);
    }
}

fn scalar_from_keccak_vartime_x2(out: &mut [Scalar], ctx: &mut [keccak::State; 2]) {
    let mut done = [0usize; 2];
    while done[0] < DEGREE || done[1] < DEGREE {
        let mut blocks = [[0u8; 168]; 2];
        let [block0, block1] = &mut blocks;
        keccak::squeeze_x2(ctx, [block0, block1]);
        scalar_from_keccak_block_vartime(&mut out[0], &mut done[0], &blocks[0]);
        scalar_from_keccak_block_vartime(&mut out[1], &mut done[1], &blocks[1]);
    }
}

// FIPS 204, Algorithm 29 (`SampleInBall`).
pub(super) fn scalar_sample_in_ball_vartime(out: &mut Scalar, seed: &[u8], tau: usize) {
    let mut ctx = keccak::State::new();
    ctx.init(Config::SHAKE256);
    ctx.absorb(seed);
    let mut block = [0u8; 136];
    ctx.squeeze(&mut block);
    let mut signs = u64::from_le_bytes(block[..8].try_into().unwrap());
    let mut offset = 8;
    // SampleInBall implements a Fisher–Yates shuffle, which unavoidably leaks
    // where the zeros are by memory access pattern. Although this leak happens
    // before bad signatures are rejected, this is safe. See
    // https://boringssl-review.googlesource.com/c/boringssl/+/67747/comment/8d8f01ac_70af3f21/
    *out = [0; DEGREE];
    for i in DEGREE - tau..DEGREE {
        let mut j;
        loop {
            if offset == block.len() {
                ctx.squeeze(&mut block);
                offset = 0;
            }
            j = block[offset] as usize;
            offset += 1;
            if j <= i {
                break;
            }
        }
        out[i] = out[j];
        out[j] = mod_sub(1, 2 * (signs & 1) as u32);
        signs >>= 1;
    }
}

impl Params {
    fn matrix_expand_step(&self, out: &mut Scalar, rho: &[u8], index: usize) {
        let mut ctx = keccak::State::new();
        ctx.init(Config::SHAKE128);
        ctx.absorb(rho);
        ctx.absorb(&[(index % self.l) as u8, (index / self.l) as u8]);
        scalar_from_keccak_vartime(out, &mut ctx);
    }

    fn matrix_expand_step_x2(&self, out: &mut [Scalar], rho: &[u8], index: usize) {
        let mut ctx = [keccak::State::new(), keccak::State::new()];
        ctx[0].init(Config::SHAKE128);
        ctx[1].init(Config::SHAKE128);
        ctx[0].absorb(rho);
        ctx[1].absorb(rho);
        ctx[0].absorb(&[(index % self.l) as u8, (index / self.l) as u8]);
        ctx[1].absorb(&[((index + 1) % self.l) as u8, ((index + 1) / self.l) as u8]);
        scalar_from_keccak_vartime_x2(&mut out[index..index + 2], &mut ctx);
    }

    pub(super) fn matrix_expand(&self, out: &mut [Scalar], rho: &[u8]) {
        let mut i = 0;
        while i + 2 <= self.k * self.l {
            self.matrix_expand_step_x2(out, rho, i);
            i += 2;
        }
        while i < self.k * self.l {
            self.matrix_expand_step(&mut out[i], rho, i);
            i += 1;
        }
    }

    /* Encoding */

    // FIPS 204, Algorithm 19 (`BitUnpack`).
    fn vector_decode_signed(&self, out: &mut [Scalar], r#in: &[u8]) -> bool {
        // Keep the two template instantiations as direct calls.
        if self.gamma1_bits == 17 {
            for i in 0..out.len() {
                if !scalar_decode_signed18(&mut out[i], &r#in[i * 18 * DEGREE / 8..]) {
                    return false;
                }
            }
        } else {
            for i in 0..out.len() {
                if !scalar_decode_signed20(&mut out[i], &r#in[i * 20 * DEGREE / 8..]) {
                    return false;
                }
            }
        }
        true
    }
}

// FIPS 204, Algorithm 16 (`SimpleBitPack`).
//
// Encodes an entire vector into 32*K*`bits` bytes. Note that since 256
// (DEGREE) is divisible by 8, the individual vector entries will always fill a
// whole number of bytes, so we do not need to worry about bit packing here.
fn vector_encode(out: &mut [u8], v: &[Scalar], bits: usize) {
    if bits == 6 {
        for i in 0..v.len() {
            scalar_encode6(&mut out[i * 6 * DEGREE / 8..], &v[i]);
        }
    } else {
        for i in 0..v.len() {
            scalar_encode4(&mut out[i * 4 * DEGREE / 8..], &v[i]);
        }
    }
}

impl Params {
    // FIPS 204, Algorithm 28 (`w1Encode`).
    pub(super) fn w1_encode(&self, out: &mut [u8], v: &[Scalar]) {
        vector_encode(out, v, self.w1_bits)
    }

    // FIPS 204, Algorithm 21 (`HintBitUnpack`).
    pub(super) fn hint_bit_unpack(&self, h: &mut [Scalar], r#in: &[u8]) -> bool {
        vector_zero(h);
        let mut index = 0;
        for i in 0..self.k {
            let limit = r#in[self.omega + i] as usize;
            if limit < index || limit > self.omega {
                return false;
            }
            let mut last = -1;
            while index < limit {
                let pos = r#in[index] as i32;
                index += 1;
                if last >= 0 && pos <= last {
                    return false;
                }
                last = pos;
                h[i][pos as usize] = 1;
            }
        }
        while index < self.omega {
            if r#in[index] != 0 {
                return false;
            }
            index += 1;
        }
        true
    }
}

pub(super) struct Signature<'a> {
    pub(super) c_tilde: &'a mut [u8],
    pub(super) z: &'a mut [Scalar],
    pub(super) h: &'a mut [Scalar],
}

impl Params {
    // FIPS 204, Algorithm 27 (`sigDecode`).
    pub(super) fn parse_signature(&self, sig: &mut Signature, r#in: &mut CBS) -> bool {
        let (mut z, mut hint) = (CBS::default(), CBS::default());
        r#in.copy_bytes(sig.c_tilde)
            && r#in.get_bytes(&mut z, (self.gamma1_bits + 1) * DEGREE / 8 * self.l)
            // Note: Decoding b+1 bits into (-2^b, 2^b] cannot fail.
            && self.vector_decode_signed(sig.z, z.data())
            && r#in.get_bytes(&mut hint, self.omega + self.k)
            && self.hint_bit_unpack(sig.h, hint.data())
    }
}
