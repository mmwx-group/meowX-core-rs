// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/poly1305/poly1305.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

// The 26-bit portable path from Andrew Moon's public-domain poly1305-donna.
#[derive(Default)]
pub(super) struct Poly1305State {
    r0: u32,
    r1: u32,
    r2: u32,
    r3: u32,
    r4: u32,
    s1: u32,
    s2: u32,
    s3: u32,
    s4: u32,
    h0: u32,
    h1: u32,
    h2: u32,
    h3: u32,
    h4: u32,
    buf: [u8; 16],
    buf_used: usize,
    key: [u8; 16],
}

#[inline(always)]
fn mul32x32(a: u32, b: u32) -> u64 {
    (a as u64) * (b as u64)
}

impl Poly1305State {
    // Go and C jump between three labels; here one turn of the loop is
    // "16bytes" or "atmost15bytes" followed by "mul". The lengths are public.
    fn update_blocks(&mut self, mut in_: &[u8]) {
        let mut t = [0u64; 5];
        loop {
            if in_.len() >= 16 {
                // poly1305_donna_16bytes
                let t0 = load_u32_le(in_, 0);
                let t1 = load_u32_le(in_, 4);
                let t2 = load_u32_le(in_, 8);
                let t3 = load_u32_le(in_, 12);
                in_ = &in_[16..];
                self.h0 = self.h0.wrapping_add(t0 & 0x3ffffff);
                self.h1 = self.h1.wrapping_add(((((t1 as u64) << 32 | t0 as u64) >> 26) & 0x3ffffff) as u32);
                self.h2 = self.h2.wrapping_add(((((t2 as u64) << 32 | t1 as u64) >> 20) & 0x3ffffff) as u32);
                self.h3 = self.h3.wrapping_add(((((t3 as u64) << 32 | t2 as u64) >> 14) & 0x3ffffff) as u32);
                self.h4 = self.h4.wrapping_add(t3 >> 8 | (1 << 24));
            } else {
                // poly1305_donna_atmost15bytes
                if in_.is_empty() {
                    return;
                }
                let mut mp = [0u8; 16];
                mp[..in_.len()].copy_from_slice(in_);
                mp[in_.len()] = 1;
                in_ = &[];
                let t0 = load_u32_le(&mp, 0);
                let t1 = load_u32_le(&mp, 4);
                let t2 = load_u32_le(&mp, 8);
                let t3 = load_u32_le(&mp, 12);
                self.h0 = self.h0.wrapping_add(t0 & 0x3ffffff);
                self.h1 = self.h1.wrapping_add(((((t1 as u64) << 32 | t0 as u64) >> 26) & 0x3ffffff) as u32);
                self.h2 = self.h2.wrapping_add(((((t2 as u64) << 32 | t1 as u64) >> 20) & 0x3ffffff) as u32);
                self.h3 = self.h3.wrapping_add(((((t3 as u64) << 32 | t2 as u64) >> 14) & 0x3ffffff) as u32);
                self.h4 = self.h4.wrapping_add(t3 >> 8);
            }

            // poly1305_donna_mul
            t[0] = mul32x32(self.h0, self.r0)
                .wrapping_add(mul32x32(self.h1, self.s4))
                .wrapping_add(mul32x32(self.h2, self.s3))
                .wrapping_add(mul32x32(self.h3, self.s2))
                .wrapping_add(mul32x32(self.h4, self.s1));
            t[1] = mul32x32(self.h0, self.r1)
                .wrapping_add(mul32x32(self.h1, self.r0))
                .wrapping_add(mul32x32(self.h2, self.s4))
                .wrapping_add(mul32x32(self.h3, self.s3))
                .wrapping_add(mul32x32(self.h4, self.s2));
            t[2] = mul32x32(self.h0, self.r2)
                .wrapping_add(mul32x32(self.h1, self.r1))
                .wrapping_add(mul32x32(self.h2, self.r0))
                .wrapping_add(mul32x32(self.h3, self.s4))
                .wrapping_add(mul32x32(self.h4, self.s3));
            t[3] = mul32x32(self.h0, self.r3)
                .wrapping_add(mul32x32(self.h1, self.r2))
                .wrapping_add(mul32x32(self.h2, self.r1))
                .wrapping_add(mul32x32(self.h3, self.r0))
                .wrapping_add(mul32x32(self.h4, self.s4));
            t[4] = mul32x32(self.h0, self.r4)
                .wrapping_add(mul32x32(self.h1, self.r3))
                .wrapping_add(mul32x32(self.h2, self.r2))
                .wrapping_add(mul32x32(self.h3, self.r1))
                .wrapping_add(mul32x32(self.h4, self.r0));

            self.h0 = t[0] as u32 & 0x3ffffff;
            let c = t[0] >> 26;
            t[1] = t[1].wrapping_add(c);
            self.h1 = t[1] as u32 & 0x3ffffff;
            let mut b = (t[1] >> 26) as u32;
            t[2] = t[2].wrapping_add(b as u64);
            self.h2 = t[2] as u32 & 0x3ffffff;
            b = (t[2] >> 26) as u32;
            t[3] = t[3].wrapping_add(b as u64);
            self.h3 = t[3] as u32 & 0x3ffffff;
            b = (t[3] >> 26) as u32;
            t[4] = t[4].wrapping_add(b as u64);
            self.h4 = t[4] as u32 & 0x3ffffff;
            b = (t[4] >> 26) as u32;
            self.h0 = self.h0.wrapping_add(b.wrapping_mul(5));
        }
    }

    pub(super) fn init(&mut self, key: &[u8; 32]) {
        let mut t0 = load_u32_le(key, 0);
        let mut t1 = load_u32_le(key, 4);
        let mut t2 = load_u32_le(key, 8);
        let mut t3 = load_u32_le(key, 12);
        self.r0 = t0 & 0x3ffffff;
        t0 >>= 26;
        t0 |= t1 << 6;
        self.r1 = t0 & 0x3ffff03;
        t1 >>= 20;
        t1 |= t2 << 12;
        self.r2 = t1 & 0x3ffc0ff;
        t2 >>= 14;
        t2 |= t3 << 18;
        self.r3 = t2 & 0x3f03fff;
        t3 >>= 8;
        self.r4 = t3 & 0x00fffff;
        self.s1 = self.r1.wrapping_mul(5);
        self.s2 = self.r2.wrapping_mul(5);
        self.s3 = self.r3.wrapping_mul(5);
        self.s4 = self.r4.wrapping_mul(5);
        (self.h0, self.h1, self.h2, self.h3, self.h4) = (0, 0, 0, 0, 0);
        self.buf_used = 0;
        self.key.copy_from_slice(&key[16..]);
    }

    pub(super) fn update(&mut self, mut in_: &[u8]) {
        if in_.is_empty() {
            return;
        }
        if self.buf_used != 0 {
            let mut todo = 16 - self.buf_used;
            if todo > in_.len() {
                todo = in_.len();
            }
            self.buf[self.buf_used..self.buf_used + todo].copy_from_slice(&in_[..todo]);
            self.buf_used += todo;
            in_ = &in_[todo..];
            if self.buf_used == 16 {
                let buf = self.buf;
                self.update_blocks(&buf);
                self.buf_used = 0;
            }
        }
        if in_.len() >= 16 {
            let todo = in_.len() & !15;
            self.update_blocks(&in_[..todo]);
            in_ = &in_[todo..];
        }
        if !in_.is_empty() {
            self.buf[..in_.len()].copy_from_slice(in_);
            self.buf_used = in_.len();
        }
    }

    pub(super) fn finish(&mut self, mac: &mut [u8; 16]) {
        if self.buf_used != 0 {
            let buf = self.buf;
            self.update_blocks(&buf[..self.buf_used]);
        }
        let mut b = self.h0 >> 26;
        self.h0 &= 0x3ffffff;
        self.h1 = self.h1.wrapping_add(b);
        b = self.h1 >> 26;
        self.h1 &= 0x3ffffff;
        self.h2 = self.h2.wrapping_add(b);
        b = self.h2 >> 26;
        self.h2 &= 0x3ffffff;
        self.h3 = self.h3.wrapping_add(b);
        b = self.h3 >> 26;
        self.h3 &= 0x3ffffff;
        self.h4 = self.h4.wrapping_add(b);
        b = self.h4 >> 26;
        self.h4 &= 0x3ffffff;
        self.h0 = self.h0.wrapping_add(b.wrapping_mul(5));
        let mut g0 = self.h0.wrapping_add(5);
        b = g0 >> 26;
        g0 &= 0x3ffffff;
        let mut g1 = self.h1.wrapping_add(b);
        b = g1 >> 26;
        g1 &= 0x3ffffff;
        let mut g2 = self.h2.wrapping_add(b);
        b = g2 >> 26;
        g2 &= 0x3ffffff;
        let mut g3 = self.h3.wrapping_add(b);
        b = g3 >> 26;
        g3 &= 0x3ffffff;
        let g4 = self.h4.wrapping_add(b).wrapping_sub(1 << 26);
        b = (g4 >> 31).wrapping_sub(1);
        let nb = !b;
        self.h0 = self.h0 & nb | g0 & b;
        self.h1 = self.h1 & nb | g1 & b;
        self.h2 = self.h2 & nb | g2 & b;
        self.h3 = self.h3 & nb | g3 & b;
        self.h4 = self.h4 & nb | g4 & b;
        let f0 = ((self.h0 | self.h1 << 26) as u64).wrapping_add(load_u32_le(&self.key, 0) as u64);
        let mut f1 = ((self.h1 >> 6 | self.h2 << 20) as u64).wrapping_add(load_u32_le(&self.key, 4) as u64);
        let mut f2 = ((self.h2 >> 12 | self.h3 << 14) as u64).wrapping_add(load_u32_le(&self.key, 8) as u64);
        let mut f3 = ((self.h3 >> 18 | self.h4 << 8) as u64).wrapping_add(load_u32_le(&self.key, 12) as u64);
        mac[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        f1 = f1.wrapping_add(f0 >> 32);
        mac[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        f2 = f2.wrapping_add(f1 >> 32);
        mac[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        f3 = f3.wrapping_add(f2 >> 32);
        mac[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    }
}
