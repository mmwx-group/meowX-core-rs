//! Snell v6 default-mode profile, derived once from a node's password.
use blake2::{digest::consts::U32, Blake2b, Digest};
use std::time::Duration;
pub(super) const MAX_PREFIX: usize = 128;
const GAMMA: u64 = 0x9e3779b97f4a7c15;
const MUL: u64 = 0xd6e8feb86659fd93;
const SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18, 0xc0, 0x6e,
    0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];
const BITS: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
    0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
    0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
    0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
    0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
    0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
];
fn mix64(mut v: u64) -> u64 {
    v = (v ^ (v >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    v = (v ^ (v >> 27)).wrapping_mul(0x94d049bb133111eb);
    v ^ (v >> 31)
}
fn prf(ns: u64, label: u32, seq: u32, b: usize) -> u32 {
    let v = ns
        ^ (b as u64)
            .wrapping_mul(0x589965cc75374cc3)
            .wrapping_add(0x33a213ec50ffe2e9)
        ^ (label as u64).wrapping_mul(GAMMA)
        ^ (seq as u64)
            .wrapping_mul(0xe7037ed1a0b428db)
            .wrapping_add(0x8f3907f7b2b80c35);
    let v = mix64(v);
    (v ^ (v >> 32)) as u32
}
pub struct Profile {
    namespaces: [u64; 7],
    pub salt_len: usize,
    positions: [usize; 16],
    mask: [u8; 16],
    prefix: (usize, usize),
    pad: (usize, usize),
    buckets: [usize; 8],
    sequence: [usize; 8],
    initial: usize,
    maximum: usize,
    chunk_buckets: [usize; 8],
}
impl Profile {
    pub fn new(psk: &str) -> Self {
        let digest = Blake2b::<U32>::new()
            .chain_update(SEED)
            .chain_update(psk.as_bytes())
            .finalize();
        let word = |i: usize| u64::from_le_bytes(digest[i * 8..i * 8 + 8].try_into().unwrap());
        let base = word(0)
            ^ word(1).wrapping_add(GAMMA)
            ^ word(2).rotate_left(17)
            ^ word(3).rotate_right(11);
        let make = |label: u64, seed: u64| {
            mix64(label.wrapping_mul(MUL) ^ seed.wrapping_add(0xa0761d6478bd642f) ^ base)
        };
        let mut p = Self {
            namespaces: [
                make(5, 0xb46c2e7d9a1538f1),
                make(0, 0x5d9217c083e64ab9),
                make(2, 0xa71f0c54d8396e2b),
                make(3, 0x3e8a91b52740f6cd),
                make(16, 0xc9f4260b7d1e835a),
                make(21, 0x62d0b5e19c4a783f),
                make(28, 0x917b3c48e6a205d4),
            ],
            salt_len: 0,
            positions: [0; 16],
            mask: [0; 16],
            prefix: (0, 0),
            pad: (0, 0),
            buckets: [0; 8],
            sequence: [0; 8],
            initial: 0,
            maximum: 0,
            chunk_buckets: [0; 8],
        };
        let range = |domain, lo, hi| {
            let a = p.pick(14, domain, lo, hi);
            (a, (a + p.pick(15, domain, 16, 160)).min(MAX_PREFIX))
        };
        let (lo, hi) = range(0x7053, 16, 96);
        p.prefix = range(0, 8, 80);
        p.salt_len = 16 + p.pick(33, 0x7053, lo, hi);
        let mut perm: Vec<_> = (0..p.salt_len).collect();
        let salt_ns = p.namespaces[3];
        for round in 0..p.pick(17, 0x51a7, 1, 4) {
            for i in 0..perm.len() {
                let j = i + prf(salt_ns ^ 0xdaa66d2c7ddf743f, 0, 0x51a7 + round as u32, i) as usize
                    % (perm.len() - i);
                perm.swap(i, j);
            }
        }
        p.positions.copy_from_slice(&perm[..16]);
        let stride = p.pick(18, 0x51a7, 17, 251);
        p.mask = std::array::from_fn(|i| (i * stride) as u8 ^ prf(salt_ns, 2, 0x51a7, i) as u8);
        let lo = p.pick(7, 0, 24, 160);
        p.pad = (lo, (lo + p.pick(8, 0, 160, 960)).min(730));
        p.buckets = std::array::from_fn(|i| p.pick(30, i, 320, 1460));
        p.sequence = std::array::from_fn(|i| p.pick(31, i, 360, 1460));
        p.initial = p.pick(22, 0, 512, 1460);
        p.maximum = p.pick(23, 0, 8192, 16383);
        p.chunk_buckets = std::array::from_fn(|i| p.pick(26, i, 4096, p.maximum));
        p
    }
    fn ns(&self, label: u32) -> u64 {
        self.namespaces[match label {
            0 | 1 | 14 | 15 | 33 | 34 => 1,
            2 => 2,
            3 | 16..=20 => 4,
            21..=26 | 38 | 39 => 5,
            28..=32 | 35..=37 => 6,
            _ => 0,
        }]
    }
    fn raw(&self, label: u32, seq: u32, b: usize) -> usize {
        prf(self.ns(label), label, seq, b) as usize
    }
    fn pick(&self, label: u32, b: usize, lo: usize, hi: usize) -> usize {
        lo + self.raw(label, 0, b) % (hi - lo + 1)
    }
    pub fn salt(&self, block: &[u8]) -> [u8; 16] {
        std::array::from_fn(|i| block[self.positions[i]] ^ self.mask[i])
    }
    pub fn salt_block(&self, salt: &[u8; 16]) -> Vec<u8> {
        let mut block = vec![0; self.salt_len];
        self.fill(u32::MAX, &mut block);
        for (i, b) in salt.iter().enumerate() {
            block[self.positions[i]] = *b ^ self.mask[i];
        }
        block
    }
    pub fn prefix(&self, seq: u32) -> usize {
        self.prefix.0 + self.raw(33, seq, 0) % (self.prefix.1 - self.prefix.0 + 1)
    }
    pub fn mix(&self, seq: u32, pad: &mut [u8], body: &mut [u8]) {
        let count = pad.len().min(body.len());
        let mode = self.raw(16, 0, 0) % 3;
        for round in 0..self.pick(17, 0, 1, 3) {
            if mode == 1 {
                let size = self.pick(20, 0, 8, 64);
                let mut start = (round % 2) * size;
                while start + size <= count {
                    pad[start..start + size].swap_with_slice(&mut body[start..start + size]);
                    start += 2 * size;
                }
            } else {
                let step = self.pick(18, 0, 2, 13) + round % 3;
                let off = self.pick(19, 0, 0, 15)
                    + if mode == 2 {
                        self.raw(3, seq, round)
                    } else {
                        0
                    };
                for i in (off % step..count).step_by(step) {
                    std::mem::swap(&mut pad[i], &mut body[i]);
                }
            }
        }
    }
    fn fill_bytes(&self, label: u32, seq: u32, buf: &mut [u8]) {
        let mut state = self.ns(label)
            ^ (seq as u64)
                .wrapping_mul(MUL)
                .wrapping_add(0xb57de1f3f82cb33f)
            ^ (label as u64).wrapping_mul(0xa24baed4963ee407)
            ^ (buf.len() as u64)
                .wrapping_mul(0x165667b19e3779f9)
                .wrapping_add(0x0d4cd3e7b14a36d7);
        for part in buf.chunks_mut(8) {
            state = state.wrapping_add(GAMMA);
            part.copy_from_slice(&mix64(state).to_le_bytes()[..part.len()]);
        }
    }
    pub fn fill(&self, seq: u32, out: &mut [u8]) {
        self.fill_bytes(0, seq, out);
        match self.raw(6, 0, 0) & 3 {
            0 => {
                let lo = self.pick(12, 0, 24, 41);
                let hi = self.pick(13, 0, 58, 76);
                let row = (((lo + self.raw(1, seq, 0) % (hi - lo + 1)) * 8 + 50) / 100).clamp(1, 7);
                for (i, b) in out.iter_mut().enumerate() {
                    let v = *b;
                    let raw = v.wrapping_add(i as u8);
                    *b = BITS[row * 16 + ((raw ^ v) & 15) as usize]
                        .rotate_left(((raw ^ (v >> 4)) & 7) as u32);
                }
            }
            1 => {
                let a = self.pick(6, 1, 24, 128);
                let b = self.pick(6, 2, 16, 96);
                let c = self.pick(6, 3, 16, 96);
                for (i, v) in out.iter_mut().enumerate() {
                    let pick = (*v as usize) % (a + b + c);
                    *v = if pick < a {
                        32 + v.wrapping_add(i as u8) % 95
                    } else if pick < a + b {
                        128 + (*v ^ i as u8) % 64
                    } else {
                        192 + v.wrapping_add((7 * i) as u8) % 64
                    };
                }
            }
            2 => {
                let g = self.pick(6, 4, 0, 9);
                for (i, v) in out.iter_mut().enumerate() {
                    *v = ((*v as usize + ((i & 3) << 4) + 48) & 240
                        | ((*v as usize & 15) + g + (i & 1)) % 10) as u8;
                }
            }
            _ => {
                let g = self.pick(6, 5, 1, 8);
                let period = self.pick(6, 6, 7, 23);
                let mut motif = [0; 32];
                self.fill_bytes(2, seq, &mut motif);
                for (i, v) in out.iter_mut().enumerate() {
                    let offset = i % period;
                    if offset < period - 3 {
                        *v = ((g + 3) * i) as u8 ^ motif[i % (4 * g) % 32]
                    } else if offset < period - 1 {
                        *v = 48 | (*v % 10);
                    }
                }
            }
        }
    }
    pub fn padding(&self, seq: u32, n: usize, prefix: usize) -> usize {
        let mut pad = 0;
        let max = self.pad.1;
        if (seq as usize) < self.pick(9, 0, 2, 8)
            || (n > 0 && n <= self.pick(11, 0, 96, 768))
            || seq as usize % self.pick(10, 0, 2, 11) == 0
        {
            pad = self.pad.0 + self.raw(34, seq, n) % (max - self.pad.0 + 1);
        }
        let frame = if seq == 0 { self.salt_len } else { 0 }
            + prefix
            + 23
            + pad
            + n
            + if n > 0 { 16 } else { 0 };
        if frame < 1460 {
            let mut target = if (seq as usize) < self.pick(29, 0, 4, 8) {
                self.sequence[seq as usize]
            } else {
                self.buckets[self.raw(35, seq, frame) % 8]
            };
            if self.raw(28, 0, 0) % 3 == 2 {
                let jitter = self.pick(32, 0, 8, 96);
                target = (target + self.raw(36, seq, 0) % (2 * jitter + 1))
                    .saturating_sub(jitter)
                    .max(1);
            }
            let spread = (frame * self.pick(28, 0x504c, 8, 48) / 100).min(730);
            if self.raw(35, seq, spread) & 1 == 0 {
                target += spread
            } else if target > spread / 2 {
                target -= spread / 2;
            }
            while target < frame {
                let next = self.buckets[self.raw(37, seq, target) % 8];
                target = if next > target { next } else { target + max };
            }
            pad += (target - frame).min(730);
        }
        if seq == 0 {
            let wire = if n > 0 { n + 55 } else { 39 };
            let threshold = ((wire * 25).div_ceil(75)).max(192);
            pad = pad.max(
                threshold
                    .saturating_sub(self.salt_len - 16 + prefix)
                    .min(max + 730),
            );
        }
        pad.min(65535)
    }
    pub fn chunk(&self, seq: u32, window: &mut usize, gap: Duration) -> usize {
        if *window == 0 || gap.as_secs() > self.pick(27, 0, 12, 90) as u64 {
            *window = self.initial;
        }
        let n = match self.raw(21, 0, 0) % 3 {
            1 => self.chunk_buckets[self.raw(38, seq, *window) % 8],
            2 => {
                let j = self.pick(25, 0, 16, 192).min(182);
                (*window + self.raw(39, seq, *window) % (2 * j + 1)).saturating_sub(j)
            }
            _ => *window,
        }
        .clamp(64, self.maximum);
        *window = (*window + self.pick(24, 0, 1024, 4096).min(2920)).min(self.maximum);
        if seq == 0 {
            n.min(self.pick(22, 0xf17c, 256, 768).min(self.initial))
        } else {
            n
        }
    }
}
