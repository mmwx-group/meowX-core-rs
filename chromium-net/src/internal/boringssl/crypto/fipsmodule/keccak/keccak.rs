// Copyright 2023 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/fipsmodule/keccak/keccak.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Implements the Keccak sponge used by ML-DSA and ML-KEM.

/// Config selects a SHA3 or SHAKE variant. cSHAKE uses a separate initializer
/// in BoringSSL and is not used by the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i32)]
pub enum Config {
    SHA3_256 = 0,
    SHA3_512 = 1,
    SHAKE128 = 2,
    SHAKE256 = 3,
    TurboSHAKE128 = 4,
    TurboSHAKE256 = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub(super) enum Phase {
    PhaseAbsorb = 0,
    PhaseSqueeze = 1,
}

/// State is a Keccak sponge. `init` must be called before anything else.
// The state may hold secrets, so it can only be printed or compared (which is
// not constant-time) in tests.
#[derive(Clone)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct State {
    state: [u64; 25],
    pub(super) config: Config,
    pub(super) phase: Phase,
    pub(super) required_out_len: usize,
    pub(super) rate_bytes: usize,
    pub(super) absorb_offset: usize,
    pub(super) squeeze_offset: usize,
}

static ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
    0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

/// keccak_f implements the last `num_rounds` of the Keccak-1600 permutation,
/// i.e. Keccak-p[1600, num_rounds], as described at
/// https://keccak.team/keccak_specs_summary.html. Each lane is represented as a
/// 64-bit value and the 5×5 lanes are stored as an array in row-major order.
fn keccak_f(state: &mut [u64; 25], num_rounds: usize) {
    for round in 24 - num_rounds..24 {
        // θ step
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let next = c[(x + 1) % 5].rotate_left(1);
            let d = c[(x + 4) % 5] ^ next;
            for y in 0..5 {
                state[y * 5 + x] ^= d;
            }
        }

        // ρ and π steps.
        //
        // These steps involve a mapping of the state matrix. Each input point,
        // (x,y), is rotated and written to the point (y, 2x + 3y). In the Keccak
        // pseudo-code a separate array is used because an in-place operation would
        // overwrite some values that are subsequently needed. However, the mapping
        // forms a trail through 24 of the 25 values so we can do it in place with
        // only a single temporary variable.
        //
        // Start with (1, 0). The value here will be mapped and end up at (0, 2).
        // That value will end up at (2, 1), then (1, 2), and so on. After 24
        // steps, 24 of the 25 values have been hit (as this mapping is injective)
        // and the sequence will repeat. All that remains is to handle the element
        // at (0, 0), but the rotation for that element is zero, and it goes to (0,
        // 0), so we can ignore it.
        let mut prev_value = state[1];
        let mut pi_rho_step = |index: usize, rotation: u32| {
            let value = prev_value.rotate_left(rotation);
            prev_value = state[index];
            state[index] = value;
        };
        pi_rho_step(10, 1);
        pi_rho_step(7, 3);
        pi_rho_step(11, 6);
        pi_rho_step(17, 10);
        pi_rho_step(18, 15);
        pi_rho_step(3, 21);
        pi_rho_step(5, 28);
        pi_rho_step(16, 36);
        pi_rho_step(8, 45);
        pi_rho_step(21, 55);
        pi_rho_step(24, 2);
        pi_rho_step(4, 14);
        pi_rho_step(15, 27);
        pi_rho_step(23, 41);
        pi_rho_step(19, 56);
        pi_rho_step(13, 8);
        pi_rho_step(12, 25);
        pi_rho_step(2, 43);
        pi_rho_step(20, 62);
        pi_rho_step(14, 18);
        pi_rho_step(22, 39);
        pi_rho_step(9, 61);
        pi_rho_step(6, 20);
        pi_rho_step(1, 44);

        // χ step
        for y in 0..5 {
            let row = &mut state[5 * y..5 * y + 5];
            let (orig_x0, orig_x1) = (row[0], row[1]);
            row[0] ^= !orig_x1 & row[2];
            row[1] ^= !row[2] & row[3];
            row[2] ^= !row[3] & row[4];
            row[3] ^= !row[4] & orig_x0;
            row[4] ^= !orig_x0 & orig_x1;
        }

        // ι step
        //
        // From https://keccak.team/files/Keccak-reference-3.0.pdf, section
        // 1.2, the round constants are based on the output of a LFSR. Thus, as
        // suggested in the appendix of
        // https://keccak.team/keccak_specs_summary.html, the values are
        // simply encoded here.
        state[0] ^= ROUND_CONSTANTS[round];
    }
}

// The C code uses the vector_size extension here. As in the Go code, keep the
// paired state transitions and run the two independent permutations with scalar
// words.
fn keccak_f_x2(state0: &mut [u64; 25], state1: &mut [u64; 25]) {
    keccak_f(state0, 24);
    keccak_f(state1, 24);
}

impl State {
    /// Returns a zeroed state, like Go's `var s State`. It is unusable until
    /// `init` is called: absorbing and squeezing panic.
    pub fn new() -> State {
        State {
            state: [0; 25],
            config: Config::SHA3_256,
            phase: Phase::PhaseAbsorb,
            required_out_len: 0,
            rate_bytes: 0,
            absorb_offset: 0,
            squeeze_offset: 0,
        }
    }

    /// Prepares the state for absorbing. If the `config` specifies a
    /// fixed-output function, like SHA3-256, then the output must be squeezed in
    /// a single call to `squeeze`. In that case, it is recommended to use
    /// `keccak` if the input can be absorbed in a single call.
    pub fn init(&mut self, config: Config) {
        let capacity;
        let mut required = 0;
        match config {
            Config::SHA3_256 => (capacity, required) = (512 / 8, 32),
            Config::SHA3_512 => (capacity, required) = (1024 / 8, 64),
            Config::SHAKE128 | Config::TurboSHAKE128 => capacity = 256 / 8,
            Config::SHAKE256 | Config::TurboSHAKE256 => capacity = 512 / 8,
        }
        *self = State {
            config,
            phase: Phase::PhaseAbsorb,
            required_out_len: required,
            rate_bytes: 200 - capacity,
            ..State::new()
        };
    }

    fn num_rounds(&self) -> usize {
        if self.config == Config::TurboSHAKE128 || self.config == Config::TurboSHAKE256 {
            return 12;
        }
        24
    }
}

/// keccak hashes `in` and writes `out.len()` bytes of output to `out`. If the
/// `config` specifies a fixed-output function, like SHA3-256, then `out.len()`
/// must be the correct length for that function.
pub fn keccak(out: &mut [u8], r#in: &[u8], config: Config) {
    let mut s = State::new();
    s.init(config);
    if s.required_out_len != 0 && out.len() != s.required_out_len {
        panic!("wrong SHA3 output length");
    }
    s.absorb(r#in);
    s.squeeze(out);
}

/// short_x2 processes equal-length inputs shorter than a full block.
/// Both outputs have the same length, as required by `squeeze_x2`.
pub fn short_x2(outs: [&mut [u8]; 2], ins: [&[u8]; 2], config: Config) {
    if ins[0].len() != ins[1].len() || outs[0].len() != outs[1].len() || config > Config::SHAKE256 {
        panic!("invalid Keccak X2 parameters");
    }
    let mut ctx = [State::new(), State::new()];
    for i in 0..ctx.len() {
        ctx[i].init(config);
        if ctx[i].required_out_len != 0 && outs[i].len() != ctx[i].required_out_len {
            panic!("wrong SHA3 output length");
        }
        if ins[i].len() >= ctx[i].rate_bytes {
            panic!("input too long for Keccak ShortX2");
        }
        ctx[i].absorb(ins[i]);
    }
    squeeze_x2(&mut ctx, outs);
}

impl State {
    fn xor_byte(&mut self, i: usize, v: u8) {
        self.state[i / 8] ^= (v as u64) << (8 * (i % 8));
    }

    /// Absorbs `in`. It is illegal to call this again after `squeeze`.
    pub fn absorb(&mut self, r#in: &[u8]) {
        let mut r#in = r#in;
        if self.phase == Phase::PhaseSqueeze || self.rate_bytes == 0 {
            panic!("invalid Keccak absorb state");
        }
        let rate_words = self.rate_bytes / 8;
        // Absorb partial block.
        if self.absorb_offset != 0 {
            let first = self.rate_bytes - self.absorb_offset;
            let mut i = 0;
            while i < first && i < r#in.len() {
                self.xor_byte(self.absorb_offset + i, r#in[i]);
                i += 1;
            }
            // This input didn't fill the block.
            if first > r#in.len() {
                self.absorb_offset += r#in.len();
                return;
            }
            let num_rounds = self.num_rounds();
            keccak_f(&mut self.state, num_rounds);
            r#in = &r#in[first..];
        }
        // Absorb full blocks.
        while r#in.len() >= self.rate_bytes {
            for i in 0..rate_words {
                self.state[i] ^= u64::from_le_bytes(r#in[8 * i..8 * i + 8].try_into().unwrap());
            }
            let num_rounds = self.num_rounds();
            keccak_f(&mut self.state, num_rounds);
            r#in = &r#in[self.rate_bytes..];
        }
        // Absorb partial block.
        for (i, &b) in r#in.iter().enumerate() {
            self.xor_byte(i, b);
        }
        self.absorb_offset = r#in.len();
    }

    fn terminator(&self) -> u8 {
        match self.config {
            Config::SHA3_256 | Config::SHA3_512 => 0x06,
            Config::SHAKE128 | Config::SHAKE256 | Config::TurboSHAKE128 | Config::TurboSHAKE256 => 0x1f,
        }
    }

    fn finalize(&mut self) {
        self.xor_byte(self.absorb_offset, self.terminator());
        self.xor_byte(self.rate_bytes - 1, 0x80);
        let num_rounds = self.num_rounds();
        keccak_f(&mut self.state, num_rounds);
    }
}

fn finalize_x2(ctx: &mut [State; 2]) {
    for s in ctx.iter_mut() {
        s.xor_byte(s.absorb_offset, s.terminator());
        s.xor_byte(s.rate_bytes - 1, 0x80);
    }
    let [s, other] = ctx;
    keccak_f_x2(&mut s.state, &mut other.state);
}

impl State {
    // Read the state as little-endian bytes on every host.
    fn copy_bytes(&self, out: &mut [u8], offset: usize) {
        for (i, b) in out.iter_mut().enumerate() {
            let off = offset + i;
            *b = (self.state[off / 8] >> (8 * (off % 8))) as u8;
        }
    }

    /// Writes `out.len()` bytes to `out`. If the configuration previously passed
    /// to `init` specifies a fixed-output function, then a single call to
    /// `squeeze` is allowed, where `out.len()` must be the correct length for
    /// that function.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        let mut out = out;
        // The SHA-3 variants must be squeezed in a single call, to confirm that the
        // output length is correct.
        if self.rate_bytes == 0
            || self.required_out_len != 0
                && (self.phase == Phase::PhaseSqueeze || out.len() != self.required_out_len)
        {
            panic!("invalid Keccak squeeze state");
        }
        if self.phase == Phase::PhaseAbsorb {
            self.finalize();
            self.phase = Phase::PhaseSqueeze;
        }
        while !out.is_empty() {
            if self.squeeze_offset == self.rate_bytes {
                let num_rounds = self.num_rounds();
                keccak_f(&mut self.state, num_rounds);
                self.squeeze_offset = 0;
            }
            let remaining = self.rate_bytes - self.squeeze_offset;
            let mut todo = out.len();
            if todo > remaining {
                todo = remaining;
            }
            self.copy_bytes(&mut out[..todo], self.squeeze_offset);
            out = &mut out[todo..];
            self.squeeze_offset += todo;
        }
    }
}

/// squeeze_x2 writes two equal-length results. Both contexts must have the
/// same configuration and have absorbed and squeezed the same byte counts.
pub fn squeeze_x2(ctx: &mut [State; 2], outs: [&mut [u8]; 2]) {
    let mut outs = outs;
    let mut out_len = outs[0].len();
    if out_len != outs[1].len() || ctx[0].rate_bytes == 0 || ctx[0].config > Config::SHAKE256 {
        panic!("invalid Keccak X2 parameters");
    }
    for s in ctx.iter() {
        // The SHA-3 variants must be squeezed in a single call, to confirm that
        // the output length is correct.
        if s.required_out_len != 0 && (s.phase == Phase::PhaseSqueeze || out_len != s.required_out_len) {
            panic!("invalid Keccak X2 squeeze state");
        }
    }
    // These fields are processed in parallel. Everything here uses ctx[0]; at
    // the end changes are mirrored back to ctx[1] just in case.
    if ctx[0].phase != ctx[1].phase
        || ctx[0].config != ctx[1].config
        || ctx[0].absorb_offset != ctx[1].absorb_offset
        || ctx[0].squeeze_offset != ctx[1].squeeze_offset
        || ctx[0].rate_bytes != ctx[1].rate_bytes
    {
        panic!("mismatched Keccak X2 states");
    }
    if ctx[0].phase == Phase::PhaseAbsorb {
        finalize_x2(ctx);
        ctx[0].phase = Phase::PhaseSqueeze;
    }
    while out_len > 0 {
        if ctx[0].squeeze_offset == ctx[0].rate_bytes {
            let [s, other] = ctx;
            keccak_f_x2(&mut s.state, &mut other.state);
            ctx[0].squeeze_offset = 0;
        }
        let remaining = ctx[0].rate_bytes - ctx[0].squeeze_offset;
        let mut todo = out_len;
        if todo > remaining {
            todo = remaining;
        }
        for i in 0..ctx.len() {
            let (out, rest) = std::mem::take(&mut outs[i]).split_at_mut(todo);
            ctx[i].copy_bytes(out, ctx[0].squeeze_offset);
            outs[i] = rest;
        }
        out_len -= todo;
        ctx[0].squeeze_offset += todo;
    }
    ctx[1].phase = ctx[0].phase;
    ctx[1].config = ctx[0].config;
    ctx[1].absorb_offset = ctx[0].absorb_offset;
    ctx[1].squeeze_offset = ctx[0].squeeze_offset;
    ctx[1].rate_bytes = ctx[0].rate_bytes;
}
