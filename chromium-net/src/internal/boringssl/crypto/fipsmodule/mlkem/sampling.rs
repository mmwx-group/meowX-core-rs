// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/mlkem/mlkem.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::fipsmodule::keccak::{self, Config};

fn prf(out: &mut [u8], r#in: &[u8; 33]) {
    keccak::keccak(out, r#in, Config::SHAKE256);
}

fn prf_x2(outs: [&mut [u8]; 2], ins: [&[u8; 33]; 2]) {
    keccak::short_x2(outs, [ins[0], ins[1]], Config::SHAKE256);
}

// Section 4.1
pub(super) fn hash_h(out: &mut [u8; 32], r#in: &[u8]) {
    keccak::keccak(out, r#in, Config::SHA3_256);
}

pub(super) fn hash_g(out: &mut [u8; 64], r#in: &[u8]) {
    keccak::keccak(out, r#in, Config::SHA3_512);
}

// This is called `J` in the spec.
pub(super) fn kdf(out: &mut [u8; SHARED_SECRET_BYTES], failure_secret: &[u8; 32], ciphertext: &[u8]) {
    let mut st = keccak::State::new();
    st.init(Config::SHAKE256);
    st.absorb(failure_secret);
    st.absorb(ciphertext);
    st.squeeze(out);
}

fn scalar_from_keccak_block_vartime(out: &mut Scalar, done: &mut usize, block: &[u8; 168]) {
    let mut i = 0;
    while i < 168 && *done < DEGREE {
        let d1 = block[i] as u16 + 256 * (block[i + 1] % 16) as u16;
        let d2 = (block[i + 1] / 16) as u16 + 16 * block[i + 2] as u16;
        if d1 < PRIME {
            out[*done] = d1;
            *done += 1;
        }
        if d2 < PRIME && *done < DEGREE {
            out[*done] = d2;
            *done += 1;
        }
        i += 3;
    }
}

// Algorithm 7 from the spec. Rejection samples a Keccak stream to get
// uniformly distributed elements. This is used for matrix expansion and only
// operates on public inputs.
fn scalar_from_keccak_vartime(out: &mut Scalar, state: &mut keccak::State) {
    let mut done = 0;
    while done < DEGREE {
        let mut block = [0u8; 168];
        state.squeeze(&mut block);
        scalar_from_keccak_block_vartime(out, &mut done, &block);
    }
}

fn scalar_from_keccak_vartime_x2(out: [&mut Scalar; 2], state: &mut [keccak::State; 2]) {
    let mut done = [0usize; 2];
    while done[0] < DEGREE || done[1] < DEGREE {
        let mut block = [[0u8; 168]; 2];
        let [block0, block1] = &mut block;
        keccak::squeeze_x2(state, [block0, block1]);
        scalar_from_keccak_block_vartime(out[0], &mut done[0], &block[0]);
        scalar_from_keccak_block_vartime(out[1], &mut done[1], &block[1]);
    }
}

fn scalar_centered_binomial_distribution_eta2(out: &mut Scalar, entropy: &[u8; 128]) {
    for i in (0..DEGREE).step_by(2) {
        let mut b = entropy[i / 2];

        let mut value = ((b & 1) + ((b >> 1) & 1)) as u16;
        value = value.wrapping_sub((((b >> 2) & 1) + ((b >> 3) & 1)) as u16);
        // Add `PRIME` if `value` underflowed. See `reduce_once` for a discussion
        // on why the value barrier is omitted. While this could have been written
        // reduce_once(value + PRIME), this is one extra addition and small range
        // of `value` tempts some versions of Clang to emit a branch.
        let mut mask = 0u16.wrapping_sub(value >> 15);
        out[i] = (value.wrapping_add(PRIME) & mask) | (value & !mask);

        b >>= 4;
        value = ((b & 1) + ((b >> 1) & 1)) as u16;
        value = value.wrapping_sub((((b >> 2) & 1) + ((b >> 3) & 1)) as u16);
        // See above.
        mask = 0u16.wrapping_sub(value >> 15);
        out[i + 1] = (value.wrapping_add(PRIME) & mask) | (value & !mask);
    }
}

// Algorithm 8 from the spec, with eta fixed to two and the PRF call
// included. Creates binominally distributed elements by sampling 2*`eta` bits,
// and setting the coefficient to the count of the first bits minus the count of
// the second bits, resulting in a centered binomial distribution. Since eta is
// two this gives -2/2 with a probability of 1/16, -1/1 with probability 1/4,
// and 0 with probability 3/8.
pub(super) fn scalar_centered_binomial_distribution_eta2_with_prf(out: &mut Scalar, input: &[u8; 33]) {
    let mut entropy = [0u8; 128];
    prf(&mut entropy, input);
    scalar_centered_binomial_distribution_eta2(out, &entropy);
}

// scalar_centered_binomial_distribution_eta2_with_prf_x2 computes two blocks
// of scalar_centered_binomial_distribution_eta2_with_prf.
fn scalar_centered_binomial_distribution_eta2_with_prf_x2(out: &mut [Scalar; 2], input: &[u8; 33]) {
    let mut entropy = [[0u8; 128]; 2];
    let mut input1 = *input;
    input1[32] = input1[32].wrapping_add(1); // Counter.
    let [entropy0, entropy1] = &mut entropy;
    let inputs = [input, &input1];
    prf_x2([entropy0, entropy1], inputs);
    for k in 0..2 {
        scalar_centered_binomial_distribution_eta2(&mut out[k], &entropy[k]);
    }
}

// Generates a secret vector by using
// `scalar_centered_binomial_distribution_eta2_with_prf`, using the given seed
// appending and incrementing `counter` for entry of the vector.
pub(super) fn vector_generate_secret_eta2(out: &mut Vector, counter: &mut u8, seed: &[u8]) {
    let mut input = [0u8; 33];
    input[..32].copy_from_slice(seed);
    let mut i = 0;
    while i + 2 <= RANK {
        input[32] = *counter;
        *counter = counter.wrapping_add(2);
        let out = (&mut out[i..i + 2]).try_into().unwrap();
        scalar_centered_binomial_distribution_eta2_with_prf_x2(out, &input);
        i += 2;
    }
    while i < RANK {
        input[32] = *counter;
        *counter = counter.wrapping_add(1);
        scalar_centered_binomial_distribution_eta2_with_prf(&mut out[i], &input);
        i += 1;
    }
}

fn matrix_expand_step(out: &mut Scalar, input: &mut [u8; 34], i: usize) {
    input[32] = (i / RANK) as u8;
    input[33] = (i % RANK) as u8;
    let mut state = keccak::State::new();
    state.init(Config::SHAKE128);
    state.absorb(input);
    scalar_from_keccak_vartime(out, &mut state);
}

fn matrix_expand_step_x2(out: &mut Matrix, input: &mut [u8; 34], i: usize) {
    input[32] = (i / RANK) as u8;
    input[33] = (i % RANK) as u8;
    let mut input1 = [0u8; 34];
    input1[..32].copy_from_slice(&input[..32]);
    input1[32] = ((i + 1) / RANK) as u8;
    input1[33] = ((i + 1) % RANK) as u8;
    let mut state = [keccak::State::new(), keccak::State::new()];
    state[0].init(Config::SHAKE128);
    state[1].init(Config::SHAKE128);
    state[0].absorb(input);
    state[1].absorb(&input1);
    // Element `i` of the flattened matrix is `out[i / RANK][i % RANK]`.
    let (out0, out1) = out.as_flattened_mut()[i..].split_at_mut(1);
    scalar_from_keccak_vartime_x2([&mut out0[0], &mut out1[0]], &mut state);
}

// Expands the matrix of a seed for key generation and for encaps-CPA.
pub(super) fn matrix_expand(out: &mut Matrix, rho: &[u8; 32]) {
    let mut input = [0u8; 34];
    input[..32].copy_from_slice(rho);
    let mut i = 0;
    while i + 2 <= RANK * RANK {
        matrix_expand_step_x2(out, &mut input, i);
        i += 2;
    }
    while i < RANK * RANK {
        matrix_expand_step(&mut out[i / RANK][i % RANK], &mut input, i);
        i += 1;
    }
}
