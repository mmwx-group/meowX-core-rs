// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/common/quiche_random.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::io::{self, Read};
use std::rc::Rc;

use super::*;
use crate::internal::boringssl::crypto::internal::rand_bytes;

/// The host's entropy source (crypto/rand.Reader in Go).
pub struct HostRandom;

impl Read for HostRandom {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        rand_bytes(dst);
        Ok(dst.len())
    }
}

/// The C++ runtime stores xoshiro256++ state per thread. Sessions may live on
/// different threads, so each connection owns its state. All unpredictable
/// protocol values, including the initial server ID, still use the host source.
pub(super) struct QuicheRandom {
    pub(super) secure: RefCell<Box<dyn Read>>,
    pub(super) state: Cell<[u64; 4]>,
}

impl QuicheRandom {
    pub(super) fn new(src: Option<Box<dyn Read>>) -> Result<Rc<QuicheRandom>, QuicError> {
        let q = QuicheRandom {
            secure: RefCell::new(src.unwrap_or_else(|| Box::new(HostRandom))),
            state: Cell::new([0; 4]),
        };
        let mut state = [0u64; 4];
        for v in &mut state {
            *v = q.xoshiro256_initialize_rng_state_member()?;
        }
        q.state.set(state);
        Ok(Rc::new(q))
    }

    pub(super) fn rand_bytes(&self, dst: &mut [u8]) -> Result<(), QuicError> {
        self.secure.borrow_mut().read_exact(dst).map_err(|_| QuicError::UnexpectedEof)
    }

    pub(super) fn rand_uint64(&self) -> Result<u64, QuicError> {
        let mut b = [0u8; 8];
        self.rand_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    pub(super) fn xoshiro256_initialize_rng_state_member(&self) -> Result<u64, QuicError> {
        self.rand_uint64()
    }

    pub(super) fn xoshiro256_plus_plus(&self) -> u64 {
        let mut rng_state = self.state.get();
        let result = rng_state[0].wrapping_add(rng_state[3]).rotate_left(23).wrapping_add(rng_state[0]);
        let t = rng_state[1] << 17;
        rng_state[2] ^= rng_state[0];
        rng_state[3] ^= rng_state[1];
        rng_state[1] ^= rng_state[2];
        rng_state[0] ^= rng_state[3];
        rng_state[2] ^= t;
        rng_state[3] = rng_state[3].rotate_left(45);
        self.state.set(rng_state);
        result
    }

    pub(super) fn insecure_rand_bytes(&self, mut data: &mut [u8]) {
        while data.len() >= 8 {
            let random_bytes64 = self.xoshiro256_plus_plus();
            data[..8].copy_from_slice(&random_bytes64.to_le_bytes());
            data = &mut data[8..];
        }
        if !data.is_empty() {
            let tail = self.xoshiro256_plus_plus().to_le_bytes();
            let n = data.len();
            data.copy_from_slice(&tail[..n]);
        }
    }

    pub(super) fn insecure_rand_uint64(&self) -> u64 {
        self.xoshiro256_plus_plus()
    }
}
