// Copyright 2016 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/bytestring/asn1_compat.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// The legacy advancing output pointer (`uint8_t **outp`) of the i2d functions.
pub enum I2DOutput<'a> {
    /// `*outp` is NULL. Replaced by `Allocated`.
    Null,
    /// `*outp` points to the caller's buffer, which is written to and advanced past the
    /// output. Panics if it is too short.
    Buffer(&'a mut [u8]),
    /// `*outp` points to the start of a newly allocated buffer.
    Allocated(Vec<u8>),
}

impl CBB {
    /// FinishI2D returns the length of the output, or -1 on error. `outp` is `None` to
    /// query the length only.
    pub fn finish_i2d(&mut self, outp: Option<&mut I2DOutput<'_>>) -> i32 {
        let mut der = Vec::new();
        if !self.finish(&mut der) {
            return -1;
        }
        if der.len() > i32::MAX as usize {
            return -1;
        }
        let der_len = der.len() as i32;
        if let Some(outp) = outp {
            match outp {
                I2DOutput::Null => *outp = I2DOutput::Allocated(der),
                I2DOutput::Buffer(buf) => {
                    let (head, tail) = std::mem::take(buf).split_at_mut(der.len());
                    head.copy_from_slice(&der);
                    *buf = tail;
                }
                I2DOutput::Allocated(buf) => {
                    buf[..der.len()].copy_from_slice(&der);
                    buf.drain(..der.len());
                }
            }
        }
        der_len
    }
}
