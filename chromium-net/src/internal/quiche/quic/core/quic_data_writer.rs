// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_data_writer.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::ops::{Deref, DerefMut};

use super::*;
use crate::internal::quiche::common;

pub(super) struct QuicDataWriter<'a>(common::DataWriter<'a>);

impl<'a> Deref for QuicDataWriter<'a> {
    type Target = common::DataWriter<'a>;
    fn deref(&self) -> &common::DataWriter<'a> {
        &self.0
    }
}

impl<'a> DerefMut for QuicDataWriter<'a> {
    fn deref_mut(&mut self) -> &mut common::DataWriter<'a> {
        &mut self.0
    }
}

impl<'a> QuicDataWriter<'a> {
    pub(super) fn new(buffer: &'a mut [u8]) -> QuicDataWriter<'a> {
        QuicDataWriter(common::DataWriter::new(buffer))
    }

    pub(super) fn write_u_float16(&mut self, mut value: u64) -> bool {
        let result: u16;
        if value < 1 << U_FLOAT16_MANTISSA_EFFECTIVE_BITS {
            result = value as u16;
        } else if value >= U_FLOAT16_MAX_VALUE {
            result = 0xffff;
        } else {
            let mut exponent = 0u16;
            let mut offset = 16u16;
            while offset > 0 {
                if value >= 1 << (U_FLOAT16_MANTISSA_BITS + offset) {
                    exponent += offset;
                    value >>= offset;
                }
                offset /= 2;
            }
            result = (value + ((exponent as u64) << U_FLOAT16_MANTISSA_BITS)) as u16;
        }
        self.write_uint16(result)
    }

    pub(super) fn write_connection_id(&mut self, id: &ConnectionID) -> bool {
        if id.is_empty() {
            return true;
        }
        self.write_bytes(id.data())
    }

    pub(super) fn write_length_prefixed_connection_id(&mut self, id: &ConnectionID) -> bool {
        id.len() <= 255 && self.write_uint8(id.len() as u8) && self.write_connection_id(id)
    }

    pub(super) fn write_random_bytes(&mut self, random: &QuicheRandom, length: usize) -> bool {
        let Some(dest) = self.begin_write(length) else {
            return false;
        };
        if random.rand_bytes(dest).is_err() {
            return false;
        }
        self.increase_length(length);
        true
    }
}
