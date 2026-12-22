// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_data_reader.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::ops::{Deref, DerefMut};

use super::*;
use crate::internal::quiche::common;

pub(super) struct QuicDataReader<'a>(common::DataReader<'a>);

impl<'a> Deref for QuicDataReader<'a> {
    type Target = common::DataReader<'a>;
    fn deref(&self) -> &common::DataReader<'a> {
        &self.0
    }
}

impl<'a> DerefMut for QuicDataReader<'a> {
    fn deref_mut(&mut self) -> &mut common::DataReader<'a> {
        &mut self.0
    }
}

impl<'a> QuicDataReader<'a> {
    pub(super) fn new(data: &'a [u8]) -> QuicDataReader<'a> {
        QuicDataReader(common::DataReader::new(data))
    }

    pub(super) fn read_u_float16(&mut self, result: &mut u64) -> bool {
        let mut value = 0u16;
        if !self.read_uint16(&mut value) {
            return false;
        }
        *result = value as u64;
        if *result < 1 << U_FLOAT16_MANTISSA_EFFECTIVE_BITS {
            return true;
        }
        let mut exponent = value >> U_FLOAT16_MANTISSA_BITS;
        exponent -= 1;
        *result -= (exponent as u64) << U_FLOAT16_MANTISSA_BITS;
        *result <<= exponent;
        true
    }

    pub(super) fn read_connection_id(&mut self, id: &mut ConnectionID, length: u8) -> bool {
        if length == 0 {
            *id = ConnectionID::default();
            return true;
        }
        if self.bytes_remaining() < length as usize {
            return false;
        }
        let mut data: &[u8] = &[];
        if !self.read_string_piece(&mut data, length as u64) {
            return false;
        }
        *id = ConnectionID::new(data);
        true
    }

    pub(super) fn read_length_prefixed_connection_id(&mut self, id: &mut ConnectionID) -> bool {
        let mut connection_id_length = 0u8;
        if !self.read_uint8(&mut connection_id_length) {
            return false;
        }
        self.read_connection_id(id, connection_id_length)
    }
}
