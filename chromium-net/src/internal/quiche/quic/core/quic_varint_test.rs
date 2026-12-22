// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of internal/quiche/quic/core/quic_varint_test.go (naiveproxy-go e610e492).

use std::io::Read;

use super::*;
use crate::internal::quiche::common;

/// read_var_int reads a single VarInt62 from an ordered QUIC stream without
/// reading ahead. A partial value at stream EOF is reported as unexpected EOF.
pub(super) fn read_var_int(stream: &mut dyn Read) -> Result<u64, QuicError> {
    let mut b = [0u8; 8];
    if stream.read(&mut b[..1]).unwrap() == 0 {
        return Err(QuicError::Eof);
    }
    let n = common::DataReader::new(&b).peek_var_int62_length();
    if n > 1 {
        stream.read_exact(&mut b[1..n]).map_err(|_| QuicError::UnexpectedEof)?;
    }
    let mut value = 0;
    common::DataReader::new(&b).read_var_int62(&mut value);
    Ok(value)
}

/// write_var_int appends a VarInt62 to dst. If value exceeds 62 bits it returns None.
pub(super) fn write_var_int(mut dst: Vec<u8>, value: u64) -> Option<Vec<u8>> {
    let mut b = [0u8; 8];
    let mut w = common::DataWriter::new(&mut b);
    if !w.write_var_int62(value) {
        return None;
    }
    dst.extend_from_slice(w.data());
    Some(dst)
}
