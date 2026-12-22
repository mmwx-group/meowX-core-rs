// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/rand_util.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use std::io::{self, Read};

// `source` is the byte source of the random numbers. `None` is the host
// random source. See rand_bytes.

/// RandUint64 reads a little-endian word as in the reference AArch64 build.
pub fn rand_uint64(source: Option<&mut (dyn Read + '_)>) -> io::Result<u64> {
    let mut number = [0u8; 8];
    rand_bytes(source, &mut number)?;
    Ok(u64::from_le_bytes(number))
}

pub fn rand_int_inclusive(source: Option<&mut (dyn Read + '_)>, min: i32, max: i32) -> io::Result<i32> {
    if min > max {
        panic!("invalid random interval");
    }
    let range_size = (max as u64).wrapping_sub(min as u64).wrapping_add(1);
    // |range| is at most UINT_MAX + 1, so the result of RandGenerator(range)
    // is at most UINT_MAX.  Hence it's safe to cast it from uint64_t to int64_t.
    let value = rand_generator(source, range_size)?;
    let result = (min as i64 + value as i64) as i32;
    Ok(result)
}

pub(super) fn rand_generator(
    mut source: Option<&mut (dyn Read + '_)>,
    range_size: u64,
) -> io::Result<u64> {
    // We must discard random results above this number, as they would
    // make the random generator non-uniform (consider e.g. if
    // MAX_UINT64 was 7 and |range| was 5, then a result of 1 would be twice
    // as likely as a result of 3 or 4).
    let max_acceptable_value = (u64::MAX / range_size) * range_size - 1;
    let mut value;
    loop {
        value = rand_uint64(source.as_deref_mut())?;
        if value <= max_acceptable_value {
            break;
        }
    }
    Ok(value % range_size)
}
