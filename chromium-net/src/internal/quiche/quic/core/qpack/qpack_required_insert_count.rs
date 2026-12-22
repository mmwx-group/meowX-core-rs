// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/qpack_required_insert_count.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

pub fn encode_required_insert_count(required_insert_count: u64, max_entries: u64) -> u64 {
    if required_insert_count == 0 {
        return 0;
    }
    required_insert_count % (2 * max_entries) + 1
}

/// Go and C++ leave a partial result in `required_insert_count` when some of
/// the checks fail, so the out-parameter is kept.
pub fn decode_required_insert_count(
    encoded_required_insert_count: u64,
    max_entries: u64,
    total_number_of_inserts: u64,
    required_insert_count: &mut u64,
) -> bool {
    if encoded_required_insert_count == 0 {
        *required_insert_count = 0;
        return true;
    }
    if encoded_required_insert_count > 2 * max_entries {
        return false;
    }
    *required_insert_count = encoded_required_insert_count - 1;
    let mut current_wrapped = total_number_of_inserts % (2 * max_entries);
    if current_wrapped >= *required_insert_count + max_entries {
        *required_insert_count += 2 * max_entries;
    } else if current_wrapped + max_entries < *required_insert_count {
        current_wrapped += 2 * max_entries;
    }
    if *required_insert_count > u64::MAX - total_number_of_inserts {
        return false;
    }
    *required_insert_count += total_number_of_inserts;
    if current_wrapped >= *required_insert_count {
        return false;
    }
    *required_insert_count -= current_wrapped;
    true
}
