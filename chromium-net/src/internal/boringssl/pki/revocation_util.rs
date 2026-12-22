// Copyright 2019 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/revocation_util.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use crate::internal::boringssl::pki::der;

const MIN_VALID_TIME: i64 = -62167219200; // 0000-01-01 00:00:00 UTC
const MAX_VALID_TIME: i64 = 253402300799; // 9999-12-31 23:59:59 UTC

pub fn check_revocation_date_valid(
    this_update: &der::GeneralizedTime,
    next_update: Option<&der::GeneralizedTime>,
    verify_time_epoch_seconds: i64,
    max_age_seconds: Option<i64>,
) -> bool {
    if verify_time_epoch_seconds > MAX_VALID_TIME
        || verify_time_epoch_seconds < MIN_VALID_TIME
        || max_age_seconds.is_some_and(|age| age > MAX_VALID_TIME || age < 0)
    {
        return false;
    }
    let mut verify_time = der::GeneralizedTime::default();
    if !der::encode_posix_time_as_generalized_time(verify_time_epoch_seconds, &mut verify_time) {
        return false;
    }

    if this_update.greater(&verify_time) {
        return false;
    }
    if next_update.is_some_and(|next_update| next_update.less_equal(&verify_time)) {
        return false;
    }
    if let Some(max_age_seconds) = max_age_seconds {
        let mut earliest_this_update = der::GeneralizedTime::default();
        if !der::encode_posix_time_as_generalized_time(verify_time_epoch_seconds - max_age_seconds, &mut earliest_this_update) {
            return false;
        }
        if this_update.less(&earliest_this_update) {
            return false;
        }
    }
    true
}
