// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_network_session.cc and net/tools/naive/naive_proxy_bin.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::quiche::http2::decoder::SettingsParameter;
use crate::internal::quiche::http2::SettingsMap;

const MAX_BANDWIDTH_MBPS: i32 = 125;
const TYPICAL_RTT_SECOND: f64 = 0.256;
pub(super) const MAX_BDP_MB: i32 = (MAX_BANDWIDTH_MBPS as f64 * TYPICAL_RTT_SECOND) as i32;
pub(super) const TYPICAL_WINDOW: i32 = MAX_BDP_MB * 2 * 1024 * 1024;
pub(super) const SESSION_MAX_RECV_WINDOW_SIZE: i32 = TYPICAL_WINDOW * 2;
pub(super) const STREAM_MAX_RECV_WINDOW_SIZE: i32 = TYPICAL_WINDOW;

// Go folds the product exactly; here it goes through f64.
const _: () = assert!(MAX_BDP_MB == 32);

pub(super) const SPDY_STREAM_MAX_RECV_WINDOW_SIZE: u32 = 6 * 1024 * 1024;
pub(super) const SPDY_DISABLE_PUSH: u32 = 0;
pub(super) const MAX_HEADER_TABLE_SIZE: u32 = 64 * 1024;
pub(super) const MAX_HEADER_LIST_SIZE: u32 = 256 * 1024;

pub(super) fn add_default_http2_settings(mut settings: SettingsMap) -> SettingsMap {
    settings.insert(SettingsParameter::ENABLE_PUSH, SPDY_DISABLE_PUSH);
    settings
        .entry(SettingsParameter::HEADER_TABLE_SIZE)
        .or_insert(MAX_HEADER_TABLE_SIZE);
    settings
        .entry(SettingsParameter::INITIAL_WINDOW_SIZE)
        .or_insert(SPDY_STREAM_MAX_RECV_WINDOW_SIZE);
    settings
        .entry(SettingsParameter::MAX_HEADER_LIST_SIZE)
        .or_insert(MAX_HEADER_LIST_SIZE);
    settings
}
