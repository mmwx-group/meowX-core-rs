// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/load_states_list.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// Load states exposed by the nested connect jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(i32)]
pub enum LoadState {
    #[default]
    LoadStateIdle = 0,
    LoadStateEstablishingProxyTunnel = 9,
    LoadStateResolvingHost = 10,
    LoadStateConnecting = 11,
    LoadStateSSLHandshake = 12,
}
