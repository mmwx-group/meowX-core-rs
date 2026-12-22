// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/socket_pool_additional_capacity.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SocketPoolExpandability {
    Uncapped,
    Capped,
}

/// The proxy pool uses CreateEmpty, or Create(256*8) if randomization is
/// enabled. The latter rejects capacities over 256, so capacity is always
/// zero. The common allocation and release tests then cover every case.
pub(super) fn next_expandability_common_impl(
    sockets_in_use: i64,
    socket_soft_cap: i64,
) -> SocketPoolExpandability {
    if socket_soft_cap as u64 > u16::MAX as u64 {
        return SocketPoolExpandability::Capped;
    }
    if sockets_in_use as u64 > u16::MAX as u64 {
        return SocketPoolExpandability::Capped;
    }
    if sockets_in_use > socket_soft_cap {
        // LOAD_IGNORE_LIMITS may push this pool above the cap.
        return SocketPoolExpandability::Capped;
    }
    if sockets_in_use < socket_soft_cap {
        return SocketPoolExpandability::Uncapped;
    }
    SocketPoolExpandability::Capped
}
