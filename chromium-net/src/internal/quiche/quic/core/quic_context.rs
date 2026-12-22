// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_context.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base::TimeDelta;

/// A proxy always negotiates RFC v1, independent of the public-header parser.
pub(super) const SUPPORTED_QUIC_VERSION_FOR_PROXYING: ParsedQuicVersion = VERSION_RFC_V1;

pub(super) const QUIC_SESSION_MAX_RECV_WINDOW_SIZE: u64 = 15 * 1024 * 1024;
pub(super) const QUIC_STREAM_MAX_RECV_WINDOW_SIZE: u64 = 6 * 1024 * 1024;
pub(super) const MAX_UNDECRYPTABLE_PACKETS: usize = 100;
pub(super) const IDLE_CONNECTION_TIMEOUT: TimeDelta = TimeDelta::from_seconds(30);
/// QuicParams::reduced_ping_timeout
pub(super) const REDUCED_PING_TIMEOUT: TimeDelta = PING_TIMEOUT;

/// InitializeQuicConfig with the proxy's QuicParams. NaiveProxy sets
/// additional_proxy_packet_length to zero in BuildURLRequestContext.
pub(super) fn initialize_quic_config() -> QuicConfig {
    let mut config = QuicConfig::default();
    config.set_defaults();
    config.set_idle_network_timeout(IDLE_CONNECTION_TIMEOUT);
    config.max_undecryptable_packets = MAX_UNDECRYPTABLE_PACKETS;
    config.set_initial_session_flow_control_window_to_send(QUIC_SESSION_MAX_RECV_WINDOW_SIZE);
    config.set_initial_stream_flow_control_window_to_send(QUIC_STREAM_MAX_RECV_WINDOW_SIZE);
    config
}
