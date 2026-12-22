// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of quiche/quic/core/crypto/tls_client_connection.cc and
// tls_connection.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::boringssl::ssl as bssl;

/// TlsConnection::CreateSslCtx. The QUIC method is attached to each
/// connection when the handshaker supplies its callbacks.
pub(super) fn create_quic_ssl_ctx(no_aes_hardware: bool) -> Option<bssl::Context> {
    let mut config = bssl::new_context(no_aes_hardware).ok()?;
    let _ = config.set_min_proto_version(bssl::TLS13);
    let _ = config.set_max_proto_version(bssl::TLS13);
    Some(config)
}

/// TlsClientConnection::CreateSslCtx. The handshaker binds verification,
/// client certificate and session callbacks on each connection.
pub(super) fn create_client_ssl_ctx(no_aes_hardware: bool) -> Option<bssl::Context> {
    let mut config = create_quic_ssl_ctx(no_aes_hardware)?;
    config.reverify_on_resume = true;
    config.enable_early_data = true;
    Some(config)
}
