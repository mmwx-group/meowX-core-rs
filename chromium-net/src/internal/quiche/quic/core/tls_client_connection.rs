// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/crypto/{tls_connection,tls_client_connection}.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::{Rc, Weak};

use super::*;
use crate::internal::boringssl::ssl;

/// The SSL object is created with the crypto stream. SNI, ALPN, transport
/// parameters and session lookup wait for TlsClientHandshaker::CryptoConnect.
/// The handshaker holds the result, together with its SSLConfig.
pub(super) fn construct_tls_client_connection(
    ctx: Rc<ssl::Context>,
    delegate: Weak<TLSClientHandshaker>,
    callbacks: Rc<dyn ssl::QUICMethod>,
) -> Result<ssl::QUICConn, ssl::Error> {
    let mut conn = ssl::new_quic_client(ctx, callbacks)?;
    conn.set_shed_handshake_config(true);

    // The shared SSL_CTX has no per-connection data. Bind the callbacks
    // that find the delegate via ConnectionFromSsl in TlsClientConnection.
    if let Some(config) = conn.config_mut() {
        let h = delegate.clone();
        config.verify_peer =
            Some(Rc::new(move |chain: &[Vec<u8>], ocsp: &[u8], scts: &[u8], ech_name_override: Option<&str>| {
                h.upgrade().ok_or(ssl::Error::Closed)?.verify_cert(chain, ocsp, scts, ech_name_override)
            }));
        // OnClientCertRequested hands the requested CAs to the proof handler.
        // This outbound never preinstalls a client chain, and
        // QuicChromiumClientSession inherits ProofHandler's default
        // OnCertificateRequested, which never suspends the handshake.
        config.client_cert_requested = Some(Rc::new(|| Ok(())));
    }
    conn.new_session = Some(Box::new(move |session| {
        if let Some(h) = delegate.upgrade() {
            h.insert_session(session);
        }
    }));
    Ok(conn)
}
