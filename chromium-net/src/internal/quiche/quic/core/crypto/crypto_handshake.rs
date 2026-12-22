// Copyright (c) 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/crypto/crypto_handshake.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// NegotiatedParameters retains the TLS client fields of
/// QuicCryptoNegotiatedParameters. This proxy has no QUIC Crypto handshake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NegotiatedParameters {
    pub cipher_suite: u16,
    pub key_exchange_group: u16,
    pub peer_signature_algorithm: u16,
    pub encrypted_client_hello: bool,
}
