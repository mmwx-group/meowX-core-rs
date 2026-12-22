// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_crypto_client_stream.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::ops::Deref;
use std::rc::{Rc, Weak};

use super::*;

/// The client only uses IETF QUIC. Deref reaches the crypto stream, and its
/// TLS handshaker for the forwarding methods on QuicCryptoClientStream,
/// including CryptoConnect.
pub(super) struct QuicCryptoClientStream(QuicCryptoStream);

impl Deref for QuicCryptoClientStream {
    type Target = QuicCryptoStream;
    fn deref(&self) -> &QuicCryptoStream {
        &self.0
    }
}

impl QuicCryptoClientStream {
    pub(super) fn new(session: Weak<Session>) -> Rc<QuicCryptoClientStream> {
        Rc::new(QuicCryptoClientStream(QuicCryptoStream::new(TLSClientHandshaker::new(Some(session)))))
    }

    pub(super) fn construct(&self, config: Option<&crypto::ClientConfig>) -> Result<(), QuicError> {
        let handshaker = &self.parser;
        handshaker.initialize(config, HandshakerCallbacks::new(handshaker))
    }
}
