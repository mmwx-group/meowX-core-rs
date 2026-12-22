// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/third_party/quiche/src/quiche/quic/core/tls_client_handshaker.cc in
// NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::quiche::quic::core::crypto as qcrypto;

impl ProofVerifierChromium {
    /// VerifyCertChain forwards the chain, OCSP response and SCTs supplied by
    /// BoringSSL. The QUIC core owns the cancellation of a pending request:
    /// dropping the closure cancels as well. Like Go, this ignores the public
    /// name after an ECH rejection.
    pub(super) fn bind_verify_cert_chain(self: &Rc<Self>, hostname: &str) -> qcrypto::VerifyPeerAsync {
        let (proof, hostname) = (self.clone(), hostname.to_owned());
        Rc::new(move |params, callback| match proof.verify_cert_chain(&hostname, &params, callback) {
            (Some(request), _) => qcrypto::VerifyPeerStatus::Pending(Box::new(move || drop(request))),
            (None, result) => qcrypto::VerifyPeerStatus::Complete(result),
        })
    }
}
