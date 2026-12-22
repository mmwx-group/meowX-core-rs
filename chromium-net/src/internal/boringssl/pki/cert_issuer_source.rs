// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/cert_issuer_source.h at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;

pub trait IssuerRequest {
    fn get_next(&mut self, issuers: &mut ParsedCertificateList);
}

pub trait CertIssuerSource {
    fn sync_get_issuers_of(&self, cert: &Arc<ParsedCertificate>, issuers: &mut ParsedCertificateList);

    /// Sources without asynchronous issuers keep this default (Go repeats the
    /// empty method in TrustStoreBase and CertIssuerSourceStatic).
    fn async_get_issuers_of(&self, _cert: &Arc<ParsedCertificate>, out: &mut Option<Box<dyn IssuerRequest>>) {
        *out = None;
    }
}
