// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/trust_store_collection.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;

/// The collection borrows its stores, like the C++ class (Go relies on the
/// garbage collector instead).
#[derive(Default)]
pub struct TrustStoreCollection<'a> {
    stores: Vec<&'a dyn TrustStore>,
}

impl<'a> TrustStoreCollection<'a> {
    pub fn add_trust_store(&mut self, store: &'a dyn TrustStore) {
        self.stores.push(store);
    }
}

impl CertIssuerSource for TrustStoreCollection<'_> {
    fn sync_get_issuers_of(&self, cert: &Arc<ParsedCertificate>, issuers: &mut ParsedCertificateList) {
        for store in &self.stores {
            store.sync_get_issuers_of(cert, issuers);
        }
    }
}

impl TrustStore for TrustStoreCollection<'_> {
    fn get_trust(&self, cert: &Arc<ParsedCertificate>) -> CertificateTrust {
        let mut result = for_unspecified();
        for store in &self.stores {
            let trust = store.get_trust(cert);
            if !trust.has_unspecified_trust() {
                result = trust;
                if result.is_distrusted() {
                    break;
                }
            }
        }
        result
    }

    fn get_trusted_mtc_issuer_of(&self, cert: &Arc<ParsedCertificate>) -> Option<Arc<MTCAnchor>> {
        for store in &self.stores {
            if let Some(anchor) = store.get_trusted_mtc_issuer_of(cert) {
                return Some(anchor);
            }
        }
        None
    }
}
