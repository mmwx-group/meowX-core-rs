// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/cert_issuer_source_static.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::internal::boringssl::pki::der::Input;

/// Chromium's libc++ inserts after the last equivalent key (see
/// __hash_table::__node_insert_multi_prepare). Keep equal_range in insertion
/// order here and in TrustStoreInMemory, including tied path candidates.
#[derive(Default)]
pub struct CertIssuerSourceStatic {
    intermediates: BTreeMap<Input, ParsedCertificateList>,
}

impl CertIssuerSourceStatic {
    pub fn add_cert(&mut self, cert: Arc<ParsedCertificate>) {
        self.intermediates.entry(cert.normalized_subject.clone()).or_default().push(cert);
    }

    pub fn clear(&mut self) {
        self.intermediates.clear();
    }

    pub fn certs(&self) -> ParsedCertificateList {
        self.intermediates.values().flatten().cloned().collect()
    }
}

impl CertIssuerSource for CertIssuerSourceStatic {
    fn sync_get_issuers_of(&self, cert: &Arc<ParsedCertificate>, issuers: &mut ParsedCertificateList) {
        if let Some(group) = self.intermediates.get(&cert.normalized_issuer) {
            issuers.extend(group.iter().cloned());
        }
    }
}
