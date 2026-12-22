// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/internal/system_trust_store.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::{Arc, LazyLock};

use super::*;
use crate::internal::boringssl::pki::{self, TrustStore};

/// None if the compiled root store cannot be loaded.
static CHROME: LazyLock<Option<TrustStoreChrome>> = LazyLock::new(|| {
    let mut data = ChromeRootStoreData::default();
    data.create_from_compiled_root_store().then(|| TrustStoreChrome::new(&data))
});

/// Go and C++ keep two TrustStoreCollections, `stores` and `non_crs_stores`.
/// Either holds at most one store, so they are derived from `local` here.
pub(super) struct SystemTrustStore {
    pub(super) chrome: &'static TrustStoreChrome,
    /// The explicit bundle that replaces the compiled trust anchors.
    local: Option<pki::TrustStoreInMemory>,
}

impl SystemTrustStore {
    pub(super) fn get_trust_store(&self) -> &dyn TrustStore {
        match &self.local {
            Some(local) => local,
            None => self.chrome,
        }
    }

    pub(super) fn is_known_root(&self, c: &Arc<pki::ParsedCertificate>) -> bool {
        self.chrome.contains(c)
    }

    pub(super) fn is_known_mtc_anchor(&self, anchor: &pki::MTCAnchor) -> bool {
        self.chrome.contains_mtc_anchor(anchor)
    }

    pub(super) fn is_locally_trusted_root(&self, c: &Arc<pki::ParsedCertificate>) -> bool {
        self.local.as_ref().is_some_and(|local| local.get_trust(c).is_trust_anchor())
    }

    pub(super) fn chrome_root_store_version(&self) -> i64 {
        self.chrome.version
    }

    pub(super) fn get_chrome_root_constraints(&self, path: &pki::CertPathBuilderResultPath) -> &[ChromeRootCertConstraints] {
        self.chrome.get_constraints_for_cert(path)
    }

    pub(super) fn get_crs_root_id_for_cert(&self, path: &pki::CertPathBuilderResultPath) -> i32 {
        self.chrome.get_crs_root_id_for_cert(path)
    }
}

/// TrustStoreUnix::AddCertificatesFromBytes takes the bytes supplied by
/// the host instead of enumerating system certificate files.
pub(super) fn add_certificates_from_bytes(data: &[u8], store: &mut pki::TrustStoreInMemory) -> bool {
    let certs = create_certificate_list_from_bytes(data, FORMAT_AUTO);
    let mut certs_ok = false;
    for cert in certs {
        let mut errs = pki::CertErrors::new();
        if let Some(parsed) = parse_certificate_from_buffer(&cert.cert_buffers[0], Some(&mut errs)) {
            if !store.contains(&parsed) {
                store.add_trust_anchor(parsed);
            }
            certs_ok = true;
        }
    }
    certs_ok
}

pub(super) fn create_ssl_system_trust_store_chrome_root(bundle: Option<&[u8]>) -> Result<SystemTrustStore, &'static str> {
    let Some(chrome) = &*CHROME else {
        return Err("naive: cannot load embedded certificate authorities");
    };
    // An explicit RootCAs bundle replaces default trust anchors for this
    // verifier only. The compiled Chrome store still identifies public roots.
    // No certificates are read from system files or platform APIs.
    let mut local = None;
    if let Some(bundle) = bundle {
        let mut store = pki::TrustStoreInMemory::default();
        if !add_certificates_from_bytes(bundle, &mut store) {
            return Err("naive: no usable certificate in RootCAs");
        }
        local = Some(store);
    }
    Ok(SystemTrustStore { chrome, local })
}
