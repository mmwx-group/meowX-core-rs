// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/cert_verify_proc_builtin.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::pki::{self, TrustStore};

/// CertVerifyProcTrustStore is built once per verification, before the
/// EV and DV attempts. The underlying stores are owned by the verifier.
pub(super) struct CertVerifyProcTrustStore<'a> {
    system: &'a SystemTrustStore,
    additional: &'a pki::TrustStoreInMemory,
    stores: pki::TrustStoreCollection<'a>,
}

impl<'a> CertVerifyProcTrustStore<'a> {
    pub(super) fn new(system: &'a SystemTrustStore, additional: &'a pki::TrustStoreInMemory) -> CertVerifyProcTrustStore<'a> {
        let mut stores = pki::TrustStoreCollection::default();
        stores.add_trust_store(additional);
        stores.add_trust_store(system.get_trust_store());
        CertVerifyProcTrustStore { system, additional, stores }
    }

    pub(super) fn trust_store(&self) -> &dyn TrustStore {
        &self.stores
    }

    pub(super) fn is_known_root(&self, cert: &Arc<pki::ParsedCertificate>) -> bool {
        self.system.is_known_root(cert)
    }

    pub(super) fn is_known_mtc_anchor(&self, anchor: &pki::MTCAnchor) -> bool {
        self.system.is_known_mtc_anchor(anchor)
    }

    pub(super) fn get_chrome_root_constraints(&self, path: &pki::CertPathBuilderResultPath) -> &[ChromeRootCertConstraints] {
        self.system.get_chrome_root_constraints(path)
    }

    pub(super) fn is_non_chrome_root_store_trust_anchor(&self, cert: &Arc<pki::ParsedCertificate>) -> bool {
        self.additional.get_trust(cert).is_trust_anchor() || self.system.is_locally_trusted_root(cert)
    }

    pub(super) fn get_crs_root_id_for_cert(&self, path: &pki::CertPathBuilderResultPath) -> i32 {
        self.system.get_crs_root_id_for_cert(path)
    }

    pub(super) fn chrome_root_store_version(&self) -> i64 {
        self.system.chrome_root_store_version()
    }
}
