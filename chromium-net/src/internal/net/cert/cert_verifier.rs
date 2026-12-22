// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/cert_verifier.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha;
use crate::internal::boringssl::pki::{self, der::Input};

/// The network sequence owns the cache and coalescing jobs. Workers only
/// read the client's immutable trust stores and verification configuration.
pub struct Verifier {
    pub(super) verify_proc: Arc<CertVerifyProc>,
    pub(super) cache: RefCell<VerificationCache>,
    pub(super) joinable_jobs: RefCell<HashMap<[u8; 32], Rc<VerificationJob>>>,
    /// Not in Chromium: see `Verifier::leaf_only`.
    pub(super) leaf_only: Option<LeafCheck>,
}

/// The test that replaces chain and name verification: the SHA-256 of the
/// leaf certificate, or nothing at all.
#[derive(Clone, Copy)]
pub(super) struct LeafCheck(pub(super) Option<[u8; 32]>);

impl Verifier {
    /// Without `roots` the compiled Chrome Root Store is used. An explicit
    /// bundle (PEM, DER or PKCS#7) replaces it, even when it is empty.
    pub fn new(roots: Option<&[u8]>) -> Result<Rc<Verifier>, &'static str> {
        let store = create_ssl_system_trust_store_chrome_root(roots)?;
        Ok(Verifier::with_verify_proc(CertVerifyProc { store, additional_trust_store: pki::TrustStoreInMemory::default() }))
    }

    /// The compiled Chrome Root Store and the host's own roots (PEM or DER),
    /// which are trusted like roots an administrator installed.
    pub fn with_additional_roots(roots: &[Vec<u8>]) -> Result<Rc<Verifier>, &'static str> {
        let store = create_ssl_system_trust_store_chrome_root(None)?;
        let mut additional_trust_store = pki::TrustStoreInMemory::default();
        for root in roots {
            if !add_certificates_from_bytes(root, &mut additional_trust_store) {
                return Err("naive: no usable certificate in the additional roots");
            }
        }
        Ok(Verifier::with_verify_proc(CertVerifyProc { store, additional_trust_store }))
    }

    /// The host pinned the leaf certificate, or asked for no verification.
    /// The handshake still proves that the peer owns the leaf's key.
    pub fn leaf_only(pin: Option<[u8; 32]>) -> Result<Rc<Verifier>, &'static str> {
        let mut verifier = Verifier::new(None)?;
        Rc::get_mut(&mut verifier).expect("a new verifier has one owner").leaf_only = Some(LeafCheck(pin));
        Ok(verifier)
    }

    pub(super) fn with_verify_proc(verify_proc: CertVerifyProc) -> Rc<Verifier> {
        Rc::new(Verifier {
            verify_proc: Arc::new(verify_proc),
            cache: RefCell::default(),
            joinable_jobs: RefCell::default(),
            leaf_only: None,
        })
    }
}

/// Chromium hashes the native representation of uint64_t lengths and the
/// int verification flags.
fn sha256_update_length_prefixed(ctx: &mut sha::Sha256Ctx, s: &[u8]) {
    sha::sha256_update(ctx, &(s.len() as u64).to_ne_bytes());
    sha::sha256_update(ctx, s);
}

pub(super) const VERIFY_DISABLE_NETWORK_FETCHES: u32 = 1 << 0;

#[derive(Clone)]
pub struct RequestParams {
    pub(super) certificate: Option<Arc<X509Certificate>>,
    pub(super) hostname: String,
    pub(super) flags: u32,
    pub(super) ocsp_response: Input,
    pub(super) sct_list: Input,
    pub(super) key: [u8; 32],
}

impl RequestParams {
    pub fn new(certificate: Option<Arc<X509Certificate>>, hostname: &str, ocsp_response: &[u8], sct_list: &[u8]) -> RequestParams {
        let mut params = RequestParams {
            certificate,
            hostname: hostname.to_owned(),
            flags: VERIFY_DISABLE_NETWORK_FETCHES,
            ocsp_response: Input::copy_from_slice(ocsp_response),
            sct_list: Input::copy_from_slice(sct_list),
            key: [0; 32],
        };
        let Some(certificate) = &params.certificate else {
            return params;
        };
        let mut ctx = sha::Sha256Ctx::default();
        sha::sha256_init(&mut ctx);
        for cert_handle in &certificate.cert_buffers {
            sha256_update_length_prefixed(&mut ctx, cert_handle);
        }
        sha256_update_length_prefixed(&mut ctx, hostname.as_bytes());
        sha::sha256_update(&mut ctx, &params.flags.to_ne_bytes());
        sha256_update_length_prefixed(&mut ctx, &params.ocsp_response);
        sha256_update_length_prefixed(&mut ctx, &params.sct_list);
        sha::sha256_final(&mut params.key, &mut ctx);
        params
    }
}
