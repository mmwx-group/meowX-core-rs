// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/crypto/proof_verifier_chromium.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;

use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::ssl::Error;
use crate::internal::net::base::*;
use crate::internal::net::cert;
use crate::internal::quiche::quic::core::crypto as qcrypto;

pub(super) struct ProofVerifierChromium {
    verifier: Option<Rc<cert::Verifier>>,
    hostnames_to_allow_unknown_roots: HashSet<String>,
    certificate_time: Option<cert::Clock>,
}

fn quic_cert_chain_error(msg: &str) -> Error {
    Error::Wrapped { errs: vec![Error::Net(ERR_CERT_INVALID)], msg: msg.to_owned() }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProofState {
    ProofNone,
    ProofVerifyCert,
    ProofVerifyCertComplete,
}
use ProofState::*;

struct ProofVerifierJob {
    runner: Rc<SingleThreadTaskRunner>,
    /// Handed to the caller while it is pending, see `verify_cert_chain`.
    cert_verifier_request: RefCell<Option<cert::Request>>,
    result: cert::ResultSlot,
    proof: Rc<ProofVerifierChromium>,
    hostname: String,
    ocsp_response: Vec<u8>,
    cert_sct: Vec<u8>,
    callback: RefCell<Option<qcrypto::VerifyPeerCallback>>,
    certificate: Arc<cert::X509Certificate>,
    next_state: Cell<ProofState>,
}

fn is_pending(result: &Result<(), Error>) -> bool {
    *result == Err(Error::Net(ERR_IO_PENDING))
}

fn net_result(rv: NetError) -> Result<(), Error> {
    if rv == OK {
        return Ok(());
    }
    Err(Error::Net(rv))
}

impl ProofVerifierChromium {
    pub(super) fn new(
        verifier: Option<Rc<cert::Verifier>>,
        allowed_hosts: HashSet<String>,
        certificate_time: Option<cert::Clock>,
    ) -> Rc<ProofVerifierChromium> {
        Rc::new(ProofVerifierChromium {
            verifier,
            hostnames_to_allow_unknown_roots: allowed_hosts,
            certificate_time,
        })
    }

    /// The caller owns a pending request. Dropping it cancels the
    /// verification together with the callback.
    pub(super) fn verify_cert_chain(
        self: &Rc<Self>,
        hostname: &str,
        params: &qcrypto::VerifyPeerParams<'_>,
        callback: qcrypto::VerifyPeerCallback,
    ) -> (Option<cert::Request>, Result<(), Error>) {
        let Some(runner) = params.runner else {
            return (None, Err(Error::Net(ERR_INVALID_ARGUMENT)));
        };
        let certificate = match get_x509_certificate(params.chain) {
            Ok(certificate) => certificate,
            Err(err) => return (None, Err(err)),
        };
        let job = Rc::new(ProofVerifierJob {
            runner: runner.clone(),
            cert_verifier_request: RefCell::new(None),
            result: cert::ResultSlot::default(),
            proof: self.clone(),
            hostname: hostname.to_owned(),
            ocsp_response: params.ocsp.to_vec(),
            cert_sct: params.scts.to_vec(),
            callback: RefCell::new(None),
            certificate,
            next_state: Cell::new(ProofNone),
        });
        let rv = job.verify_cert(callback);
        // The request owns the job through its callback, not the other way round.
        let request = job.cert_verifier_request.borrow_mut().take();
        (request, rv)
    }
}

fn get_x509_certificate(certs: &[Vec<u8>]) -> Result<Arc<cert::X509Certificate>, Error> {
    if certs.is_empty() {
        return Err(quic_cert_chain_error("Failed to create certificate chain. Certs are empty."));
    }
    cert::create_from_der_cert_chain(certs).ok_or_else(|| quic_cert_chain_error("Failed to create certificate chain"))
}

impl ProofVerifierJob {
    fn verify_cert(self: &Rc<Self>, callback: qcrypto::VerifyPeerCallback) -> Result<(), Error> {
        self.next_state.set(ProofVerifyCert);
        let rv = self.do_loop(Ok(()));
        if is_pending(&rv) {
            *self.callback.borrow_mut() = Some(callback);
        }
        rv
    }

    fn do_loop(self: &Rc<Self>, mut err: Result<(), Error>) -> Result<(), Error> {
        loop {
            err = match self.next_state.replace(ProofNone) {
                ProofVerifyCert => self.do_verify_cert(),
                ProofVerifyCertComplete => self.do_verify_cert_complete(err),
                ProofNone => return Err(Error::Net(ERR_UNEXPECTED)),
            };
            if is_pending(&err) || self.next_state.get() == ProofNone {
                return err;
            }
        }
    }

    fn on_io_complete(self: &Rc<Self>, result: NetError) {
        let rv = self.do_loop(net_result(result));
        if !is_pending(&rv) {
            let cb = self.callback.borrow_mut().take();
            if let Some(cb) = cb {
                cb(rv);
            }
        }
    }

    fn do_verify_cert(self: &Rc<Self>) -> Result<(), Error> {
        self.next_state.set(ProofVerifyCertComplete);
        let Some(verifier) = &self.proof.verifier else {
            // Go: "naive: missing certificate verifier".
            return Err(Error::Net(ERR_UNEXPECTED));
        };
        let params = cert::RequestParams::new(
            Some(self.certificate.clone()),
            &self.hostname,
            &self.ocsp_response,
            &self.cert_sct,
        );
        let job = self.clone();
        let (request, err) = verifier.verify(
            &self.runner,
            &params,
            &self.result,
            Box::new(move |result| job.on_io_complete(result)),
            self.proof.certificate_time.clone(),
        );
        *self.cert_verifier_request.borrow_mut() = request;
        net_result(err)
    }

    fn should_allow_unknown_root_for_host(&self, hostname: &str) -> bool {
        if self.proof.hostnames_to_allow_unknown_roots.contains("") {
            return true;
        }
        self.proof.hostnames_to_allow_unknown_roots.contains(hostname)
    }

    fn do_verify_cert_complete(&self, mut result: Result<(), Error>) -> Result<(), Error> {
        let is_issued_by_known_root = self.result.borrow().is_issued_by_known_root;
        if result.is_ok() && !is_issued_by_known_root && !self.should_allow_unknown_root_for_host(&self.hostname) {
            result = Err(Error::Net(ERR_QUIC_CERT_ROOT_NOT_KNOWN));
        }
        result.map_err(|err| match err.as_net_error() {
            Some(code) => {
                let msg = format!("Failed to verify certificate chain: {}", error_to_string(code));
                Error::Wrapped { errs: vec![err], msg }
            }
            None => err,
        })
    }
}
