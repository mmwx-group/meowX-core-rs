// Rust translation of the QUIC halves of TestCertificateEntryBeforeVerify,
// TestDisconnectDuringSharedVerification and TestSSLClientSocketInit in
// naiveproxy-go internal/net/ssl (e610e492).

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use super::reference_test::HOST;
use super::ssl_client_socket_impl_native_test::*;
use super::x509_cert_types_test::*;
use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::ssl::{ErrWantCertificateVerify, Error};
use crate::internal::net::base::*;
use crate::internal::net::cert;
use crate::internal::quiche::quic::core::crypto as qcrypto;
use crate::internal::testutil::on_sequence;

type ProofResult = Rc<RefCell<Option<Result<(), Error>>>>;

fn start_proof(
    runner: &Rc<SingleThreadTaskRunner>,
    cfg: &qcrypto::ClientConfig,
    chain: &[Vec<u8>],
) -> (qcrypto::VerifyPeerStatus, ProofResult) {
    let done = ProofResult::default();
    let result = done.clone();
    let callback = Box::new(move |rv| assert!(result.borrow_mut().replace(rv).is_none()));
    let params =
        qcrypto::VerifyPeerParams { runner: Some(runner), chain, ocsp: &[], scts: &[], ech_name_override: None };
    (cfg.verify_peer_async.as_ref().unwrap()(params, callback), done)
}

async fn wait_for_result(done: &ProofResult) -> Result<(), Error> {
    for _ in 0..1000 {
        if let Some(result) = done.borrow_mut().take() {
            return result;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("certificate verification did not resume");
}

fn fixture_client(
    runner: &Rc<SingleThreadTaskRunner>,
    root: &[u8],
) -> (Rc<NativeClientContext>, qcrypto::ClientConfig) {
    let verifier = cert::Verifier::new(Some(root)).unwrap();
    let client = NativeClientContext::new_with(runner, Some(new_naive_config_service()), Some(verifier), |c| {
        c.certificate_time = Some(fixture_clock());
    });
    let cfg = client.new_quic_crypto_config(HashSet::from([HOST.to_string()])).for_server(HOST, 443).unwrap();
    (client, cfg)
}

#[tokio::test]
async fn test_quic_certificate_entry_before_verify() {
    on_sequence(|runner| async move {
        let (root, bad) = signed_bad_principal();
        let (client, cfg) = fixture_client(&runner, &root);
        for chain in [vec![], vec![vec![1]], vec![bad]] {
            let (status, _) = start_proof(&runner, &cfg, &chain);
            let qcrypto::VerifyPeerStatus::Complete(Err(err)) = status else { panic!("certificate entry accepted") };
            let certs_are_empty = if chain.is_empty() { ". Certs are empty." } else { "" };
            assert!(err.is(Error::Net(ERR_CERT_INVALID)));
            assert_eq!(err.to_string(), format!("Failed to create certificate chain{certs_are_empty}"));
        }
        // A malformed extra issuer must not invalidate a good leaf at this
        // stage. Wait for the QUIC callback to populate the shared
        // verification cache, then TCP verifies inline.
        let chain = [root, vec![1]];
        let (status, done) = start_proof(&runner, &cfg, &chain);
        assert!(matches!(status, qcrypto::VerifyPeerStatus::Pending(_)));
        assert_eq!(wait_for_result(&done).await, Ok(()));
        let tcp = tls_config(&client, None, HOST, 443, false);
        assert_eq!(tcp.verify_cert(&chain, &[], &[], None), Ok(()));
    })
    .await;
}

#[tokio::test]
async fn test_quic_disconnect_during_shared_verification() {
    on_sequence(|runner| async move {
        let (root, _) = signed_bad_principal();
        let (client, cfg) = fixture_client(&runner, &root);
        // Both requests join the job before its worker reply can run.
        let tcp = tls_config(&client, None, HOST, 443, false);
        assert_eq!(tcp.verify_cert(&[root.clone()], &[], &[], None), Err(ErrWantCertificateVerify.into()));
        let (status, done) = start_proof(&runner, &cfg, &[root]);
        assert!(matches!(status, qcrypto::VerifyPeerStatus::Pending(_)));
        tcp.close();
        assert!(tcp.cert_verifier_request.borrow().is_none(), "disconnected socket retained its request");
        assert_eq!(wait_for_result(&done).await, Ok(()), "disconnect canceled another verification request");
    })
    .await;
}

#[tokio::test]
async fn test_quic_empty_trust_anchor_ids() {
    on_sequence(|runner| async move {
        let ctx = NativeClientContext::new(&runner, None, None);
        let cfg = ctx.new_quic_crypto_config(HashSet::new()).for_server("proxy.test", 443).unwrap();
        assert_eq!(cfg.ssl_config.trust_anchor_ids, None, "empty trust anchor set was advertised");
    })
    .await;
}
