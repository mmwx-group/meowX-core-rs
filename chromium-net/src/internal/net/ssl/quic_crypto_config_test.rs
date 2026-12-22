// Rust translation of the tests of QUICCryptoConfig in naiveproxy-go internal/net/ssl (e610e492):
// x509_cert_types_test.go, ssl_client_session_cache_test.go and ssl_client_socket_impl_test.go.
//
// A callback is always there, so its absence is not tested. Neither is a
// canceled context: the caller cancels by calling or dropping what it gets.

use std::collections::HashSet;
use std::rc::Rc;

use super::reference_test::{generate_certificate, HOST};
use super::ssl_client_socket_impl_native_test::TestSslConfigService;
use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::ssl::{self as bssl, Error};
use crate::internal::net::base::*;
use crate::internal::net::cert;
use crate::internal::quiche::quic::core::crypto::{ClientConfig, VerifyPeerCallback, VerifyPeerParams, VerifyPeerStatus};
use crate::internal::testutil::on_sequence;

fn start_proof(
    runner: &Rc<SingleThreadTaskRunner>,
    config: &ClientConfig,
    chain: &[Vec<u8>],
    callback: VerifyPeerCallback,
) -> VerifyPeerStatus {
    let verify = config.verify_peer_async.as_ref().unwrap();
    let params = VerifyPeerParams { runner: Some(runner), chain, ocsp: &[1, 2], scts: &[3, 4], ech_name_override: None };
    verify(params, callback)
}

/// Returns the result and whether it came through the callback.
async fn wait_for_proof(
    runner: &Rc<SingleThreadTaskRunner>,
    config: &ClientConfig,
    chain: &[Vec<u8>],
) -> (Result<(), Error>, bool) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    match start_proof(runner, config, chain, Box::new(move |result| tx.send(result).unwrap())) {
        VerifyPeerStatus::Complete(result) => (result, false),
        VerifyPeerStatus::Pending(_cancel) => (rx.await.expect("the callback was dropped"), true),
    }
}

fn hosts(names: &[&str]) -> HashSet<String> {
    names.iter().map(|name| name.to_string()).collect()
}

#[tokio::test]
async fn test_quic_proof_verifier_forced_origin() {
    on_sequence(|runner| async move {
        let root = generate_certificate(false).cert;
        let verifier = cert::Verifier::new(Some(&root)).unwrap();
        let client = NativeClientContext::new(&runner, Some(new_naive_config_service()), Some(verifier));
        for (forced, name, want) in [
            (vec![HOST], HOST, OK),
            (vec![""], HOST, OK),
            (vec!["other.example", HOST, HOST], HOST, OK),
            (vec![], HOST, ERR_QUIC_CERT_ROOT_NOT_KNOWN),
            (vec!["other.example"], HOST, ERR_QUIC_CERT_ROOT_NOT_KNOWN),
            (vec!["other.example"], "other.example", ERR_CERT_COMMON_NAME_INVALID),
            (vec![""], "other.example", ERR_CERT_COMMON_NAME_INVALID),
        ] {
            let config = client.new_quic_crypto_config(hosts(&forced)).for_server(name, 443).unwrap();
            let chain = [root.clone()];
            let (result, _) = wait_for_proof(&runner, &config, &chain).await;
            match &result {
                Ok(()) => assert_eq!(want, OK, "forced={forced:?} name={name:?}"),
                Err(err) => {
                    assert_eq!(err.as_net_error(), Some(want), "forced={forced:?} name={name:?}");
                    let text = format!("Failed to verify certificate chain: {}", error_to_string(want));
                    assert_eq!(err.to_string(), text);
                }
            }
            // The underlying certificate is already cached. The forced-origin
            // exception still belongs to this particular proof verifier.
            let cached = wait_for_proof(&runner, &config, &chain).await;
            assert_eq!(cached, (result, false), "forced={forced:?} name={name:?}");
        }
    })
    .await;
}

#[tokio::test]
async fn test_quic_proof_verifier_callback() {
    on_sequence(|runner| async move {
        let root = generate_certificate(false).cert;
        let verifier = cert::Verifier::new(Some(&root)).unwrap();
        let client = NativeClientContext::new(&runner, Some(new_naive_config_service()), Some(verifier));
        for host in [HOST, "other.example"] {
            let config = client.new_quic_crypto_config(hosts(&[host])).for_server(host, 443).unwrap();
            let verify = config.verify_peer_async.clone().unwrap();
            let params = VerifyPeerParams { runner: None, chain: &[root.clone()], ocsp: &[], scts: &[], ech_name_override: None };
            assert!(matches!(
                verify(params, Box::new(|_| panic!("callback without a runner"))),
                VerifyPeerStatus::Complete(Err(Error::Net(ERR_INVALID_ARGUMENT)))
            ));

            // Canceled requests never run their callback.
            for drop_only in [false, true] {
                let callback = Box::new(|_| panic!("callback of a canceled request"));
                match start_proof(&runner, &config, &[root.clone()], callback) {
                    VerifyPeerStatus::Pending(cancel) if drop_only => drop(cancel),
                    VerifyPeerStatus::Pending(cancel) => cancel(),
                    VerifyPeerStatus::Complete(result) => panic!("cache miss: {result:?}"),
                }
            }

            let (result, asynchronous) = wait_for_proof(&runner, &config, &[root.clone()]).await;
            assert!(asynchronous, "cache miss");
            let want = if host == HOST { None } else { Some(ERR_CERT_COMMON_NAME_INVALID) };
            assert_eq!(result.as_ref().err().and_then(Error::as_net_error), want);
            assert_eq!(wait_for_proof(&runner, &config, &[root.clone()]).await, (result, false), "cache hit");
        }
        let config = client.new_quic_crypto_config(hosts(&[HOST])).for_server(HOST, 443).unwrap();
        for (chain, want) in [
            (vec![], "Failed to create certificate chain. Certs are empty."),
            (vec![vec![0x30, 0]], "Failed to create certificate chain"),
        ] {
            let err = wait_for_proof(&runner, &config, &chain).await.0.unwrap_err();
            assert_eq!((err.as_net_error(), err.to_string().as_str()), (Some(ERR_CERT_INVALID), want));
        }
    })
    .await;
}

#[tokio::test]
async fn test_quic_crypto_defaults_are_per_partition() {
    on_sequence(|runner| async move {
        let c = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        let initial = c.select_all_trust_anchor_ids();
        let owner = c.new_quic_crypto_config(HashSet::new());
        let mut first = owner.for_server(HOST, 443).unwrap();
        let first_tls = first.tls.clone().unwrap();
        assert!(!first_tls.cert_compression.is_empty() && !initial.is_empty());
        assert!(
            first_tls.verify_peer.is_none() && first.verify_peer_async.is_some(),
            "proof verification must be bound by the QUIC handshaker"
        );
        first.preferred_groups[0] = 0;
        first.client_key_shares[0] = 0;
        first.ssl_config.trust_anchor_ids.as_mut().unwrap()[0] ^= 1;
        first.server_id.host = "changed.example".to_string();
        let second = owner.for_server("other.example", 8443).unwrap();
        let second_tls = second.tls.clone().unwrap();
        let same_cache = |a: &ClientConfig, b: &ClientConfig| {
            Rc::ptr_eq(a.session_cache.as_ref().unwrap(), b.session_cache.as_ref().unwrap())
        };
        assert!(same_cache(&owner.config, &first) && same_cache(&first, &second));
        assert!(Rc::ptr_eq(&first_tls, &second_tls) && Rc::ptr_eq(&second_tls, owner.config.tls.as_ref().unwrap()));
        assert_eq!(second.preferred_groups[0], bssl::GROUP_X25519_MLKEM768);
        assert_eq!(second.client_key_shares[0], bssl::GROUP_X25519_MLKEM768);
        assert_eq!(second_tls.cert_compression[0].id, bssl::CERT_COMPRESSION_BROTLI);
        assert_eq!(second.server_id.host, "other.example");
        assert_eq!(second.ssl_config.trust_anchor_ids, Some(initial));

        let other = c.new_quic_crypto_config(HashSet::new());
        let next = other.for_server(HOST, 443).unwrap();
        assert!(!Rc::ptr_eq(&first_tls, next.tls.as_ref().unwrap()) && !same_cache(&first, &next));
    })
    .await;
}

/// The QUIC half of TestTCPAndQUICConfigService.
#[tokio::test]
async fn test_quic_config_service() {
    on_sequence(|runner| async move {
        let service = TestSslConfigService::new();
        let c = NativeClientContext::new(&runner, Some(service.clone()), None);
        service.config.borrow_mut().trust_anchor_ids = vec![1, 6];
        let quic = c.new_quic_crypto_config(HashSet::new()).for_server("quic.example", 443).unwrap();
        assert_eq!(*service.last_host.borrow(), "quic.example");
        assert!(!quic.ssl_config.ech_grease_enabled);
        assert_eq!(quic.ssl_config.trust_anchor_ids, Some(vec![1, 6]));
        assert_eq!(c.select_all_trust_anchor_ids(), [1, 5], "the context keeps its snapshot");
    })
    .await;
}
