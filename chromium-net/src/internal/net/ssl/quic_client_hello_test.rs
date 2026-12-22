// Rust translation of the QUIC halves of naiveproxy-go internal/net/ssl
// client_hello_test.go and ssl_client_session_cache_test.go (e610e492).
//
// The SSL_CONFIG belongs to the handshaker here, so extension permutation
// stays on. See client_hello_test.rs for the origin of the digests.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use super::client_hello_test::*;
use super::*;
use crate::internal::boringssl::ssl::{self as bssl, Error};
use crate::internal::net::base::*;
use crate::internal::quiche::quic::core::TLSClientHandshaker;
use crate::internal::testutil::on_sequence;

/// Go: `quicRecording`, of which this only needs the Initial flight.
#[derive(Default)]
struct QuicRecording {
    initial: RefCell<Vec<u8>>,
}

impl bssl::QUICMethod for QuicRecording {
    fn set_read_secret(&self, _: bssl::EncryptionLevel, _: u16, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }

    fn set_write_secret(&self, _: bssl::EncryptionLevel, _: u16, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }

    fn add_handshake_data(&self, level: bssl::EncryptionLevel, data: &[u8]) -> Result<(), Error> {
        assert_eq!(level, bssl::EncryptionLevel::EncryptionInitial);
        self.initial.borrow_mut().extend(data);
        Ok(())
    }

    fn flush_flight(&self) -> Result<(), Error> {
        Ok(())
    }

    fn send_alert(&self, _: bssl::EncryptionLevel, _: u8) -> Result<(), Error> {
        Ok(())
    }
}

fn first_quic_flight(client: &Rc<NativeClientContext>, name: &str, no_aes: bool, ech_list: &[u8]) -> Vec<u8> {
    let owner = client.new_quic_crypto_config(HashSet::from([name.to_string()]));
    let mut cfg = owner.for_endpoint(name, 443, ech_list).unwrap();
    if cfg.tls.as_ref().unwrap().no_aes_hardware != no_aes {
        // The upstream test harness overrides the hardware choice before
        // SSL_CTX_new, so rebuild both cipher lists on the alternate path.
        let mut tls = create_client_ssl_ctx(no_aes).unwrap();
        configure_certificate_compression(&mut tls);
        cfg.tls = Some(Rc::new(tls));
    }
    let rec = Rc::new(QuicRecording::default());
    let h = TLSClientHandshaker::new(None);
    h.initialize(Some(&cfg), rec.clone()).unwrap();
    assert!(h.configure_ssl(Some(vec![4, 2, 0x40, 64])).unwrap().is_none());
    h.start().unwrap();
    h.close();
    rec.initial.take()
}

#[tokio::test]
async fn test_naive_quic_client_hello() {
    const DIGEST: &str = "2d257b73fd083e4292eed702a08fabfa3450e369d8abc08732297bdba3c32baf";
    on_sequence(|runner| async move {
        let captured = std::env::var_os("NAIVE_TLS_CAPTURE_DIR").map(|dir| {
            let raw = std::fs::read(std::path::Path::new(&dir).join("ref.h3hello")).unwrap();
            normalized_hello(&raw, true, true, false)
        });
        let client = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        let mut orders = HashSet::new();
        for _ in 0..16 {
            let flight = first_quic_flight(&client, "proxy.example", false, &[]);
            orders.insert(normalized_hello(&flight, true, false, false));
            let got = normalized_hello(&flight, true, true, false);
            if let Some(captured) = &captured {
                assert_eq!(*captured, got);
            }
            assert_eq!(digest(&got), DIGEST);
        }
        assert!(orders.len() > 8, "QUICHE did not enable extension permutation");
    })
    .await;
}

#[tokio::test]
async fn test_boring_ssl_quic_client_hello() {
    let list = super::reference_test::from_hex(ECH_CONFIG_LIST);
    on_sequence(|runner| async move {
        let client = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        let service = new_naive_config_service_with_ech_mode(EchMode::EchStrict);
        let strict = NativeClientContext::new(&runner, Some(service), None);
        for (no_aes, want, want_ech) in [
            (true, "180e543e0ada832ba2b69bc36f50237c91441f742d4cd79112c02e4e3c364b5a", "abe3473318d6c1e05826a11930827b9220ab331c5ebf5423418a52c1d3c5501f"),
            (false, "0d697ef70519204491172d378e90bcbdff091befff92bd2f2d2af24ba325bc78", "e559188061a4e0d3edece2338db72b4ed06a80de991da75a16cd228e74188702"),
        ] {
            let hello = |name| normalized_hello(&first_quic_flight(&client, name, no_aes, &[]), true, true, false);
            assert_eq!(digest(&[hello("proxy.example"), hello("127.0.0.1")].concat()), want, "no_aes={no_aes}");
            let flight = first_quic_flight(&strict, "private.example", no_aes, &list);
            let contains = |name: &str| flight.windows(name.len()).any(|w| w == name.as_bytes());
            assert!(!contains("private.example") && contains("cover.example"), "incorrect ClientHelloOuter server name");
            assert_eq!(digest(&normalized_hello(&flight, true, true, true)), want_ech, "ECH no_aes={no_aes}");
        }
    })
    .await;
}

#[tokio::test]
async fn test_quic_sni_policy() {
    on_sequence(|runner| async move {
        let c = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        let tls = c.new_quic_crypto_config(HashSet::new()).config.tls.unwrap();
        assert!(tls.reverify_on_resume && tls.enable_early_data && !tls.enable_false_start, "wrong resumption policy");
        let long_label = "a".repeat(64) + ".example";
        for (host, sni) in [
            ("proxy.example", true),
            ("localhost", true),
            ("Proxy.example.", true),
            ("-label.example", true),
            ("a._bad", false),
            ("a..example", false),
            (&long_label, true),
            ("127.0.0.1", false),
            ("0x7f.0.0.1", false),
            ("::1", false),
        ] {
            let hello = normalized_hello(&first_quic_flight(&c, host, false, &[]), true, true, false);
            // server_name, one entry of type host_name.
            let n = host.len() as u16;
            let mut extension = [[0, 0], (n + 5).to_be_bytes(), (n + 3).to_be_bytes()].concat();
            extension.extend([0, (n >> 8) as u8, n as u8]);
            extension.extend(host.as_bytes());
            assert_eq!(hello.windows(extension.len()).any(|w| w == extension), sni, "host {host:?}");
        }
    })
    .await;
}
