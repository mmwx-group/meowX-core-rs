// The QUIC cases of naiveproxy-go's client_test.go (e610e492).

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::net_base::{ERR_ADDRESS_UNREACHABLE, ERR_FAILED, ERR_NAME_NOT_RESOLVED, ERR_STRICT_ECH_REQUIRED};
use crate::net_socket::{ResolveFuture, ServiceEndpoint};
use crate::{net_http3, net_socket, Client, Config, Host, Protocol};

const PROXY: &str = "[2001:db8::1]:8443";

/// Dials a tunnel over a network that resolves to `resolved` and has no
/// sockets. Returns the error and the number of resolutions and UDP dials.
async fn dial(cfg: Config, resolved: Result<SocketAddr, i32>) -> (i32, usize, usize) {
    let (lookups, dials) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let counts = (lookups.clone(), dials.clone());
    let host = move || {
        let resolve: Rc<dyn Fn() -> ResolveFuture> = Rc::new(move || {
            lookups.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move { resolved.map(|addr| ServiceEndpoint { addr: Some(addr), ..Default::default() }) })
        });
        Host {
            network: net_socket::Network {
                resolve: resolve.clone(),
                dial: Rc::new(|_, _| panic!("QUIC opened a TCP connection")),
            },
            datagram: Some(net_http3::Network {
                resolve,
                dial: Rc::new(move |addr| {
                    assert_eq!(addr, PROXY.parse().unwrap());
                    dials.fetch_add(1, Ordering::Relaxed);
                    Box::pin(async { Err(ERR_ADDRESS_UNREACHABLE) })
                }),
            }),
        }
    };
    let client = Client::new(&cfg, host).unwrap();
    let err = client.dial("target.example", 443).await.unwrap_err().error;
    (err, counts.0.load(Ordering::Relaxed), counts.1.load(Ordering::Relaxed))
}

fn config(server_name: &str) -> Config {
    Config { server_name: server_name.to_string(), port: 8443, protocol: Protocol::Quic, ..Config::default() }
}

#[tokio::test]
async fn test_quic_ech_resolution_before_dial() {
    let cfg = Config { ech: true, ..config("private.example") };
    // The host's resolver refuses a proxy without an ECH record.
    for want in [ERR_STRICT_ECH_REQUIRED, ERR_FAILED] {
        let (err, lookups, dials) = dial(cfg.clone(), Err(want)).await;
        assert_eq!((err, dials), (want, 0));
        assert!(lookups > 0);
    }
}

#[tokio::test]
async fn test_quic_proxy_name_resolution_before_dial() {
    for name in ["proxy.example", "127.0.0.1"] {
        let (err, lookups, dials) = dial(config(name), Ok(PROXY.parse().unwrap())).await;
        assert_eq!(err, ERR_ADDRESS_UNREACHABLE, "{name}");
        assert!(lookups > 0 && lookups == dials, "{name}: {lookups} resolutions, {dials} dials");
    }
    // The checking origin constructor rejects a bare IPv6 host.
    assert_eq!(dial(config("2001:db8::1"), Ok(PROXY.parse().unwrap())).await, (ERR_NAME_NOT_RESOLVED, 0, 0));
}
