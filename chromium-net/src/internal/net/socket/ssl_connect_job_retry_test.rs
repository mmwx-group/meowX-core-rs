// Test of net/socket/ssl_connect_job.cc translated from naiveproxy-go
// e610e492 internal/net/socket/ssl_connect_job_retry_test.go.
//
// Go drives its own TLS client against scripted server bytes and also
// inspects the ClientHellos. TLS belongs to the host here, so the fake host
// reports the result that BoringSSL derives from those bytes.

use std::cell::{Cell, RefCell};
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;

use super::connect_job_test::await_connect;
use super::ssl_connect_job_test::{fake_client, tracked_tcp_conn, Closes};
use super::*;
use crate::internal::net::base::*;
use crate::internal::testutil::on_sequence;

#[tokio::test]
async fn test_ssl_connect_job_handshake_retry() {
    let net_error = |code: NetError| -> Rc<dyn Fn() -> io::Error> {
        Rc::new(move || net_error_to_io_error(code))
    };
    let io_error =
        |kind: io::ErrorKind| -> Rc<dyn Fn() -> io::Error> { Rc::new(move || kind.into()) };
    for (name, err, want_attempts, want) in [
        (
            "eof",
            io_error(io::ErrorKind::UnexpectedEof),
            2,
            ERR_CONNECTION_CLOSED,
        ),
        (
            "reset",
            io_error(io::ErrorKind::BrokenPipe),
            2,
            ERR_CONNECTION_RESET,
        ),
        (
            "close_notify",
            net_error(ERR_SSL_PROTOCOL_ERROR),
            2,
            ERR_SSL_PROTOCOL_ERROR,
        ),
        (
            "handshake_failure",
            net_error(ERR_SSL_VERSION_OR_CIPHER_MISMATCH),
            2,
            ERR_SSL_VERSION_OR_CIPHER_MISMATCH,
        ),
        (
            "protocol_version",
            net_error(ERR_SSL_VERSION_OR_CIPHER_MISMATCH),
            2,
            ERR_SSL_VERSION_OR_CIPHER_MISMATCH,
        ),
        (
            "access_denied",
            net_error(ERR_SSL_PROTOCOL_ERROR),
            2,
            ERR_SSL_PROTOCOL_ERROR,
        ),
        (
            "invalid_ccs",
            io_error(io::ErrorKind::InvalidData),
            2,
            ERR_SSL_PROTOCOL_ERROR,
        ),
        (
            "bad_certificate",
            net_error(ERR_BAD_SSL_CLIENT_AUTH_CERT),
            1,
            ERR_BAD_SSL_CLIENT_AUTH_CERT,
        ),
        (
            "bad_record_mac",
            net_error(ERR_SSL_BAD_RECORD_MAC_ALERT),
            1,
            ERR_SSL_BAD_RECORD_MAC_ALERT,
        ),
        (
            "unrecognized_name",
            net_error(ERR_SSL_UNRECOGNIZED_NAME_ALERT),
            1,
            ERR_SSL_UNRECOGNIZED_NAME_ALERT,
        ),
        (
            "timeout",
            io_error(io::ErrorKind::TimedOut),
            1,
            ERR_TIMED_OUT,
        ),
    ] {
        on_sequence(|runner| async move {
            let attempts: Rc<RefCell<Vec<Closes>>> = Rc::default();
            let resolved = Rc::new(Cell::new(0));
            let endpoint: Rc<Cell<Option<SocketAddr>>> = Rc::default();
            let handshakes = Rc::new(Cell::new(0));
            let network = Network {
                resolve: {
                    let (attempts, resolved, endpoint) =
                        (attempts.clone(), resolved.clone(), endpoint.clone());
                    Rc::new(move || {
                        resolved.set(resolved.get() + 1);
                        let n = resolved.get();
                        assert!(
                            n <= want_attempts && attempts.borrow().len() == n - 1,
                            "{name}: unexpected resolve {n}"
                        );
                        if n > 1 {
                            assert_eq!(
                                attempts.borrow()[0].get(),
                                1,
                                "{name}: still owns old transport at restart"
                            );
                        }
                        let addr = SocketAddr::from(([192, 0, 2, n as u8], 443));
                        endpoint.set(Some(addr));
                        Box::pin(async move {
                            Ok(ServiceEndpoint {
                                addr: Some(addr),
                                ech_config_list: Vec::new(),
                            })
                        })
                    })
                },
                dial: {
                    let (attempts, resolved, endpoint) =
                        (attempts.clone(), resolved.clone(), endpoint.clone());
                    Rc::new(move |network, addr| {
                        assert!(
                            network == "tcp"
                                && Some(addr) == endpoint.get()
                                && attempts.borrow().len() == resolved.get() - 1,
                            "{name}: unexpected dial {network} {addr}"
                        );
                        let (mut conn, closes) = tracked_tcp_conn();
                        conn.remote_addr = Some(addr);
                        attempts.borrow_mut().push(closes);
                        Box::pin(async move { Ok(conn) })
                    })
                },
            };
            let client = {
                let (handshakes, endpoint) = (handshakes.clone(), endpoint.clone());
                fake_client(&runner, move |(transport, server, _)| {
                    handshakes.set(handshakes.get() + 1);
                    assert_eq!(transport.remote_addr, endpoint.get());
                    assert_eq!((server.host.as_str(), server.port), ("proxy.example", 443));
                    let err = err.clone();
                    Box::pin(async move {
                        let _transport = transport;
                        Err(err())
                    })
                })
            };
            let params = SSLSocketParams {
                host_and_port: HostPortPair {
                    host: "proxy.example".to_string(),
                    port: 443,
                },
                ..Default::default()
            };
            let (socket, rv) = await_connect(|done| {
                network.connect_ssl(&ConnectState::new(), &client, params, done)
            })
            .await;
            assert!(socket.is_none());
            assert_eq!(rv, want, "{name}");
            assert_eq!(resolved.get(), want_attempts, "{name}");
            assert_eq!(attempts.borrow().len(), want_attempts, "{name}");
            assert_eq!(handshakes.get(), want_attempts, "{name}");
            for closes in attempts.borrow().iter() {
                assert_eq!(closes.get(), 1, "{name}");
            }
        })
        .await;
    }
}
