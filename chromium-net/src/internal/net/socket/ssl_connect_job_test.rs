// Tests of net/socket/ssl_connect_job.cc translated from naiveproxy-go
// e610e492 internal/net/socket/ssl_connect_job_test.go. The host's TLS is a
// fake HostTls.

use std::cell::{Cell, RefCell};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::connect_job_test::{await_connect, DropFlag};
use super::*;
use crate::internal::base::{SingleThreadTaskExecutor, SingleThreadTaskRunner};
use crate::internal::net::base::*;
use crate::internal::net::ssl::{self, HostTls, HostTlsConn, HostTlsFuture, SocketConfig};
use crate::internal::testutil::{await_rv, on_sequence, settle};

/// A connection that neither sends nor completes a read, and counts how
/// often it was closed.
struct TrackedTCPConn(Closes);

#[derive(Clone, Default)]
pub(super) struct Closes(Arc<AtomicI32>);

impl Closes {
    pub(super) fn get(&self) -> i32 {
        self.0.load(Ordering::Relaxed)
    }
}

impl Drop for TrackedTCPConn {
    fn drop(&mut self) {
        self.0 .0.fetch_add(1, Ordering::Relaxed);
    }
}

impl AsyncRead for TrackedTCPConn {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for TrackedTCPConn {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub(super) fn tracked_tcp_conn() -> (HostConn, Closes) {
    let closes = Closes::default();
    (HostConn::new(TrackedTCPConn(closes.clone())), closes)
}

/// The arguments of one handshake.
pub(super) type Handshake = (HostConn, HostPortPair, SocketConfig);

pub(super) struct FakeTls<F>(F);

impl<F: Fn(Handshake) -> HostTlsFuture> HostTls for FakeTls<F> {
    fn connect(
        &self,
        transport: HostConn,
        host_and_port: &HostPortPair,
        config: &SocketConfig,
    ) -> HostTlsFuture {
        (self.0)((transport, host_and_port.clone(), config.clone()))
    }
}

pub(super) fn fake_client(
    runner: &Rc<SingleThreadTaskRunner>,
    connect: impl Fn(Handshake) -> HostTlsFuture + 'static,
) -> Rc<dyn ssl::ConnectContext> {
    ssl::ClientContext::new(runner, Rc::new(FakeTls(connect)))
}

fn pending_handshake(handshake: Handshake) -> HostTlsFuture {
    Box::pin(async move {
        let _handshake = handshake;
        std::future::pending().await
    })
}

/// A network that reaches 192.0.2.1:443 and hands out tracked connections.
fn tracked_network(attempts: &Rc<RefCell<Vec<Closes>>>, resolved: &Rc<Cell<i32>>) -> Network {
    let (attempts, resolved) = (attempts.clone(), resolved.clone());
    Network {
        resolve: Rc::new(move || {
            resolved.set(resolved.get() + 1);
            Box::pin(async {
                Ok(ServiceEndpoint {
                    addr: Some("192.0.2.1:443".parse().unwrap()),
                    ech_config_list: vec![1, 2, 3],
                })
            })
        }),
        dial: Rc::new(move |_, addr| {
            assert_eq!(addr, "192.0.2.1:443".parse().unwrap());
            let (conn, closes) = tracked_tcp_conn();
            attempts.borrow_mut().push(closes);
            Box::pin(async move { Ok(conn) })
        }),
    }
}

fn unused_network() -> Network {
    Network {
        resolve: Rc::new(|| panic!("unexpected resolve")),
        dial: Rc::new(|_, _| panic!("unexpected dial")),
    }
}

fn test_job(client: &Rc<dyn ssl::ConnectContext>) -> Rc<SslConnectJob> {
    SslConnectJob::new(
        &ConnectState::new(),
        client,
        SSLSocketParams::default(),
        unused_network(),
    )
}

#[test]
fn test_ssl_fallback_resets_transport_once() {
    for code in [
        ERR_CONNECTION_CLOSED,
        ERR_CONNECTION_RESET,
        ERR_SSL_PROTOCOL_ERROR,
        ERR_SSL_VERSION_OR_CIPHER_MISMATCH,
    ] {
        let executor = SingleThreadTaskExecutor::new();
        let client = fake_client(&executor.task_runner(), pending_handshake);
        let (raw, closes) = tracked_tcp_conn();
        let j = test_job(&client);
        *j.ssl_socket.borrow_mut() = Some(client.clone().create_connect_socket(
            raw,
            HostPortPair::default(),
            SocketConfig::default(),
        ));
        // Go's test has no runner, so its restart is synchronous.
        assert_eq!(j.do_ssl_connect_complete(code), ERR_IO_PENDING, "{code}");
        assert_eq!(j.next_state.get(), SslConnectState::SslTransportConnect);
        assert!(j.ssl_socket.borrow().is_none() && j.nested_socket.borrow().is_none());
        assert_eq!(closes.get(), 1);
        assert!(!j.disable_legacy_crypto_with_fallback.get());

        j.next_state.set(SslConnectState::SslNone);
        assert_eq!(
            j.do_ssl_connect_complete(code),
            code,
            "unexpected second attempt"
        );
        assert_eq!(j.next_state.get(), SslConnectState::SslNone);
    }
}

// Go's last case is a canceled context, which suppresses the restart. Here a
// canceled job is gone: see test_drop_ssl_connection_handle.
#[test]
fn test_ssl_does_not_restart_other_failures() {
    let executor = SingleThreadTaskExecutor::new();
    let j = test_job(&fake_client(&executor.task_runner(), pending_handshake));
    for code in [
        ERR_TIMED_OUT,
        ERR_CERT_AUTHORITY_INVALID,
        ERR_SSL_CLIENT_AUTH_CERT_NEEDED,
    ] {
        assert_eq!(j.do_ssl_connect_complete(code), code);
        assert_eq!(j.next_state.get(), SslConnectState::SslNone);
    }
}

#[tokio::test]
async fn test_ssl_transport_failure_before_handshake() {
    on_sequence(|runner| async move {
        let calls = Rc::new(Cell::new(0));
        let dial_calls = calls.clone();
        let network = Network {
            resolve: Rc::new(|| {
                Box::pin(async {
                    Ok(ServiceEndpoint {
                        addr: Some("[::1]:443".parse().unwrap()),
                        ech_config_list: Vec::new(),
                    })
                })
            }),
            dial: Rc::new(move |_, _| {
                dial_calls.set(dial_calls.get() + 1);
                Box::pin(async { Err(ERR_CONNECTION_RESET) })
            }),
        };
        let client = fake_client(&runner, |_| panic!("handshake without a transport"));
        let (conn, err) = await_connect(|done| {
            network.connect_ssl(
                &ConnectState::new(),
                &client,
                SSLSocketParams::default(),
                done,
            )
        })
        .await;
        assert!(conn.is_none());
        assert_eq!(err, ERR_CONNECTION_RESET);
        assert_eq!(calls.get(), 1);
    })
    .await;
}

#[tokio::test]
async fn test_ssl_nested_transport_ownership() {
    on_sequence(|runner| async move {
        let progress = ConnectState::new();
        let (attempts, resolved) = Default::default();
        let j = SslConnectJob::new(
            &progress,
            &fake_client(&runner, pending_handshake),
            SSLSocketParams::default(),
            tracked_network(&attempts, &resolved),
        );
        let rv = await_rv(|done| {
            let rv = j.do_transport_connect();
            // Stop between the two states to inspect the ownership transfer.
            let nested = j.nested_connect_job.borrow().clone().unwrap();
            *nested.delegate.borrow_mut() = Some(done);
            rv
        })
        .await;
        assert_eq!(rv, OK);
        let nested = j.nested_connect_job.borrow().clone().unwrap();
        assert!(
            nested.socket.borrow().is_some() && j.nested_socket.borrow().is_none(),
            "transport did not keep its socket until completion"
        );
        assert_eq!(j.do_transport_connect_complete(OK), OK);
        assert!(
            j.nested_socket.borrow().is_some() && nested.pass_socket().is_none(),
            "transport handoff failed"
        );
        // Go passes an empty server name, which fails before the ClientHello.
        // Here the host is left with a handshake that does not finish.
        assert_eq!(j.do_ssl_connect(), ERR_IO_PENDING);
        assert!(
            j.nested_socket.borrow().is_none()
                && j.nested_connect_job.borrow().is_none()
                && j.ssl_socket.borrow().is_some(),
            "TLS did not take ownership before Connect"
        );
        assert_eq!(
            progress.snapshot(),
            (LoadState::LoadStateSSLHandshake, true)
        );
        assert!(j.timer_is_running());
        j.reset_state_for_restart();
        let closes = attempts.borrow()[0].get();
        assert!(
            closes == 1 && j.ssl_socket.borrow().is_none() && !j.timer_is_running(),
            "restart leaked a transport or timer"
        );
        // The posted continuation of the restart finds the job gone.
        drop(j);
        settle().await;
        assert_eq!((attempts.borrow().len(), resolved.get()), (1, 1));
    })
    .await;
}

#[test]
fn test_ssl_certificate_error_passes_socket() {
    let executor = SingleThreadTaskExecutor::new();
    let client = fake_client(&executor.task_runner(), pending_handshake);
    let (raw, closes) = tracked_tcp_conn();
    let socket =
        client.clone().create_connect_socket(raw, HostPortPair::default(), SocketConfig::default());
    let j = test_job(&client);
    *j.ssl_socket.borrow_mut() = Some(socket.clone());
    assert_eq!(
        j.do_ssl_connect_complete(ERR_CERT_AUTHORITY_INVALID),
        ERR_CERT_AUTHORITY_INVALID,
        "certificate error was not preserved"
    );
    assert!(j.ssl_socket.borrow().is_none());
    let got = j.pass_socket().unwrap();
    assert!(
        Rc::ptr_eq(&got, &socket) && j.pass_socket().is_none() && closes.get() == 0,
        "certificate error did not transfer the socket exactly once"
    );
    socket.close();
    socket.close();
    assert_eq!(closes.get(), 1);
}

// The tests below are not in Go. They cover what its real handshakes and
// contexts do there.

#[tokio::test]
async fn test_ssl_connect_succeeds() {
    on_sequence(|runner| async move {
        let (attempts, resolved) = Default::default();
        let network = tracked_network(&attempts, &resolved);
        let progress = ConnectState::new();
        let handshake_progress = progress.clone();
        let client = fake_client(&runner, move |(transport, server, config)| {
            assert_eq!(
                handshake_progress.snapshot(),
                (LoadState::LoadStateSSLHandshake, true)
            );
            assert_eq!(server.host, "proxy.example");
            assert_eq!(config.alpn_protos, ["h2", "http/1.1"]);
            assert_eq!(config.ech_config_list, [1, 2, 3]);
            Box::pin(async move {
                Ok(HostTlsConn {
                    conn: transport,
                    negotiated_protocol: "h2".to_string(),
                    peer_application_settings: None,
                    version: 0x0304,
                    cipher_suite: 0x1301,
                })
            })
        });
        let params = SSLSocketParams {
            host_and_port: HostPortPair {
                host: "proxy.example".to_string(),
                port: 443,
            },
            ssl_config: SocketConfig {
                alpn_protos: vec!["h2".to_string(), "http/1.1".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        let (socket, rv) =
            await_connect(|done| network.connect_ssl(&progress, &client, params, done)).await;
        assert_eq!(rv, OK);
        let socket = socket.unwrap();
        // The finished job has gone away without taking the socket along.
        settle().await;
        assert!(socket.is_connected_and_idle());
        assert_eq!(socket.negotiated_protocol(), "h2");
        assert_eq!((attempts.borrow().len(), resolved.get()), (1, 1));
        assert_eq!(attempts.borrow()[0].get(), 0);
        socket.close();
        assert_eq!(attempts.borrow()[0].get(), 1);
    })
    .await;
}

// An ECH rejection restarts once, against the same address and without new
// DNS. The binding has no retry configs, so ECH is disabled.
#[tokio::test]
async fn test_ssl_ech_retry() {
    on_sequence(|runner| async move {
        let (attempts, resolved) = Default::default();
        let network = tracked_network(&attempts, &resolved);
        let seen = Rc::new(RefCell::new(Vec::new()));
        let seen_configs = seen.clone();
        let client = fake_client(&runner, move |(_transport, _, config)| {
            seen_configs.borrow_mut().push(config.ech_config_list);
            Box::pin(async { Err(net_error_to_io_error(ERR_ECH_NOT_NEGOTIATED)) })
        });
        let (socket, rv) = await_connect(|done| {
            network.connect_ssl(
                &ConnectState::new(),
                &client,
                SSLSocketParams::default(),
                done,
            )
        })
        .await;
        assert!(socket.is_none());
        assert_eq!(rv, ERR_ECH_NOT_NEGOTIATED);
        assert_eq!(*seen.borrow(), [vec![1, 2, 3], vec![]]);
        assert_eq!((attempts.borrow().len(), resolved.get()), (2, 1));
        assert!(attempts.borrow().iter().all(|closes| closes.get() == 1));
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn test_ssl_handshake_timeout() {
    on_sequence(|runner| async move {
        let (attempts, resolved) = Default::default();
        let network = tracked_network(&attempts, &resolved);
        let client = fake_client(&runner, pending_handshake);
        let start = tokio::time::Instant::now();
        let (socket, rv) = await_connect(|done| {
            network.connect_ssl(
                &ConnectState::new(),
                &client,
                SSLSocketParams::default(),
                done,
            )
        })
        .await;
        assert!(socket.is_none());
        assert_eq!(rv, ERR_TIMED_OUT);
        assert_eq!(start.elapsed().as_secs(), 30);
        assert_eq!((attempts.borrow().len(), resolved.get()), (1, 1));
        assert_eq!(attempts.borrow()[0].get(), 1);
    })
    .await;
}

#[tokio::test]
async fn test_drop_ssl_connection_handle() {
    // Go: a canceled context at the end of TestSSLDoesNotRestartOtherFailures.
    for during_handshake in [false, true] {
        on_sequence(|runner| async move {
            let (attempts, resolved) = Default::default();
            let mut network = tracked_network(&attempts, &resolved);
            let canceled = Rc::new(Cell::new(false));
            if !during_handshake {
                let canceled = canceled.clone();
                network.dial = Rc::new(move |_, _| {
                    let guard = DropFlag(canceled.clone());
                    Box::pin(async move {
                        let _guard = guard;
                        std::future::pending().await
                    })
                });
            }
            let handshake_canceled = canceled.clone();
            let client = fake_client(&runner, move |handshake| {
                let guard = DropFlag(handshake_canceled.clone());
                Box::pin(async move {
                    let _guard = guard;
                    pending_handshake(handshake).await
                })
            });
            let handle = network.connect_ssl(
                &ConnectState::new(),
                &client,
                SSLSocketParams::default(),
                Box::new(|_, _| panic!("a canceled connection completed")),
            );
            assert!(handle.is_some());
            settle().await;
            assert_eq!(attempts.borrow().len(), during_handshake as usize);
            assert!(!canceled.get());
            drop(handle);
            assert!(canceled.get());
            assert!(attempts.borrow().iter().all(|closes| closes.get() == 1));
            settle().await;
            assert_eq!(resolved.get(), 1);
        })
        .await;
    }
}
