// Tests of net/socket/connect_job.cc and tcp_connect_job.cc translated from
// naiveproxy-go e610e492 internal/net/socket/connect_job_test.go. A dropped
// host future stands for a canceled context.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;

use tokio::io::AsyncReadExt;
use tokio::sync::Notify;

use super::ssl_connect_job_test::*;
use super::*;
use crate::internal::base::{SingleThreadTaskExecutor, TimeDelta};
use crate::internal::net::base::*;
use crate::internal::testutil::{await_rv, on_sequence, result_cell, settle};

/// Sets its flag when a host future is dropped or has finished.
pub(super) struct DropFlag(pub(super) Rc<Cell<bool>>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

fn pending_operation(canceled: &Rc<Cell<bool>>) -> impl std::future::Future<Output = ()> {
    let guard = DropFlag(canceled.clone());
    async move {
        let _guard = guard;
        std::future::pending::<()>().await;
    }
}

/// Go: testutil.Await for a callback that carries a socket.
pub(super) async fn await_connect<S: 'static>(
    start: impl FnOnce(ConnectDone<S>) -> Option<Rc<dyn Any>>,
) -> (Option<S>, i32) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let _handle = start(Box::new(move |socket, rv| {
        let _ = tx.send((socket, rv));
    }));
    rx.await.expect("the completion callback was dropped")
}

#[test]
fn test_connect_job_pass_socket() {
    let executor = SingleThreadTaskExecutor::new();
    let job = ConnectJob::<HostConn>::new(&executor.task_runner(), TimeDelta::ZERO);
    assert!(
        job.pass_socket().is_none(),
        "handoff without a connected socket"
    );
    let (mut conn, closes) = tracked_tcp_conn();
    conn.remote_addr = Some("192.0.2.1:443".parse().unwrap());
    job.set_socket(Some(conn));
    let passed = job.pass_socket().expect("the socket was not transferred");
    assert_eq!(passed.remote_addr, Some("192.0.2.1:443".parse().unwrap()));
    assert!(
        job.pass_socket().is_none() && closes.get() == 0,
        "socket was closed or ownership was not transferred exactly once"
    );
}

#[tokio::test]
async fn test_connect_job_timeout_drops_socket() {
    on_sequence(|r| async move {
        let job = ConnectJob::<HostConn>::new(&r, TimeDelta::from_minutes(60));
        let (conn, closes) = tracked_tcp_conn();
        let canceled = Rc::new(Cell::new(false));
        let rv = await_rv(|done| {
            *job.delegate.borrow_mut() = Some(done);
            job.connect(|| {
                job.set_socket(Some(conn));
                job.reset_timer(TimeDelta::from_microseconds(1));
                job.spawn_host(pending_operation(&canceled));
                ERR_IO_PENDING
            })
        })
        .await;
        assert_eq!(rv, ERR_TIMED_OUT);
        assert!(job.pass_socket().is_none());
        assert_eq!(closes.get(), 1);
        assert!(canceled.get(), "the stage outlived its deadline");
        assert!(job.stage.borrow().is_none());
        assert!(job.delegate.borrow().is_none() && !job.timer_is_running());
    })
    .await;
}

#[tokio::test]
async fn test_connect_job_timers() {
    on_sequence(|r| async move {
        let job = ConnectJob::<HostConn>::new(&r, TimeDelta::from_minutes(60));
        let (got, done) = result_cell();
        *job.delegate.borrow_mut() = Some(done);
        let rv = job.connect(|| {
            let canceled = Rc::new(Cell::new(false));
            job.spawn_host(pending_operation(&canceled));
            assert!(job.timer_is_running(), "missing timer");
            job.reset_timer(TimeDelta::ZERO);
            assert!(
                !job.timer_is_running() && canceled.get() && job.stage.borrow().is_none(),
                "stage timer still running"
            );
            job.reset_timer(TimeDelta::from_microseconds(1));
            // Even an overdue task cannot interrupt a synchronous result.
            OK
        });
        assert_eq!(rv, OK);
        assert!(!job.timer_is_running() && job.delegate.borrow().is_none());
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        settle().await;
        assert_eq!(got.get(), None, "a completed job timed out");

        // Go: cancellation of the caller's context. Here the caller drops
        // the job, which ends its operation, its timer and its socket.
        let (conn, closes) = tracked_tcp_conn();
        let canceled = Rc::new(Cell::new(false));
        let (got, done) = result_cell();
        *job.delegate.borrow_mut() = Some(done);
        let rv = job.connect(|| {
            job.set_socket(Some(conn));
            job.reset_timer(TimeDelta::from_microseconds(1));
            job.spawn_host(pending_operation(&canceled));
            ERR_IO_PENDING
        });
        assert_eq!(rv, ERR_IO_PENDING);
        drop(job);
        assert!(canceled.get() && closes.get() == 1);
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        settle().await;
        assert_eq!(got.get(), None, "a canceled job completed");
    })
    .await;
}

// The host cannot deliver a socket after the timeout: its future is dropped
// together with whatever it had connected.
#[tokio::test]
async fn test_tcp_connect_job_late_dial() {
    for shutdown in [false, true] {
        on_sequence(|r| async move {
            let (conn, mut peer) = tokio::io::duplex(16);
            let conn = RefCell::new(Some(HostConn::new(conn)));
            let entered = Rc::new(Cell::new(false));
            let release = Rc::new(Notify::new());
            let (dial_entered, dial_release) = (entered.clone(), release.clone());
            let network = Network {
                resolve: Rc::new(|| panic!("the endpoint is already known")),
                dial: Rc::new(move |_, _| {
                    let conn = conn.borrow_mut().take().expect("dialed once");
                    dial_entered.set(true);
                    let release = dial_release.clone();
                    Box::pin(async move {
                        release.notified().await;
                        Ok(conn)
                    })
                }),
            };
            let job = TcpConnectJob::new(&r, network, &ConnectState::new());
            job.timeout_duration.set(TimeDelta::from_milliseconds(1));
            *job.endpoint.borrow_mut() = ServiceEndpoint {
                addr: Some("127.0.0.1:443".parse().unwrap()),
                ech_config_list: Vec::new(),
            };
            let results = Rc::new(Cell::new(0));
            let rv = await_rv(|done| {
                let results = results.clone();
                *job.delegate.borrow_mut() = Some(Box::new(move |rv| {
                    results.set(results.get() + 1);
                    done(rv);
                }));
                let rv = job.connect(|| job.connect_internal());
                assert_eq!(rv, ERR_IO_PENDING);
                rv
            })
            .await;
            assert!(entered.get());
            assert_eq!(rv, ERR_TIMED_OUT);
            if shutdown {
                r.stop();
            }
            let mut buf = [0u8; 1];
            let n = peer.read(&mut buf).await.unwrap();
            assert_eq!(
                n, 0,
                "late socket was not closed after timeout (shutdown={shutdown})"
            );
            release.notify_one();
            settle().await;
            assert!(
                results.get() == 1 && job.pass_socket().is_none(),
                "late completion escaped the timed-out job"
            );
        })
        .await;
    }
}

#[tokio::test]
async fn test_tcp_endpoint_exhaustion() {
    for (dns, dial, want) in [
        (ERR_NAME_NOT_RESOLVED, OK, ERR_NAME_NOT_RESOLVED),
        (OK, ERR_CONNECTION_REFUSED, ERR_CONNECTION_REFUSED),
        (OK, ERR_NETWORK_IO_SUSPENDED, ERR_NETWORK_IO_SUSPENDED),
        (OK, OK, OK),
        // The host must not report a pending operation as its result.
        (ERR_IO_PENDING, OK, ERR_UNEXPECTED),
        (OK, ERR_IO_PENDING, ERR_UNEXPECTED),
    ] {
        on_sequence(|runner| async move {
            let progress = ConnectState::new();
            let calls = Rc::new(Cell::new(0));
            let addr: SocketAddr = "[::1]:8443".parse().unwrap();
            let (resolve_progress, dial_progress) = (progress.clone(), progress.clone());
            let (conn, closes) = tracked_tcp_conn();
            let conn = RefCell::new(Some(conn));
            let dial_calls = calls.clone();
            let network = Network {
                resolve: Rc::new(move || {
                    assert_eq!(
                        resolve_progress.snapshot(),
                        (LoadState::LoadStateResolvingHost, false),
                        "during DNS"
                    );
                    Box::pin(async move {
                        if dns != OK {
                            return Err(dns);
                        }
                        Ok(ServiceEndpoint {
                            addr: Some(addr),
                            ech_config_list: Vec::new(),
                        })
                    })
                }),
                dial: Rc::new(move |proto, endpoint| {
                    assert_eq!(
                        dial_progress.snapshot(),
                        (LoadState::LoadStateConnecting, false),
                        "during connect"
                    );
                    assert!(dial_calls.get() == 0 && proto == "tcp" && endpoint == addr);
                    dial_calls.set(dial_calls.get() + 1);
                    let conn = conn.borrow_mut().take().unwrap();
                    Box::pin(async move {
                        if dial != OK {
                            Err(dial)
                        } else {
                            Ok(conn)
                        }
                    })
                }),
            };
            let (got, err) =
                await_connect(|done| network.connect_tcp(&progress, &runner, done)).await;
            assert_eq!(err, want);
            assert_eq!(got.is_some(), want == OK);
            assert_eq!(calls.get() != 0, dns == OK);
            assert_eq!(closes.get() == 1, dial != OK);
            assert_eq!(progress.snapshot().1, want == OK, "established after {err}");
        })
        .await;
    }
}

// Not in Go. The four minutes cover both resolution and connect.
#[tokio::test(start_paused = true)]
async fn test_tcp_connection_timeout() {
    on_sequence(|runner| async move {
        let network = Network {
            resolve: Rc::new(|| {
                Box::pin(async {
                    tokio::time::sleep(std::time::Duration::from_secs(150)).await;
                    Ok(ServiceEndpoint {
                        addr: Some("192.0.2.1:443".parse().unwrap()),
                        ech_config_list: Vec::new(),
                    })
                })
            }),
            dial: Rc::new(|_, _| Box::pin(std::future::pending())),
        };
        let start = tokio::time::Instant::now();
        let (got, rv) =
            await_connect(|done| network.connect_tcp(&ConnectState::new(), &runner, done)).await;
        assert!(got.is_none());
        assert_eq!(rv, ERR_TIMED_OUT);
        assert_eq!(start.elapsed().as_secs(), 240);
    })
    .await;
}

// Not in Go, where the caller cancels a context instead.
#[tokio::test]
async fn test_drop_tcp_connection_handle() {
    on_sequence(|runner| async move {
        let canceled = Rc::new(Cell::new(false));
        let dial_canceled = canceled.clone();
        let network = Network {
            resolve: Rc::new(|| {
                Box::pin(async {
                    Ok(ServiceEndpoint {
                        addr: Some("192.0.2.1:443".parse().unwrap()),
                        ech_config_list: Vec::new(),
                    })
                })
            }),
            dial: Rc::new(move |_, _| {
                let guard = DropFlag(dial_canceled.clone());
                Box::pin(async move {
                    let _guard = guard;
                    std::future::pending().await
                })
            }),
        };
        let progress = ConnectState::new();
        let handle = network.connect_tcp(
            &progress,
            &runner,
            Box::new(|_, _| panic!("a canceled connection completed")),
        );
        assert!(handle.is_some());
        settle().await;
        assert_eq!(progress.snapshot(), (LoadState::LoadStateConnecting, false));
        assert!(!canceled.get());
        drop(handle);
        assert!(canceled.get(), "the dial outlived its job");
        settle().await;
    })
    .await;
}
