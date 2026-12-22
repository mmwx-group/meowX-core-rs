// Tests of net/socket/client_socket_handle.cc translated from naiveproxy-go
// e610e492 internal/net/socket/client_socket_handle_test.go.

use std::cell::Cell;
use std::rc::Rc;

use tokio::sync::Notify;

use super::transport_client_socket_pool_test::*;
use super::*;
use crate::internal::base::{SingleThreadTaskExecutor, TimeDelta};
use crate::internal::net::base::*;
use crate::internal::net::spdy::Priority;
use crate::internal::testutil::{on_sequence, settle};

#[tokio::test]
async fn test_reinit_pending_handle() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 1);
        let r = PoolRequest::new();
        let finish = Rc::new(Notify::new());
        let s = PoolSocket::new(true);
        let (connect_socket, connect_finish) = (s.clone(), finish.clone());
        let connect = blocking_connect(move |_| {
            let (s, finish) = (connect_socket.clone(), connect_finish.clone());
            async move {
                finish.notified().await;
                (Some(s as Rc<dyn StreamSocket>), OK)
            }
        });
        assert_eq!(r.init(&p, 1, connect), ERR_IO_PENDING);
        let previous = r.done.borrow().clone();
        // Init cancels the old request but leaves its job in the group.
        // At the group limit this request can only receive the old job.
        assert_eq!(r.init(&p, 1, new_socket()), ERR_IO_PENDING);
        finish.notify_one();
        r.wait(OK).await;
        assert!(
            r.handle.initialized.get()
                && is_socket(&r.handle.socket(), &s)
                && !r.cancel_request(true),
            "completed job was not transferred to its new owner"
        );
        assert_eq!(previous.get(), None, "replaced request completed");
        // A second Init releases the initialized socket, then takes it back
        // synchronously without posting a callback.
        assert_eq!(r.init(&p, 1, new_socket()), OK);
        assert!(
            is_socket(&r.handle.socket(), &s)
                && r.handle.initialized.get()
                && r.handle.callback.borrow().is_none(),
            "failed synchronous reuse"
        );
        s.idle.set(false);
        r.reset();
        r.reset();
        assert!(
            s.closed.get() == 1 && !r.cancel_request(true) && r.handle.socket().is_none(),
            "repeated reset did not release the socket exactly once"
        );
        no_pool_sockets(&p);
        p.close();
    })
    .await;
}

#[tokio::test]
async fn test_reset_posted_handle() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 2, 2);
        let h = ClientSocketHandle::new();
        let pending = || {
            Rc::new(CallbackResultPair {
                handle: Rc::downgrade(&h),
                result: OK,
            })
        };
        // Hold the posted tasks so that an old callback runs after the
        // same handle has a new callback waiting.
        let post = |port, pending: &Rc<CallbackResultPair>| {
            *h.pool.borrow_mut() = Some(Rc::downgrade(&p));
            let socket = PoolSocket::new(false);
            let g = p.get_or_create_group(&preamble(port));
            p.hand_out_socket(socket.clone(), &h, &g);
            p.pending_callback_map
                .borrow_mut()
                .insert(Rc::as_ptr(&h), pending.clone());
            socket
        };
        *h.callback.borrow_mut() = Some(Box::new(|_| panic!("stale completion")));
        let old = pending();
        let first = post(1, &old);
        h.reset();
        h.reset();
        let calls = Rc::new(Cell::new(0));
        assert!(
            h.callback.borrow().is_none(),
            "reset retained the old callback"
        );
        let (weak, callback_calls) = (Rc::downgrade(&h), calls.clone());
        *h.callback.borrow_mut() = Some(Box::new(move |_| {
            let h = weak.upgrade().unwrap();
            assert!(
                h.callback.borrow().is_none() && h.initialized.get(),
                "callback ran before completion was committed"
            );
            callback_calls.set(callback_calls.get() + 1);
            h.reset();
        }));
        let next = pending();
        let second = post(2, &next);
        p.run_posted_user_callback(&old);
        assert!(
            first.closed.get() == 1
                && second.closed.get() == 0
                && is_socket(&h.socket(), &second)
                && calls.get() == 0,
            "stale completion took the replacement's socket"
        );
        p.run_posted_user_callback(&next);
        h.reset();
        assert!(
            second.closed.get() == 1 && calls.get() == 1,
            "replacement callback did not release its socket"
        );
        no_pool_sockets(&p);
        p.close();
    })
    .await;
}

#[tokio::test]
async fn test_failed_handle_completion() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 1);
        let r = PoolRequest::new();
        let s = PoolSocket::new(false);
        for sock in [None, Some(&s)] {
            let connect = match sock {
                None => blocking_connect(|_| async { (None, ERR_CONNECTION_CLOSED) }),
                Some(s) => with_socket(s, ERR_CONNECTION_CLOSED),
            };
            assert_eq!(r.init(&p, 1, connect), ERR_IO_PENDING);
            r.wait(ERR_CONNECTION_CLOSED).await;
            let has_expected_socket = match sock {
                None => r.handle.socket().is_none(),
                Some(s) => is_socket(&r.handle.socket(), s),
            };
            assert!(
                r.handle.initialized.get() == sock.is_some()
                    && has_expected_socket
                    && r.handle.callback.borrow().is_none()
                    && r.handle.pool.borrow().is_some() == sock.is_some()
                    && !r.cancel_request(true),
                "failure transferred incorrect socket ownership"
            );
            r.reset();
            no_pool_sockets(&p);
        }
        p.close();
        assert_eq!(r.init(&p, 1, new_socket()), ERR_ABORTED);
        assert!(
            r.handle.pool.borrow().is_none()
                && r.handle.group.borrow().is_none()
                && s.closed.get() == 1,
            "closed pool retained a handle"
        );
    })
    .await;
}

// Go cancels while the result travels between goroutines. Here the
// cancellation comes either after the pool has taken the result and posted
// the callback, or once that callback has run.
#[tokio::test]
async fn test_cancel_handle_during_completion() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 1);
        let r = Rc::new(PoolRequest::new());
        for i in 0..60 {
            let s = PoolSocket::new(false);
            let result = if i % 2 == 0 {
                ERR_CONNECTION_CLOSED
            } else {
                OK
            };
            let before_callback = i % 3 != 0;
            let canceled = Rc::new(Cell::new(false));
            let connect: ConnectFunc = {
                let (s, r, canceled) = (s.clone(), Rc::downgrade(&r), canceled.clone());
                Rc::new(move |_, done| {
                    if i % 4 == 0 {
                        done(None, result);
                    } else {
                        done(Some(s.clone()), result);
                    }
                    if before_callback {
                        canceled.set(r.upgrade().unwrap().cancel_request(true));
                    }
                    None
                })
            };
            let rv = r.start_connect_func(&p, preamble(1), Priority::Highest, true, connect);
            assert_eq!(rv, ERR_IO_PENDING);
            settle().await;
            if !before_callback {
                canceled.set(r.cancel_request(true));
            }
            assert_eq!(canceled.get(), before_callback);
            if !canceled.get() {
                r.wait(result).await;
            }
            r.reset();
            settle().await;
            assert!(
                !r.is_done()
                    && r.handle.pool.borrow().is_none()
                    && (s.closed.get() == 1) == (i % 4 != 0),
                "completion and cancellation disagreed about socket ownership"
            );
            no_pool_sockets(&p);
        }
        p.close();
    })
    .await;
}

#[test]
fn test_used_idle_timeout_is_per_pool() {
    let executor = SingleThreadTaskExecutor::new();
    let runner = executor.task_runner();
    for (p, limit) in [
        (test_pool(&runner, 1, 1), TimeDelta::from_seconds(300)),
        (
            Pool::new(&runner, 1, 1, TimeDelta::from_minutes(1)),
            TimeDelta::from_minutes(1),
        ),
    ] {
        let s = PoolSocket::new(true);
        let g = p.get_or_create_group(&preamble(1));
        p.add_idle_socket(s.clone(), &g);
        let expiry = g.idle_sockets.borrow()[0].start_time + limit;
        p.cleanup_idle_sockets_in_group(false, &g, expiry - TimeDelta::from_microseconds(1));
        let before = p.idle_socket_count.get();
        p.cleanup_idle_sockets_in_group(false, &g, expiry);
        let at = p.idle_socket_count.get();
        p.close_retired_sockets();
        assert_eq!(
            (before, at, s.closed.get()),
            (1, 0, 1),
            "idle sockets before and at {limit:?}"
        );
        p.close();
        no_pool_sockets(&p);
    }
}
