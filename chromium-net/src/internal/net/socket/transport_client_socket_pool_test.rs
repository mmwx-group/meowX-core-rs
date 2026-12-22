// Tests of net/socket/transport_client_socket_pool.cc translated from
// naiveproxy-go e610e492 internal/net/socket/transport_client_socket_pool_test.go.
//
// The test and the network sequence share a thread. Where Go calls into the
// sequence from another goroutine, the test calls directly; where it waits
// for one, the test lets the sequence run.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;

use tokio::sync::Notify;

use super::connect_job_test::DropFlag;
use super::*;
use crate::internal::base::{
    time_ticks_now, SingleThreadTaskExecutor, SingleThreadTaskRunner, Token,
};
use crate::internal::net::base::*;
use crate::internal::net::spdy::{Priority, MAXIMUM_PRIORITY};
use crate::internal::testutil::{on_sequence, settle};
use crate::internal::url::SchemeHostPort;

pub(super) fn test_pool(runner: &Rc<SingleThreadTaskRunner>, limit: i64, group: i64) -> Rc<Pool> {
    Pool::new(runner, limit, group, USED_IDLE_SOCKET_TIMEOUT)
}

#[derive(Default)]
pub(super) struct PoolSocket {
    pub(super) idle: Cell<bool>,
    pub(super) closed: Cell<i32>,
}

impl PoolSocket {
    pub(super) fn new(idle: bool) -> Rc<PoolSocket> {
        let s = Rc::new(PoolSocket::default());
        s.idle.set(idle);
        s
    }
}

impl AsyncStream for PoolSocket {
    fn read_async(&self, _buf: IOBuffer, _callback: CompletionOnceCallback) -> i32 {
        ERR_UNEXPECTED
    }
    fn write_async(&self, _buf: IOBuffer, _callback: CompletionOnceCallback) -> i32 {
        ERR_UNEXPECTED
    }
    fn close_write_async(&self, _callback: CompletionOnceCallback) -> i32 {
        ERR_UNEXPECTED
    }
}

impl StreamSocket for PoolSocket {
    fn close(&self) {
        self.closed.set(self.closed.get() + 1);
        self.idle.set(false);
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn is_connected_and_idle(&self) -> bool {
        self.idle.get()
    }
}

/// Go: `r.Socket == s`.
pub(super) fn is_socket(socket: &Option<Rc<dyn StreamSocket>>, want: &Rc<PoolSocket>) -> bool {
    let want: Rc<dyn StreamSocket> = want.clone();
    socket
        .as_ref()
        .is_some_and(|socket| Rc::ptr_eq(socket, &want))
}

type ConnectResult = (Option<Rc<dyn StreamSocket>>, i32);
/// The Go functions block until their context is done. Here the pool drops
/// the future.
pub(super) type BlockingConnect =
    Rc<dyn Fn(Rc<ConnectState>) -> Pin<Box<dyn Future<Output = ConnectResult>>>>;

pub(super) fn blocking_connect<Fut: Future<Output = ConnectResult> + 'static>(
    f: impl Fn(Rc<ConnectState>) -> Fut + 'static,
) -> BlockingConnect {
    Rc::new(move |state| Box::pin(f(state)))
}

fn async_connect(p: &Rc<Pool>, f: BlockingConnect) -> ConnectFunc {
    let runner = p.runner.clone();
    Rc::new(move |state, done| {
        let connect = f(state);
        let task = runner.spawn_host(async move {
            let (socket, rv) = connect.await;
            done(socket, rv);
        });
        Some(Rc::new(task) as Rc<dyn Any>)
    })
}

pub(super) fn new_socket() -> BlockingConnect {
    blocking_connect(|_| async {
        let socket: Rc<dyn StreamSocket> = PoolSocket::new(false);
        (Some(socket), OK)
    })
}

/// Returns this socket, for tests that need to know it.
pub(super) fn with_socket(s: &Rc<PoolSocket>, rv: i32) -> BlockingConnect {
    let s = s.clone();
    blocking_connect(move |_| {
        let socket: Rc<dyn StreamSocket> = s.clone();
        async move { (Some(socket), rv) }
    })
}

/// Go: `<-ctx.Done(); return nil, ctx.Err()`.
fn until_canceled() -> BlockingConnect {
    blocking_connect(|_| std::future::pending())
}

pub(super) struct PoolRequest {
    pub(super) handle: Rc<ClientSocketHandle>,
    pub(super) done: RefCell<Rc<Cell<Option<i32>>>>,
    pub(super) stalled: Cell<bool>,
    pub(super) immediate: Cell<bool>,
}

impl PoolRequest {
    pub(super) fn new() -> PoolRequest {
        PoolRequest {
            handle: ClientSocketHandle::new(),
            done: RefCell::default(),
            stalled: Cell::new(false),
            immediate: Cell::new(false),
        }
    }

    fn start(
        &self,
        p: &Rc<Pool>,
        id: GroupID,
        priority: Priority,
        respect_limits: bool,
        connect: BlockingConnect,
    ) -> i32 {
        self.start_connect_func(p, id, priority, respect_limits, async_connect(p, connect))
    }

    pub(super) fn start_connect_func(
        &self,
        p: &Rc<Pool>,
        id: GroupID,
        priority: Priority,
        respect_limits: bool,
        connect: ConnectFunc,
    ) -> i32 {
        let done: Rc<Cell<Option<i32>>> = Rc::default();
        *self.done.borrow_mut() = done.clone();
        let connecting = p.connecting_socket_count.get();
        let rv = self.handle.init(
            p,
            id,
            priority,
            respect_limits,
            connect,
            Box::new(move |rv| {
                assert_eq!(done.replace(Some(rv)), None);
            }),
        );
        self.stalled
            .set(rv == ERR_IO_PENDING && p.connecting_socket_count.get() == connecting);
        rv
    }

    pub(super) fn init(&self, p: &Rc<Pool>, port: u16, connect: BlockingConnect) -> i32 {
        self.start(p, preamble(port), Priority::Highest, true, connect)
    }

    pub(super) fn reset(&self) {
        self.handle.reset();
    }

    pub(super) fn cancel_request(&self, cancel_job: bool) -> bool {
        self.handle.cancel_request(cancel_job)
    }

    pub(super) fn is_done(&self) -> bool {
        self.done.borrow().get().is_some()
    }

    pub(super) async fn wait(&self, want: i32) {
        let done = self.done.borrow().clone();
        for _ in 0..1000 {
            if let Some(rv) = done.take() {
                assert_eq!(rv, want);
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("socket completion did not arrive");
    }

    pub(super) fn group(&self) -> Rc<Group> {
        self.handle.group.borrow().clone().expect("request group")
    }
}

fn begin_pool_request(
    p: &Rc<Pool>,
    id: GroupID,
    priority: Priority,
    respect_limits: bool,
    connect: BlockingConnect,
) -> PoolRequest {
    let r = PoolRequest::new();
    let rv = r.start(p, id, priority, respect_limits, connect);
    if rv != ERR_IO_PENDING {
        r.immediate.set(true);
        r.done.borrow().set(Some(rv));
    }
    r
}

fn group_id(host: &str, port: u16) -> GroupID {
    GroupID {
        destination: SchemeHostPort {
            scheme: "http".to_string(),
            host: host.to_string(),
            port,
        },
        network_anonymization_key: Token::default(),
    }
}

pub(super) fn preamble(port: u16) -> GroupID {
    group_id("preamble", port)
}

pub(super) fn no_pool_sockets(p: &Rc<Pool>) {
    assert_eq!(
        (p.sockets_in_use(), p.group_map.borrow().len()),
        (0, 0),
        "held slots and groups"
    );
}

#[tokio::test]
async fn test_pending_requests() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 2040);
        let a = begin_pool_request(&p, preamble(0), Priority::Lowest, true, new_socket());
        a.wait(OK).await;
        let b = begin_pool_request(
            &p,
            group_id("target", 0),
            MAXIMUM_PRIORITY,
            false,
            new_socket(),
        );
        b.wait(OK).await;
        let q = begin_pool_request(&p, preamble(1), Priority::Highest, true, new_socket());
        assert!(q.stalled.get(), "lost soft cap");
        a.reset();
        settle().await;
        assert!(!q.is_done(), "dispatched at cap");
        b.reset();
        q.wait(OK).await;
        q.reset();
        no_pool_sockets(&p);
        p.close();
    })
    .await;
}

#[tokio::test]
async fn test_stalled_group_priority_fifo_and_cancellation() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 2040);
        let first = begin_pool_request(&p, preamble(0), Priority::Lowest, true, new_socket());
        first.wait(OK).await;
        let add = |port, priority| {
            let r = begin_pool_request(&p, preamble(port), priority, true, new_socket());
            assert!(r.stalled.get(), "unexpected immediate slot");
            r
        };
        let d = add(9, Priority::Highest);
        let e = add(4, Priority::Lowest);
        let a = add(4, Priority::Highest);
        let cancel_same = add(4, Priority::Highest);
        let b = add(4, Priority::Highest);
        let cancel_low = add(4, Priority::Throttled);
        let c = add(7, Priority::Highest);
        assert!(
            cancel_same.cancel_request(true)
                && !cancel_same.cancel_request(true)
                && cancel_low.cancel_request(true),
            "cancellation"
        );
        first.reset();
        for r in [&a, &b, &c, &d, &e] {
            r.wait(OK).await;
            r.reset();
        }
        no_pool_sockets(&p);
        p.close();
    })
    .await;
}

// Go runs the release and the cancellation on two goroutines. Here they take
// turns, with the sequence running for a varying time in between.
#[tokio::test]
async fn test_release_and_cancel_race() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 2040);
        let mut outcomes = [0, 0];
        for i in 0..100 {
            let first = begin_pool_request(&p, preamble(1), Priority::Lowest, true, new_socket());
            first.wait(OK).await;
            let other = begin_pool_request(&p, preamble(2), Priority::Highest, true, new_socket());
            let removed;
            if i % 2 == 0 {
                first.reset();
                for _ in 0..i / 10 {
                    tokio::task::yield_now().await;
                }
                removed = other.cancel_request(true);
            } else {
                removed = other.cancel_request(true);
                first.reset();
            }
            outcomes[removed as usize] += 1;
            if !removed {
                other.wait(OK).await;
                other.reset();
            }
            no_pool_sockets(&p);
        }
        assert!(outcomes[0] > 0 && outcomes[1] > 0, "{outcomes:?}");
        p.close();
    })
    .await;
}

#[test]
fn test_socket_pool_additional_capacity() {
    use SocketPoolExpandability::{Capped, Uncapped};
    for (in_use, cap, want) in [
        (-1, 2048, Capped),
        (0, -1, Capped),
        (0, 1 << 16, Capped),
        (1 << 16, 2048, Capped),
        (2047, 2048, Uncapped),
        (2048, 2048, Capped),
        (2049, 2048, Capped),
        (0, 0, Capped),
    ] {
        assert_eq!(
            next_expandability_common_impl(in_use, cap),
            want,
            "in_use={in_use} cap={cap}"
        );
    }
}

#[tokio::test]
async fn test_preamble_group_id_order() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 2040);
        let first = begin_pool_request(&p, preamble(1), Priority::Lowest, true, new_socket());
        first.wait(OK).await;
        let add = |index, key| {
            let mut id = preamble(index);
            id.network_anonymization_key = key;
            begin_pool_request(&p, id, Priority::Lowest, true, new_socket())
        };
        let d = add(3, Token([0x100, 0]));
        let c = add(3, Token([1, 0x100]));
        let a = add(2, Token([0xff << 56, 0]));
        let b = add(3, Token([1, 0xff]));
        let cancel = add(3, Token([0x100, 0]));
        assert!(cancel.cancel_request(true), "duplicate key was not queued");
        first.reset();
        for r in [&a, &b, &c, &d] {
            r.wait(OK).await;
            r.reset();
        }
        no_pool_sockets(&p);
        p.close();
    })
    .await;
}

#[tokio::test]
async fn test_group_idle_selection_and_caps() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 3, 2);
        let id = group_id("one.test", 443);
        let (first, last) = (PoolSocket::new(false), PoolSocket::new(false));
        let unlimited = |id: &GroupID, connect| {
            begin_pool_request(&p, id.clone(), MAXIMUM_PRIORITY, false, connect)
        };
        let a = unlimited(&id, with_socket(&first, OK));
        a.wait(OK).await;
        let b = unlimited(&id, with_socket(&last, OK));
        b.wait(OK).await;
        assert!(is_socket(&a.handle.socket(), &first) && is_socket(&b.handle.socket(), &last));
        first.idle.set(true);
        last.idle.set(true);
        let pending = begin_pool_request(&p, id.clone(), Priority::Highest, true, new_socket());
        assert!(pending.stalled.get(), "per-group cap");
        a.reset();
        pending.wait(OK).await;
        assert!(
            is_socket(&pending.handle.socket(), &first),
            "idle not handed to waiter"
        );
        pending.reset();
        b.reset();
        let mut other_key = id.clone();
        other_key.network_anonymization_key = Token([1, 0]);
        for other in [
            other_key,
            group_id("one.test", 80),
            group_id("two.test", 443),
        ] {
            let fresh = unlimited(&other, new_socket());
            fresh.wait(OK).await;
            assert!(!fresh.immediate.get(), "cross-group reuse");
            fresh.reset();
        }
        let winner = unlimited(&id, new_socket());
        winner.wait(OK).await;
        assert!(
            winner.immediate.get() && is_socket(&winner.handle.socket(), &last),
            "not the last used socket"
        );
        winner.reset();
        let winner_group = p.group_map.borrow()[0].clone();
        winner_group.idle_sockets.borrow_mut()[0].start_time =
            time_ticks_now() - USED_IDLE_SOCKET_TIMEOUT;
        last.idle.set(false);
        let next = unlimited(&id, new_socket());
        next.wait(OK).await;
        assert!(
            first.closed.get() == 1 && last.closed.get() == 1 && !next.immediate.get(),
            "expired or busy idle socket retained"
        );
        next.reset();
        no_pool_sockets(&p);
        p.close();
    })
    .await;
}

#[tokio::test]
async fn test_close_one_idle_socket_at_capacity() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 2040);
        let s = PoolSocket::new(false);
        let first =
            begin_pool_request(&p, preamble(0), Priority::Lowest, true, with_socket(&s, OK));
        first.wait(OK).await;
        s.idle.set(true);
        first.reset();
        let other = begin_pool_request(&p, preamble(1), Priority::Lowest, true, new_socket());
        other.wait(OK).await;
        assert!(
            !other.stalled.get() && s.closed.get() == 1,
            "idle socket did not give up slot"
        );
        other.reset();
        no_pool_sockets(&p);
        p.close();
    })
    .await;
}

#[tokio::test]
async fn test_backup_job_timer() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 2, 2);
        let id = group_id("example", 443);
        let n = Rc::new(Cell::new(0));
        let unblock = Rc::new(Notify::new());
        let connect = {
            let (n, unblock) = (n.clone(), unblock.clone());
            blocking_connect(move |_| {
                n.set(n.get() + 1);
                let (first, unblock) = (n.get() == 1, unblock.clone());
                async move {
                    let s = PoolSocket::new(false);
                    if first {
                        unblock.notified().await;
                        s.idle.set(true);
                    }
                    (Some(s as Rc<dyn StreamSocket>), OK)
                }
            })
        };
        let r = begin_pool_request(&p, id.clone(), MAXIMUM_PRIORITY, false, connect);
        settle().await;
        assert_eq!(n.get(), 1);
        let g = r.group();
        let fire = || {
            g.stop_backup_job_timer();
            g.on_backup_job_timer_fired();
        };
        let no_backup = || g.jobs.borrow().len() == 1 && g.backup_job_timer_is_running();
        fire();
        assert!(no_backup(), "backup during DNS");
        g.jobs.borrow()[0]
            .state
            .set(LoadState::LoadStateConnecting, false);
        p.socket_soft_cap.set(1);
        p.update_expandability_before_allocation();
        fire();
        assert!(no_backup(), "backup at pool limit");
        p.socket_soft_cap.set(2);
        p.update_expandability_after_release();
        p.max_sockets_per_group.set(1);
        fire();
        assert!(no_backup(), "backup at group limit");
        p.max_sockets_per_group.set(2);
        fire();
        r.wait(OK).await;
        assert_eq!(n.get(), 2);
        unblock.notify_one();
        settle().await;
        let reused = begin_pool_request(&p, id, MAXIMUM_PRIORITY, false, new_socket());
        reused.wait(OK).await;
        assert!(
            reused.immediate.get()
                && !Rc::ptr_eq(
                    &reused.handle.socket().unwrap(),
                    &r.handle.socket().unwrap()
                ),
            "late success was not reusable"
        );
        r.reset();
        reused.reset();
        p.close_idle_sockets();
        no_pool_sockets(&p);
        p.close();
    })
    .await;
}

// Not in Go, whose tests only fire the timer by hand.
#[tokio::test(start_paused = true)]
async fn test_backup_job_timer_interval() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 2, 2);
        let starts: Rc<RefCell<Vec<u128>>> = Rc::default();
        let connect = {
            let (starts, begin) = (starts.clone(), tokio::time::Instant::now());
            blocking_connect(move |state| {
                starts.borrow_mut().push(begin.elapsed().as_millis());
                state.set(LoadState::LoadStateConnecting, false);
                std::future::pending()
            })
        };
        let r = begin_pool_request(
            &p,
            group_id("example", 443),
            Priority::Highest,
            true,
            connect,
        );
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert_eq!(*starts.borrow(), [0, 250], "one backup job after 250 ms");
        assert!(r.cancel_request(true));
        p.close();
        settle().await;
        no_pool_sockets(&p);
    })
    .await;
}

// Filling the last slot leaves the previous expandability in force.
// A backup uses that state, even if it takes the pool over the soft cap.
#[tokio::test]
async fn test_backup_job_after_last_slot() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 2, 2);
        let first = begin_pool_request(&p, preamble(1), Priority::Highest, true, until_canceled());
        let last = begin_pool_request(
            &p,
            group_id("example", 0),
            Priority::Highest,
            true,
            until_canceled(),
        );
        let g = last.group();
        g.stop_backup_job_timer();
        g.jobs.borrow()[0]
            .state
            .set(LoadState::LoadStateConnecting, false);
        g.on_backup_job_timer_fired();
        assert_eq!(
            (p.expandability(), p.sockets_in_use()),
            (SocketPoolExpandability::Uncapped, 3),
            "after backup"
        );
        assert!(last.cancel_request(true), "last request not removed");
        assert_eq!(
            (p.expandability(), p.sockets_in_use()),
            (SocketPoolExpandability::Capped, 2),
            "after forced cancellation"
        );
        assert!(first.cancel_request(false), "first request not removed");
        p.close();
        no_pool_sockets(&p);
    })
    .await;
}

#[tokio::test]
async fn test_no_backup_after_connect_or_for_preamble() {
    for id in [preamble(4), group_id("example", 0)] {
        on_sequence(|runner| async move {
            let p = test_pool(&runner, 2, 2);
            let started = Rc::new(Cell::new(false));
            let connect_started = started.clone();
            let connect = blocking_connect(move |s: Rc<ConnectState>| {
                s.establishing_proxy_tunnel();
                connect_started.set(true);
                std::future::pending()
            });
            let r = begin_pool_request(&p, id.clone(), MAXIMUM_PRIORITY, false, connect);
            settle().await;
            assert!(started.get());
            let g = r.group();
            if id.destination.host == "preamble" {
                assert!(!g.backup_job_timer_is_running(), "preamble timer");
            } else {
                g.stop_backup_job_timer();
                g.on_backup_job_timer_fired();
                assert!(
                    g.jobs.borrow().len() == 1 && !g.backup_job_timer_is_running(),
                    "backup after connect"
                );
            }
            p.close();
            r.wait(ERR_ABORTED).await;
            no_pool_sockets(&p);
        })
        .await;
    }
}

#[tokio::test]
async fn test_cancel_posted_callback() {
    for disconnect in [true, false] {
        on_sequence(|runner| async move {
            let p = test_pool(&runner, 2, 2);
            let id = preamble(0);
            let h = ClientSocketHandle::new();
            *h.pool.borrow_mut() = Some(Rc::downgrade(&p));
            let sock = PoolSocket::new(true);
            *h.callback.borrow_mut() = Some(Box::new(|_| panic!("canceled callback ran")));
            let pending = Rc::new(CallbackResultPair {
                handle: Rc::downgrade(&h),
                result: OK,
            });
            let g = p.get_or_create_group(&id);
            p.hand_out_socket(sock.clone(), &h, &g);
            p.pending_callback_map
                .borrow_mut()
                .insert(Rc::as_ptr(&h), pending.clone());
            assert!(
                h.cancel_request(disconnect)
                    && h.socket().is_none()
                    && h.callback.borrow().is_none(),
                "completed socket not reclaimed"
            );
            p.run_posted_user_callback(&pending);
            assert_eq!(
                sock.closed.get() != 0,
                disconnect,
                "unexpected socket reuse"
            );
            p.close();
            assert_eq!(sock.closed.get(), 1, "socket leaked");
            no_pool_sockets(&p);
        })
        .await;
    }
}

#[tokio::test]
async fn test_expandability_between_attempts() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 2);
        let id = preamble(1);
        let finish = Rc::new(Notify::new());
        let connect_finish = finish.clone();
        let old = begin_pool_request(
            &p,
            id.clone(),
            Priority::Highest,
            true,
            blocking_connect(move |_| {
                let finish = connect_finish.clone();
                async move {
                    finish.notified().await;
                    (None, ERR_CONNECTION_CLOSED)
                }
            }),
        );
        // The first allocation saw zero sockets. Using the last slot does
        // not change expandability until another allocation or a release.
        assert_eq!(
            (p.expandability(), p.sockets_in_use()),
            (SocketPoolExpandability::Uncapped, 1),
            "last slot changed expandability"
        );
        assert!(old.cancel_request(false), "request not removed");
        let replacement = begin_pool_request(&p, id, Priority::Highest, true, new_socket());
        assert!(
            replacement.stalled.get(),
            "cancellation discarded a job before the next allocation attempt"
        );
        assert_eq!(
            p.expandability(),
            SocketPoolExpandability::Capped,
            "second attempt did not observe the cap"
        );
        finish.notify_one();
        replacement.wait(ERR_CONNECTION_CLOSED).await;
        assert_eq!(
            p.expandability(),
            SocketPoolExpandability::Uncapped,
            "failed job did not release the cap"
        );
        no_pool_sockets(&p);
        p.close();
    })
    .await;
}

#[tokio::test]
async fn test_flush_with_error() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 2, 1);
        let idle = PoolSocket::new(false);
        let used = begin_pool_request(
            &p,
            preamble(1),
            Priority::Highest,
            true,
            with_socket(&idle, OK),
        );
        used.wait(OK).await;
        idle.idle.set(true);
        used.reset();

        // One job for the second group and another request stalled on the
        // per-group limit. Simulate a dial returning a socket after
        // cancellation: a ConnectFunc that ignores the loss of its handle.
        let late = PoolSocket::new(false);
        let late_done: Rc<RefCell<Option<ConnectCallback>>> = Rc::default();
        let connect_done = late_done.clone();
        let req = PoolRequest::new();
        let rv = req.start_connect_func(
            &p,
            preamble(2),
            Priority::Highest,
            true,
            Rc::new(move |_, done| {
                *connect_done.borrow_mut() = Some(done);
                Some(Rc::new(()) as Rc<dyn Any>)
            }),
        );
        assert_eq!(rv, ERR_IO_PENDING);
        let queued = begin_pool_request(&p, preamble(2), Priority::Highest, true, new_socket());
        assert!(
            queued.stalled.get() && p.expandability() == SocketPoolExpandability::Capped,
            "group did not stall at the cap"
        );
        settle().await;
        p.close();
        let done = late_done.borrow_mut().take().unwrap();
        done(Some(late.clone()), OK);
        req.wait(ERR_ABORTED).await;
        queued.wait(ERR_ABORTED).await;
        assert!(
            idle.closed.get() == 1
                && late.closed.get() == 1
                && req.handle.socket().is_none()
                && queued.handle.socket().is_none(),
            "socket was delivered or closed incorrectly during flush"
        );
        assert!(
            p.pending_callback_map.borrow().is_empty()
                && p.expandability() == SocketPoolExpandability::Uncapped,
            "flush left pending callbacks or a capped pool"
        );
        begin_pool_request(&p, preamble(3), Priority::Highest, true, new_socket())
            .wait(ERR_ABORTED)
            .await;
        no_pool_sockets(&p);
    })
    .await;
}

#[tokio::test]
async fn test_flush_commits_in_request_order() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 1);
        let handles: Rc<Vec<_>> = Rc::new((0..24).map(|_| ClientSocketHandle::new()).collect());
        let done: Rc<RefCell<Vec<usize>>> = Rc::default();
        for i in 0..handles.len() {
            let (callback_handles, done) = (Rc::downgrade(&handles), done.clone());
            let rv = handles[i].init(
                &p,
                preamble(0),
                Priority::Highest,
                true,
                async_connect(&p, until_canceled()),
                Box::new(move |err| {
                    assert_eq!(err, ERR_ABORTED, "flush {i}");
                    let handles = callback_handles.upgrade().unwrap();
                    assert!(
                        i == 0 || handles[i - 1].pool.borrow().is_none(),
                        "completion {i} overtook its predecessor"
                    );
                    done.borrow_mut().push(i);
                }),
            );
            assert_eq!(rv, ERR_IO_PENDING);
        }
        p.close();
        settle().await;
        assert_eq!(*done.borrow(), (0..24).collect::<Vec<_>>());
    })
    .await;
}

#[tokio::test]
async fn test_failed_unclaimed_job_closes_socket() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 1);
        let s = PoolSocket::new(false);
        let done = Rc::new(Notify::new());
        let (connect_socket, connect_done) = (s.clone(), done.clone());
        let r = begin_pool_request(
            &p,
            preamble(1),
            Priority::Highest,
            true,
            blocking_connect(move |_| {
                let (s, done) = (connect_socket.clone(), connect_done.clone());
                async move {
                    done.notified().await;
                    (Some(s as Rc<dyn StreamSocket>), ERR_CONNECTION_CLOSED)
                }
            }),
        );
        assert!(r.cancel_request(false), "request no longer pending");
        done.notify_one();
        settle().await;
        assert_eq!(
            s.closed.get(),
            1,
            "failed connect job retained an unclaimed socket"
        );
        no_pool_sockets(&p);
        p.close();
    })
    .await;
}

#[tokio::test]
async fn test_unbound_request_replacement() {
    for limit in [1, 2] {
        on_sequence(|runner| async move {
            let p = test_pool(&runner, limit, 2);
            let id = preamble(1);
            let release = Rc::new(Notify::new());
            let exited = Rc::new(Cell::new(false));
            let (connect_release, connect_exited) = (release.clone(), exited.clone());
            let old = begin_pool_request(
                &p,
                id.clone(),
                Priority::Highest,
                true,
                blocking_connect(move |_| {
                    let guard = DropFlag(connect_exited.clone());
                    let release = connect_release.clone();
                    async move {
                        let _guard = guard;
                        release.notified().await;
                        (None, ERR_CONNECTION_CLOSED)
                    }
                }),
            );
            settle().await;
            let mut stalled = None;
            if limit == 1 {
                // An additional allocation attempt records kCapped. Canceling
                // the first request must then free a slot for this waiter.
                let r = begin_pool_request(&p, preamble(2), Priority::Highest, true, new_socket());
                assert!(r.stalled.get(), "unexpected second slot");
                stalled = Some(r);
            }
            assert!(old.cancel_request(false), "request not removed");
            if let Some(stalled) = stalled {
                stalled.wait(OK).await;
                stalled.reset();
            }
            let connect = if limit == 1 {
                new_socket()
            } else {
                until_canceled()
            };
            let replacement = begin_pool_request(&p, id, Priority::Highest, true, connect);
            if limit == 1 {
                // At the cap even a normal Reset must cancel a surplus job.
                assert!(exited.get());
                replacement.wait(OK).await;
                replacement.reset();
            } else {
                assert!(!exited.get());
                release.notify_one();
                replacement.wait(ERR_CONNECTION_CLOSED).await;
            }
            p.close();
            settle().await;
            assert!(!old.is_done(), "superseded callback");
            no_pool_sockets(&p);
        })
        .await;
    }
}

#[test]
fn test_cleanup_erases_consecutive_groups() {
    let executor = SingleThreadTaskExecutor::new();
    let p = test_pool(&executor.task_runner(), 16, 16);
    let sockets: Vec<_> = (0..8).map(|i| PoolSocket::new(i == 2 || i == 5)).collect();
    for i in [3, 1, 6, 4, 0, 7, 5, 2] {
        p.add_idle_socket(
            sockets[i].clone(),
            &p.get_or_create_group(&preamble(i as u16)),
        );
    }
    p.cleanup_idle_sockets(false);
    let kept: Vec<_> = p.group_map.borrow().iter().map(|g| g.id.clone()).collect();
    assert_eq!(kept, [preamble(2), preamble(5)]);
    assert_eq!(
        (p.idle_socket_count.get(), p.to_close.borrow().len()),
        (2, 6)
    );
    for (i, port) in [0, 1, 3, 4, 6, 7].into_iter().enumerate() {
        assert!(
            is_socket(&Some(p.to_close.borrow()[i].clone()), &sockets[port]),
            "group {port} retired out of order"
        );
    }
    p.cleanup_idle_sockets(true);
    no_pool_sockets(&p);
    p.close();
}

#[test]
fn test_assign_last_usable_idle_socket() {
    let executor = SingleThreadTaskExecutor::new();
    let p = test_pool(&executor.task_runner(), 16, 16);
    let g = p.get_or_create_group(&preamble(0));
    let sockets: Vec<_> = (0..6).map(|i| PoolSocket::new(i == 1 || i == 4)).collect();
    for socket in &sockets {
        p.add_idle_socket(socket.clone(), &g);
    }
    let (last, first) = (ClientSocketHandle::new(), ClientSocketHandle::new());
    assert!(
        p.assign_idle_socket_to_request(&test_request(&last, Priority::Throttled, false), &g)
            && is_socket(&last.socket(), &sockets[4]),
        "last usable socket was lost when erasing the trailing entry"
    );
    assert_eq!(
        (p.idle_socket_count.get(), p.to_close.borrow().len()),
        (1, 4)
    );
    for (i, index) in [0, 2, 3, 5].into_iter().enumerate() {
        assert!(
            is_socket(&Some(p.to_close.borrow()[i].clone()), &sockets[index]),
            "retired socket {i} out of order"
        );
    }
    assert!(
        p.assign_idle_socket_to_request(&test_request(&first, Priority::Throttled, false), &g)
            && is_socket(&first.socket(), &sockets[1])
            && p.idle_socket_count.get() == 0,
        "first usable socket was not retained"
    );
    p.release_socket(&g, last.pass_socket().unwrap(), true);
    p.release_socket(&g, first.pass_socket().unwrap(), true);
    p.close();
}

fn unused_connect() -> ConnectFunc {
    Rc::new(|_, _| panic!("unexpected connect"))
}

fn test_request(
    handle: &Rc<ClientSocketHandle>,
    priority: Priority,
    respect_limits: bool,
) -> Rc<Request> {
    Request::new(
        Rc::downgrade(handle),
        priority,
        respect_limits,
        unused_connect(),
    )
}

#[test]
fn test_job_assignment_follows_pending_priorities() {
    let executor = SingleThreadTaskExecutor::new();
    let runner = executor.task_runner();
    let g = Group::new(GroupID::default(), Default::default());
    let handle = ClientSocketHandle::new();
    let low = test_request(&handle, Priority::Low, true);
    let tail = test_request(&handle, Priority::Lowest, true);
    let front = test_request(&handle, MAXIMUM_PRIORITY, false);
    let new_job = || {
        PoolConnectJob::new(
            &runner,
            Default::default(),
            Priority::Throttled,
            unused_connect(),
            Rc::downgrade(&g),
        )
    };
    let has_job = |r: &Request, job: &Rc<PoolConnectJob>| {
        r.job.borrow().as_ref().is_some_and(|j| Rc::ptr_eq(j, job))
    };
    let popped = |want: &Rc<Request>| {
        g.pop_next_unbound_request()
            .is_some_and(|r| Rc::ptr_eq(&r, want))
    };
    let (a, b) = (new_job(), new_job());
    g.add_job(a.clone());
    g.insert_unbound_request(&low);
    g.insert_unbound_request(&tail);
    g.add_job(b.clone());
    assert!(
        has_job(&low, &a) && has_job(&tail, &b) && b.priority.get() == tail.priority,
        "the waiting request did not receive the new job"
    );
    g.insert_unbound_request(&front);
    assert!(
        has_job(&front, &b)
            && b.priority.get() == front.priority
            && !tail.has_job()
            && has_job(&low, &a),
        "the highest priority request did not take the last assigned job"
    );
    // A finishes first, so the front request gets its socket even though
    // it held B. Removing A must assign B to low and leave tail waiting.
    assert!(
        popped(&front) && !front.has_job() && has_job(&tail, &b),
        "the released job did not go to the first unassigned request"
    );
    g.remove_unbound_job(&a);
    assert!(
        has_job(&low, &b) && b.priority.get() == low.priority && !tail.has_job(),
        "completion did not transfer the remaining job"
    );
    let c = new_job();
    g.add_job(c.clone());
    assert!(popped(&low) && popped(&tail), "wrong dequeue order");
    g.insert_unbound_request(&front);
    assert!(
        has_job(&front, &b)
            && g.unassigned_jobs.borrow().len() == 1
            && Rc::ptr_eq(&g.unassigned_jobs.borrow()[0], &c),
        "the first spare job was not assigned"
    );
    g.remove_unbound_job(&b);
    assert!(
        has_job(&front, &c)
            && c.priority.get() == front.priority
            && g.unassigned_jobs.borrow().is_empty(),
        "did not replace the removed job"
    );
    g.pop_next_unbound_request();
    g.remove_unbound_job(&c);
    assert!(
        g.is_empty() && g.unassigned_jobs.borrow().is_empty(),
        "group was not drained"
    );
}

// The tests below are not in Go. They cover the ownership rules of the Rust
// objects.

/// A ConnectFunc may find its result at once. It then has no handle to return.
#[tokio::test]
async fn test_synchronous_connect_func() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 1);
        for rv in [OK, ERR_CONNECTION_CLOSED] {
            let r = PoolRequest::new();
            let init = r.start_connect_func(
                &p,
                preamble(1),
                Priority::Highest,
                true,
                Rc::new(move |_, done| {
                    let socket = (rv == OK).then(|| PoolSocket::new(false) as Rc<dyn StreamSocket>);
                    done(socket, rv);
                    None
                }),
            );
            assert_eq!(init, ERR_IO_PENDING);
            r.wait(rv).await;
            assert_eq!(r.handle.socket().is_some(), rv == OK);
            r.reset();
            no_pool_sockets(&p);
        }
    })
    .await;
}

/// Dropping a handle withdraws its request, or releases its socket.
#[tokio::test]
async fn test_drop_handle() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 1, 1);
        let s = PoolSocket::new(false);
        let r = begin_pool_request(
            &p,
            preamble(1),
            Priority::Highest,
            true,
            with_socket(&s, OK),
        );
        r.wait(OK).await;
        let waiter = begin_pool_request(&p, preamble(1), Priority::Highest, true, new_socket());
        let done = waiter.done.borrow().clone();
        assert!(waiter.stalled.get());
        drop(waiter);
        assert!(p.group_map.borrow()[0].unbound_requests.borrow().empty());
        drop(r);
        assert_eq!(s.closed.get(), 1);
        no_pool_sockets(&p);

        // Completed, but the callback has not run yet.
        let s = PoolSocket::new(false);
        let r = Rc::new(RefCell::new(Some(PoolRequest::new())));
        let (connect_socket, connect_request) = (s.clone(), r.clone());
        let rv = r.borrow().as_ref().unwrap().start_connect_func(
            &p,
            preamble(1),
            Priority::Highest,
            true,
            Rc::new(move |_, done| {
                done(Some(connect_socket.clone()), OK);
                let r = connect_request.borrow_mut().take().unwrap();
                assert!(is_socket(&r.handle.socket(), &connect_socket) && !r.is_done());
                drop(r);
                None
            }),
        );
        assert_eq!(rv, ERR_IO_PENDING);
        settle().await;
        assert!(r.borrow().is_none());
        assert_eq!(s.closed.get(), 1);
        assert_eq!(done.get(), None);
        no_pool_sockets(&p);
    })
    .await;
}

/// A handle may outlive the pool. Nothing in the pool keeps it alive.
#[tokio::test]
async fn test_drop_pool() {
    on_sequence(|runner| async move {
        let p = test_pool(&runner, 4, 4);
        let (used, idle) = (PoolSocket::new(false), PoolSocket::new(true));
        let r = begin_pool_request(
            &p,
            preamble(1),
            Priority::Highest,
            true,
            with_socket(&used, OK),
        );
        r.wait(OK).await;
        let g = p.get_or_create_group(&preamble(2));
        p.add_idle_socket(idle.clone(), &g);
        let exited = Rc::new(Cell::new(false));
        let connect_exited = exited.clone();
        let pending = begin_pool_request(
            &p,
            preamble(3),
            Priority::Highest,
            true,
            blocking_connect(move |_| {
                let guard = DropFlag(connect_exited.clone());
                async move {
                    let _guard = guard;
                    std::future::pending().await
                }
            }),
        );
        settle().await;
        let weak = Rc::downgrade(&p);
        drop((p, g));
        assert!(weak.upgrade().is_none(), "the pool is part of a cycle");
        assert!(idle.closed.get() == 1 && exited.get() && used.closed.get() == 0);
        assert!(!pending.cancel_request(true) && !pending.is_done());
        r.reset();
        assert!(used.closed.get() == 1 && r.handle.socket().is_none());
    })
    .await;
}
