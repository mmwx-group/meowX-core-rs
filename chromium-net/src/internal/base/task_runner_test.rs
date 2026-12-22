// Rust translation of internal/base/task_runner_test.go (naiveproxy-go e610e492).
//
// The Go tests start each sequence on its own goroutine and reach it from
// the test goroutine. Here a sequence is a local task: the tests drive it
// from the same thread, and what Go does from other goroutines (posting,
// blocking a task) is done with host wakers and futures instead.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;

struct Started {
    r: Rc<SingleThreadTaskRunner>,
    join: tokio::task::JoinHandle<()>,
}

impl Started {
    /// Close joins the sequence from outside its own callbacks.
    async fn close(self) {
        self.r.stop();
        self.join.await.unwrap();
        assert!(self.r.is_done());
    }
}

fn start_task_runner() -> Started {
    let e = SingleThreadTaskExecutor::new();
    let r = e.task_runner();
    let join = tokio::task::spawn_local(async move { e.run().await });
    Started { r, join }
}

async fn local<F: std::future::Future<Output = ()>>(f: F) {
    tokio::task::LocalSet::new().run_until(f).await
}

#[tokio::test]
async fn test_task_runner_dispatch() {
    local(async {
        let s = start_task_runner();
        let order = Rc::new(RefCell::new(Vec::<i32>::new()));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tx = Rc::new(RefCell::new(Some(tx)));
        let (r, o) = (s.r.clone(), order.clone());
        s.r.post_task(Box::new(move || {
            let (r2, o2, tx2) = (r.clone(), o.clone(), tx.clone());
            r.post_task(Box::new(move || {
                o2.borrow_mut().push(2);
                let (o3, tx3) = (o2.clone(), tx2.clone());
                r2.post_task(Box::new(move || {
                    o3.borrow_mut().push(4);
                    let _ = tx3.borrow_mut().take().unwrap().send(());
                }));
            }));
            let o4 = o.clone();
            r.post_task(Box::new(move || o4.borrow_mut().push(3)));
            o.borrow_mut().push(1);
        }));
        rx.await.unwrap();
        assert_eq!(*order.borrow(), vec![1, 2, 3, 4]);
        s.close().await;
    })
    .await;
}

#[tokio::test]
async fn test_task_runner_shutdown() {
    local(async {
        let s = start_task_runner();
        let fired = Rc::new(Cell::new(false));
        let drained = Rc::new(Cell::new(false));
        let (r, f, d) = (s.r.clone(), fired.clone(), drained.clone());
        // Everything below happens inside one task, as while the Go test
        // holds the sequence blocked.
        s.r.post_task(Box::new(move || {
            let f = f.clone();
            let timer = r.post_cancelable_delayed_task(Box::new(move || f.set(true)), TimeDelta::ZERO);
            let d = d.clone();
            r.post_task(Box::new(move || d.set(true)));
            timer.cancel_task();
            r.stop();
        }));
        let r = s.r.clone();
        s.join.await.unwrap();
        assert!(r.is_done());
        assert!(!fired.get() && drained.get(), "{} {}", fired.get(), drained.get());
        assert!(!r.post_task(Box::new(|| {})), "a stopped runner accepted a task");
    })
    .await;
}

#[tokio::test]
async fn test_task_runner_independent_clients() {
    local(async {
        let (a, b) = (start_task_runner(), start_task_runner());
        // A sequence that is waiting (here on a host future that never
        // completes) leaves the other sequence's timers running.
        let pending = a.r.spawn_host(std::future::pending());
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tx = RefCell::new(Some(tx));
        b.r.post_delayed_task(
            Box::new(move || {
                let _ = tx.borrow_mut().take().unwrap().send(());
            }),
            TimeDelta::ZERO,
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .expect("another sequence stalled the timer")
            .unwrap();
        drop(pending);
        a.close().await;
        b.close().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_task_runner_concurrent_posts() {
    local(async {
        let s = start_task_runner();
        const PRODUCERS: usize = 8;
        const TASKS: usize = 100;
        let seen = Rc::new(RefCell::new([0usize; PRODUCERS]));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(usize, usize)>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        // The receiving future runs on the sequence; producers on other
        // threads reach it only through its waker.
        let seen2 = seen.clone();
        let task = s.r.spawn_host(async move {
            while let Some((i, n)) = rx.recv().await {
                let mut seen = seen2.borrow_mut();
                assert_eq!(seen[i], n, "producer {i}: saw {n} before {}", seen[i]);
                seen[i] += 1;
            }
            let _ = done_tx.send(());
        });
        let mut workers = Vec::new();
        for i in 0..PRODUCERS {
            let tx = tx.clone();
            workers.push(std::thread::spawn(move || {
                for n in 0..TASKS {
                    tx.send((i, n)).unwrap();
                }
            }));
        }
        drop(tx);
        for w in workers {
            w.join().unwrap();
        }
        done_rx.await.unwrap();
        for (i, n) in seen.borrow().iter().enumerate() {
            assert_eq!(*n, TASKS, "producer {i}: ran {n} of {TASKS}");
        }
        assert!(task.is_finished());
        s.close().await;
    })
    .await;
}

#[tokio::test]
async fn test_message_pump_earlier_wake_up() {
    local(async {
        let s = start_task_runner();
        let later = s.r.post_cancelable_delayed_task(Box::new(|| panic!("late timer ran")), TimeDelta::from_hours(1));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tx = RefCell::new(Some(tx));
        let r = s.r.clone();
        s.r.post_task(Box::new(move || {
            r.post_delayed_task(
                Box::new(move || {
                    let _ = tx.borrow_mut().take().unwrap().send(());
                }),
                TimeDelta::from_milliseconds(1),
            );
        }));
        tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .expect("earlier timer did not wake the pump")
            .unwrap();
        s.r.stop();
        assert!(!later.is_valid(), "shutdown retained a delayed task");
        s.join.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn test_host_waker_coalesces_and_disarms() {
    local(async {
        let s = start_task_runner();
        let count = Rc::new(Cell::new(0));
        let c = count.clone();
        let waker = s.r.new_host_waker(Rc::new(move || c.set(c.get() + 1)));
        // Three wakes before the sequence runs become one callback.
        let w = waker.waker().clone();
        std::thread::spawn(move || {
            w.wake_by_ref();
            w.wake_by_ref();
            w.wake();
        })
        .join()
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(count.get(), 1);
        // A wake recorded before the drop no longer reaches the callback.
        waker.wake();
        drop(waker);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(count.get(), 1);
        s.close().await;
    })
    .await;
}
