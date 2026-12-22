// Rust host binding for base/task/single_thread_task_runner.h, in place of
// internal/base/single_thread_task_runner_io.go (naiveproxy-go e610e492).
// Pass the client's default runner explicitly in place of GetCurrentDefault().
//
// The Go binding joins blocking host calls to the sequence (Call,
// WatchCancellation, RunBlocking). A tokio host has no blocking calls:
// host I/O is a future polled on the sequence, and the only thing that
// crosses threads is its waker. HostWaker and spawn_host are that binding.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::ops::Deref;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

use super::*;

/// SingleThreadTaskRunner serializes callbacks on the executor's local
/// task. No operating system thread is pinned beyond the one that awaits
/// SingleThreadTaskExecutor::run.
pub struct SingleThreadTaskRunner {
    pub(super) task_runner: TaskRunner,
    pub(super) pump: Rc<MessagePump>,
    pub(super) done: Cell<bool>,
}

impl Deref for SingleThreadTaskRunner {
    type Target = TaskRunner;
    fn deref(&self) -> &TaskRunner {
        &self.task_runner
    }
}

/// The thread-safe half of a host waker: waking records the id once and
/// nudges the pump.
pub(super) struct HostWakeFlag {
    id: u64,
    pub(super) queued: AtomicBool,
    shared: Arc<MessagePumpShared>,
}

impl Wake for HostWakeFlag {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::SeqCst) {
            self.shared.ready.lock().unwrap().push(self.id);
            self.shared.schedule_work();
        }
    }
}

static NEXT_HOST_WAKER_ID: AtomicU64 = AtomicU64::new(1);

/// HostWaker ties a std Waker to a callback on the sequence. Waking it,
/// from any thread, posts one task that runs the callback; wakes that
/// arrive before that task is queued are coalesced. Dropping the HostWaker
/// disarms it, including a wake already recorded.
pub struct HostWaker {
    waker: Waker,
    id: u64,
    pump: Weak<MessagePump>,
}

impl HostWaker {
    pub fn waker(&self) -> &Waker {
        &self.waker
    }

    /// Runs the callback on a later turn of the sequence, as if the host had woken it.
    pub fn wake(&self) {
        self.waker.wake_by_ref();
    }
}

impl Drop for HostWaker {
    fn drop(&mut self) {
        if let Some(pump) = self.pump.upgrade() {
            // Release the callback after the registry is no longer borrowed.
            let entry = pump.host_wakers.borrow_mut().remove(&self.id);
            drop(entry);
        }
    }
}

impl SingleThreadTaskRunner {
    /// Registers `on_wake` to run on this sequence whenever the returned
    /// waker fires. The callback must capture its owner weakly.
    pub fn new_host_waker(&self, on_wake: Rc<dyn Fn()>) -> HostWaker {
        let id = NEXT_HOST_WAKER_ID.fetch_add(1, Ordering::Relaxed);
        let flag = Arc::new(HostWakeFlag { id, queued: AtomicBool::new(false), shared: self.pump.shared.clone() });
        self.pump.host_wakers.borrow_mut().insert(id, HostWakeEntry { flag: flag.clone(), on_wake });
        HostWaker { waker: Waker::from(flag), id, pump: Rc::downgrade(&self.pump) }
    }

    /// Runs a host future on this sequence. It is first polled from a
    /// posted task, never inside this call, and then whenever its waker
    /// fires. Dropping the returned HostTask cancels the future unless it
    /// was detached.
    pub fn spawn_host(&self, future: impl Future<Output = ()> + 'static) -> HostTask {
        let inner = Rc::new(HostTaskInner {
            future: RefCell::new(Some(Box::pin(future))),
            waker: RefCell::new(None),
            polling: Cell::new(false),
        });
        let weak = Rc::downgrade(&inner);
        let waker = self.new_host_waker(Rc::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner.poll();
            }
        }));
        waker.wake();
        *inner.waker.borrow_mut() = Some(waker);
        HostTask { inner: Some(inner) }
    }

    /// stop refuses new work and discards future wake-ups. Already runnable
    /// tasks drain, then `SingleThreadTaskExecutor::run` returns.
    pub fn stop(&self) {
        let q = &self.task_queue;
        q.unregistered.set(true);
        let pending = std::mem::take(&mut q.delayed_incoming_queue.borrow_mut().tasks);
        for task in &pending {
            if let Some(h) = task.delayed_task_handle.inner() {
                h.valid.set(false);
                h.heap_handle.set(-1);
            }
        }
        drop(pending);
        if let Some(m) = q.sequence_manager() {
            m.controller.schedule_work();
        }
    }

    /// True once stop has been called.
    pub fn is_stopped(&self) -> bool {
        self.task_queue.unregistered.get()
    }

    /// True once the run loop has returned.
    pub fn is_done(&self) -> bool {
        self.done.get()
    }
}

struct HostTaskInner {
    future: RefCell<Option<Pin<Box<dyn Future<Output = ()>>>>>,
    waker: RefCell<Option<HostWaker>>,
    polling: Cell<bool>,
}

impl HostTaskInner {
    fn poll(self: &Rc<Self>) {
        // The future is taken out while it runs: it may cancel its own task.
        let Some(mut future) = self.future.borrow_mut().take() else {
            return;
        };
        let Some(waker) = self.waker.borrow().as_ref().map(|w| w.waker().clone()) else {
            return;
        };
        self.polling.set(true);
        let mut cx = Context::from_waker(&waker);
        let result = future.as_mut().poll(&mut cx);
        self.polling.set(false);
        match result {
            Poll::Ready(()) => {
                drop(future);
                let waker = self.waker.borrow_mut().take();
                drop(waker);
            }
            Poll::Pending => {
                if self.waker.borrow().is_some() {
                    *self.future.borrow_mut() = Some(future);
                }
                // Otherwise the task was canceled during the poll.
            }
        }
    }

    fn cancel(&self) {
        let waker = self.waker.borrow_mut().take();
        drop(waker);
        if !self.polling.get() {
            let future = self.future.borrow_mut().take();
            drop(future);
        }
    }
}

/// A host future running on a sequence (see `spawn_host`).
pub struct HostTask {
    inner: Option<Rc<HostTaskInner>>,
}

impl HostTask {
    pub fn cancel(mut self) {
        if let Some(inner) = self.inner.take() {
            inner.cancel();
        }
    }

    /// Lets the future run to completion on its own. It still ends when
    /// the sequence stops.
    pub fn detach(mut self) {
        if let Some(inner) = self.inner.take() {
            // The registry entry keeps the task alive through its callback.
            let keep = inner.clone();
            let weak_pump = inner.waker.borrow().as_ref().map(|w| (w.id, w.pump.clone()));
            if let Some((id, pump)) = weak_pump {
                if let Some(pump) = pump.upgrade() {
                    if let Some(entry) = pump.host_wakers.borrow_mut().get_mut(&id) {
                        entry.on_wake = Rc::new(move || keep.poll());
                    }
                }
            }
        }
    }

    pub fn is_finished(&self) -> bool {
        match &self.inner {
            Some(inner) => inner.waker.borrow().is_none(),
            None => true,
        }
    }
}

impl Drop for HostTask {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            inner.cancel();
        }
    }
}
