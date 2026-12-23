// Tokio IO pump for base/message_loop/message_pump.h, in place of the Go
// pump of internal/base/message_pump_io.go (naiveproxy-go e610e492).
//
// The Go pump waits on a channel and a timer, and host goroutines report
// completions by posting tasks through a locked queue. Here the pump is an
// async loop on the client's sequence: it waits on a Notify and a tokio
// timer, and host futures are polled on the sequence itself. Their wakers
// may fire on any thread; a wake only records the waker's id and nudges the
// pump, which turns it into a task on the next DoWork (see
// single_thread_task_runner_io.rs). This is the role MessagePumpForIO's
// descriptor watchers play in Chromium.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::high_resolution_timer::{HighResolutionTimer, HIGH_RESOLUTION_LIMIT};
use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct NextWorkInfo {
    pub(super) immediate: bool,
    /// Null when no delayed task is pending.
    pub(super) delayed_run_time: TimeTicks,
    pub(super) recent_now: TimeTicks,
    pub(super) quit: bool,
}

/// The part of the pump that host wakers reach from other threads.
#[derive(Default)]
pub(super) struct MessagePumpShared {
    wake: tokio::sync::Notify,
    /// Mirrors the notification for the unit tests (the Go tests read the
    /// length of the wake channel).
    pub(super) wake_pending: AtomicBool,
    /// Ids of host wakers that fired since the last DoWork, in order.
    pub(super) ready: Mutex<Vec<u64>>,
}

impl MessagePumpShared {
    // Coalesce notifications. The queue holds the work, including a post
    // between the controller returning and the pump entering its wait.
    pub(super) fn schedule_work(&self) {
        self.wake_pending.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }
}

pub(super) struct HostWakeEntry {
    pub(super) flag: Arc<HostWakeFlag>,
    pub(super) on_wake: Rc<dyn Fn()>,
}

#[derive(Default)]
pub(super) struct MessagePump {
    pub(super) shared: Arc<MessagePumpShared>,
    /// Sequence-side registry of live host wakers.
    pub(super) host_wakers: RefCell<HashMap<u64, HostWakeEntry>>,
}

/// After this many turns the loop lets the tokio runtime run its other
/// work (timers, other clients' sequences).
const TASKS_PER_RUNTIME_TURN: u32 = 32;

impl MessagePump {
    pub(super) fn new() -> Rc<MessagePump> {
        Rc::new(MessagePump::default())
    }

    pub(super) fn schedule_work(&self) {
        self.shared.schedule_work();
    }

    /// Test hook: consumes the pending notification, as `<-p.wake` does.
    #[cfg(test)]
    pub(super) fn take_wake(&self) -> bool {
        self.shared.wake_pending.swap(false, Ordering::SeqCst)
    }

    /// Turns the host wake-ups recorded since the last call into tasks.
    pub(super) fn dispatch_host_wakes(self: &Rc<Self>, q: &Rc<TaskQueueImpl>) {
        let ready = std::mem::take(&mut *self.shared.ready.lock().unwrap());
        for id in ready {
            let Some(flag) = self.host_wakers.borrow().get(&id).map(|e| e.flag.clone()) else {
                continue;
            };
            // A wake after this point queues the waker again.
            flag.queued.store(false, Ordering::SeqCst);
            let pump = Rc::downgrade(self);
            q.post_task(PostedTask {
                callback: Box::new(move || {
                    let Some(pump) = pump.upgrade() else {
                        return;
                    };
                    // A waker dropped in the meantime no longer has a callback.
                    let on_wake = pump.host_wakers.borrow().get(&id).map(|e| e.on_wake.clone());
                    if let Some(on_wake) = on_wake {
                        on_wake();
                    }
                }),
                delay: TimeDelta::ZERO,
                delayed_task_handle: DelayedTaskHandle::default(),
            });
        }
    }

    pub(super) async fn run(&self, delegate: &ThreadControllerWithMessagePumpImpl) {
        let mut turns_since_runtime_turn = 0u32;
        let timer = HighResolutionTimer::new();
        loop {
            let next = delegate.do_work();
            if next.quit {
                return;
            }
            // The whole loop is one tokio task. Hand the thread back to the
            // runtime regularly, and at once when the task's cooperative
            // budget is spent: until it is renewed, host futures polled from
            // here return Pending and wake themselves, which would keep this
            // loop spinning without ever reaching a real wait.
            turns_since_runtime_turn += 1;
            if turns_since_runtime_turn >= TASKS_PER_RUNTIME_TURN || !tokio::task::coop::has_budget_remaining() {
                turns_since_runtime_turn = 0;
                tokio::task::yield_now().await;
            }
            if next.immediate {
                continue;
            }
            if next.delayed_run_time.is_null() {
                self.shared.wake.notified().await;
                self.shared.wake_pending.store(false, Ordering::SeqCst);
                continue;
            }
            let delay = next.delayed_run_time - time_ticks_now();
            if !delay.is_positive() {
                continue;
            }
            let delay = delay.to_std();
            let timer = timer.as_ref().filter(|_| delay < HIGH_RESOLUTION_LIMIT);
            tokio::select! {
                biased;
                _ = self.shared.wake.notified() => {
                    self.shared.wake_pending.store(false, Ordering::SeqCst);
                }
                // Ends a short wait on time. The tokio timer stays as the
                // fallback, and as the only one a paused test clock moves.
                _ = async { timer.unwrap().sleep(delay).await }, if timer.is_some() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }
}

impl SingleThreadTaskExecutor {
    /// run is the host binding of the outer base::RunLoop. Await it once,
    /// after the client has installed its initial tasks and timers. The
    /// future is not Send: it stays on the thread that owns the sequence.
    pub async fn run(&self) {
        let c = &self.sequence_manager.controller;
        let pump = c.pump();
        pump.run(c).await;
        // Nothing can wake the sequence any more; release the callbacks.
        let wakers = std::mem::take(&mut *pump.host_wakers.borrow_mut());
        drop(wakers);
        self.runner.done.set(true);
    }
}
