// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/timer/timer.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;

// A timer belongs to one sequence. start takes the current task runner
// explicitly because the host has no thread-local default.
pub(super) struct DelayTimerBase {
    pub(super) task_runner: RefCell<Option<Rc<SingleThreadTaskRunner>>>,
    pub(super) delayed_task_handle: RefCell<DelayedTaskHandle>,
    pub(super) delay: Cell<TimeDelta>,
    pub(super) user_task: RefCell<Option<RepeatingClosure>>,
}

impl DelayTimerBase {
    fn new() -> DelayTimerBase {
        DelayTimerBase {
            task_runner: RefCell::new(None),
            delayed_task_handle: RefCell::new(DelayedTaskHandle::default()),
            delay: Cell::new(TimeDelta::ZERO),
            user_task: RefCell::new(None),
        }
    }

    pub(super) fn is_running(&self) -> bool {
        self.delayed_task_handle.borrow().is_valid()
    }

    pub(super) fn abandon_scheduled_task(&self) {
        let handle = self.delayed_task_handle.take();
        handle.cancel_task();
    }

    pub(super) fn get_current_delay(&self) -> TimeDelta {
        self.delay.get()
    }

    pub(super) fn start_internal(&self, runner: &Rc<SingleThreadTaskRunner>, delay: TimeDelta, callback: OnceClosure) {
        *self.task_runner.borrow_mut() = Some(runner.clone());
        self.delay.set(delay);
        self.abandon_scheduled_task();
        self.schedule_new_task(delay, callback);
    }

    pub(super) fn schedule_new_task(&self, mut delay: TimeDelta, callback: OnceClosure) {
        if delay.is_negative() {
            delay = TimeDelta::ZERO;
        }
        let runner = self.task_runner.borrow().clone().expect("timer has a task runner");
        *self.delayed_task_handle.borrow_mut() = runner.post_cancelable_delayed_task(callback, delay);
    }
}

/// OneShotTimer is a handle to shared state: the scheduled task holds it
/// weakly, so dropping the last handle stops the timer (base::OneShotTimer's
/// destructor).
#[derive(Clone)]
pub struct OneShotTimer(Rc<DelayTimerBase>);

impl Default for OneShotTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl OneShotTimer {
    pub fn new() -> OneShotTimer {
        OneShotTimer(Rc::new(DelayTimerBase::new()))
    }

    pub fn is_running(&self) -> bool {
        self.0.is_running()
    }

    pub fn get_current_delay(&self) -> TimeDelta {
        self.0.get_current_delay()
    }

    pub fn start(&self, runner: &Rc<SingleThreadTaskRunner>, delay: TimeDelta, user_task: OnceClosure) {
        // The one-shot task is kept in a cell so the stored closure type is
        // shared with RepeatingTimer.
        let user_task = RefCell::new(Some(user_task));
        *self.0.user_task.borrow_mut() = Some(Rc::new(move || {
            if let Some(task) = user_task.borrow_mut().take() {
                task();
            }
        }));
        let weak = Rc::downgrade(&self.0);
        self.0.start_internal(runner, delay, Box::new(move || OneShotTimer::run_user_task(&weak)));
    }

    pub fn stop(&self) {
        self.0.abandon_scheduled_task();
        let user_task = self.0.user_task.borrow_mut().take();
        drop(user_task);
    }

    fn run_user_task(weak: &Weak<DelayTimerBase>) {
        let Some(base) = weak.upgrade() else {
            return;
        };
        let timer = OneShotTimer(base);
        let task = timer.0.user_task.borrow().clone();
        timer.stop();
        if let Some(task) = task {
            task();
        }
    }
}

impl Drop for DelayTimerBase {
    fn drop(&mut self) {
        self.delayed_task_handle.get_mut().cancel_task();
    }
}

/// RepeatingTimer reschedules itself before running the user task.
#[derive(Clone)]
pub struct RepeatingTimer(Rc<DelayTimerBase>);

impl Default for RepeatingTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl RepeatingTimer {
    pub fn new() -> RepeatingTimer {
        RepeatingTimer(Rc::new(DelayTimerBase::new()))
    }

    pub fn is_running(&self) -> bool {
        self.0.is_running()
    }

    pub fn get_current_delay(&self) -> TimeDelta {
        self.0.get_current_delay()
    }

    pub fn start(&self, runner: &Rc<SingleThreadTaskRunner>, delay: TimeDelta, user_task: RepeatingClosure) {
        *self.0.user_task.borrow_mut() = Some(user_task);
        let weak = Rc::downgrade(&self.0);
        self.0.start_internal(runner, delay, Box::new(move || RepeatingTimer::run_user_task(&weak)));
    }

    pub fn stop(&self) {
        self.0.abandon_scheduled_task();
    }

    fn run_user_task(weak: &Weak<DelayTimerBase>) {
        let Some(base) = weak.upgrade() else {
            return;
        };
        let task = base.user_task.borrow().clone();
        let next = weak.clone();
        base.schedule_new_task(base.delay.get(), Box::new(move || RepeatingTimer::run_user_task(&next)));
        drop(base);
        if let Some(task) = task {
            task();
        }
    }
}
