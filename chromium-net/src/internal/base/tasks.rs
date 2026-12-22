// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/sequence_manager/tasks.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;

/// base::OnceClosure and base::RepeatingClosure (base/functional/callback.h).
/// Callbacks stay on the sequence that created them.
pub type OnceClosure = Box<dyn FnOnce()>;
pub type RepeatingClosure = Rc<dyn Fn()>;

// The default IO queue only posts relative delays with kFlexibleNoSooner.
// Wake-up alignment is disabled. Every task has the same leeway, so ordering
// by latest_delayed_run_time() is equivalent to ordering by delayed_run_time.
pub(super) struct PostedTask {
    pub(super) callback: OnceClosure,
    pub(super) delay: TimeDelta,
    pub(super) delayed_task_handle: DelayedTaskHandle,
}

impl PostedTask {
    pub(super) fn is_delayed(&self) -> bool {
        !self.delay.is_zero()
    }
}

pub(super) struct Task {
    pub(super) callback: OnceClosure,
    pub(super) task_order: TaskOrder,
    pub(super) delayed_task_handle: DelayedTaskHandle,
}

impl Task {
    pub(super) fn new(
        posted: PostedTask,
        sequence_order: u64,
        enqueue_order: u64,
        delayed_run_time: TimeTicks,
    ) -> Task {
        Task {
            callback: posted.callback,
            task_order: TaskOrder { enqueue_order, delayed_run_time, sequence_num: sequence_order as i32 },
            delayed_task_handle: posted.delayed_task_handle,
        }
    }

    /// A cancellation after promotion invalidates the handle without
    /// removing the task from the work queue.
    pub(super) fn will_run_task(&mut self) -> bool {
        if let Some(h) = self.delayed_task_handle.inner() {
            if !h.valid.get() {
                return false;
            }
            h.valid.set(false);
        }
        true
    }
}
