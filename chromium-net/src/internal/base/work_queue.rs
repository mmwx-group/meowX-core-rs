// Copyright 2015 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/sequence_manager/work_queue.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// A single task queue owns one immediate and one delayed work queue.
#[derive(Default)]
pub(super) struct WorkQueue {
    pub(super) tasks: TaskDeque,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WorkQueueKind {
    Immediate,
    Delayed,
}

impl TaskQueueImpl {
    /// WorkQueue::TakeTaskFromWorkQueue for the queue named by `which`. The
    /// two work queues live in this object, so the Rust method sits on the
    /// owner and names the queue in place of a pointer comparison.
    pub(super) fn take_task_from_work_queue(&self, which: WorkQueueKind) -> Task {
        let w = match which {
            WorkQueueKind::Immediate => &self.immediate_work_queue,
            WorkQueueKind::Delayed => &self.delayed_work_queue,
        };
        let pending_task = w.borrow_mut().tasks.pop_front().expect("work queue has a front task");
        if w.borrow().tasks.is_empty() && which == WorkQueueKind::Immediate {
            self.take_immediate_incoming_queue_tasks(&mut w.borrow_mut().tasks);
        }
        pending_task
    }
}
