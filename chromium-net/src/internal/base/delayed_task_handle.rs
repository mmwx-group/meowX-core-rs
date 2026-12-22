// Copyright 2021 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/delayed_task_handle.cc and
// base/task/sequence_manager/delayed_task_handle_delegate.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::{Rc, Weak};

use super::*;

pub(super) struct DelayedTaskHandleInner {
    pub(super) outer: Weak<TaskQueueImpl>,
    /// The index in the delayed heap; -1 means the task has not been
    /// delayed or has already become runnable.
    pub(super) heap_handle: Cell<isize>,
    pub(super) valid: Cell<bool>,
}

/// DelayedTaskHandle owns the cancellation state of a task. The default
/// value is the null handle (a nil pointer in the Go baseline): it is not
/// valid and canceling it does nothing.
#[derive(Clone, Default)]
pub struct DelayedTaskHandle(pub(super) Option<Rc<DelayedTaskHandleInner>>);

impl DelayedTaskHandle {
    pub(super) fn new(outer: &Rc<TaskQueueImpl>) -> DelayedTaskHandle {
        DelayedTaskHandle(Some(Rc::new(DelayedTaskHandleInner {
            outer: Rc::downgrade(outer),
            heap_handle: Cell::new(-1),
            valid: Cell::new(true),
        })))
    }

    pub(super) fn inner(&self) -> Option<&Rc<DelayedTaskHandleInner>> {
        self.0.as_ref()
    }

    pub fn is_null(&self) -> bool {
        self.0.is_none()
    }

    pub fn is_valid(&self) -> bool {
        let Some(h) = &self.0 else {
            return false;
        };
        h.valid.get()
    }

    pub fn cancel_task(&self) {
        let Some(h) = &self.0 else {
            return;
        };
        if !h.valid.get() {
            return;
        }
        h.valid.set(false);
        let Some(q) = h.outer.upgrade() else {
            return;
        };
        let update_wake_up = h.heap_handle.get() == 0;
        if h.heap_handle.get() >= 0 {
            q.remove_cancelable_task(h.heap_handle.get() as usize);
        }
        if update_wake_up {
            if let Some(m) = q.sequence_manager() {
                m.controller.set_next_delayed_do_work();
            }
        }
    }
}
