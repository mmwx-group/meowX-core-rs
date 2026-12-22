// Copyright 2019 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/sequence_manager/work_deduplicator.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::sync::atomic::{AtomicI32, Ordering};

pub(super) const IN_DO_WORK_FLAG: i32 = 1 << 0;
pub(super) const PENDING_DO_WORK_FLAG: i32 = 1 << 1;
pub(super) const BOUND_FLAG: i32 = 1 << 2;

pub(super) const IDLE: i32 = BOUND_FLAG;
pub(super) const DO_WORK_PENDING: i32 = BOUND_FLAG | PENDING_DO_WORK_FLAG;
pub(super) const IN_DO_WORK: i32 = BOUND_FLAG | IN_DO_WORK_FLAG;

#[derive(Default)]
pub(super) struct WorkDeduplicator {
    state: AtomicI32,
}

impl WorkDeduplicator {
    pub(super) fn bind_to_current_thread(&self) -> bool {
        let previous_flags = self.state.fetch_or(BOUND_FLAG, Ordering::SeqCst);
        previous_flags & PENDING_DO_WORK_FLAG != 0
    }

    pub(super) fn on_work_requested(&self) -> bool {
        self.state.fetch_or(PENDING_DO_WORK_FLAG, Ordering::SeqCst) == IDLE
    }

    pub(super) fn on_delayed_work_requested(&self) -> bool {
        self.state.load(Ordering::SeqCst) == IDLE
    }

    pub(super) fn on_work_started(&self) {
        self.state.store(IN_DO_WORK, Ordering::SeqCst);
    }

    pub(super) fn will_check_for_more_work(&self) {
        self.state.store(IN_DO_WORK, Ordering::SeqCst);
    }

    pub(super) fn did_check_for_more_work(&self, next_task_is_immediate: bool) -> bool {
        if next_task_is_immediate {
            self.state.store(DO_WORK_PENDING, Ordering::SeqCst);
            return true;
        }
        // A host completion posted after the queue check relies on us to
        // request a continuation instead of letting the pump go to sleep.
        let state = self.state.fetch_and(!IN_DO_WORK_FLAG, Ordering::SeqCst);
        state & PENDING_DO_WORK_FLAG != 0
    }
}
