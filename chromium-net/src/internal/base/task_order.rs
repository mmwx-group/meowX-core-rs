// Copyright 2021 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/sequence_manager/task_order.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct TaskOrder {
    pub(super) enqueue_order: u64,
    pub(super) delayed_run_time: TimeTicks,
    pub(super) sequence_num: i32,
}

impl TaskOrder {
    pub(super) fn less(&self, b: &TaskOrder) -> bool {
        let a = self;
        if a.enqueue_order != b.enqueue_order {
            return a.enqueue_order < b.enqueue_order;
        }
        if a.delayed_run_time != b.delayed_run_time {
            return a.delayed_run_time < b.delayed_run_time;
        }
        // Compare the difference to support integer roll-over.
        a.sequence_num.wrapping_sub(b.sequence_num) < 0
    }
}
