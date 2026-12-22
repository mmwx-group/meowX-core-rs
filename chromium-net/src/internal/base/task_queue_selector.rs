// Copyright 2014 The Chromium Authors
// Copyright 2015 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/sequence_manager/task_queue_selector.{cc,h} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use super::*;

/// NaiveProxy creates one default priority queue. Each work queue set
/// therefore has at most one candidate at the selected priority.
#[derive(Default)]
pub(super) struct TaskQueueSelector {
    pub(super) immediate_starvation_count: i32,
}

impl TaskQueueSelector {
    pub(super) fn select_work_queue_to_service(&mut self, q: &TaskQueueImpl) -> Option<WorkQueueKind> {
        if q.immediate_work_queue.borrow().tasks.is_empty() && q.delayed_work_queue.borrow().tasks.is_empty() {
            return None;
        }
        let queue = self.choose_with_priority(q);
        if queue == WorkQueueKind::Delayed && !q.immediate_work_queue.borrow().tasks.is_empty() {
            self.immediate_starvation_count += 1;
        } else {
            self.immediate_starvation_count = 0;
        }
        Some(queue)
    }

    fn choose_with_priority(&self, q: &TaskQueueImpl) -> WorkQueueKind {
        const MAX_DELAYED_STARVATION_TASKS: i32 = 3;
        if self.immediate_starvation_count >= MAX_DELAYED_STARVATION_TASKS {
            if !q.immediate_work_queue.borrow().tasks.is_empty() {
                return WorkQueueKind::Immediate;
            }
            return WorkQueueKind::Delayed;
        }
        self.choose_immediate_or_delayed_task_with_priority(q)
    }

    fn choose_immediate_or_delayed_task_with_priority(&self, q: &TaskQueueImpl) -> WorkQueueKind {
        let immediate = q.immediate_work_queue.borrow();
        let delayed = q.delayed_work_queue.borrow();
        if let Some(immediate_front) = immediate.tasks.front() {
            if let Some(delayed_front) = delayed.tasks.front() {
                if immediate_front.task_order.less(&delayed_front.task_order) {
                    return WorkQueueKind::Immediate;
                }
                return WorkQueueKind::Delayed;
            }
            return WorkQueueKind::Immediate;
        }
        WorkQueueKind::Delayed
    }
}
