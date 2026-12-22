// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/sequence_manager/thread_controller_with_message_pump_impl.cc
// in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use super::*;

pub(super) fn cap_at_one_day(next_run_time: TimeTicks, now: TimeTicks) -> TimeTicks {
    let limit = now + TimeDelta::from_hours(24);
    if limit < next_run_time {
        return limit;
    }
    next_run_time
}

#[derive(Default)]
pub(super) struct ThreadControllerWithMessagePumpImpl {
    pub(super) work_deduplicator: WorkDeduplicator,
    pub(super) task_source: RefCell<Weak<SequenceManagerImpl>>,
    pub(super) pump: RefCell<Option<Rc<MessagePump>>>,
}

impl ThreadControllerWithMessagePumpImpl {
    pub(super) fn pump(&self) -> Rc<MessagePump> {
        self.pump.borrow().clone().expect("message pump is bound")
    }

    pub(super) fn bind_to_current_thread(&self, pump: Rc<MessagePump>) {
        *self.pump.borrow_mut() = Some(pump);
        if self.work_deduplicator.bind_to_current_thread() {
            self.pump().schedule_work();
        }
    }

    pub(super) fn schedule_work(&self) {
        if self.work_deduplicator.on_work_requested() {
            self.pump().schedule_work();
        }
    }

    pub(super) fn set_next_delayed_do_work(&self) {
        if !self.work_deduplicator.on_delayed_work_requested() {
            return;
        }
        // The pump owns the timer. Wake it to recompute the deadline.
        self.pump().schedule_work();
    }

    pub(super) fn do_work(&self) -> NextWorkInfo {
        self.work_deduplicator.on_work_started();
        let mut next = self.do_work_impl();
        let immediate = self.work_deduplicator.did_check_for_more_work(next.immediate);
        if immediate {
            return NextWorkInfo { immediate: true, ..NextWorkInfo::default() };
        }
        if next.delayed_run_time.is_null() {
            return next;
        }
        next.delayed_run_time = cap_at_one_day(next.delayed_run_time, next.recent_now);
        next
    }

    // The default IO executor runs one task per DoWork with no nested run
    // loops. Return to the pump only after the callback stack has unwound.
    fn do_work_impl(&self) -> NextWorkInfo {
        let Some(task_source) = self.task_source.borrow().upgrade() else {
            return NextWorkInfo { quit: true, ..NextWorkInfo::default() };
        };
        let q = task_source.default_task_queue();
        // Host wake-ups that arrived since the last turn take their place
        // in the queue first, in arrival order.
        self.pump().dispatch_host_wakes(&q);
        let selected_task = task_source.select_next_task_impl();
        if let Some(selected_task) = selected_task {
            selected_task();
        }
        self.work_deduplicator.will_check_for_more_work();
        let mut next = task_source.get_pending_wake_up();
        next.quit = q.unregistered.get() && !next.immediate;
        next
    }
}
