// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/sequence_manager/sequence_manager_impl.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;

/// SingleThreadTaskExecutor creates only the default task queue. The
/// sequence number is shared by posts and delayed groups.
pub struct SequenceManagerImpl {
    pub(super) default_task_queue: RefCell<Option<Rc<TaskQueueImpl>>>,
    pub(super) selector: RefCell<TaskQueueSelector>,
    pub(super) controller: ThreadControllerWithMessagePumpImpl,
    pub(super) now_ticks: RefCell<Rc<dyn Fn() -> TimeTicks>>,
    pub(super) next_sequence_number: Cell<u64>,
}

impl SequenceManagerImpl {
    pub(super) fn new() -> SequenceManagerImpl {
        SequenceManagerImpl {
            default_task_queue: RefCell::new(None),
            selector: RefCell::new(TaskQueueSelector::default()),
            controller: ThreadControllerWithMessagePumpImpl::default(),
            now_ticks: RefCell::new(Rc::new(time_ticks_now)),
            next_sequence_number: Cell::new(0),
        }
    }

    pub(super) fn now_ticks(&self) -> TimeTicks {
        let now_ticks = self.now_ticks.borrow().clone();
        now_ticks()
    }

    pub(super) fn set_default_task_queue(self: &Rc<Self>, q: &Rc<TaskQueueImpl>) {
        *self.default_task_queue.borrow_mut() = Some(q.clone());
        *q.sequence_manager.borrow_mut() = Rc::downgrade(self);
    }

    pub(super) fn bind_to_message_pump(self: &Rc<Self>, pump: Rc<MessagePump>) {
        *self.controller.task_source.borrow_mut() = Rc::downgrade(self);
        self.controller.bind_to_current_thread(pump);
    }

    pub(super) fn default_task_queue(&self) -> Rc<TaskQueueImpl> {
        self.default_task_queue.borrow().clone().expect("default task queue is set")
    }

    fn reload_empty_work_queues(&self) {
        let q = self.default_task_queue();
        if q.immediate_work_queue.borrow().tasks.is_empty() && !q.immediate_incoming_queue.borrow().is_empty() {
            q.reload_empty_immediate_work_queue();
        }
    }

    fn move_ready_delayed_tasks_to_work_queues(&self) {
        let delayed_task_group_enqueue_order = self.get_next_sequence_number();
        // WakeUpQueue has a single entry. One clock sample and one enqueue
        // order cover all tasks made ready by this wake-up.
        let q = self.default_task_queue();
        if q.delayed_incoming_queue.borrow().len() != 0 {
            let now = self.now_ticks();
            if !(q.get_next_desired_wake_up() > now) {
                q.move_ready_delayed_tasks_to_work_queue(now, delayed_task_group_enqueue_order);
            }
        }
    }

    pub(super) fn select_next_task_impl(&self) -> Option<OnceClosure> {
        self.reload_empty_work_queues();
        self.move_ready_delayed_tasks_to_work_queues();

        let q = self.default_task_queue();
        let work_queue = self.selector.borrow_mut().select_work_queue_to_service(&q)?;
        let mut pending_task = q.take_task_from_work_queue(work_queue);
        if !pending_task.will_run_task() {
            // The invalidated task still occupies its turn.
            return Some(Box::new(|| {}));
        }
        Some(pending_task.callback)
    }

    pub(super) fn get_pending_wake_up(&self) -> NextWorkInfo {
        let q = self.default_task_queue();
        if !q.immediate_work_queue.borrow().tasks.is_empty() || !q.delayed_work_queue.borrow().tasks.is_empty() {
            return NextWorkInfo { immediate: true, ..NextWorkInfo::default() };
        }
        self.reload_empty_work_queues();
        if !q.immediate_work_queue.borrow().tasks.is_empty() {
            return NextWorkInfo { immediate: true, ..NextWorkInfo::default() };
        }
        self.adjust_wake_up(q.get_next_desired_wake_up())
    }

    fn adjust_wake_up(&self, wake_up: TimeTicks) -> NextWorkInfo {
        if wake_up.is_null() {
            return NextWorkInfo::default();
        }
        let now = self.now_ticks();
        if !(now < wake_up) {
            return NextWorkInfo { immediate: true, ..NextWorkInfo::default() };
        }
        NextWorkInfo { delayed_run_time: wake_up, recent_now: now, ..NextWorkInfo::default() }
    }

    pub(super) fn get_next_sequence_number(&self) -> u64 {
        let n = self.next_sequence_number.get();
        self.next_sequence_number.set(n.wrapping_add(1));
        n
    }
}
