// Copyright 2015 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/sequence_manager/task_queue_impl.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::{Rc, Weak};

use super::*;

/// The FIFO behind the immediate incoming queue and the two work queues.
pub(super) type TaskDeque = VecDeque<Task>;

/// The client has a single default queue. Everything here runs on the
/// owning sequence; host wake-ups enter through the message pump (see
/// single_thread_task_runner_io.rs), so no lock is needed.
#[derive(Default)]
pub struct TaskQueueImpl {
    pub(super) sequence_manager: RefCell<Weak<SequenceManagerImpl>>,
    pub(super) unregistered: Cell<bool>,

    pub(super) immediate_incoming_queue: RefCell<TaskDeque>,
    pub(super) delayed_incoming_queue: RefCell<DelayedIncomingQueue>,
    pub(super) immediate_work_queue: RefCell<WorkQueue>,
    pub(super) delayed_work_queue: RefCell<WorkQueue>,
}

impl TaskRunner {
    pub fn post_delayed_task(&self, callback: OnceClosure, delay: TimeDelta) -> bool {
        self.task_queue.post_task(PostedTask { callback, delay, delayed_task_handle: DelayedTaskHandle::default() })
    }
}

impl SingleThreadTaskRunner {
    /// Returns the null handle when the queue no longer accepts tasks.
    pub fn post_cancelable_delayed_task(&self, callback: OnceClosure, delay: TimeDelta) -> DelayedTaskHandle {
        let h = DelayedTaskHandle::new(&self.task_queue);
        if !self.task_queue.post_task(PostedTask { callback, delay, delayed_task_handle: h.clone() }) {
            return DelayedTaskHandle::default();
        }
        h
    }
}

impl TaskQueueImpl {
    pub(super) fn sequence_manager(&self) -> Option<Rc<SequenceManagerImpl>> {
        self.sequence_manager.borrow().upgrade()
    }

    pub(super) fn post_task(&self, posted: PostedTask) -> bool {
        // GuardedTaskPoster rejects posts once shutdown has begun.
        if self.unregistered.get() {
            return false;
        }
        let Some(sequence_manager) = self.sequence_manager() else {
            return false;
        };
        let is_delayed = posted.is_delayed();
        let should_schedule_work = if !is_delayed {
            self.post_immediate_task_impl(&sequence_manager, posted)
        } else {
            self.post_delayed_task_impl(&sequence_manager, posted)
        };
        if should_schedule_work {
            if is_delayed {
                sequence_manager.controller.set_next_delayed_do_work();
            } else {
                sequence_manager.controller.schedule_work();
            }
        }
        true
    }

    pub(super) fn remove_cancelable_task(&self, heap_handle: usize) {
        // The task (and whatever its callback owns) is released after the
        // queue is no longer borrowed.
        let removed = self.delayed_incoming_queue.borrow_mut().remove(heap_handle);
        drop(removed);
    }

    fn post_immediate_task_impl(&self, sequence_manager: &SequenceManagerImpl, posted: PostedTask) -> bool {
        // Generate and push together to preserve the order of posts.
        let sequence_number = sequence_manager.get_next_sequence_number();
        let was_immediate_incoming_queue_empty = self.immediate_incoming_queue.borrow().is_empty();
        self.immediate_incoming_queue.borrow_mut().push_back(Task::new(
            posted,
            sequence_number,
            sequence_number,
            TimeTicks::default(),
        ));
        was_immediate_incoming_queue_empty && self.immediate_work_queue.borrow().tasks.is_empty()
    }

    fn post_delayed_task_impl(&self, sequence_manager: &SequenceManagerImpl, posted: PostedTask) -> bool {
        // Client timers are armed on the owning sequence or before run.
        // Host completions only post immediate tasks, so the cross-thread
        // delayed posting path in TaskQueueImpl is unused.
        let pending_task = self.make_delayed_task(sequence_manager, posted);
        self.push_onto_delayed_incoming_queue_from_main_thread(pending_task)
    }

    fn push_onto_delayed_incoming_queue_from_main_thread(&self, pending_task: Task) -> bool {
        // UpdateWakeUp only changes the pump's deadline for a new front.
        self.delayed_incoming_queue.borrow_mut().push(pending_task) == 0
    }

    pub(super) fn reload_empty_immediate_work_queue(&self) {
        self.take_immediate_incoming_queue_tasks(&mut self.immediate_work_queue.borrow_mut().tasks);
    }

    pub(super) fn take_immediate_incoming_queue_tasks(&self, queue: &mut TaskDeque) {
        std::mem::swap(queue, &mut *self.immediate_incoming_queue.borrow_mut());
    }

    /// The null TimeTicks means no wake-up is wanted.
    pub(super) fn get_next_desired_wake_up(&self) -> TimeTicks {
        match self.delayed_incoming_queue.borrow().top() {
            None => TimeTicks::default(),
            Some(top) => top.task_order.delayed_run_time,
        }
    }

    pub(super) fn move_ready_delayed_tasks_to_work_queue(&self, now: TimeTicks, enqueue_order: u64) {
        loop {
            let mut delayed = self.delayed_incoming_queue.borrow_mut();
            let Some(top) = delayed.top() else {
                break;
            };
            if top.task_order.delayed_run_time > now {
                break;
            }
            // Cancelable tasks are removed from the heap by cancel_task.
            let mut ready_task = delayed.pop();
            drop(delayed);
            ready_task.task_order.enqueue_order = enqueue_order;
            self.delayed_work_queue.borrow_mut().tasks.push_back(ready_task);
        }
    }

    fn make_delayed_task(&self, sequence_manager: &SequenceManagerImpl, posted: PostedTask) -> Task {
        let sequence_number = sequence_manager.get_next_sequence_number();
        let delayed_run_time = sequence_manager.now_ticks() + posted.delay;
        Task::new(posted, sequence_number, 0, delayed_run_time)
    }
}

/// DelayedIncomingQueue is a binary min-heap. It maintains Chromium's heap
/// index on each move so a timer can be canceled without scanning the heap.
#[derive(Default)]
pub(super) struct DelayedIncomingQueue {
    pub(super) tasks: Vec<Task>,
}

impl DelayedIncomingQueue {
    pub(super) fn len(&self) -> usize {
        self.tasks.len()
    }

    pub(super) fn top(&self) -> Option<&Task> {
        self.tasks.first()
    }

    pub(super) fn less(lhs: &Task, rhs: &Task) -> bool {
        if lhs.task_order.delayed_run_time == rhs.task_order.delayed_run_time {
            return lhs.task_order.sequence_num < rhs.task_order.sequence_num;
        }
        lhs.task_order.delayed_run_time < rhs.task_order.delayed_run_time
    }

    fn set_heap_handle(&self, i: usize) {
        if let Some(h) = self.tasks[i].delayed_task_handle.inner() {
            h.heap_handle.set(i as isize);
        }
    }

    fn swap(&mut self, i: usize, j: usize) {
        self.tasks.swap(i, j);
        self.set_heap_handle(i);
        self.set_heap_handle(j);
    }

    /// Returns the index at which the entry came to rest.
    fn up(&mut self, mut j: usize) -> usize {
        while j > 0 {
            let i = (j - 1) / 2; // parent
            if i == j || !Self::less(&self.tasks[j], &self.tasks[i]) {
                break;
            }
            self.swap(i, j);
            j = i;
        }
        j
    }

    fn down(&mut self, i0: usize, n: usize) -> bool {
        let mut i = i0;
        loop {
            let j1 = 2 * i + 1;
            if j1 >= n {
                break;
            }
            let mut j = j1; // left child
            let j2 = j1 + 1;
            if j2 < n && Self::less(&self.tasks[j2], &self.tasks[j1]) {
                j = j2; // right child
            }
            if !Self::less(&self.tasks[j], &self.tasks[i]) {
                break;
            }
            self.swap(i, j);
            i = j;
        }
        i > i0
    }

    /// Returns the heap index at which the task came to rest.
    pub(super) fn push(&mut self, task: Task) -> usize {
        self.tasks.push(task);
        let last = self.tasks.len() - 1;
        self.set_heap_handle(last);
        self.up(last)
    }

    fn pop_last(&mut self) -> Task {
        let t = self.tasks.pop().expect("delayed queue is not empty");
        if let Some(h) = t.delayed_task_handle.inner() {
            h.heap_handle.set(-1);
        }
        t
    }

    pub(super) fn pop(&mut self) -> Task {
        let n = self.tasks.len() - 1;
        self.swap(0, n);
        self.down(0, n);
        self.pop_last()
    }

    pub(super) fn remove(&mut self, i: usize) -> Task {
        let n = self.tasks.len() - 1;
        if n != i {
            self.swap(i, n);
            if !self.down(i, n) {
                self.up(i);
            }
        }
        self.pop_last()
    }
}
