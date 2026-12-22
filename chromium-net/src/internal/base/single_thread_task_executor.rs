// Copyright 2019 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/single_thread_task_executor.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::cell::Cell;
use std::rc::Rc;

use super::*;

/// SingleThreadTaskExecutor binds the default queue to one client's IO
/// pump. The host awaits the outer RunLoop (`run`) on one local task.
pub struct SingleThreadTaskExecutor {
    pub(super) sequence_manager: Rc<SequenceManagerImpl>,
    pub(super) default_task_queue: Rc<TaskQueueImpl>,
    pub(super) runner: Rc<SingleThreadTaskRunner>,
}

impl SingleThreadTaskExecutor {
    pub fn new() -> SingleThreadTaskExecutor {
        let sequence_manager = Rc::new(SequenceManagerImpl::new());
        let default_task_queue = Rc::new(TaskQueueImpl::default());
        sequence_manager.next_sequence_number.set(2); // EnqueueOrder::kFirst
        sequence_manager.set_default_task_queue(&default_task_queue);
        let pump = MessagePump::new();
        sequence_manager.bind_to_message_pump(pump.clone());
        let runner = Rc::new(SingleThreadTaskRunner {
            task_runner: TaskRunner { task_queue: default_task_queue.clone() },
            pump,
            done: Cell::new(false),
        });
        SingleThreadTaskExecutor { sequence_manager, default_task_queue, runner }
    }

    pub fn task_runner(&self) -> Rc<SingleThreadTaskRunner> {
        self.runner.clone()
    }
}

impl Default for SingleThreadTaskExecutor {
    fn default() -> Self {
        Self::new()
    }
}
