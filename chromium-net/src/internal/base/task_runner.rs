// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/task/task_runner.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;

/// TaskRunner posts work to the default TaskQueueImpl. post_* methods
/// never run the callback synchronously.
pub struct TaskRunner {
    pub(super) task_queue: Rc<TaskQueueImpl>,
}

impl TaskRunner {
    pub fn post_task(&self, task: OnceClosure) -> bool {
        self.post_delayed_task(task, TimeDelta::ZERO)
    }
}
