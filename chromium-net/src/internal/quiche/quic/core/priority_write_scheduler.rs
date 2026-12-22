// Copyright (c) 2015 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/priority_write_scheduler.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::HashMap;

use super::*;
use crate::internal::quiche::common::QuicheCircularDeque;

/// PriorityWriteScheduler<QuicStreamId, HttpStreamPriority>. HTTP/3 uses
/// urgency as the priority index. StreamInfo stores a separate priority
/// because the stream updates its own value before notifying the scheduler.
///
/// The ready lists hold stream IDs rather than StreamInfo pointers: an entry is
/// always registered, and it is removed when its stream is unregistered.
#[derive(Default)]
pub(super) struct PriorityWriteScheduler {
    ready_streams: usize,
    priority_infos: [QuicheCircularDeque<u32>; 8],
    pub(super) stream_infos: HashMap<u32, SchedulerStreamInfo>,
}

pub(super) struct SchedulerStreamInfo {
    pub(super) priority: HttpStreamPriority,
    ready: bool,
}

impl PriorityWriteScheduler {
    pub(super) fn register_stream(&mut self, id: u32, priority: HttpStreamPriority) {
        self.stream_infos.entry(id).or_insert(SchedulerStreamInfo { priority, ready: false });
    }

    pub(super) fn unregister_stream(&mut self, id: u32) {
        let Some(info) = self.stream_infos.remove(&id) else {
            return;
        };
        if info.ready {
            self.erase(info.priority.urgency, id);
        }
    }

    pub(super) fn update_stream_priority(&mut self, id: u32, priority: HttpStreamPriority) {
        let Some(info) = self.stream_infos.get_mut(&id) else {
            return;
        };
        if info.priority == priority {
            return;
        }
        let old_priority = std::mem::replace(&mut info.priority, priority);
        if old_priority.urgency != priority.urgency && info.ready {
            self.erase(old_priority.urgency, id);
            self.priority_infos[priority.urgency as usize].push_back(id);
            self.ready_streams += 1;
        }
    }

    pub(super) fn pop_next_ready_stream_and_priority(&mut self) -> (u32, HttpStreamPriority) {
        for ready in &mut self.priority_infos {
            if !ready.empty() {
                let id = *ready.front();
                ready.pop_front();
                self.ready_streams -= 1;
                let info = self.stream_infos.get_mut(&id).expect("ready stream is registered");
                info.ready = false;
                return (id, info.priority);
            }
        }
        (0, HttpStreamPriority { urgency: MAXIMUM_URGENCY, ..Default::default() })
    }

    pub(super) fn should_yield(&self, id: u32) -> bool {
        let Some(info) = self.stream_infos.get(&id) else {
            return false;
        };
        for p in 0..info.priority.urgency as usize {
            if !self.priority_infos[p].empty() {
                return true;
            }
        }
        let ready = &self.priority_infos[info.priority.urgency as usize];
        if ready.empty() || *ready.front() == id {
            return false;
        }
        true
    }

    pub(super) fn mark_stream_ready(&mut self, id: u32, add_to_front: bool) {
        let Some(info) = self.stream_infos.get_mut(&id) else {
            return;
        };
        if info.ready {
            return;
        }
        let ready = &mut self.priority_infos[info.priority.urgency as usize];
        if add_to_front {
            ready.push_front(id);
        } else {
            ready.push_back(id);
        }
        self.ready_streams += 1;
        info.ready = true;
    }

    pub(super) fn has_ready_streams(&self) -> bool {
        self.ready_streams > 0
    }

    pub(super) fn num_ready_streams(&self) -> usize {
        self.ready_streams
    }

    pub(super) fn is_stream_ready(&self, id: u32) -> bool {
        self.stream_infos.get(&id).is_some_and(|info| info.ready)
    }

    fn erase(&mut self, urgency: i32, id: u32) -> bool {
        // std::remove followed by pop_back. Each stream occurs at most once.
        let ready = &mut self.priority_infos[urgency as usize];
        let mut end = 0;
        for i in 0..ready.size() {
            let current = *ready.at(i);
            if current != id {
                if i != end {
                    *ready.at_mut(end) = current;
                }
                end += 1;
            }
        }
        if end == ready.size() {
            return false;
        }
        ready.pop_back();
        self.ready_streams -= 1;
        true
    }
}
