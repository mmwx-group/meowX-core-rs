// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_write_blocked_list.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// quic_priority_respect_incremental and quic_disable_batch_write are
/// both off in this build. The default value clears the batch arrays.
#[derive(Default)]
pub(super) struct WriteBlockedList {
    pub(super) priority_write_scheduler: PriorityWriteScheduler,
    pub(super) batch_write_stream_id: [u32; 8],
    pub(super) bytes_left_for_batch_write: [usize; 8],
    pub(super) last_priority_popped: u8,
    pub(super) static_stream_collection: StaticStreamCollection,
}

impl WriteBlockedList {
    pub(super) fn has_write_blocked_special_stream(&self) -> bool {
        self.num_blocked_special_streams() > 0
    }

    pub(super) fn has_write_blocked_data_streams(&self) -> bool {
        self.priority_write_scheduler.has_ready_streams()
    }

    pub(super) fn num_blocked_special_streams(&self) -> usize {
        self.static_stream_collection.num_blocked
    }

    pub(super) fn num_blocked_streams(&self) -> usize {
        self.num_blocked_special_streams() + self.priority_write_scheduler.num_ready_streams()
    }

    pub(super) fn should_yield(&self, id: u32) -> bool {
        for st in &self.static_stream_collection.streams {
            if st.id == id {
                return false;
            }
            if st.is_blocked {
                return true;
            }
        }
        self.priority_write_scheduler.should_yield(id)
    }

    pub(super) fn pop_front(&mut self) -> u32 {
        if let Some(id) = self.static_stream_collection.unblock_first_blocked() {
            return id;
        }
        let (id, priority) = self.priority_write_scheduler.pop_next_ready_stream_and_priority();
        let urgency = priority.urgency as usize;
        self.last_priority_popped = urgency as u8;
        if !self.priority_write_scheduler.has_ready_streams() {
            self.batch_write_stream_id[urgency] = 0;
        } else if self.batch_write_stream_id[urgency] != id {
            self.batch_write_stream_id[urgency] = id;
            self.bytes_left_for_batch_write[urgency] = 16000;
        }
        id
    }

    pub(super) fn register_stream(&mut self, id: u32, is_static_stream: bool, priority: HttpStreamPriority) {
        if is_static_stream {
            self.static_stream_collection.register(id);
            return;
        }
        self.priority_write_scheduler.register_stream(id, priority);
    }

    pub(super) fn unregister_stream(&mut self, id: u32) {
        if self.static_stream_collection.unregister(id) {
            return;
        }
        self.priority_write_scheduler.unregister_stream(id);
    }

    pub(super) fn update_stream_priority(&mut self, id: u32, priority: HttpStreamPriority) {
        self.priority_write_scheduler.update_stream_priority(id, priority);
    }

    pub(super) fn update_bytes_for_stream(&mut self, id: u32, bytes: usize) {
        let p = self.last_priority_popped as usize;
        if self.batch_write_stream_id[p] == id {
            self.bytes_left_for_batch_write[p] = self.bytes_left_for_batch_write[p].saturating_sub(bytes);
        }
    }

    pub(super) fn add_stream(&mut self, id: u32) {
        if self.static_stream_collection.set_blocked(id) {
            return;
        }
        let p = self.last_priority_popped as usize;
        let push_front = id == self.batch_write_stream_id[p] && self.bytes_left_for_batch_write[p] > 0;
        self.priority_write_scheduler.mark_stream_ready(id, push_front);
    }

    pub(super) fn is_stream_blocked(&self, id: u32) -> bool {
        for st in &self.static_stream_collection.streams {
            if st.id == id {
                return st.is_blocked;
            }
        }
        self.priority_write_scheduler.is_stream_ready(id)
    }
}

pub(super) struct StreamIDBlockedPair {
    pub(super) id: u32,
    pub(super) is_blocked: bool,
}

#[derive(Default)]
pub(super) struct StaticStreamCollection {
    pub(super) num_blocked: usize,
    pub(super) streams: Vec<StreamIDBlockedPair>,
}

impl StaticStreamCollection {
    pub(super) fn register(&mut self, id: u32) {
        self.streams.push(StreamIDBlockedPair { id, is_blocked: false });
    }

    pub(super) fn unregister(&mut self, id: u32) -> bool {
        for i in 0..self.streams.len() {
            if self.streams[i].id == id {
                if self.streams[i].is_blocked {
                    self.num_blocked -= 1;
                }
                self.streams.remove(i);
                return true;
            }
        }
        false
    }

    pub(super) fn set_blocked(&mut self, id: u32) -> bool {
        for st in &mut self.streams {
            if st.id == id {
                if !st.is_blocked {
                    st.is_blocked = true;
                    self.num_blocked += 1;
                }
                return true;
            }
        }
        false
    }

    pub(super) fn unblock_first_blocked(&mut self) -> Option<u32> {
        for st in &mut self.streams {
            if st.is_blocked {
                self.num_blocked -= 1;
                st.is_blocked = false;
                return Some(st.id);
            }
        }
        None
    }
}
