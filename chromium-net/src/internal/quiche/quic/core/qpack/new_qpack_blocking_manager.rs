// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/new_qpack_blocking_manager.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexSet {
    pub(super) min_index: u64,
    pub(super) max_index: u64,
}

impl IndexSet {
    #[allow(clippy::new_without_default)]
    pub fn new() -> IndexSet {
        IndexSet { min_index: u64::MAX, max_index: 0 }
    }

    pub fn insert(&mut self, index: u64) {
        if index > self.max_index {
            self.max_index = index;
        }
        if index < self.min_index {
            self.min_index = index;
        }
    }

    pub fn empty(&self) -> bool {
        self.min_index > self.max_index
    }

    pub fn required_insert_count(&self) -> u64 {
        if self.empty() {
            return 0;
        }
        self.max_index + 1
    }
}

#[derive(Default)]
struct StreamRecord {
    linked: bool,
    header_blocks: Vec<IndexSet>,
}

impl StreamRecord {
    fn max_required_insert_count(&self) -> u64 {
        self.header_blocks.iter().map(IndexSet::required_insert_count).max().unwrap_or(0)
    }
}

/// Keep the keys and counts of min_index_reference_counts_ in one ordered vector.
struct MinIndexReferenceCount {
    min_index: u64,
    count: u64,
}

/// QUICHE and Go link the blocked records into an intrusive list. The records
/// are owned by the map here, so `blocked_streams` lists their stream IDs in the
/// same order; its length is bounded by the peer's blocked-stream limit.
#[derive(Default)]
pub struct BlockingManager {
    stream_map: HashMap<u64, StreamRecord>,
    blocked_streams: Vec<u64>,
    pub(super) num_blocked_streams: u64,
    min_index_reference_counts: Vec<MinIndexReferenceCount>,
    known_received_count: u64,
}

impl BlockingManager {
    pub fn new() -> BlockingManager {
        BlockingManager::default()
    }

    pub fn on_header_acknowledgement(&mut self, stream_id: u64) -> bool {
        let Some(record) = self.stream_map.get_mut(&stream_id) else {
            return false;
        };
        if record.header_blocks.is_empty() {
            return false;
        }
        // The block still counts towards its stream while the known received
        // count is raised, so it is removed afterwards.
        let acked_header_block = record.header_blocks[0];
        if self.known_received_count < acked_header_block.required_insert_count() {
            self.increase_known_received_count(acked_header_block.required_insert_count());
        }
        self.dec_min_index_reference_counts(acked_header_block.min_index);
        let record = self.stream_map.get_mut(&stream_id).unwrap();
        record.header_blocks.remove(0);
        let mut ok = true;
        if record.header_blocks.is_empty() {
            if record.linked {
                ok = false;
                self.update_blocked_list_for_stream(stream_id);
            }
            self.stream_map.remove(&stream_id);
        }
        ok
    }

    fn increase_known_received_count(&mut self, new_known_received_count: u64) {
        if new_known_received_count <= self.known_received_count {
            return;
        }
        self.known_received_count = new_known_received_count;
        let stream_map = &mut self.stream_map;
        self.blocked_streams.retain(|stream_id| {
            let record = stream_map.get_mut(stream_id).unwrap();
            record.linked = record.max_required_insert_count() > new_known_received_count;
            record.linked
        });
        self.num_blocked_streams = self.blocked_streams.len() as u64;
    }

    pub fn on_stream_cancellation(&mut self, stream_id: u64) {
        let Some(record) = self.stream_map.get_mut(&stream_id) else {
            return;
        };
        for header_block in std::mem::take(&mut record.header_blocks) {
            self.dec_min_index_reference_counts(header_block.min_index);
        }
        self.update_blocked_list_for_stream(stream_id);
        self.stream_map.remove(&stream_id);
    }

    pub fn on_insert_count_increment(&mut self, increment: u64) -> bool {
        if increment > u64::MAX - self.known_received_count {
            return false;
        }
        self.increase_known_received_count(self.known_received_count + increment);
        true
    }

    pub fn on_header_block_sent(&mut self, stream_id: u64, indices: IndexSet, _required_insert_count: u64) {
        if indices.empty() {
            return;
        }
        self.inc_min_index_reference_counts(indices.min_index);
        self.stream_map.entry(stream_id).or_default().header_blocks.push(indices);
        self.update_blocked_list_for_stream(stream_id);
    }

    fn update_blocked_list_for_stream(&mut self, stream_id: u64) {
        let record = self.stream_map.get_mut(&stream_id).unwrap();
        if record.max_required_insert_count() > self.known_received_count {
            if !record.linked {
                record.linked = true;
                self.blocked_streams.push(stream_id);
                self.num_blocked_streams += 1;
            }
        } else if record.linked {
            record.linked = false;
            self.blocked_streams.retain(|&id| id != stream_id);
            self.num_blocked_streams -= 1;
        }
    }

    pub fn stream_is_blocked(&self, stream_id: u64) -> bool {
        self.stream_map.get(&stream_id).is_some_and(|record| record.linked)
    }

    pub fn blocking_allowed_on_stream(&self, stream_id: u64, maximum_blocked_streams: u64) -> bool {
        if self.num_blocked_streams < maximum_blocked_streams {
            return true;
        }
        self.stream_is_blocked(stream_id)
    }

    pub fn smallest_blocking_index(&self) -> u64 {
        self.min_index_reference_counts.first().map_or(u64::MAX, |entry| entry.min_index)
    }

    pub fn known_received_count(&self) -> u64 {
        self.known_received_count
    }

    fn inc_min_index_reference_counts(&mut self, min_index: u64) {
        let counts = &mut self.min_index_reference_counts;
        let i = counts.partition_point(|entry| entry.min_index < min_index);
        if i == counts.len() || counts[i].min_index != min_index {
            counts.insert(i, MinIndexReferenceCount { min_index, count: 0 });
        }
        counts[i].count += 1;
    }

    fn dec_min_index_reference_counts(&mut self, min_index: u64) {
        let counts = &mut self.min_index_reference_counts;
        let i = counts.partition_point(|entry| entry.min_index < min_index);
        if i == counts.len() || counts[i].min_index != min_index {
            return;
        }
        if counts[i].count == 1 {
            counts.remove(i);
        } else {
            counts[i].count -= 1;
        }
    }
}

pub(super) fn required_insert_count_for_indices(indices: IndexSet) -> u64 {
    indices.required_insert_count()
}
