// Copyright 2025 The Abseil Authors. See licenses/abseil.txt.
// Rust translation of absl/container/chunked_queue.h in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::collections::VecDeque;

use super::*;

// DynamicEntryTable is absl::chunked_queue<HpackEntry, 4, 64>.
//
// C++ and Go link the blocks through next pointers, hold a block pointer in
// each iterator, and let both HPACK indexes point at the entries, which
// therefore must keep their addresses. Here the blocks sit in a VecDeque, an
// iterator names its block by sequence number (the n-th block ever allocated),
// and the indexes of HpackHeaderTable identify an entry by its added_index.
pub(super) const BLOCK_SIZE_MIN: usize = 4;
pub(super) const BLOCK_SIZE_MAX: usize = 64;

#[derive(Debug)]
pub(super) struct ChunkedQueueBlock {
    pub(super) entries: Vec<HpackEntry>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct EntryIterator {
    /// Sequence number of the block.
    pub(super) block: usize,
    pub(super) ptr: usize,
}

impl EntryIterator {
    pub(super) fn entry<'a>(&self, q: &'a ChunkedQueue) -> &'a HpackEntry {
        &q.block(self.block).entries[self.ptr]
    }

    pub(super) fn incr(&mut self, q: &ChunkedQueue) {
        self.ptr += 1;
        if self.ptr == q.block(self.block).entries.len() && q.has_next(self.block) {
            *self = EntryIterator {
                block: self.block + 1,
                ptr: 0,
            };
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct ChunkedQueue {
    /// The blocks from the one of head to the one of tail. Empty until the
    /// first push (head.block and tail.block are nil in Go until then).
    pub(super) blocks: VecDeque<ChunkedQueueBlock>,
    /// Sequence number of blocks[0].
    pub(super) first_block: usize,
    pub(super) head: EntryIterator,
    pub(super) tail: EntryIterator,
    pub(super) size: usize,
}

impl ChunkedQueue {
    pub(super) fn block(&self, block: usize) -> &ChunkedQueueBlock {
        &self.blocks[block - self.first_block]
    }

    /// block.next != nil
    fn has_next(&self, block: usize) -> bool {
        block - self.first_block + 1 < self.blocks.len()
    }

    pub(super) fn empty(&self) -> bool {
        self.size == 0
    }

    pub(super) fn push_back(&mut self, entry: HpackEntry) {
        *self.allocate_back() = entry;
        self.size += 1;
        self.tail.ptr += 1;
    }

    pub(super) fn front(&self) -> &HpackEntry {
        self.head.entry(self)
    }

    pub(super) fn back(&self) -> &HpackEntry {
        &self.block(self.tail.block).entries[self.tail.ptr - 1]
    }

    pub(super) fn begin(&self) -> EntryIterator {
        self.head
    }

    pub(super) fn end(&self) -> EntryIterator {
        self.tail
    }

    fn new_block_size(&self) -> usize {
        if self.blocks.is_empty() {
            return BLOCK_SIZE_MIN;
        }
        let mut n = 2 * self.block(self.tail.block).entries.len();
        if n > BLOCK_SIZE_MAX {
            n = BLOCK_SIZE_MAX;
        }
        n
    }

    fn add_tail_block(&mut self) {
        let mut entries = Vec::new();
        entries.resize_with(self.new_block_size(), HpackEntry::default);
        self.blocks.push_back(ChunkedQueueBlock { entries });
        let b = self.first_block + self.blocks.len() - 1;
        if self.blocks.len() == 1 {
            self.head = EntryIterator { block: b, ptr: 0 };
        }
        self.tail = EntryIterator { block: b, ptr: 0 };
    }

    fn allocate_back(&mut self) -> &mut HpackEntry {
        if self.blocks.is_empty() || self.tail.ptr == self.block(self.tail.block).entries.len() {
            self.add_tail_block();
        }
        let EntryIterator { block, ptr } = self.tail;
        &mut self.blocks[block - self.first_block].entries[ptr]
    }

    pub(super) fn pop_front(&mut self) {
        if self.empty() {
            panic!("HPACK: pop of empty entry queue");
        }
        // The head block is always blocks[0].
        self.blocks[0].entries[self.head.ptr] = HpackEntry::default();
        self.head.ptr += 1;
        self.size -= 1;
        if self.empty() {
            self.head.ptr = 0;
            self.tail.ptr = 0;
            return;
        }
        if self.head.ptr == self.blocks[0].entries.len() {
            // Nothing refers to the drained block any more; Go leaves it to
            // the garbage collector.
            self.blocks.pop_front();
            self.first_block += 1;
            self.head = EntryIterator {
                block: self.first_block,
                ptr: 0,
            };
        }
    }
}
