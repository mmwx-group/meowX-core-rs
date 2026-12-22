// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_interval_deque.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::common::QuicheCircularDeque;

/// QuicIntervalDeque<BufferedSliceInlining>. Indices are relative to the
/// circular deque's front. Only sequential advances move the search hint.
///
/// The Go iterator points back at its deque; here the deque's methods take the
/// iterator (advance, value).
#[derive(Default)]
pub(super) struct QuicIntervalDeque {
    pub(super) container: QuicheCircularDeque<BufferedSliceInlining>,
    pub(super) cached_index: usize,
    pub(super) cache_valid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct IntervalDequeIterator {
    pub(super) index: usize,
}

impl QuicIntervalDeque {
    pub(super) fn advance(&mut self, it: &mut IntervalDequeIterator) {
        let container_size = self.container.size();
        if it.index >= container_size {
            return;
        }
        it.index += 1;
        if self.cache_valid {
            if it.index == container_size {
                self.cache_valid = false;
            } else if self.cached_index < it.index {
                self.cached_index = it.index;
            }
        }
    }

    pub(super) fn value(&self, it: IntervalDequeIterator) -> &BufferedSliceInlining {
        self.container.at(it.index)
    }

    pub(super) fn value_mut(&mut self, it: IntervalDequeIterator) -> &mut BufferedSliceInlining {
        self.container.at_mut(it.index)
    }

    pub(super) fn push_back(&mut self, item: BufferedSliceInlining) {
        self.push_back_universal(item);
    }

    pub(super) fn pop_front(&mut self) {
        if self.container.size() == 0 {
            return;
        }
        self.container.pop_front();
        if self.container.size() == 0 {
            self.cache_valid = false;
        }
        if self.cache_valid && self.cached_index > 0 {
            self.cached_index -= 1;
        }
    }

    pub(super) fn data_begin(&self) -> IntervalDequeIterator {
        IntervalDequeIterator { index: 0 }
    }
    pub(super) fn data_end(&self) -> IntervalDequeIterator {
        IntervalDequeIterator { index: self.container.size() }
    }

    pub(super) fn data_at(&mut self, interval_begin: u64) -> IntervalDequeIterator {
        if !self.cache_valid {
            return self.search(interval_begin, 0, self.container.size());
        }
        let cached_index = self.cached_index;
        let cached_interval = self.container.at(cached_index).interval();
        if cached_interval.contains(interval_begin) {
            return IntervalDequeIterator { index: cached_index };
        }
        let next_index = cached_index + 1;
        if next_index < self.container.size() && self.container.at(next_index).interval().contains(interval_begin) {
            self.cached_index = next_index;
            return IntervalDequeIterator { index: next_index };
        }
        let looking_below = interval_begin < cached_interval.lo;
        let (mut lower, mut upper) = (cached_index + 1, self.container.size());
        if looking_below {
            (lower, upper) = (0, cached_index);
        }
        let ret = self.search(interval_begin, lower, upper);
        if ret == self.data_end() {
            return ret;
        }
        if !looking_below {
            self.cached_index = ret.index;
        }
        ret
    }

    pub(super) fn size(&self) -> usize {
        self.container.size()
    }
    pub(super) fn empty(&self) -> bool {
        self.container.size() == 0
    }

    pub(super) fn push_back_universal(&mut self, item: BufferedSliceInlining) {
        if item.interval().empty() {
            return;
        }
        self.container.push_back(item);
        if !self.cache_valid {
            self.cached_index = self.container.size() - 1;
            self.cache_valid = true;
        }
    }

    pub(super) fn search(&self, interval_begin: u64, begin_index: usize, end_index: usize) -> IntervalDequeIterator {
        let (mut res, mut hi) = (begin_index, end_index);
        while res < hi {
            let mid = res + (hi - res) / 2;
            if self.container.at(mid).interval().hi > interval_begin {
                hi = mid;
            } else {
                res = mid + 1;
            }
        }
        if res != end_index && self.container.at(res).interval().contains(interval_begin) {
            return IntervalDequeIterator { index: res };
        }
        self.data_end()
    }
}
