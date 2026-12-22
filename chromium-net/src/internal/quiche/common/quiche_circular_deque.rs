// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/common/quiche_circular_deque.h in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

/// QuicheCircularDeque<T, 3>. One extra slot distinguishes an empty
/// deque from a full one. Element references may change after a push.
#[derive(Debug)]
pub struct QuicheCircularDeque<T: Default> {
    pub(super) begin: usize,
    pub(super) end: usize,
    pub(super) data: Vec<T>,
}

impl<T: Default> Default for QuicheCircularDeque<T> {
    fn default() -> Self {
        QuicheCircularDeque { begin: 0, end: 0, data: Vec::new() }
    }
}

impl<T: Default> QuicheCircularDeque<T> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn at(&self, pos: usize) -> &T {
        let index = self.begin + pos;
        if index < self.data.len() {
            return &self.data[index];
        }
        &self.data[index - self.data.len()]
    }

    pub fn at_mut(&mut self, pos: usize) -> &mut T {
        let index = self.begin + pos;
        if index < self.data.len() {
            return &mut self.data[index];
        }
        let len = self.data.len();
        &mut self.data[index - len]
    }

    pub fn front(&self) -> &T {
        &self.data[self.begin]
    }

    pub fn front_mut(&mut self) -> &mut T {
        &mut self.data[self.begin]
    }

    pub fn back(&self) -> &T {
        if self.end == 0 {
            return &self.data[self.data.len() - 1];
        }
        &self.data[self.end - 1]
    }

    pub fn back_mut(&mut self) -> &mut T {
        if self.end == 0 {
            let last = self.data.len() - 1;
            return &mut self.data[last];
        }
        &mut self.data[self.end - 1]
    }

    pub fn capacity(&self) -> usize {
        if self.data.is_empty() {
            return 0;
        }
        self.data.len() - 1
    }

    pub fn reserve(&mut self, new_capacity: usize) {
        if new_capacity > self.capacity() {
            self.relocate(new_capacity);
        }
    }

    /// clear discards live entries but retains the buffer.
    pub fn clear(&mut self) {
        self.destroy_range(self.begin, self.end);
        self.begin = 0;
        self.end = 0;
    }

    pub fn empty(&self) -> bool {
        self.begin == self.end
    }

    pub fn size(&self) -> usize {
        if self.begin <= self.end {
            return self.end - self.begin;
        }
        self.data.len() + self.end - self.begin
    }

    pub fn push_front(&mut self, value: T) {
        self.emplace_front(value);
    }

    pub(super) fn emplace_front(&mut self, value: T) -> &mut T {
        self.maybe_expand_capacity(1);
        self.begin = self.index_prev(self.begin);
        self.data[self.begin] = value;
        self.front_mut()
    }

    pub fn push_back(&mut self, value: T) {
        self.emplace_back(value);
    }

    pub fn emplace_back(&mut self, value: T) -> &mut T {
        self.maybe_expand_capacity(1);
        self.data[self.end] = value;
        self.end = self.index_next(self.end);
        self.back_mut()
    }

    pub fn pop_front(&mut self) {
        self.data[self.begin] = T::default();
        self.begin = self.index_next(self.begin);
        // MaybeShrinkCapacity is empty in v154.
    }

    pub fn pop_back(&mut self) {
        self.end = self.index_prev(self.end);
        self.data[self.end] = T::default();
    }

    fn maybe_expand_capacity(&mut self, num_additional_elements: usize) {
        const MIN_CAPACITY_INCREMENT: usize = 3;
        let new_size = self.size() + num_additional_elements;
        if self.capacity() >= new_size {
            return;
        }
        let mut min_additional_capacity = self.capacity() / 4;
        if min_additional_capacity < MIN_CAPACITY_INCREMENT {
            min_additional_capacity = MIN_CAPACITY_INCREMENT;
        }
        let mut new_capacity = self.capacity() + min_additional_capacity;
        if new_capacity < new_size {
            new_capacity = new_size;
        }
        self.relocate(new_capacity);
    }

    fn relocate(&mut self, new_capacity: usize) {
        let num_elements = self.size();
        let mut new_data: Vec<T> = Vec::with_capacity(new_capacity + 1);
        // Moving a value transfers any owned buffers intact.
        if self.begin < self.end {
            for i in self.begin..self.end {
                new_data.push(std::mem::take(&mut self.data[i]));
            }
        } else if self.begin > self.end {
            for i in self.begin..self.data.len() {
                new_data.push(std::mem::take(&mut self.data[i]));
            }
            for i in 0..self.end {
                new_data.push(std::mem::take(&mut self.data[i]));
            }
        }
        new_data.resize_with(new_capacity + 1, T::default);
        self.data = new_data;
        self.begin = 0;
        self.end = num_elements;
    }

    fn destroy_range(&mut self, begin: usize, end: usize) {
        if end >= begin {
            self.destroy_unwrapped_range(begin, end);
        } else {
            self.destroy_unwrapped_range(begin, self.data.len());
            self.destroy_unwrapped_range(0, end);
        }
    }

    fn destroy_unwrapped_range(&mut self, mut begin: usize, end: usize) {
        while begin != end {
            self.data[begin] = T::default();
            begin += 1;
        }
    }

    fn index_prev(&self, index: usize) -> usize {
        if index == 0 {
            return self.data.len() - 1;
        }
        index - 1
    }

    fn index_next(&self, index: usize) -> usize {
        if index == self.data.len() - 1 {
            return 0;
        }
        index + 1
    }
}
