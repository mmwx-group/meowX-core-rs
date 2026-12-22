// Copyright 2017 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/containers/circular_deque.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

pub(super) const CIRCULAR_BUFFER_INITIAL_CAPACITY: usize = 3;

/// CircularDeque leaves one slot empty to distinguish full from empty.
/// The default value is ready for use.
///
/// A slot outside [begin, end) holds `None`, so a retired entry is dropped
/// as soon as it leaves the deque.
pub struct CircularDeque<T> {
    pub(super) buffer: Vec<Option<T>>,
    pub(super) begin: usize,
    pub(super) end: usize,
}

impl<T> Default for CircularDeque<T> {
    fn default() -> Self {
        CircularDeque {
            buffer: Vec::new(),
            begin: 0,
            end: 0,
        }
    }
}

impl<T> CircularDeque<T> {
    pub fn new() -> Self {
        Self::default()
    }

    // At, Front and Back return shared references, so a caller cannot retain
    // a slot across a move. Take ownership of an entry with pop_front,
    // pop_back or erase.
    pub fn at(&self, i: usize) -> &T {
        if i >= self.size() {
            panic!("circular_deque: index out of range");
        }
        let right_size = self.buffer.len() - self.begin;
        if self.begin <= self.end || i < right_size {
            return self.slot(self.begin + i);
        }
        self.slot(i - right_size)
    }

    pub fn front(&self) -> &T {
        if self.empty() {
            panic!("circular_deque: front of empty deque");
        }
        self.slot(self.begin)
    }

    // Not in the Go baseline. base::circular_deque::back().
    pub fn back(&self) -> &T {
        if self.empty() {
            panic!("circular_deque: back of empty deque");
        }
        // *(end() - 1)
        if self.end == 0 {
            return self.slot(self.buffer.len() - 1);
        }
        self.slot(self.end - 1)
    }

    fn slot(&self, index: usize) -> &T {
        self.buffer[index]
            .as_ref()
            .expect("circular_deque: live slot is empty")
    }

    pub(super) fn capacity(&self) -> usize {
        // One item is wasted to indicate end().
        if self.buffer.is_empty() {
            return 0;
        }
        self.buffer.len() - 1
    }

    // This will additionally reset the capacity() to 0.
    pub fn clear(&mut self) {
        *self = CircularDeque::default();
    }

    pub fn empty(&self) -> bool {
        self.begin == self.end
    }

    pub fn size(&self) -> usize {
        if self.begin <= self.end {
            return self.end - self.begin;
        }
        self.buffer.len() - self.begin + self.end
    }

    /// Erase removes one entry and returns it. The successor, if any, now
    /// has the same logical index. Unlike pop_front, erase does not shrink
    /// the allocation.
    pub fn erase(&mut self, pos: usize) -> T {
        if pos >= self.size() {
            panic!("circular_deque: index out of range");
        }
        let capacity = self.buffer.len();
        let mut move_dest = (self.begin + pos) % capacity;
        let mut move_src = (move_dest + 1) % capacity;
        let erased = self.buffer[move_dest]
            .take()
            .expect("circular_deque: live slot is empty");
        if move_dest == self.begin {
            // This deletion is from the beginning. Nothing needs to be
            // copied, only begin needs to be updated.
            self.begin = move_src;
            return erased;
        }
        // In an erase operation, the shifted items all move logically to the
        // left, so move them from left-to-right.
        while move_src != self.end {
            self.buffer[move_dest] = self.buffer[move_src].take();
            move_dest = move_src;
            move_src = (move_src + 1) % capacity;
        }
        // The last moved-from slot was emptied by take(), also when no
        // entries moved.
        self.end = move_dest;
        erased
    }

    // Not in the Go baseline. base::circular_deque::emplace_front().
    pub fn push_front(&mut self, value: T) {
        self.expand_capacity_if_necessary(1);
        if self.begin == 0 {
            self.begin = self.buffer.len() - 1;
        } else {
            self.begin -= 1;
        }
        self.buffer[self.begin] = Some(value);
    }

    pub fn push_back(&mut self, value: T) {
        self.expand_capacity_if_necessary(1);
        self.buffer[self.end] = Some(value);
        if self.end == self.buffer.len() - 1 {
            self.end = 0;
        } else {
            self.end += 1;
        }
    }

    /// Removes the first entry and returns it.
    pub fn pop_front(&mut self) -> T {
        if self.empty() {
            panic!("circular_deque: pop of empty deque");
        }
        let value = self.buffer[self.begin]
            .take()
            .expect("circular_deque: live slot is empty");
        self.begin += 1;
        if self.begin == self.buffer.len() {
            self.begin = 0;
        }
        self.shrink_capacity_if_necessary();
        value
    }

    /// Removes the last entry and returns it.
    // Not in the Go baseline. base::circular_deque::pop_back().
    pub fn pop_back(&mut self) -> T {
        if self.empty() {
            panic!("circular_deque: pop of empty deque");
        }
        if self.end == 0 {
            self.end = self.buffer.len() - 1;
        } else {
            self.end -= 1;
        }
        let value = self.buffer[self.end]
            .take()
            .expect("circular_deque: live slot is empty");
        self.shrink_capacity_if_necessary();
        value
    }

    // Expands the buffer size. This assumes the size is larger than the
    // number of elements in the vector (it won't drop anything).
    fn set_capacity_to(&mut self, new_capacity: usize) {
        // Use the capacity + 1 as the internal buffer size to differentiate
        // empty and full.
        let mut new_buffer: Vec<Option<T>> = Vec::with_capacity(new_capacity + 1);
        new_buffer.resize_with(new_capacity + 1, || None);
        (self.begin, self.end) =
            move_buffer(&mut self.buffer, self.begin, self.end, &mut new_buffer);
        self.buffer = new_buffer;
    }

    fn expand_capacity_if_necessary(&mut self, additional_elts: usize) {
        let cur_size = self.size();
        let cur_capacity = self.capacity();
        let mut min_new_capacity = cur_size + additional_elts;
        if cur_capacity >= min_new_capacity {
            return; // Already enough room.
        }
        if min_new_capacity < CIRCULAR_BUFFER_INITIAL_CAPACITY {
            min_new_capacity = CIRCULAR_BUFFER_INITIAL_CAPACITY;
        }
        // std::vector always grows by at least 50%. blink::Deque grows by at
        // least 25%. We expect queue workloads to generally stay at a similar
        // size and grow less than a vector might, so use 25%.
        if min_new_capacity < cur_capacity + cur_capacity / 4 {
            min_new_capacity = cur_capacity + cur_capacity / 4;
        }
        self.set_capacity_to(min_new_capacity);
    }

    fn shrink_capacity_if_necessary(&mut self) {
        // Don't auto-shrink below this size.
        if self.capacity() <= CIRCULAR_BUFFER_INITIAL_CAPACITY {
            return;
        }
        // Shrink when 100% of the size() is wasted.
        let sz = self.size();
        let empty_spaces = self.capacity() - sz;
        if empty_spaces < sz {
            return;
        }
        // Leave 1/4 the size as free capacity, not going below the initial
        // capacity.
        let mut new_capacity = sz + sz / 4;
        if new_capacity < CIRCULAR_BUFFER_INITIAL_CAPACITY {
            new_capacity = CIRCULAR_BUFFER_INITIAL_CAPACITY;
        }
        if new_capacity < self.capacity() {
            self.set_capacity_to(new_capacity);
        }
    }
}

// Moves the items in the given circular buffer to the new one. The
// destination buffer must have already been allocated with enough size.
// Returns the new begin and end.
fn move_buffer<T>(
    from_buf: &mut [Option<T>],
    from_begin: usize,
    from_end: usize,
    to_buf: &mut [Option<T>],
) -> (usize, usize) {
    let to_begin = 0;
    let to_end;
    if from_begin < from_end {
        // Contiguous.
        for (to, from) in to_buf
            .iter_mut()
            .zip(from_buf[from_begin..from_end].iter_mut())
        {
            *to = from.take();
        }
        to_end = from_end - from_begin;
    } else if from_begin > from_end {
        // Discontiguous, copy the right side to the beginning of the new
        // buffer.
        let (left_side, right_side) = from_buf.split_at_mut(from_begin);
        let left_side = &mut left_side[..from_end];
        let right_size = right_side.len();
        for (to, from) in to_buf.iter_mut().zip(right_side.iter_mut()) {
            *to = from.take();
        }
        // Append the left side.
        for (to, from) in to_buf[right_size..].iter_mut().zip(left_side.iter_mut()) {
            *to = from.take();
        }
        to_end = left_side.len() + right_size;
    } else {
        // No items.
        to_end = 0;
    }
    (to_begin, to_end)
}
