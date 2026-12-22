// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/priority_queue.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::marker::PhantomData;

/// PriorityQueue orders values by priority and then FIFO, with one list
/// per priority. A pointer remains valid until its element is erased.
///
/// Go keeps one `container/list` per priority and a pointer holds the list
/// element. Here the elements of all lists live in one slab (`nodes`) and a
/// pointer holds the element's index, so the value is read through the queue
/// (`PriorityQueue::value`) instead of through the pointer.
pub struct PriorityQueue<T> {
    lists: Vec<List>,
    nodes: Vec<Node<T>>,
    free: Vec<usize>,
    size: usize,
}

#[derive(Clone, Copy, Default)]
struct List {
    front: Option<usize>,
    back: Option<usize>,
}

struct Node<T> {
    // None while the slot is on the free list.
    value: Option<T>,
    prev: Option<usize>,
    next: Option<usize>,
}

/// PriorityQueuePointer stores the insertion priority separately from the
/// value. The default value is a null pointer.
pub struct PriorityQueuePointer<T> {
    priority: u32,
    iterator: Option<usize>,
    marker: PhantomData<fn() -> T>,
}

impl<T> Clone for PriorityQueuePointer<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for PriorityQueuePointer<T> {}

impl<T> Default for PriorityQueuePointer<T> {
    fn default() -> Self {
        PriorityQueuePointer {
            priority: 0,
            iterator: None,
            marker: PhantomData,
        }
    }
}

impl<T> PriorityQueuePointer<T> {
    fn new(priority: u32, iterator: Option<usize>) -> Self {
        PriorityQueuePointer {
            priority,
            iterator,
            marker: PhantomData,
        }
    }

    pub fn is_null(&self) -> bool {
        self.iterator.is_none()
    }
}

impl<T> PriorityQueue<T> {
    pub fn new(num_priorities: u32) -> Self {
        PriorityQueue {
            lists: vec![List::default(); num_priorities as usize],
            nodes: Vec::new(),
            free: Vec::new(),
            size: 0,
        }
    }

    /// Go: `PriorityQueuePointer.Value()`. Panics on a null pointer.
    pub fn value(&self, pointer: PriorityQueuePointer<T>) -> &T {
        let index = pointer.iterator.expect("null PriorityQueuePointer");
        self.nodes[index]
            .value
            .as_ref()
            .expect("erased PriorityQueuePointer")
    }

    fn new_node(&mut self, value: T) -> usize {
        let node = Node {
            value: Some(value),
            prev: None,
            next: None,
        };
        match self.free.pop() {
            Some(index) => {
                self.nodes[index] = node;
                index
            }
            None => {
                self.nodes.push(node);
                self.nodes.len() - 1
            }
        }
    }

    pub fn insert(&mut self, value: T, priority: u32) -> PriorityQueuePointer<T> {
        self.size += 1;
        // Index the list first so that a bad priority panics before any change, as in Go.
        let back = self.lists[priority as usize].back;
        let index = self.new_node(value);
        self.nodes[index].prev = back;
        match back {
            Some(back) => self.nodes[back].next = Some(index),
            None => self.lists[priority as usize].front = Some(index),
        }
        self.lists[priority as usize].back = Some(index);
        PriorityQueuePointer::new(priority, Some(index))
    }

    pub fn insert_at_front(&mut self, value: T, priority: u32) -> PriorityQueuePointer<T> {
        self.size += 1;
        let front = self.lists[priority as usize].front;
        let index = self.new_node(value);
        self.nodes[index].next = front;
        match front {
            Some(front) => self.nodes[front].prev = Some(index),
            None => self.lists[priority as usize].back = Some(index),
        }
        self.lists[priority as usize].front = Some(index);
        PriorityQueuePointer::new(priority, Some(index))
    }

    pub fn erase(&mut self, pointer: PriorityQueuePointer<T>) -> T {
        let index = pointer.iterator.expect("null PriorityQueuePointer");
        let erased = self.nodes[index]
            .value
            .take()
            .expect("erased PriorityQueuePointer");
        self.size -= 1;
        let prev = self.nodes[index].prev.take();
        let next = self.nodes[index].next.take();
        let list = &mut self.lists[pointer.priority as usize];
        match prev {
            Some(prev) => self.nodes[prev].next = next,
            None => list.front = next,
        }
        match next {
            Some(next) => self.nodes[next].prev = prev,
            None => list.back = prev,
        }
        self.free.push(index);
        erased
    }

    pub fn first_max(&self) -> PriorityQueuePointer<T> {
        let mut i = self.lists.len();
        while i > 0 {
            let index = i - 1;
            let l = &self.lists[index];
            if l.front.is_some() {
                return PriorityQueuePointer::new(index as u32, l.front);
            }
            i -= 1;
        }
        PriorityQueuePointer::default()
    }

    pub fn get_next_towards_last_min(
        &self,
        pointer: PriorityQueuePointer<T>,
    ) -> PriorityQueuePointer<T> {
        let mut it = pointer.iterator;
        let mut priority = pointer.priority;
        it = self.nodes[it.expect("null PriorityQueuePointer")].next;
        while it.is_none() {
            if priority == 0 {
                return PriorityQueuePointer::default();
            }
            priority -= 1;
            it = self.lists[priority as usize].front;
        }
        PriorityQueuePointer::new(priority, it)
    }

    pub fn empty(&self) -> bool {
        self.size == 0
    }

    pub fn size(&self) -> usize {
        self.size
    }
}
