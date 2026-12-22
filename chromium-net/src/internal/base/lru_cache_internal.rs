// Copyright 2011 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/containers/lru_cache_internal.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::HashMap;
use std::hash::Hash;

/// LRUCache is ordered from most to least recently used. Its owner
/// serializes access. The client only constructs bounded caches.
///
/// The ordering is a doubly linked list whose nodes live in `nodes` and
/// link to each other by index. A vacant node is `None` and its index is
/// kept in `free` for the next insertion.
pub struct LRUCache<K, V> {
    nodes: Vec<Option<LRUNode<K, V>>>,
    free: Vec<usize>,
    front: Option<usize>,
    back: Option<usize>,
    index: HashMap<K, usize>,
    max_size: usize,
}

struct LRUNode<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

/// LRUEntry is an iterator to a key and its mutable value: read them with
/// `LRUCache::key`, `LRUCache::value` and `LRUCache::value_mut`. The key
/// remains unchanged. Erasing the entry invalidates the iterator. Two
/// iterators are equal if they refer to the same entry.
///
/// The Go version returns a nil pointer where this one returns `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LRUEntry {
    pos: usize,
}

impl<K: Eq + Hash + Clone, V> LRUCache<K, V> {
    pub fn new(max_size: usize) -> Self {
        LRUCache {
            nodes: Vec::new(),
            free: Vec::new(),
            front: None,
            back: None,
            index: HashMap::new(),
            max_size,
        }
    }

    pub fn put(&mut self, key: K, value: V) -> Option<LRUEntry> {
        if let Some(&pos) = self.index.get(&key) {
            self.erase(LRUEntry { pos });
        } else {
            if self.max_size == 0 {
                return None;
            }
            self.shrink_to_size(self.max_size - 1);
        }
        let pos = self.push_front(LRUNode {
            key: key.clone(),
            value,
            prev: None,
            next: None,
        });
        self.index.insert(key, pos);
        Some(LRUEntry { pos })
    }

    pub fn get(&mut self, key: &K) -> Option<LRUEntry> {
        let pos = *self.index.get(key)?;
        self.move_to_front(pos);
        Some(LRUEntry { pos })
    }

    pub fn peek(&self, key: &K) -> Option<LRUEntry> {
        let pos = *self.index.get(key)?;
        Some(LRUEntry { pos })
    }

    /// Erases the entry and returns the iterator to the entry after it.
    pub fn erase(&mut self, pos: LRUEntry) -> Option<LRUEntry> {
        let next = self.next(pos);
        let node = self.remove(pos.pos);
        self.index.remove(&node.key);
        next
    }

    pub(super) fn shrink_to_size(&mut self, new_size: usize) {
        let mut i = self.size();
        while i > new_size {
            let back = self.back.expect("lru_cache: ordering is empty");
            self.erase(LRUEntry { pos: back });
            i -= 1;
        }
    }

    pub fn clear(&mut self) {
        self.index = HashMap::new();
        self.nodes.clear();
        self.free.clear();
        self.front = None;
        self.back = None;
    }

    pub fn size(&self) -> usize {
        self.index.len()
    }

    pub fn begin(&self) -> Option<LRUEntry> {
        self.front.map(|pos| LRUEntry { pos })
    }

    /// The iterator to the entry after `iter`, in order from most to least
    /// recently used.
    pub fn next(&self, iter: LRUEntry) -> Option<LRUEntry> {
        self.node(iter.pos).next.map(|pos| LRUEntry { pos })
    }

    pub fn empty(&self) -> bool {
        self.front.is_none()
    }

    pub fn key(&self, iter: LRUEntry) -> &K {
        &self.node(iter.pos).key
    }

    pub fn value(&self, iter: LRUEntry) -> &V {
        &self.node(iter.pos).value
    }

    pub fn value_mut(&mut self, iter: LRUEntry) -> &mut V {
        &mut self.node_mut(iter.pos).value
    }

    fn node(&self, pos: usize) -> &LRUNode<K, V> {
        self.nodes[pos]
            .as_ref()
            .expect("lru_cache: invalidated iterator")
    }

    fn node_mut(&mut self, pos: usize) -> &mut LRUNode<K, V> {
        self.nodes[pos]
            .as_mut()
            .expect("lru_cache: invalidated iterator")
    }

    // The list operations below stand in for std::list (container/list in
    // the Go version).

    fn push_front(&mut self, mut node: LRUNode<K, V>) -> usize {
        node.prev = None;
        node.next = self.front;
        let pos = match self.free.pop() {
            Some(pos) => {
                self.nodes[pos] = Some(node);
                pos
            }
            None => {
                self.nodes.push(Some(node));
                self.nodes.len() - 1
            }
        };
        match self.front {
            Some(front) => self.node_mut(front).prev = Some(pos),
            None => self.back = Some(pos),
        }
        self.front = Some(pos);
        pos
    }

    fn unlink(&mut self, pos: usize) {
        let (prev, next) = {
            let node = self.node(pos);
            (node.prev, node.next)
        };
        match prev {
            Some(prev) => self.node_mut(prev).next = next,
            None => self.front = next,
        }
        match next {
            Some(next) => self.node_mut(next).prev = prev,
            None => self.back = prev,
        }
    }

    fn remove(&mut self, pos: usize) -> LRUNode<K, V> {
        self.unlink(pos);
        let node = self.nodes[pos]
            .take()
            .expect("lru_cache: invalidated iterator");
        self.free.push(pos);
        node
    }

    fn move_to_front(&mut self, pos: usize) {
        if self.front == Some(pos) {
            return;
        }
        self.unlink(pos);
        let front = self.front;
        {
            let node = self.node_mut(pos);
            node.prev = None;
            node.next = front;
        }
        match front {
            Some(front) => self.node_mut(front).prev = Some(pos),
            None => self.back = Some(pos),
        }
        self.front = Some(pos);
    }
}
