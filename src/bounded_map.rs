//! Fixed-capacity lookup with FIFO eviction. An insertion at capacity costs one removal.
use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
};
pub(crate) struct BoundedMap<K, V, const CAP: usize> {
    values: HashMap<K, V>,
    order: VecDeque<K>,
}
impl<K, V, const CAP: usize> Default for BoundedMap<K, V, CAP> {
    fn default() -> Self {
        Self {
            values: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}
impl<K: Eq + Hash + Clone, V, const CAP: usize> BoundedMap<K, V, CAP> {
    pub fn insert(&mut self, key: K, value: V) {
        if let Some(previous) = self.values.get_mut(&key) {
            *previous = value;
            return;
        }
        if self.order.len() == CAP {
            if let Some(old) = self.order.pop_front() {
                self.values.remove(&old);
            }
        }
        self.order.push_back(key.clone());
        self.values.insert(key, value);
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        self.values.get(key)
    }
    pub fn clear(&mut self) {
        self.values.clear();
        self.order.clear();
    }
}
