// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/http2_priority_dependencies.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::collections::HashMap;

use crate::internal::quiche::http2::spdy3_priority_to_http2_weight;

pub(super) const V3_HIGHEST_PRIORITY: u8 = 0;
pub(super) const V3_LOWEST_PRIORITY: u8 = 7;

/// One std::list per priority plus a map from stream ID to list iterator.
/// A stream is in at most one list, so an "iterator" is the stream ID and
/// the links live in the map's entries.
#[derive(Default)]
pub struct PriorityDependencies {
    pub(super) id_priority_lists: [IdList; V3_LOWEST_PRIORITY as usize + 1],
    pub(super) entry_by_stream_id: HashMap<u32, IdListEntry>,
}

#[derive(Default)]
pub(super) struct IdList {
    pub(super) front: Option<u32>,
    pub(super) back: Option<u32>,
}

pub(super) struct IdListEntry {
    pub(super) priority: u8,
    pub(super) prev: Option<u32>,
    pub(super) next: Option<u32>,
}

/// The value of a list element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Dependency {
    pub(super) id: u32,
    pub(super) priority: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DependencyUpdate {
    pub id: u32,
    pub parent_stream_id: u32,
    pub weight: i32,
    pub exclusive: bool,
}

impl PriorityDependencies {
    pub fn new() -> PriorityDependencies {
        PriorityDependencies::default()
    }

    /// The outputs are left alone when the stream is already known.
    pub fn on_stream_creation(
        &mut self,
        id: u32,
        priority: u8,
        parent_stream_id: &mut u32,
        weight: &mut i32,
        exclusive: &mut bool,
    ) {
        if self.entry_by_stream_id.contains_key(&id) {
            return;
        }
        *parent_stream_id = 0;
        *exclusive = true;
        // The generated dependency graph is a single linked list, so the
        // weight should not matter. Some servers interpret it like an old
        // SPDY priority value.
        *weight = spdy3_priority_to_http2_weight(priority);
        // Dependent on the lowest-priority stream that has a priority >= |priority|.
        if let Some(parent) = self.priority_lower_bound(priority) {
            *parent_stream_id = parent.id;
        }
        self.push_back(Dependency { id, priority });
    }

    pub(super) fn priority_lower_bound(&self, priority: u8) -> Option<Dependency> {
        for i in (V3_HIGHEST_PRIORITY..=priority).rev() {
            if let Some(bound) = self.id_priority_lists[i as usize].back {
                return Some(self.value(bound));
            }
        }
        None
    }

    pub(super) fn parent_of_stream(&self, id: u32) -> Option<Dependency> {
        let entry = &self.entry_by_stream_id[&id];
        let priority = entry.priority;
        if let Some(prev) = entry.prev {
            return Some(self.value(prev));
        }
        // |id| is at the head of its priority list, so its parent is the last
        // entry of the next-highest priority band.
        if priority == V3_HIGHEST_PRIORITY {
            return None;
        }
        self.priority_lower_bound(priority - 1)
    }

    pub(super) fn child_of_stream(&self, id: u32) -> Option<Dependency> {
        let entry = &self.entry_by_stream_id[&id];
        let priority = entry.priority;
        if let Some(child) = entry.next {
            return Some(self.value(child));
        }
        // |id| is at the end of its priority list, so its child is the stream
        // at the front of the next-lowest priority band.
        for i in priority + 1..=V3_LOWEST_PRIORITY {
            if let Some(child) = self.id_priority_lists[i as usize].front {
                return Some(self.value(child));
            }
        }
        None
    }

    pub fn on_stream_update(&mut self, id: u32, new_priority: u8) -> Vec<DependencyUpdate> {
        let mut result = Vec::with_capacity(2);
        let Some(curr_entry) = self.entry_by_stream_id.get(&id) else {
            return result;
        };
        let old_priority = curr_entry.priority;
        if old_priority == new_priority {
            return result;
        }

        let old_parent = self.parent_of_stream(id);
        let mut new_parent = self.priority_lower_bound(new_priority);
        // If we move |id| from MEDIUM to LOW, where HIGH = {other_id}, MEDIUM = {id},
        // and LOW = {}, then PriorityLowerBound(new_priority) is |id|. In this corner
        // case, |id| does not change parents.
        if new_parent.is_some_and(|parent| parent.id == id) {
            new_parent = old_parent;
        }
        // If the parent has changed, we generate dependency updates.
        if old_parent.map(|parent| parent.id) != new_parent.map(|parent| parent.id) {
            // If |id| has a child, then that child moves to be dependent on
            // |old_parent|.
            if let Some(old_child) = self.child_of_stream(id) {
                let weight = spdy3_priority_to_http2_weight(old_child.priority);
                result.push(DependencyUpdate {
                    id: old_child.id,
                    parent_stream_id: old_parent.map_or(0, |parent| parent.id),
                    weight,
                    exclusive: true,
                });
            }
            let weight = spdy3_priority_to_http2_weight(new_priority);
            // |id| moves to be dependent on |new_parent|.
            result.push(DependencyUpdate {
                id,
                parent_stream_id: new_parent.map_or(0, |parent| parent.id),
                weight,
                exclusive: true,
            });
        }

        // Move to the new priority.
        self.remove(id);
        self.push_back(Dependency {
            id,
            priority: new_priority,
        });
        result
    }

    pub fn on_stream_destruction(&mut self, id: u32) {
        if !self.entry_by_stream_id.contains_key(&id) {
            return;
        }
        self.remove(id);
    }

    fn value(&self, id: u32) -> Dependency {
        Dependency {
            id,
            priority: self.entry_by_stream_id[&id].priority,
        }
    }

    /// id_priority_lists_[priority].emplace_back(id, priority) and the map
    /// entry that refers to it.
    fn push_back(&mut self, dependency: Dependency) {
        let Dependency { id, priority } = dependency;
        let list = &mut self.id_priority_lists[priority as usize];
        let prev = list.back.replace(id);
        match prev {
            Some(prev) => self.entry_by_stream_id.get_mut(&prev).unwrap().next = Some(id),
            None => list.front = Some(id),
        }
        self.entry_by_stream_id.insert(
            id,
            IdListEntry {
                priority,
                prev,
                next: None,
            },
        );
    }

    fn remove(&mut self, id: u32) {
        let entry = self.entry_by_stream_id.remove(&id).unwrap();
        let list = &mut self.id_priority_lists[entry.priority as usize];
        match entry.prev {
            Some(prev) => self.entry_by_stream_id.get_mut(&prev).unwrap().next = entry.next,
            None => list.front = entry.next,
        }
        match entry.next {
            Some(next) => self.entry_by_stream_id.get_mut(&next).unwrap().prev = entry.prev,
            None => list.back = entry.prev,
        }
    }
}
