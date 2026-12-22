// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_interval.h and quic_interval_set.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// Offsets, stream IDs and packet numbers all use half-open intervals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Interval {
    pub(super) lo: u64,
    pub(super) hi: u64,
}

impl Interval {
    pub(super) const fn new(lo: u64, hi: u64) -> Interval {
        Interval { lo, hi }
    }

    pub(super) fn empty(&self) -> bool {
        self.lo >= self.hi
    }

    pub(super) fn length(&self) -> u64 {
        if self.empty() {
            return 0;
        }
        self.hi - self.lo
    }

    pub(super) fn contains(&self, value: u64) -> bool {
        self.lo <= value && self.hi > value
    }

    pub(super) fn contains_interval(&self, other: Interval) -> bool {
        !self.empty() && !other.empty() && self.lo <= other.lo && self.hi >= other.hi
    }

    pub(super) fn intersects(&self, other: Interval) -> bool {
        !self.empty() && !other.empty() && self.lo < other.hi && self.hi > other.lo
    }

    pub(super) fn intersects_with_output(&self, other: Interval, out: Option<&mut Interval>) -> bool {
        if !self.intersects(other) {
            return false;
        }
        if let Some(out) = out {
            *out = Interval::new(max_bytes(self.lo, other.lo), min_bytes(self.hi, other.hi));
        }
        true
    }

    pub(super) fn separated(&self, other: Interval) -> bool {
        if self.empty() || other.empty() {
            return true;
        }
        other.hi < self.lo || self.hi < other.lo
    }

    pub(super) fn spanning_union(&mut self, other: Interval) -> bool {
        if other.empty() {
            return false;
        }
        if self.empty() {
            *self = other;
            return true;
        }
        let mut modified = false;
        if other.lo < self.lo {
            self.lo = other.lo;
            modified = true;
        }
        if other.hi > self.hi {
            self.hi = other.hi;
            modified = true;
        }
        modified
    }
}

/// QuicIntervalSet stores non-empty disjoint intervals ordered by minimum.
/// Adjacent intervals are coalesced.
///
/// Go re-slices past popped front elements; a VecDeque keeps pop_front O(1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct IntervalSet(std::collections::VecDeque<Interval>);

impl std::ops::Index<usize> for IntervalSet {
    type Output = Interval;
    fn index(&self, i: usize) -> &Interval {
        &self.0[i]
    }
}

impl From<Interval> for IntervalSet {
    /// intervalSet{{lo, hi}} in Go. The interval is not checked for emptiness.
    fn from(i: Interval) -> IntervalSet {
        IntervalSet([i].into())
    }
}

impl IntervalSet {
    pub(super) const fn new() -> IntervalSet {
        IntervalSet(std::collections::VecDeque::new())
    }
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(super) fn last(&self) -> Option<&Interval> {
        self.0.back()
    }
    pub(super) fn iter(&self) -> impl DoubleEndedIterator<Item = &Interval> + ExactSizeIterator {
        self.0.iter()
    }

    pub(super) fn spanning_interval(&self) -> Interval {
        match (self.0.front(), self.0.back()) {
            (Some(first), Some(last)) => Interval::new(first.lo, last.hi),
            _ => Interval::default(),
        }
    }

    pub(super) fn add(&mut self, lo: u64, hi: u64) {
        let item = Interval::new(lo, hi);
        if item.empty() {
            return;
        }
        let a = &mut self.0;
        let mut it = a.partition_point(|i| i.lo < item.lo);
        let mut union = item;
        if it > 0 {
            it -= 1;
            if a[it].separated(union) {
                it += 1;
            }
        }
        let start = it;
        while it < a.len() && !a[it].separated(union) {
            union.spanning_union(a[it]);
            it += 1;
        }
        // Replace the entire range with its union in one move.
        if it == start {
            a.insert(start, union);
            return;
        } else if it > start + 1 {
            a.drain(start + 1..it);
        }
        a[start] = union;
    }

    pub(super) fn add_optimized_for_append(&mut self, lo: u64, hi: u64) {
        let Some(last) = self.0.back_mut() else {
            self.add(lo, hi);
            return;
        };
        if lo < last.lo || lo > last.hi {
            self.add(lo, hi);
            return;
        }
        if hi <= last.hi {
            return;
        }
        last.hi = hi;
    }

    pub(super) fn pop_front(&mut self) {
        self.0.pop_front();
    }

    pub(super) fn trim_less_than(&mut self, value: u64) -> bool {
        let mut trimmed = 0;
        while let Some(first) = self.0.front_mut() {
            if first.lo >= value {
                break;
            }
            trimmed += 1;
            if first.hi <= value {
                self.pop_front();
                continue;
            }
            first.lo = value;
            break;
        }
        trimmed != 0
    }

    pub(super) fn upper_bound(&self, value: u64) -> usize {
        self.0.partition_point(|i| i.lo <= value)
    }

    pub(super) fn contains(&self, value: u64) -> bool {
        let it = self.upper_bound(value);
        if it == 0 {
            return false;
        }
        self.0[it - 1].contains(value)
    }

    pub(super) fn contains_range(&self, lo: u64, hi: u64) -> bool {
        let it = self.upper_bound(lo);
        if it == 0 {
            return false;
        }
        self.0[it - 1].contains_interval(Interval::new(lo, hi))
    }

    pub(super) fn is_disjoint(&self, probe: Interval) -> bool {
        if probe.empty() {
            return true;
        }
        let it = self.upper_bound(probe.lo);
        if it != self.len() && probe.hi > self.0[it].lo {
            return false;
        }
        if it == 0 {
            return true;
        }
        self.0[it - 1].hi <= probe.lo
    }

    pub(super) fn find_intersection_candidate(&self, other: &IntervalSet) -> usize {
        self.upper_bound(other[0].lo).saturating_sub(1)
    }

    /// FindNextIntersectingPairImpl with its non-mutating on_hole callback.
    /// Intersection builds the surviving intervals in a separate set.
    fn find_next_intersecting_pair_impl(&self, other: &IntervalSet, mine: &mut usize, theirs: &mut usize) -> bool {
        if *mine == self.len() || *theirs == other.len() {
            return false;
        }
        while !self[*mine].intersects(other[*theirs]) {
            while *mine != self.len() && self[*mine].hi <= other[*theirs].lo {
                *mine += 1;
            }
            if *mine == self.len() {
                return false;
            }
            while *theirs != other.len() && other[*theirs].hi <= self[*mine].lo {
                *theirs += 1;
            }
            if *theirs == other.len() {
                return false;
            }
        }
        true
    }

    pub(super) fn intersection(&mut self, other: &IntervalSet) {
        if !self.spanning_interval().intersects(other.spanning_interval()) {
            *self = IntervalSet::new();
            return;
        }
        // Keep unvisited input separate from the result. Skipped holes are
        // discarded without invalidating the two source indices.
        let skipped = self.find_intersection_candidate(other);
        self.0.drain(..skipped);
        let items = &*self;
        let (mut mine, mut theirs) = (0, other.find_intersection_candidate(items));
        let mut result = IntervalSet::new();
        while items.find_next_intersecting_pair_impl(other, &mut mine, &mut theirs) {
            let i = items[mine];
            let mut part = Interval::default();
            while theirs != other.len() && i.intersects_with_output(other[theirs], Some(&mut part)) {
                result.0.push_back(part);
                theirs += 1;
            }
            theirs -= 1;
            mine += 1;
        }
        *self = result;
    }

    pub(super) fn difference(&mut self, lo: u64, hi: u64) {
        let probe = Interval::new(lo, hi);
        if !self.spanning_interval().intersects(probe) {
            return;
        }
        self.difference_set(&IntervalSet::from(probe));
    }

    pub(super) fn difference_set(&mut self, other: &IntervalSet) {
        if self.is_empty() {
            return;
        }
        let mut result = IntervalSet::new();
        let mut mine = 0;
        let mut my_interval = self[mine];
        let mut theirs = 0;
        while mine < self.len() {
            if theirs == other.len() || my_interval.hi <= other[theirs].lo {
                result.0.push_back(my_interval);
                my_interval = Interval::default();
            } else if other[theirs].hi <= my_interval.lo {
                theirs += 1;
            } else if my_interval.lo < other[theirs].lo {
                result.0.push_back(Interval::new(my_interval.lo, other[theirs].lo));
                my_interval.lo = other[theirs].hi;
            } else {
                my_interval.lo = other[theirs].hi;
            }
            if my_interval.empty() {
                mine += 1;
                if mine < self.len() {
                    my_interval = self[mine];
                }
            }
        }
        *self = result;
    }

    pub(super) fn complement(&mut self, lo: u64, hi: u64) {
        let mut span = IntervalSet::new();
        span.add(lo, hi);
        span.difference_set(self);
        *self = span;
    }

    /// clear() of the sequencer buffer releases a grown allocation.
    pub(super) fn clear(&mut self) {
        if self.0.capacity() > 4 {
            *self = IntervalSet::new();
        } else {
            self.0.clear();
        }
    }
}

impl std::fmt::Display for IntervalSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("{")?;
        for i in &self.0 {
            write!(f, " [{}, {})", i.lo, i.hi)?;
        }
        f.write_str(" }")
    }
}
