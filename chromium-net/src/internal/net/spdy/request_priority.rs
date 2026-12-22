// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/request_priority.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// net::RequestPriority. The default is Go's zero value, `Throttled`; use
/// `DEFAULT_PRIORITY` for a request without an explicit priority.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(i32)]
pub enum Priority {
    #[default]
    Throttled = 0,
    Idle = 1,
    Lowest = 2,
    Low = 3,
    Medium = 4,
    Highest = 5,
}

pub const MINIMUM_PRIORITY: Priority = Priority::Throttled;
pub const DEFAULT_PRIORITY: Priority = Priority::Lowest;
pub const MAXIMUM_PRIORITY: Priority = Priority::Highest;
pub const DEFAULT_PRIORITY_INCREMENTAL: bool = true;

/// The length of an array indexed by `priority as usize`. Go spells it
/// `spdy.Highest + 1`; the name is RequestPrioritySize's.
pub const NUM_PRIORITIES: usize = MAXIMUM_PRIORITY as usize + 1;

impl Priority {
    /// Go: `Priority(value)`, for a value inside the enumeration.
    pub fn from_i32(value: i32) -> Option<Priority> {
        match value {
            0 => Some(Priority::Throttled),
            1 => Some(Priority::Idle),
            2 => Some(Priority::Lowest),
            3 => Some(Priority::Low),
            4 => Some(Priority::Medium),
            5 => Some(Priority::Highest),
            _ => None,
        }
    }

    /// Always true: unlike Go's integer type, the enum has no value outside
    /// the range.
    pub fn valid(self) -> bool {
        self >= MINIMUM_PRIORITY && self <= MAXIMUM_PRIORITY
    }
}
