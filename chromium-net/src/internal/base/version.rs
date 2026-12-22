// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/version.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

// Parses the |numbers| vector representing the different numbers
// inside the version string and constructs a vector of valid integers. It stops
// when it reaches an invalid item (including the wildcard character). |parsed|
// is the resulting integer vector. Function returns true if all numbers were
// parsed successfully, false otherwise.
pub(super) fn parse_version_numbers(version_str: &[u8], parsed: &mut Vec<u32>) -> bool {
    let numbers = split_string_piece(
        version_str,
        b".",
        WhitespaceHandling::KeepWhitespace,
        SplitResult::SplitWantAll,
    );
    if numbers.is_empty() {
        return false;
    }

    for (i, &number) in numbers.iter().enumerate() {
        if number.starts_with(b"+") {
            return false;
        }

        let (num, ok) = string_to_uint(number);
        if !ok {
            return false;
        }

        // Only the first component rejects leading zeros.
        if i == 0 && number_to_string(num).as_bytes() != number {
            return false;
        }
        parsed.push(num);
    }
    true
}

// Compares version components in |components1| with components in
// |components2|. Returns -1, 0 or 1 if |components1| is less than, equal to,
// or greater than |components2|, respectively.
pub(super) fn compare_version_components(components1: &[u32], components2: &[u32]) -> i32 {
    let count = components1.len().min(components2.len());
    for i in 0..count {
        if components1[i] > components2[i] {
            return 1;
        }
        if components1[i] < components2[i] {
            return -1;
        }
    }
    if components1.len() > components2.len() {
        for &component in &components1[count..] {
            if component > 0 {
                return 1;
            }
        }
    } else if components1.len() < components2.len() {
        for &component in &components2[count..] {
            if component > 0 {
                return -1;
            }
        }
    }
    0
}

/// Version is the list of the components of a dotted version number. An
/// invalid version has no components.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Version(Vec<u32>);

impl Version {
    pub fn new(version_str: &[u8]) -> Version {
        let mut parsed = Vec::new();
        if !parse_version_numbers(version_str, &mut parsed) {
            return Version(Vec::new());
        }
        Version(parsed)
    }

    pub fn is_valid(&self) -> bool {
        !self.0.is_empty()
    }

    /// Returns -1, 0, 1 for <, ==, >.
    pub fn compare_to(&self, other: &Version) -> i32 {
        compare_version_components(&self.0, &other.0)
    }

    /// The Go version is itself the slice of components.
    pub fn components(&self) -> &[u32] {
        &self.0
    }
}
