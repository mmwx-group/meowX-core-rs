// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_version.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// The major version in the upper half, the minor version in the lower half.
/// The default value is version 0.0, the result of a failed parse.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u32);

impl Version {
    pub const HTTP09: Version = Version(9);
    pub const HTTP10: Version = Version(1 << 16);
    pub const HTTP11: Version = Version(1 << 16 | 1);
    pub const HTTP20: Version = Version(2 << 16);

    pub(super) const fn new(major: u16, minor: u16) -> Version {
        Version((major as u32) << 16 | minor as u32)
    }
}
