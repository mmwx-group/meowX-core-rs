// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/ech_mode.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// EchMode is the per-host policy. NaiveProxy defaults to opportunistic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum EchMode {
    #[default]
    EchDisabled = 0,
    EchOpportunistic = 1,
    EchStrict = 2,
}
