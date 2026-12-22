// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_icu_alternatives_dummy.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// NaiveProxy builds the no-ICU alternative.
pub(super) fn idn_to_ascii(_src: &[u16], _output: &mut Vec<u16>) -> bool {
    false
}
