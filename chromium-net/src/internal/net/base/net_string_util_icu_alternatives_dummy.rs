// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/net_string_util_icu_alternatives_dummy.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Naive builds with use_platform_icu_alternatives. The desktop/Android
// alternative has no Latin-1 converter and never touches the output.
pub const CHARSET_LATIN1: &str = "";

pub fn convert_to_utf8_and_normalize(_text: &[u8], _charset: &str, _output: &mut String) -> bool {
    false
}
