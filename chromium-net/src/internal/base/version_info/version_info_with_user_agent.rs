// Copyright 2024 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of components/version_info/version_info_with_user_agent.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;

pub fn get_product_name_and_version_for_reduced_user_agent() -> String {
    let product = base::str_cat(&[
        b"Chrome/",
        get_major_version_number().as_bytes(),
        b".0.0.0",
    ]);
    String::from_utf8(product).expect("product and version are ASCII")
}
