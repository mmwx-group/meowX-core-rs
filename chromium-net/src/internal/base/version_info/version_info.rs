// Copyright 2015 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/version_info/version_info.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;
use std::sync::LazyLock;

/// Returns the product name, e.g. "Chromium" or "Google Chrome".
pub fn get_product_name() -> &'static str {
    PRODUCT_NAME
}

/// Returns the version number, e.g. "6.0.490.1".
pub fn get_version_number() -> &'static str {
    PRODUCT_VERSION
}

/// Returns the major component (aka the milestone) of the version as an int,
/// e.g. 6 when the version is "6.0.490.1".
pub fn get_major_version_number_as_int() -> i32 {
    if !get_version().is_valid() {
        panic!("invalid product version");
    }
    get_version().components()[0] as i32
}

/// Like get_major_version_number_as_int(), but returns a string.
pub fn get_major_version_number() -> String {
    base::number_to_string(get_major_version_number_as_int())
}

static VERSION: LazyLock<base::Version> =
    LazyLock::new(|| base::Version::new(get_version_number().as_bytes()));

/// Returns the result of get_version_number() as a base::Version.
pub fn get_version() -> &'static base::Version {
    &VERSION
}

/// The reference uses BUILDFLAG(IS_LINUX) on every host.
pub fn get_os_type() -> &'static str {
    "Linux"
}
