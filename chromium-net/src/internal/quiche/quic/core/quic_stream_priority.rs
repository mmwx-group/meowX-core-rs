// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_stream_priority.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::quiche::common::{self, Item};

pub const MINIMUM_URGENCY: i32 = 0;
pub const MAXIMUM_URGENCY: i32 = 7;
pub const DEFAULT_URGENCY: i32 = 3;
pub const DEFAULT_INCREMENTAL: bool = false;
pub(super) const URGENCY_KEY: &[u8] = b"u";
pub(super) const INCREMENTAL_KEY: &[u8] = b"i";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HttpStreamPriority {
    pub urgency: i32,
    pub incremental: bool,
}

pub fn serialize_priority_field_value(priority: HttpStreamPriority) -> Vec<u8> {
    let mut dictionary = common::Dictionary::default();
    if priority.urgency != DEFAULT_URGENCY && priority.urgency >= MINIMUM_URGENCY && priority.urgency <= MAXIMUM_URGENCY {
        *dictionary.index(URGENCY_KEY) = common::new_item_member(priority.urgency as i64, Vec::new());
    }
    if priority.incremental != DEFAULT_INCREMENTAL {
        *dictionary.index(INCREMENTAL_KEY) = common::new_item_member(priority.incremental, Vec::new());
    }
    common::serialize_dictionary(&dictionary).unwrap_or_default()
}

pub fn parse_priority_field_value(priority_field_value: &[u8]) -> Option<HttpStreamPriority> {
    let parsed_dictionary = common::parse_dictionary(priority_field_value)?;
    let mut urgency = DEFAULT_URGENCY;
    let mut incremental = DEFAULT_INCREMENTAL;
    for entry in &parsed_dictionary.0 {
        let Some((item, _)) = entry.value.get_with_params_if_item() else {
            continue;
        };
        if entry.key == URGENCY_KEY {
            if let Item::Integer(parsed_urgency) = *item {
                if parsed_urgency >= MINIMUM_URGENCY as i64 && parsed_urgency <= MAXIMUM_URGENCY as i64 {
                    urgency = parsed_urgency as i32;
                }
            }
        } else if entry.key == INCREMENTAL_KEY {
            if let Item::Boolean(parsed_incremental) = *item {
                incremental = parsed_incremental;
            }
        }
    }
    Some(HttpStreamPriority { urgency, incremental })
}
