// Copyright 2023 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/ip_util.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use crate::internal::boringssl::pki::der::Input;

pub const IPV4_ADDRESS_SIZE: usize = 4;
pub const IPV6_ADDRESS_SIZE: usize = 16;

pub fn is_valid_netmask(mask: &Input) -> bool {
    if mask.len() != IPV4_ADDRESS_SIZE && mask.len() != IPV6_ADDRESS_SIZE {
        return false;
    }
    for (i, &b) in mask.iter().enumerate() {
        if b != 255 {
            let inv = !b;
            if inv & inv.wrapping_add(1) != 0 {
                return false;
            }
            for &rest in &mask[i + 1..] {
                if rest != 0 {
                    return false;
                }
            }
            return true;
        }
    }
    true
}

pub fn ip_address_matches_with_netmask(a: &Input, b: &Input, mask: &Input) -> bool {
    if a.len() != b.len() || a.len() != mask.len() {
        return false;
    }
    for i in 0..a.len() {
        if a[i] & mask[i] != b[i] & mask[i] {
            return false;
        }
    }
    true
}
