// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_ip.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;

pub(super) fn base_for_type(kind: SharedCharTypes) -> i32 {
    match kind {
        CHAR_HEX => 16,
        CHAR_DEC => 10,
        CHAR_OCT => 8,
        _ => 0,
    }
}

pub(super) fn ipv4_component_to_number(component: &[u8], number: &mut u32) -> HostFamily {
    if component.is_empty() {
        return HostFamily::Neutral;
    }
    let base: SharedCharTypes;
    let mut base_prefix_len = 0;
    if component[0] == b'0' {
        if component.len() == 1 {
            base = CHAR_DEC;
        } else if component[1] == b'X' || component[1] == b'x' {
            base = CHAR_HEX;
            base_prefix_len = 2;
        } else {
            base = CHAR_OCT;
            base_prefix_len = 1;
        }
    } else {
        base = CHAR_DEC;
    }
    while base_prefix_len < component.len() && component[base_prefix_len] == b'0' {
        base_prefix_len += 1;
    }
    const MAX_COMPONENT_LEN: usize = 16;
    let mut buf = [0u8; MAX_COMPONENT_LEN];
    let mut dest_i = 0;
    let mut may_be_broken_octal = false;
    for i in base_prefix_len..component.len() {
        if component[i] >= 0x80 {
            return HostFamily::Neutral;
        }
        let input = component[i];
        if !is_char_of_type(input, base) {
            if is_char_of_type(input, CHAR_DEC) {
                may_be_broken_octal = true;
            } else {
                return HostFamily::Neutral;
            }
        }
        if dest_i < MAX_COMPONENT_LEN {
            buf[dest_i] = input;
            dest_i += 1;
        }
    }
    if may_be_broken_octal {
        return HostFamily::Broken;
    }
    let num = string_to_uint64_with_base(&buf[..dest_i], base_for_type(base));
    if num > 0xffffffff {
        return HostFamily::Broken;
    }
    *number = num as u32;
    HostFamily::IPv4
}

/// Converts an IPv4 address in any of its accepted forms to the four bytes
/// at the start of `address`. `num_ipv4_components` is the number of
/// components of the input and is set only for an IPv4 address.
pub fn ipv4_address_to_number(
    host_view: &[u8],
    address: &mut [u8],
    num_ipv4_components: &mut i32,
) -> HostFamily {
    let host_view = host_view.strip_suffix(b".").unwrap_or(host_view);
    if host_view.is_empty() {
        return HostFamily::Neutral;
    }
    let mut component_values = [0u32; 4];
    let mut existing_components = 0;
    let mut current_component_end = host_view.len();
    let mut current_position = current_component_end;
    loop {
        if current_position != 0 && host_view[current_position - 1] != b'.' {
            current_position -= 1;
            continue;
        }
        let f = ipv4_component_to_number(
            &host_view[current_position..current_component_end],
            &mut component_values[existing_components],
        );
        if f == HostFamily::Neutral && existing_components == 0 {
            return HostFamily::Neutral;
        }
        if f != HostFamily::IPv4 {
            return HostFamily::Broken;
        }
        existing_components += 1;
        if current_position == 0 {
            break;
        }
        if existing_components == 4 {
            return HostFamily::Broken;
        }
        current_component_end = current_position - 1;
        current_position -= 1;
    }
    let mut i = existing_components - 1;
    while i > 0 {
        if component_values[i] > 255 {
            return HostFamily::Broken;
        }
        address[existing_components - i - 1] = component_values[i] as u8;
        i -= 1;
    }
    let mut last_value = component_values[0];
    let mut i = 4;
    while i >= existing_components {
        address[i - 1] = last_value as u8;
        last_value >>= 8;
        i -= 1;
    }
    if last_value != 0 {
        return HostFamily::Broken;
    }
    *num_ipv4_components = existing_components as i32;
    HostFamily::IPv4
}

// The Go zero value is replaced by reset() before use.
#[derive(Clone, Copy, Default)]
pub(super) struct IPv6Parsed {
    pub(super) hex_components: [Component; 8],
    pub(super) num_hex_components: u8,
    pub(super) index_of_contraction: i32,
    pub(super) ipv4_component: Component,
}

impl IPv6Parsed {
    pub(super) fn reset(&mut self) {
        self.num_hex_components = 0;
        self.index_of_contraction = -1;
        self.ipv4_component.reset();
    }
}

pub(super) fn do_parse_ipv6(host: &[u8], parsed: &mut IPv6Parsed) -> bool {
    parsed.reset();
    if host.is_empty() {
        return false;
    }
    let mut cur_component_begin = 0;
    let mut i = 0;
    while i <= host.len() {
        let is_colon = i < host.len() && host[i] == b':';
        let is_contraction = is_colon && i + 1 < host.len() && host[i + 1] == b':';
        if is_colon || i == host.len() {
            let component_len = i - cur_component_begin;
            if component_len > 4 {
                return false;
            }
            if component_len == 0 {
                if !((is_contraction && i == 0)
                    || (i == host.len()
                        && parsed.index_of_contraction == parsed.num_hex_components as i32))
                {
                    return false;
                }
            }
            if component_len > 0 {
                if parsed.num_hex_components >= 8 {
                    return false;
                }
                parsed.hex_components[parsed.num_hex_components as usize] =
                    Component::new(cur_component_begin as i32, component_len as i32);
                parsed.num_hex_components += 1;
            }
        }
        if i == host.len() {
            break;
        }
        if is_contraction {
            if parsed.index_of_contraction != -1 {
                return false;
            }
            parsed.index_of_contraction = parsed.num_hex_components as i32;
            i += 1;
        }
        if is_colon {
            cur_component_begin = i + 1;
        } else {
            let ch = host[i];
            if ch >= 0x80 {
                return false;
            }
            if !is_hex_char(ch) {
                if is_ipv4_char(ch) {
                    parsed.ipv4_component =
                        make_range(cur_component_begin as i32, host.len() as i32);
                    break;
                }
                return false;
            }
        }
        i += 1;
    }
    true
}

// Returns the number of bytes of the contraction, or None if the address
// does not have 16 bytes.
pub(super) fn check_ipv6_components_size(parsed: &IPv6Parsed) -> Option<i32> {
    let mut num_bytes_without_contraction = parsed.num_hex_components as i32 * 2;
    if parsed.ipv4_component.is_valid() {
        num_bytes_without_contraction += 4;
    }
    let mut num_bytes_of_contraction = 0;
    if parsed.index_of_contraction != -1 {
        num_bytes_of_contraction = 16 - num_bytes_without_contraction;
        if num_bytes_of_contraction < 2 {
            num_bytes_of_contraction = 2;
        }
    }
    if num_bytes_without_contraction + num_bytes_of_contraction != 16 {
        return None;
    }
    Some(num_bytes_of_contraction)
}

pub(super) fn ipv6_hex_component_to_number(component: &[u8]) -> u16 {
    string_to_uint64_with_base(component, 16) as u16
}

/// Converts an IPv6 address in brackets to the 16 bytes at the start of
/// `address`. On failure `address` may be partly written.
pub fn ipv6_address_to_number(host_view: &[u8], address: &mut [u8]) -> bool {
    if host_view.len() < 2 || host_view[0] != b'[' || host_view[host_view.len() - 1] != b']' {
        return false;
    }
    let mut parsed = IPv6Parsed::default();
    let trimmed = &host_view[1..host_view.len() - 1];
    if !do_parse_ipv6(trimmed, &mut parsed) {
        return false;
    }
    let Some(num_bytes_of_contraction) = check_ipv6_components_size(&parsed) else {
        return false;
    };
    let mut cur_index_in_address = 0;
    for i in 0..=parsed.num_hex_components {
        if i as i32 == parsed.index_of_contraction {
            for _ in 0..num_bytes_of_contraction {
                address[cur_index_in_address] = 0;
                cur_index_in_address += 1;
            }
        }
        if i != parsed.num_hex_components {
            let number =
                ipv6_hex_component_to_number(parsed.hex_components[i as usize].as_view_on(trimmed));
            address[cur_index_in_address] = (number >> 8) as u8;
            address[cur_index_in_address + 1] = number as u8;
            cur_index_in_address += 2;
        }
    }
    if parsed.ipv4_component.is_valid() {
        let mut num_ipv4_components = 0;
        let trailing_dot = parsed.ipv4_component.is_nonempty()
            && trimmed[parsed.ipv4_component.end() as usize - 1] == b'.';
        if ipv4_address_to_number(
            parsed.ipv4_component.as_view_on(trimmed),
            &mut address[cur_index_in_address..],
            &mut num_ipv4_components,
        ) != HostFamily::IPv4
        {
            return false;
        }
        if num_ipv4_components != 4 || trailing_dot {
            return false;
        }
    }
    true
}

pub(super) fn do_canonicalize_ipv4_address(
    host_view: &[u8],
    output: &mut CanonOutput,
    host_info: &mut CanonHostInfo,
) -> bool {
    host_info.family = ipv4_address_to_number(
        host_view,
        &mut host_info.address,
        &mut host_info.num_ipv4_components,
    );
    match host_info.family {
        HostFamily::IPv4 => {
            host_info.out_host.begin = output.len() as i32;
            append_ipv4_address(&host_info.address, output);
            host_info.out_host.len = output.len() as i32 - host_info.out_host.begin;
            true
        }
        HostFamily::Broken => true,
        _ => false,
    }
}

pub(super) fn choose_ipv6_contraction_range(address: &[u8], contraction_range: &mut Component) {
    let mut max_range = Component::new(0, -1);
    let mut cur_range = Component::new(0, -1);
    let mut i = 0;
    while i < 16 {
        let is_zero = address[i] == 0 && address[i + 1] == 0;
        if is_zero {
            if !cur_range.is_valid() {
                cur_range = Component::new(i as i32, 0);
            }
            cur_range.len += 2;
        }
        if !is_zero || i == 14 {
            if cur_range.len > 2 && cur_range.len > max_range.len {
                max_range = cur_range;
            }
            cur_range.reset();
        }
        i += 2;
    }
    *contraction_range = max_range;
}

pub(super) fn do_canonicalize_ipv6_address(
    host_view: &[u8],
    output: &mut CanonOutput,
    host_info: &mut CanonHostInfo,
) -> bool {
    if !ipv6_address_to_number(host_view, &mut host_info.address) {
        for &ch in host_view {
            match ch {
                b'[' | b']' | b':' => {
                    host_info.family = HostFamily::Broken;
                    return true;
                }
                _ => {}
            }
        }
        host_info.family = HostFamily::Neutral;
        return false;
    }
    host_info.out_host.begin = output.len() as i32;
    output.push_back(b'[');
    append_ipv6_address(&host_info.address, output);
    output.push_back(b']');
    host_info.out_host.len = output.len() as i32 - host_info.out_host.begin;
    host_info.family = HostFamily::IPv6;
    true
}

pub(super) fn append_ipv4_address(address: &[u8], output: &mut CanonOutput) {
    for i in 0..4 {
        output.append(base::number_to_string(address[i]).as_bytes());
        if i != 3 {
            output.push_back(b'.');
        }
    }
}

pub(super) fn append_ipv6_address(address: &[u8], output: &mut CanonOutput) {
    let mut contraction_range = Component::default();
    choose_ipv6_contraction_range(address, &mut contraction_range);
    let mut i: i32 = 0;
    while i <= 14 {
        if i == contraction_range.begin && contraction_range.len > 0 {
            if i == 0 {
                output.push_back(b':');
            }
            output.push_back(b':');
            i = contraction_range.end();
        } else {
            let x = (address[i as usize] as u32) << 8 | address[i as usize + 1] as u32;
            i += 2;
            // Lowercase hex digits without leading zeros.
            output.append(format!("{:x}", x).as_bytes());
            if i < 16 {
                output.push_back(b':');
            }
        }
    }
}

pub(super) fn canonicalize_ip_address(
    host_view: &[u8],
    output: &mut CanonOutput,
    host_info: &mut CanonHostInfo,
) {
    if do_canonicalize_ipv4_address(host_view, output, host_info) {
        return;
    }
    if do_canonicalize_ipv6_address(host_view, output, host_info) {
        return;
    }
}
