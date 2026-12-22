// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/ip_address.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::url;

pub(super) const IPV4_MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

// Go also returns the scratch address on failure; no caller reads it.
pub(super) fn parse_ip_literal_to_bytes(ip_literal: &[u8]) -> Option<Vec<u8>> {
    if ip_literal.contains(&b':') {
        let mut host_with_brackets = Vec::with_capacity(ip_literal.len() + 2);
        host_with_brackets.push(b'[');
        host_with_brackets.extend_from_slice(ip_literal);
        host_with_brackets.push(b']');
        let mut address = vec![0u8; 16];
        if !url::ipv6_address_to_number(&host_with_brackets, &mut address) {
            return None;
        }
        return Some(address);
    }
    let mut address = vec![0u8; 4];
    let mut num_components = 0;
    let family = url::ipv4_address_to_number(ip_literal, &mut address, &mut num_components);
    if family != url::HostFamily::IPv4 {
        return None;
    }
    Some(address)
}

/// AssignFromIPLiteral accepts bare IPv6 literals, as supplied to net::IPAddress.
pub fn assign_from_ip_literal(literal: &[u8]) -> Option<Vec<u8>> {
    parse_ip_literal_to_bytes(literal)
}

pub(super) fn ip_address_prefix_check(
    ip_address: &[u8],
    ip_prefix: &[u8],
    prefix_length_in_bits: usize,
) -> bool {
    let num_entire_bytes_in_prefix = prefix_length_in_bits / 8;
    if ip_address[..num_entire_bytes_in_prefix] != ip_prefix[..num_entire_bytes_in_prefix] {
        return false;
    }
    let remaining_bits = prefix_length_in_bits % 8;
    if remaining_bits != 0 {
        let mask: u8 = 0xff << (8 - remaining_bits);
        let i = num_entire_bytes_in_prefix;
        if ip_address[i] & mask != ip_prefix[i] & mask {
            return false;
        }
    }
    true
}

pub(super) fn is_publicly_routable_ipv4(ip_address: &[u8]) -> bool {
    struct Range {
        address: [u8; 4],
        prefix_length_in_bits: usize,
    }
    const fn r(address: [u8; 4], prefix_length_in_bits: usize) -> Range {
        Range {
            address,
            prefix_length_in_bits,
        }
    }
    const RESERVED_IPV4_RANGES: [Range; 14] = [
        r([0, 0, 0, 0], 8),
        r([10, 0, 0, 0], 8),
        r([100, 64, 0, 0], 10),
        r([127, 0, 0, 0], 8),
        r([169, 254, 0, 0], 16),
        r([172, 16, 0, 0], 12),
        r([192, 0, 0, 0], 24),
        r([192, 0, 2, 0], 24),
        r([192, 88, 99, 0], 24),
        r([192, 168, 0, 0], 16),
        r([198, 18, 0, 0], 15),
        r([198, 51, 100, 0], 24),
        r([203, 0, 113, 0], 24),
        r([224, 0, 0, 0], 3),
    ];
    for range in &RESERVED_IPV4_RANGES {
        if ip_address_prefix_check(ip_address, &range.address, range.prefix_length_in_bits) {
            return false;
        }
    }
    true
}

pub(super) fn is_publicly_routable_ipv6(ip_address: &[u8]) -> bool {
    struct Range {
        address_prefix: [u8; 2],
        prefix_length_in_bits: usize,
    }
    const PUBLIC_IPV6_RANGES: [Range; 2] = [
        Range {
            address_prefix: [0x20, 0],
            prefix_length_in_bits: 3,
        },
        Range {
            address_prefix: [0xff, 0],
            prefix_length_in_bits: 8,
        },
    ];
    for range in &PUBLIC_IPV6_RANGES {
        if ip_address_prefix_check(
            ip_address,
            &range.address_prefix,
            range.prefix_length_in_bits,
        ) {
            return true;
        }
    }
    if is_ipv4_mapped_ipv6(ip_address) {
        let ipv4 = convert_ipv4_mapped_ipv6_to_ipv4(ip_address);
        return is_publicly_routable_ipv4(ipv4);
    }
    false
}

pub(super) fn is_publicly_routable(ip_address: &[u8]) -> bool {
    if ip_address.len() == 4 {
        return is_publicly_routable_ipv4(ip_address);
    } else if ip_address.len() == 16 {
        return is_publicly_routable_ipv6(ip_address);
    }
    true
}

pub(super) fn is_ipv4_mapped_ipv6(address: &[u8]) -> bool {
    address.len() == 16 && address.starts_with(&IPV4_MAPPED_PREFIX)
}

pub(super) fn convert_ipv4_mapped_ipv6_to_ipv4(address: &[u8]) -> &[u8] {
    if !is_ipv4_mapped_ipv6(address) {
        panic!("expected IPv4-mapped IPv6 address");
    }
    &address[IPV4_MAPPED_PREFIX.len()..]
}
