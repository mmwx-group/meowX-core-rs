// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/registry_controlled_domains/registry_controlled_domain.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::url;

// The reversed DAFSA of the public suffix list, copied from the Go tree
// (upstream generates it from effective_tld_names.gperf at build time).
static GRAPH: &[u8] = include_bytes!("effective_tld_names.dafsa");

struct MappedHostComponent {
    original_begin: usize,
    original_end: usize,
    canonical_begin: usize,
    canonical_end: usize,
    is_canonical: bool,
}

// `registry` is a suffix of the host that was looked up.
#[derive(Clone, Copy, Default)]
struct RegistryResult<'a> {
    registry: &'a [u8],
    is_registry_identifier: bool,
}

fn last_index_byte(s: &[u8], c: u8) -> Option<usize> {
    s.iter().rposition(|&b| b == c)
}

fn index_byte(s: &[u8], c: u8) -> Option<usize> {
    s.iter().position(|&b| b == c)
}

fn get_registry_in_trimmed_host(
    host: &[u8],
    include_unknown: bool,
    include_private: bool,
) -> RegistryResult<'_> {
    let Some(m) = lookup_suffix_in_reversed_set(GRAPH, include_private, host) else {
        if include_unknown {
            if let Some(dot) = last_index_byte(host, b'.') {
                return RegistryResult {
                    registry: &host[dot + 1..],
                    is_registry_identifier: false,
                };
            }
        }
        return RegistryResult::default();
    };
    let length = m.suffix.len();
    if m.tags & RULE_WILDCARD != 0 {
        if length == host.len() {
            return RegistryResult {
                registry: &[],
                is_registry_identifier: true,
            };
        }
        let Some(preceding_dot) = last_index_byte(&host[..host.len() - length - 1], b'.') else {
            return RegistryResult {
                registry: &[],
                is_registry_identifier: true,
            };
        };
        return RegistryResult {
            registry: &host[preceding_dot + 1..],
            is_registry_identifier: false,
        };
    }
    if m.tags & RULE_EXCEPTION != 0 {
        // Go slices from IndexByte()+1, so a suffix without a dot is returned whole.
        let first = match index_byte(m.suffix, b'.') {
            Some(dot) => dot + 1,
            None => 0,
        };
        return RegistryResult {
            registry: &m.suffix[first..],
            is_registry_identifier: false,
        };
    }
    if length == host.len() {
        return RegistryResult {
            registry: &[],
            is_registry_identifier: true,
        };
    }
    RegistryResult {
        registry: m.suffix,
        is_registry_identifier: false,
    }
}

// Go returns (registryResult, bool); None is the missing (empty) host.
fn get_registry_impl(
    host: &[u8],
    include_unknown: bool,
    include_private: bool,
) -> Option<RegistryResult<'_>> {
    if host.is_empty() {
        return None;
    }
    let leading_dots = host.iter().take_while(|&&c| c == b'.').count();
    let mut trimmed_host = &host[leading_dots..];
    if trimmed_host.is_empty() {
        return Some(RegistryResult::default());
    }
    if let Some(stripped) = trimmed_host.strip_suffix(b".") {
        trimmed_host = stripped;
    }
    let mut output = get_registry_in_trimmed_host(trimmed_host, include_unknown, include_private);
    if output.registry.is_empty() {
        return Some(output);
    }
    if host.ends_with(b".") {
        output.registry = &host[host.len() - output.registry.len() - 1..];
    }
    Some(output)
}

// do_permissive_get_host_registry keeps the offsets of the original UTF-8 labels
// so that a match in the canonical host can be returned in the input spelling.
// Go returns (string, bool): None is the missing host, Some(b"") is no registry.
pub(super) fn do_permissive_get_host_registry(
    host: &[u8],
    include_unknown: bool,
    include_private: bool,
) -> Option<&[u8]> {
    let mut canon_output = url::CanonOutput::with_capacity(host.len());
    let mut components: Vec<MappedHostComponent> = Vec::new();
    let mut current = 0;
    while current < host.len() {
        let begin = current;
        current = match index_byte(&host[begin..], b'.') {
            None => host.len(),
            Some(dot) => begin + dot,
        };

        let mut mapping = MappedHostComponent {
            original_begin: begin,
            original_end: current,
            canonical_begin: canon_output.len(),
            canonical_end: 0,
            is_canonical: true,
        };
        let host_view = &host[begin..current];
        if !url::canonicalize_host_substring(host_view, &mut canon_output) {
            // AppendInvalidString appends the original bytes after any output
            // the failed canonicalization may already have written.
            canon_output.extend_from_slice(host_view);
            mapping.is_canonical = false;
        }
        mapping.canonical_end = canon_output.len();
        components.push(mapping);
        if current < host.len() {
            canon_output.push(b'.');
        }
        current += 1;
    }
    let canonical_host: &[u8] = &canon_output;
    let result = get_registry_impl(canonical_host, include_unknown, include_private)?;
    let canonical_rcd = result.registry;
    if canonical_rcd.is_empty() {
        return Some(&[]);
    }

    let canonical_rcd_begin = canonical_host.len() - canonical_rcd.len();
    for mapping in &components {
        if canonical_rcd_begin == mapping.canonical_begin {
            return Some(&host[mapping.original_begin..]);
        }
        if canonical_rcd_begin >= mapping.canonical_end {
            continue;
        }
        if !mapping.is_canonical {
            continue;
        }

        // An escaped dot can put the match inside an original label.
        let mut current_try = mapping.original_end;
        while current_try > mapping.original_begin {
            current_try -= 1;
            let mut try_output = url::CanonOutput::new();
            if !url::canonicalize_host_substring(
                &host[current_try..mapping.original_end],
                &mut try_output,
            ) {
                continue;
            }
            if try_output.as_slice() == canonical_rcd {
                return Some(&host[current_try..]);
            }
        }
    }
    Some(&[])
}

pub fn host_has_registry_controlled_domain(
    host: &[u8],
    include_unknown: bool,
    include_private: bool,
) -> bool {
    let (canon_host, host_info) = canonicalize_host(host);

    let rcd: Option<&[u8]> = match host_info.family {
        url::HostFamily::IPv4 | url::HostFamily::IPv6 => return false,
        url::HostFamily::Broken => {
            do_permissive_get_host_registry(host, include_unknown, include_private)
        }
        url::HostFamily::Neutral => {
            get_registry_impl(canon_host.as_bytes(), include_unknown, include_private)
                .map(|result| result.registry)
        }
    };
    matches!(rcd, Some(rcd) if !rcd.is_empty())
}

pub(super) fn host_is_registry_identifier(canon_host: &str, include_private: bool) -> bool {
    match get_registry_impl(canon_host.as_bytes(), false, include_private) {
        Some(result) => result.is_registry_identifier,
        None => false,
    }
}

/// GetCanonicalHostRegistry distinguishes an absent host (`None`) from a host
/// with no matching registry (`Some("")`).
pub fn get_canonical_host_registry(
    canon_host: &str,
    include_unknown: bool,
    include_private: bool,
) -> Option<&str> {
    let result = get_registry_impl(canon_host.as_bytes(), include_unknown, include_private)?;
    // The registry is a suffix of the host that starts at the host's first
    // byte or after a dot, so this offset is a character boundary.
    Some(&canon_host[canon_host.len() - result.registry.len()..])
}
