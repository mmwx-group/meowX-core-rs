// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_util.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;
use std::borrow::Cow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SchemeType {
    SchemeWithHostPortAndUserInformation,
    SchemeWithHostAndPort,
    SchemeWithHost,
    SchemeWithoutAuthority,
}

pub(super) struct SchemeWithType {
    pub(super) scheme: &'static [u8],
    pub(super) kind: SchemeType,
}

// SchemeRegistry::standard_schemes followed by the three registrations in
// net/tools/naive/naive_proxy_bin.cc. They are fixed before the first URL.
pub(super) static STANDARD_SCHEMES: [SchemeWithType; 10] = [
    SchemeWithType {
        scheme: b"https",
        kind: SchemeType::SchemeWithHostPortAndUserInformation,
    },
    SchemeWithType {
        scheme: b"http",
        kind: SchemeType::SchemeWithHostPortAndUserInformation,
    },
    SchemeWithType {
        scheme: b"file",
        kind: SchemeType::SchemeWithHost,
    },
    SchemeWithType {
        scheme: b"ftp",
        kind: SchemeType::SchemeWithHostPortAndUserInformation,
    },
    SchemeWithType {
        scheme: b"wss",
        kind: SchemeType::SchemeWithHostPortAndUserInformation,
    },
    SchemeWithType {
        scheme: b"ws",
        kind: SchemeType::SchemeWithHostPortAndUserInformation,
    },
    SchemeWithType {
        scheme: b"filesystem",
        kind: SchemeType::SchemeWithoutAuthority,
    },
    SchemeWithType {
        scheme: b"quic",
        kind: SchemeType::SchemeWithHostPortAndUserInformation,
    },
    SchemeWithType {
        scheme: b"socks",
        kind: SchemeType::SchemeWithHostPortAndUserInformation,
    },
    SchemeWithType {
        scheme: b"redir",
        kind: SchemeType::SchemeWithHostAndPort,
    },
];

pub(super) static REFERRER_SCHEMES: [SchemeWithType; 2] = [
    SchemeWithType {
        scheme: b"https",
        kind: SchemeType::SchemeWithHostPortAndUserInformation,
    },
    SchemeWithType {
        scheme: b"http",
        kind: SchemeType::SchemeWithHostPortAndUserInformation,
    },
];

pub(super) static OPAQUE_NON_SPECIAL_SCHEMES: [&[u8]; 5] = [
    b"android",
    b"drivefs",
    b"chromeos-steam",
    b"steam",
    b"materialized-view",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WhitespaceRemovalPolicy {
    RemoveWhitespace,
    DoNotRemoveWhitespace,
}

pub(super) fn do_compare_scheme_component(
    spec: &[u8],
    component: Component,
    compare_to: &[u8],
) -> bool {
    if component.is_empty() {
        return compare_to.is_empty();
    }
    base::equals_case_insensitive_ascii(component.as_view_on(spec), compare_to)
}

pub(super) fn do_is_in_schemes(
    input: Option<&[u8]>,
    schemes: &[SchemeWithType],
) -> Option<SchemeType> {
    let input_value = match input {
        Some(input_value) if !input_value.is_empty() => input_value,
        _ => return None,
    };
    for scheme_with_type in schemes {
        if base::equals_case_insensitive_ascii(input_value, scheme_with_type.scheme) {
            return Some(scheme_with_type.kind);
        }
    }
    None
}

pub(super) fn do_is_standard(input: Option<&[u8]>) -> Option<SchemeType> {
    do_is_in_schemes(input, &STANDARD_SCHEMES)
}

pub(super) fn do_is_opaque_non_special(spec: &[u8], scheme: Component) -> bool {
    if scheme.is_empty() {
        return false;
    }
    let scheme_view = scheme.as_view_on(spec);
    for s in OPAQUE_NON_SPECIAL_SCHEMES {
        if base::equals_case_insensitive_ascii(scheme_view, s) {
            return true;
        }
    }
    false
}

pub(super) fn do_canonicalize(
    spec: &[u8],
    whitespace_policy: WhitespaceRemovalPolicy,
    output: &mut CanonOutput,
    output_parsed: &mut Parsed,
) -> bool {
    let (begin, end) = trim_url(spec);
    let spec = &spec[begin as usize..end as usize];
    output.reserve_size_if_needed(spec.len());
    let spec: Cow<[u8]> = if whitespace_policy == WhitespaceRemovalPolicy::RemoveWhitespace {
        do_remove_url_whitespace(spec, Some(&mut output_parsed.potentially_dangling_markup))
    } else {
        Cow::Borrowed(spec)
    };
    let spec: &[u8] = &spec;
    let mut scheme = Component::default();
    if !do_extract_scheme(spec, &mut scheme) {
        return false;
    }

    let success;
    // File and filesystem URLs cannot name outbound network origins.
    if do_compare_scheme_component(spec, scheme, b"file") {
        return false;
    } else if do_compare_scheme_component(spec, scheme, b"filesystem") {
        return false;
    } else if let Some(scheme_type) = do_is_standard(scheme.maybe_as_view_on(spec)) {
        success = canonicalize_standard_url(
            spec,
            do_parse_standard_url(spec),
            scheme_type,
            output,
            output_parsed,
        );
    } else {
        if !do_is_opaque_non_special(spec, scheme) {
            success = canonicalize_non_special_url(
                spec,
                do_parse_non_special_url(spec),
                output,
                output_parsed,
            );
        } else {
            success = canonicalize_path_url(spec, do_parse_path_url(spec), output, output_parsed);
        }
    }
    success
}

pub(super) fn do_resolve_relative(
    base_spec: &[u8],
    base_parsed: &Parsed,
    in_relative: &[u8],
    output: &mut CanonOutput,
    output_parsed: &mut Parsed,
) -> bool {
    let relative = do_remove_url_whitespace(
        in_relative,
        Some(&mut output_parsed.potentially_dangling_markup),
    );
    let relative: &[u8] = &relative;
    let mut base_is_authority_based = false;
    let mut base_is_hierarchical = false;
    if !base_spec.is_empty() && base_parsed.scheme.is_nonempty() {
        let after_scheme = base_parsed.scheme.end() + 1;
        let num_slashes = count_consecutive_slashes_or_backslashes(base_spec, after_scheme);
        base_is_authority_based = num_slashes > 1;
        base_is_hierarchical = num_slashes > 0;
    }
    let is_hierarchical_base = base_parsed.scheme.is_nonempty() && !base_parsed.has_opaque_path;
    let mut is_relative = false;
    let mut relative_component = Component::default();
    if !do_is_relative_url(
        base_spec,
        base_parsed,
        relative,
        base_is_hierarchical || is_hierarchical_base,
        &mut is_relative,
        &mut relative_component,
    ) {
        return false;
    }
    if is_relative && base_is_authority_based && !is_hierarchical_base {
        let base_parsed_authority = do_parse_standard_url(base_spec);
        if base_parsed_authority.host.is_nonempty() {
            let mut temporary_output = CanonOutput::new();
            let did_resolve_succeed = do_resolve_relative_url(
                base_spec,
                &base_parsed_authority,
                relative,
                relative_component,
                &mut temporary_output,
                output_parsed,
            );
            do_canonicalize(
                &temporary_output,
                WhitespaceRemovalPolicy::RemoveWhitespace,
                output,
                output_parsed,
            );
            return did_resolve_succeed;
        }
    } else if is_relative {
        return do_resolve_relative_url(
            base_spec,
            base_parsed,
            relative,
            relative_component,
            output,
            output_parsed,
        );
    }
    do_canonicalize(
        relative,
        WhitespaceRemovalPolicy::DoNotRemoveWhitespace,
        output,
        output_parsed,
    )
}

// The client replaces user info and relative authorities. Neither
// operation can override a scheme or use a local file as the base.
pub(super) fn do_replace_components(
    spec: &[u8],
    parsed: &Parsed,
    repl: &Replacements,
    output: &mut CanonOutput,
    out_parsed: &mut Parsed,
) -> bool {
    output.reserve_size_if_needed(spec.len());
    if let Some(scheme_type) = do_is_standard(parsed.scheme.maybe_as_view_on(spec)) {
        return replace_standard_url(spec, parsed, repl, scheme_type, output, out_parsed);
    }
    if !do_is_opaque_non_special(spec, parsed.scheme) {
        return replace_non_special_url(spec, parsed, repl, output, out_parsed);
    }
    replace_path_url(spec, parsed, repl, output, out_parsed)
}

pub(super) fn is_standard(scheme: Option<&[u8]>) -> bool {
    do_is_standard(scheme).is_some()
}

pub(super) fn get_standard_scheme_type(scheme: Option<&[u8]>) -> Option<SchemeType> {
    do_is_standard(scheme)
}

pub(super) fn is_referrer_scheme(scheme: Option<&[u8]>) -> bool {
    do_is_in_schemes(scheme, &REFERRER_SCHEMES).is_some()
}
