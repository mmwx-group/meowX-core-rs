// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_relative.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base as chromium_base;

pub(super) fn are_schemes_equal(base: &[u8], cmp: &[u8]) -> bool {
    if base.len() != cmp.len() {
        return false;
    }
    for i in 0..base.len() {
        if canonical_scheme_char(cmp[i]) != base[i] {
            return false;
        }
    }
    true
}

// `scheme` is not empty.
pub(super) fn is_valid_scheme(scheme: &[u8]) -> bool {
    if !chromium_base::is_ascii_alpha(scheme[0]) {
        return false;
    }
    for i in 1..scheme.len() {
        if canonical_scheme_char(scheme[i]) == 0 {
            return false;
        }
    }
    true
}

pub(super) fn do_is_relative_url(
    base: &[u8],
    base_parsed: &Parsed,
    input_url: &[u8],
    is_base_hierarchical: bool,
    is_relative: &mut bool,
    relative_component: &mut Component,
) -> bool {
    *is_relative = false;
    let (begin, end) = trim_url(input_url);
    let url = &input_url[begin as usize..end as usize];
    if url.is_empty() {
        if !is_base_hierarchical {
            return false;
        }
        *relative_component = Component::new(begin, 0);
        *is_relative = true;
        return true;
    }

    let mut scheme = Component::default();
    let scheme_is_empty = !do_extract_scheme(url, &mut scheme) || scheme.len == 0;
    if scheme_is_empty {
        if url[0] != b'#' && !is_base_hierarchical {
            return false;
        }
        *relative_component = make_range(begin, begin + url.len() as i32);
        *is_relative = true;
        return true;
    }
    let url_scheme = scheme.as_view_on(url);
    if !is_valid_scheme(url_scheme) {
        if url[0] != b'#' && !is_base_hierarchical {
            return false;
        }
        *relative_component = make_range(begin, begin + url.len() as i32);
        *is_relative = true;
        return true;
    }
    let maybe_base_scheme = base_parsed.scheme.maybe_as_view_on(base);
    // A standard scheme is present.
    if !is_standard(maybe_base_scheme)
        || !are_schemes_equal(maybe_base_scheme.unwrap_or_default(), url_scheme)
    {
        return true;
    }
    if !is_base_hierarchical {
        return true;
    }
    let colon_offset = scheme.end();
    if do_compare_scheme_component(url, scheme, b"filesystem") {
        return true;
    }
    let num_slashes = count_consecutive_slashes_or_backslashes(url, colon_offset + 1);
    if num_slashes == 0 || num_slashes == 1 {
        *is_relative = true;
        *relative_component = make_range(begin + colon_offset + 1, begin + url.len() as i32);
        return true;
    }
    true
}

pub(super) fn copy_to_last_slash(spec: &[u8], begin: i32, end: i32, output: &mut CanonOutput) {
    let mut last_slash = -1;
    let mut i = end - 1;
    while i >= begin {
        if spec[i as usize] == b'/' || spec[i as usize] == b'\\' {
            last_slash = i;
            break;
        }
        i -= 1;
    }
    if last_slash < 0 {
        return;
    }
    for i in begin..=last_slash {
        output.push_back(spec[i as usize]);
    }
}

pub(super) fn copy_one_component(
    source: &[u8],
    source_component: Component,
    output: &mut CanonOutput,
    output_component: &mut Component,
) {
    if !source_component.is_valid() {
        output_component.reset();
        return;
    }
    output_component.begin = output.len() as i32;
    let source_end = source_component.end();
    for i in source_component.begin..source_end {
        output.push_back(source[i as usize]);
    }
    output_component.len = output.len() as i32 - output_component.begin;
}

pub(super) fn do_resolve_relative_path(
    base_url: &[u8],
    base_parsed: &Parsed,
    relative_url: &[u8],
    canon_mode: ParserMode,
    output: &mut CanonOutput,
    out_parsed: &mut Parsed,
) -> bool {
    let mut success = true;
    let mut path = Component::default();
    let mut query = Component::default();
    let mut r#ref = Component::default();
    parse_path(
        relative_url,
        Component::new(0, relative_url.len() as i32),
        &mut path,
        &mut query,
        &mut r#ref,
    );
    output.reserve_size_if_needed(base_parsed.path.begin as usize + relative_url.len());
    if base_parsed.path.is_empty() {
        output.append(&base_url[..base_parsed.length() as usize]);
    } else if !base_parsed.host.is_valid() {
        output.append(&base_url[..base_parsed.scheme.end() as usize]);
        output.append(b":");
    } else {
        output.append(&base_url[..base_parsed.path.begin as usize]);
    }
    if path.is_nonempty() {
        let mut true_path_begin = output.len() as i32;
        let base_path_begin = base_parsed.path.begin;
        if is_slash_or_backslash(relative_url[path.begin as usize]) {
            success = do_path(
                path.maybe_as_view_on(relative_url),
                ParserMode::SpecialURL,
                output,
                &mut out_parsed.path,
            ) && success;
        } else {
            let path_begin = output.len();
            if base_parsed.path.is_empty() && !path.is_empty() {
                output.push_back(b'/');
            }
            copy_to_last_slash(base_url, base_path_begin, base_parsed.path.end(), output);
            success = do_partial_path_internal(
                path.maybe_as_view_on(relative_url),
                path_begin,
                canon_mode,
                output,
            ) && success;
            out_parsed.path = make_range(path_begin as i32, output.len() as i32);
        }
        if !base_parsed.host.is_valid()
            && out_parsed.path.len >= 2
            && &output[out_parsed.path.begin as usize..out_parsed.path.begin as usize + 2] == b"//"
        {
            let prior_output_length = output.len();
            output.insert(out_parsed.path.begin as usize, b"/.");
            out_parsed.path.begin += (output.len() - prior_output_length) as i32;
            true_path_begin = out_parsed.path.begin;
        }
        do_canonicalize_query(
            query.maybe_as_view_on(relative_url),
            output,
            &mut out_parsed.query,
        );
        do_canonicalize_ref(
            r#ref.maybe_as_view_on(relative_url),
            output,
            &mut out_parsed.r#ref,
        );
        out_parsed.path = make_range(true_path_begin, out_parsed.path.end());
        return success;
    }
    copy_one_component(base_url, base_parsed.path, output, &mut out_parsed.path);
    if query.is_valid() {
        do_canonicalize_query(
            query.maybe_as_view_on(relative_url),
            output,
            &mut out_parsed.query,
        );
        do_canonicalize_ref(
            r#ref.maybe_as_view_on(relative_url),
            output,
            &mut out_parsed.r#ref,
        );
        return success;
    }
    if base_parsed.query.is_valid() {
        output.push_back(b'?');
    }
    copy_one_component(base_url, base_parsed.query, output, &mut out_parsed.query);
    if r#ref.is_valid() {
        do_canonicalize_ref(
            r#ref.maybe_as_view_on(relative_url),
            output,
            &mut out_parsed.r#ref,
        );
        return success;
    }
    success
}

pub(super) fn do_resolve_relative_host(
    base_url: &[u8],
    base_parsed: &Parsed,
    relative_url: &[u8],
    output: &mut CanonOutput,
    out_parsed: &mut Parsed,
) -> bool {
    let scheme_type = get_standard_scheme_type(base_parsed.scheme.maybe_as_view_on(base_url));
    let mut relative_parsed = Parsed::new();
    if scheme_type.is_none() {
        do_parse_after_non_special_scheme(relative_url, 0, &mut relative_parsed);
    } else {
        do_parse_after_special_scheme(relative_url, 0, &mut relative_parsed);
    }
    let mut repl = Replacements::default();
    repl.components = Parsed::new();
    repl.set_username(relative_url, relative_parsed.username);
    repl.set_password(relative_url, relative_parsed.password);
    repl.set_host(relative_url, relative_parsed.host);
    repl.set_port(relative_url, relative_parsed.port);
    repl.set_path(relative_url, relative_parsed.path);
    repl.set_query(relative_url, relative_parsed.query);
    repl.set_ref(relative_url, relative_parsed.r#ref);
    output.reserve_size_if_needed(
        (repl.components.length()
            + base_parsed.count_characters_before(ComponentType::ComponentUsername, false))
            as usize,
    );
    let Some(scheme_type) = scheme_type else {
        return replace_non_special_url(base_url, base_parsed, &repl, output, out_parsed);
    };
    replace_standard_url(base_url, base_parsed, &repl, scheme_type, output, out_parsed)
}

pub(super) fn do_resolve_relative_url(
    base_url: &[u8],
    base_parsed: &Parsed,
    relative_url: &[u8],
    relative_component: Component,
    output: &mut CanonOutput,
    out_parsed: &mut Parsed,
) -> bool {
    let potentially_dangling_markup = out_parsed.potentially_dangling_markup;
    *out_parsed = *base_parsed;
    if potentially_dangling_markup {
        out_parsed.potentially_dangling_markup = true;
    }
    if base_parsed.scheme.is_empty() {
        let base_len = base_parsed.length();
        for i in 0..base_len {
            output.push_back(base_url[i as usize]);
        }
        return false;
    }
    if relative_component.is_empty() {
        let mut base_len = base_parsed.length();
        base_len -= base_parsed.r#ref.len + 1;
        out_parsed.r#ref.reset();
        output.append(&base_url[..base_len as usize]);
        return true;
    }
    let relative_url_view = relative_component.as_view_on(relative_url);
    let num_slashes = count_consecutive_slashes_or_backslashes(relative_url_view, 0);
    // PreambleGetter uses a network origin, never a file base.
    if num_slashes >= 2 {
        return do_resolve_relative_host(
            base_url,
            base_parsed,
            relative_url_view,
            output,
            out_parsed,
        );
    }
    do_resolve_relative_path(
        base_url,
        base_parsed,
        relative_url_view,
        ParserMode::SpecialURL,
        output,
        out_parsed,
    )
}
