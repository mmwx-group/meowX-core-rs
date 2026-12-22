// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_pathurl.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

// A `separator` of 0 writes no separator.
pub(super) fn do_canonicalize_path_component(
    source: Option<&[u8]>,
    separator: u8,
    output: &mut CanonOutput,
    new_component: &mut Component,
) {
    if let Some(source_value) = source {
        if separator != 0 {
            output.push_back(separator);
        }
        new_component.begin = output.len() as i32;
        let mut i = 0;
        while i < source_value.len() {
            let uch = source_value[i];
            if is_in_c0_control_percent_encode_set(uch) {
                append_utf8_escaped_char(output, source_value, &mut i);
            } else {
                output.push_back(uch);
            }
            i += 1;
        }
        new_component.len = output.len() as i32 - new_component.begin;
    } else {
        new_component.reset();
    }
}

pub(super) fn do_canonicalize_path_url(
    source: &Replacements,
    output: &mut CanonOutput,
    new_parsed: &mut Parsed,
) -> bool {
    let success = do_scheme(source.maybe_scheme(), output, &mut new_parsed.scheme);
    new_parsed.username.reset();
    new_parsed.password.reset();
    new_parsed.host.reset();
    new_parsed.port.reset();
    do_canonicalize_path_component(source.maybe_path(), 0, output, &mut new_parsed.path);
    do_canonicalize_query(source.maybe_query(), output, &mut new_parsed.query);
    do_canonicalize_ref(source.maybe_ref(), output, &mut new_parsed.r#ref);
    success
}

pub(super) fn canonicalize_path_url(
    spec: &[u8],
    parsed: Parsed,
    output: &mut CanonOutput,
    new_parsed: &mut Parsed,
) -> bool {
    let source = Replacements::new(spec, parsed);
    do_canonicalize_path_url(&source, output, new_parsed)
}

pub(super) fn replace_path_url(
    base: &[u8],
    base_parsed: &Parsed,
    repl: &Replacements,
    output: &mut CanonOutput,
    new_parsed: &mut Parsed,
) -> bool {
    let mut overridden = Replacements::new(base, *base_parsed);
    setup_override_components(repl, &mut overridden);
    do_canonicalize_path_url(&overridden, output, new_parsed)
}
