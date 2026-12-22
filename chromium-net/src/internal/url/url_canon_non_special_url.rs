// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_non_special_url.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) fn do_canonicalize_non_special_url(
    source: &Replacements,
    output: &mut CanonOutput,
    new_parsed: &mut Parsed,
) -> bool {
    let mut success = do_scheme(source.maybe_scheme(), output, &mut new_parsed.scheme);
    let parsed = source.components;
    let have_authority = parsed.username.is_valid()
        || parsed.password.is_valid()
        || parsed.host.is_valid()
        || parsed.port.is_valid();
    if have_authority {
        if parsed.scheme.is_valid() {
            output.push_back(b'/');
            output.push_back(b'/');
        }
        if parsed.host.is_nonempty() {
            success = do_user_info(
                source.maybe_username(),
                source.maybe_password(),
                output,
                &mut new_parsed.username,
                &mut new_parsed.password,
            ) && success;
        } else {
            new_parsed.username.reset();
            new_parsed.password.reset();
        }
        if parsed.host.is_valid() {
            success = canonicalize_non_special_host(
                source.spec_until_host_or_empty(),
                parsed.host,
                output,
                &mut new_parsed.host,
            ) && success;
        } else {
            new_parsed.host.reset();
            success = false;
        }
        if parsed.host.is_nonempty() {
            success = do_port(
                source.maybe_port(),
                PORT_UNSPECIFIED,
                output,
                &mut new_parsed.port,
            ) && success;
        } else {
            new_parsed.port.reset();
        }
    } else {
        new_parsed.host.reset();
        new_parsed.username.reset();
        new_parsed.password.reset();
        new_parsed.port.reset();
    }
    if parsed.path.is_valid() {
        if !parsed.host.is_valid() && parsed.path.is_empty() {
            new_parsed.path.begin = output.len() as i32;
            output.push_back(b'/');
            new_parsed.path.len = output.len() as i32 - new_parsed.path.begin;
        } else {
            success = do_path(
                source.maybe_path(),
                ParserMode::NonSpecialURL,
                output,
                &mut new_parsed.path,
            ) && success;
            if !parsed.host.is_valid()
                && new_parsed.path.len >= 2
                && &output[new_parsed.path.begin as usize..new_parsed.path.begin as usize + 2]
                    == b"//"
            {
                let prior_output_length = output.len();
                output.insert(new_parsed.path.begin as usize, b"/.");
                new_parsed.path.begin += (output.len() - prior_output_length) as i32;
            }
        }
    } else {
        new_parsed.path.reset();
    }
    do_canonicalize_query(source.maybe_query(), output, &mut new_parsed.query);
    do_canonicalize_ref(source.maybe_ref(), output, &mut new_parsed.r#ref);
    if parsed.potentially_dangling_markup {
        new_parsed.potentially_dangling_markup = true;
    }
    success
}

pub(super) fn canonicalize_non_special_url(
    spec: &[u8],
    parsed: Parsed,
    output: &mut CanonOutput,
    new_parsed: &mut Parsed,
) -> bool {
    new_parsed.has_opaque_path = parsed.has_opaque_path;
    if parsed.has_opaque_path {
        return canonicalize_path_url(spec, parsed, output, new_parsed);
    }
    let source = Replacements::new(spec, parsed);
    do_canonicalize_non_special_url(&source, output, new_parsed)
}

pub(super) fn replace_non_special_url(
    base: &[u8],
    base_parsed: &Parsed,
    repl: &Replacements,
    output: &mut CanonOutput,
    new_parsed: &mut Parsed,
) -> bool {
    new_parsed.has_opaque_path = base_parsed.has_opaque_path;
    if base_parsed.has_opaque_path {
        return replace_path_url(base, base_parsed, repl, output, new_parsed);
    }
    let mut overridden = Replacements::new(base, *base_parsed);
    setup_override_components(repl, &mut overridden);
    do_canonicalize_non_special_url(&overridden, output, new_parsed)
}
