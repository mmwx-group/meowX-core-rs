// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon_stdurl.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

pub(super) fn do_canonicalize_standard_url(
    source: &Replacements,
    scheme_type: SchemeType,
    output: &mut CanonOutput,
    new_parsed: &mut Parsed,
) -> bool {
    let parsed = &source.components;
    let mut success = do_scheme(source.maybe_scheme(), output, &mut new_parsed.scheme);
    let scheme_supports_user_info =
        scheme_type == SchemeType::SchemeWithHostPortAndUserInformation;
    let scheme_supports_ports = scheme_type == SchemeType::SchemeWithHostPortAndUserInformation
        || scheme_type == SchemeType::SchemeWithHostAndPort;
    let have_authority;
    if scheme_supports_user_info && (parsed.username.is_valid() || parsed.password.is_valid())
        || parsed.host.is_nonempty()
        || scheme_supports_ports && parsed.port.is_valid()
    {
        have_authority = true;
        if parsed.scheme.is_valid() {
            output.push_back(b'/');
            output.push_back(b'/');
        }
        if scheme_supports_user_info {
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
        success = canonicalize_special_host(
            source.spec_until_host_or_empty(),
            parsed.host,
            output,
            &mut new_parsed.host,
        ) && success;
        if parsed.host.is_empty() {
            success = false;
        }
        if scheme_supports_ports {
            let default_port = default_port_for_scheme(new_parsed.scheme.as_view_on(output));
            success = do_port(
                source.maybe_port(),
                default_port,
                output,
                &mut new_parsed.port,
            ) && success;
        } else {
            new_parsed.port.reset();
        }
    } else {
        have_authority = false;
        new_parsed.host.reset();
        new_parsed.username.reset();
        new_parsed.password.reset();
        new_parsed.port.reset();
        success = false;
    }
    if parsed.path.is_valid() {
        success = do_path(
            source.maybe_path(),
            ParserMode::SpecialURL,
            output,
            &mut new_parsed.path,
        ) && success;
    } else if have_authority || parsed.query.is_valid() || parsed.r#ref.is_valid() {
        new_parsed.path = Component::new(output.len() as i32, 1);
        output.push_back(b'/');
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

/// The default port of a canonical (lowercase) scheme, or PORT_UNSPECIFIED.
pub fn default_port_for_scheme(scheme: &[u8]) -> i32 {
    match scheme.len() {
        4 => {
            if scheme == b"http" {
                return 80;
            }
        }
        5 => {
            if scheme == b"https" {
                return 443;
            }
        }
        3 => {
            if scheme == b"ftp" {
                return 21;
            } else if scheme == b"wss" {
                return 443;
            }
        }
        2 => {
            if scheme == b"ws" {
                return 80;
            }
        }
        _ => {}
    }
    PORT_UNSPECIFIED
}

pub(super) fn canonicalize_standard_url(
    spec: &[u8],
    parsed: Parsed,
    scheme_type: SchemeType,
    output: &mut CanonOutput,
    new_parsed: &mut Parsed,
) -> bool {
    let source = Replacements::new(spec, parsed);
    do_canonicalize_standard_url(&source, scheme_type, output, new_parsed)
}

pub(super) fn replace_standard_url(
    base: &[u8],
    base_parsed: &Parsed,
    repl: &Replacements,
    scheme_type: SchemeType,
    output: &mut CanonOutput,
    new_parsed: &mut Parsed,
) -> bool {
    let mut overridden = Replacements::new(base, *base_parsed);
    setup_override_components(repl, &mut overridden);
    do_canonicalize_standard_url(&overridden, scheme_type, output, new_parsed)
}
