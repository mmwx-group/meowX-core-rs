/* Based on nsURLParsers.cc from Mozilla
 * -------------------------------------
 * The contents of this file are subject to the Mozilla Public License Version
 * 1.1 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 * http://www.mozilla.org/MPL/
 *
 * Software distributed under the License is distributed on an "AS IS" basis,
 * WITHOUT WARRANTY OF ANY KIND, either express or implied. See the License
 * for the specific language governing rights and limitations under the
 * License.
 *
 * The Original Code is mozilla.org code.
 *
 * The Initial Developer of the Original Code is
 * Netscape Communications Corporation.
 * Portions created by the Initial Developer are Copyright (C) 1998
 * the Initial Developer. All Rights Reserved.
 *
 * Contributor(s):
 *   Darin Fisher (original author)
 *
 * Alternatively, the contents of this file may be used under the terms of
 * either the GNU General Public License Version 2 or later (the "GPL"), or
 * the GNU Lesser General Public License Version 2.1 or later (the "LGPL"),
 * in which case the provisions of the GPL or the LGPL are applicable instead
 * of those above. If you wish to allow use of your version of this file only
 * under the terms of either the GPL or the LGPL, and not to allow others to
 * use your version of this file under the terms of the MPL, indicate your
 * decision by deleting the provisions above and replace them with the notice
 * and other provisions required by the GPL or the LGPL. If you do not delete
 * the provisions above, a recipient may use your version of this file under
 * the terms of any one of the MPL, the GPL or the LGPL.
 *
 * ***** END LICENSE BLOCK ***** */

// Rust translation of url/third_party/mozilla/url_parse.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;

pub(super) fn is_port_digit(ch: u8) -> bool {
    ch >= b'0' && ch <= b'9'
}

pub(super) fn find_next_authority_terminator(
    spec: &[u8],
    start_offset: i32,
    parser_mode: ParserMode,
) -> i32 {
    let mut i = start_offset;
    while (i as usize) < spec.len() {
        if is_authority_terminator(spec[i as usize], parser_mode) {
            return i;
        }
        i += 1;
    }
    spec.len() as i32
}

pub(super) fn parse_user_info(
    spec: &[u8],
    user: Component,
    username: &mut Component,
    password: &mut Component,
) {
    let mut colon_offset = 0;
    while colon_offset < user.len && spec[(user.begin + colon_offset) as usize] != b':' {
        colon_offset += 1;
    }
    if colon_offset < user.len {
        *username = Component::new(user.begin, colon_offset);
        *password = make_range(user.begin + colon_offset + 1, user.begin + user.len);
    } else {
        *username = user;
        password.reset();
    }
}

pub(super) fn parse_server_info(
    spec: &[u8],
    server_info: Component,
    hostname: &mut Component,
    port_num: &mut Component,
) {
    if server_info.len == 0 {
        hostname.reset();
        port_num.reset();
        return;
    }
    let mut ipv6_terminator = -1;
    if spec[server_info.begin as usize] == b'[' {
        ipv6_terminator = server_info.end();
    }
    let mut colon = -1;
    for i in server_info.begin..server_info.end() {
        match spec[i as usize] {
            b']' => ipv6_terminator = i,
            b':' => colon = i,
            _ => {}
        }
    }
    if colon > ipv6_terminator {
        *hostname = make_range(server_info.begin, colon);
        if hostname.len == 0 {
            hostname.reset();
        }
        *port_num = make_range(colon + 1, server_info.end());
    } else {
        *hostname = server_info;
        port_num.reset();
    }
}

pub fn parse_authority(
    spec: &[u8],
    auth: Component,
    parser_mode: ParserMode,
    username: &mut Component,
    password: &mut Component,
    hostname: &mut Component,
    port_num: &mut Component,
) {
    if auth.len == 0 {
        username.reset();
        password.reset();
        if parser_mode == ParserMode::SpecialURL {
            hostname.reset();
        } else {
            *hostname = Component::new(auth.begin, 0);
        }
        port_num.reset();
        return;
    }
    let mut i = auth.begin + auth.len - 1;
    while i > auth.begin && spec[i as usize] != b'@' {
        i -= 1;
    }
    if spec[i as usize] == b'@' {
        parse_user_info(
            spec,
            Component::new(auth.begin, i - auth.begin),
            username,
            password,
        );
        parse_server_info(
            spec,
            make_range(i + 1, auth.begin + auth.len),
            hostname,
            port_num,
        );
    } else {
        username.reset();
        password.reset();
        parse_server_info(spec, auth, hostname, port_num);
    }
}

// The offset of a separator that is not present is -1.
pub(super) fn find_query_and_ref_parts(spec: &[u8], path: Component) -> (i32, i32) {
    let (path_begin, path_end) = (path.begin, path.end());
    let mut ref_separator = index_byte(&spec[path_begin as usize..path_end as usize], b'#');
    let mut len_before_fragment = path_end;
    if ref_separator >= 0 {
        ref_separator += path_begin;
        len_before_fragment = ref_separator;
    }
    let mut query_separator = index_byte(
        &spec[path_begin as usize..len_before_fragment as usize],
        b'?',
    );
    if query_separator >= 0 {
        query_separator += path_begin;
    }
    (query_separator, ref_separator)
}

// strings.IndexByte of the Go version.
fn index_byte(s: &[u8], c: u8) -> i32 {
    match s.iter().position(|&b| b == c) {
        Some(i) => i as i32,
        None => -1,
    }
}

pub(super) fn parse_path(
    spec: &[u8],
    path: Component,
    file_path: &mut Component,
    query: &mut Component,
    r#ref: &mut Component,
) {
    let (query_separator, ref_separator) = find_query_and_ref_parts(spec, path);
    let mut file_end;
    let query_end;
    let path_end = path.end();
    if ref_separator >= 0 {
        file_end = ref_separator;
        query_end = ref_separator;
        *r#ref = make_range(ref_separator + 1, path_end);
    } else {
        file_end = path_end;
        query_end = path_end;
        r#ref.reset();
    }
    if query_separator >= 0 {
        file_end = query_separator;
        *query = make_range(query_separator + 1, query_end);
    } else {
        query.reset();
    }
    let path_begin = path.begin;
    if file_end != path_begin {
        *file_path = make_range(path_begin, file_end);
    } else {
        file_path.reset();
    }
}

pub(super) fn do_extract_scheme(url: &[u8], scheme: &mut Component) -> bool {
    let mut begin = 0;
    while begin < url.len() && should_trim_from_url(url[begin]) {
        begin += 1;
    }
    if begin == url.len() {
        return false;
    }
    for i in begin..url.len() {
        if url[i] == b':' {
            *scheme = make_range(begin as i32, i as i32);
            return true;
        }
    }
    false
}

pub(super) fn do_parse_after_special_scheme(spec: &[u8], after_scheme: i32, parsed: &mut Parsed) {
    let num_slashes = count_consecutive_slashes_or_backslashes(spec, after_scheme);
    let mut after_slashes = after_scheme + num_slashes;
    let end_auth = find_next_authority_terminator(spec, after_slashes, ParserMode::SpecialURL);
    if after_slashes > end_auth {
        after_slashes = end_auth;
    }
    let authority = make_range(after_slashes, end_auth);
    let full_path = make_range(end_auth, spec.len() as i32);
    parse_authority(
        spec,
        authority,
        ParserMode::SpecialURL,
        &mut parsed.username,
        &mut parsed.password,
        &mut parsed.host,
        &mut parsed.port,
    );
    parse_path(
        spec,
        full_path,
        &mut parsed.path,
        &mut parsed.query,
        &mut parsed.r#ref,
    );
}

pub(super) fn do_parse_standard_url(url: &[u8]) -> Parsed {
    let (begin, url_len) = trim_url(url);
    let url = &url[..url_len as usize];
    let after_scheme;
    let mut parsed = Parsed::new();
    if do_extract_scheme(url, &mut parsed.scheme) {
        after_scheme = parsed.scheme.end() + 1;
    } else {
        parsed.scheme.reset();
        after_scheme = begin;
    }
    do_parse_after_special_scheme(url, after_scheme, &mut parsed);
    parsed
}

pub(super) fn do_parse_after_non_special_scheme(
    spec: &[u8],
    after_scheme: i32,
    parsed: &mut Parsed,
) {
    let num_slashes = count_consecutive_slashes(spec, after_scheme);
    let spec_len = spec.len() as i32;
    if num_slashes >= 2 {
        parsed.has_opaque_path = false;
        let after_slashes = after_scheme + 2;
        let end_auth =
            find_next_authority_terminator(spec, after_slashes, ParserMode::NonSpecialURL);
        let authority = make_range(after_slashes, end_auth);
        parse_authority(
            spec,
            authority,
            ParserMode::NonSpecialURL,
            &mut parsed.username,
            &mut parsed.password,
            &mut parsed.host,
            &mut parsed.port,
        );
        let full_path = make_range(end_auth, spec_len);
        parse_path(
            spec,
            full_path,
            &mut parsed.path,
            &mut parsed.query,
            &mut parsed.r#ref,
        );
        return;
    }
    if num_slashes == 1 {
        parsed.has_opaque_path = false;
    } else {
        parsed.has_opaque_path = true;
    }
    parsed.username.reset();
    parsed.password.reset();
    parsed.host.reset();
    parsed.port.reset();
    parse_path(
        spec,
        make_range(after_scheme, spec_len),
        &mut parsed.path,
        &mut parsed.query,
        &mut parsed.r#ref,
    );
}

pub(super) fn do_parse_non_special_url(url: &[u8]) -> Parsed {
    let (_, url_len) = trim_url(url);
    let url = &url[..url_len as usize];
    let after_scheme;
    let mut parsed = Parsed::new();
    if do_extract_scheme(url, &mut parsed.scheme) {
        after_scheme = parsed.scheme.end() + 1;
    } else {
        parsed.scheme.reset();
        after_scheme = 0;
    }
    do_parse_after_non_special_scheme(url, after_scheme, &mut parsed);
    parsed
}

pub(super) fn do_parse_path_url(url: &[u8]) -> Parsed {
    let (scheme_begin, url_len) = trim_url(url);
    if scheme_begin == url_len {
        return Parsed::new();
    }
    let path_begin;
    let mut parsed = Parsed::new();
    if do_extract_scheme(
        &url[scheme_begin as usize..url_len as usize],
        &mut parsed.scheme,
    ) {
        parsed.scheme.begin += scheme_begin;
        path_begin = parsed.scheme.end() + 1;
    } else {
        parsed.scheme.reset();
        path_begin = scheme_begin;
    }
    if path_begin == url_len {
        return parsed;
    }
    parse_path(
        url,
        make_range(path_begin, url_len),
        &mut parsed.path,
        &mut parsed.query,
        &mut parsed.r#ref,
    );
    parsed
}

pub fn parse_port(spec: &[u8], component: Component) -> i32 {
    const MAX_DIGITS: usize = 5;
    if component.is_empty() {
        return PORT_UNSPECIFIED;
    }
    let mut digits_comp = Component::new(component.end(), 0);
    for i in 0..component.len {
        if spec[(component.begin + i) as usize] != b'0' {
            digits_comp = make_range(component.begin + i, component.end());
            break;
        }
    }
    if digits_comp.len == 0 {
        return 0;
    }
    if digits_comp.len > MAX_DIGITS as i32 {
        return PORT_INVALID;
    }
    let mut digits = [0u8; MAX_DIGITS];
    for i in 0..digits_comp.len {
        let ch = spec[(digits_comp.begin + i) as usize];
        if !is_port_digit(ch) {
            return PORT_INVALID;
        }
        digits[i as usize] = ch;
    }
    let (port, _) = base::string_to_int(&digits[..digits_comp.len as usize]);
    if port > 65535 {
        return PORT_INVALID;
    }
    port
}

pub(super) fn do_extract_file_name(spec: &[u8], path: Component, file_name: &mut Component) {
    if path.is_empty() {
        file_name.reset();
        return;
    }
    let mut file_end = path.end();
    let mut i = path.end() - 1;
    while i >= path.begin {
        if spec[i as usize] == b';' {
            file_end = i;
        } else if is_slash_or_backslash(spec[i as usize]) {
            *file_name = make_range(i + 1, file_end);
            return;
        }
        i -= 1;
    }
    *file_name = make_range(path.begin, file_end);
}

impl Parsed {
    /// Parsed's default constructor invokes Component() for each member.
    pub(super) fn new() -> Parsed {
        let mut p = Parsed::default();
        p.scheme.reset();
        p.username.reset();
        p.password.reset();
        p.host.reset();
        p.port.reset();
        p.path.reset();
        p.query.reset();
        p.r#ref.reset();
        p
    }

    pub(super) fn length(&self) -> i32 {
        if self.r#ref.is_valid() {
            return self.r#ref.end();
        }
        self.count_characters_before(ComponentType::ComponentRef, false)
    }

    pub(super) fn count_characters_before(
        &self,
        kind: ComponentType,
        include_delimiter: bool,
    ) -> i32 {
        if kind == ComponentType::ComponentScheme {
            return self.scheme.begin;
        }
        let mut cur = 0;
        if self.scheme.is_valid() {
            cur = self.scheme.end() + 1;
        }
        if self.username.is_valid() {
            if kind <= ComponentType::ComponentUsername {
                return self.username.begin;
            }
            cur = self.username.end() + 1;
        }
        if self.password.is_valid() {
            if kind <= ComponentType::ComponentPassword {
                return self.password.begin;
            }
            cur = self.password.end() + 1;
        }
        if self.host.is_valid() {
            if kind <= ComponentType::ComponentHost {
                return self.host.begin;
            }
            cur = self.host.end();
        }
        if self.port.is_valid() {
            if kind < ComponentType::ComponentPort
                || kind == ComponentType::ComponentPort && include_delimiter
            {
                return self.port.begin - 1;
            }
            if kind == ComponentType::ComponentPort {
                return self.port.begin;
            }
            cur = self.port.end();
        }
        if self.path.is_valid() {
            if kind <= ComponentType::ComponentPath {
                return self.path.begin;
            }
            cur = self.path.end();
        }
        if self.query.is_valid() {
            if kind < ComponentType::ComponentQuery
                || kind == ComponentType::ComponentQuery && include_delimiter
            {
                return self.query.begin - 1;
            }
            if kind == ComponentType::ComponentQuery {
                return self.query.begin;
            }
            cur = self.query.end();
        }
        if self.r#ref.is_valid() {
            if kind == ComponentType::ComponentRef && !include_delimiter {
                return self.r#ref.begin;
            }
            return self.r#ref.begin - 1;
        }
        cur
    }
}

pub(super) fn is_authority_terminator(ch: u8, parser_mode: ParserMode) -> bool {
    if parser_mode == ParserMode::SpecialURL {
        return is_slash_or_backslash(ch) || ch == b'?' || ch == b'#';
    }
    ch == b'/' || ch == b'?' || ch == b'#'
}
