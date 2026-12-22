// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/gurl.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Chromium URL parsing and canonicalization for the proxy.

use super::*;

/// GURL keeps a canonical spec and offsets into that same string. Local
/// filesystem URLs and Chromium's optional scheme cache are not used.
///
/// The input of a URL is a byte string. The canonical spec is ASCII, so the
/// spec and the views of its components are strings.
///
/// The default value is the invalid, empty URL.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct GURL {
    pub(super) spec: String,
    pub(super) is_valid: bool,
    pub(super) parsed: Parsed,
}

// The canonicalizer escapes every byte outside of ASCII.
fn ascii_view(view: &[u8]) -> &str {
    std::str::from_utf8(view).expect("canonical URL is ASCII")
}

impl GURL {
    pub fn is_valid(&self) -> bool {
        self.is_valid
    }

    pub fn scheme(&self) -> &str {
        self.component_string_view(self.parsed.scheme)
    }

    pub fn has_username(&self) -> bool {
        !self.spec.is_empty() && self.parsed.username.is_valid()
    }

    pub fn username(&self) -> &str {
        self.component_string_view(self.parsed.username)
    }

    pub fn has_password(&self) -> bool {
        !self.spec.is_empty() && self.parsed.password.is_valid()
    }

    pub fn password(&self) -> &str {
        self.component_string_view(self.parsed.password)
    }

    pub fn host(&self) -> &str {
        self.component_string_view(self.parsed.host)
    }

    pub fn has_port(&self) -> bool {
        !self.spec.is_empty() && self.parsed.port.is_valid()
    }

    pub fn port(&self) -> &str {
        self.component_string_view(self.parsed.port)
    }

    pub fn path(&self) -> &str {
        self.component_string_view(self.parsed.path)
    }

    pub fn has_query(&self) -> bool {
        !self.spec.is_empty() && self.parsed.query.is_valid()
    }

    pub fn query(&self) -> &str {
        self.component_string_view(self.parsed.query)
    }

    pub fn has_ref(&self) -> bool {
        !self.spec.is_empty() && self.parsed.r#ref.is_valid()
    }

    pub(super) fn component_string_view(&self, comp: Component) -> &str {
        if comp.is_empty() {
            return "";
        }
        ascii_view(comp.as_view_on(self.spec.as_bytes()))
    }

    pub fn new(input: &[u8]) -> GURL {
        let mut url = GURL::default();
        url.init_canonical(input);
        url
    }

    pub(super) fn init_canonical(&mut self, input_spec: &[u8]) {
        let mut output = CanonOutput::new();
        self.parsed = Parsed::new();
        self.is_valid = do_canonicalize(
            input_spec,
            WhitespaceRemovalPolicy::RemoveWhitespace,
            &mut output,
            &mut self.parsed,
        );
        self.spec = String::from_utf8(output.0).expect("canonical URL is ASCII");
    }

    /// The spec of an invalid URL is empty.
    pub fn spec(&self) -> &str {
        if self.is_valid || self.spec.is_empty() {
            return &self.spec;
        }
        ""
    }

    pub fn resolve(&self, relative: &[u8]) -> GURL {
        if !self.is_valid {
            return GURL::default();
        }
        let mut result = GURL {
            parsed: Parsed::new(),
            ..GURL::default()
        };
        let mut output = CanonOutput::new();
        if !do_resolve_relative(
            self.spec.as_bytes(),
            &self.parsed,
            relative,
            &mut output,
            &mut result.parsed,
        ) {
            return GURL::default();
        }
        result.spec = String::from_utf8(output.0).expect("canonical URL is ASCII");
        result.is_valid = true;
        result
    }

    pub fn replace_components(&self, repl: &Replacements) -> GURL {
        if !self.is_valid {
            return GURL::default();
        }
        let mut result = GURL {
            parsed: Parsed::new(),
            ..GURL::default()
        };
        let mut output = CanonOutput::new();
        result.is_valid = do_replace_components(
            self.spec.as_bytes(),
            &self.parsed,
            repl,
            &mut output,
            &mut result.parsed,
        );
        result.spec = String::from_utf8(output.0).expect("canonical URL is ASCII");
        result
    }

    pub fn get_as_referrer(&self) -> GURL {
        if !self.is_valid()
            || !is_referrer_scheme(self.parsed.scheme.maybe_as_view_on(self.spec.as_bytes()))
        {
            return GURL::default();
        }
        if !self.has_ref() && !self.has_username() && !self.has_password() {
            return self.clone();
        }
        let mut replacements = Replacements::default();
        replacements.clear_ref();
        replacements.clear_username();
        replacements.clear_password();
        self.replace_components(&replacements)
    }

    pub fn get_with_empty_path(&self) -> GURL {
        if !self.is_valid || !self.is_standard() {
            return GURL::default();
        }
        let mut other = self.clone();
        if self.parsed.path.len == 0 {
            return other;
        }
        other.parsed.query.reset();
        other.parsed.r#ref.reset();
        other.spec.truncate(other.parsed.path.begin as usize);
        other.spec.push('/');
        other.parsed.path.len = 1;
        other
    }

    pub fn is_standard(&self) -> bool {
        is_standard(self.parsed.scheme.maybe_as_view_on(self.spec.as_bytes()))
    }

    /// Returns PORT_UNSPECIFIED if the URL has no port and PORT_INVALID if
    /// the port is not a number.
    pub fn int_port(&self) -> i32 {
        if self.parsed.port.is_nonempty() {
            return parse_port(self.spec.as_bytes(), self.parsed.port);
        }
        PORT_UNSPECIFIED
    }

    pub fn effective_int_port(&self) -> i32 {
        let int_port = self.int_port();
        if int_port == PORT_UNSPECIFIED && self.is_standard() {
            return default_port_for_scheme(self.scheme().as_bytes());
        }
        int_port
    }

    pub fn extract_file_name(&self) -> &str {
        let mut file_component = Component::default();
        do_extract_file_name(self.spec.as_bytes(), self.parsed.path, &mut file_component);
        self.component_string_view(file_component)
    }

    pub fn path_for_request_piece(&self) -> &str {
        if self.has_ref() {
            return ascii_view(substr(
                self.spec.as_bytes(),
                self.parsed.path.begin,
                self.parsed.r#ref.begin - self.parsed.path.begin - 1,
            ));
        }
        let mut path_len = self.parsed.path.len;
        if self.has_query() {
            path_len = self.parsed.query.end() - self.parsed.path.begin;
        }
        ascii_view(substr(
            self.spec.as_bytes(),
            self.parsed.path.begin,
            path_len,
        ))
    }

    pub fn host_no_brackets_piece(&self) -> &str {
        let mut h = self.parsed.host;
        if h.len >= 2
            && self.spec.as_bytes()[h.begin as usize] == b'['
            && self.spec.as_bytes()[h.end() as usize - 1] == b']'
        {
            h.begin += 1;
            h.len -= 2;
        }
        self.component_string_view(h)
    }
}
