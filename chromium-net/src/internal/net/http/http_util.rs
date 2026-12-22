// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_util.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;

pub fn is_non_coalescing_header(name: impl AsRef<[u8]>) -> bool {
    // NOTE: "set-cookie2" headers do not support expires attributes, so we don't
    // have to list them here.
    const NON_COALESCING_HEADERS: [&[u8]; 9] = [
        b"date",
        b"expires",
        b"last-modified",
        b"location", // See bug 1050541 for details
        b"retry-after",
        b"set-cookie",
        // The format of auth-challenges mixes both space separated tokens and
        // comma separated properties, so coalescing on comma won't work.
        b"www-authenticate",
        b"proxy-authenticate",
        // STS specifies that UAs must not process any STS headers after the first
        // one.
        b"strict-transport-security",
    ];
    for header in NON_COALESCING_HEADERS {
        if base::equals_case_insensitive_ascii(name.as_ref(), header) {
            return true;
        }
    }
    false
}

pub(super) fn is_quote(c: u8) -> bool {
    c == b'"'
}

/// Proxy challenge parameters use Unquote with strict_quotes=false.
pub(super) fn unquote_impl(mut str: &[u8]) -> Option<Vec<u8>> {
    if str.is_empty() {
        return None;
    }
    // Nothing to unquote.
    if !is_quote(str[0]) {
        return None;
    }
    // No terminal quote mark.
    if str.len() < 2 || str[0] != str[str.len() - 1] {
        return None;
    }
    // Strip quotemarks
    str = &str[1..str.len() - 1];
    // Unescape quoted-pair (defined in RFC 2616 section 2.2)
    let mut prev_escape = false;
    let mut unescaped = Vec::new();
    for &c in str {
        if c == b'\\' && !prev_escape {
            prev_escape = true;
            continue;
        }
        prev_escape = false;
        unescaped.push(c);
    }
    Some(unescaped)
}

pub(super) fn unquote(str: &[u8]) -> Vec<u8> {
    match unquote_impl(str) {
        Some(result) => result,
        None => str.to_vec(),
    }
}

/// None is C++'s `std::string::npos` (Go: -1).
pub(super) fn locate_start_of_status_line(buf: &[u8]) -> Option<usize> {
    const SLOP: usize = 4;
    const HTTP_LEN: usize = 4;
    if buf.len() >= HTTP_LEN {
        let i_max = (buf.len() - HTTP_LEN).min(SLOP);
        for i in 0..=i_max {
            if base::equals_case_insensitive_ascii(&buf[i..i + HTTP_LEN], b"http") {
                return Some(i);
            }
        }
    }
    None // Not found
}

/// LocateEndOfHeadersHelper is called with accept_empty_header_list=false
/// for response headers. The proxy never parses additional HTTP/1 trailers.
pub(super) fn locate_end_of_headers(buf: &[u8], mut i: usize) -> Option<usize> {
    let mut last_c = 0u8;
    let mut was_lf = false;
    while i < buf.len() {
        let c = buf[i];
        if c == b'\n' {
            if was_lf {
                return Some(i + 1);
            }
            was_lf = true;
        } else if c != b'\r' || last_c != b'\n' {
            was_lf = false;
        }
        last_c = c;
        i += 1;
    }
    None
}

pub(super) fn index_byte(s: &[u8], c: u8) -> Option<usize> {
    s.iter().position(|&b| b == c)
}

// Helper used by AssembleRawHeaders, to check if a line is a valid header
// line that a following line segment may continue.
fn is_line_segment_continuable(line: &[u8]) -> bool {
    if line.is_empty() {
        return false;
    }
    let Some(colon) = index_byte(line, b':') else {
        return false;
    };
    let name = &line[..colon];
    // Name can't be empty.
    if name.is_empty() {
        return false;
    }
    // Can't start with LWS (this would imply the segment is a continuation)
    if httputil::is_lws(name[0]) {
        return false;
    }
    true
}

// Helper used by AssembleRawHeaders, to find the end of the status line.
fn find_status_line_end(str: &[u8]) -> usize {
    str.iter()
        .position(|&c| c == b'\r' || c == b'\n')
        .unwrap_or(str.len())
}

// Helper used by AssembleRawHeaders, to skip past leading LWS.
fn remove_leading_non_lws(str: &[u8]) -> &[u8] {
    for i in 0..str.len() {
        if !httputil::is_lws(str[i]) {
            return &str[i..];
        }
    }
    b"" // Remove everything.
}

/// AssembleRawHeaders unfolds line continuations before filtering invalid
/// field names. Raw headers use NUL delimiters and end in two NULs.
pub(super) fn assemble_raw_headers(mut input: &[u8]) -> Vec<u8> {
    let mut raw_headers = Vec::with_capacity(input.len());
    // Skip any leading slop, since the consumers of this output
    // (HttpResponseHeaders) don't deal with it.
    if let Some(status_begin_offset) = locate_start_of_status_line(input) {
        input = &input[status_begin_offset..];
    }
    // Copy the status line.
    let status_line_end = find_status_line_end(input);
    raw_headers.extend_from_slice(&input[..status_line_end]);
    input = &input[status_line_end..];
    // After the status line, every subsequent line is a header line segment.
    // Should a segment start with LWS, it is a continuation of the previous
    // line's field-value.
    let mut lines = base::StringViewTokenizer::new(input, b"\r\n");
    // This variable is true when the previous line was continuable.
    let mut prev_line_continuable = false;
    while lines.get_next() {
        let line = lines.token();
        if prev_line_continuable && httputil::is_lws(line[0]) {
            // Join continuation; reduce the leading LWS to a single SP.
            raw_headers.push(b' ');
            raw_headers.extend_from_slice(remove_leading_non_lws(line));
        } else {
            // Terminate the previous line and copy the raw data to output.
            raw_headers.push(b'\n');
            raw_headers.extend_from_slice(line);
            // Check if the current line can be continued.
            prev_line_continuable = is_line_segment_continuable(line);
        }
    }
    raw_headers.extend_from_slice(b"\n\n");
    // Use '\0' as the canonical line terminator. If the input already contained
    // any embeded '\0' characters we will strip them first to avoid interpreting
    // them as line breaks.
    raw_headers.retain(|&c| c != 0);
    for c in &mut raw_headers {
        if *c == b'\n' {
            *c = 0;
        }
    }
    raw_headers
}

/// Used to iterate over the name/value pairs of HTTP headers. The offsets
/// index the `headers` it was created with.
#[derive(Clone, Debug)]
pub(super) struct HeadersIterator<'a> {
    headers: &'a [u8],
    lines: base::StringViewTokenizer<'a>,
    pub(super) name_begin: usize,
    pub(super) name_end: usize,
    pub(super) values_begin: usize,
    pub(super) values_end: usize,
}

impl<'a> HeadersIterator<'a> {
    pub(super) fn new(headers: &'a [u8], line_delimiter: &[u8]) -> HeadersIterator<'a> {
        HeadersIterator {
            headers,
            lines: base::StringViewTokenizer::new(headers, line_delimiter),
            name_begin: 0,
            name_end: 0,
            values_begin: 0,
            values_end: 0,
        }
    }

    pub(super) fn get_next(&mut self) -> bool {
        while self.lines.get_next() {
            self.name_begin = self.lines.token_begin;
            self.values_end = self.lines.token_end;
            // Colon index, relative to start of line.
            let Some(mut colon) = index_byte(self.lines.token(), b':') else {
                continue; // skip malformed header
            };
            // Adjust colon to be relative to start of headers.
            colon += self.name_begin;
            self.name_end = colon;
            // If the name starts with LWS, it is an invalid line.
            // Leading LWS implies a line continuation, and these should have
            // already been joined by AssembleRawHeaders().
            if self.name_begin == self.name_end || httputil::is_lws(self.headers[self.name_begin]) {
                continue;
            }
            (self.name_begin, self.name_end) =
                httputil::trim_lws_offsets(self.headers, self.name_begin, self.name_end);
            if !httputil::is_token(&self.headers[self.name_begin..self.name_end]) {
                continue; // skip malformed header
            }
            self.values_begin = colon + 1;
            (self.values_begin, self.values_end) =
                httputil::trim_lws_offsets(self.headers, self.values_begin, self.values_end);
            // if we got a header name, then we are done.
            return true;
        }
        false
    }
}

/// Iterates over delimited values in an HTTP header. HTTP LWS is
/// automatically trimmed from the resulting values.
#[derive(Clone, Debug)]
pub(super) struct ValuesIterator<'a> {
    values: &'a [u8],
    ignore_empty_values: bool,
    tokenizer: base::StringViewTokenizer<'a>,
    pub(super) value_begin: usize,
    pub(super) value_end: usize,
}

impl<'a> ValuesIterator<'a> {
    pub(super) fn new(
        values: &'a [u8],
        delimiter: u8,
        ignore_empty_values: bool,
    ) -> ValuesIterator<'a> {
        let mut it = ValuesIterator {
            values,
            ignore_empty_values,
            tokenizer: base::StringViewTokenizer::new(values, &[delimiter]),
            value_begin: 0,
            value_end: 0,
        };
        it.tokenizer.quote_chars = b"\"".to_vec();
        // Could set this unconditionally, since code below has to check for empty
        // values after trimming, anyways, but may provide a minor performance
        // improvement.
        if !it.ignore_empty_values {
            it.tokenizer.return_empty_tokens = true;
        }
        it
    }

    /// Advances the iterator to the next value, if any. Returns true if there
    /// was a next value.
    pub(super) fn get_next(&mut self) -> bool {
        while self.tokenizer.get_next() {
            self.value_begin = self.tokenizer.token_begin;
            self.value_end = self.tokenizer.token_end;
            (self.value_begin, self.value_end) =
                httputil::trim_lws_offsets(self.values, self.value_begin, self.value_end);
            if !self.ignore_empty_values || self.value_begin != self.value_end {
                return true;
            }
        }
        false
    }

    pub(super) fn value(&self) -> &'a [u8] {
        &self.values[self.value_begin..self.value_end]
    }
}

/// Iterates over a delimited sequence of name-value pairs in an HTTP header.
/// Each pair consists of a token (the name), an equals sign, and either a
/// token or quoted-string (the value). Arbitrary HTTP LWS is permitted outside
/// of and between names, values, and delimiters.
#[derive(Clone, Debug)]
pub(super) struct NameValuePairsIterator<'a> {
    pub(super) props: ValuesIterator<'a>,
    pub(super) valid: bool,
    pub(super) name: &'a [u8],
    pub(super) raw_value: &'a [u8],
    pub(super) unquoted_value: Vec<u8>,
    pub(super) value_is_quoted: bool,
}

impl<'a> NameValuePairsIterator<'a> {
    /// The proxy uses the defaults Values::REQUIRED and Quotes::NOT_STRICT.
    pub(super) fn new(value: &'a [u8], delimiter: u8) -> NameValuePairsIterator<'a> {
        NameValuePairsIterator {
            props: ValuesIterator::new(value, delimiter, true),
            valid: true,
            name: b"",
            raw_value: b"",
            unquoted_value: Vec::new(),
            value_is_quoted: false,
        }
    }

    pub(super) fn name(&self) -> &'a [u8] {
        self.name
    }

    /// The value, with surrounding quotes and quoted-pairs removed.
    pub(super) fn value(&self) -> &[u8] {
        if self.value_is_quoted {
            return &self.unquoted_value;
        }
        self.raw_value
    }

    /// Advances the iterator to the next pair, if any. Returns true if there
    /// was a next pair. A malformed pair clears `valid` and must not be
    /// followed by another call.
    pub(super) fn get_next(&mut self) -> bool {
        if !self.valid {
            panic!("invalid name/value pair iterator");
        }
        // Not an error, but nothing left to do.
        if self.props.get_next() {
            // State only becomes invalid if there's another element, but parsing it
            // fails.
            self.valid = self.parse_name_value_pair(self.props.value());
            if self.valid {
                return true;
            }
        }
        // Clear all fields when returning false, regardless of whether `valid` is
        // true or not, since any populated data is no longer valid.
        self.name = b"";
        self.raw_value = b"";
        self.unquoted_value.clear();
        self.value_is_quoted = false;
        false
    }

    fn parse_name_value_pair(&mut self, name_value_pair: &'a [u8]) -> bool {
        // Scan for the equals sign.
        let equals = index_byte(name_value_pair, b'=');
        if equals == Some(0) {
            return false; // Malformed, no name
        }
        let Some(equals) = equals else {
            return false; // Malformed, no equals sign and values are required
        };
        // Make `name` everything up until the equals sign.
        self.name = httputil::trim_lws(&name_value_pair[..equals]);
        // Clear rest of state.
        self.raw_value = b"";
        self.value_is_quoted = false;
        self.unquoted_value.clear();
        // Check that no quote appears before the equals sign.
        for &c in self.name {
            if is_quote(c) {
                return false;
            }
        }
        // Value consists of everything after the equals sign, with whitespace
        // trimmed.
        self.raw_value = httputil::trim_lws(&name_value_pair[equals + 1..]);
        if self.raw_value.is_empty() {
            // Malformed; value is empty
            return false;
        }
        if is_quote(self.raw_value[0]) {
            self.value_is_quoted = true;
            // Trim surrounding quotemarks off the value
            if self.raw_value[0] != self.raw_value[self.raw_value.len() - 1]
                || self.raw_value.len() == 1
            {
                // NOTE: This is not as graceful as it sounds:
                // * quoted-pairs will no longer be unquoted
                //   (["\"hello] should give ["hello]).
                // * Does not detect when the final quote is escaped
                //   (["value\"] should give [value"])
                self.value_is_quoted = false;
                self.raw_value = &self.raw_value[1..]; // Gracefully recover from mismatching quotes.
            } else {
                self.unquoted_value = unquote(self.raw_value);
            }
        }
        true
    }
}

pub(super) fn headers_contain_multiple_copies_of_field(
    headers: &ResponseHeaders,
    field_name: impl AsRef<[u8]>,
) -> bool {
    let field_name = field_name.as_ref();
    let mut it = 0;
    let Some(field_value) = headers.enumerate_header(Some(&mut it), field_name) else {
        return false;
    };
    // There's at least one `field_name` header.  Check if there are any more
    // such headers, and if so, return true if they have different values.
    while let Some(field_value2) = headers.enumerate_header(Some(&mut it), field_name) {
        if field_value != field_value2 {
            return true;
        }
    }
    false
}
