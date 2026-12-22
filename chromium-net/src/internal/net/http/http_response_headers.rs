// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_response_headers.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::HashSet;

use super::*;
use crate::internal::base;

fn has_embedded_nulls(str: &[u8]) -> bool {
    index_byte(str, 0).is_some()
}

fn check_does_not_have_embedded_nulls(str: &[u8]) {
    if has_embedded_nulls(str) {
        panic!("embedded NUL in HTTP status");
    }
}

fn remove_leading_spaces(s: &mut &[u8]) {
    while let [b' ', rest @ ..] = *s {
        *s = rest;
    }
}

// Parses `status` for response code and status text. Returns the response code,
// and appends the response code and trimmed status text preceded by a space to
// `append_to`. For example, given the input " 404 Not found " would return 404
// and append " 404 Not found" to `append_to`. The odd calling convention is
// necessary to avoid extra copies in the implementation of
// HttpResponseHeaders::ParseStatusLine().
fn parse_status(mut status: &[u8], append_to: &mut Vec<u8>) -> i32 {
    // Skip whitespace. Tabs are not skipped, for backwards compatibility.
    remove_leading_spaces(&mut status);
    let mut first_non_digit = 0;
    while first_non_digit < status.len() && base::is_ascii_digit(status[first_non_digit]) {
        first_non_digit += 1;
    }
    if first_non_digit == 0 {
        append_to.extend_from_slice(b" 200");
        return 200;
    }
    append_to.push(b' ');
    append_to.extend_from_slice(&status[..first_non_digit]);
    // Oversized status codes use the saturated value even on overflow.
    let (response_code, _) = base::string_to_int(&status[..first_non_digit]);
    status = &status[first_non_digit..];
    // Skip whitespace. Tabs are not skipped, as before.
    remove_leading_spaces(&mut status);
    // Trim trailing whitespace. Tabs are not trimmed.
    while let [rest @ .., b' '] = status {
        status = rest;
    }
    if status.is_empty() {
        return response_code;
    }
    check_does_not_have_embedded_nulls(status);
    append_to.push(b' ');
    append_to.extend_from_slice(status);
    response_code
}

#[derive(Clone, Copy, Debug)]
struct ParsedHeader {
    name_begin: usize,
    name_end: usize,
    value_begin: usize,
    value_end: usize,
}

impl ParsedHeader {
    /// A continuation holds another comma-separated value of its previous field.
    fn is_continuation(&self) -> bool {
        self.name_begin == self.name_end
    }
}

/// The name C++ gives to this class.
pub type HttpResponseHeaders = ResponseHeaders;

/// ResponseHeaders keeps the raw bytes received from the network, with NUL as
/// the line terminator, and the offsets of the fields in them. Only the status
/// line is normalized.
///
/// It is shared as `Rc<ResponseHeaders>` once it has been parsed.
#[derive(Clone, Debug)]
pub struct ResponseHeaders {
    parsed: Vec<ParsedHeader>,
    raw_headers: Vec<u8>,
    pub status_code: i32,
    pub version: Version,
    /// The length of the status line at the start of `raw_headers`.
    status_line_len: usize,
}

/// HttpResponseHeaders(raw_input). The input has the format produced by
/// assemble_raw_headers.
pub(super) fn parse_raw_headers(raw_input: impl AsRef<[u8]>) -> ResponseHeaders {
    let mut h = ResponseHeaders {
        parsed: Vec::new(),
        raw_headers: Vec::new(),
        status_code: -1,
        version: Version::default(),
        status_line_len: 0,
    };
    h.parse(raw_input.as_ref());
    h
}

/// HttpResponseHeaders::TryToCreate. None if the header block has embedded
/// NULs or is larger than C++'s int.
pub(super) fn try_to_create(input: impl AsRef<[u8]>) -> Option<ResponseHeaders> {
    let input = input.as_ref();
    if has_embedded_nulls(input) || input.len() > i32::MAX as usize {
        return None;
    }
    Some(parse_raw_headers(assemble_raw_headers(input)))
}

impl ResponseHeaders {
    /// GetStatusLine, a view of the raw headers.
    pub fn status_line(&self) -> &[u8] {
        &self.raw_headers[..self.status_line_len]
    }

    pub(super) fn raw_headers(&self) -> &[u8] {
        &self.raw_headers
    }

    fn merge_with_headers(&mut self, raw_headers: &[u8], headers_to_remove: &HashSet<Vec<u8>>) {
        let mut merged = Vec::with_capacity(self.raw_headers.len());
        merged.extend_from_slice(raw_headers);
        let mut i = 0;
        while i < self.parsed.len() {
            // Locate the start of the next header.
            let mut k = i + 1;
            while k < self.parsed.len() && self.parsed[k].is_continuation() {
                k += 1;
            }
            k -= 1;
            let name = base::lower_ascii(self.header_name(self.parsed[i]));
            if !headers_to_remove.contains(&name) {
                // It's ok to preserve this header in the final result.
                merged.extend_from_slice(
                    self.subrange(self.parsed[i].name_begin, self.parsed[k].value_end),
                );
                merged.push(0);
            }
            i = k;
            i += 1;
        }
        merged.push(0);
        // Make this object hold the new data.
        self.raw_headers.clear();
        self.parsed.clear();
        self.parse(&merged);
    }

    /// Removes all instances of the named headers. The holder of an
    /// `Rc<ResponseHeaders>` uses `Rc::make_mut`.
    pub(super) fn remove_headers(&mut self, header_names: &[impl AsRef<[u8]>]) {
        // Copy up to the null byte.  This just copies the status line.
        let mut new_raw_headers = self.status_line().to_vec();
        new_raw_headers.push(0);
        let mut to_remove = HashSet::with_capacity(header_names.len());
        for header_name in header_names {
            to_remove.insert(base::lower_ascii(header_name.as_ref()));
        }
        self.merge_with_headers(&new_raw_headers, &to_remove);
    }

    fn parse(&mut self, raw_input: &[u8]) {
        let mut raw_headers = Vec::with_capacity(raw_input.len());
        let line_end = index_byte(raw_input, 0);
        // has_headers = true, if there is any data following the status line.
        // Used by ParseStatusLine() to decide if a HTTP/0.9 is really a HTTP/1.0.
        let has_headers = match line_end {
            Some(line_end) => line_end + 1 != raw_input.len() && raw_input[line_end + 1] != 0,
            None => false,
        };
        let status_line = &raw_input[..line_end.unwrap_or(raw_input.len())];
        // ParseStatusLine adds a normalized status line to raw_headers
        self.parse_status_line(status_line, has_headers, &mut raw_headers);
        raw_headers.push(0); // Terminate status line with a null.
        let Some(line_end) = line_end else {
            raw_headers.push(0); // Ensure the headers end with a double null.
            self.status_line_len = raw_headers.len() - 2;
            self.raw_headers = raw_headers;
            return;
        };
        // Length of the written status line, including the terminating null byte.
        let status_line_len = raw_headers.len();
        // Now, we add the rest of the raw headers to `raw_headers`, and begin
        // parsing it (to populate our `parsed` vector).
        raw_headers.extend_from_slice(&raw_input[line_end + 1..]);
        // Ensure the headers end with a double null.
        while !raw_headers.ends_with(b"\x00\x00") {
            raw_headers.push(0);
        }
        self.raw_headers = raw_headers;
        self.status_line_len = status_line_len - 1;
        let ResponseHeaders {
            parsed,
            raw_headers,
            ..
        } = self;
        let mut headers = HeadersIterator::new(&raw_headers[status_line_len..], b"\x00");
        while headers.get_next() {
            add_header(
                parsed,
                raw_headers,
                status_line_len + headers.name_begin,
                status_line_len + headers.name_end,
                status_line_len + headers.values_begin,
                status_line_len + headers.values_end,
            );
        }
    }

    /// Fetches the "normalized" value of a single header, where all values for
    /// the header name are separated by commas. This will be the sequence of
    /// strings that would be returned from repeatedly calling EnumerateHeader,
    /// joined by the string ", ".
    pub fn get_normalized_header(&self, name: impl AsRef<[u8]>) -> Option<Vec<u8>> {
        let name = name.as_ref();
        let mut value = Vec::new();
        let mut found = false;
        let mut i = 0;
        while i < self.parsed.len() {
            i = match self.find_header(i, name) {
                Some(i) => i,
                None => break,
            };
            if found {
                value.extend_from_slice(b", ");
            } else {
                found = true;
            }
            let value_begin = self.parsed[i].value_begin;
            let mut value_end = self.parsed[i].value_end;
            i += 1;
            while i < self.parsed.len() && self.parsed[i].is_continuation() {
                value_end = self.parsed[i].value_end;
                i += 1;
            }
            value.extend_from_slice(self.subrange(value_begin, value_end));
        }
        found.then_some(value)
    }

    /// Enumerate the "lines" of the response headers as (name, value). This
    /// skips over the status line. Start with `*iter == 0`.
    pub(super) fn enumerate_header_lines(&self, iter: &mut usize) -> Option<(&[u8], &[u8])> {
        let mut i = *iter;
        if i == self.parsed.len() {
            return None;
        }
        let name = self.header_name(self.parsed[i]);
        let value_begin = self.parsed[i].value_begin;
        let mut value_end = self.parsed[i].value_end;
        i += 1;
        while i < self.parsed.len() && self.parsed[i].is_continuation() {
            value_end = self.parsed[i].value_end;
            i += 1;
        }
        *iter = i;
        Some((name, self.subrange(value_begin, value_end)))
    }

    /// Enumerate the values of the specified header.   If you are only interested
    /// in the first header, then you can pass None for the 'iter' parameter.
    /// Otherwise, to iterate across all values for the specified header,
    /// initialize a 'usize' variable to 0 and pass it by address to
    /// EnumerateHeader. Note that a header might have an empty value, so be sure
    /// to check the return value of EnumerateHeader.
    ///
    /// Unless a header is explicitly marked as non-coalescing (see
    /// is_non_coalescing_header), headers that contain comma-separated lists are
    /// treated "as if" they had been sent as distinct headers.
    pub fn enumerate_header(
        &self,
        iter: Option<&mut usize>,
        name: impl AsRef<[u8]>,
    ) -> Option<&[u8]> {
        let name = name.as_ref();
        let i = match iter.as_deref() {
            None | Some(0) => self.find_header(0, name),
            Some(&i) => {
                if i >= self.parsed.len() {
                    None
                } else if !self.parsed[i].is_continuation() {
                    self.find_header(i, name)
                } else {
                    Some(i)
                }
            }
        };
        let i = i?;
        if let Some(iter) = iter {
            *iter = i + 1;
        }
        Some(self.header_value(self.parsed[i]))
    }

    /// Returns true if the response contains the specified header-value pair.
    /// Both name and value are compared case insensitively.
    pub fn has_header_value(&self, name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> bool {
        let (name, value) = (name.as_ref(), value.as_ref());
        let mut iter = 0;
        while let Some(current) = self.enumerate_header(Some(&mut iter), name) {
            if base::equals_case_insensitive_ascii(value, current) {
                return true;
            }
        }
        false
    }

    /// Returns true if the response contains the specified header.
    /// The name is compared case insensitively.
    pub fn has_header(&self, name: impl AsRef<[u8]>) -> bool {
        self.find_header(0, name.as_ref()).is_some()
    }

    fn parse_status_line(&mut self, line: &[u8], has_headers: bool, raw_headers: &mut Vec<u8>) {
        // Extract the version number
        let parsed_http_version = parse_version(line);
        // Clamp the version number to one of: {0.9, 1.0, 1.1, 2.0}
        if parsed_http_version == Version::HTTP09 && !has_headers {
            self.version = Version::HTTP09;
            raw_headers.extend_from_slice(b"HTTP/0.9");
        } else if parsed_http_version == Version::HTTP20 {
            self.version = Version::HTTP20;
            raw_headers.extend_from_slice(b"HTTP/2.0");
        } else if parsed_http_version >= Version::HTTP11 {
            self.version = Version::HTTP11;
            raw_headers.extend_from_slice(b"HTTP/1.1");
        } else {
            // Treat everything else like HTTP 1.0
            self.version = Version::HTTP10;
            raw_headers.extend_from_slice(b"HTTP/1.0");
        }
        let Some(space) = index_byte(line, b' ') else {
            raw_headers.extend_from_slice(b" 200 OK");
            self.status_code = 200;
            return;
        };
        self.status_code = parse_status(&line[space + 1..], raw_headers);
    }

    fn find_header(&self, from: usize, search: &[u8]) -> Option<usize> {
        for i in from..self.parsed.len() {
            if self.parsed[i].is_continuation() {
                continue;
            }
            let name = self.header_name(self.parsed[i]);
            if base::equals_case_insensitive_ascii(search, name) {
                return Some(i);
            }
        }
        None
    }

    fn subrange(&self, begin: usize, end: usize) -> &[u8] {
        &self.raw_headers[begin..end]
    }

    fn header_name(&self, p: ParsedHeader) -> &[u8] {
        self.subrange(p.name_begin, p.name_end)
    }

    fn header_value(&self, p: ParsedHeader) -> &[u8] {
        self.subrange(p.value_begin, p.value_end)
    }

    /// Returns true if this response indicates that the connection can be kept
    /// alive.
    pub fn is_keep_alive(&self) -> bool {
        // NOTE: It is perhaps risky to assume that a Proxy-Connection header is
        // meaningful when we don't know that this response was from a proxy, but
        // Mozilla also does this, so we'll do the same.
        const CONNECTION_HEADERS: [&str; 2] = ["connection", "proxy-connection"];
        struct KeepAliveToken {
            token: &'static [u8],
            keep_alive: bool,
        }
        const KEEP_ALIVE_TOKENS: [KeepAliveToken; 2] = [
            KeepAliveToken {
                token: b"keep-alive",
                keep_alive: true,
            },
            KeepAliveToken {
                token: b"close",
                keep_alive: false,
            },
        ];
        if self.version < Version::HTTP10 {
            return false;
        }
        for header in CONNECTION_HEADERS {
            let mut iterator = 0;
            while let Some(token) = self.enumerate_header(Some(&mut iterator), header) {
                for entry in &KEEP_ALIVE_TOKENS {
                    if base::equals_case_insensitive_ascii(token, entry.token) {
                        return entry.keep_alive;
                    }
                }
            }
        }
        self.version != Version::HTTP10
    }

    /// Extracts the value of the Content-Length header or None if there is no
    /// such header in the response, or if it is negative or malformed.
    pub fn get_content_length(&self) -> Option<i64> {
        // The stream parser consumes a signed int64. GetInt64HeaderValue
        // has already excluded negative sizes before ByteSize construction.
        self.get_int64_header_value("content-length")
    }

    pub(super) fn get_int64_header_value(&self, header: impl AsRef<[u8]>) -> Option<i64> {
        let mut iter = 0;
        let value = self.enumerate_header(Some(&mut iter), header)?;
        if value.is_empty() {
            return None;
        }
        if value[0] == b'+' {
            return None;
        }
        let (result, valid) = base::string_to_int64(value);
        if !valid || result < 0 {
            return None;
        }
        Some(result)
    }

    /// Returns true if the response is chunk-encoded.
    pub fn is_chunk_encoded(&self) -> bool {
        // Ignore spurious chunked responses from HTTP/1.0 servers and proxies.
        self.version >= Version::HTTP11 && self.has_header_value("Transfer-Encoding", "chunked")
    }
}

fn parse_version(line: &[u8]) -> Version {
    let mut p = 0;
    // RFC9112 Section 2.3:
    // HTTP-version  = HTTP-name "/" DIGIT "." DIGIT
    // HTTP-name     = %s"HTTP"
    if !base::starts_with_case_insensitive_ascii(line, b"http") {
        return Version::default();
    }
    p += 4;
    if p >= line.len() || line[p] != b'/' {
        return Version::default();
    }
    let Some(dot) = index_byte(&line[p..], b'.') else {
        return Version::default();
    };
    if p + dot + 1 == line.len() {
        return Version::default();
    }
    let mut dot = dot + p;
    p += 1; // from / to first digit.
    dot += 1; // from . to second digit.
    if !(base::is_ascii_digit(line[p]) && base::is_ascii_digit(line[dot])) {
        return Version::default();
    }
    let major = (line[p] - b'0') as u16;
    let minor = (line[dot] - b'0') as u16;
    Version::new(major, minor)
}

// Parse always uses ContainsCommas::kMaybe. The response builder is
// disabled for the proxy client.
//
// A method in Go and C++. Here the caller's iterator borrows the raw headers,
// so this takes the two fields it touches.
fn add_header(
    parsed: &mut Vec<ParsedHeader>,
    raw_headers: &[u8],
    mut name_begin: usize,
    mut name_end: usize,
    values_begin: usize,
    values_end: usize,
) {
    // If the header can be coalesced, then we should split it up.
    if values_begin == values_end || is_non_coalescing_header(&raw_headers[name_begin..name_end]) {
        parsed.push(ParsedHeader {
            name_begin,
            name_end,
            value_begin: values_begin,
            value_end: values_end,
        });
    } else {
        let values = &raw_headers[values_begin..values_end];
        let mut it = ValuesIterator::new(values, b',', false);
        while it.get_next() {
            let value_begin = values_begin + it.value_begin;
            let value_end = values_begin + it.value_end;
            parsed.push(ParsedHeader {
                name_begin,
                name_end,
                value_begin,
                value_end,
            });
            // clobber these so that subsequent values are treated as continuations
            (name_begin, name_end) = (values_end, values_end);
        }
    }
}
