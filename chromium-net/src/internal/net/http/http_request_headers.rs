// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_request_headers.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;

/// A field line. The value is only checked for NUL, CR and LF, so both parts
/// are byte strings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl Header {
    pub fn new(name: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Header {
        Header {
            name: name.as_ref().to_vec(),
            value: value.as_ref().to_vec(),
        }
    }
}

pub(super) struct RequestHeadersIterator<'a> {
    started: bool,
    headers: &'a RequestHeaders,
    curr: usize,
    end: usize,
}

impl<'a> RequestHeadersIterator<'a> {
    pub(super) fn new(headers: &'a RequestHeaders) -> RequestHeadersIterator<'a> {
        RequestHeadersIterator {
            started: false,
            headers,
            curr: 0,
            end: headers.0.len(),
        }
    }

    /// Advances the iterator to the next header, if any.  Returns true if there
    /// was a next header.  Use name() and value() methods to access the resultant
    /// header name and value.
    pub(super) fn get_next(&mut self) -> bool {
        if !self.started {
            self.started = true;
            return self.curr != self.end;
        }
        if self.curr == self.end {
            return false;
        }
        self.curr += 1;
        self.curr != self.end
    }

    pub(super) fn name(&self) -> &'a [u8] {
        &self.headers.0[self.curr].name
    }

    pub(super) fn value(&self) -> &'a [u8] {
        &self.headers.0[self.curr].value
    }
}

/// The name C++ gives to this class.
pub type HttpRequestHeaders = RequestHeaders;

/// RequestHeaders uses the HttpRequestHeaders vector. Overwriting a value
/// retains the position and spelling of the first occurrence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestHeaders(pub Vec<Header>);

impl RequestHeaders {
    pub fn new() -> RequestHeaders {
        RequestHeaders::default()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn has_header(&self, key: impl AsRef<[u8]>) -> bool {
        self.find_header(key.as_ref()).is_some()
    }

    /// Covers both of C++'s GetHeader and GetHeaderView.
    pub fn get_header(&self, key: impl AsRef<[u8]>) -> Option<&[u8]> {
        let it = self.find_header(key.as_ref())?;
        Some(&self.0[it].value)
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn set_header(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        let (key, value) = (key.as_ref(), value.as_ref());
        if !httputil::is_valid_header_name(key) {
            panic!("invalid HTTP header name");
        }
        if !httputil::is_valid_header_value(value) {
            panic!("invalid HTTP header value");
        }
        self.set_header_internal(key, value);
    }

    pub fn remove_header(&mut self, key: impl AsRef<[u8]>) {
        if let Some(it) = self.find_header(key.as_ref()) {
            self.0.remove(it);
        }
    }

    pub fn add_header_from_string(&mut self, header_line: impl AsRef<[u8]>) {
        let header_line = header_line.as_ref();
        let Some(key_end_index) = index_byte(header_line, b':') else {
            return;
        };
        if key_end_index == 0 {
            return;
        }
        let header_key = &header_line[..key_end_index];
        if !httputil::is_valid_header_name(header_key) {
            return;
        }
        let value_index = key_end_index + 1;
        if value_index < header_line.len() {
            let mut header_value = &header_line[value_index..];
            header_value = httputil::trim_lws(header_value);
            if !httputil::is_valid_header_value(header_value) {
                return;
            }
            self.set_header(header_key, header_value);
        } else if value_index == header_line.len() {
            self.set_header(header_key, b"");
        } else {
            panic!("invalid HTTP header value offset");
        }
    }

    pub fn add_headers_from_string(&mut self, headers: impl AsRef<[u8]>) {
        for header in base::split_string_piece_using_substr(
            headers.as_ref(),
            b"\r\n",
            base::WhitespaceHandling::TrimWhitespace,
            base::SplitResult::SplitWantNonempty,
        ) {
            self.add_header_from_string(header);
        }
    }

    pub fn merge_from(&mut self, other: &RequestHeaders) {
        for f in &other.0 {
            self.set_header(&f.name, &f.value);
        }
    }

    /// Serializes HttpRequestHeaders to a string representation.  Joins all the
    /// header keys and values with ": ", and inserts "\r\n" between each header
    /// line, and adds the trailing "\r\n".
    pub fn to_string(&self) -> Vec<u8> {
        const COLON: &[u8] = b": ";
        const CR_NL: &[u8] = b"\r\n";
        let expected_size = self.0.len() * 4 + 1;
        let mut pieces: Vec<&[u8]> = Vec::with_capacity(expected_size);
        for header in &self.0 {
            pieces.extend([&header.name[..], COLON, &header.value[..], CR_NL]);
        }
        pieces.push(CR_NL);
        if pieces.len() != expected_size {
            panic!("invalid number of HTTP request header pieces");
        }
        base::str_cat(&pieces)
    }

    pub(super) fn find_header(&self, key: &[u8]) -> Option<usize> {
        self.0
            .iter()
            .position(|header| base::equals_case_insensitive_ascii(key, &header.name))
    }

    pub(super) fn set_header_internal(&mut self, key: &[u8], value: &[u8]) {
        if let Some(it) = self.find_header(key) {
            self.0[it].value = value.to_vec();
        } else {
            self.0.push(Header::new(key, value));
        }
    }
}
