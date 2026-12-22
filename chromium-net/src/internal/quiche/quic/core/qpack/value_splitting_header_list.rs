// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/qpack/value_splitting_header_list.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::quiche::common::{Header, HeaderBlockIterator, HttpHeaderBlock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CookieCrumbling {
    Enabled = 0,
    Disabled = 1,
}

const COOKIE_KEY: &[u8] = b"cookie";
const COOKIE_SEPARATOR: u8 = b';';
const OPTIONAL_SPACE_AFTER_COOKIE_SEPARATOR: u8 = b' ';
const NON_COOKIE_SEPARATOR: u8 = 0;

pub(super) struct ValueSplittingHeaderList<'a> {
    header_list: &'a HttpHeaderBlock,
    cookie_crumbling: CookieCrumbling,
}

pub(super) struct ValueSplittingHeaderListIterator<'a> {
    header_list: &'a HttpHeaderBlock,
    header_list_iterator: HeaderBlockIterator<'a>,
    cookie_crumbling: CookieCrumbling,
    value_start: usize,
    /// None is std::string::npos.
    value_end: Option<usize>,
    pub(super) header_field: Header,
}

impl<'a> ValueSplittingHeaderListIterator<'a> {
    fn new(
        header_list: &'a HttpHeaderBlock,
        header_list_iterator: HeaderBlockIterator<'a>,
        cookie_crumbling: CookieCrumbling,
    ) -> ValueSplittingHeaderListIterator<'a> {
        let mut it = ValueSplittingHeaderListIterator {
            header_list,
            header_list_iterator,
            cookie_crumbling,
            value_start: 0,
            value_end: Some(0),
            header_field: Header::default(),
        };
        it.update_header_field();
        it
    }

    pub(super) fn equal(&self, other: &ValueSplittingHeaderListIterator<'_>) -> bool {
        self.header_list_iterator == other.header_list_iterator && self.value_start == other.value_start
    }

    pub(super) fn next(&mut self) {
        match self.value_end {
            None => {
                self.header_list_iterator.next();
                self.value_start = 0;
            }
            Some(value_end) => self.value_start = value_end + 1,
        }
        self.update_header_field();
    }

    fn update_header_field(&mut self) {
        if self.header_list_iterator == self.header_list.end() {
            return;
        }
        let Header { name, value: original_value } = self.header_list_iterator.header();
        let remaining = &original_value[self.value_start..];
        let separator = if name == COOKIE_KEY {
            (self.cookie_crumbling == CookieCrumbling::Enabled).then_some(COOKIE_SEPARATOR)
        } else {
            Some(NON_COOKIE_SEPARATOR)
        };
        let length = separator.and_then(|separator| remaining.iter().position(|&b| b == separator));
        self.value_end = length.map(|length| self.value_start + length);
        let value = remaining[..length.unwrap_or(remaining.len())].to_vec();
        if name == COOKIE_KEY {
            if let Some(value_end) = self.value_end {
                if original_value.get(value_end + 1) == Some(&OPTIONAL_SPACE_AFTER_COOKIE_SEPARATOR) {
                    self.value_end = Some(value_end + 1);
                }
            }
        }
        self.header_field = Header { name, value };
    }
}

impl<'a> ValueSplittingHeaderList<'a> {
    pub(super) fn new(
        header_list: &'a HttpHeaderBlock,
        cookie_crumbling: CookieCrumbling,
    ) -> ValueSplittingHeaderList<'a> {
        ValueSplittingHeaderList { header_list, cookie_crumbling }
    }

    pub(super) fn begin(&self) -> ValueSplittingHeaderListIterator<'a> {
        ValueSplittingHeaderListIterator::new(self.header_list, self.header_list.begin(), self.cookie_crumbling)
    }

    pub(super) fn end(&self) -> ValueSplittingHeaderListIterator<'a> {
        ValueSplittingHeaderListIterator::new(self.header_list, self.header_list.end(), self.cookie_crumbling)
    }
}
