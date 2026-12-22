// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/third_party/mozilla/url_parse.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParserMode {
    SpecialURL,
    NonSpecialURL,
}

/// A missing component has length -1. An empty query or fragment still
/// has a position in the URL and is distinct from an absent component.
///
/// `begin` and `len` are the `int` members of the C++ struct. The default
/// value is the zero value of the Go struct, an empty component at offset
/// 0, and not the missing component of the C++ default constructor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Component {
    pub begin: i32,
    pub len: i32,
}

impl Component {
    pub fn new(begin: i32, len: i32) -> Component {
        Component { begin, len }
    }

    pub fn end(self) -> i32 {
        self.begin + self.len
    }

    pub fn is_valid(self) -> bool {
        self.len >= 0
    }

    pub fn is_empty(self) -> bool {
        self.len <= 0
    }

    pub fn is_nonempty(self) -> bool {
        self.len > 0
    }

    pub(super) fn reset(&mut self) {
        self.begin = 0;
        self.len = -1;
    }

    pub fn as_view_on(self, source: &[u8]) -> &[u8] {
        substr(source, self.begin, self.len)
    }

    pub(super) fn maybe_as_view_on(self, source: &[u8]) -> Option<&[u8]> {
        if !self.is_valid() {
            return None;
        }
        Some(substr(source, self.begin, self.len))
    }
}

// string_view::substr rejects an invalid start but limits the count to
// the remaining bytes. A missing length (-1) converts to size_t(-1).
pub(super) fn substr(source: &[u8], pos: i32, count: i32) -> &[u8] {
    let view = &source[pos as usize..];
    if (count as usize) < view.len() {
        return &view[..count as usize];
    }
    view
}

pub(super) fn make_range(begin: i32, end: i32) -> Component {
    Component::new(begin, end - begin)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ComponentType {
    ComponentScheme,
    ComponentUsername,
    ComponentPassword,
    ComponentHost,
    ComponentPort,
    ComponentPath,
    ComponentQuery,
    ComponentRef,
}

/// The default value is the zero value of the Go struct: every component is
/// empty at offset 0. `Parsed::new` gives the missing components of the C++
/// default constructor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Parsed {
    pub(super) scheme: Component,
    pub(super) username: Component,
    pub(super) password: Component,
    pub(super) host: Component,
    pub(super) port: Component,
    pub(super) path: Component,
    pub(super) query: Component,
    pub(super) r#ref: Component,
    pub(super) potentially_dangling_markup: bool,
    pub(super) has_opaque_path: bool,
}

pub const PORT_UNSPECIFIED: i32 = -1;
pub const PORT_INVALID: i32 = -2;
