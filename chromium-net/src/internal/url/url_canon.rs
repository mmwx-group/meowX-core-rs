// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/url_canon.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use std::ops::{Deref, DerefMut};

/// CanonOutputT's written length and buffer length are the length and the
/// capacity of the vector. The vector grows when the input size was an
/// underestimate.
///
/// The canonicalizer writes only ASCII to it, apart from the intermediate
/// output of a host that is rewritten before the function returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CanonOutput(pub Vec<u8>);

impl CanonOutput {
    pub fn new() -> CanonOutput {
        CanonOutput(Vec::new())
    }

    pub fn with_capacity(capacity: usize) -> CanonOutput {
        CanonOutput(Vec::with_capacity(capacity))
    }

    pub(super) fn push_back(&mut self, ch: u8) {
        self.0.push(ch);
    }

    pub(super) fn append(&mut self, s: &[u8]) {
        self.0.extend_from_slice(s);
    }

    pub(super) fn reserve_size_if_needed(&mut self, estimated_size: usize) {
        if estimated_size > self.0.capacity() {
            self.0.reserve_exact(estimated_size + 8 - self.0.len());
        }
    }

    pub(super) fn insert(&mut self, pos: usize, s: &[u8]) {
        self.0.splice(pos..pos, s.iter().copied());
    }
}

impl Deref for CanonOutput {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl DerefMut for CanonOutput {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

/// The default value is the zero value of the Go struct.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CanonHostInfo {
    pub family: HostFamily,
    pub(super) num_ipv4_components: i32,
    pub out_host: Component,
    pub(super) address: [u8; 16],
}

impl CanonHostInfo {
    pub fn is_ip_address(&self) -> bool {
        self.family == HostFamily::IPv4 || self.family == HostFamily::IPv6
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HostFamily {
    #[default]
    Neutral,
    Broken,
    IPv4,
    IPv6,
}

impl CanonHostInfo {
    pub(super) fn address_length(&self) -> usize {
        if self.family == HostFamily::IPv4 {
            return 4;
        }
        if self.family == HostFamily::IPv6 {
            return 16;
        }
        0
    }

    pub fn address_span(&self) -> &[u8] {
        &self.address[..self.address_length()]
    }
}

// A component without a source is unchanged.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct UrlComponentSource<'a> {
    pub(super) scheme: Option<&'a [u8]>,
    pub(super) username: Option<&'a [u8]>,
    pub(super) password: Option<&'a [u8]>,
    pub(super) host: Option<&'a [u8]>,
    pub(super) port: Option<&'a [u8]>,
    pub(super) path: Option<&'a [u8]>,
    pub(super) query: Option<&'a [u8]>,
    pub(super) r#ref: Option<&'a [u8]>,
}

impl<'a> UrlComponentSource<'a> {
    pub(super) fn new(spec: &'a [u8]) -> UrlComponentSource<'a> {
        UrlComponentSource {
            scheme: Some(spec),
            username: Some(spec),
            password: Some(spec),
            host: Some(spec),
            port: Some(spec),
            path: Some(spec),
            query: Some(spec),
            r#ref: Some(spec),
        }
    }
}

/// Replacements distinguishes an unchanged component (no source) from
/// a cleared component (present source, invalid range).
///
/// The default value changes nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Replacements<'a> {
    pub(super) sources: UrlComponentSource<'a>,
    pub(super) components: Parsed,
}

// The view of a component that has no source is that of an empty string.
// The canonicalizer reads the views of a complete set of sources only.
fn source_or_empty<'a>(source: Option<&'a [u8]>) -> &'a [u8] {
    source.unwrap_or(EMPTY_C_STRING)
}

impl<'a> Replacements<'a> {
    pub(super) fn new(spec: &'a [u8], parsed: Parsed) -> Replacements<'a> {
        Replacements {
            sources: UrlComponentSource::new(spec),
            components: parsed,
        }
    }

    pub(super) fn maybe_scheme(&self) -> Option<&'a [u8]> {
        self.components
            .scheme
            .maybe_as_view_on(source_or_empty(self.sources.scheme))
    }

    pub(super) fn set_username(&mut self, s: &'a [u8], comp: Component) {
        self.sources.username = Some(s);
        self.components.username = comp;
    }

    pub fn clear_username(&mut self) {
        self.sources.username = Some(self.placeholder());
        self.components.username.reset();
    }

    pub(super) fn maybe_username(&self) -> Option<&'a [u8]> {
        self.components
            .username
            .maybe_as_view_on(source_or_empty(self.sources.username))
    }

    pub(super) fn set_password(&mut self, s: &'a [u8], comp: Component) {
        self.sources.password = Some(s);
        self.components.password = comp;
    }

    pub fn clear_password(&mut self) {
        self.sources.password = Some(self.placeholder());
        self.components.password.reset();
    }

    pub(super) fn maybe_password(&self) -> Option<&'a [u8]> {
        self.components
            .password
            .maybe_as_view_on(source_or_empty(self.sources.password))
    }

    pub(super) fn set_host(&mut self, s: &'a [u8], comp: Component) {
        self.sources.host = Some(s);
        self.components.host = comp;
    }

    pub(super) fn spec_until_host_or_empty(&self) -> &'a [u8] {
        if self.components.host.is_valid() {
            return &source_or_empty(self.sources.host)[..self.components.host.end() as usize];
        }
        b""
    }

    pub(super) fn set_port(&mut self, s: &'a [u8], comp: Component) {
        self.sources.port = Some(s);
        self.components.port = comp;
    }

    pub(super) fn maybe_port(&self) -> Option<&'a [u8]> {
        self.components
            .port
            .maybe_as_view_on(source_or_empty(self.sources.port))
    }

    pub(super) fn set_path(&mut self, s: &'a [u8], comp: Component) {
        self.sources.path = Some(s);
        self.components.path = comp;
    }

    pub(super) fn maybe_path(&self) -> Option<&'a [u8]> {
        self.components
            .path
            .maybe_as_view_on(source_or_empty(self.sources.path))
    }

    pub(super) fn set_query(&mut self, s: &'a [u8], comp: Component) {
        self.sources.query = Some(s);
        self.components.query = comp;
    }

    pub(super) fn maybe_query(&self) -> Option<&'a [u8]> {
        self.components
            .query
            .maybe_as_view_on(source_or_empty(self.sources.query))
    }

    pub(super) fn set_ref(&mut self, s: &'a [u8], comp: Component) {
        self.sources.r#ref = Some(s);
        self.components.r#ref = comp;
    }

    pub fn clear_ref(&mut self) {
        self.sources.r#ref = Some(self.placeholder());
        self.components.r#ref.reset();
    }

    pub(super) fn maybe_ref(&self) -> Option<&'a [u8]> {
        self.components
            .r#ref
            .maybe_as_view_on(source_or_empty(self.sources.r#ref))
    }

    pub(super) fn placeholder(&self) -> &'static [u8] {
        EMPTY_C_STRING
    }
}

// As in Replacements::Placeholder, all cleared components share one
// present, empty source. Sources are immutable views.
pub(super) const EMPTY_C_STRING: &[u8] = b"";
