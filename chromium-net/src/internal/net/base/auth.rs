// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/auth.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::url;

/// `challenge` is the raw challenge text of the response header, so it is a
/// byte string. The other strings are ASCII or UTF-8 by construction: the
/// scheme name, the realm after conversion to UTF-8 and a canonical URL path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthChallengeInfo {
    pub is_proxy: bool,
    pub challenger: url::SchemeHostPort,
    pub scheme: String,
    pub realm: String,
    pub challenge: Vec<u8>,
    pub path: String,
}

impl AuthChallengeInfo {
    pub fn matches_except_path(&self, other: &AuthChallengeInfo) -> bool {
        self.is_proxy == other.is_proxy
            && self.challenger == other.challenger
            && self.scheme == other.scheme
            && self.realm == other.realm
            && self.challenge == other.challenge
    }
}

/// `username` and `password` return the stored UTF-16 code units as read-only views.
#[derive(Clone, Debug, Default)]
pub struct AuthCredentials {
    username: Vec<u16>,
    password: Vec<u16>,
}

impl AuthCredentials {
    pub fn new(username: &[u16], password: &[u16]) -> AuthCredentials {
        AuthCredentials {
            username: username.to_vec(),
            password: password.to_vec(),
        }
    }

    pub fn set(&mut self, username: &[u16], password: &[u16]) {
        self.username = username.to_vec();
        self.password = password.to_vec();
    }

    pub fn equals(&self, other: &AuthCredentials) -> bool {
        equal_utf16(&self.username, &other.username) && equal_utf16(&self.password, &other.password)
    }

    pub fn empty(&self) -> bool {
        self.username.is_empty() && self.password.is_empty()
    }

    pub fn username(&self) -> &[u16] {
        &self.username
    }

    pub fn password(&self) -> &[u16] {
        &self.password
    }
}

pub(super) fn equal_utf16(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (i, &c) in a.iter().enumerate() {
        if b[i] != c {
            return false;
        }
    }
    true
}
