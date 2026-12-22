// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_session_alias_key.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::url::SchemeHostPort;

/// The resolution destination and the server identity in the session key
/// are constructed separately even for a direct connection to a proxy.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionAliasKey {
    pub destination: SchemeHostPort,
    pub session_key: SessionKey,
}
