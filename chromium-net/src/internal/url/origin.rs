// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of url/origin.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::base;
use std::io;
use std::sync::OnceLock;

/// Origin::Nonce is materialized once, on first inspection. A network key
/// may be used concurrently by the preamble getter and its connections.
#[derive(Debug, Default)]
pub struct OriginNonce {
    raw_token: OnceLock<io::Result<base::Token>>,
}

impl OriginNonce {
    pub fn new() -> OriginNonce {
        OriginNonce::default()
    }

    /// The token, or the error of the random source. Both are kept: later
    /// calls return the same result.
    pub fn token(&self) -> Result<base::Token, &io::Error> {
        match self.raw_token.get_or_init(base::create_random_token) {
            Ok(token) => Ok(*token),
            Err(err) => Err(err),
        }
    }
}
