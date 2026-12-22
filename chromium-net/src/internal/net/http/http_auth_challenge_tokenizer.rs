// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_auth_challenge_tokenizer.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::base;

/// `challenge` and `params` are views of the header value. `scheme` is the
/// lower case copy of its first token. All three are bytes from the network.
#[derive(Clone, Debug)]
pub(super) struct AuthChallengeTokenizer<'a> {
    pub(super) challenge: &'a [u8],
    pub(super) params: &'a [u8],
    pub(super) scheme: Vec<u8>,
}

pub(super) fn tokenize_challenge(challenge: &[u8]) -> AuthChallengeTokenizer<'_> {
    let mut t = AuthChallengeTokenizer {
        challenge,
        params: b"",
        scheme: Vec::new(),
    };
    t.init(challenge);
    t
}

impl<'a> AuthChallengeTokenizer<'a> {
    pub(super) fn param_pairs(&self) -> NameValuePairsIterator<'a> {
        NameValuePairsIterator::new(self.params, b',')
    }

    pub(super) fn base64_param(&self) -> &'a [u8] {
        // Strip off any padding.
        // (See https://bugzilla.mozilla.org/show_bug.cgi?id=230351.)
        //
        // Our base64 decoder requires that the length be a multiple of 4.
        let mut encoded_length = self.params.len();
        while encoded_length > 0
            && encoded_length % 4 != 0
            && self.params[encoded_length - 1] == b'='
        {
            encoded_length -= 1;
        }
        &self.params[..encoded_length]
    }

    pub(super) fn init(&mut self, challenge: &'a [u8]) {
        // The first space-separated token is the auth-scheme.
        // NOTE: we are more permissive than RFC 2617 which says auth-scheme
        // is separated by 1*SP.
        let mut tok = base::StringViewTokenizer::new(challenge, b" \t");
        if !tok.get_next() {
            // Default param and scheme iterators provide empty strings
            return;
        }
        // Save the scheme's position.
        self.scheme = base::lower_ascii(tok.token());
        self.params = httputil::trim_lws(&challenge[tok.token_end..]);
    }
}
