// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_response_info.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::net::base;

/// HttpResponseInfo belongs to the proxy socket. The parser borrows it
/// until the final response. Delegates receive only the header block.
///
/// Where the Go parser holds a pointer to the socket's field, the two share
/// an `Rc<RefCell<ResponseInfo>>`.
#[derive(Clone, Debug, Default)]
pub(super) struct ResponseInfo {
    pub(super) was_fetched_via_spdy: bool,
    pub(super) connection_info: ConnectionInfo,
    pub(super) auth_challenge: Option<base::AuthChallengeInfo>,
    pub(super) headers: Option<Rc<ResponseHeaders>>,
}
