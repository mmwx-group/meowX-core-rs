// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_request_info.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::url;

/// HttpRequestInfo fields passed to CreateSpdyHeadersFromHttpRequest.
#[derive(Clone, Debug, Default)]
pub(super) struct RequestInfo {
    pub(super) url: url::GURL,
    pub(super) method: String,
    pub(super) extra_headers: RequestHeaders,
}
