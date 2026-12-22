// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_proxy_client_socket.cc (pending headers) in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::net::base;

/// The error of a socket whose CONNECT was refused after Fast Open. Go joins
/// ERR_SOCKET_NOT_CONNECTED with the cause; one code is left here, and the
/// cause says more.
pub(super) fn disconnected_error(err: i32) -> i32 {
    if err == base::OK {
        return base::ERR_SOCKET_NOT_CONNECTED;
    }
    err
}
