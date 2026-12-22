// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/ssl/ssl_connection_status_flags.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

const SSL_CONNECTION_CIPHER_SUITE_MASK: i32 = 0xffff;
pub const CONNECTION_VERSION_SHIFT: i32 = 20;
pub const CONNECTION_VERSION_MASK: i32 = 7;

pub type Version = i32;

pub const CONNECTION_VERSION_UNKNOWN: Version = 0;
pub const CONNECTION_VERSION_SSL2: Version = 1;
pub const CONNECTION_VERSION_SSL3: Version = 2;
pub const CONNECTION_VERSION_TLS1: Version = 3;
pub const CONNECTION_VERSION_TLS11: Version = 4;
pub const CONNECTION_VERSION_TLS12: Version = 5;
pub const CONNECTION_VERSION_TLS13: Version = 6;
pub const CONNECTION_VERSION_QUIC: Version = 7;

pub fn connection_status_to_cipher_suite(status: i32) -> u16 {
    status as u16
}

pub fn connection_status_to_version(status: i32) -> Version {
    (status >> CONNECTION_VERSION_SHIFT) & CONNECTION_VERSION_MASK
}

pub fn connection_status_set_cipher_suite(suite: u16, status: &mut i32) {
    *status &= !SSL_CONNECTION_CIPHER_SUITE_MASK;
    *status |= suite as i32;
}

pub fn connection_status_set_version(version: Version, status: &mut i32) {
    *status &= !(CONNECTION_VERSION_MASK << CONNECTION_VERSION_SHIFT);
    *status |= (version & CONNECTION_VERSION_MASK) << CONNECTION_VERSION_SHIFT;
}
