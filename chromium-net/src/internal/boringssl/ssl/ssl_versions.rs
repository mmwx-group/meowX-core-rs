// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/ssl_versions.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBB;

/// Naive's TLS method enables TLS 1.2 and 1.3 and has no per-version disable bits.
static METHOD_VERSIONS: [u16; 2] = [TLS13, TLS12];

pub(super) fn method_supports_version(version: u16) -> bool {
    for &v in &METHOD_VERSIONS {
        if version == v {
            return true;
        }
    }
    false
}

pub(super) fn set_version_bound(out: &mut u16, version: u16) -> Result<(), Error> {
    if !method_supports_version(version) {
        return Err(SSL_R_UNKNOWN_SSL_VERSION.into());
    }
    *out = version;
    Ok(())
}

pub(super) fn set_min_version(out: &mut u16, version: u16) -> Result<(), Error> {
    if version == 0 {
        *out = TLS12;
        return Ok(());
    }
    set_version_bound(out, version)
}

pub(super) fn set_max_version(out: &mut u16, version: u16) -> Result<(), Error> {
    if version == 0 {
        *out = TLS13;
        return Ok(());
    }
    set_version_bound(out, version)
}

impl Handshake {
    pub(super) fn get_version_range(&mut self, c: &Connection) -> Result<(), Error> {
        let config = c.handshake_config();
        let (mut min_version, max_version) = (config.min_version, config.max_version);
        if !method_supports_version(min_version) || !method_supports_version(max_version) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        if c.is_quic() && min_version < TLS13 {
            min_version = TLS13;
        }
        if min_version > max_version {
            return Err(SSL_R_NO_SUPPORTED_VERSIONS_ENABLED.into());
        }
        self.min_version = min_version;
        self.max_version = max_version;
        Ok(())
    }

    pub(super) fn supports_version(&self, version: u16) -> bool {
        method_supports_version(version) && self.min_version <= version && version <= self.max_version
    }

    pub(super) fn add_supported_versions(&self, out: &mut CBB, extra_min_version: u16) -> bool {
        for &version in &METHOD_VERSIONS {
            if version >= extra_min_version && self.supports_version(version) && !out.add_u16(version) {
                return false;
            }
        }
        true
    }
}

impl Config {
    pub fn set_min_proto_version(&mut self, version: u16) -> Result<(), Error> {
        set_min_version(&mut self.min_version, version)
    }

    pub fn set_max_proto_version(&mut self, version: u16) -> Result<(), Error> {
        set_max_version(&mut self.max_version, version)
    }
}
