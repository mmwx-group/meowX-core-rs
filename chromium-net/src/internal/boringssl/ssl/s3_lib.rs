// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/s3_lib.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// tls_new installs both null ciphers and the initial handshake as a unit.
///
/// Go also resets the rest of its `ssl3State` here. This runs on a new connection only,
/// where every field has its default value already.
pub(super) fn tls_new(c: &mut Connection) -> Result<(), Error> {
    let hs = new_handshake(c)?;
    c.read_aead = AeadContext::default();
    c.write_aead = AeadContext::default();
    c.hs = Some(Box::new(hs));
    Ok(())
}
