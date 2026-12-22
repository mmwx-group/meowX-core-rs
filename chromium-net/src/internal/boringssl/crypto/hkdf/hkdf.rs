// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/hkdf/hkdf.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package hkdf derives TLS key material with HKDF and the TLS 1.2 PRF.

use crate::internal::boringssl::crypto::digest::{Hash, HashFunc, MAX_MD_SIZE};
use crate::internal::boringssl::crypto::fipsmodule::hmac::HmacCtx;

/// extract uses BoringSSL argument order (input keying material before salt).
pub fn extract(digest: HashFunc, secret: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut h = HmacCtx::new(digest, salt);
    h.write(secret);
    h.sum(Vec::new())
}

/// expand returns `None` if `length` is more than HKDF can produce.
pub fn expand(digest: HashFunc, prk: &[u8], info: &[u8], length: usize) -> Option<Vec<u8>> {
    let mut h = HmacCtx::new(digest, prk);
    let digest_len = h.size();
    let mut previous = [0u8; MAX_MD_SIZE];
    if digest_len == 0 || digest_len > previous.len() || length.wrapping_add(digest_len) < length {
        return None;
    }
    let n = (length + digest_len - 1) / digest_len;
    if n > 255 {
        return None;
    }
    let mut out = vec![0u8; length];
    let mut done = 0;
    let mut ctr = [0u8; 1];
    for i in 0..n {
        ctr[0] = (i + 1) as u8;
        if i != 0 {
            h.reset();
            h.write(&previous[..digest_len]);
        }
        h.write(info);
        h.write(&ctr);
        h.sum_into(&mut previous);

        let mut todo = digest_len;
        if todo > length - done {
            todo = length - done;
        }
        out[done..done + todo].copy_from_slice(&previous[..todo]);
        done += todo;
    }
    Some(out)
}

/// hkdf is extract followed by expand.
pub fn hkdf(digest: HashFunc, secret: &[u8], salt: &[u8], info: &[u8], length: usize) -> Option<Vec<u8>> {
    let prk = extract(digest, secret, salt);
    expand(digest, &prk, info, length)
}
