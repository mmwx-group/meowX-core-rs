// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/tls/kdf.cc.inc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBB;
use crate::internal::boringssl::crypto::digest::{Hash, HashFunc, MAX_MD_SIZE};
use crate::internal::boringssl::crypto::fipsmodule::hmac::HmacCtx;
use crate::internal::boringssl::crypto::internal::openssl_cleanse;

fn tls1_p_hash(mut out: &mut [u8], digest: HashFunc, secret: &[u8], label: &[u8], seed1: &[u8], seed2: &[u8]) {
    let mut ctx = HmacCtx::new(digest, secret);
    let chunk = ctx.size();
    let mut a1 = [0u8; MAX_MD_SIZE];
    let mut block = [0u8; MAX_MD_SIZE];
    ctx.write(label);
    ctx.write(seed1);
    ctx.write(seed2);
    ctx.sum_into(&mut a1);

    loop {
        ctx.reset();
        ctx.write(&a1[..chunk]);
        if out.len() > chunk {
            // sum_into finalizes a copy of the current context. Capture the
            // ctx_tmp result here before the label and seeds are appended.
            ctx.sum_into(&mut a1);
        }
        ctx.write(label);
        ctx.write(seed1);
        ctx.write(seed2);
        ctx.sum_into(&mut block);
        let mut n = chunk;
        if n > out.len() {
            n = out.len();
        }
        for i in 0..n {
            out[i] ^= block[i];
        }
        out = &mut out[n..];
        if out.is_empty() {
            break;
        }
    }
    openssl_cleanse(&mut a1);
}

/// tls1_prf only needs the single-digest case for TLS 1.2.
pub fn tls1_prf(
    digest: HashFunc,
    secret: &[u8],
    label: &str,
    seed1: &[u8],
    seed2: &[u8],
    length: usize,
) -> Vec<u8> {
    if length == 0 {
        return Vec::new();
    }
    let mut out = vec![0u8; length];
    tls1_p_hash(&mut out, digest, secret, label.as_bytes(), seed1, seed2);
    out
}

/// expand_label implements CRYPTO_tls13_hkdf_expand_label for TLS and QUIC.
pub fn expand_label(
    digest: HashFunc,
    secret: &[u8],
    label: &str,
    context: &[u8],
    length: usize,
) -> Option<Vec<u8>> {
    const PROTOCOL_LABEL: &str = "tls13 ";
    let mut cbb = CBB::default();
    let mut child = CBB::default();
    let mut hkdf_label = Vec::new();
    if length > 65535 || label.len() > 255 - PROTOCOL_LABEL.len() || context.len() > 255 {
        return None;
    }
    cbb.zero();
    if !cbb.init(2 + 1 + PROTOCOL_LABEL.len() + label.len() + 1 + context.len())
        || !cbb.add_u16(length as u16)
        || !cbb.add_u8_length_prefixed(&mut child)
        || !child.add_bytes(PROTOCOL_LABEL.as_bytes())
        || !child.add_bytes(label.as_bytes())
        || !cbb.add_u8_length_prefixed(&mut child)
        || !child.add_bytes(context)
        || !cbb.finish(&mut hkdf_label)
    {
        cbb.cleanup();
        return None;
    }
    expand(digest, secret, &hkdf_label, length)
}
