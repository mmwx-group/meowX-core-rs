// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/ssl_transcript.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::digest::{self, HashFunc, NID};
use crate::internal::boringssl::crypto::{buf, hkdf};

/// Transcript follows SSLTranscript. It retains raw handshake bytes only
/// until the negotiated digest is known and no more PSK binders are needed.
#[derive(Default)]
pub(super) struct Transcript {
    pub(super) buffer: Option<Vec<u8>>,
    pub(super) hash: digest::Context,
}

impl Transcript {
    pub(super) fn init(&mut self) {
        *self = Transcript { buffer: Some(Vec::new()), ..Default::default() };
    }

    pub(super) fn init_hash(&mut self, c: &CipherSuite) -> bool {
        let md = c.handshake_digest();
        if md != NID::UNDEF && self.digest() == md {
            return true;
        }
        let mut hash = std::mem::take(&mut self.hash);
        let ok = self.hash_buffer(&mut hash, md);
        self.hash = hash;
        ok
    }

    pub(super) fn hash_buffer(&self, ctx: &mut digest::Context, md: NID) -> bool {
        if !ctx.init_ex(md) {
            return false;
        }
        ctx.update(self.buffer.as_deref().unwrap_or_default())
    }

    pub(super) fn free_buffer(&mut self) {
        self.buffer = None;
    }

    pub(super) fn digest_len(&self) -> usize {
        digest::size(self.digest())
    }

    pub(super) fn digest(&self) -> NID {
        self.hash.get0_md()
    }

    /// Go's `t.digest().HashFunc()`, which only runs after `init_hash` has succeeded.
    pub(super) fn hash_func(&self) -> HashFunc {
        self.digest().hash_func().expect("TLS: transcript without a digest")
    }

    pub(super) fn update_for_hello_retry_request(&mut self) -> bool {
        if let Some(buffer) = &mut self.buffer {
            buffer.clear();
        }
        let Some(old) = self.get_hash() else {
            return false;
        };
        let header = [MT_MESSAGE_HASH, 0, 0, old.len() as u8];
        let md = self.digest();
        if !self.hash.init_ex(md) || !self.add_to_buffer_or_hash(&header) || !self.add_to_buffer_or_hash(&old) {
            return false;
        }
        true
    }

    pub(super) fn copy_to_hash_context(&self, ctx: &mut digest::Context, md: NID) -> bool {
        let current = self.digest();
        if current != NID::UNDEF && current == md {
            return ctx.copy_ex(&self.hash);
        }
        if self.buffer.is_some() {
            return self.hash_buffer(ctx, md);
        }
        false
    }

    pub(super) fn update(&mut self, in_: &[u8]) -> bool {
        self.add_to_buffer_or_hash(in_)
    }

    pub(super) fn add_to_buffer_or_hash(&mut self, in_: &[u8]) -> bool {
        if let Some(buffer) = &mut self.buffer {
            if !buf::append(buffer, in_) {
                return false;
            }
        }
        if self.hash.get0_md() != NID::UNDEF {
            self.hash.update(in_);
        }
        true
    }

    pub(super) fn get_hash(&self) -> Option<Vec<u8>> {
        let mut n = 0;
        let mut out = vec![0; self.digest_len()];
        if !self.hash.copy_and_final(&mut out, Some(&mut n)) {
            return None;
        }
        out.truncate(n);
        Some(out)
    }

    pub(super) fn get_finished_mac(&self, secret: &[u8], from_server: bool) -> Option<Vec<u8>> {
        let hash = self.get_hash()?;
        let mut label = "client finished";
        if from_server {
            label = "server finished";
        }
        Some(hkdf::tls1_prf(self.hash_func(), secret, label, &hash, &[], 12))
    }
}
