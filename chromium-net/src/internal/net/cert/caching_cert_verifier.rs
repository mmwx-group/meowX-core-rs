// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/caching_cert_verifier.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;
use std::sync::Arc;

use super::*;
use crate::internal::base::{time_now, SingleThreadTaskRunner, Time, TimeDelta};
use crate::internal::boringssl::crypto::fipsmodule::sha;
use crate::internal::net::base::{self, CompletionOnceCallback, NetError};

pub(super) const MAX_CACHE_ENTRIES: usize = 256;
pub(super) const VERIFICATION_TTL: TimeDelta = TimeDelta::from_seconds(1800);

#[derive(Clone)]
pub(super) struct CachedResult {
    pub(super) err: NetError,
    pub(super) result: CertVerifyResult,
}

#[derive(Clone, Copy)]
pub(super) struct CacheValidityPeriod {
    pub(super) verification_time: Time,
    pub(super) expiration_time: Time,
}

impl CacheValidityPeriod {
    pub(super) fn valid(&self, now: Time) -> bool {
        now >= self.verification_time && now < self.expiration_time
    }
}

impl Verifier {
    /// Verify and Request::cancel run on the client's network sequence. Only
    /// ERR_IO_PENDING transfers the result slot and callback to a live request;
    /// dropping that request cancels it. The optional clock is also sampled on
    /// the verification worker.
    pub fn verify(
        self: &Rc<Self>,
        runner: &SingleThreadTaskRunner,
        params: &RequestParams,
        result: &ResultSlot,
        callback: CompletionOnceCallback,
        now: Option<Clock>,
    ) -> (Option<Request>, NetError) {
        if params.certificate.as_ref().is_none_or(|certificate| certificate.cert_buffers.is_empty()) {
            result.borrow_mut().cert_status = CERT_STATUS_INVALID;
            return (None, base::ERR_CERT_INVALID);
        }
        if let Some(LeafCheck(pin)) = &self.leaf_only {
            let leaf = params.certificate.as_ref().map(|certificate| sha::sha256(&certificate.cert_buffers[0]));
            return (None, if pin.is_none() || *pin == leaf { base::OK } else { base::ERR_CERT_INVALID });
        }
        let now = now.unwrap_or_else(|| Arc::new(time_now));
        let lookup_time = now();
        let cached_entry = self.cache.borrow_mut().get(&params.key, lookup_time).cloned();
        if let Some(cached_entry) = cached_entry {
            *result.borrow_mut() = cached_entry.result;
            return (None, cached_entry.err);
        }

        let start_time = now();
        let key = params.key;
        let (verifier, caller_result) = (self.clone(), result.clone());
        let caching_callback = Box::new(move |err| {
            verifier.on_request_finished(key, start_time, callback, &caller_result, err);
        });
        let (request, err) = self.verify_coalesced(runner, params, result, caching_callback, now);
        if err != base::ERR_IO_PENDING {
            self.add_result_to_cache(key, start_time, &result.borrow(), err);
        }
        (request, err)
    }

    fn on_request_finished(
        &self,
        key: [u8; 32],
        start_time: Time,
        callback: CompletionOnceCallback,
        result: &ResultSlot,
        err: NetError,
    ) {
        self.add_result_to_cache(key, start_time, &result.borrow(), err);
        // The callback can synchronously use the cached entry or cancel a
        // different request attached to the same job.
        callback(err);
    }

    fn add_result_to_cache(&self, key: [u8; 32], start_time: Time, verify_result: &CertVerifyResult, err: NetError) {
        // kCacheCertVerification is enabled. Neither config nor roots can change.
        let cached = CachedResult { err, result: verify_result.clone() };
        let validity = CacheValidityPeriod { verification_time: start_time, expiration_time: start_time + VERIFICATION_TTL };
        self.cache.borrow_mut().put(key, cached, start_time, validity);
    }
}
