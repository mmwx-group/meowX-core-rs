// Rust translation of internal/net/cert/coalescing_cert_verifier_test.go (naiveproxy-go e610e492).

use std::rc::Rc;
use std::sync::Arc;

use super::cert_verify_proc_test::*;
use super::*;
use crate::internal::base::{Time, TimeDelta};
use crate::internal::boringssl::pki::{self, der::Input};
use crate::internal::net::base;
use crate::internal::testutil::on_sequence;

/// Installs a pending request without scheduling a worker so tests can
/// deliver the reply at a precise point in the coalescing lifecycle.
fn attach_test_worker(job: &Rc<VerificationJob>, stop: &StopFlag) -> Rc<InternalRequest> {
    let weak_job = Rc::downgrade(job);
    let callback = Box::new(move |err| {
        if let Some(job) = weak_job.upgrade() {
            job.on_verify_complete(err);
        }
    });
    let request = InternalRequest::new(callback, job.verify_result.clone(), stop.clone());
    *job.pending_request.borrow_mut() = Some(request.clone());
    request
}

fn is_detached(pending: &InternalRequest) -> bool {
    pending.callback.borrow().is_none() && pending.caller_result.borrow().is_none() && pending.stop.borrow().is_none()
}

fn is_finished(request: &Request) -> bool {
    request.0.job.borrow().is_none() && request.0.verify_result.borrow().is_none() && request.0.callback.borrow().is_none()
}

fn test_leaf(chain: &[&'static [u8]]) -> Arc<X509Certificate> {
    Arc::new(X509Certificate {
        cert_buffers: chain.iter().map(|der| Input::from_static(der)).collect(),
        ..Default::default()
    })
}

fn insert_job(v: &Verifier, params: &RequestParams, job: &Rc<VerificationJob>) {
    v.joinable_jobs.borrow_mut().insert(params.key, job.clone());
}

fn verified(cert: &Arc<X509Certificate>) -> CertVerifyResult {
    CertVerifyResult { verified_cert: Some(cert.clone()), public_key_hashes: vec![[2; 32]], ..Default::default() }
}

#[tokio::test]
async fn test_joined_verification_survives_first_cancellation() {
    on_sequence(|runner| async move {
        let (roots, leaf) = test_certificate("proxy");
        let v = Verifier::new(Some(&roots)).unwrap();
        let params = RequestParams::new(create_from_der_cert_chain(&[leaf]), "proxy.example", &[], &[]);
        let start = unix_time(DEC_19);

        // Drive the worker only after joining both callers to the same job.
        let job = VerificationJob::new(&v, &params);
        insert_job(&v, &params, &job);
        let worker = StopFlag::default();
        let pending = attach_test_worker(&job, &worker);
        let finished = Completions::default();
        let join = |index: usize, now: Time| {
            let finished = finished.clone();
            let callback = Box::new(move |err| {
                assert_eq!(err, base::OK);
                finished.borrow_mut().push(index);
            });
            let (request, err) =
                v.verify(&runner, &params, &ResultSlot::default(), callback, Some(fixed_verification_time(now)));
            assert_eq!(err, base::ERR_IO_PENDING);
            assert!(!job.attached_requests.borrow().is_empty(), "request did not join the pending job");
            request.unwrap()
        };
        let first = join(0, start);
        let second_start = unix_time(DEC_19 + 1);
        let second = join(1, second_start);
        for request in [&first, &second] {
            assert!(Rc::ptr_eq(request.0.job.borrow().as_ref().unwrap(), &job), "two jobs for identical requests");
        }
        first.cancel();
        let clock = fixed_verification_time(start);
        let (result, err) =
            do_verify_on_worker_thread(&worker, &v.verify_proc, &params, PROC_VERIFY_DISABLE_NETWORK_FETCHES, &clock);
        pending.on_job_complete(result, err);
        assert_eq!(*finished.borrow(), [1]);
        assert!(is_finished(&first) && is_finished(&second), "finished request still points to a job");
        assert!(
            v.joinable_jobs.borrow().is_empty()
                && v.cache.borrow().entries[&params.key].validity.verification_time == second_start,
            "expected the second request's completed cache entry"
        );
    })
    .await;
}

#[tokio::test]
async fn test_verification_callbacks_are_ordered_and_reentrant() {
    on_sequence(|runner| async move {
        let v = Verifier::new(None).unwrap();
        let leaf = test_leaf(&[&[1]]);
        let params = RequestParams::new(Some(leaf.clone()), "proxy.example", &[], &[]);
        let job = VerificationJob::new(&v, &params);
        insert_job(&v, &params, &job);
        let worker = StopFlag::default();
        let pending = attach_test_worker(&job, &worker);
        let now = fixed_verification_time(unix_time(100));
        let order = Completions::default();
        let requests: Rc<std::cell::RefCell<Vec<Request>>> = Rc::default();
        for i in 0..5 {
            let result = ResultSlot::default();
            let callback = {
                let (v, job, pending, worker) = (v.clone(), job.clone(), pending.clone(), worker.clone());
                let (runner, params, now) = (runner.clone(), params.clone(), now.clone());
                let (order, requests, result) = (order.clone(), requests.clone(), result.clone());
                move |err| {
                    assert!(
                        job.pending_request.borrow().is_none() && is_detached(&pending),
                        "internal request was still attached in a caller's callback"
                    );
                    let attached = job.attached_requests.borrow().iter().any(|r| Rc::ptr_eq(r, &requests.borrow()[i].0));
                    assert!(
                        worker.is_stopped() && !attached && is_finished(&requests.borrow()[i]),
                        "worker or request was still attached in its callback"
                    );
                    let unmodified = |result: &CertVerifyResult| {
                        result.verified_cert.as_ref().unwrap().cert_buffers[0][..] == [1] && result.public_key_hashes[0][0] == 2
                    };
                    assert!(err == base::OK && unmodified(&result.borrow()), "callback received a modified result");
                    order.borrow_mut().push(i);
                    let mut result = result.borrow_mut();
                    Arc::make_mut(result.verified_cert.as_mut().unwrap()).cert_buffers[0] = Input::from_static(&[9]);
                    result.public_key_hashes[0][0] = 8;
                    let cached = ResultSlot::default();
                    let (_, err) =
                        v.verify(&runner, &params, &cached, unreachable_callback("cache hit ran a callback"), Some(now));
                    assert!(
                        err == base::OK && unmodified(&cached.borrow()),
                        "cache was not populated before callback, or shared mutable containers"
                    );

                    if i == 0 {
                        requests.borrow()[2].cancel();
                    }
                    if i == 3 {
                        requests.borrow()[4].cancel();
                    }
                }
            };
            let (request, err) = v.verify(&runner, &params, &result, Box::new(callback), Some(now.clone()));
            assert_eq!(err, base::ERR_IO_PENDING, "request completed inline");
            requests.borrow_mut().push(request.unwrap());
        }
        pending.on_job_complete(verified(&leaf), base::OK);
        pending.on_job_complete(CertVerifyResult::new(), base::ERR_CERT_INVALID);
        assert!(
            Arc::ptr_eq(job.verify_result.borrow().verified_cert.as_ref().unwrap(), &leaf),
            "duplicate completion overwrote the result"
        );
        assert_eq!(*order.borrow(), [0, 1, 3], "callback order");
        assert!(
            job.attached_requests.borrow().is_empty() && v.joinable_jobs.borrow().is_empty(),
            "job remained registered after reentrant cancellation"
        );
    })
    .await;
}

#[tokio::test]
async fn test_last_verification_cancellation_aborts_job() {
    on_sequence(|runner| async move {
        // Dropping the request is the same as canceling it.
        for drop_request in [false, true] {
            let v = Verifier::new(None).unwrap();
            let leaf = test_leaf(&[&[1]]);
            let params = RequestParams::new(Some(leaf.clone()), "proxy.example", &[], &[]);
            let job = VerificationJob::new(&v, &params);
            insert_job(&v, &params, &job);
            let worker = StopFlag::default();
            let pending = attach_test_worker(&job, &worker);
            let (request, err) = v.verify(
                &runner,
                &params,
                &ResultSlot::default(),
                unreachable_callback("canceled request ran callback"),
                Some(fixed_verification_time(unix_time(100))),
            );
            assert_eq!(err, base::ERR_IO_PENDING);
            let request = request.unwrap();
            let attached = Request(request.0.clone());
            if drop_request {
                drop(request);
            } else {
                request.cancel();
            }
            assert!(worker.is_stopped(), "worker still running after last cancellation");
            pending.on_job_complete(verified(&leaf), base::OK);
            assert!(
                job.pending_request.borrow().is_none()
                    && is_detached(&pending)
                    && job.verify_result.borrow().verified_cert.is_none(),
                "worker retained the canceled verification or wrote a late result"
            );
            assert!(
                is_finished(&attached)
                    && job.attached_requests.borrow().is_empty()
                    && v.joinable_jobs.borrow().is_empty()
                    && v.cache.borrow().entries.is_empty(),
                "canceled job or stale verification result retained"
            );
        }
    })
    .await;
}

#[test]
fn test_cache_overwrite_at_capacity() {
    let mut c = VerificationCache::default();
    let now = unix_time(1);
    let expiry = CacheValidityPeriod { verification_time: now, expiration_time: now + VERIFICATION_TTL };
    let cached = || CachedResult { err: base::OK, result: CertVerifyResult::new() };
    let key = |prefix: &[u8]| {
        let mut key = [0; 32];
        key[..prefix.len()].copy_from_slice(prefix);
        key
    };
    for i in 0..MAX_CACHE_ENTRIES {
        c.put(key(&[i as u8]), cached(), now, expiry);
    }
    c.put(key(&[1]), cached(), now, expiry);
    assert!(c.get(&key(&[]), now).is_some(), "overwrite evicted an unrelated result");
    c.put(key(&[1, 1]), cached(), now, expiry);
    assert!(
        c.get(&key(&[]), now).is_none() && c.entries.len() == MAX_CACHE_ENTRIES,
        "insertion did not evict the first key"
    );
}

#[test]
fn test_retired_verification_does_not_remove_new_job() {
    let v = Verifier::new(None).unwrap();
    let params = RequestParams::new(Some(test_leaf(&[&[1], &[2]])), "proxy.example", &[3], &[4]);
    assert_eq!(params.flags, VERIFY_DISABLE_NETWORK_FETCHES);
    let ctx = StopFlag::default();
    let old = VerificationJob::new(&v, &params);
    let pending = attach_test_worker(&old, &ctx);
    let active = VerificationJob::new(&v, &params);
    insert_job(&v, &params, &active);
    v.remove_job(&old);
    let is_active = || v.find_job(&params).is_some_and(|job| Rc::ptr_eq(&job, &active));
    assert!(ctx.is_stopped() && is_active(), "removed a newer verification of the same certificate");
    let request = Request::new(&active, &ResultSlot::default(), unreachable_callback("retired worker delivered a stale reply"));
    active.add_request(&request);
    pending.on_job_complete(verified(params.certificate.as_ref().unwrap()), base::OK);
    assert!(
        is_active()
            && !active.attached_requests.borrow().is_empty()
            && old.verify_result.borrow().verified_cert.is_none()
            && active.verify_result.borrow().verified_cert.is_none(),
        "retired worker delivered a stale reply"
    );
}

/// The type system excludes Go's other two cases, a nil result and a nil
/// callback.
#[tokio::test]
async fn test_multi_threaded_verifier_rejects_invalid_arguments() {
    on_sequence(|runner| async move {
        let v = Verifier::new(None).unwrap();
        let leaf = test_leaf(&[&[1]]);
        let result = ResultSlot::default();
        result.borrow_mut().verified_cert = Some(leaf.clone());
        let params = RequestParams::new(Some(leaf.clone()), "", &[], &[]);
        let callback = unreachable_callback("callback ran after synchronous failure");
        let clock = fixed_verification_time(unix_time(DEC_19));
        let (request, err) = v.verify_multi_threaded(&runner, &params, result.clone(), callback, clock);
        assert!(request.is_none() && err == base::ERR_INVALID_ARGUMENT);
        assert!(Arc::ptr_eq(result.borrow().verified_cert.as_ref().unwrap(), &leaf));
    })
    .await;
}

#[tokio::test]
async fn test_verification_cache_clock_precision() {
    on_sequence(|runner| async move {
        let (roots, leaf) = test_certificate("proxy");
        let v = Verifier::new(Some(&roots)).unwrap();
        let cert = create_from_der_cert_chain(&[leaf]);
        // Each request sees a base::Time. Compare whole microseconds at both
        // ends of the validity period, including a clock going backwards.
        // Go converts nanosecond offsets; Time rounds them down like this.
        let ttl = VERIFICATION_TTL.in_microseconds() * 1000;
        for (offset, hit) in [(999, false), (1, true), (ttl - 1, true), (ttl, false), (ttl - 1, false), (ttl - 1000, true)] {
            let params = RequestParams::new(cert.clone(), "proxy.example", &[], &[]);
            let now = unix_time(DEC_19) + TimeDelta::from_microseconds(offset / 1000);
            let started = start_verification(&v, &runner, &params, fixed_verification_time(now));
            let mut err = started.err;
            assert_eq!(err != base::ERR_IO_PENDING, hit, "offset {offset}, cache hit");
            if err == base::ERR_IO_PENDING {
                err = started.done.await.unwrap();
            }
            assert_eq!(err, base::OK);
        }
    })
    .await;
}

#[tokio::test]
async fn test_empty_hostname_verification_completes_inline() {
    on_sequence(|runner| async move {
        let (roots, leaf) = test_certificate("proxy");
        let v = Verifier::new(Some(&roots)).unwrap();
        let params = RequestParams::new(create_from_der_cert_chain(&[leaf]), "", &[], &[]);
        let start = unix_time(DEC_19);
        for (at, want_start) in [
            (start, start),
            (start + VERIFICATION_TTL + TimeDelta::from_microseconds(-1), start),
            (start + VERIFICATION_TTL, start + VERIFICATION_TTL),
        ] {
            let result = ResultSlot::default();
            let callback = unreachable_callback("synchronous completion also ran callback");
            let (request, err) = v.verify(&runner, &params, &result, callback, Some(fixed_verification_time(at)));
            assert!(request.is_none(), "empty hostname started a worker");
            let result = result.borrow();
            assert!(
                err == base::ERR_INVALID_ARGUMENT
                    && result.verified_cert.is_none()
                    && result.cert_status == 0
                    && result.ocsp_result.response_status == pki::OCSPResponseStatus::NotChecked
                    && result.ocsp_result.revocation_status == pki::OCSPRevocationStatus::Unknown,
                "empty hostname returned {err}, result {result:?}"
            );
            let cache = v.cache.borrow();
            let entry = &cache.entries[&params.key];
            assert!(v.joinable_jobs.borrow().is_empty());
            assert_eq!(
                (entry.cached_result.err, entry.validity.verification_time),
                (base::ERR_INVALID_ARGUMENT, want_start)
            );
        }
        crate::internal::testutil::settle().await;
    })
    .await;
}
