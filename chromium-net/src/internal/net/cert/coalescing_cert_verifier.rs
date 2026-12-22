// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/coalescing_cert_verifier.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::net::base::{self, CompletionOnceCallback, NetError};

pub(super) struct VerificationJob {
    parent_verifier: Rc<Verifier>,
    params: RequestParams,
    pub(super) verify_result: ResultSlot,
    pub(super) pending_request: RefCell<Option<Rc<InternalRequest>>>,
    /// In order of attachment. Go and C++ use an intrusive linked list.
    pub(super) attached_requests: RefCell<VecDeque<Rc<AttachedRequest>>>,
}

/// The state that a request shares with its job while it is attached.
pub(super) struct AttachedRequest {
    pub(super) job: RefCell<Option<Rc<VerificationJob>>>,
    pub(super) verify_result: RefCell<Option<ResultSlot>>,
    pub(super) callback: RefCell<Option<CompletionOnceCallback>>,
}

/// Request is owned by the socket until completion or cancellation. Dropping
/// it cancels it, as in C++.
pub struct Request(pub(super) Rc<AttachedRequest>);

impl VerificationJob {
    pub(super) fn new(parent: &Rc<Verifier>, params: &RequestParams) -> Rc<VerificationJob> {
        Rc::new(VerificationJob {
            parent_verifier: parent.clone(),
            params: params.clone(),
            verify_result: ResultSlot::default(),
            pending_request: RefCell::default(),
            attached_requests: RefCell::default(),
        })
    }

    pub(super) fn add_request(&self, request: &Request) {
        self.attached_requests.borrow_mut().push_back(request.0.clone());
    }

    fn abort_request(self: &Rc<Self>, request: &Rc<AttachedRequest>) {
        self.attached_requests.borrow_mut().retain(|attached| !Rc::ptr_eq(attached, request));
        if self.attached_requests.borrow().is_empty() {
            self.parent_verifier.remove_job(self);
        }
    }

    fn start(self: &Rc<Self>, runner: &SingleThreadTaskRunner, now: Clock) -> NetError {
        self.verify_result.borrow_mut().reset();
        let job = Rc::downgrade(self);
        let on_verify_complete = Box::new(move |err| {
            if let Some(job) = job.upgrade() {
                job.on_verify_complete(err);
            }
        });
        let (request, err) =
            self.parent_verifier.verify_multi_threaded(runner, &self.params, self.verify_result.clone(), on_verify_complete, now);
        *self.pending_request.borrow_mut() = request;
        err
    }

    pub(super) fn on_verify_complete(self: &Rc<Self>, err: NetError) {
        let _pending_request = self.pending_request.borrow_mut().take();
        let v = &self.parent_verifier;
        loop {
            let request = self.attached_requests.borrow_mut().pop_front();
            let Some(request) = request else {
                break;
            };
            request.complete(err);
            // A callback may have canceled the last attached request.
            if !v.find_job(&self.params).is_some_and(|job| Rc::ptr_eq(&job, self)) {
                return;
            }
        }
        v.remove_job(self);
    }
}

impl AttachedRequest {
    fn complete(&self, err: NetError) {
        let job = self.job.borrow_mut().take();
        let verify_result = self.verify_result.borrow_mut().take();
        if let (Some(job), Some(verify_result)) = (job, verify_result) {
            *verify_result.borrow_mut() = job.verify_result.borrow().clone();
        }
        let callback = self.callback.borrow_mut().take();
        if let Some(callback) = callback {
            callback(err);
        }
    }
}

impl Request {
    pub(super) fn new(job: &Rc<VerificationJob>, result: &ResultSlot, callback: CompletionOnceCallback) -> Request {
        Request(Rc::new(AttachedRequest {
            job: RefCell::new(Some(job.clone())),
            verify_result: RefCell::new(Some(result.clone())),
            callback: RefCell::new(Some(callback)),
        }))
    }

    /// Cancel implements CoalescingCertVerifier::Request::~Request. Clear the
    /// back pointer before a last AbortRequest can release the job.
    pub fn cancel(&self) {
        let job = self.0.job.borrow_mut().take();
        if let Some(job) = job {
            let _verify_result = self.0.verify_result.borrow_mut().take();
            let _callback = self.0.callback.borrow_mut().take();
            job.abort_request(&self.0);
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl Verifier {
    pub(super) fn verify_coalesced(
        self: &Rc<Self>,
        runner: &SingleThreadTaskRunner,
        params: &RequestParams,
        result: &ResultSlot,
        callback: CompletionOnceCallback,
        now: Clock,
    ) -> (Option<Request>, NetError) {
        let job = match self.find_job(params) {
            Some(job) => job,
            None => {
                let job = VerificationJob::new(self, params);
                let err = job.start(runner, now);
                if err != base::ERR_IO_PENDING {
                    *result.borrow_mut() = job.verify_result.borrow().clone();
                    return (None, err);
                }
                self.joinable_jobs.borrow_mut().insert(params.key, job.clone());
                job
            }
        };
        let request = Request::new(&job, result, callback);
        job.add_request(&request);
        (Some(request), base::ERR_IO_PENDING)
    }

    pub(super) fn find_job(&self, params: &RequestParams) -> Option<Rc<VerificationJob>> {
        self.joinable_jobs.borrow().get(&params.key).cloned()
    }

    pub(super) fn remove_job(&self, job: &Rc<VerificationJob>) {
        // A canceled job can finish after a fresh job with the same key has started.
        if self.find_job(&job.params).is_some_and(|current| Rc::ptr_eq(&current, job)) {
            self.joinable_jobs.borrow_mut().remove(&job.params.key);
        }
        let pending_request = job.pending_request.borrow_mut().take();
        if let Some(pending_request) = pending_request {
            pending_request.detach();
        }
    }
}
