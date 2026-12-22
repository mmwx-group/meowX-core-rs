// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/multi_threaded_cert_verifier.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::*;
use crate::internal::base::{HostTask, SingleThreadTaskRunner, Time};
use crate::internal::net::base::{self, CompletionOnceCallback, NetError};

/// The optional clock of `Verifier::verify`. It is sampled on the network
/// sequence and on the verification worker.
pub type Clock = Arc<dyn Fn() -> Time + Send + Sync>;

/// Where a verification writes its result. The caller keeps the other half.
pub type ResultSlot = Rc<RefCell<CertVerifyResult>>;

/// Tells a worker to give up (Go: a context.Context). A stopped verification
/// ends with ERR_ABORTED, which no caller ever sees.
#[derive(Clone, Default)]
pub(super) struct StopFlag(Arc<AtomicBool>);

impl StopFlag {
    pub(super) fn stop(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

pub(super) fn do_verify_on_worker_thread(
    ctx: &StopFlag,
    verify_proc: &CertVerifyProc,
    params: &RequestParams,
    flags: u32,
    now: &Clock,
) -> (CertVerifyResult, NetError) {
    verify_proc.verify(ctx, params.certificate.as_ref(), &params.hostname, &params.ocsp_response, &params.sct_list, flags, now)
}

/// MultiThreadedCertVerifier::InternalRequest. A worker can outlive the
/// coalescing job. Only the request retains its callback and result slot.
#[derive(Default)]
pub(super) struct InternalRequest {
    pub(super) callback: RefCell<Option<CompletionOnceCallback>>,
    pub(super) caller_result: RefCell<Option<ResultSlot>>,
    pub(super) stop: RefCell<Option<StopFlag>>,
    /// Waits for the worker and runs on_job_complete on the sequence.
    reply: RefCell<Option<HostTask>>,
}

impl InternalRequest {
    pub(super) fn new(callback: CompletionOnceCallback, caller_result: ResultSlot, stop: StopFlag) -> Rc<InternalRequest> {
        Rc::new(InternalRequest {
            callback: RefCell::new(Some(callback)),
            caller_result: RefCell::new(Some(caller_result)),
            stop: RefCell::new(Some(stop)),
            reply: RefCell::default(),
        })
    }

    /// detach invalidates the pending reply on the network sequence, like
    /// destroying the C++ request and its weak pointers. The worker is also
    /// asked to stop.
    pub(super) fn detach(&self) {
        // Everything taken here is dropped after its cell is released.
        let _callback = self.callback.borrow_mut().take();
        let _caller_result = self.caller_result.borrow_mut().take();
        let stop = self.stop.borrow_mut().take();
        if let Some(stop) = stop {
            stop.stop();
        }
        let _reply = self.reply.borrow_mut().take();
    }

    fn start(self: &Rc<Self>, verify_proc: Arc<CertVerifyProc>, runner: &SingleThreadTaskRunner, params: RequestParams, now: Clock) {
        let mut flags = 0;
        if params.flags & VERIFY_DISABLE_NETWORK_FETCHES != 0 {
            flags |= PROC_VERIFY_DISABLE_NETWORK_FETCHES;
        }
        let ctx = self.stop.borrow().clone().unwrap_or_default();
        let request = Rc::downgrade(self);
        // PostTaskAndReplyWithResult returns to the sequence that called Verify.
        let reply = runner.spawn_host(async move {
            let worker =
                tokio::task::spawn_blocking(move || do_verify_on_worker_thread(&ctx, &verify_proc, &params, flags, &now));
            match worker.await {
                Ok((result, err)) => {
                    if let Some(request) = request.upgrade() {
                        request.on_job_complete(result, err);
                    }
                }
                Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
                // The runtime is shutting down.
                Err(_) => {}
            }
        });
        *self.reply.borrow_mut() = Some(reply);
    }

    pub(super) fn on_job_complete(&self, result: CertVerifyResult, err: NetError) {
        let callback = self.callback.borrow_mut().take();
        let Some(callback) = callback else {
            return;
        };
        let caller_result = self.caller_result.borrow_mut().take();
        self.detach();
        if let Some(caller_result) = caller_result {
            *caller_result.borrow_mut() = result;
        }
        callback(err);
    }
}

impl Verifier {
    /// The verifier configuration is immutable, so there
    /// is no separate list of requests to disconnect on verifier replacement.
    pub(super) fn verify_multi_threaded(
        &self,
        runner: &SingleThreadTaskRunner,
        params: &RequestParams,
        result: ResultSlot,
        callback: CompletionOnceCallback,
        now: Clock,
    ) -> (Option<Rc<InternalRequest>>, NetError) {
        if params.certificate.is_none() {
            panic!("missing certificate in verification request");
        }
        if params.hostname.is_empty() {
            return (None, base::ERR_INVALID_ARGUMENT);
        }
        let request = InternalRequest::new(callback, result, StopFlag::default());
        request.start(self.verify_proc.clone(), runner, params.clone(), now);
        (Some(request), base::ERR_IO_PENDING)
    }
}
