// Copyright 2025 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/preamble_getter.cc (socket and callback binding) in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;

use super::*;
use crate::internal::net::base::{CompletionOnceCallback, IOBuffer, StreamSocket};
use crate::internal::net::filter;
use crate::internal::net::http;

/// The socket already reports a single result per read, as SourceStream does.
/// Go also has to split a prefix from an error delivered with it.
pub(super) struct PreambleGetterSourceStream {
    pub(super) socket: Rc<dyn StreamSocket>,
}

impl filter::SourceStream for PreambleGetterSourceStream {
    fn read_data(&self, dest: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if dest.is_empty() {
            return 0;
        }
        self.socket.read_async(dest, callback)
    }
}

impl filter::ResponseHeaders for http::ResponseHeaders {
    fn enumerate_header(&self, iter: &mut usize, name: &str) -> Option<Vec<u8>> {
        http::ResponseHeaders::enumerate_header(self, Some(iter), name).map(<[u8]>::to_vec)
    }
}

/// The callback, read buffer and handle belong to one invocation of Start.
/// A replacement gets a new number, which invalidates outstanding host
/// completions. Go cancels a context instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PreambleJob(u64);

impl PreambleGetter {
    pub(super) fn new_job(&self, req: &PreambleRequest) -> PreambleJob {
        let job = PreambleJob(self.next_job.get());
        self.next_job.set(job.0 + 1);
        req.pending.set(Some(job));
        job
    }

    pub(super) fn finish_job(&self, req: &PreambleRequest) {
        let upstream = req.upstream.take();
        drop(upstream);
        req.pending.set(None);
        if req.server_socket_handle.has_socket() && !self.canceled.get() {
            // The request holds its pool slot even after the stream ends.
            req.server_socket_handle.hold_preamble_socket();
        }
    }

    pub(super) fn cancel_job(&self, req: &PreambleRequest, cancel_connect_job: bool) {
        req.pending.set(None);
        let dropped = (req.upstream.take(), req.read_buffer.take(), req.callback.take());
        drop(dropped);
        if !req.server_socket_handle.cancel_request(cancel_connect_job) {
            reset_handle(req);
        }
    }

    pub(super) fn release_closed_streams(&self) {
        let requests = self.requests.borrow().clone();
        for req in requests {
            if req.pending.get().is_none() {
                req.server_socket_handle.release_closed_stream();
            }
        }
    }

    /// Reset invalidates posted callbacks before destroying the handles in
    /// reverse order. Retirement can return idle sockets to the pool.
    pub(super) fn reset(&self, disconnect: bool) {
        self.canceled.set(true);
        let requests = self.requests.take();
        for req in requests.iter().rev() {
            if req.pending.get().is_some() {
                self.cancel_job(req, disconnect);
            } else if disconnect {
                reset_handle(req);
            } else {
                req.server_socket_handle.reset();
            }
        }
    }
}

fn reset_handle(req: &PreambleRequest) {
    let h = &req.server_socket_handle;
    h.disconnect();
    h.reset();
}
