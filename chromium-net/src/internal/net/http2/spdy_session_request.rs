// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{CompletionOnceCallback, ERR_IO_PENDING, ERR_UNEXPECTED, OK};
use crate::internal::net::spdy::{self, Priority};

/// SpdyStreamRequest owns an outstanding request until a stream is created.
/// The session's queues refer to it weakly. Dropping it cancels the request,
/// as its destructor does. A stream that was not released is closed as well,
/// because the request then holds the only reference to its socket.
pub(super) struct StreamRequest {
    pub(super) session: RefCell<Option<Rc<Session>>>,
    pub(super) stream: RefCell<Option<Rc<SpdyProxyClientSocket>>>,
    pub(super) priority: Cell<Priority>,
    pub(super) callback: RefCell<Option<CompletionOnceCallback>>,
    weak_self: Weak<StreamRequest>,
}

impl spdy::StreamRequest for StreamRequest {
    fn start_request(&self, priority: Priority, callback: CompletionOnceCallback) -> i32 {
        let Some(session) = self.session.borrow().clone() else {
            // A request runs once.
            return ERR_UNEXPECTED;
        };

        self.priority.set(priority);
        self.callback.replace(Some(callback));

        // HttpProxyConnectJob::DoSpdyProxyCreateStream passes can_send_early=false.
        let mut rv = session.confirm_handshake();
        if rv == OK {
            match session.try_create_stream(self) {
                Ok(stream) => {
                    self.reset();
                    self.stream.replace(Some(stream));
                    return OK;
                }
                Err(err) => rv = err,
            }
        }
        if rv != ERR_IO_PENDING {
            let callback = self.callback.take();
            drop(callback);
        }
        rv
    }

    fn cancel_request(&self) {
        let session = self.session.borrow().clone();
        if let Some(session) = session {
            session.cancel_stream_request(self);
        }
        // A posted CompleteStreamRequest observes the cleared session in place
        // of Chromium's invalidated WeakPtr.
        self.reset();
    }

    fn release_stream(&self) -> Option<Rc<dyn spdy::ClientStream>> {
        let stream = self.stream.take();
        self.reset();
        stream.map(|stream| stream as Rc<dyn spdy::ClientStream>)
    }
}

impl StreamRequest {
    pub(super) fn new(session: Rc<Session>) -> Rc<StreamRequest> {
        Rc::new_cyclic(|weak| StreamRequest {
            session: RefCell::new(Some(session)),
            stream: RefCell::new(None),
            priority: Cell::new(Priority::default()),
            callback: RefCell::new(None),
            weak_self: weak.clone(),
        })
    }

    pub(super) fn weak_self(&self) -> Weak<StreamRequest> {
        self.weak_self.clone()
    }

    pub(super) fn on_request_complete_success(&self, stream: Rc<SpdyProxyClientSocket>) {
        let callback = self.callback.take();
        self.reset();
        self.stream.replace(Some(stream));
        if let Some(callback) = callback {
            callback(OK);
        }
    }

    pub(super) fn on_request_complete_failure(&self, rv: i32) {
        let callback = self.callback.take();
        self.reset();
        if let Some(callback) = callback {
            callback(rv);
        }
    }

    fn reset(&self) {
        // take() releases each cell before the old value is dropped.
        let session = self.session.take();
        let stream = self.stream.take();
        let callback = self.callback.take();
        self.priority.set(Priority::default());
        drop((callback, stream, session));
    }
}

impl Drop for StreamRequest {
    fn drop(&mut self) {
        spdy::StreamRequest::cancel_request(self);
    }
}

impl spdy::Session for Session {
    fn new_stream_request(&self) -> Rc<dyn spdy::StreamRequest> {
        StreamRequest::new(self.self_rc())
    }
}
