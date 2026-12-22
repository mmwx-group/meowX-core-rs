// Copyright 2020 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/naive_connection.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::{HostWaker, TimeTicks};
use crate::internal::net::base::{self, DrainableIOBuffer, IOBuffer, NetError};
use crate::internal::net::http;
use crate::internal::net::http2;
use crate::internal::net::socket;
use crate::internal::net::spdy;
use crate::internal::url;

/// STATE_CONNECT_CLIENT and its completion belong to the SOCKS listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConnectionState {
    ConnectServer,
    ConnectServerComplete,
    None,
}
use ConnectionState as State;

/// Go: io.EOF. A read result of zero.
pub(super) const EOF: NetError = base::OK;

pub(super) type ConnectionCallback = Box<dyn FnOnce(&Rc<Connection>, NetError)>;

/// NaiveConnection owns both endpoints from DoConnect until Disconnect.
pub(super) struct Connection {
    pub(super) weak_self: Weak<Connection>,
    pub(super) id: u32,
    pub(super) context: UrlRequestContext,
    pub(super) nak: base::NetworkAnonymizationKey,
    pub(super) dial: RefCell<Option<Rc<DialRequest>>>,

    pub(super) next_state: Cell<State>,
    pub(super) connect_callback: RefCell<Option<ConnectionCallback>>,
    pub(super) run_callback: RefCell<Option<ConnectionCallback>>,
    pub(super) client_socket: ClientSocket,
    pub(super) resume_client_pull: HostWaker,
    pub(super) resume_client_push: HostWaker,
    /// Dropping the application's stream disconnects.
    pub(super) _on_close: HostWaker,
    pub(super) server_socket_handle: http::ClientSocketHandle,
    pub(super) server: RefCell<Option<Rc<PaddingSocket>>>,

    pub(super) errors: [Cell<Option<NetError>>; NUM_DIRECTIONS],
    /// Each Pull owns its source buffer and the opposite socket's
    /// write buffer until on_push_complete finishes. The application's Pull
    /// brings its own buffer.
    pub(super) server_read_buffer: RefCell<Option<IOBuffer>>,
    pub(super) write_buffers: [RefCell<Option<DrainableIOBuffer>>; NUM_DIRECTIONS],
    bytes_passed_without_yielding: [Cell<i32>; NUM_DIRECTIONS],
    yield_after_time: [Cell<TimeTicks>; NUM_DIRECTIONS],

    pub(super) full_duplex: Cell<bool>,
    pub(super) fin_pending: Cell<bool>,
    last_write_time: [Cell<TimeTicks>; NUM_DIRECTIONS],
    pub(super) disconnected: Cell<bool>,
}

/// RequestEndpoint is the origin step of DoConnectServer. The caller
/// supplies the HostPortPair in place of the listener. Validate it before
/// starting the proxy so a bad address cannot trigger preamble traffic.
pub fn request_endpoint(origin: &base::HostPortPair) -> Result<url::SchemeHostPort, NetError> {
    let (host, _) = base::canonicalize_host(origin.host_for_url().as_bytes());
    let endpoint = url::SchemeHostPort::new("http", &host, origin.port, url::ConstructPolicy::AlreadyCanonicalized);
    if !endpoint.is_valid() {
        return Err(base::ERR_ADDRESS_INVALID);
    }
    Ok(endpoint)
}

impl Connection {
    pub(super) fn new(id: u32, context: &UrlRequestContext, nak: base::NetworkAnonymizationKey) -> Rc<Connection> {
        let runner = context.session.context.runner.clone();
        Rc::new_cyclic(|weak_self: &Weak<Connection>| {
            let host_waker = |f: fn(&Connection)| {
                let weak = weak_self.clone();
                runner.new_host_waker(Rc::new(move || {
                    if let Some(c) = weak.upgrade() {
                        f(&c);
                    }
                }))
            };
            let on_close = host_waker(|c| c.disconnect(ERR_CLOSED));
            Connection {
                weak_self: weak_self.clone(),
                id,
                context: context.clone(),
                nak,
                dial: RefCell::new(None),
                next_state: Cell::new(State::None),
                connect_callback: RefCell::new(None),
                run_callback: RefCell::new(None),
                client_socket: ClientSocket::new(on_close.waker().clone()),
                resume_client_pull: host_waker(|c| c.pull(CLIENT_SIDE, SERVER_SIDE)),
                resume_client_push: host_waker(Connection::on_client_push_complete),
                _on_close: on_close,
                server_socket_handle: http::ClientSocketHandle::new(),
                server: RefCell::new(None),
                errors: Default::default(),
                server_read_buffer: RefCell::new(None),
                write_buffers: Default::default(),
                bytes_passed_without_yielding: Default::default(),
                yield_after_time: Default::default(),
                full_duplex: Cell::new(false),
                fin_pending: Cell::new(false),
                // Null ticks. A connection that never writes is idle.
                last_write_time: Default::default(),
                disconnected: Cell::new(false),
            }
        })
    }

    /// The dial has already supplied an application endpoint and its
    /// destination. The application cannot write before the dial returns.
    pub(super) fn connect(&self, callback: ConnectionCallback) -> i32 {
        if self.full_duplex.get() {
            return base::OK;
        }
        self.next_state.set(State::ConnectServer);
        let rv = self.do_loop(base::OK);
        if rv == base::ERR_IO_PENDING {
            self.connect_callback.replace(Some(callback));
        }
        rv
    }

    pub(super) fn disconnect(&self, reason: NetError) {
        self.finish_once(|| {
            self.full_duplex.set(false);
            self.client_socket.disconnect(reason);
            self.next_state.set(State::None);
            self.on_both_disconnected();
            let callback = self.connect_callback.take();
            drop(callback);
        });
    }

    fn do_callback(&self, result: i32) {
        let callback = self.connect_callback.take();
        if let (Some(callback), Some(c)) = (callback, self.weak_self.upgrade()) {
            callback(&c, result);
        }
    }

    pub(super) fn on_io_complete(&self, result: i32) {
        if self.next_state.get() == State::None {
            return;
        }
        let rv = self.do_loop(result);
        if rv != base::ERR_IO_PENDING {
            self.do_callback(rv);
        }
    }

    fn do_loop(&self, last_io_result: i32) -> i32 {
        let mut rv = last_io_result;
        loop {
            let state = self.next_state.replace(State::None);
            rv = match state {
                State::ConnectServer => self.do_connect_server(),
                State::ConnectServerComplete => self.do_connect_server_complete(rv),
                State::None => base::ERR_UNEXPECTED,
            };
            if rv == base::ERR_IO_PENDING || self.next_state.get() == State::None {
                return rv;
            }
        }
    }

    fn do_connect_server(&self) -> i32 {
        self.next_state.set(State::ConnectServerComplete);
        let endpoint = self.dial.borrow().as_ref().expect("connect without a dial").endpoint.clone();
        let weak = self.weak_self.clone();
        self.context.session.init_socket_handle_for_http_request(
            &endpoint,
            socket::LoadFlags::LOAD_IGNORE_LIMITS,
            spdy::MAXIMUM_PRIORITY,
            &self.nak,
            &self.server_socket_handle,
            Box::new(move |rv| {
                if let Some(c) = weak.upgrade() {
                    c.on_io_complete(rv);
                }
            }),
        )
    }

    fn do_connect_server_complete(&self, result: i32) -> i32 {
        if result != base::OK {
            return result;
        }
        let Some(server_padding_type) = self.get_server_padding_type() else {
            return base::ERR_INVALID_RESPONSE;
        };
        self.server.replace(Some(PaddingSocket::new(
            self.server_socket_handle.conn(),
            server_padding_type,
            SERVER_SIDE,
        )));
        self.full_duplex.set(true);
        self.next_state.set(State::None);
        base::OK
    }

    /// Run starts one Pull in each direction. Neither a pending host read
    /// nor a slow application owns the sequence while waiting for completion.
    pub(super) fn run(&self, callback: ConnectionCallback) {
        if self.disconnected.get() {
            return;
        }
        self.run_callback.replace(Some(callback));
        let yield_after_time = TimeTicks::now() + http2::YIELD_AFTER_DURATION;
        for direction in [CLIENT_SIDE, SERVER_SIDE] {
            self.bytes_passed_without_yielding[direction].set(0);
            self.yield_after_time[direction].set(yield_after_time);
        }

        self.pull(CLIENT_SIDE, SERVER_SIDE);
        self.pull(SERVER_SIDE, CLIENT_SIDE);
    }

    /// Upstream recurses from OnPushComplete into Pull. Each synchronous
    /// round is one turn of this loop, so small blocks cannot grow the stack.
    pub(super) fn pull(&self, from: Direction, to: Direction) {
        loop {
            if self.disconnected.get() {
                return;
            }
            let data = if from == CLIENT_SIDE {
                match self.client_socket.pull(self.resume_client_pull.waker()) {
                    None => return,
                    Some(Pulled::Data(data)) => IOBuffer::from_vec(data),
                    Some(Pulled::Fin) => {
                        self.close_server_write();
                        return;
                    }
                    Some(Pulled::Err(err)) => {
                        self.on_pull_error(from, err);
                        return;
                    }
                }
            } else {
                let buf = self.server_read_buffer.borrow_mut().get_or_insert_with(|| IOBuffer::new(MAX_BUFFER_SIZE)).clone();
                let result = self.server().read(buf.clone(), self.server_callback(Connection::on_server_read));
                if result == base::ERR_IO_PENDING {
                    return;
                }
                match self.pull_result(from, &buf, result) {
                    Some(data) => data,
                    None => return,
                }
            };
            if !self.push(from, to, data) {
                return;
            }
        }
    }

    /// Returns the bytes to push.
    pub(super) fn pull_result(&self, from: Direction, buf: &IOBuffer, result: i32) -> Option<IOBuffer> {
        if self.disconnected.get() {
            return None;
        }
        if result <= 0 {
            // Zero is EOF.
            self.on_pull_error(from, result);
            return None;
        }
        Some(buf.slice(..result as usize))
    }

    /// Returns true if the next Pull should follow at once.
    pub(super) fn push(&self, from: Direction, to: Direction, data: IOBuffer) -> bool {
        self.write_buffers[to].replace(Some(DrainableIOBuffer::new(data.clone())));
        let rv = self.write(to, data);
        self.last_write_time[to].set(TimeTicks::now());
        rv != base::ERR_IO_PENDING && self.finish_push(from, to, rv)
    }

    fn on_both_disconnected(&self) {
        let callback = self.run_callback.take();
        let Some(callback) = callback else {
            return;
        };
        let mut result = base::OK;
        for direction in [CLIENT_SIDE, SERVER_SIDE] {
            match self.errors[direction].get() {
                None | Some(EOF) | Some(base::ERR_CONNECTION_CLOSED) => {}
                Some(err) => result = err,
            }
        }
        if let Some(c) = self.weak_self.upgrade() {
            callback(&c, result);
        }
    }

    pub(super) fn on_pull_error(&self, from: Direction, err: NetError) {
        // A TCP peer can acknowledge FIN and close before CloseWrite returns.
        // Its EOF must not replace the result of an already submitted FIN.
        if from == SERVER_SIDE && err == EOF && self.fin_pending.get() {
            self.errors[from].set(Some(err));
            return;
        }
        self.finish_once(|| {
            self.errors[from].set(Some(err));
            self.client_socket.disconnect(err);
            self.on_both_disconnected();
        });
    }

    fn on_push_error(&self, to: Direction, rv: i32) {
        let response_complete = http2::response_complete(rv);
        if to == SERVER_SIDE && response_complete.is_some() && self.client_socket.stop_writing() {
            // The application can still be consuming the last response block.
            self.client_socket.finish_write(response_complete.unwrap_or(rv));
            return;
        }
        let err = response_complete.unwrap_or(rv);
        if to == CLIENT_SIDE && err == ERR_CLOSED {
            // Local Close leaves already accepted writes for the upstream Pull.
            return;
        }
        self.finish_once(|| {
            self.errors[to].set(Some(err));
            self.client_socket.disconnect(err);
            self.on_both_disconnected();
        });
    }

    /// The completion of an asynchronous Push.
    pub(super) fn on_push_complete(&self, from: Direction, to: Direction, result: i32) {
        if self.finish_push(from, to, result) {
            self.pull(from, to);
        }
    }

    /// OnPushComplete up to the next Pull. Returns true if that Pull should
    /// run now.
    fn finish_push(&self, from: Direction, to: Direction, result: i32) -> bool {
        // Iterate synchronous short writes so a host accepting a single byte
        // at a time cannot grow the stack for a whole relay buffer.
        let mut result = result;
        loop {
            if self.disconnected.get() {
                return false;
            }
            let data = {
                let mut buffer = self.write_buffers[to].borrow_mut();
                let Some(buf) = buffer.as_mut() else {
                    return false;
                };
                result = write_result(buf.bytes_remaining(), result);
                if result < 0 {
                    break;
                }
                let passed = &self.bytes_passed_without_yielding[from];
                passed.set(passed.get() + result);
                buf.did_consume(result);
                if buf.bytes_remaining() == 0 {
                    break;
                }
                buf.data()
            };
            result = self.write(to, data);
            self.last_write_time[to].set(TimeTicks::now());
            if result == base::ERR_IO_PENDING {
                return false;
            }
        }
        self.write_buffers[to].take();
        if result < 0 {
            self.on_push_error(to, result);
            return false;
        }
        if self.run_callback.borrow().is_none() {
            return false;
        }
        if self.bytes_passed_without_yielding[from].get() > http2::YIELD_AFTER_BYTES_READ
            || TimeTicks::now() > self.yield_after_time[from].get()
        {
            self.bytes_passed_without_yielding[from].set(0);
            self.yield_after_time[from].set(TimeTicks::now() + http2::YIELD_AFTER_DURATION);
            let weak = self.weak_self.clone();
            self.context.session.context.runner.post_task(Box::new(move || {
                if let Some(c) = weak.upgrade() {
                    c.pull(from, to);
                }
            }));
            return false;
        }
        true
    }

    fn get_server_padding_type(&self) -> Option<PaddingType> {
        self.context.delegate.get_proxy_chain_padding_type(&self.context.session.context.chain)
    }

    pub(super) fn get_last_write_time(&self) -> TimeTicks {
        self.last_write_time[CLIENT_SIDE].get().max(self.last_write_time[SERVER_SIDE].get())
    }

    /// The connection keeps the key it was constructed with, even after its
    /// tunnel slot has rotated and released the old preamble getter.
    pub(super) fn network_anonymization_key(&self) -> &base::NetworkAnonymizationKey {
        &self.nak
    }
}
