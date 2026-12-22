// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/quic_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{self, AsyncStream, CompletionOnceCallback, IOBuffer, StreamSocket};
use crate::internal::net::spdy;
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum QuicProxySocketState {
    Disconnected,
    GenerateAuthToken,
    GenerateAuthTokenComplete,
    CalculateHeaders,
    CalculateHeadersComplete,
    SendRequest,
    SendRequestComplete,
    ReadReply,
    ReadReplyComplete,
    ProcessResponseHeaders,
    ProcessResponseHeadersComplete,
    ProcessResponseCode,
    ConnectComplete,
}
use QuicProxySocketState as State;

pub(super) struct QuicProxyClientSocket {
    weak_self: Weak<QuicProxyClientSocket>,
    pub(super) next_state: Cell<State>,
    stream: Rc<dyn spdy::QUICClientStream>,
    request: RefCell<RequestInfo>,
    response: RefCell<ResponseInfo>,
    authorization_headers: RefCell<RequestHeaders>,
    proxy_delegate_headers: RefCell<RequestHeaders>,
    endpoint: base::HostPortPair,
    auth: Rc<AuthController>,
    proxy_chain: base::ProxyChain,
    proxy_chain_index: usize,
    proxy_delegate: Option<Rc<dyn ProxyDelegate>>,

    connect_callback: RefCell<Option<CompletionOnceCallback>>,
    read_callback: RefCell<Option<CompletionOnceCallback>>,
    write_callback: RefCell<Option<CompletionOnceCallback>>,
    write_buf_len: Cell<usize>,
    /// std::optional<bool> read_headers_pending_. The header callback tests
    /// presence. OnIOComplete tests equality to false.
    pub(super) read_headers_pending: Cell<Option<bool>>,
    pub(super) err: Cell<i32>,
    closed: Cell<bool>,
    use_fast_open: Cell<bool>,
    preamble_index: i32,
}

impl QuicProxyClientSocket {
    pub(super) fn new(
        stream: Rc<dyn spdy::QUICClientStream>,
        chain: base::ProxyChain,
        chain_index: usize,
        endpoint: base::HostPortPair,
        auth: Rc<AuthController>,
        delegate: Option<Rc<dyn ProxyDelegate>>,
    ) -> Rc<QuicProxyClientSocket> {
        let mut preamble_index = -1;
        let mut request_url = url::GURL::new(format!("https://{}", endpoint.to_string()).as_bytes());
        if endpoint.host == "preamble" {
            preamble_index = i32::from(endpoint.port);
            if chain.is_direct() || chain_index != chain.length() - 1 {
                panic!("preamble request requires the last proxy");
            }
            let proxy_server = chain.get_proxy_server(chain_index);
            if !proxy_server.is_secure_http_like() {
                panic!("preamble request requires a secure HTTP proxy");
            }
            request_url = url::GURL::new(format!("https://{}", proxy_server.host_port_pair().to_string()).as_bytes());
        }
        Rc::new_cyclic(|weak_self| QuicProxyClientSocket {
            weak_self: weak_self.clone(),
            next_state: Cell::new(State::Disconnected),
            stream,
            request: RefCell::new(RequestInfo {
                url: request_url,
                method: "CONNECT".to_string(),
                extra_headers: RequestHeaders::new(),
            }),
            response: RefCell::new(ResponseInfo::default()),
            authorization_headers: RefCell::new(RequestHeaders::new()),
            proxy_delegate_headers: RefCell::new(RequestHeaders::new()),
            endpoint,
            auth,
            proxy_chain: chain,
            proxy_chain_index: chain_index,
            proxy_delegate: delegate,
            connect_callback: RefCell::new(None),
            read_callback: RefCell::new(None),
            write_callback: RefCell::new(None),
            write_buf_len: Cell::new(0),
            read_headers_pending: Cell::new(None),
            err: Cell::new(base::OK),
            closed: Cell::new(false),
            use_fast_open: Cell::new(false),
            preamble_index,
        })
    }

    pub(super) fn connect(&self, callback: CompletionOnceCallback) -> i32 {
        if !self.stream.is_open() {
            return base::ERR_CONNECTION_CLOSED;
        }
        self.next_state.set(State::GenerateAuthToken);
        let rv = self.do_loop(base::OK);
        if rv == base::ERR_IO_PENDING {
            self.connect_callback.replace(Some(callback));
        }
        rv
    }

    fn on_read_complete(&self, mut rv: i32) {
        if !self.stream.is_open() {
            rv = 0;
        }
        let callback = self.read_callback.take();
        if let Some(callback) = callback {
            callback(rv);
        }
    }

    fn on_write_complete(&self, mut rv: i32) {
        let callback = self.write_callback.take();
        if let Some(callback) = callback {
            let len = self.write_buf_len.take();
            if rv == base::OK {
                rv = len as i32;
            }
            callback(rv);
        }
    }

    fn on_io_complete(&self, result: i32) {
        let rv = self.do_loop(result);
        if rv == base::ERR_IO_PENDING {
            return;
        }
        if self.use_fast_open.get() && self.read_headers_pending.get() == Some(false) {
            if rv != base::OK {
                self.next_state.set(State::Disconnected);
                self.err.set(rv);
                let callback = self.read_callback.take();
                if let Some(callback) = callback {
                    self.stream.cancel_read_body();
                    callback(rv);
                }
            }
            return;
        }
        let callback = self.connect_callback.take();
        if let Some(callback) = callback {
            callback(rv);
        }
    }

    fn do_loop(&self, last_io_result: i32) -> i32 {
        let mut rv = last_io_result;
        loop {
            let state = self.next_state.replace(State::Disconnected);
            rv = match state {
                State::GenerateAuthToken => self.do_generate_auth_token(),
                State::GenerateAuthTokenComplete => self.do_generate_auth_token_complete(rv),
                State::CalculateHeaders => self.do_calculate_headers(),
                State::CalculateHeadersComplete => {
                    let rv = self.do_calculate_headers_complete(rv);
                    if rv != base::OK {
                        // A missing preamble field or failed priority update must not
                        // enter the next state with a partially built request.
                        self.next_state.set(State::Disconnected);
                    }
                    rv
                }
                State::SendRequest => self.do_send_request(),
                State::SendRequestComplete => self.do_send_request_complete(rv),
                State::ReadReply => self.do_read_reply(),
                State::ReadReplyComplete => self.do_read_reply_complete(rv),
                State::ProcessResponseHeaders => self.do_process_response_headers(),
                State::ProcessResponseHeadersComplete => self.do_process_response_headers_complete(rv),
                State::ProcessResponseCode => self.do_process_response_code(),
                State::Disconnected | State::ConnectComplete => return base::ERR_FAILED,
            };
            if rv == base::ERR_IO_PENDING
                || matches!(self.next_state.get(), State::Disconnected | State::ConnectComplete)
            {
                return rv;
            }
        }
    }

    fn do_generate_auth_token(&self) -> i32 {
        self.next_state.set(State::GenerateAuthTokenComplete);
        self.auth.maybe_generate_auth_token(&self.request.borrow())
    }

    fn do_generate_auth_token_complete(&self, result: i32) -> i32 {
        if result == base::OK {
            self.next_state.set(State::CalculateHeaders);
        }
        result
    }

    fn do_calculate_headers(&self) -> i32 {
        self.next_state.set(State::CalculateHeadersComplete);
        let mut authorization_headers = RequestHeaders::new();
        let mut proxy_delegate_headers = RequestHeaders::new();
        if self.auth.have_auth() {
            self.auth.add_authorization_header(&mut authorization_headers);
        }
        self.authorization_headers.replace(authorization_headers);
        let mut rv = base::OK;
        if let Some(delegate) = &self.proxy_delegate {
            if self.preamble_index >= 0 {
                delegate.on_before_preamble_request(
                    &self.proxy_chain,
                    self.proxy_chain_index,
                    self.preamble_index,
                    &mut proxy_delegate_headers,
                );
            } else {
                match delegate.on_before_tunnel_request(&self.proxy_chain, self.proxy_chain_index) {
                    Ok(headers) => proxy_delegate_headers = headers,
                    Err(err) => rv = err,
                }
            }
        }
        self.proxy_delegate_headers.replace(proxy_delegate_headers);
        rv
    }

    fn do_calculate_headers_complete(&self, result: i32) -> i32 {
        if result != base::OK {
            return result;
        }

        self.next_state.set(State::SendRequest);
        let mut delegate_headers = self.proxy_delegate_headers.take();
        if delegate_headers.has_header("fastopen") {
            delegate_headers.remove_header("fastopen");
            self.use_fast_open.set(true);
        }
        if self.preamble_index >= 0 {
            self.authorization_headers.borrow_mut().clear();
            let Some(method) = delegate_headers.get_header("_method") else {
                return base::ERR_INVALID_ARGUMENT;
            };
            self.request.borrow_mut().method = String::from_utf8_lossy(method).into_owned();
            delegate_headers.remove_header("_method");
            let Some(path) = delegate_headers.get_header("_path") else {
                return base::ERR_INVALID_ARGUMENT;
            };
            let mut priority = spdy::Priority::Lowest;
            if path == b"/" || path.ends_with(b".css") {
                priority = spdy::Priority::Highest;
            } else if path.ends_with(b".js") {
                priority = spdy::Priority::Low;
            }
            // The stream handle converts RequestPriority to HTTP/3 urgency.
            let rv = self.stream.set_priority(priority);
            if rv != base::OK {
                return rv;
            }
            let mut request = self.request.borrow_mut();
            request.url = request.url.resolve(path);
            drop(request);
            delegate_headers.remove_header("_path");
        }
        self.request.borrow_mut().extra_headers.merge_from(&delegate_headers);
        result
    }

    fn do_send_request(&self) -> i32 {
        self.next_state.set(State::SendRequestComplete);
        let mut request_line = String::new();
        let mut headers = HttpHeaderBlock::new();
        {
            let mut request = self.request.borrow_mut();
            build_tunnel_request(
                &self.endpoint,
                &self.authorization_headers.borrow(),
                "",
                &mut request_line,
                &mut request.extra_headers,
            );
            create_spdy_headers_from_http_request(&request, &request.extra_headers, &mut headers);
        }
        self.stream.write_headers(headers, self.preamble_index >= 0)
    }

    fn do_send_request_complete(&self, result: i32) -> i32 {
        if result == base::OK {
            self.next_state.set(State::ReadReply);
        }
        result
    }

    fn do_read_reply(&self) -> i32 {
        self.next_state.set(State::ReadReplyComplete);
        let socket = self.weak_self.clone();
        let (headers, rv) = self.stream.read_initial_headers(Box::new(move |headers, rv| {
            if let Some(socket) = socket.upgrade() {
                socket.on_read_response_headers_complete(headers, rv);
            }
        }));
        if self.use_fast_open.get() && rv == base::ERR_IO_PENDING {
            self.read_headers_pending.set(Some(true));
            self.next_state.set(State::ConnectComplete);
            return base::OK;
        }
        if rv != base::OK {
            return rv;
        }
        self.process_response_headers(headers)
    }

    fn response_headers(&self) -> Rc<ResponseHeaders> {
        self.response.borrow().headers.clone().expect("no response headers")
    }

    fn do_read_reply_complete(&self, result: i32) -> i32 {
        if result != base::OK {
            return result;
        }
        if self.response_headers().version < Version::HTTP10 {
            return base::ERR_TUNNEL_CONNECTION_FAILED;
        }
        self.next_state.set(State::ProcessResponseHeaders);
        base::OK
    }

    fn do_process_response_headers(&self) -> i32 {
        self.next_state.set(State::ProcessResponseHeadersComplete);
        if let Some(delegate) = &self.proxy_delegate {
            let headers = self.response_headers();
            if self.preamble_index >= 0 {
                delegate.on_preamble_headers_received(
                    &self.proxy_chain,
                    self.proxy_chain_index,
                    self.preamble_index,
                    &headers,
                );
                return base::OK;
            }
            return delegate.on_tunnel_headers_received(&self.proxy_chain, self.proxy_chain_index, &headers);
        }
        base::OK
    }

    fn do_process_response_headers_complete(&self, result: i32) -> i32 {
        if result != base::OK {
            return result;
        }
        self.next_state.set(State::ProcessResponseCode);
        base::OK
    }

    fn do_process_response_code(&self) -> i32 {
        if self.preamble_index >= 0 {
            self.next_state.set(State::ConnectComplete);
            return base::OK;
        }
        match self.response_headers().status_code {
            200 => {
                self.next_state.set(State::ConnectComplete);
                base::OK
            }
            407 => {
                self.next_state.set(State::ConnectComplete);
                let mut response = self.response.borrow_mut();
                sanitize_proxy_auth(&mut response);
                handle_proxy_auth_challenge(&self.auth, &mut response)
            }
            _ => base::ERR_TUNNEL_CONNECTION_FAILED,
        }
    }

    pub(super) fn on_read_response_headers_complete(&self, headers: Option<HttpHeaderBlock>, mut result: i32) {
        if self.use_fast_open.get() && self.read_headers_pending.get().is_some() {
            self.read_headers_pending.set(Some(false));
            if self.next_state.get() == State::Disconnected {
                return;
            }
            if self.next_state.get() == State::ConnectComplete {
                self.next_state.set(State::ReadReplyComplete);
            }
        }
        if result == base::OK {
            result = self.process_response_headers(headers);
        }
        if result != base::ERR_IO_PENDING {
            self.on_io_complete(result);
        }
    }

    fn process_response_headers(&self, headers: Option<HttpHeaderBlock>) -> i32 {
        if spdy_headers_to_http_response(headers.as_ref(), &mut self.response.borrow_mut()) != base::OK {
            return base::ERR_QUIC_PROTOCOL_ERROR;
        }
        base::OK
    }
}

impl AsyncStream for QuicProxyClientSocket {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if self.next_state.get() == State::Disconnected {
            return disconnected_error(self.err.get());
        }
        if !self.stream.is_open() {
            return 0;
        }

        let socket = self.weak_self.clone();
        let rv = self.stream.read_body(
            buf,
            Box::new(move |rv| {
                if let Some(socket) = socket.upgrade() {
                    socket.on_read_complete(rv);
                }
            }),
        );
        if rv == base::ERR_IO_PENDING {
            self.read_callback.replace(Some(callback));
        }
        rv
    }

    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if self.next_state.get() != State::ConnectComplete {
            return disconnected_error(self.err.get());
        }

        let len = buf.len();
        let socket = self.weak_self.clone();
        let rv = self.stream.write_stream_data(
            buf,
            false,
            Box::new(move |rv| {
                if let Some(socket) = socket.upgrade() {
                    socket.on_write_complete(rv);
                }
            }),
        );
        if rv == base::OK {
            return len as i32;
        }
        if rv == base::ERR_IO_PENDING {
            self.write_callback.replace(Some(callback));
            self.write_buf_len.set(len);
        }
        rv
    }

    fn close_write_async(&self, _: CompletionOnceCallback) -> i32 {
        if self.next_state.get() != State::ConnectComplete {
            return disconnected_error(self.err.get());
        }
        self.stream.close_write()
    }
}

impl StreamSocket for QuicProxyClientSocket {
    fn close(&self) {
        if self.closed.replace(true) {
            return;
        }
        let callbacks = (self.connect_callback.take(), self.read_callback.take(), self.write_callback.take());
        self.write_buf_len.set(0);
        self.next_state.set(State::Disconnected);
        self.stream.close();
        drop(callbacks);
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.stream.remote_addr()
    }

    fn is_connected(&self) -> bool {
        self.next_state.get() == State::ConnectComplete && self.stream.is_open()
    }

    fn is_connected_and_idle(&self) -> bool {
        self.is_connected() && !self.stream.has_bytes_to_read()
    }
}
