// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{self, AsyncStream, CompletionOnceCallback, IOBuffer, StreamSocket};
use crate::internal::url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HttpProxySocketState {
    None,
    GenerateAuthToken,
    GenerateAuthTokenComplete,
    CalculateHeaders,
    CalculateHeadersComplete,
    SendRequest,
    SendRequestComplete,
    ReadHeaders,
    ReadHeadersComplete,
    ProcessResponseHeaders,
    ProcessResponseHeadersComplete,
    ProcessResponseCode,
    // STATE_DRAIN_BODY and STATE_DRAIN_BODY_COMPLETE are only used for
    // interactive authentication.
    Done,
}
use HttpProxySocketState as State;

pub(super) struct HttpProxyClientSocket {
    weak_self: Weak<HttpProxyClientSocket>,
    next_state: Cell<State>,
    request: RequestInfo,
    /// Shared with the parser while it reads the reply.
    response: Rc<RefCell<ResponseInfo>>,
    socket: Rc<dyn StreamSocket>,
    disconnected: Cell<bool>,
    http_stream_parser: RefCell<Option<Rc<StreamParser>>>,

    callback: RefCell<Option<CompletionOnceCallback>>,
    endpoint: base::HostPortPair,
    auth: Rc<AuthController>,
    request_line: RefCell<String>,
    request_headers: RefCell<RequestHeaders>,
    authorization_headers: RefCell<RequestHeaders>,
    proxy_delegate_headers: RefCell<RequestHeaders>,
    proxy_chain: base::ProxyChain,
    proxy_chain_index: usize,
    proxy_delegate: Option<Rc<dyn ProxyDelegate>>,
}

impl HttpProxyClientSocket {
    pub(super) fn new(
        socket: Rc<dyn StreamSocket>,
        endpoint: base::HostPortPair,
        proxy_chain: base::ProxyChain,
        proxy_chain_index: usize,
        auth: Rc<AuthController>,
        proxy_delegate: Option<Rc<dyn ProxyDelegate>>,
    ) -> Rc<HttpProxyClientSocket> {
        Rc::new_cyclic(|weak_self| HttpProxyClientSocket {
            weak_self: weak_self.clone(),
            next_state: Cell::new(State::None),
            request: RequestInfo {
                // endpoint has already been canonicalized by the caller.
                url: url::GURL::new(format!("https://{}", endpoint.to_string()).as_bytes()),
                method: "CONNECT".to_string(),
                extra_headers: RequestHeaders::new(),
            },
            response: Rc::new(RefCell::new(ResponseInfo::default())),
            socket,
            disconnected: Cell::new(false),
            http_stream_parser: RefCell::new(None),
            callback: RefCell::new(None),
            endpoint,
            auth,
            request_line: RefCell::new(String::new()),
            request_headers: RefCell::new(RequestHeaders::new()),
            authorization_headers: RefCell::new(RequestHeaders::new()),
            proxy_delegate_headers: RefCell::new(RequestHeaders::new()),
            proxy_chain,
            proxy_chain_index,
            proxy_delegate,
        })
    }

    pub(super) fn connect(&self, callback: CompletionOnceCallback) -> i32 {
        if self.next_state.get() == State::Done {
            return base::OK;
        }
        self.next_state.set(State::GenerateAuthToken);
        let rv = self.do_loop(base::OK);
        if rv == base::ERR_IO_PENDING {
            self.callback.replace(Some(callback));
        }
        rv
    }

    fn io_callback(&self) -> CompletionOnceCallback {
        let weak = self.weak_self.clone();
        Box::new(move |rv| {
            if let Some(s) = weak.upgrade() {
                s.on_io_complete(rv);
            }
        })
    }

    fn on_io_complete(&self, rv: i32) {
        if self.disconnected.get() {
            return;
        }
        let rv = self.do_loop(rv);
        if rv != base::ERR_IO_PENDING {
            let callback = self.callback.take();
            if let Some(callback) = callback {
                callback(rv);
            }
        }
    }

    fn do_loop(&self, last_io_result: i32) -> i32 {
        let mut rv = last_io_result;
        loop {
            let state = self.next_state.replace(State::None);
            rv = match state {
                State::GenerateAuthToken => self.do_generate_auth_token(),
                State::GenerateAuthTokenComplete => self.do_generate_auth_token_complete(rv),
                State::CalculateHeaders => self.do_calculate_headers(),
                State::CalculateHeadersComplete => self.do_calculate_headers_complete(rv),
                State::SendRequest => self.do_send_request(),
                State::SendRequestComplete => self.do_send_request_complete(rv),
                State::ReadHeaders => self.do_read_headers(),
                State::ReadHeadersComplete => self.do_read_headers_complete(rv),
                State::ProcessResponseHeaders => self.do_process_response_headers(),
                State::ProcessResponseHeadersComplete => self.do_process_response_headers_complete(rv),
                State::ProcessResponseCode => self.do_process_response_code(),
                State::None | State::Done => return base::ERR_FAILED,
            };
            if rv == base::ERR_IO_PENDING || matches!(self.next_state.get(), State::None | State::Done) {
                return rv;
            }
        }
    }

    fn do_generate_auth_token(&self) -> i32 {
        self.next_state.set(State::GenerateAuthTokenComplete);
        self.auth.maybe_generate_auth_token(&self.request)
    }

    fn do_generate_auth_token_complete(&self, result: i32) -> i32 {
        if result == base::OK {
            self.next_state.set(State::CalculateHeaders);
        }
        result
    }

    fn do_calculate_headers(&self) -> i32 {
        if !self.request_line.borrow().is_empty() {
            self.next_state.set(State::SendRequest);
            return base::OK;
        }
        self.next_state.set(State::CalculateHeadersComplete);
        let mut authorization_headers = RequestHeaders::new();
        self.proxy_delegate_headers.borrow_mut().clear();
        if self.auth.have_auth() {
            self.auth.add_authorization_header(&mut authorization_headers);
        }
        self.authorization_headers.replace(authorization_headers);
        if let Some(delegate) = &self.proxy_delegate {
            match delegate.on_before_tunnel_request(&self.proxy_chain, self.proxy_chain_index) {
                Ok(headers) => {
                    self.proxy_delegate_headers.replace(headers);
                }
                Err(err) => return err,
            }
        }
        base::OK
    }

    fn do_calculate_headers_complete(&self, result: i32) -> i32 {
        if result != base::OK {
            return result;
        }
        self.next_state.set(State::SendRequest);
        result
    }

    fn do_send_request(&self) -> i32 {
        self.next_state.set(State::SendRequestComplete);
        if self.request_line.borrow().is_empty() {
            let mut extra_headers = RequestHeaders::new();
            extra_headers.merge_from(&self.authorization_headers.borrow());
            extra_headers.merge_from(&self.proxy_delegate_headers.borrow());
            build_tunnel_request(
                &self.endpoint,
                &extra_headers,
                "",
                &mut self.request_line.borrow_mut(),
                &mut self.request_headers.borrow_mut(),
            );
        }
        // No auth restart reuses a transport in the outbound client.
        let parser = StreamParser::new(
            self.socket.clone(),
            false,
            self.request.url.clone(),
            self.request.method.clone(),
            Rc::new(RefCell::new(base::GrowableIOBuffer::new())),
        );
        self.http_stream_parser.replace(Some(parser.clone()));
        let request_line = self.request_line.borrow().clone();
        let request_headers = self.request_headers.borrow().clone();
        parser.send_request(request_line, &request_headers, &self.response, self.io_callback())
    }

    fn do_send_request_complete(&self, result: i32) -> i32 {
        if result != base::OK {
            return result;
        }
        self.next_state.set(State::ReadHeaders);
        base::OK
    }

    fn parser(&self) -> Rc<StreamParser> {
        self.http_stream_parser.borrow().clone().expect("no stream parser")
    }

    fn do_read_headers(&self) -> i32 {
        self.next_state.set(State::ReadHeadersComplete);
        self.parser().read_response_headers(self.io_callback())
    }

    fn response_headers(&self) -> Rc<ResponseHeaders> {
        self.response.borrow().headers.clone().expect("no response headers")
    }

    fn do_read_headers_complete(&self, result: i32) -> i32 {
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
            return delegate.on_tunnel_headers_received(
                &self.proxy_chain,
                self.proxy_chain_index,
                &self.response_headers(),
            );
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
        match self.response_headers().status_code {
            200 => {
                if self.parser().is_more_data_buffered() {
                    return base::ERR_TUNNEL_CONNECTION_FAILED;
                }
                self.next_state.set(State::Done);
                // The successful tunnel no longer needs the parser's header buffer.
                let parser = self.http_stream_parser.take();
                drop(parser);
                base::OK
            }
            407 => {
                let mut response = self.response.borrow_mut();
                sanitize_proxy_auth(&mut response);
                handle_proxy_auth_challenge(&self.auth, &mut response)
            }
            _ => base::ERR_TUNNEL_CONNECTION_FAILED,
        }
    }

    /// CheckDone prevents the caller from reading a proxy-auth response body
    /// as tunnel data.
    fn check_done(&self) -> bool {
        self.next_state.get() == State::Done && !self.disconnected.get()
    }
}

impl AsyncStream for HttpProxyClientSocket {
    fn read_async(&self, buf: IOBuffer, done: CompletionOnceCallback) -> i32 {
        if !self.check_done() {
            return base::ERR_TUNNEL_CONNECTION_FAILED;
        }
        if buf.is_empty() {
            return 0;
        }
        self.socket.read_async(buf, done)
    }

    fn write_async(&self, buf: IOBuffer, done: CompletionOnceCallback) -> i32 {
        if !self.check_done() {
            return base::ERR_TUNNEL_CONNECTION_FAILED;
        }
        self.socket.write_async(buf, done)
    }

    fn close_write_async(&self, done: CompletionOnceCallback) -> i32 {
        if !self.check_done() {
            return base::ERR_TUNNEL_CONNECTION_FAILED;
        }
        self.socket.close_write_async(done)
    }
}

impl StreamSocket for HttpProxyClientSocket {
    fn close(&self) {
        if self.disconnected.replace(true) {
            return;
        }
        let callback = self.callback.take();
        // Dropping the parser drops its callback with it.
        let parser = self.http_stream_parser.take();
        self.socket.close();
        drop((callback, parser));
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.socket.remote_addr()
    }

    fn is_connected(&self) -> bool {
        self.check_done() && self.socket.is_connected()
    }

    fn is_connected_and_idle(&self) -> bool {
        self.check_done() && self.socket.is_connected_and_idle()
    }

    fn observe_idle_transport(&self) {
        self.socket.observe_idle_transport();
    }
}
