// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::net::base::{self, AsyncStream, CompletionOnceCallback, IOBuffer, StreamSocket};
use crate::internal::net::spdy;
use crate::internal::quiche::common::HttpHeaderBlock;
use crate::internal::url;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SpdyProxySocketState {
    Disconnected,
    GenerateAuthToken,
    GenerateAuthTokenComplete,
    CalculateHeaders,
    CalculateHeadersComplete,
    SendRequest,
    SendRequestComplete,
    ReadReplyComplete,
    ProcessResponseHeaders,
    ProcessResponseHeadersComplete,
    ProcessResponseCode,
    Open,
    Closed,
}
use SpdyProxySocketState as State;

pub(super) struct SpdyProxyClientSocket {
    next_state: Cell<State>,
    spdy_stream: Rc<dyn spdy::ClientStream>,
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
    /// std::optional<bool> read_headers_pending_. The header callback tests
    /// presence. OnIOComplete tests equality to false.
    read_headers_pending: Cell<Option<bool>>,
    err: Cell<i32>,
    closed: Cell<bool>,
    use_fast_open: Cell<bool>,
    preamble_index: i32,
}

impl SpdyProxyClientSocket {
    pub(super) fn new(
        spdy_stream: Rc<dyn spdy::ClientStream>,
        chain: base::ProxyChain,
        chain_index: usize,
        endpoint: base::HostPortPair,
        auth: Rc<AuthController>,
        delegate: Option<Rc<dyn ProxyDelegate>>,
    ) -> Rc<SpdyProxyClientSocket> {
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
        let s = Rc::new(SpdyProxyClientSocket {
            next_state: Cell::new(State::Disconnected),
            spdy_stream,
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
            read_headers_pending: Cell::new(None),
            err: Cell::new(base::OK),
            closed: Cell::new(false),
            use_fast_open: Cell::new(false),
            preamble_index,
        });
        let delegate: Weak<dyn spdy::StreamDelegate> = Rc::downgrade(&(s.clone() as Rc<dyn spdy::StreamDelegate>));
        s.spdy_stream.set_delegate(Some(delegate));
        s
    }

    /// The callback runs only after ERR_IO_PENDING. SendRequestHeaders never
    /// completes inside this call, so it can be registered afterwards.
    pub(super) fn connect(&self, callback: CompletionOnceCallback) -> i32 {
        if self.next_state.get() == State::Open {
            return base::OK;
        }
        self.next_state.set(State::GenerateAuthToken);
        let rv = self.do_loop(base::OK);
        if rv == base::ERR_IO_PENDING {
            self.connect_callback.replace(Some(callback));
        }
        rv
    }

    fn run_connect_callback(&self, rv: i32) {
        let callback = self.connect_callback.take();
        if let Some(callback) = callback {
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
                self.spdy_stream.fail_pending_read(rv);
            }
            return;
        }
        self.run_connect_callback(rv);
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
                State::ReadReplyComplete => self.do_read_reply_complete(rv),
                State::ProcessResponseHeaders => self.do_process_response_headers(),
                State::ProcessResponseHeadersComplete => self.do_process_response_headers_complete(rv),
                State::ProcessResponseCode => self.do_process_response_code(),
                State::Disconnected | State::Open | State::Closed => return base::ERR_FAILED,
            };
            if rv == base::ERR_IO_PENDING || matches!(self.next_state.get(), State::Disconnected | State::Open) {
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
            let mut priority = None;
            if path == b"/" || path.ends_with(b".css") {
                priority = Some(spdy::Priority::Highest);
            } else if path.ends_with(b".js") {
                priority = Some(spdy::Priority::Low);
            }
            if let Some(priority) = priority {
                let rv = self.spdy_stream.set_priority(priority);
                if rv != base::OK {
                    return rv;
                }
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
        self.spdy_stream.send_request_headers(headers, self.preamble_index >= 0)
    }

    fn do_send_request_complete(&self, result: i32) -> i32 {
        if result != base::OK {
            return result;
        }
        if self.use_fast_open.get() {
            self.read_headers_pending.set(Some(true));
            self.next_state.set(State::Open);
            return base::OK;
        }
        self.next_state.set(State::ReadReplyComplete);
        base::ERR_IO_PENDING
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
            self.next_state.set(State::Open);
            return base::OK;
        }
        match self.response_headers().status_code {
            200 => {
                self.next_state.set(State::Open);
                base::OK
            }
            407 => {
                self.next_state.set(State::Open);
                let mut response = self.response.borrow_mut();
                sanitize_proxy_auth(&mut response);
                handle_proxy_auth_challenge(&self.auth, &mut response)
            }
            _ => base::ERR_TUNNEL_CONNECTION_FAILED,
        }
    }
}

/// The DATA delegate owns the read queue and the single pending read, even
/// while Fast Open is waiting for the CONNECT response.
impl AsyncStream for SpdyProxyClientSocket {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if self.next_state.get() == State::Disconnected {
            return disconnected_error(self.err.get());
        }
        self.spdy_stream.read_async(buf, callback)
    }

    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if self.next_state.get() == State::Disconnected {
            return disconnected_error(self.err.get());
        }
        self.spdy_stream.write_async(buf, callback)
    }

    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32 {
        if self.next_state.get() == State::Disconnected {
            return disconnected_error(self.err.get());
        }
        self.spdy_stream.close_write_async(callback)
    }
}

impl StreamSocket for SpdyProxyClientSocket {
    fn close(&self) {
        if self.closed.replace(true) {
            return;
        }
        let callback = self.connect_callback.take();
        self.next_state.set(State::Disconnected);
        self.spdy_stream.close();
        drop(callback);
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.spdy_stream.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.spdy_stream.remote_addr()
    }

    fn is_connected(&self) -> bool {
        // OnClose after HEADERS is delivered to the HTTP/2 delegate.
        // Its stream is then CLOSED even if buffered bytes remain.
        self.next_state.get() == State::Open && !self.spdy_stream.is_closed()
    }

    fn is_connected_and_idle(&self) -> bool {
        self.is_connected() && self.spdy_stream.read_buffer_empty() && self.spdy_stream.is_open()
    }
}

impl spdy::StreamDelegate for SpdyProxyClientSocket {
    fn on_headers_sent(&self) {
        self.on_io_complete(base::OK);
    }

    fn on_headers_received(&self, headers: &HttpHeaderBlock) {
        if self.use_fast_open.get()
            && self.read_headers_pending.get().is_some()
            && self.next_state.get() == State::Open
        {
            self.read_headers_pending.set(Some(false));
            self.next_state.set(State::ReadReplyComplete);
        }
        if self.next_state.get() != State::ReadReplyComplete {
            return;
        }
        let rv = spdy_headers_to_http_response(Some(headers), &mut self.response.borrow_mut());
        self.on_io_complete(rv);
    }

    /// The stream delegate in net/http2 drains buffered DATA and completes
    /// outstanding writes. Before the reply a pending Fast Open read sees EOF.
    fn on_close(&self, status: i32) {
        let state = self.next_state.get();
        let connecting = state != State::Disconnected && state < State::Open;
        if state == State::Open {
            self.next_state.set(State::Closed);
        } else {
            self.next_state.set(State::Disconnected);
        }
        if connecting {
            self.run_connect_callback(status);
        }
    }
}
