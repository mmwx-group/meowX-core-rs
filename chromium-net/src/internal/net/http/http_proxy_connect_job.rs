// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_proxy_connect_job.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Package http establishes proxy tunnels, negotiates authentication and
//! reuses sessions.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::TimeDelta;
use crate::internal::net::base::{self, CompletionOnceCallback, StreamSocket};
use crate::internal::net::{http2, http3, socket, spdy, ssl};
use crate::internal::url;

pub(super) const MOBILE: bool = cfg!(any(target_os = "android", target_os = "ios"));

/// kHttpProxyConnectJobTunnelTimeout starts after the TCP/TLS connection
/// or before requesting the QUIC session. It is unrelated to NaiveConfig's
/// tunnel-timeout, which limits the lifetime of a network partition.
pub(super) fn http_proxy_connect_job_tunnel_timeout() -> TimeDelta {
    if MOBILE {
        return TimeDelta::from_seconds(10);
    }
    TimeDelta::from_seconds(30)
}

pub(super) fn make_proxy_url(server: &base::ProxyServer) -> url::GURL {
    let is_https = server.is_https() || server.is_quic();
    let scheme = if is_https { "https://" } else { "http://" };
    url::GURL::new(format!("{scheme}{}", server.host_port_pair().to_string()).as_bytes())
}

/// HttpProxySocketParams for a single CONNECT. The proxy address and TLS
/// preferences belong to this job, including any retry.
#[derive(Clone)]
pub(super) struct HttpProxySocketParams {
    /// Set for an HTTPS proxy.
    pub(super) ssl_params: Option<socket::SSLSocketParams>,
    pub(super) endpoint: base::HostPortPair,
    pub(super) proxy_chain: base::ProxyChain,
    pub(super) proxy_chain_index: usize,
    pub(super) network_anonymization_key: base::NetworkAnonymizationKey,
}

impl HttpProxySocketParams {
    pub(super) fn proxy_server(&self) -> &base::ProxyServer {
        self.proxy_chain.get_proxy_server(self.proxy_chain_index)
    }
}

/// STATE_RESTART_WITH_AUTH is left out: a fixed proxy has no interactive auth
/// callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HttpProxyConnectState {
    BeginConnect,
    TransportConnect,
    TransportConnectComplete,
    HttpProxyConnect,
    HttpProxyConnectComplete,
    SpdyProxyCreateStream,
    SpdyProxyCreateStreamComplete,
    QuicProxyCreateSession,
    QuicProxyCreateStream,
    QuicProxyCreateStreamComplete,
    None,
}
use HttpProxyConnectState as State;

/// The transport of the tunnel, before a proxy socket takes it over.
#[derive(Clone)]
pub(super) enum NestedSocket {
    Tcp(Rc<base::HostStream>),
    Ssl(Rc<dyn ssl::ClientSocket>),
}

impl NestedSocket {
    pub(super) fn close(&self) {
        match self {
            NestedSocket::Tcp(s) => s.close(),
            NestedSocket::Ssl(s) => s.close(),
        }
    }

    fn into_stream_socket(self) -> Rc<dyn StreamSocket> {
        match self {
            NestedSocket::Tcp(s) => s,
            NestedSocket::Ssl(s) => s,
        }
    }
}

/// A job owns one tunnel attempt. Every callback reenters DoLoop on the same
/// network sequence, at its corresponding Do*Complete step.
pub(super) struct HttpProxyConnectJob {
    pub(super) weak_self: Weak<HttpProxyConnectJob>,
    pub(super) connect_job: Rc<socket::ConnectJob<Rc<dyn StreamSocket>>>,
    pub(super) params: HttpProxySocketParams,
    pub(super) next_state: Cell<State>,
    /// The connection being established. Dropping it cancels it.
    pub(super) nested_connect_job: RefCell<Option<Rc<dyn Any>>>,
    pub(super) nested_socket: RefCell<Option<NestedSocket>>,
    pub(super) transport_socket: RefCell<Option<Rc<dyn StreamSocket>>>,
    pub(super) spdy_stream_request: RefCell<Option<Rc<dyn spdy::StreamRequest>>>,
    pub(super) quic_session_request: RefCell<Option<Rc<http3::SessionRequest>>>,
    pub(super) quic_session: RefCell<Option<Rc<http3::SessionHandle>>>,
    pub(super) http_auth_controller: Rc<AuthController>,

    pub(super) session: Rc<NetworkSession>,
    pub(super) state: Rc<socket::ConnectState>,
    pub(super) callback: RefCell<Option<socket::ConnectCallback>>,
}

/// No NetworkQualityEstimator is installed for a Naive proxy.
fn alternate_nested_connection_timeout() -> TimeDelta {
    if MOBILE {
        return http_proxy_connect_job_tunnel_timeout();
    }
    TimeDelta::default()
}

impl HttpProxyConnectJob {
    pub(super) fn new(
        session: &Rc<NetworkSession>,
        params: HttpProxySocketParams,
        state: Rc<socket::ConnectState>,
        callback: socket::ConnectCallback,
    ) -> Rc<HttpProxyConnectJob> {
        let http_auth_controller = AuthController::new(
            AuthTarget::AuthProxy,
            make_proxy_url(params.proxy_server()),
            params.network_anonymization_key.clone(),
            session.http_auth_cache.clone(),
            session.http_auth_handler_factory.clone(),
        );
        Rc::new_cyclic(|weak_self| HttpProxyConnectJob {
            weak_self: weak_self.clone(),
            connect_job: socket::ConnectJob::new(&session.context.runner, TimeDelta::default()),
            params,
            next_state: Cell::new(State::None),
            nested_connect_job: RefCell::new(None),
            nested_socket: RefCell::new(None),
            transport_socket: RefCell::new(None),
            spdy_stream_request: RefCell::new(None),
            quic_session_request: RefCell::new(None),
            quic_session: RefCell::new(None),
            http_auth_controller,
            session: session.clone(),
            state,
            callback: RefCell::new(Some(callback)),
        })
    }

    pub(super) fn connect_internal(&self) -> i32 {
        self.next_state.set(State::BeginConnect);
        self.do_loop(base::OK)
    }

    fn get_proxy_server_scheme(&self) -> base::ProxyScheme {
        self.params.proxy_server().scheme()
    }

    fn io_callback(&self) -> CompletionOnceCallback {
        let weak = self.weak_self.clone();
        Box::new(move |rv| {
            if let Some(j) = weak.upgrade() {
                j.on_io_complete(rv);
            }
        })
    }

    pub(super) fn on_io_complete(&self, result: i32) {
        let rv = self.do_loop(result);
        if rv != base::ERR_IO_PENDING {
            self.connect_job.notify_delegate_of_completion(rv);
        }
    }

    fn do_loop(&self, result: i32) -> i32 {
        let mut rv = result;
        loop {
            let state = self.next_state.replace(State::None);
            rv = match state {
                State::BeginConnect => self.do_begin_connect(),
                State::TransportConnect => self.do_transport_connect(),
                State::TransportConnectComplete => self.do_transport_connect_complete(rv),
                State::HttpProxyConnect => self.do_http_proxy_connect(),
                State::HttpProxyConnectComplete => self.do_http_proxy_connect_complete(rv),
                State::SpdyProxyCreateStream => self.do_spdy_proxy_create_stream(),
                State::SpdyProxyCreateStreamComplete => self.do_spdy_proxy_create_stream_complete(rv),
                State::QuicProxyCreateSession => self.do_quic_proxy_create_session(),
                State::QuicProxyCreateStream => self.do_quic_proxy_create_stream(rv),
                State::QuicProxyCreateStreamComplete => self.do_quic_proxy_create_stream_complete(rv),
                State::None => return base::ERR_FAILED,
            };
            if rv == base::ERR_IO_PENDING || self.next_state.get() == State::None {
                return rv;
            }
        }
    }

    fn do_begin_connect(&self) -> i32 {
        self.connect_job.reset_timer(alternate_nested_connection_timeout());
        match self.get_proxy_server_scheme() {
            base::ProxyScheme::SchemeQUIC => {
                self.next_state.set(State::QuicProxyCreateSession);
                self.state.establishing_proxy_tunnel();
                base::OK
            }
            base::ProxyScheme::SchemeHTTP | base::ProxyScheme::SchemeHTTPS => {
                self.next_state.set(State::TransportConnect);
                base::OK
            }
            _ => base::ERR_UNEXPECTED,
        }
    }

    fn do_transport_connect(&self) -> i32 {
        let s = &self.session;
        let scheme = self.get_proxy_server_scheme();
        if s.closed.get() {
            return base::ERR_ABORTED;
        }
        if scheme == base::ProxyScheme::SchemeHTTPS
            && s.spdy_session_pool.find_available_session(&self.create_spdy_session_key()).is_some()
        {
            self.state.establishing_proxy_tunnel();
            self.next_state.set(State::SpdyProxyCreateStream);
            return base::OK;
        }

        self.next_state.set(State::TransportConnectComplete);
        self.start_transport_connect(scheme)
    }

    /// Only the first proxy hop is used. Go joins the underlying error to
    /// ERR_PROXY_CONNECTION_FAILED; the host here reports its own cause.
    fn do_transport_connect_complete(&self, result: i32) -> i32 {
        if result != base::OK {
            if result == base::ERR_ABORTED {
                return result;
            }
            // The TLS job has more to say than its net error.
            if self.state.failure().is_none() {
                self.state.set_failure(Some(socket::ConnectFailure { error: result, detail: String::new() }));
            }
            if base::is_certificate_error(result) {
                return base::ERR_PROXY_CERTIFICATE_INVALID;
            }
            if result == base::ERR_SSL_CLIENT_AUTH_CERT_NEEDED {
                return result;
            }
            return base::ERR_PROXY_CONNECTION_FAILED;
        }

        let next_proto = match &*self.nested_socket.borrow() {
            None => return base::ERR_PROXY_CONNECTION_FAILED,
            Some(NestedSocket::Ssl(tls)) => tls.negotiated_protocol(),
            Some(NestedSocket::Tcp(_)) => String::new(),
        };
        self.state.establishing_proxy_tunnel();
        if next_proto == "h2" {
            self.next_state.set(State::SpdyProxyCreateStream);
        } else {
            if self.session.closed.get() {
                return base::ERR_ABORTED;
            }
            self.next_state.set(State::HttpProxyConnect);
        }
        base::OK
    }

    fn do_http_proxy_connect(&self) -> i32 {
        self.next_state.set(State::HttpProxyConnectComplete);
        self.reset_tunnel_timer();
        let nested_socket = self.nested_socket.take().expect("no transport for CONNECT");
        let socket = HttpProxyClientSocket::new(
            nested_socket.into_stream_socket(),
            self.params.endpoint.clone(),
            self.params.proxy_chain.clone(),
            self.params.proxy_chain_index,
            self.http_auth_controller.clone(),
            self.session.context.proxy_delegate.clone(),
        );
        self.transport_socket.replace(Some(socket.clone()));
        socket.connect(self.io_callback())
    }

    fn do_http_proxy_connect_complete(&self, result: i32) -> i32 {
        match result {
            base::ERR_PROXY_AUTH_REQUESTED => self.on_auth_challenge(),
            base::ERR_HTTP_1_1_REQUIRED => base::ERR_PROXY_HTTP_1_1_REQUIRED,
            base::ERR_BAD_SSL_CLIENT_AUTH_CERT => base::ERR_PROXY_CONNECTION_FAILED,
            base::OK => {
                let socket = self.transport_socket.take();
                self.connect_job.set_socket(socket);
                base::OK
            }
            _ => result,
        }
    }

    fn do_spdy_proxy_create_stream(&self) -> i32 {
        self.reset_tunnel_timer();

        let s = &self.session;
        if s.closed.get() {
            return base::ERR_ABORTED;
        }
        let key = self.create_spdy_session_key();
        let nested_socket = self.nested_socket.take();
        // Another connection may have created the session during ALPN.
        let spdy_session = match s.spdy_session_pool.find_available_session(&key) {
            Some(session) => {
                if let Some(nested_socket) = nested_socket {
                    nested_socket.close();
                }
                session
            }
            None => {
                let tls = match nested_socket {
                    Some(NestedSocket::Ssl(tls)) => tls,
                    other => {
                        self.nested_socket.replace(other);
                        return base::ERR_CONNECTION_CLOSED;
                    }
                };
                match s.spdy_session_pool.create_available_session_from_socket(&key, tls) {
                    Ok(session) => session,
                    Err(err) => return err,
                }
            }
        };
        self.next_state.set(State::SpdyProxyCreateStreamComplete);
        let request = spdy_session.new_stream_request();
        self.spdy_stream_request.replace(Some(request.clone()));
        request.start_request(spdy::DEFAULT_PRIORITY, self.io_callback())
    }

    fn do_spdy_proxy_create_stream_complete(&self, result: i32) -> i32 {
        let request = self.spdy_stream_request.take();
        if result != base::OK {
            if result == base::ERR_BAD_SSL_CLIENT_AUTH_CERT {
                return base::ERR_PROXY_CONNECTION_FAILED;
            }
            return result;
        }
        self.next_state.set(State::HttpProxyConnectComplete);
        let stream = request
            .and_then(|request| request.release_stream())
            .expect("completed stream request without a stream");
        let socket = SpdyProxyClientSocket::new(
            stream,
            self.params.proxy_chain.clone(),
            self.params.proxy_chain_index,
            self.params.endpoint.clone(),
            self.http_auth_controller.clone(),
            self.session.context.proxy_delegate.clone(),
        );
        self.transport_socket.replace(Some(socket.clone()));
        socket.connect(self.io_callback())
    }

    fn do_quic_proxy_create_session(&self) -> i32 {
        self.reset_tunnel_timer();
        self.next_state.set(State::QuicProxyCreateStream);
        let Some(pool) = &self.session.quic_session_pool else {
            return base::ERR_UNEXPECTED;
        };
        let proxy_server = self.params.proxy_server().host_port_pair();
        let request = http3::SessionRequest::new(pool);
        self.quic_session_request.replace(Some(request.clone()));
        let quic_proxies = self.params.proxy_chain.prefix(self.params.proxy_chain_index);
        // The checking constructor receives HostPortPair::host(), including
        // bare IPv6, not the bracketed serialization used in the proxy URL.
        let destination = url::checked_https_origin(&proxy_server.host, proxy_server.port);
        request.request(
            destination,
            quic_proxies,
            self.params.network_anonymization_key.clone(),
            &make_proxy_url(self.params.proxy_server()),
            self.io_callback(),
        )
    }

    fn do_quic_proxy_create_stream(&self, result: i32) -> i32 {
        let request = self.quic_session_request.take();
        if result != base::OK {
            self.state.set_failure(request.and_then(|request| request.connect_failure()));
            return result;
        }
        self.next_state.set(State::QuicProxyCreateStreamComplete);
        let Some(quic_session) = request.and_then(|request| request.release_session_handle()) else {
            return base::ERR_CONNECTION_CLOSED;
        };
        self.quic_session.replace(Some(quic_session.clone()));
        quic_session.request_stream(self.io_callback())
    }

    fn do_quic_proxy_create_stream_complete(&self, result: i32) -> i32 {
        if result != base::OK {
            return result;
        }
        self.next_state.set(State::HttpProxyConnectComplete);
        // It stays here until the tunnel is up, to tell why the connection ended before.
        let quic_session = self.quic_session.borrow().clone().expect("completed stream request without a session");
        let quic_stream = quic_session.release_stream();
        let rv = spdy::QUICClientStream::set_priority(&*quic_stream, spdy::DEFAULT_PRIORITY);
        if rv != base::OK {
            spdy::QUICClientStream::close(&*quic_stream);
            return rv;
        }
        let socket = QuicProxyClientSocket::new(
            quic_stream,
            self.params.proxy_chain.clone(),
            self.params.proxy_chain_index,
            self.params.endpoint.clone(),
            self.http_auth_controller.clone(),
            self.session.context.proxy_delegate.clone(),
        );
        self.transport_socket.replace(Some(socket.clone()));
        socket.connect(self.io_callback())
    }

    /// TransportClientSocketPool::OnNeedsProxyAuth cannot bind a request
    /// without a ProxyAuthCallback. A fixed proxy completes with this error.
    fn on_auth_challenge(&self) -> i32 {
        self.connect_job.reset_timer(TimeDelta::default());
        base::ERR_PROXY_AUTH_REQUESTED
    }

    pub(super) fn create_spdy_session_key(&self) -> http2::SessionKey {
        http2::SessionKey {
            host_port_pair: self.params.proxy_server().host_port_pair().clone(),
            proxy_chain: self.params.proxy_chain.prefix(self.params.proxy_chain_index),
            network_anonymization_key: self.params.network_anonymization_key.clone(),
        }
    }
}
