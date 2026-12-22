// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/socket/ssl_client_socket_impl.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base::DelayedTaskHandle;
use crate::internal::boringssl::pki::der::Input;
use crate::internal::boringssl::ssl::{self as bssl, ErrWantCertificateVerify, ErrWantX509Lookup, Error};
use crate::internal::net::base::*;
use crate::internal::net::cert;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HandshakeState {
    StateNone,
    StateHandshake,
    StateHandshakeComplete,
}
use HandshakeState::*;

/// Go: `Conn`, a name the binding for a TLS implementation of the host has
/// already taken in this port.
pub struct SslClientSocketImpl {
    pub(super) user_read_callback: RefCell<Option<CompletionOnceCallback>>,
    pub(super) user_write_callback: RefCell<Option<CompletionOnceCallback>>,
    pub(super) user_read_buf: RefCell<Option<IOBuffer>>,
    pub(super) user_write_buf: RefCell<Option<IOBuffer>>,
    /// EOF (0) or a net error.
    pub(super) pending_read_error: Cell<Option<i32>>,

    pub(super) server_cert_seen: Cell<bool>,
    pub(super) completed_connect: Cell<bool>,
    pub(super) was_ever_used: Cell<bool>,
    pub(super) context: Rc<NativeClientContext>,
    pub(super) initial_session_cache_generation_number: Cell<u64>,
    pub(super) cert_verifier_request: RefCell<Option<cert::Request>>,
    pub(super) cert_verification_result: Cell<NetError>,

    /// Borrowed only while a BoringSSL call runs. Neither the BIO nor the
    /// callbacks set on the SSL call back into this socket from there, other
    /// than `verify_cert` and `new_session_callback`, which leave it alone.
    pub(super) tls: RefCell<Option<bssl::Conn>>,
    pub(super) bio: Rc<SocketBIOAdapter>,
    pub(super) host_and_port: HostPortPair,
    pub(super) ssl_config: SocketConfig,
    pub(super) disable_post_handshake_peek_for_testing: Cell<bool>,
    pub(super) next_handshake_state: Cell<HandshakeState>,
    pub(super) peek_complete: Cell<bool>,
    pub(super) closed: Cell<bool>,
    pub(super) negotiated_protocol: RefCell<String>,

    pub(super) false_start: Cell<bool>,

    // Go: socketIO, the state of the transport binding.
    pub(super) weak_self: Weak<SslClientSocketImpl>,
    pub(super) connect_callback: RefCell<Option<CompletionOnceCallback>>,
    pub(super) alert_timer: RefCell<DelayedTaskHandle>,
    pub(super) alert_pending: Cell<bool>,
    pub(super) connect_err: RefCell<Option<Error>>,
    pub(super) close_write: Cell<bool>,
}

pub const ERR_CLIENT_AUTH_CERT_NEEDED: NetError = ERR_SSL_CLIENT_AUTH_CERT_NEEDED;

pub(super) fn host_is_ip_address_no_brackets(host: &str) -> bool {
    assign_from_ip_literal(host.as_bytes()).is_some()
}

thread_local! {
    /// SSLClientSocketImpl::SSLContext is shared for the lifetime of the
    /// process in C++ and Go. It is not Send here, so each network sequence
    /// has one. Init binds callbacks on the individual SSL, like
    /// SSL_set_ex_data.
    static CLIENT_SSL_CONTEXT: Option<Rc<bssl::Context>> = new_ssl_context(!default_aes_hardware());
}

pub(super) fn client_ssl_context() -> Option<Rc<bssl::Context>> {
    CLIENT_SSL_CONTEXT.with(Clone::clone)
}

pub(super) fn new_ssl_context(no_aes_hardware: bool) -> Option<Rc<bssl::Context>> {
    let mut config = bssl::new_context(no_aes_hardware).ok()?;
    config.client_cert_requested = Some(Rc::new(|| Err(ErrWantX509Lookup.into())));
    config.reverify_on_resume = true;
    config.set_timeout(60 * 60);
    config.grease_enabled = true;
    config.grease_sig_algs = true;
    configure_certificate_compression(&mut config);
    Some(Rc::new(config))
}

/// The SSL_CONFIG, which Init can always reach: nothing has shared or
/// released it before the handshake.
fn ssl_config(tls: &mut bssl::Conn) -> &mut bssl::Config {
    tls.config_mut().expect("SSLClientSocketImpl: missing SSL_CONFIG")
}

impl SslClientSocketImpl {
    pub(super) fn new(
        client_context: &Rc<NativeClientContext>,
        conn: Option<Rc<dyn TransportSocket>>,
        host_and_port: HostPortPair,
        config: SocketConfig,
    ) -> Rc<SslClientSocketImpl> {
        Rc::new_cyclic(|weak| SslClientSocketImpl {
            user_read_callback: RefCell::new(None),
            user_write_callback: RefCell::new(None),
            user_read_buf: RefCell::new(None),
            user_write_buf: RefCell::new(None),
            pending_read_error: Cell::new(None),
            server_cert_seen: Cell::new(false),
            completed_connect: Cell::new(false),
            was_ever_used: Cell::new(false),
            context: client_context.clone(),
            initial_session_cache_generation_number: Cell::new(0),
            cert_verifier_request: RefCell::new(None),
            cert_verification_result: Cell::new(OK),
            tls: RefCell::new(None),
            bio: SocketBIOAdapter::new(conn, &client_context.runner, weak.clone()),
            host_and_port,
            ssl_config: config,
            disable_post_handshake_peek_for_testing: Cell::new(false),
            next_handshake_state: Cell::new(StateNone),
            peek_complete: Cell::new(false),
            closed: Cell::new(false),
            negotiated_protocol: RefCell::new(String::new()),
            false_start: Cell::new(false),
            weak_self: weak.clone(),
            connect_callback: RefCell::new(None),
            alert_timer: RefCell::default(),
            alert_pending: Cell::new(false),
            connect_err: RefCell::new(None),
            close_write: Cell::new(false),
        })
    }

    pub(super) fn with_tls<R>(&self, f: impl FnOnce(&mut bssl::Conn) -> R) -> R {
        f(self.tls.borrow_mut().as_mut().expect("SSLClientSocketImpl: missing SSL"))
    }

    /// Connect starts the handshake. The result, here or in the callback, is
    /// OK or a net error. Closing the socket drops the callback.
    pub fn connect(self: &Rc<Self>, callback: CompletionOnceCallback) -> i32 {
        if self.closed.get() {
            return ERR_ABORTED;
        }
        if self.bio.conn.is_none() {
            // Go: "naive: missing TLS transport".
            return ERR_UNEXPECTED;
        }
        let Some(client_ssl_context) = client_ssl_context() else {
            return ERR_UNEXPECTED;
        };
        if let Err(err) = self.init(client_ssl_context) {
            return map_native_handshake_error(&err);
        }

        self.with_tls(|tls| tls.set_connect_state());
        self.next_handshake_state.set(StateHandshake);
        let rv = self.finish_handshake(self.do_handshake_loop(Ok(())));
        if rv == ERR_IO_PENDING {
            *self.connect_callback.borrow_mut() = Some(callback);
        }
        rv
    }

    /// GetECHRetryConfigs is only called on ERR_ECH_NOT_NEGOTIATED.
    pub fn get_ech_retry_configs(&self) -> Vec<u8> {
        self.with_tls(|tls| tls.get_ech_retry_configs())
    }

    pub(super) fn disconnect(&self) {
        self.closed.set(true);
        // Take everything out first: dropping a callback may drop the owner.
        let request = self.cert_verifier_request.borrow_mut().take();
        drop(request);
        self.bio.discard_buffers();

        self.cancel_connect_callback();
        let read_callback = self.user_read_callback.borrow_mut().take();
        let write_callback = self.user_write_callback.borrow_mut().take();
        *self.user_read_buf.borrow_mut() = None;
        *self.user_write_buf.borrow_mut() = None;
        self.close_write.set(false);
        // The host still owns any in-flight ciphertext until its callback.
        if let Some(tls) = self.tls.borrow_mut().as_mut() {
            tls.abort();
        }
        drop((read_callback, write_callback));
    }

    pub fn was_ever_used(&self) -> bool {
        self.was_ever_used.get()
    }

    /// ReadIfReady retains only the callback, leaving the caller free to reuse buf.
    fn read_if_ready_internal(&self, buf: &IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if self.closed.get() {
            return ERR_ABORTED;
        }
        if self.user_read_callback.borrow().is_some() {
            return ERR_UNEXPECTED;
        }
        let rv = self.do_payload_read(buf);
        if rv == ERR_IO_PENDING {
            *self.user_read_callback.borrow_mut() = Some(callback);
            return ERR_IO_PENDING;
        }
        if rv > 0 {
            self.was_ever_used.set(true);
        }
        rv
    }

    pub(super) fn on_read_ready(&self) {
        self.retry_all_operations();
    }

    pub(super) fn on_write_ready(&self) {
        self.retry_all_operations();
    }

    /// SSLClientSocketImpl::Init. The single-hop proxy uses the default version
    /// range, does not enable TCP early data, and has no client credential.
    pub(super) fn init(&self, defaults: Rc<bssl::Context>) -> Result<(), Error> {
        let unexpected = || Error::Net(ERR_UNEXPECTED);
        let mut tls = self.tls.borrow_mut();
        let tls = tls.insert(bssl::new_ssl(defaults).map_err(|_| unexpected())?);
        let c = self.weak_self.clone();
        ssl_config(tls).verify_peer = Some(Rc::new(move |chain, ocsp, scts, ech_name_override| match c.upgrade() {
            Some(c) => c.verify_cert(chain, ocsp, scts, ech_name_override),
            None => Err(Error::Closed),
        }));
        let c = self.weak_self.clone();
        tls.new_session = Some(Box::new(move |session| {
            if let Some(c) = c.upgrade() {
                c.new_session_callback(session);
            }
        }));

        let host_is_ip_address = host_is_ip_address_no_brackets(&self.host_and_port.host);
        if !host_is_ip_address && !tls.set_tls_ext_host_name(&self.host_and_port.host) {
            return Err(unexpected());
        }

        if !ssl_config(tls).set_group_ids(&self.context.get_supported_groups(false)) {
            return Err(unexpected());
        }
        let key_shares = self.context.get_supported_groups(true);
        if !key_shares.is_empty() && !ssl_config(tls).set_client_key_shares(&key_shares) {
            return Err(unexpected());
        }

        if let Some(cache) = &self.context.cache {
            let mut cache = cache.borrow_mut();
            self.initial_session_cache_generation_number.set(cache.generation_number);
            let mut session = cache.lookup(&self.get_session_cache_key(String::new()));
            if session.is_none() {
                let peer_address = self.peer_ip();
                if !peer_address.is_empty() {
                    session = cache.lookup(&self.get_session_cache_key(peer_address));
                }
            }
            if session.is_some() {
                tls.set_session(session);
            }
        }

        tls.set_bio(Box::new(SocketBIO(self.bio.clone())));

        let (version_min, version_max) = (self.context.version_min, self.context.version_max);
        if version_min < bssl::TLS12 || version_max < bssl::TLS12 {
            return Err(unexpected());
        }
        if ssl_config(tls).set_min_proto_version(version_min).is_err()
            || ssl_config(tls).set_max_proto_version(version_max).is_err()
        {
            return Err(unexpected());
        }
        tls.legacy_server_connect = true;
        tls.enable_false_start = true;
        if !ssl_config(tls).set_strict_cipher_list("ALL:!aPSK:!ECDSA+SHA1:!3DES") {
            return Err(unexpected());
        }

        let verify_prefs = [
            bssl::SIGN_MLDSA44, bssl::SIGN_MLDSA65, bssl::SIGN_MLDSA87,
            bssl::SIGN_ECDSA_P256_SHA256, bssl::SIGN_RSA_PSS_RSAE_SHA256, bssl::SIGN_RSA_PKCS1_SHA256,
            bssl::SIGN_ECDSA_P384_SHA384, bssl::SIGN_RSA_PSS_RSAE_SHA384, bssl::SIGN_RSA_PKCS1_SHA384,
            bssl::SIGN_RSA_PSS_RSAE_SHA512, bssl::SIGN_RSA_PKCS1_SHA512,
        ];
        if ssl_config(tls).set_verify_algorithm_prefs(&verify_prefs).is_err() {
            return Err(unexpected());
        }
        ssl_config(tls).use_new_alps_codepoint = true;

        if !self.ssl_config.alpn_protos.is_empty() {
            let wire_protos = serialize_next_protos(&self.ssl_config.alpn_protos);
            ssl_config(tls).set_alpn_protos(&wire_protos);
            for proto in &self.ssl_config.alpn_protos {
                if let Some(settings) = self.ssl_config.application_settings.get(proto) {
                    if !ssl_config(tls).add_application_settings(proto, settings) {
                        return Err(unexpected());
                    }
                }
            }
        }

        ssl_config(tls).enable_sct = true;
        ssl_config(tls).enable_ocsp = true;
        tls.set_renegotiate_mode(bssl::RenegotiateExplicit);
        tls.set_shed_handshake_config(true);
        self.configure_ech(ssl_config(tls))?;
        ssl_config(tls).permute_extensions = true;
        let ids = &self.ssl_config.trust_anchor_ids;
        if !ids.is_empty() && !ssl_config(tls).set_requested_trust_anchors(ids) {
            return Err(unexpected());
        }

        Ok(())
    }

    pub(super) fn do_read_callback(&self, rv: i32) {
        if rv > 0 {
            self.was_ever_used.set(true);
        }
        *self.user_read_buf.borrow_mut() = None;
        let callback = self.user_read_callback.borrow_mut().take();
        if let Some(callback) = callback {
            callback(rv);
        }
    }

    pub(super) fn do_write_callback(&self, rv: i32) {
        if rv > 0 {
            self.was_ever_used.set(true);
        }
        *self.user_write_buf.borrow_mut() = None;
        self.close_write.set(false);
        let callback = self.user_write_callback.borrow_mut().take();
        if let Some(callback) = callback {
            callback(rv);
        }
    }

    fn do_handshake(&self) -> Result<(), Error> {
        let result = self.with_tls(|tls| tls.handshake());
        if let Err(err) = &result {
            if *err == ErrWantX509Lookup {
                return Err(Error::Net(ERR_CLIENT_AUTH_CERT_NEEDED));
            }
            if *err == ErrWantCertificateVerify {
                self.next_handshake_state.set(StateHandshake);
                return Err(Error::Net(ERR_IO_PENDING));
            }
            if bssl::wants_io(err) {
                self.next_handshake_state.set(StateHandshake);
                return Err(Error::Net(ERR_IO_PENDING));
            }
        }
        self.next_handshake_state.set(StateHandshakeComplete);
        result
    }

    fn do_handshake_complete(&self, result: Result<(), Error>) -> Result<(), Error> {
        result?;
        self.with_tls(|tls| {
            let proto = tls.negotiated_protocol();
            if !proto.is_empty() {
                *self.negotiated_protocol.borrow_mut() = next_proto_from_string(proto).to_string();
            }
            // CreateProxyParams calls ConfigureAlpn with renego_allowed=false for
            // every proxy protocol, including the no-ALPN fallback.
            tls.set_renegotiate_mode(bssl::RenegotiateNever);
        });
        // GetSSLInfo requires the peer certificate and the current cipher.
        if !self.get_ssl_info(&mut Info::default()) {
            panic!("SSLClientSocketImpl: incomplete session after handshake");
        }
        self.false_start
            .set(self.with_tls(|tls| tls.version() < bssl::TLS13 && !tls.did_resume() && tls.in_false_start()));
        self.completed_connect.set(true);
        self.next_handshake_state.set(StateNone);
        if !self.disable_post_handshake_peek_for_testing.get() {
            let c = self.weak_self.clone();
            self.context.runner.post_task(Box::new(move || {
                if let Some(c) = c.upgrade() {
                    c.post_handshake_peek();
                }
            }));
        }
        Ok(())
    }

    /// Runs inside SSL_do_handshake, so `tls` is borrowed. The name override
    /// that Go reads from it is an argument.
    pub(super) fn verify_cert(
        &self,
        chain: &[Vec<u8>],
        ocsp: &[u8],
        scts: &[u8],
        ech_name_override: Option<&str>,
    ) -> Result<(), Error> {
        if self.cert_verifier_request.borrow().is_some() {
            return self.handle_verify_result(ech_name_override);
        }
        if self.server_cert_seen.get() {
            panic!("SSLClientSocketImpl: duplicate server certificate");
        }
        let buffers: Vec<Input> = chain.iter().map(|cert| Input::copy_from_slice(cert)).collect();
        let Some(peer) = cert::create_x509_certificate_from_buffers(&buffers) else {
            return Err(Error::Net(ERR_SSL_SERVER_CERT_BAD_FORMAT));
        };
        let Some(verifier) = &self.context.verifier else {
            // Go: "naive: missing certificate verifier".
            return Err(Error::Net(ERR_UNEXPECTED));
        };
        // A rejection authenticates only the retry configs, never a tunnel.
        let mut hostname = self.host_and_port.host.as_str();
        if let Some(ech_name_override) = ech_name_override {
            if host_is_ip_address_no_brackets(ech_name_override) {
                return Err(Error::Net(ERR_ECH_FALLBACK_CERTIFICATE_INVALID));
            }
            hostname = ech_name_override;
        }
        // Keep the presence bit for GetSSLInfo. The TLS session already owns
        // the DER chain, and callers do not request a second copy of its fields.
        self.server_cert_seen.set(true);
        let params = cert::RequestParams::new(Some(peer), hostname, ocsp, scts);
        let c = self.weak_self.clone();
        let (request, result) = verifier.verify(
            &self.context.runner,
            &params,
            &cert::ResultSlot::default(),
            Box::new(move |result| {
                if let Some(c) = c.upgrade() {
                    c.on_verify_complete(result);
                }
            }),
            self.context.certificate_time.clone(),
        );
        *self.cert_verifier_request.borrow_mut() = request;
        self.cert_verification_result.set(result);
        self.handle_verify_result(ech_name_override)
    }

    pub(super) fn on_verify_complete(&self, result: NetError) {
        self.cert_verification_result.set(result);
        self.on_handshake_io_complete(Ok(()));
    }

    fn handle_verify_result(&self, ech_name_override: Option<&str>) -> Result<(), Error> {
        if self.cert_verification_result.get() == ERR_IO_PENDING {
            return Err(ErrWantCertificateVerify.into());
        }
        let result = self.cert_verification_result.replace(OK);
        let request = self.cert_verifier_request.borrow_mut().take();
        drop(request);
        if is_certificate_error(result) && ech_name_override.is_some() {
            return Err(Error::Net(ERR_ECH_FALLBACK_CERTIFICATE_INVALID));
        }
        if result != OK {
            return Err(Error::Net(result));
        }
        Ok(())
    }

    pub(super) fn do_connect_callback(&self, rv: i32) {
        let callback = self.connect_callback.borrow_mut().take();
        if let Some(callback) = callback {
            self.cancel_connect_callback();
            callback(rv);
        }
    }

    pub(super) fn on_handshake_io_complete(&self, result: Result<(), Error>) {
        let rv = self.finish_handshake(self.do_handshake_loop(result));
        if rv != ERR_IO_PENDING {
            self.do_connect_callback(rv);
        }
    }

    fn do_handshake_loop(&self, last_io_result: Result<(), Error>) -> Result<(), Error> {
        let mut rv = last_io_result;
        loop {
            let state = self.next_handshake_state.replace(StateNone);
            rv = match state {
                StateHandshake => self.do_handshake(),
                StateHandshakeComplete => self.do_handshake_complete(rv),
                StateNone => return Err(Error::Net(ERR_UNEXPECTED)),
            };
            if rv == Err(Error::Net(ERR_IO_PENDING)) || self.next_handshake_state.get() == StateNone {
                return rv;
            }
        }
    }

    pub(super) fn do_payload_read(&self, buf: &IOBuffer) -> i32 {
        if let Some(rv) = self.pending_read_error.take() {
            return rv;
        }

        let (mut offset, len) = (0, buf.len());
        let mut ssl_ret;
        loop {
            ssl_ret = self.with_tls(|tls| buf.slice(offset..).with_mut(|available_buffer| tls.read(available_buffer)));
            if let Ok(n) = ssl_ret {
                offset += n;
            }
            // Renegotiation is disabled on a proxy connection.
            if offset == len || !matches!(ssl_ret, Ok(n) if n > 0) || !self.bio.has_pending_read_data() {
                break;
            }
        }

        if let Err(ssl_err) = &ssl_ret {
            let mut rv = if *ssl_err == ErrWantX509Lookup {
                ERR_CLIENT_AUTH_CERT_NEEDED
            } else {
                map_payload_error(ssl_err)
            };
            // UnexpectedEof and Eof both map to ERR_CONNECTION_CLOSED.
            if rv == ERR_CONNECTION_CLOSED {
                rv = 0;
            }
            self.pending_read_error.set(Some(rv));
        }

        if offset > 0 {
            if self.pending_read_error.get() == Some(ERR_IO_PENDING) {
                self.pending_read_error.set(None);
            }
            return offset as i32;
        }
        self.pending_read_error.take().unwrap_or(0)
    }

    fn do_payload_write(&self) -> i32 {
        if self.close_write.get() {
            return self.flush_close_write();
        }
        // The buffer keeps its address, which SSL_write checks on a retry.
        let user_write_buf = self.user_write_buf.borrow().clone().unwrap_or_default();
        let (rv, ssl_err) = self.with_tls(|tls| user_write_buf.with(|buf| tls.write(buf)));
        match ssl_err {
            Ok(()) => {
                if rv > user_write_buf.len() {
                    panic!("SSLClientSocketImpl: excess bytes written");
                }
                rv as i32
            }
            Err(ssl_err) => map_payload_error(&ssl_err),
        }
    }

    pub(super) fn do_peek(&self) {
        if !self.completed_connect.get() {
            return;
        }
        // TCP early data is disabled. SSL_peek completes a False Start
        // handshake before it leaves the first application byte buffered.
        if self.disable_post_handshake_peek_for_testing.get() || self.peek_complete.get() {
            return;
        }
        match self.with_tls(|tls| tls.peek()) {
            Err(ssl_err) if ssl_err == bssl::ErrWantRead || ssl_err == bssl::ErrWantWrite => {}
            _ => self.peek_complete.set(true),
        }
    }

    fn retry_all_operations(&self) {
        if self.closed.get() {
            return;
        }
        if self.next_handshake_state.get() == StateHandshake {
            self.on_handshake_io_complete(Ok(()));
        }
        if self.closed.get() || self.connect_err.borrow().is_some() {
            return;
        }

        self.do_peek();

        let mut rv_read = ERR_IO_PENDING;
        let mut rv_write = ERR_IO_PENDING;
        let user_read_buf = self.user_read_buf.borrow().clone();
        if let Some(user_read_buf) = user_read_buf {
            rv_read = self.do_payload_read(&user_read_buf);
        } else if self.user_read_callback.borrow().is_some() {
            rv_read = OK;
        }
        if self.user_write_buf.borrow().is_some() || self.close_write.get() {
            rv_write = self.do_payload_write();
        }

        if rv_read != ERR_IO_PENDING {
            self.do_read_callback(rv_read);
        }
        // The read callback may have disconnected the socket.
        if self.closed.get() {
            return;
        }
        if rv_write != ERR_IO_PENDING {
            self.do_write_callback(rv_write);
        }
    }

    /// Runs inside a BoringSSL call, so `tls` is borrowed.
    pub(super) fn new_session_callback(&self, session: Rc<bssl::Session>) {
        let Some(cache) = &self.context.cache else {
            return;
        };
        let mut ip_addr = String::new();
        if session.get0_cipher().is_some_and(|cipher| cipher.key_exchange_nid() == bssl::NID_KX_RSA) {
            ip_addr = self.peer_ip();
            if ip_addr.is_empty() {
                return;
            }
        }

        cache.borrow_mut().insert(
            self.initial_session_cache_generation_number.get(),
            self.get_session_cache_key(ip_addr),
            session,
        );
    }

    pub(super) fn get_session_cache_key(&self, dest_ip_address: String) -> SessionKey {
        SessionKey {
            server: self.host_and_port.clone(),
            dest_ip: dest_ip_address,
            network_anonymization_key: self.ssl_config.network_anonymization_key.clone(),
        }
    }

    pub(super) fn configure_ech(&self, config: &mut bssl::Config) -> Result<(), Error> {
        let ech_config_list = &self.ssl_config.ech_config_list;
        match self.context.get_ech_mode(&self.host_and_port.host) {
            EchMode::EchDisabled => return Ok(()),
            EchMode::EchStrict => {
                if ech_config_list.is_empty() {
                    return Err(Error::Net(ERR_STRICT_ECH_REQUIRED));
                }
                config.reject_unusable_ech_config = true;
            }
            EchMode::EchOpportunistic => {}
        }
        config.enable_ech_grease = true;
        if !ech_config_list.is_empty() && !config.set_ech_config_list(ech_config_list) {
            return Err(Error::Net(ERR_INVALID_ECH_CONFIG_LIST));
        }
        Ok(())
    }
}

pub(super) fn map_last_open_ssl_error(err: &Error) -> NetError {
    let (mut net_error, reason) = map_open_ssl_error_with_details(err);
    // A CertificateRequest stops the proxy handshake at the certificate
    // callback. No client certificate was requested on this path.
    if reason == Some(bssl::SSL_R_TLSV1_ALERT_ACCESS_DENIED) {
        net_error = ERR_SSL_PROTOCOL_ERROR;
    }
    if reason == Some(bssl::SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS) {
        net_error = ERR_SSL_CLIENT_AUTH_NO_COMMON_ALGORITHMS;
    }
    net_error
}

impl AsyncStream for SslClientSocketImpl {
    fn read_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        let rv = self.read_if_ready_internal(&buf, callback);
        if rv == ERR_IO_PENDING {
            *self.user_read_buf.borrow_mut() = Some(buf);
        }
        rv
    }

    fn write_async(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if self.closed.get() {
            return ERR_ABORTED;
        }
        if self.user_write_callback.borrow().is_some() {
            return ERR_UNEXPECTED;
        }
        *self.user_write_buf.borrow_mut() = Some(buf);
        let rv = self.do_payload_write();
        if rv == ERR_IO_PENDING {
            *self.user_write_callback.borrow_mut() = Some(callback);
            return ERR_IO_PENDING;
        }
        if rv > 0 {
            self.was_ever_used.set(true);
        }
        *self.user_write_buf.borrow_mut() = None;
        rv
    }

    fn close_write_async(&self, callback: CompletionOnceCallback) -> i32 {
        self.start_close_write(callback)
    }
}

impl StreamSocket for SslClientSocketImpl {
    fn close(&self) {
        self.detach();
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.bio.conn.as_ref()?.local_addr()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.bio.conn.as_ref()?.remote_addr()
    }

    fn is_connected(&self) -> bool {
        if !self.completed_connect.get() || self.closed.get() {
            return false;
        }
        if self.user_read_buf.borrow().is_some() || self.user_write_buf.borrow().is_some() || self.close_write.get() {
            return true;
        }
        self.bio.is_connected()
    }

    fn is_connected_and_idle(&self) -> bool {
        if !self.completed_connect.get() || self.closed.get() {
            return false;
        }
        // ReadIfReady retains only a callback, not a user buffer.
        if self.user_read_buf.borrow().is_some() || self.user_write_buf.borrow().is_some() || self.close_write.get() {
            return false;
        }
        // Check unread ciphertext in the transport adapter. SSL_peek may
        // already hold plaintext and the BIO may still be flushing a write.
        if self.bio.has_pending_read_data() {
            return false;
        }
        self.bio.is_connected_and_idle()
    }
}

impl ClientSocket for SslClientSocketImpl {
    fn read_if_ready(&self, buf: IOBuffer, callback: CompletionOnceCallback) -> i32 {
        if buf.is_empty() {
            return ERR_INVALID_ARGUMENT;
        }
        self.read_if_ready_internal(&buf, callback)
    }

    fn cancel_read_if_ready(&self) -> i32 {
        // Other pending operations may still depend on the same BIO read.
        let callback = self.user_read_callback.borrow_mut().take();
        drop(callback);
        OK
    }

    fn negotiated_protocol(&self) -> String {
        self.negotiated_protocol.borrow().clone()
    }

    fn peer_application_settings(&self) -> Option<Vec<u8>> {
        // An explicitly empty ALPS extension is a present value.
        self.with_tls(|tls| tls.has_application_settings().then(|| tls.peer_application_settings()))
    }

    fn get_ssl_info(&self, info: &mut Info) -> bool {
        *info = Info::default();
        if !self.server_cert_seen.get() {
            return false;
        }
        self.with_tls(|tls| {
            let Some(cipher) = tls.get_current_cipher() else {
                panic!("SSLClientSocketImpl: missing current cipher");
            };
            connection_status_set_cipher_suite(cipher.protocol_id(), &mut info.connection_status);
            connection_status_set_version(get_net_ssl_version(tls), &mut info.connection_status);
        });
        true
    }
}
