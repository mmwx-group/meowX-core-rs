// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/ssl_lib.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::fmt;
use std::mem;
use std::ops::{Deref, DerefMut, Range};
use std::rc::Rc;

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBS;

/// Conn is a client-side TLS connection on an already dialed transport.
pub struct Conn(pub(super) Connection);

impl Deref for Conn {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.0
    }
}

impl DerefMut for Conn {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.0
    }
}

/// SSL_get_error results which suspend the client handshake or record I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SslError {
    ErrWantRead = 2,
    ErrWantWrite = 3,
    ErrWantX509Lookup = 4,
    ErrEarlyDataRejected = 15,
    ErrWantCertificateVerify = 16,
    ErrWantRenegotiate = 19,
}

pub fn wants_io(err: &Error) -> bool {
    *err == ErrWantRead || *err == ErrWantWrite
}

/// Whether a remote close_notify ended the handshake: the condition which `readImpl` and
/// `Conn.Write` in Go spell out.
fn is_handshake_close_notify(err: &Error) -> bool {
    // Only close_notify returns zero from SSL_do_handshake.
    matches!(err, Error::Alert(a) if a.remote && a.alert == SSL_AD_CLOSE_NOTIFY && *a.err == Error::UnexpectedEof)
}

/// RenegotiateMode keeps the two ssl_renegotiate_mode_t values used by the
/// proxy. Explicit mode retains the TLS 1.2 config until ALPN is known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum RenegotiateMode {
    #[default]
    RenegotiateNever = 0,
    RenegotiateExplicit = 4,
}

/// NewContext creates the SSL_CTX defaults for TLS_with_buffers_method.
/// Connections inherit these settings before their own setters run.
pub fn new_context(no_aes_hardware: bool) -> Result<Context, Error> {
    let mut cfg = Context {
        config: Config { no_aes_hardware, ..Default::default() },
        session_psk_dhe_timeout: DEFAULT_PSK_TIMEOUT,
        legacy_server_connect: true, // SSL_OP_ALL in this version.
        ..Default::default()
    };
    cfg.set_timeout(0);
    let has_aes_hw = !cfg.no_aes_hardware;
    if !cfg.set_strict_cipher_list(DEFAULT_CIPHER_LIST)
        || !create_default_tls13_cipher_list(&mut cfg.tls13_cipher_list, has_aes_hw)
        || set_max_version(&mut cfg.max_version, 0).is_err()
        || set_min_version(&mut cfg.min_version, 0).is_err()
    {
        return Err(ERR_R_INTERNAL_ERROR.into());
    }
    cfg.groups = default_supported_group_ids();
    Ok(cfg)
}

/// NewSSL snapshots the SSL_CTX defaults. The new SSL_CONFIG is available from
/// `Connection::config_mut` for the caller's setters before the first handshake.
/// The TLS 1.2 list stays read-only until SSL_set_strict_cipher_list.
pub fn new_ssl(ctx: Rc<Context>) -> Result<Conn, Error> {
    new_ssl_internal(ctx, None)
}

pub(super) fn new_ssl_internal(ctx: Rc<Context>, quic: Option<Rc<dyn QUICMethod>>) -> Result<Conn, Error> {
    let mut c = Connection {
        legacy_server_connect: ctx.legacy_server_connect,
        enable_false_start: ctx.enable_false_start,
        enable_early_data: ctx.enable_early_data,
        ..Default::default()
    };
    let mut cfg = Config {
        use_new_alps_codepoint: true,
        min_version: ctx.min_version,
        max_version: ctx.max_version,
        verify_peer: ctx.verify_peer.clone(),
        permute_extensions: ctx.permute_extensions,
        cipher_list: ctx.cipher_list.clone(),
        no_aes_hardware: ctx.no_aes_hardware,
        client_cert_requested: ctx.client_cert_requested.clone(),
        ..Default::default()
    };
    if !cfg.tls13_cipher_list.copy_from(&ctx.tls13_cipher_list) {
        return Err(ERR_R_INTERNAL_ERROR.into());
    }
    cfg.groups = ctx.groups.clone();
    cfg.alpn_client_proto_list = ctx.alpn_client_proto_list.clone();
    cfg.verify_sig_algs = ctx.verify_sig_algs.clone();
    cfg.requested_trust_anchors = ctx.requested_trust_anchors.clone();
    cfg.enable_sct = ctx.enable_sct;
    cfg.enable_ocsp = ctx.enable_ocsp;
    c.config = Some(Rc::new(cfg));
    c.ctx = Some(ctx);
    c.quic = quic;
    tls_new(&mut c)?;
    Ok(Conn(c))
}

impl Connection {
    /// The error owns the diagnostic that ERR_save_state would retain.
    /// A later read must restore it before consuming any more transport input.
    pub(super) fn set_read_error(&mut self, err: impl Into<Error>) {
        self.read_shutdown = SHUTDOWN_ERROR;
        self.read_err = Some(err.into());
    }

    pub(super) fn check_read_error(&self) -> Result<(), Error> {
        if self.read_shutdown == SHUTDOWN_ERROR {
            if let Some(err) = &self.read_err {
                return Err(err.clone());
            }
        }
        Ok(())
    }

    pub(super) fn can_write(&self) -> bool {
        self.handshake_complete() || self.can_early_write
    }

    /// Save record errors before the handshake adds operation-specific reasons.
    /// On retry the record method must neither consume input nor emit an alert.
    /// Returns the bytes consumed (or needed), the status, the alert and the error.
    pub(super) fn ssl_open_handshake(
        &mut self,
        in_: &mut [u8],
    ) -> (usize, OpenRecordResult, u8, Result<(), Error>) {
        if let Err(err) = self.check_read_error() {
            return (0, OpenRecordError, 0, Err(err));
        }
        let mut alert = 0;
        let (consumed, ret, err) = self.open_handshake(&mut alert, in_);
        self.save_record_error(ret, &err);
        (consumed, ret, alert, err)
    }

    pub(super) fn ssl_open_change_cipher_spec(
        &mut self,
        in_: &mut [u8],
    ) -> (usize, OpenRecordResult, u8, Result<(), Error>) {
        if let Err(err) = self.check_read_error() {
            return (0, OpenRecordError, 0, Err(err));
        }
        let mut alert = 0;
        let (consumed, ret, err) = self.open_change_cipher_spec(&mut alert, in_);
        self.save_record_error(ret, &err);
        (consumed, ret, alert, err)
    }

    /// The first result is the range of `in_` that holds the decrypted data.
    pub(super) fn ssl_open_app_data(
        &mut self,
        in_: &mut [u8],
    ) -> (Range<usize>, usize, OpenRecordResult, u8, Result<(), Error>) {
        if let Err(err) = self.check_read_error() {
            return (0..0, 0, OpenRecordError, 0, Err(err));
        }
        let mut alert = 0;
        let (body, consumed, ret, err) = self.open_app_data(&mut alert, in_);
        self.save_record_error(ret, &err);
        (body, consumed, ret, alert, err)
    }

    fn save_record_error(&mut self, ret: OpenRecordResult, err: &Result<(), Error>) {
        if ret == OpenRecordError {
            if let Err(err) = err {
                self.set_read_error(err);
            }
        }
    }

    pub(super) fn can_renegotiate(&self) -> bool {
        if self.version != 0 && self.version >= TLS13 {
            return false;
        }
        if self.config.is_none() {
            return false;
        }
        self.renegotiate_mode == RenegotiateExplicit
    }

    pub(super) fn maybe_shed_handshake_config(&mut self) {
        if self.hs.is_some()
            || self.config.as_ref().is_none_or(|config| !config.shed_handshake_config)
            || self.can_renegotiate()
        {
            return;
        }
        self.config = None;
    }

    /// SetConnectState selects ssl_client_handshake on this client-only SSL.
    /// Re-selecting the role preserves any handshake already in progress.
    pub fn set_connect_state(&mut self) {
        self.handshake_func = Some(Handshake::client_handshake);
    }

    pub fn set_renegotiate_mode(&mut self, mode: RenegotiateMode) {
        self.renegotiate_mode = mode;
        self.maybe_shed_handshake_config();
    }

    pub fn set_shed_handshake_config(&mut self, enable: bool) {
        if let Some(config) = self.config_mut() {
            config.shed_handshake_config = enable;
        }
    }

    pub(super) fn do_handshake(&mut self) -> Result<(), Error> {
        if self.handshake_func.is_none() {
            return Err(SSL_R_CONNECTION_TYPE_NOT_SET.into());
        }
        if !self.in_init() {
            return Ok(());
        }
        let early_return = self.run_handshake()?;
        if !early_return {
            self.hs = None;
            self.maybe_shed_handshake_config();
        }
        Ok(())
    }

    pub(super) fn do_post_handshake(&mut self, msg: &Message) -> Result<(), Error> {
        if self.version >= TLS13 {
            return self.tls13_post_handshake(msg);
        }
        if msg.typ != MT_HELLO_REQUEST || msg.body().len() != 0 {
            return Err(self.send_fatal(SSL_AD_DECODE_ERROR, SSL_R_BAD_HELLO_REQUEST));
        }
        self.renegotiate_pending = true;
        if self.renegotiate_mode == RenegotiateExplicit {
            return Ok(());
        }
        // The other proxy mode is ssl_renegotiate_never. SSL_renegotiate
        // rejects it at the ssl_can_renegotiate check.
        Err(self.send_fatal(SSL_AD_NO_RENEGOTIATION, SSL_R_NO_RENEGOTIATION))
    }

    pub(super) fn read_impl(&mut self) -> Result<(), Error> {
        if self.handshake_func.is_none() {
            return Err(SSL_R_UNINITIALIZED.into());
        }
        self.check_read_error()?;
        while self.pending_app_data.is_empty() {
            if self.renegotiate_pending {
                return Err(ErrWantRenegotiate.into());
            }
            while self.in_init() {
                if let Err(err) = self.do_handshake() {
                    if is_handshake_close_notify(&err) {
                        return Err(SSL_R_SSL_HANDSHAKE_FAILURE.into());
                    }
                    return Err(err);
                }
            }
            if let Some(msg) = self.get_message() {
                if let Err(err) = self.do_post_handshake(&msg) {
                    self.set_read_error(&err);
                    return Err(err);
                }
                self.next_message(None);
                continue;
            }
            let mut read_buffer = mem::take(&mut self.read_buffer);
            let base = read_buffer.offset();
            let (body, consumed, ret, alert, err) = self.ssl_open_app_data(read_buffer.data_mut());
            self.read_buffer = read_buffer;
            let retry = self.handle_open_record(ret, consumed, alert, err)?;
            if !retry {
                self.pending_app_data = base + body.start..base + body.end;
                self.key_update_count = 0;
            }
        }
        Ok(())
    }

    pub(super) fn read_internal(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        let n = self.peek_internal(buf)?;
        if n == 0 {
            return Ok(n);
        }
        self.pending_app_data.start += n;
        if self.pending_app_data.is_empty() {
            self.pending_app_data = 0..0;
            self.read_buffer.discard_consumed();
        }
        Ok(n)
    }

    pub(super) fn peek_internal(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        if self.is_quic() {
            return Err(ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED.into());
        }
        self.read_impl()?;
        let pending = self.read_buffer.storage(self.pending_app_data.clone());
        let n = buf.len().min(pending.len());
        buf[..n].copy_from_slice(&pending[..n]);
        Ok(n)
    }

    /// Only the sending half of SSL_shutdown is exposed to the proxy.
    pub(super) fn shutdown(&mut self) -> Result<(), Error> {
        if self.handshake_func.is_none() {
            return Err(SSL_R_UNINITIALIZED.into());
        }
        if !self.handshake_complete() {
            return Ok(());
        }
        if self.write_shutdown != SHUTDOWN_CLOSE_NOTIFY {
            return self.send_alert_impl(ALERT_WARNING, SSL_AD_CLOSE_NOTIFY);
        }
        if self.alert_dispatch {
            return self.dispatch_alert();
        }
        Ok(())
    }

    pub fn reset_early_data_reject(&mut self) {
        let h = match &mut self.hs {
            Some(h) if h.wait == HsEarlyDataRejected => h,
            _ => panic!("TLS: unexpected early data reset"),
        };
        h.wait = HsOK;
        h.in_early_data = false;
        h.early_session = None;
        self.pending_write = PendingWrite::None;
        self.unreported_bytes_written = 0;
    }

    /// SetTLSExtHostName accepts the non-null argument to SSL_set_tlsext_host_name.
    /// A Rust string may contain an embedded NUL, which cannot be part of the name.
    pub fn set_tls_ext_host_name(&mut self, name: &str) -> bool {
        self.set_tls_ext_host_name_internal(name).is_ok()
    }

    pub(super) fn set_tls_ext_host_name_internal(&mut self, name: &str) -> Result<(), Error> {
        self.hostname.clear();
        if name.is_empty() || name.len() > 255 || name.contains('\0') {
            return Err(SSL_R_SSL3_EXT_INVALID_SERVERNAME.into());
        }
        self.hostname = name.to_string();
        Ok(())
    }

    /// ServerName returns the client SNI for TLSEXT_NAMETYPE_host_name.
    pub fn server_name(&self) -> &str {
        &self.hostname
    }

    pub fn group_id(&self) -> u16 {
        self.get_session().map_or(0, |session| session.group_id)
    }

    pub fn curve_id(&self) -> u16 {
        self.group_id()
    }

    pub fn in_init(&self) -> bool {
        self.hs.as_ref().is_some_and(|hs| !hs.handshake_finalized)
    }

    pub fn in_false_start(&self) -> bool {
        self.hs.as_ref().is_some_and(|hs| hs.in_false_start)
    }

    pub fn peer_signature_algorithm(&self) -> u16 {
        self.get_session().map_or(0, |session| session.peer_signature_algorithm)
    }

    /// The match is available only until SSL_do_handshake releases the handshake.
    pub fn peer_matched_trust_anchor(&self) -> bool {
        self.hs.as_ref().is_some_and(|hs| hs.peer_matched_trust_anchor)
    }

    pub fn server_sent_requested_padding(&self) -> bool {
        self.server_sent_requested_padding
    }
}

impl Conn {
    /// Write on a non-blocking BIO may return ErrWantWrite. The caller must
    /// retry with the original buffer or abandon the socket with Abort.
    ///
    /// As with a Go `io.Writer`, an error can come with the number of bytes that were
    /// written before it.
    pub fn write(&mut self, p: &[u8]) -> (usize, Result<(), Error>) {
        if self.is_quic() {
            return (0, Err(ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED.into()));
        }
        if self.handshake_func.is_none() {
            return (0, Err(SSL_R_UNINITIALIZED.into()));
        }
        // SSL_write may need to complete the handshake. TCP False Start can
        // write while the reader continues to wait for the server's Finished.
        if !self.can_write() {
            if let Err(err) = self.handshake() {
                if is_handshake_close_notify(&err) {
                    return (0, Err(SSL_R_SSL_HANDSHAKE_FAILURE.into()));
                }
                return (0, Err(err));
            }
        }
        if let Some(err) = &self.write_err {
            if self.write_shutdown == SHUTDOWN_NONE {
                return (0, Err(err.clone()));
            }
        }
        match self.write_app_data(p) {
            Ok(n) => (n, Ok(())),
            Err(err) => {
                let (n, err) = self.handle_write_error(err, p);
                (n, Err(err))
            }
        }
    }
}

// In Go these setters accept a nil config once it has been released. Here that is
// `config_mut` returning `None`.
impl Config {
    pub fn set_strict_cipher_list(&mut self, rule: &str) -> bool {
        let has_aes_hw = !self.no_aes_hardware;
        create_cipher_list(&mut self.cipher_list, rule, has_aes_hw, true).is_ok()
    }

    /// SetALPNProtos follows SSL_set_alpn_protos, including zero on success.
    pub fn set_alpn_protos(&mut self, protos: &[u8]) -> i32 {
        if self.set_alpn_protos_internal(protos).is_err() {
            return 1;
        }
        0
    }

    pub(super) fn set_alpn_protos_internal(&mut self, protos: &[u8]) -> Result<(), Error> {
        if !protos.is_empty() && !is_valid_alpn_list(protos) {
            return Err(SSL_R_INVALID_ALPN_PROTOCOL_LIST.into());
        }
        self.alpn_client_proto_list = protos.to_vec();
        Ok(())
    }

    /// AddApplicationSettings appends one SSL_add_application_settings registration.
    /// The extension and the lookup both follow registration order.
    pub fn add_application_settings(&mut self, protocol: &str, settings: &[u8]) -> bool {
        self.alps_configs.push(AlpsConfig { protocol: protocol.to_string(), settings: settings.to_vec() });
        true
    }

    pub fn set_requested_trust_anchors(&mut self, ids: &[u8]) -> bool {
        self.set_requested_trust_anchors_internal(ids).is_ok()
    }

    pub(super) fn set_requested_trust_anchors_internal(&mut self, ids: &[u8]) -> Result<(), Error> {
        if !is_valid_trust_anchor_list(CBS::new(ids)) {
            return Err(SSL_R_INVALID_TRUST_ANCHOR_LIST.into());
        }
        // Calling the setter requests the extension, even for an empty list.
        self.requested_trust_anchors = Some(ids.to_vec());
        Ok(())
    }

    pub(super) fn clear_key_shares_if_invalid(&mut self) {
        let Some(key_shares) = &self.key_shares else {
            return;
        };
        if validate_key_shares(key_shares, &self.groups).is_err() {
            self.key_shares = None;
        }
    }

    /// This client always supplies a null group-flags argument.
    pub(super) fn set_group_ids_and_flags(&mut self, ids: &[u16]) -> Result<(), Error> {
        let ids = if ids.is_empty() { default_supported_group_ids() } else { ids.to_vec() };
        check_group_ids(&ids)?;
        self.groups = ids;
        Ok(())
    }

    pub fn set_group_ids(&mut self, ids: &[u16]) -> bool {
        if self.set_group_ids_and_flags(ids).is_err() {
            return false;
        }
        self.clear_key_shares_if_invalid();
        true
    }

    pub fn set_client_key_shares(&mut self, ids: &[u16]) -> bool {
        self.set_client_key_shares_internal(ids).is_ok()
    }

    pub(super) fn set_client_key_shares_internal(&mut self, ids: &[u16]) -> Result<(), Error> {
        validate_key_shares(ids, &self.groups)?;
        // A present, empty selection suppresses the default key shares.
        self.key_shares = Some(ids.to_vec());
        Ok(())
    }

    pub fn set_server_padding_request(&mut self, num_bytes: u16) {
        self.server_padding_request = Some(num_bytes);
    }
}

pub(super) fn check_no_duplicates(list: &[u16]) -> Result<(), Error> {
    if list.len() < 2 {
        return Ok(());
    }
    for i in 0..list.len() - 1 {
        for j in i + 1..list.len() {
            if list[i] == list[j] {
                return Err(SSL_R_DUPLICATE_GROUP.into());
            }
        }
    }
    Ok(())
}

pub(super) fn check_group_ids(ids: &[u16]) -> Result<(), Error> {
    for &id in ids {
        if !is_known_group_id(id) {
            return Err(SSL_R_UNSUPPORTED_ELLIPTIC_CURVE.into());
        }
    }
    check_no_duplicates(ids)
}

pub(super) fn validate_key_shares(requested: &[u16], groups: &[u16]) -> Result<(), Error> {
    check_no_duplicates(requested)?;
    if requested.len() > groups.len() {
        return Err(Error::new("TLS: too many key shares"));
    }
    let (mut key_shares_idx, mut groups_idx) = (0, 0);
    while key_shares_idx < requested.len() && groups_idx < groups.len() {
        if requested[key_shares_idx] == groups[groups_idx] {
            key_shares_idx += 1;
        }
        groups_idx += 1;
    }
    if key_shares_idx != requested.len() {
        return Err(Error::new("TLS: key shares are not an ordered subsequence of groups"));
    }
    Ok(())
}

impl Context {
    /// AddCertCompressionAlg registers a unique certificate compression algorithm.
    pub fn add_cert_compression_alg(&mut self, alg: CertCompression) -> bool {
        for registered in &self.cert_compression {
            if registered.id == alg.id {
                return false;
            }
        }
        self.cert_compression.push(alg);
        true
    }
}

impl fmt::Display for SslError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ErrWantRead => "WANT_READ",
            ErrWantWrite => "WANT_WRITE",
            ErrWantX509Lookup => "WANT_X509_LOOKUP",
            ErrEarlyDataRejected => "EARLY_DATA_REJECTED",
            ErrWantCertificateVerify => "WANT_CERTIFICATE_VERIFY",
            ErrWantRenegotiate => "WANT_RENEGOTIATE",
        })
    }
}
