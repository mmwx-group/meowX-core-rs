// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/internal.h and ssl/ssl_lib.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Rust-only conventions of this package, for whoever fills in the bodies:
//
// - `Handshake` has no pointer back to its connection. Its methods take the
//   connection as the parameter `c`, and `run_handshake` takes `c.hs` out of the
//   connection while they run. Code called from a handshake method must not read
//   `c.hs`: functions of the connection that need it have an `hs` parameter, and
//   the public accessors are for callers outside the handshake only.
// - Go's `h.config` is `c.config`, see `Connection::handshake_config`. It is an `Rc`:
//   clone it before calling a method that takes `&mut Connection`.
// - Go's `(hsWait, error)` is `Result<HsWait, Error>`. `Err(err)` is Go's
//   `return hsError, err`; `Ok(HsError)` is never returned.
// - Out-parameters stay `&mut T` with a `bool` result where Go has them, so that
//   `||` chains keep their shape. `nil` slices whose presence matters are
//   `Option<Vec<_>>`.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::rc::Rc;
use std::time::SystemTime;

use super::*;
use crate::internal::boringssl::crypto::evp;
use crate::internal::boringssl::crypto::hpke;
use crate::internal::boringssl::crypto::internal::openssl_cleanse;

pub(super) const FLAG_RESUMPTION_ACROSS_NAMES: u32 = 1 << 8;

/// SecretBytes is a byte string that is cleansed when it is dropped or replaced,
/// like the `Array<uint8_t>` and `InplaceVector` members C keeps secrets in.
/// Rust-only: Go leaves this to the garbage collector. It has no `==`, which would not run
/// in constant time.
#[derive(Clone, Default)]
pub(super) struct SecretBytes(Vec<u8>);

impl From<Vec<u8>> for SecretBytes {
    fn from(data: Vec<u8>) -> SecretBytes {
        SecretBytes(data)
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(data: &[u8]) -> SecretBytes {
        SecretBytes(data.to_vec())
    }
}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for SecretBytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        openssl_cleanse(&mut self.0);
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes({} bytes)", self.0.len())
    }
}

/// Decompresses a certificate message of the given uncompressed length.
pub type DecompressFn = dyn Fn(usize, &[u8]) -> Option<Vec<u8>>;

#[derive(Clone, Default)]
pub struct CertCompression {
    pub decompress: Option<Rc<DecompressFn>>,
    pub id: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct AlpsConfig {
    pub(super) protocol: String,
    pub(super) settings: Vec<u8>,
}

/// Verifies a peer's certificate chain. The arguments are the chain, the stapled OCSP
/// response, the SCT list and the ECH name override. It returns `ErrWantCertificateVerify`
/// while an asynchronous verification is pending.
///
/// The name override is the public name of the ECHConfig if the server has rejected ECH, and
/// `None` otherwise. When present, the certificate must be verified for it instead of the
/// server name. Go's verifiers read it from the connection with `GetECHNameOverride`, but the
/// connection is borrowed while the callback runs.
pub type VerifyPeerFn = dyn Fn(&[Vec<u8>], &[u8], &[u8], Option<&str>) -> Result<(), Error>;

/// Reports that the server has requested a client certificate. `ErrWantX509Lookup`
/// suspends the handshake.
pub type ClientCertRequestedFn = dyn Fn() -> Result<(), Error>;

/// Config is the SSL_CONFIG owned by a single SSL. It may be released as soon
/// as the handshake and any possibility of renegotiation have ended.
#[derive(Clone, Default)]
pub struct Config {
    pub max_version: u16,
    pub min_version: u16,
    pub(super) cipher_list: CipherPreferenceList,
    pub(super) tls13_cipher_list: CipherPreferenceList,
    pub verify_peer: Option<Rc<VerifyPeerFn>>,
    /// Present but empty requests the extension with an empty list.
    pub requested_trust_anchors: Option<Vec<u8>>,
    pub groups: Vec<u16>,
    /// Present but empty suppresses the default key shares.
    pub key_shares: Option<Vec<u16>>,
    pub(super) alpn_client_proto_list: Vec<u8>,
    pub(super) alps_configs: Vec<AlpsConfig>,
    pub(super) quic_transport_params: Vec<u8>,
    pub(super) client_ech_config_list: Vec<u8>,
    pub reject_unusable_ech_config: bool,
    pub verify_sig_algs: Vec<u16>,
    pub(super) server_padding_request: Option<u16>,
    pub enable_ech_grease: bool,
    pub enable_sct: bool,
    pub enable_ocsp: bool,
    pub permute_extensions: bool,
    pub use_new_alps_codepoint: bool,
    pub(super) shed_handshake_config: bool,
    pub client_cert_requested: Option<Rc<ClientCertRequestedFn>>,
    pub no_aes_hardware: bool,
}

/// Context holds SSL_CTX defaults. Finish configuring it before publishing it
/// to connections. SSL_new copies the selected Config defaults, while the
/// compression registry, cache policy, and clock remain shared.
#[derive(Clone, Default)]
pub struct Context {
    pub config: Config,
    pub cert_compression: Vec<CertCompression>,
    pub session_timeout: u32,
    pub(super) session_psk_dhe_timeout: u32,
    /// The clock, `SystemTime::now` by default.
    pub now: Option<Rc<dyn Fn() -> SystemTime>>,
    pub reverify_on_resume: bool,
    pub grease_enabled: bool,
    pub grease_sig_algs: bool,
    pub legacy_server_connect: bool,
    pub enable_false_start: bool,
    pub enable_early_data: bool,
}

impl Deref for Context {
    type Target = Config;

    fn deref(&self) -> &Config {
        &self.config
    }
}

impl DerefMut for Context {
    fn deref_mut(&mut self) -> &mut Config {
        &mut self.config
    }
}

// ssl_shutdown_t from ssl/internal.h.
pub(super) const SHUTDOWN_NONE: u32 = 0;
pub(super) const SHUTDOWN_CLOSE_NOTIFY: u32 = 1;
pub(super) const SHUTDOWN_ERROR: u32 = 2;

/// The plaintext of a sealed record which the transport has not accepted yet: Go's
/// `pendingWrite` and `pendingWriteBorrowed`.
///
/// SSL_write only compares the caller's buffer by address on a retry. Go keeps a slice
/// of it; here a borrow could not outlive the call, so only the address and the length
/// are kept, as in C (`wpend_buf`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum PendingWrite {
    #[default]
    None,
    /// `pendingWriteBorrowed`: the caller must retry with the same buffer.
    Borrowed { addr: usize, len: usize },
    /// The caller must retry with the same contents.
    Owned(Vec<u8>),
}

impl PendingWrite {
    pub(super) fn borrowed(data: &[u8]) -> PendingWrite {
        PendingWrite::Borrowed { addr: data.as_ptr() as usize, len: data.len() }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            PendingWrite::None => 0,
            PendingWrite::Borrowed { len, .. } => *len,
            PendingWrite::Owned(data) => data.len(),
        }
    }

    pub(super) fn is_borrowed(&self) -> bool {
        matches!(self, PendingWrite::Borrowed { .. })
    }

    /// Whether `data` is an acceptable buffer to retry the write with.
    pub(super) fn matches(&self, data: &[u8]) -> bool {
        self.len() <= data.len()
            && match self {
                PendingWrite::None => true,
                PendingWrite::Borrowed { addr, .. } => *addr == data.as_ptr() as usize,
                PendingWrite::Owned(pending) => data.starts_with(pending),
            }
    }
}

/// SSLImpl embeds the client SSL3_STATE. The TCP adapter supplies both BIOs.
///
/// Go embeds `ssl3State` as a struct of its own, which only `tlsNew` ever assigns as a
/// whole. Its fields are part of this struct, up to and including `peer_params`. The
/// mutexes are gone: one sequence drives the connection.
#[derive(Default)]
pub struct Connection {
    pub(super) read_seq: u64,
    pub(super) write_seq: u64,
    pub(super) server_random: [u8; 32],
    pub(super) client_random: [u8; 32],
    pub(super) read_buffer: SslBuffer,
    pub(super) write_buffer: SslBuffer,
    /// Go's slice of the read buffer, as a range for `SslBuffer::storage`. It stays valid
    /// when the record is consumed from the buffer.
    pub(super) pending_app_data: std::ops::Range<usize>,
    pub(super) unreported_bytes_written: usize,
    pub(super) pending_write: PendingWrite,
    pub(super) pending_write_type: u8,
    pub(super) read_shutdown: u32,
    pub(super) write_shutdown: u32,
    pub(super) read_err: Option<Error>,
    pub(super) read_level: EncryptionLevel,
    pub(super) write_level: EncryptionLevel,
    pub(super) version: u16,
    pub(super) empty_record_count: u8,
    pub(super) warning_alert_count: u8,
    pub(super) key_update_count: u8,
    pub(super) has_message: bool,
    pub(super) handshake_complete: bool,
    pub(super) session_reused: bool,
    pub(super) secure_renegotiation: bool,
    pub(super) key_update_pending: bool,
    pub(super) early_data_accepted: bool,
    pub(super) alert_dispatch: bool,
    pub(super) renegotiate_pending: bool,
    pub(super) used_hello_retry_request: bool,
    pub(super) ech_status: EchStatus,
    pub(super) server_sent_requested_padding: bool,

    pub(super) hs_buf: Vec<u8>,
    pub(super) pending_hs_data: Vec<u8>,
    pub(super) pending_flight: Vec<u8>,
    pub(super) pending_flight_offset: u32,
    pub(super) early_data_reason: EarlyDataReason,
    pub(super) read_aead: AeadContext,
    pub(super) write_aead: AeadContext,
    /// `None` while a handshake method runs, see the top of this file.
    pub(super) hs: Option<Box<Handshake>>,
    pub(super) write_secret: SecretBytes,
    pub(super) read_secret: SecretBytes,
    pub(super) exporter_secret: SecretBytes,
    pub(super) previous_client_finished: Vec<u8>,
    pub(super) previous_server_finished: Vec<u8>,
    pub(super) send_alert_bytes: [u8; 2],
    pub(super) established: Option<Rc<Session>>,
    pub(super) alpn: String,
    pub(super) peer_params: Vec<u8>,

    pub(super) config: Option<Rc<Config>>,
    pub(super) transport: Option<Box<dyn Transport>>,
    pub(super) session: Option<Rc<Session>>,
    pub(super) ctx: Option<Rc<Context>>,
    pub(super) hostname: String,
    pub legacy_server_connect: bool,
    pub enable_false_start: bool,
    pub enable_early_data: bool,
    /// Binds the session callback to this SSL's owner, like SSL_set_ex_data.
    pub new_session: Option<Box<dyn FnMut(Rc<Session>)>>,
    pub(super) quic: Option<Rc<dyn QUICMethod>>,
    pub(super) handshake_func: Option<HandshakeFunc>,
    pub(super) renegotiate_mode: RenegotiateMode,

    /// Outbound TCP can enter False Start while the reader finishes the
    /// handshake. Keep the write permission alive across handshake teardown.
    pub(super) can_early_write: bool,
    pub(super) write_err: Option<Error>,
}

pub(super) type HandshakeFunc = fn(&mut Handshake, &mut Connection) -> Result<HsWait, Error>;

impl Connection {
    /// The SSL_CTX, which is only released by `Conn::abort` and `QUICConn::close`.
    pub(super) fn ctx(&self) -> &Rc<Context> {
        self.ctx.as_ref().expect("TLS: released SSL_CTX")
    }

    /// Go's `h.config`: the config for use in handshake methods, during which it cannot
    /// have been released.
    pub(super) fn handshake_config(&self) -> &Rc<Config> {
        self.config.as_ref().expect("TLS: released SSL_CONFIG")
    }

    /// The config for use by the caller's setters before the first handshake: the second
    /// result of Go's `NewSSL` and `NewQUICClient`. It is `None` once it has been released.
    pub fn config_mut(&mut self) -> Option<&mut Config> {
        self.config.as_mut().and_then(Rc::get_mut)
    }

    /// Go's `c.quic`, for connections on which `is_quic` holds. The callbacks run without
    /// a borrow of the connection.
    pub(super) fn quic(&self) -> Rc<dyn QUICMethod> {
        self.quic.clone().expect("TLS: missing QUIC callbacks")
    }

    pub(super) fn is_quic(&self) -> bool {
        self.quic.is_some()
    }

    pub fn in_early_data(&self) -> bool {
        // Only QUIC enables early data.
        self.is_quic() && self.hs.as_ref().is_some_and(|hs| hs.in_early_data)
    }

    /// The offered session while `in_early_data` holds.
    fn early_session(&self) -> Option<&Session> {
        if !self.in_early_data() {
            return None;
        }
        self.hs.as_ref()?.early_session.as_deref()
    }

    pub fn negotiated_protocol(&self) -> &str {
        if let Some(early_session) = self.early_session() {
            return &early_session.early_alpn;
        }
        &self.alpn
    }

    pub fn has_application_settings(&self) -> bool {
        self.get_session().is_some_and(|session| session.has_application_settings)
    }

    pub fn peer_application_settings(&self) -> Vec<u8> {
        self.get_session().map_or_else(Vec::new, |session| session.peer_application_settings.clone())
    }

    pub fn did_resume(&self) -> bool {
        self.session_reused || self.in_early_data()
    }

    /// SSL_version reports the predicted version until a 0-RTT rejection has
    /// been acknowledged. Early data is enabled only on the QUIC sequence.
    pub fn version(&self) -> u16 {
        if let Some(early_session) = self.early_session() {
            return early_session.version;
        }
        if self.version != 0 {
            return self.version;
        }
        // The historical API default differs from the initial record version.
        TLS12
    }

    pub fn get_current_cipher(&self) -> Option<&'static CipherSuite> {
        self.get_session()?.suite
    }

    pub fn handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    pub fn early_data_accepted(&self) -> bool {
        self.early_data_accepted
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ClientState {
    #[default]
    StateStartConnect,
    StateEnterEarlyData,
    StateEarlyReverifyServerCertificate,
    StateReadServerHello,
    StateTLS13,
    StateReadServerCertificate,
    StateReadCertificateStatus,
    StateVerifyServerCertificate,
    StateReverifyServerCertificate,
    StateReadServerKeyExchange,
    StateReadCertificateRequest,
    StateReadServerHelloDone,
    StateSendClientCertificate,
    StateSendClientKeyExchange,
    StateSendClientCertificateVerify,
    StateSendClientFinished,
    StateFinishFlight,
    StateReadSessionTicket,
    StateProcessChangeCipherSpec,
    StateReadServerFinished,
    StateFinishClientHandshake,
    StateDone,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Client13State {
    #[default]
    State13ReadHelloRetryRequest,
    State13SendSecondClientHello,
    State13ReadServerHello,
    State13ReadEncryptedExtensions,
    State13ReadCertificateRequest,
    State13ReadServerCertificate,
    State13ReadServerCertificateVerify,
    State13ServerCertificateReverify,
    State13ReadServerFinished,
    State13SendEndOfEarlyData,
    State13SendClientEncryptedExtensions,
    State13SendClientCertificate,
    State13SendClientCertificateVerify,
    State13CompleteSecondFlight,
    State13Done,
}

/// ssl_hs_wait_t keeps the values of the omitted server, handoff, private-key
/// and pending-ticket states reserved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum HsWait {
    /// Only as the stored `Handshake::wait`; the diagnostic is `Handshake::handshake_err`.
    #[default]
    HsError = 0,
    HsOK = 1,
    HsReadServerHello = 2,
    HsReadMessage = 3,
    HsFlush = 4,
    HsX509Lookup = 8,
    HsEarlyReturn = 12,
    HsEarlyDataRejected = 13,
    HsReadChangeCipherSpec = 15,
    HsCertificateVerify = 16,
}

#[derive(Default)]
pub(super) struct Handshake {
    pub(super) wait: HsWait,
    pub(super) state: ClientState,
    pub(super) state13: Client13State,
    pub(super) min_version: u16,
    pub(super) max_version: u16,

    pub(super) secret: SecretBytes,
    pub(super) early_traffic_secret: SecretBytes,
    pub(super) client_handshake_secret: SecretBytes,
    pub(super) server_handshake_secret: SecretBytes,
    pub(super) client_traffic_secret_0: SecretBytes,
    pub(super) server_traffic_secret_0: SecretBytes,
    pub(super) extensions_sent: u32,
    pub(super) handshake_err: Option<Error>,
    pub(super) key_shares: Vec<Box<dyn KeyShare>>,
    pub(super) pre_shared_keys: Vec<Rc<Session>>,
    pub(super) transcript: Transcript,
    pub(super) inner_transcript: Transcript,
    pub(super) inner_client_random: [u8; 32],
    pub(super) inner_extensions_sent: u32,
    pub(super) selected_ech_config: Option<EchConfig>,
    pub(super) ech_hpke_ctx: Option<hpke::Context>,
    pub(super) ech_retry_configs: Vec<u8>,
    pub(super) ech_authenticated_reject: bool,
    pub(super) cookie: Vec<u8>,
    pub(super) ech_client_outer: Vec<u8>,
    pub(super) key_share_bytes: Vec<u8>,
    pub(super) peer_sig_algs: Vec<u16>,
    pub(super) peer_key: Vec<u8>,
    pub(super) extension_permutation: Option<Vec<u8>>,
    /// Present, possibly empty, once the server has requested a certificate.
    pub(super) ca_names: Option<Vec<Vec<u8>>>,
    pub(super) peer_available_trust_anchors: Vec<u8>,
    pub(super) certificate_types: Vec<u8>,
    pub(super) peer_pub_key: Option<evp::PKey>,
    pub(super) new_session: Option<Session>,
    pub(super) early_session: Option<Rc<Session>>,
    pub(super) new_cipher: Option<&'static CipherSuite>,
    pub(super) key_block: SecretBytes,

    pub(super) handshake_finalized: bool,
    pub(super) cert_request: bool,
    pub(super) certificate_status_expected: bool,
    pub(super) in_false_start: bool,
    pub(super) in_early_data: bool,
    pub(super) early_data_offered: bool,
    pub(super) is_early_version: bool,
    pub(super) ticket_expected: bool,
    pub(super) extended_master_secret: bool,
    pub(super) peer_matched_trust_anchor: bool,
    pub(super) client_version: u16,
    pub(super) session_id: Vec<u8>,
    pub(super) grease_seed: [u8; GREASE_SIGNATURE_ALGORITHM + 1],
}

impl Handshake {
    /// Go's `h.newSession` where it cannot be nil.
    pub(super) fn new_session(&self) -> &Session {
        self.new_session.as_ref().expect("TLS: missing new session")
    }

    /// Go's `h.newSession` where it cannot be nil and is modified.
    pub(super) fn new_session_mut(&mut self) -> &mut Session {
        self.new_session.as_mut().expect("TLS: missing new session")
    }

    /// Go's `h.newCipher` where it cannot be nil.
    pub(super) fn new_cipher(&self) -> &'static CipherSuite {
        self.new_cipher.expect("TLS: missing new cipher")
    }
}
