// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/ssl_session.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::*;
use crate::internal::boringssl::crypto::digest::{HashFunc, NID};

pub(super) const DEFAULT_SESSION_TIMEOUT: u32 = 2 * 60 * 60;
pub(super) const DEFAULT_PSK_TIMEOUT: u32 = 2 * 24 * 60 * 60;
pub(super) const DEFAULT_AUTH_TIMEOUT: u32 = 7 * 24 * 60 * 60;

pub(super) type SessionDupFlags = u8;

pub(super) const SESSION_DUP_AUTH_ONLY: SessionDupFlags = 0;
pub(super) const SESSION_INCLUDE_TICKET: SessionDupFlags = 1;
pub(super) const SESSION_INCLUDE_NON_AUTH: SessionDupFlags = 2;
pub(super) const SESSION_DUP_ALL: SessionDupFlags = SESSION_INCLUDE_TICKET | SESSION_INCLUDE_NON_AUTH;

pub(super) type X509VerifyResult = i32;

pub(super) const X509_V_OK: X509VerifyResult = 0;
pub(super) const X509_V_ERR_APPLICATION_VERIFICATION: X509VerifyResult = 50;
pub(super) const X509_V_ERR_INVALID_CALL: X509VerifyResult = 65;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum SessionType {
    SessionNotResumable,
    SessionID,
    SessionTicket,
    SessionPSK,
}

/// Session is an immutable client cache entry after publication to NewSession.
/// The cache never receives an unauthenticated or partially built session.
#[derive(Debug, Default)]
pub struct Session {
    pub(super) version: u16,
    pub(super) group_id: u16,
    pub(super) peer_signature_algorithm: u16,
    pub(super) secret: SecretBytes,
    pub(super) session_id: Vec<u8>,
    /// Shared between duplicates, like the CRYPTO_BUFFERs in C.
    pub(super) certs: Rc<Vec<Vec<u8>>>,
    pub(super) verify_result: X509VerifyResult,
    pub(super) timeout: u32,
    pub(super) auth_timeout: u32,
    pub(super) created: u64,
    pub(super) suite: Option<&'static CipherSuite>,
    pub(super) ticket: Vec<u8>,
    pub(super) scts: Vec<u8>,
    pub(super) ocsp: Vec<u8>,
    pub(super) original_handshake_hash: Vec<u8>,
    pub(super) ticket_lifetime_hint: u32,
    pub(super) ticket_age_add: u32,
    pub(super) ticket_max_early_data: u32,
    pub(super) early_alpn: String,
    pub(super) local_application_settings: Vec<u8>,
    pub(super) peer_application_settings: Vec<u8>,
    pub(super) extended_master_secret: bool,
    pub(super) not_resumable: bool,
    pub(super) ticket_age_add_valid: bool,
    pub(super) is_quic: bool,
    pub(super) has_application_settings: bool,
    pub(super) resumable_across_names: bool,
}

impl Session {
    pub(super) fn duplicate(&self, flags: SessionDupFlags) -> Session {
        let mut n = Session {
            version: self.version,
            is_quic: self.is_quic,
            secret: self.secret.clone(),
            suite: self.suite,
            // SSL_SESSION_dup copies the stack, retaining each immutable CRYPTO_BUFFER.
            certs: self.certs.clone(),
            verify_result: self.verify_result,
            ocsp: self.ocsp.clone(),
            scts: self.scts.clone(),
            peer_signature_algorithm: self.peer_signature_algorithm,
            timeout: self.timeout,
            auth_timeout: self.auth_timeout,
            created: self.created,
            ..Default::default()
        };

        if flags & SESSION_INCLUDE_NON_AUTH != 0 {
            n.session_id = self.session_id.clone();
            n.group_id = self.group_id;
            n.original_handshake_hash = self.original_handshake_hash.clone();
            n.ticket_lifetime_hint = self.ticket_lifetime_hint;
            n.ticket_age_add = self.ticket_age_add;
            n.ticket_max_early_data = self.ticket_max_early_data;
            n.extended_master_secret = self.extended_master_secret;
            n.has_application_settings = self.has_application_settings;
            n.early_alpn = self.early_alpn.clone();
            n.local_application_settings = self.local_application_settings.clone();
            n.peer_application_settings = self.peer_application_settings.clone();
        }
        if flags & SESSION_INCLUDE_TICKET != 0 {
            n.ticket = self.ticket.clone();
        }
        n.not_resumable = true;
        n
    }

    pub(super) fn rebase_time(&mut self, now: u64) {
        if self.created > now {
            self.created = now;
            self.timeout = 0;
            self.auth_timeout = 0;
            return;
        }
        let delta = now - self.created;
        self.created = now;
        if (self.timeout as u64) < delta {
            self.timeout = 0;
        } else {
            self.timeout -= delta as u32;
        }
        if (self.auth_timeout as u64) < delta {
            self.auth_timeout = 0;
        } else {
            self.auth_timeout -= delta as u32;
        }
    }

    pub(super) fn renew_timeout(&mut self, now: u64, timeout: u32) {
        self.rebase_time(now);
        if self.timeout > timeout {
            return;
        }
        self.timeout = timeout;
        if self.timeout > self.auth_timeout {
            self.timeout = self.auth_timeout;
        }
    }

    /// Go's `s.suite` where it cannot be nil.
    pub(super) fn suite(&self) -> &'static CipherSuite {
        self.suite.expect("TLS: session without a cipher suite")
    }

    pub(super) fn digest(&self) -> NID {
        self.suite().handshake_digest()
    }

    /// Go's `s.digest().HashFunc()`.
    pub(super) fn hash_func(&self) -> HashFunc {
        self.digest().hash_func().expect("TLS: cipher suite without a digest")
    }

    /// Go also accepts a nil session, which is `SessionNotResumable`.
    pub(super) fn session_type(&self) -> SessionType {
        if self.not_resumable {
            return SessionNotResumable;
        }
        if self.version >= TLS13 {
            if self.ticket.is_empty() {
                return SessionNotResumable;
            }
            return SessionPSK;
        }
        if !self.ticket.is_empty() {
            return SessionTicket;
        }
        if !self.session_id.is_empty() {
            return SessionID;
        }
        SessionNotResumable
    }

    /// Go also accepts a nil session, which is not valid.
    pub(super) fn time_valid(&self, now: u64) -> bool {
        if now < self.created {
            return false;
        }
        self.timeout as u64 > now - self.created
    }

    pub fn should_be_single_use(&self) -> bool {
        self.version >= TLS13
    }

    pub fn time(&self) -> u64 {
        self.created
    }

    pub fn timeout(&self) -> u32 {
        self.timeout
    }

    pub fn get0_cipher(&self) -> Option<&'static CipherSuite> {
        self.suite
    }

    pub fn copy_without_early_data(self: &Rc<Session>) -> Rc<Session> {
        if self.version < TLS13 || self.ticket_max_early_data == 0 {
            return self.clone();
        }
        let mut n = self.duplicate(SESSION_DUP_ALL);
        n.ticket_max_early_data = 0;
        n.not_resumable = self.not_resumable;
        Rc::new(n)
    }

    /// The Naive client uses X.509 certificates and retains the peer chain.
    pub(super) fn has_peer_cred(&self) -> bool {
        !self.certs.is_empty()
    }
}

impl Handshake {
    pub(super) fn get_new_session(&mut self, c: &mut Connection) {
        let mut s = Session {
            version: c.version,
            is_quic: c.is_quic(),
            created: c.unix_time(),
            not_resumable: true,
            verify_result: X509_V_ERR_INVALID_CALL,
            ..Default::default()
        };
        if c.version >= TLS13 {
            s.timeout = c.ctx().session_psk_dhe_timeout;
            s.auth_timeout = DEFAULT_AUTH_TIMEOUT;
        } else {
            s.timeout = c.ctx().session_timeout;
            s.auth_timeout = c.ctx().session_timeout;
        }
        self.new_session = Some(s);
        c.set_session_internal(None);
    }
}

impl Connection {
    /// SetSession retains the session offered for the initial handshake.
    pub fn set_session(&mut self, session: Option<Rc<Session>>) {
        if self.handshake_complete() || self.hs.as_ref().is_none_or(|hs| hs.state != StateStartConnect) {
            panic!("SSL_set_session after handshake start");
        }
        self.set_session_internal(session);
    }

    pub(super) fn set_session_internal(&mut self, session: Option<Rc<Session>>) {
        self.session = session;
    }

    /// GetSession follows SSL_get_session. The caller serializes access while
    /// TCP False Start or QUIC early data may still be in progress.
    pub fn get_session(&self) -> Option<&Session> {
        if let Some(established) = &self.established {
            return Some(established);
        }
        let h = self.hs.as_ref()?;
        if let Some(early_session) = &h.early_session {
            return Some(early_session);
        }
        h.session(self)
    }

    pub(super) fn now(&self) -> SystemTime {
        let now = self.ctx().now.as_ref().map_or_else(SystemTime::now, |clock| clock());
        let Ok(now) = now.duration_since(UNIX_EPOCH) else {
            return UNIX_EPOCH;
        };
        UNIX_EPOCH + Duration::from_micros(now.as_micros() as u64)
    }

    /// Go's `uint64(c.now().Unix())`.
    pub(super) fn unix_time(&self) -> u64 {
        self.now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_secs())
    }

    /// Client sessions are stored by the context's NewSession callback.
    pub(super) fn update_cache(&mut self) {
        let Some(session) = &self.established else {
            return;
        };
        if session.session_type() == SessionNotResumable {
            return;
        }
        if let Some(new_session) = &mut self.new_session {
            new_session(session.clone());
        }
    }
}

impl Context {
    /// SSL_CTX_set_timeout returns the previous timeout.
    pub fn set_timeout(&mut self, timeout: u32) -> u32 {
        let timeout = if timeout == 0 { DEFAULT_SESSION_TIMEOUT } else { timeout };
        std::mem::replace(&mut self.session_timeout, timeout)
    }
}
