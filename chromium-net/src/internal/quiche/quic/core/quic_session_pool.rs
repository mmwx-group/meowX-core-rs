// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/quic/{quic_session_pool,quic_session_attempt,quic_chromium_client_session}.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;
use crate::internal::base::{SingleThreadTaskRunner, TimeDelta, TimeTicks};
use crate::internal::net::base::HostPortPair;
use crate::internal::net::http::serverproperties::{ServerNetworkStats, ServerProperties};
use crate::internal::net::quic::SessionKey;
use crate::internal::url;

pub(super) fn set_initial_rtt_estimate(estimate: TimeDelta, config: &mut QuicConfig) {
    if !estimate.is_zero() {
        config.initial_round_trip_time_us.set_send_value(estimate.in_microseconds() as u64);
    }
}

/// QuicSessionPool holds the network state shared by the keys of one
/// client. The request/alias maps live in net/http3.
pub struct QuicSessionPool {
    /// Bound by the owner of the pool before the first session attempt.
    pub runner: RefCell<Option<Rc<SingleThreadTaskRunner>>>,
    pub(super) http_server_properties: Rc<ServerProperties>,
    pub(super) ever_worked: Cell<bool>,
    pub(super) ping_timeout: Cell<TimeDelta>,
    pub(super) reduced_ping_timeout: Cell<TimeDelta>,
}

fn alternative_service(key: &SessionKey) -> HostPortPair {
    HostPortPair { host: key.server_id.host.clone(), port: key.server_id.port }
}

impl QuicSessionPool {
    pub fn new(properties: Rc<ServerProperties>) -> Rc<QuicSessionPool> {
        Rc::new(QuicSessionPool {
            runner: RefCell::default(),
            http_server_properties: properties,
            ever_worked: Cell::default(),
            ping_timeout: Cell::new(PING_TIMEOUT),
            reduced_ping_timeout: Cell::new(REDUCED_PING_TIMEOUT),
        })
    }

    /// SetHasQuicEverWorkedOnCurrentNetwork is called on handshake completion
    /// and successful pool job completion, and reset on a network change.
    pub fn set_has_quic_ever_worked_on_current_network(&self, worked: bool) {
        self.ever_worked.set(worked);
    }

    /// WasQuicRecentlyBroken is sampled by QuicSessionAttempt before creating
    /// the UDP socket. A concurrent session can drain while dialing.
    pub fn was_quic_recently_broken(&self, key: &SessionKey) -> bool {
        self.http_server_properties
            .was_alternative_service_recently_broken(&alternative_service(key), &key.network_anonymization_key)
    }

    /// NewClientSession constructs the transport in QuicSessionPool::CreateSessionHelper.
    /// It takes ownership of udp. The caller adds the session to all_sessions_
    /// before calling Initialize and opening the HTTP/3 static streams.
    ///
    /// Tests build a session without a pool.
    pub fn new_client_session(
        p: Option<&Rc<QuicSessionPool>>,
        udp: HostDatagramConn,
        key: SessionKey,
        require_confirmation: bool,
        crypto_config: Option<&crypto::ClientConfig>,
    ) -> Result<Rc<Session>, QuicError> {
        let random = QuicheRandom::new(None)?;
        let mut cid = [0; DEFAULT_CONNECTION_ID_LENGTH];
        random.rand_bytes(&mut cid)?;
        let conn = QuicConnection::new(random, ConnectionID::new(&cid), TimeTicks::now())?;
        if let Some(p) = p {
            *conn.alarm_factory.borrow_mut() = QuicChromiumAlarmFactory { task_runner: p.runner.borrow().clone() };
        }
        conn.set_max_packet_length(DEFAULT_MAX_PACKET_SIZE);
        let mut config = initialize_quic_config();
        let require_confirmation =
            configure_session_attempt(p.map(Rc::as_ref), &key, &conn, &mut config, require_confirmation);
        let params = ClientSessionParams {
            pool: p.cloned(),
            key,
            socket: Some(DatagramSocket::new(udp)),
            require_confirmation,
        };
        Session::construct_client_session(conn, config, crypto_config, params)
    }

    pub(super) fn configure_initial_rtt_estimate(&self, key: &SessionKey, config: &mut QuicConfig) {
        let srtt = self.get_server_network_stats_smoothed_rtt(key);
        if srtt.is_positive() {
            set_initial_rtt_estimate(srtt, config);
            return;
        }
        set_initial_rtt_estimate(TimeDelta::ZERO, config);
    }

    pub(super) fn get_server_network_stats_smoothed_rtt(&self, key: &SessionKey) -> TimeDelta {
        if !key.proxy_chain.is_direct() {
            return TimeDelta::ZERO;
        }
        let server = url::checked_https_origin(&key.server_id.host, key.server_id.port);
        self.http_server_properties
            .get_server_network_stats(&server, &key.network_anonymization_key)
            .map_or(TimeDelta::ZERO, |stats| stats.srtt)
    }

    /// QuicSessionPool::OnBlackholeAfterHandshakeConfirmed changes the
    /// interval only for future sessions. Both QuicParams defaults are 15s.
    pub(super) fn on_blackhole_after_handshake_confirmed(&self) {
        if self.ping_timeout.get() > self.reduced_ping_timeout.get() {
            self.ping_timeout.set(self.reduced_ping_timeout.get());
        }
    }

    pub(super) fn process_going_away_session(&self, session: &Session, session_was_active: bool) {
        let stats = session.get_stats();
        let key = &session.session_key;
        let alternative_service = alternative_service(key);
        let server = url::checked_https_origin(&key.server_id.host, key.server_id.port);
        // Explicit proxies never enter the timed broken-service list.
        let record_network_stats = key.proxy_chain.is_direct();
        let properties = &self.http_server_properties;
        if session.crypto_stream.one_rtt_keys_available() {
            properties.confirm_alternative_service(&alternative_service, &key.network_anonymization_key);
            if record_network_stats {
                let network_stats = ServerNetworkStats {
                    srtt: TimeDelta::from_microseconds(stats.srtt_us.get()),
                    bandwidth_estimate: stats.estimated_bandwidth.get().0,
                };
                properties.set_server_network_stats(&server, &key.network_anonymization_key, network_stats);
            }
            return;
        }
        if record_network_stats {
            properties.clear_server_network_stats(&server, &key.network_anonymization_key);
        }
        if !session_was_active {
            return;
        }
        properties.mark_alternative_service_recently_broken(&alternative_service, &key.network_anonymization_key);
    }
}

/// CreateSessionHelper runs after the UDP socket is connected. The host
/// supplies no cached address, network-change event or connection type.
pub(super) fn configure_session_attempt(
    p: Option<&QuicSessionPool>,
    key: &SessionKey,
    conn: &QuicConnection,
    config: &mut QuicConfig,
    require_confirmation: bool,
) -> bool {
    if let Some(p) = p {
        p.configure_initial_rtt_estimate(key, config);
    }
    // net/base/features.cc kTryQuicByDefault and kQuicOptions.
    config.connection_options_to_send = vec![make_quic_tag(b'O', b'R', b'I', b'G')];
    let Some(p) = p else {
        return require_confirmation;
    };
    conn.set_keep_alive_ping_timeout(p.ping_timeout.get());
    require_confirmation || !p.ever_worked.get()
}

impl Session {
    /// Activate registers the active alias after a successful session attempt.
    /// Only active aliases mark a service recently broken on early failure.
    pub fn activate(&self) -> Result<(), QuicError> {
        self.check_error()?;
        self.pool_active.set(true);
        Ok(())
    }

    /// OnSessionGoingAway removes the active alias when the pool rotates
    /// sessions after a clock change. The old session can still serve its
    /// existing streams and requests that are waiting for stream credit.
    pub fn on_session_going_away(&self) {
        if self.pool_active.get() {
            self.process_session_going_away();
        }
    }

    /// NotifySessionGoingAway is called on HTTP/3 GOAWAY, while existing
    /// streams may still be draining. OnSessionClosed also processes the
    /// session, including when there was no previous GOAWAY.
    pub fn notify_session_going_away(&self) {
        if !self.has_error() {
            // Only new requests are refused. A queued request is cancelled
            // by its owner or by OnConnectionClosed, not by GOAWAY.
            self.notify_factory_of_session_going_away();
        }
    }

    /// onSessionGoingAway in Go. An active session has a single alias. Process
    /// it before the original server ID, which is also processed on a close
    /// following GOAWAY.
    pub(super) fn process_session_going_away(&self) {
        if let Some(p) = &self.pool {
            if self.pool_active.get() {
                p.process_going_away_session(self, true);
            }
            p.process_going_away_session(self, false);
        }
        self.pool_active.set(false);
    }
}
