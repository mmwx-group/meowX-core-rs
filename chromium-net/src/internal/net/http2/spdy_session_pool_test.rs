// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/spdy_session_pool_test.go.

use std::cell::Cell;
use std::rc::Rc;

use super::spdy_flow_control_test::*;
use super::spdy_read_loop_test::HookSocket;
use super::spdy_session_test::*;
use super::spdy_write_queue_test::{start_request, start_request_with};
use super::*;
use crate::internal::net::base::{
    create_transient, direct_proxy_chain, HostPortPair, ERR_ABORTED, ERR_CONNECTION_CLOSED,
    ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY, ERR_HTTP2_PROTOCOL_ERROR,
    ERR_HTTP2_SERVER_REFUSED_STREAM, ERR_IO_PENDING, OK,
};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::spdy::{StreamRequest as _, DEFAULT_PRIORITY};
use crate::internal::quiche::http2::decoder::{ErrorCode, SettingsParameter};
use crate::internal::quiche::http2::{
    SettingsIR, CONNECTION_HEADER_PREFIX, ENABLE_CONNECT_PROTOCOL,
};
use crate::internal::testutil::{on_sequence, result_cell, SSLClientSocket};

fn current_sessions(pool: &SessionPool) -> usize {
    pool.sessions.borrow().len()
}

fn same(a: Option<Rc<Session>>, b: &Rc<Session>) -> bool {
    a.is_some_and(|a| Rc::ptr_eq(&a, b))
}

#[tokio::test]
async fn test_close_idle_with_pending_request() {
    on_sequence(|runner| async move {
        let settings = settings_frame(&[(SettingsParameter::MAX_CONCURRENT_STREAMS, 0)]);
        let (s, _peer) = pipe_session(&runner, Some(settings)).await;
        let (done, callback) = result_cell();
        let (_request, rv) = start_request_with(&s, DEFAULT_PRIORITY, callback);
        assert_eq!(rv, ERR_IO_PENDING);
        s.pool.close_current_idle_sessions();
        s.pool.close_current_idle_sessions();
        assert!(
            !s.can_open_stream(),
            "pending stream should not prevent idle drain"
        );
        assert_eq!(done.get(), Some(ERR_ABORTED), "waiting stream");

        let (active, _peer) = pipe_session(&runner, None).await;
        let stream = active.request_stream(None).await.unwrap();
        active.pool.close_current_idle_sessions();
        assert!(
            active.can_open_stream(),
            "created stream was treated as idle"
        );
        stream.close();
    })
    .await;
}

#[tokio::test]
async fn test_post_insertion_checks() {
    on_sequence(|runner| async move {
        let pool = SessionPool::new(&runner, &ServerProperties::new());
        let key = SessionKey {
            host_port_pair: HostPortPair {
                host: "proxy.test".to_string(),
                port: 443,
            },
            proxy_chain: direct_proxy_chain(),
            network_anonymization_key: create_transient(),
        };
        let mut bad_settings = SettingsIR::new();
        bad_settings.is_ack = true;
        let bad_settings = Some(wire_framer().serialize_settings(&bad_settings));
        for (status, alps, want) in [
            (
                4 << 20 | 0xc02f,
                &bad_settings,
                ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY,
            ),
            (
                5 << 20 | 0x002f,
                &bad_settings,
                ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY,
            ),
            (5 << 20 | 0xc02f, &bad_settings, ERR_HTTP2_PROTOCOL_ERROR),
            (6 << 20 | 0x1301, &None, OK),
        ] {
            let (client, peer) = net_pipe();
            let mut peer = Peer(peer);
            let checked = Rc::new(Cell::new(false));
            let read_settings = Rc::new(Cell::new(false));
            let mut socket = HookSocket::new(SSLClientSocket::new(
                host_conn(client),
                alps.clone(),
                &runner,
            ));
            let (flag, check_pool, check_key) =
                (checked.clone(), Rc::downgrade(&pool), key.clone());
            socket.connection_status = Box::new(move || {
                flag.set(true);
                let pool = check_pool.upgrade().unwrap();
                let current = pool.sessions.borrow().clone();
                assert!(
                    current.len() == 1
                        && same(
                            pool.lookup_available_session_by_key(&check_key),
                            &current[0]
                        ),
                    "transport check ran before insertion"
                );
                Some(status)
            });
            let flag = read_settings.clone();
            socket.on_application_settings = Box::new(move || flag.set(true));
            let rv = pool.create_available_session_from_socket(&key, Rc::new(socket));
            assert_eq!(
                read_settings.get(),
                want != ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY,
                "status {status:#x}: ALPS read"
            );
            assert!(checked.get());
            assert_eq!(rv.as_ref().err().copied().unwrap_or(OK), want);
            if want != OK {
                assert!(
                    pool.find_available_session(&key).is_none() && current_sessions(&pool) == 1,
                    "a failed insertion should drain without retaining the key"
                );
                // The pipe holds the write pump at the preface until this read.
                let n = peer.drain().await;
                assert!(
                    n > CONNECTION_HEADER_PREFIX.len(),
                    "could not read draining session: {n}"
                );
                assert_eq!(
                    current_sessions(&pool),
                    0,
                    "draining session retained after the last write"
                );
            } else {
                assert!(
                    pool.find_available_session(&key)
                        .is_some_and(|s| Rc::ptr_eq(&s, &rv.unwrap())),
                    "retry lost session"
                );
                pool.close_all_sessions();
            }
        }
    })
    .await;
}

#[tokio::test]
async fn test_alps_setting_can_drain_inserted_session() {
    on_sequence(|runner| async move {
        let pool = SessionPool::new(&runner, &ServerProperties::new());
        let (client, _peer) = net_pipe();
        // The decoder accepts the SETTINGS frame. HandleSetting rejects its
        // value and drains the session, but ParseAlps still returns OK.
        let alps = settings_frame(&[(ENABLE_CONNECT_PROTOCOL, 2)]);
        let session = create_test_session(
            &empty_key(),
            SSLClientSocket::new(host_conn(client), Some(alps), &runner),
            &pool,
        )
        .unwrap();
        assert!(pool.find_available_session(&empty_key()).is_none());
        let (_request, rv) = start_request(&session, DEFAULT_PRIORITY);
        assert_eq!(
            rv, ERR_CONNECTION_CLOSED,
            "stream request on draining session"
        );
        assert_eq!(
            session.err(),
            ERR_HTTP2_PROTOCOL_ERROR,
            "lost actual session error"
        );
        pool.close_all_sessions();
    })
    .await;
}

#[tokio::test]
async fn test_canceled_stream_requests() {
    // Go starts the requests with a context that is already canceled. The
    // Rust interface has only CancelRequest, which also gives back a stream
    // that was created but never released.
    on_sequence(|runner| async move {
        let (s, _peer) = pipe_session(&runner, None).await;
        for _ in 0..2 {
            let (request, rv) = start_request(&s, DEFAULT_PRIORITY);
            assert_eq!(rv, OK);
            request.cancel_request();
            assert!(request.release_stream().is_none());
        }
        s.pool.close_current_idle_sessions();
        assert!(
            !s.can_open_stream(),
            "canceled requests kept an idle session alive"
        );
    })
    .await;
}

#[tokio::test]
async fn test_session_unmap_after_replacement() {
    on_sequence(|runner| async move {
        for shutdown in [false, true] {
            let (old, mut peer) = pipe_session(&runner, None).await;
            let (pool, key) = (old.pool.clone(), old.spdy_session_key.clone());
            let first = open_stream(&old, &mut peer, 1).await;
            let rejected = open_stream(&old, &mut peer, 3).await;
            peer.send_frames(&[go_away(1, ErrorCode::NO_ERROR, "drain")])
                .await;
            assert_eq!(
                rejected.read_response().await.unwrap_err(),
                ERR_HTTP2_SERVER_REFUSED_STREAM
            );
            assert!(
                pool.find_available_session(&key).is_none() && current_sessions(&pool) == 1,
                "GOAWAY left a usable alias or closed a live session"
            );

            let (client, _next_peer) = net_pipe();
            let next = create_test_session(
                &key,
                SSLClientSocket::new(host_conn(client), None, &runner),
                &pool,
            )
            .unwrap();
            assert!(
                !Rc::ptr_eq(&next, &old)
                    && same(pool.lookup_available_session_by_key(&key), &next)
                    && current_sessions(&pool) == 2,
                "replacement failed to coexist with draining session"
            );
            if shutdown {
                pool.close_all_sessions();
                assert!(
                    pool.find_available_session(&key).is_none()
                        && !old.can_open_stream()
                        && !next.can_open_stream(),
                    "pool shutdown missed a session"
                );
            } else {
                peer.send_frames(&[raw_headers(1, 4, &[0x88]), fin_frame(1, b"done")])
                    .await;
                read_response(&first, 200).await;
                // Read the final acknowledgement and EOF. The writer removes the
                // old session before closing the transport, even with a live handle.
                peer.check_frame("000000000100000001").await;
                assert_eq!(peer.drain().await, 0, "old connection still open");
                assert_eq!(
                    first.read_all().await.unwrap(),
                    b"done",
                    "response lost during GOAWAY"
                );
                assert!(
                    same(pool.lookup_available_session_by_key(&key), &next)
                        && current_sessions(&pool) == 1,
                    "old writer removed replacement or retained old session"
                );
                pool.close_all_sessions();
            }
            first.close();
            rejected.close();
        }
    })
    .await;
}
