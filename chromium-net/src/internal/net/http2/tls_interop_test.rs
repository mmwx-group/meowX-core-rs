// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/tls_interop_test.go.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use super::spdy_flow_control_test::*;
use super::spdy_proxy_client_socket_io_test::*;
use super::spdy_session_test::*;
use super::spdy_write_queue_test::{release_stream, start_request};
use super::*;
use crate::internal::net::base::{ERR_IO_PENDING, OK};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::net::spdy::{ClientStream, DEFAULT_PRIORITY};
use crate::internal::quiche::http2::decoder::FrameType;
use crate::internal::quiche::http2::CONNECTION_HEADER_PREFIX;
use crate::internal::testutil::{headerblock, on_sequence, SSLClientSocket};

/// Accepts CONNECTs and echoes their DATA until `streams` of them have ended.
async fn echo_peer(mut peer: Peer, streams: usize) -> Peer {
    assert_eq!(
        peer.read_full(CONNECTION_HEADER_PREFIX.len()).await,
        CONNECTION_HEADER_PREFIX
    );
    peer.send_frames(&[settings_frame(&[])]).await;
    let mut opened = HashSet::new();
    let mut finished = 0;
    while finished < streams {
        let b = peer.frame().await;
        let id = be32(&b[5..]);
        match FrameType(b[3]) {
            FrameType::SETTINGS if b[4] & 1 == 0 => {
                peer.send_frames(&[vec![0, 0, 0, 4, 1, 0, 0, 0, 0]]).await;
            }
            FrameType::HEADERS => {
                assert!(opened.insert(id), "second HEADERS on stream {id}");
                let block = b"\x88\x00\x12padding-type-reply\x010";
                peer.send_frames(&[raw_headers(id, 4, block)]).await;
            }
            FrameType::DATA => {
                assert!(opened.contains(&id), "DATA on idle stream {id}");
                let delta = (b.len() - 9) as i32;
                if delta != 0 {
                    peer.send_frames(&[window_update(0, delta), window_update(id, delta)])
                        .await;
                }
                finished += usize::from(b[4] & 1 != 0);
                peer.send_frames(&[b]).await;
            }
            _ => {}
        }
    }
    peer
}

/// The Go test runs only with H2_TEST_PYTHON set: it completes a TLS 1.3 and
/// a TLS 1.2 handshake with a hyper-h2 server and tunnels to a TCP echo
/// server. TLS is covered by net/ssl. Here an in-memory peer plays the h2
/// server, and the same eight concurrent tunnels run over it.
#[tokio::test]
async fn test_tls_connect() {
    on_sequence(|runner| async move {
        const STREAMS: usize = 8;
        let (client, server) = net_pipe();
        let peer = tokio::task::spawn_local(echo_peer(Peer(server), STREAMS));
        let pool = SessionPool::new(&runner, &ServerProperties::new());
        let socket = SSLClientSocket::new(host_conn(client), None, &runner);

        // The first CONNECT queues HEADERS on the TLS callback stack.
        // A concurrent pool hit must not reserve stream ID 1 ahead of it.
        let (tx, connected) = tokio::sync::oneshot::channel();
        let connect_pool = pool.clone();
        runner.post_task(Box::new(move || {
            let s = create_test_session(&empty_key(), socket, &connect_pool).unwrap();
            let (request, rv) = start_request(&s, DEFAULT_PRIORITY);
            assert_eq!(rv, OK);
            let first = TestStream::new(release_stream(&request).1);
            let (sent, written) = tokio::sync::oneshot::channel();
            first.observe(TestStreamDelegate {
                sent: RefCell::new(Some(sent)),
                received: RefCell::new(None),
            });
            let rv =
                first.send_request_headers(headerblock::new(&connect_request().headers), false);
            assert_eq!(rv, ERR_IO_PENDING);
            let _ = tx.send((s, first, written));
        }));
        let (s, first, written) = within("connection", connected).await.unwrap();
        let s = PipeSession { s, pool };

        let mut first = Some((first, written));
        let mut results = Vec::new();
        for i in (0..STREAMS).rev() {
            let opened = if i == 0 { first.take() } else { None };
            let s = s.s.clone();
            results.push(tokio::task::spawn_local(async move {
                let is_first = opened.is_some();
                let st = match opened {
                    Some((st, written)) => {
                        assert_eq!(within("first CONNECT", written).await, Ok(OK));
                        st
                    }
                    None => open_request(s, connect_request()).await.unwrap(),
                };
                let reply = read_response(&st, 200).await;
                assert_eq!(headerblock::get(&reply, b"padding-type-reply"), b"0");
                if is_first {
                    assert_eq!(st.id(), 1, "first CONNECT acquired another stream");
                }

                let st = Rc::new(st);
                let data = [0xa5, i as u8].repeat(125000 + i);
                let (writer, input) = (st.clone(), data.clone());
                let sent = tokio::task::spawn_local(async move {
                    assert_eq!(writer.write(&input).await, input.len() as i32);
                    assert_eq!(writer.close_write().await, OK);
                });
                let echoed = st.read_all().await.unwrap();
                assert!(echoed == data, "tunnel {i} got {} bytes", echoed.len());
                sent.await.unwrap();
                st.close();
            }));
        }
        for result in results {
            within("tunnel", result).await.unwrap();
        }
        let _peer = within("peer", peer).await.unwrap();
        assert!(s.can_open_stream(), "{}", s.err());
    })
    .await;
}
