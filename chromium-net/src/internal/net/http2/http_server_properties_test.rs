// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of naiveproxy-go e610e492 internal/net/http2/http_server_properties_test.go.

use super::spdy_flow_control_test::*;
use super::spdy_session_test::*;
use super::*;
use crate::internal::net::base::{
    create_transient, direct_proxy_chain, HostPortPair, ERR_HTTP_1_1_REQUIRED,
};
use crate::internal::net::http::serverproperties::ServerProperties;
use crate::internal::quiche::http2::decoder::ErrorCode;
use crate::internal::testutil::on_sequence;
use crate::internal::url::checked_https_origin;

fn proxy_key(host: &str) -> SessionKey {
    SessionKey {
        host_port_pair: HostPortPair {
            host: host.to_string(),
            port: 443,
        },
        proxy_chain: direct_proxy_chain(),
        network_anonymization_key: create_transient(),
    }
}

#[tokio::test]
async fn test_http11_required() {
    on_sequence(|runner| async move {
        for (name, signal) in [
            ("rst", rst_stream(1, ErrorCode::HTTP11_REQUIRED)),
            (
                "goaway",
                go_away(3, ErrorCode::HTTP11_REQUIRED, "HTTP/1.1 only"),
            ),
        ] {
            let props = ServerProperties::new();
            let origin = checked_https_origin("proxy.test", 443);
            let key = proxy_key("proxy.test");
            let nak = &key.network_anonymization_key;
            let (s, mut server) = pipe_session_with_properties(&runner, &key, &props, None).await;
            let a = open_stream(&s, &mut server, 1).await;
            let b = open_stream(&s, &mut server, 3).await;
            // A reset for an unknown stream is ignored.
            server
                .send_frames(&[
                    rst_stream(5, ErrorCode::HTTP11_REQUIRED),
                    ping_frame(7, false),
                ])
                .await;
            server
                .check_frame("0000080601000000000000000000000007")
                .await;
            assert!(
                !props.requires_http11(&origin, nak),
                "{name}: unknown stream changed ALPN policy"
            );
            server.send_frames(&[signal]).await;
            for st in [&a, &b] {
                assert_eq!(
                    st.read_response().await.unwrap_err(),
                    ERR_HTTP_1_1_REQUIRED,
                    "{name}"
                );
            }
            assert!(
                props.requires_http11(&origin, nak)
                    && !props.requires_http11(&origin, &create_transient()),
                "{name}: HTTP/1.1 decision was lost or leaked between network keys"
            );
            assert!(!s.can_open_stream(), "{name}");
            assert_eq!(s.err(), ERR_HTTP_1_1_REQUIRED, "{name}");
            // Chromium omits the normal error GOAWAY in this drain path.
            assert_eq!(server.drain().await, 0, "{name}: expected direct close");
        }
    })
    .await;
}

#[tokio::test]
async fn test_http11_required_bare_ipv6() {
    on_sequence(|runner| async move {
        let props = ServerProperties::new();
        let key = proxy_key("2001:db8::1");
        let (s, mut server) = pipe_session_with_properties(&runner, &key, &props, None).await;
        server
            .send_frames(&[go_away(0, ErrorCode::HTTP11_REQUIRED, "")])
            .await;
        assert_eq!(server.drain().await, 0, "GOAWAY did not drain the session");
        assert_eq!(s.err(), ERR_HTTP_1_1_REQUIRED);
        assert!(
            !props.requires_http11(
                &checked_https_origin("[2001:db8::1]", 443),
                &key.network_anonymization_key
            ),
            "bare IPv6 does not produce a canonical origin"
        );
    })
    .await;
}
