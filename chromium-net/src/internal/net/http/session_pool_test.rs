// Rust translation of naiveproxy-go e610e492 internal/net/http/session_pool_test.go.

use std::cell::Cell;
use std::rc::Rc;

use super::http_proxy_connect_job_test::{
    new_test_network, test_chain, test_context, UnexpectedFactory,
};
use super::proxy_client_socket_test::host_port;
use super::*;
use crate::internal::net::base::{self, HostConn};
use crate::internal::net::{http2, socket, spdy};
use crate::internal::testutil::{on_sequence, settle, SSLClientSocket};

fn is_session(got: Option<Rc<dyn spdy::Session>>, want: &Rc<dyn spdy::Session>) -> bool {
    got.is_some_and(|got| Rc::as_ptr(&got).cast::<()>() == Rc::as_ptr(want).cast::<()>())
}

// The two job states are consecutive on Chromium's network sequence.
// An idle sweep must not drain a pooled connection in between them.
#[tokio::test]
async fn test_idle_sweep_after_session_lookup() {
    on_sequence(|runner| async move {
        let p = new_test_network(test_context(
            &runner,
            test_chain(base::ProxyScheme::SchemeHTTPS, 443),
            Rc::new(UnexpectedFactory),
        ));
        let params = p.session.create_proxy_params(
            host_port("target.test", 443),
            0,
            &p.network_anonymization_key,
        );
        let job = HttpProxyConnectJob::new(
            &p.session,
            params,
            socket::ConnectState::new(),
            Box::new(|_, rv| panic!("the job completed with {rv}")),
        );
        let (client, _peer) = tokio::io::duplex(64 << 10);
        let key = job.create_spdy_session_key();
        assert!(
            key == http2::SessionKey {
                host_port_pair: p.session.context.chain.last().host_port_pair().clone(),
                proxy_chain: base::direct_proxy_chain(),
                network_anonymization_key: p.network_anonymization_key.clone(),
            },
            "session key of the job"
        );
        let pool = &p.session.spdy_session_pool;
        let entry = pool
            .create_available_session_from_socket(
                &key,
                SSLClientSocket::new(HostConn::new(client), None, &runner),
            )
            .unwrap_or_else(|err| panic!("create session: {err}"));
        // The sweep is already queued when the job looks the session up. It
        // would run between two states that did not follow each other directly.
        let swept = Rc::new(Cell::new(false));
        let (session, s) = (p.session.clone(), swept.clone());
        runner.post_task(Box::new(move || {
            session.close_idle_connections();
            s.set(true);
        }));
        // The transport factory panics, so the job has found the session.
        job.next_state.set(HttpProxyConnectState::TransportConnect);
        job.on_io_complete(base::OK);
        assert!(!swept.get());
        assert!(job.transport_socket.borrow().is_some(), "no stream");
        settle().await;
        assert!(swept.get());
        assert!(
            is_session(pool.find_available_session(&key), &entry),
            "idle sweep removed the session with a created stream"
        );
        job.callback.take();
        let stream = job.transport_socket.take().unwrap();
        stream.close();
        p.session.close_idle_connections();
        assert!(
            pool.find_available_session(&key).is_none(),
            "the session is idle without the stream"
        );
        p.session.close();
    })
    .await;
}

#[tokio::test]
async fn test_session_key_includes_proxy_and_chain() {
    on_sequence(|runner| async move {
        let p = new_test_network(test_context(
            &runner,
            test_chain(base::ProxyScheme::SchemeHTTPS, 8443),
            Rc::new(UnexpectedFactory),
        ));
        let h2 = &p.session.spdy_session_pool;
        let mut k = http2::SessionKey {
            host_port_pair: p.session.context.chain.last().host_port_pair().clone(),
            proxy_chain: base::direct_proxy_chain(),
            network_anonymization_key: p.network_anonymization_key.clone(),
        };
        let (client, _peer) = tokio::io::duplex(64 << 10);
        let entry = h2
            .create_available_session_from_socket(
                &k,
                SSLClientSocket::new(HostConn::new(client), None, &runner),
            )
            .unwrap_or_else(|err| panic!("create session: {err}"));
        assert!(is_session(h2.find_available_session(&k), &entry));
        k.host_port_pair.port += 1;
        assert!(
            h2.find_available_session(&k).is_none(),
            "HTTP/2 session reused across ports"
        );
        k.host_port_pair.port -= 1;
        k.network_anonymization_key = base::create_transient();
        assert!(
            h2.find_available_session(&k).is_none(),
            "HTTP/2 session reused across keys"
        );
        p.session.close();
    })
    .await;
}
