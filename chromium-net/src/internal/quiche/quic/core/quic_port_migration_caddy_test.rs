// Rust translation of internal/quiche/quic/core/quic_port_migration_caddy_test.go (naiveproxy-go e610e492).
//
// Go starts a Caddy that answers with the client port. The peer of
// quic_interop_test.rs does the same in its "source" mode; like Caddy it is
// quic-go, which answers on an alternate path without a spare client CID.

use std::rc::Rc;

use super::quic_interop_test::*;
use super::quic_stream_io_test::*;
use super::quiche_data_test::*;
use super::*;
use crate::internal::base::*;

pub(super) fn migration_peer(runner: &Rc<SingleThreadTaskRunner>) -> Option<InteropServer> {
    echo_server(runner, &["source"])
}

pub(super) async fn expect_source_port(s: &Rc<Session>, st: Option<Rc<Stream>>, port: u16) {
    expect_source_reply(&send_source_request(s, st).await, &[port]).await;
}

pub(super) async fn send_source_request(s: &Rc<Session>, st: Option<Rc<Stream>>) -> Rc<Stream> {
    let st = match st {
        Some(st) => st,
        None => s.open_stream().await.unwrap(),
    };
    // HEADERS containing a static-only QPACK GET / for proxy.example.
    let mut field_section = vec![0, 0, 0xd1, 0xd7, 0xc1, 0x50, 13];
    field_section.extend_from_slice(b"proxy.example");
    let mut frame = vec![1, field_section.len() as u8];
    frame.append(&mut field_section);
    st.write_or_buffer_data(&frame, false).unwrap();
    st.write_or_buffer_data(&[], true).unwrap();
    st
}

pub(super) async fn expect_source_reply(st: &Rc<Stream>, ports: &[u16]) {
    let reply = TestStreamReader::new(st, sec(4)).read_all().await.unwrap();
    assert!(
        ports.iter().any(|port| reply.ends_with(format!("source={port}").as_bytes())),
        "unexpected port from the peer: {:?}, want one of {ports:?}",
        String::from_utf8_lossy(&reply)
    );
}
