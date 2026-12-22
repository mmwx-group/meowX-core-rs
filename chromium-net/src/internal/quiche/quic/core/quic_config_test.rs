// Rust translation of internal/quiche/quic/core/quic_config_test.go (naiveproxy-go e610e492).

use super::quic_connection_test::close_of;
use super::quic_session_pool_test::{new_session, test_client_config};
use super::quic_session_test::{blocked_datagram, empty_session_key};
use super::quiche_data_test::{ms, sec};
use super::*;
use crate::internal::base::{nanoseconds, TimeDelta};

#[test]
fn test_config_send_transport_parameters() {
    let mut c = initialize_quic_config();
    c.set_idle_network_timeout(TimeDelta::ZERO);
    c.set_idle_network_timeout(sec(-1));
    c.set_idle_network_timeout(nanoseconds(1));
    assert_eq!(c.idle_network_timeout(), IDLE_CONNECTION_TIMEOUT);
    c.set_initial_stream_flow_control_window_to_send(1);
    c.set_initial_session_flow_control_window_to_send(0);
    c.initial_max_stream_data_bytes_outgoing_bidirectional.set_send_value(MAX_VAR_INT + 1);
    c.initial_max_stream_data_bytes_incoming_bidirectional.set_send_value(0);
    c.initial_round_trip_time_us.set_send_value(77);
    c.min_ack_delay_ms_draft10.set_send_value(10);
    c.connection_migration_disabled.set_send_value(1);
    c.active_connection_id_limit.set_send_value(3);
    let mut params = TransportParameters::new(false);
    c.fill_transport_parameters(&mut params);
    assert!(
        params.initial_max_stream_data_bidi_local.value == MAX_VAR_INT
            && params.initial_max_stream_data_bidi_remote.value == 0
            && params.initial_max_stream_data_uni.value == MINIMUM_FLOW_CONTROL_SEND_WINDOW
            && params.initial_max_data.value == MINIMUM_FLOW_CONTROL_SEND_WINDOW,
        "directional send window defaults and overrides {params}"
    );
    assert!(
        params.min_ack_delay_us_draft10 == Some(10000)
            && params.disable_active_migration
            && params.active_connection_id_limit.value == 3
            && params.initial_round_trip_time_us.value == 77
            && params.initial_source_connection_id.is_none(),
        "{params}"
    );
}

#[test]
fn test_config_receive_transport_parameters() {
    let mut c = initialize_quic_config();
    let mut p = TransportParameters::new(true);
    p.original_destination_connection_id = Some(ConnectionID::new(b"original"));
    p.initial_source_connection_id = Some(ConnectionID::new(b"initial"));
    p.retry_source_connection_id = Some(ConnectionID::new(b"retry"));
    p.max_idle_timeout_ms.value = 3000;
    p.stateless_reset_token = vec![0; STATELESS_RESET_TOKEN_LENGTH];
    p.max_udp_payload_size.value = 1210;
    p.initial_max_streams_bidi.value = MAX_VAR_INT;
    p.initial_max_streams_uni.value = MAX_QUIC_STREAM_COUNT as u64 + 1;
    p.initial_max_stream_data_bidi_local.value = 11;
    p.initial_max_stream_data_bidi_remote.value = 12;
    p.initial_max_stream_data_uni.value = 13;
    p.initial_max_data.value = 14;
    p.max_ack_delay.value = 42;
    p.ack_delay_exponent.value = 5;
    p.min_ack_delay_us_draft10 = Some(12345);
    p.preferred_address =
        Some(PreferredAddress { connection_id: ConnectionID::new(b"alternate"), ..Default::default() });
    c.process_transport_parameters(&p, true).unwrap();
    assert!(
        !c.negotiated
            && !c.max_ack_delay_ms.has_receive_value
            && !c.ack_delay_exponent.has_receive_value
            && !c.min_ack_delay_ms_draft10.has_receive_value
            && c.received_stateless_reset_token.is_empty()
            && c.received_original_destination_connection_id.is_none()
            && c.received_initial_source_connection_id.is_none()
            && c.received_retry_source_connection_id.is_none()
            && c.preferred_address_connection_id_and_token.is_none(),
        "applied handshake-only parameters while resuming"
    );
    assert!(
        c.idle_network_timeout() == sec(3)
            && c.max_udp_payload_size.receive_value == 1210
            && c.max_bidirectional_streams.receive_value == MAX_QUIC_STREAM_COUNT
            && c.max_unidirectional_streams.receive_value == MAX_QUIC_STREAM_COUNT
            && c.initial_max_stream_data_bytes_incoming_bidirectional.receive_value == 11
            && c.initial_max_stream_data_bytes_outgoing_bidirectional.receive_value == 12
            && c.initial_max_stream_data_bytes_unidirectional.receive_value == 13
            && c.initial_session_flow_control_window_bytes.receive_value == 14,
        "resumed transport limits {c:?}"
    );
    assert!(
        p.initial_max_streams_bidi.value == MAX_VAR_INT
            && p.initial_max_streams_uni.value == MAX_QUIC_STREAM_COUNT as u64 + 1,
        "clamped the cached parameter in place"
    );
    p.max_idle_timeout_ms.value = 0;
    c.process_transport_parameters(&p, false).unwrap();
    p.stateless_reset_token[0] = 42;
    p.preferred_address.as_mut().unwrap().connection_id = ConnectionID::new(b"changed");
    p.original_destination_connection_id = Some(ConnectionID::new(b"x"));
    p.initial_source_connection_id = Some(ConnectionID::new(b"y"));
    p.retry_source_connection_id = Some(ConnectionID::new(b"z"));
    assert!(
        c.negotiated
            && c.idle_network_timeout() == sec(3)
            && c.max_ack_delay_ms.receive_value == 42
            && c.ack_delay_exponent.receive_value == 5
            && c.min_ack_delay_ms_draft10.receive_value == 12
            && c.received_stateless_reset_token == [0; 16]
            && c.received_original_destination_connection_id == Some(ConnectionID::new(b"original"))
            && c.received_initial_source_connection_id == Some(ConnectionID::new(b"initial"))
            && c.received_retry_source_connection_id == Some(ConnectionID::new(b"retry"))
            && c.preferred_address_connection_id_and_token.as_ref().map(|v| &v.connection_id)
                == Some(&ConnectionID::new(b"alternate")),
        "negotiated values {c:?}"
    );
}

#[test]
fn test_config_transport_parameter_ownership() {
    let mut c = initialize_quic_config();
    assert!(c.discard_length_received == -1 && c.discard_length_to_send == -1, "default discard length");
    c.scone_packet_interval = sec(1);
    c.parse_scone_packets = true;
    c.discard_length_to_send = 7;
    let mut out = TransportParameters::new(false);
    c.fill_transport_parameters(&mut out);
    assert!(out.discard_length == 7 && out.scone_supported, "outgoing extension parameters {out}");
    let mut p = TransportParameters::new(true);
    let mut ipv6_address = [0u8; 16];
    ipv6_address[15] = 1;
    p.preferred_address = Some(PreferredAddress {
        ipv6_address,
        ipv6_port: 443,
        ipv4_address: [192, 0, 2, 1],
        ipv4_port: 8443,
        ..Default::default()
    });
    p.google_connection_options = Some(vec![1, 2]);
    p.custom_parameters.insert(1234, vec![3]);
    p.scone_supported = true;
    p.discard_length = 123;
    c.process_transport_parameters(&p, true).unwrap();
    p.google_connection_options.as_mut().unwrap()[0] = 5;
    p.custom_parameters.get_mut(&1234).unwrap()[0] = 6;
    assert!(
        c.received_connection_options[0] == 1
            && c.received_custom_transport_parameters[&1234][0] == 3
            && c.discard_length_received == 123
            && c.scone_packet_interval == sec(1),
        "resumed peer parameters {c:?}"
    );
    assert!(
        c.received_alternate_server_address_ipv6.is_none() && c.received_alternate_server_address_ipv4.is_none(),
        "resumed preferred address"
    );
    p.custom_parameters.clear();
    p.google_connection_options = None;
    p.scone_supported = false;
    p.discard_length = -1;
    c.process_transport_parameters(&p, false).unwrap();
    assert!(
        c.received_alternate_server_address_ipv6.unwrap().to_string() == "[::1]:443"
            && c.received_alternate_server_address_ipv4.unwrap().to_string() == "192.0.2.1:8443"
            && c.preferred_address_connection_id_and_token.is_none(),
        "preferred address independent of CID {c:?}"
    );
    assert!(
        c.received_connection_options[0] == 1
            && c.received_custom_transport_parameters.is_empty()
            && c.discard_length_received == -1
            && c.scone_packet_interval.is_zero(),
        "peer parameter replacement {c:?}"
    );
}

#[test]
fn test_received_preferred_address_and_datagram_size() {
    for (local, preferred, max_packet, datagram, limit) in [
        ("192.0.2.8:4500", "192.0.2.1:8443", 1250, 1200, 1200),
        ("[2001:db8::8]:4500", "[2001:db8::1]:443", 1230, 1 << 32, 65535),
        ("[::ffff:192.0.2.8]:4500", "[2001:db8::1]:443", 1230, 1200, 1200),
    ] {
        let s = new_session(blocked_datagram(), None, empty_session_key(), false, &test_client_config()).unwrap();
        s.local.set(Some(local.parse().unwrap()));
        s.adjust_packet_length_for_local_address(s.local.get());
        assert_eq!(s.max_packet_length(), max_packet, "local {local}: maximum packet length");
        s.process_udp_packet(&[0], s.start(), s.start()).unwrap();
        let reader = s.reader();
        let mut p = TransportParameters::new(true);
        let server = s.creator.server_id.borrow().clone();
        p.initial_source_connection_id = Some(server.clone());
        p.original_destination_connection_id = Some(server);
        p.disable_active_migration = true;
        p.max_datagram_frame_size.value = datagram;
        let mut ipv6_address = [0; 16];
        ipv6_address[..4].copy_from_slice(&[0x20, 1, 0xd, 0xb8]);
        ipv6_address[15] = 1;
        p.preferred_address = Some(PreferredAddress {
            ipv4_address: [192, 0, 2, 1],
            ipv4_port: 8443,
            ipv6_address,
            ipv6_port: 443,
            connection_id: ConnectionID::new(b"alternate"),
            ..Default::default()
        });
        s.process_transport_parameters(&p, false).unwrap();
        s.set_from_config(&s.config()).unwrap();
        assert!(
            s.active_migration_disabled.get()
                && s.received_server_preferred_address.get().unwrap().to_string() == preferred
                && s.creator.max_datagram_frame_size.get() == limit
                && same_object(s.reader().as_ref(), reader.as_ref()),
            "incorrect connection state {:?} {}",
            s.received_server_preferred_address.get(),
            s.creator.max_datagram_frame_size.get()
        );
    }
}

#[test]
fn test_config_connection_id_and_key_update_lifetime() {
    let s = new_session(blocked_datagram(), None, empty_session_key(), false, &test_client_config()).unwrap();
    let server_id = || s.creator.server_id.borrow().clone();
    let active = || {
        let ids = s.peer_issued_cid_manager.borrow();
        assert_eq!(ids.active.len(), 1);
        (ids.active[0].connection_id.clone(), ids.active[0].sequence_number)
    };
    assert!(
        active() == (server_id(), 0)
            && s.peer_issued_cid_manager.borrow().limit == MIN_NUM_OF_ACTIVE_CONNECTION_IDS as u64,
        "initial server connection ID was not registered"
    );
    s.lowest_packet_sent_in_current_key_phase.set(1);
    s.last_received_packet_info
        .set(ReceivedPacketInfo { decrypted_level: EncryptionLevel::Application, ..s.last_received_packet_info.get() });
    let mut acked = s.sent.unacked.acked_per_space.get();
    acked[PacketNumberSpace::ApplicationData.idx()] = 1;
    s.sent.unacked.acked_per_space.set(acked);
    assert!(
        !s.is_key_update_allowed() && !s.framer.support_key_update_for_connection.get(),
        "key updates before negotiation"
    );
    let original_id = server_id();
    *s.original_destination_connection_id.borrow_mut() = Some(original_id.clone());
    s.replace_initial_server_connection_id(ConnectionID::new(b"new"));
    let initial_id = (ConnectionID::new(b"new"), 0);
    assert_eq!(active(), initial_id);
    let mut p = TransportParameters::new(true);
    p.initial_source_connection_id = Some(server_id());
    p.original_destination_connection_id = Some(original_id);
    p.max_ack_delay.value = 42;
    p.ack_delay_exponent.value = 5;
    p.preferred_address =
        Some(PreferredAddress { connection_id: ConnectionID::new(b"alternate"), ..Default::default() });
    s.process_transport_parameters(&p, false).unwrap();
    s.set_from_config(&s.config()).unwrap();
    {
        let active = active();
        let ids = s.peer_issued_cid_manager.borrow();
        assert!(
            active == initial_id && ids.unused.len() == 1 && ids.unused[0].sequence_number == 1,
            "negotiation reset the CID manager"
        );
    }
    assert!(
        s.is_key_update_allowed()
            && s.framer.support_key_update_for_connection.get()
            && s.sent.peer_max_ack_delay.get() == ms(42)
            && s.framer.peer_ack_delay_exponent.get() == 5,
        "post-negotiation state"
    );
    s.replace_initial_server_connection_id(ConnectionID::default());
    s.config_mut().received_initial_source_connection_id = Some(server_id());
    let close = close_of(s.set_from_config(&s.config()));
    assert!(
        close.internal == Q_PROTOCOL_VIOLATION
            && close.reason == b"Receives NEW_CONNECTION_ID while peer uses zero length connection ID",
        "accepted preferred address with zero-length server CID {close:?}"
    );
}
