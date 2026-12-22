// Rust translation of internal/quiche/quic/core/quic_session_config_test.go (naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::quic_session_pool_test::*;
use super::quic_session_test::*;
use super::*;

#[test]
fn test_negotiation_resumes_writes_outside_packet() {
    for processing in [false, true] {
        let s = active_test_session();
        s.config_mut().max_unidirectional_streams.set_received_value(3);
        s.config_mut().max_bidirectional_streams.set_received_value(1);
        let st = s.create_stream(0);
        st.write_or_buffer_data(b"pending", false).unwrap();
        let writer = held_writer();
        s.set_writer(&writer);
        s.framer.is_processing_packet.set(processing);
        s.on_config_negotiated().unwrap();
        assert_eq!((writer.pending_len() != 0, st.has_buffered_data()), (!processing, processing));
        if !processing {
            let (_, frames) = s.read_application_frames(&writer.take_pending());
            assert_eq!(frames.len(), 1);
            assert_eq!((frames[0].typ, frames[0].id, &*frames[0].data), (F_STREAM, st.id, &b"pending"[..]));
        }
    }
}

#[test]
fn test_http3_initial_unidirectional_limits() {
    for (rejected, limit) in [false, true].into_iter().flat_map(|r| (-1..=4).map(move |limit| (r, limit))) {
        let s = active_test_session();
        s.config_mut().initial_max_stream_data_bytes_unidirectional.set_received_value(0);
        s.flow_controller.send_window_offset.set(0);
        initialize_test_streams(&s);
        let unidirectional = || {
            let m = s.ietf_stream_id_manager();
            let m = &m.unidirectional;
            (m.outgoing_stream_count.get(), m.outgoing_max_streams.get(), m.next_outgoing_stream_id.get())
        };
        assert_eq!(unidirectional(), (3, 3, 14), "initial stream manager");
        if rejected {
            s.attempted_zero_rtt.set(true);
            let early = parse_transport_parameters(&[TP_INITIAL_MAX_STREAMS_UNI as u8, 1, 3], true).unwrap();
            s.process_transport_parameters(&early, true).unwrap();
            s.on_config_negotiated().unwrap();
        }
        // An absent initial_max_streams_uni has the default value zero.
        let mut params = vec![TP_INITIAL_MAX_STREAM_DATA_UNI as u8, 1, 42];
        if limit >= 0 {
            params.extend([TP_INITIAL_MAX_STREAMS_UNI as u8, 1, limit as u8]);
        }
        let mut peer = parse_transport_parameters(&params, true).unwrap();
        peer.initial_source_connection_id = Some(s.creator.server_id.borrow().clone());
        peer.original_destination_connection_id = Some(s.get_original_destination_connection_id());
        s.process_transport_parameters(&peer, false).unwrap();
        assert!(
            peer.initial_max_streams_uni.has_been_read == (limit >= 0)
                && s.config().max_unidirectional_streams.has_receive_value,
            "bad transport parameter presence"
        );
        s.was_zero_rtt_rejected.set(rejected);
        let result = s.on_config_negotiated();
        if limit < 3 {
            let expected =
                if rejected { Q_ZERO_RTT_UNRETRANSMITTABLE } else { Q_ZERO_RTT_RESUMPTION_LIMIT_REDUCED };
            let err = result.unwrap_err();
            assert_eq!(err.connection().unwrap().internal, expected, "limit {limit}: {err}");
            continue;
        }
        result.unwrap();
        assert_eq!(unidirectional().1, limit as u32);

        for (index, st) in test_static_streams(&s).iter().enumerate() {
            assert_eq!(st.id, 2 + index as u32 * 4);
            assert!(st.is_static.get() && st.static_type.get() == [0, 3, 2][index], "static stream {index}");
            assert!(st.flow_controller.send_window_offset.get() == 42 && !st.has_buffered_data(), "static send state");
        }
        assert!(!s.should_keep_connection_alive(), "static streams keeping idle connection alive");
    }
}

struct EarlyDataVisitor {
    s: Weak<Session>,
    levels: RefCell<Vec<EncryptionLevel>>,
    attempted: Cell<bool>,
    rejected: Cell<bool>,
}

impl PartialApplication for EarlyDataVisitor {
    fn send_initial_data(&self) -> Result<(), QuicError> {
        let s = self.s.upgrade().unwrap();
        self.levels.borrow_mut().push(s.encryption_level.get());
        self.attempted.set(s.attempted_zero_rtt.get());
        Ok(())
    }

    fn on_zero_rtt_rejected(&self) {
        self.rejected.set(self.s.upgrade().unwrap().was_zero_rtt_rejected.get());
    }
}

#[test]
fn test_early_data_session_notifications() {
    let s = active_test_session();
    let v = s.set_application(EarlyDataVisitor {
        s: Rc::downgrade(&s),
        levels: RefCell::default(),
        attempted: Cell::default(),
        rejected: Cell::default(),
    });
    let v = &v.0;
    let h = &s.crypto_stream;
    let key = [0; 32];
    h.set_write_secret(boring_level(EncryptionLevel::EarlyData), TLS_AES_128_GCM_SHA256, &key).unwrap();
    assert!(v.attempted.get());
    assert_eq!(*v.levels.borrow(), [EncryptionLevel::EarlyData], "initial data sent before the early key was installed");
    h.set_write_secret(boring_level(EncryptionLevel::Handshake), TLS_AES_128_GCM_SHA256, &key).unwrap();
    assert_eq!(v.levels.borrow().len(), 2);
    assert_eq!(v.levels.borrow()[1], EncryptionLevel::EarlyData, "handshake key changed the application data level");
    assert!(s.framer.has_encrypter(EncryptionLevel::Handshake));
    h.encryption_established.set(false);
    s.on_zero_rtt_rejected();
    assert!(v.rejected.get(), "expected immediate rejection independent of ALPS");
    s.assert_no_error();
}

#[test]
fn test_idle_stream_window_update_schedules_on_can_write() {
    let s = active_test_session();
    let st = s.create_stream(0);
    st.flow_controller.send_window_offset.set(0);
    assert!(!st.has_buffered_data() && !st.fin_buffered.get(), "stream should start idle");
    let update = |offset| QuicFrame { typ: F_MAX_STREAM_DATA, id: st.id, offset, ..Default::default() };
    st.on_window_update_frame(&update(1)).unwrap();
    assert!(
        s.write_blocked_streams.borrow().has_write_blocked_data_streams() && s.willing_and_able_to_write(),
        "newly unblocked stream did not enter the write scheduler"
    );
    {
        let f = s.scoped_packet_flusher(s.start());
        s.on_can_write(&f);
        assert!(
            !s.write_blocked_streams.borrow().has_write_blocked_data_streams() && !s.willing_and_able_to_write(),
            "empty write should drain without writing a packet"
        );
        s.assert_no_error();
        assert!(f.current().borrow().frames.is_empty());
        st.on_window_update_frame(&update(2)).unwrap();
        assert!(
            !s.write_blocked_streams.borrow().has_write_blocked_data_streams(),
            "extending an already open window should not reschedule"
        );
        f.clear();
    }
}

#[test]
fn test_chromium_negotiated_config_snapshot() {
    let s = active_test_session();
    s.config_mut().connection_migration_disabled.set_received_value(1);
    s.config_mut().received_connection_options = vec![41, 42];
    s.config_mut().max_unidirectional_streams.set_received_value(3);
    s.on_chromium_config_negotiated().unwrap();
    s.config_mut().received_connection_options[0] = 0;
    assert!(s.connection_migration_disabled.get());
    assert_eq!(*s.received_connection_options.borrow(), [41, 42], "missing negotiated options snapshot");
}

#[test]
fn test_http3_stop_sending_before_settings() {
    for id in [2, 6, 10] {
        let s = active_test_session();
        initialize_test_streams(&s);
        let frame = QuicFrame { typ: F_STOP_SENDING, id, ..Default::default() };
        let err = s.process_frame(EncryptionLevel::Application, &frame, s.start()).unwrap_err();
        let ce = err.connection().unwrap();
        assert_eq!(ce.internal, Q_HTTP_CLOSED_CRITICAL_STREAM, "STOP_SENDING on stream {id}: {err}");
        assert_eq!((ce.application, ce.code), (true, 0x104));
    }
}

#[test]
fn test_saved_config_after_handshake_confirmation() {
    let s = active_test_session();
    s.crypto_stream.state.set(HandshakeState::HandshakeComplete);
    {
        let mut cfg = s.config_mut();
        cfg.initial_max_stream_data_bytes_unidirectional = FixedUint62::default();
        cfg.initial_max_stream_data_bytes_outgoing_bidirectional.set_received_value(0);
        cfg.initial_max_stream_data_bytes_outgoing_bidirectional.set_send_value(23);
        cfg.initial_max_stream_data_bytes_incoming_bidirectional.set_received_value(37);
        cfg.initial_max_stream_data_bytes_incoming_bidirectional.set_send_value(41);
    }
    let check = || {
        let want =
            [(0, 23), (37, 41), (0, QUIC_STREAM_MAX_RECV_WINDOW_SIZE), (0, QUIC_STREAM_MAX_RECV_WINDOW_SIZE)];
        for (id, want) in want.into_iter().enumerate() {
            let send = get_received_flow_control_window(&s, id as u32);
            let receive = get_initial_stream_flow_control_window_to_send(&s, id as u32);
            assert_eq!((send, receive), want, "stream {id}");
        }
        let saved = s.saved_config.borrow();
        assert!(
            !saved.has_received_initial_max_stream_data_bytes_unidirectional()
                && saved.has_received_initial_max_stream_data_bytes_outgoing_bidirectional(),
            "missing and explicitly zero windows became indistinguishable"
        );
    };
    check();
    s.crypto_stream.on_handshake_done_received(s.start()).unwrap();
    assert!(s.saved_config.borrow().config.is_none(), "confirmed session retained the handshake config");
    check();
    s.crypto_stream.on_handshake_done_received(s.start()).unwrap();
    check();
}
