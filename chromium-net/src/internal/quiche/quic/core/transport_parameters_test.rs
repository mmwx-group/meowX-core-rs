// Rust translation of internal/quiche/quic/core/transport_parameters_test.go (naiveproxy-go e610e492).

use super::quic_varint_test::write_var_int;
use super::quiche_data_test::{bit, hex_str, new_quiche_random, unhex, ReferenceCases, SharedRand};
use super::quic_session_test::empty_session_key;
use super::*;
use crate::internal::base::TimeTicks;

#[test]
fn test_transport_parameters() {
    let mut rc = ReferenceCases::default();
    let mut add = |data: &[u8]| {
        for server in [true, false] {
            let ok = parse_transport_parameters(data, server).is_ok();
            rc.check(format!("P {} {}", bit(server), hex_str(data)), bit(ok).to_string());
        }
    };
    let rng = SharedRand::new(20365);
    add(&[]);
    add(&[0x40]);
    for id in KNOWN_PARAMETER_IDS.into_iter().chain([27, 0xa1, 0x7fff, MAX_VAR_INT]) {
        for v in [0, 1, 2, 3, 20, 21, 24, 25, 1199, 1200, 16383, 16384, 25000, 25001, MAX_VAR_INT] {
            let mut buf = [0u8; 24];
            let mut w = QuicDataWriter::new(&mut buf);
            assert!(write_integer_tlv(&mut w, id, v), "{id}");
            add(w.data());
            add(&w.data().repeat(2));
        }
        for size in [0usize, 1, 2, 3, 4, 5, 8, 9, 12, 16, 20, 21, 42, 49, 58] {
            let mut value = vec![0u8; size];
            rng.0.borrow_mut().read(&mut value);
            if size >= 41 {
                value[24] = (size - 41) as u8;
            }
            let mut b = write_var_int(Vec::new(), id).unwrap();
            b = write_var_int(b, value.len() as u64).unwrap();
            b.extend_from_slice(&value);
            add(&b);
            add(&b.repeat(2));
        }
    }
    let q = new_quiche_random(&rng);
    for i in 0..40 {
        let mut p = TransportParameters::new(i % 2 == 0);
        let cid = ConnectionID::new(b"abcdefgh");
        p.initial_source_connection_id = Some(cid.clone());
        p.disable_active_migration = i % 3 == 0;
        p.reliable_stream_reset = i % 5 == 0;
        p.custom_parameters.insert(0x7fff, b"abc".to_vec());
        p.version_information = Some(VersionInformation { chosen_version: 1, other_versions: vec![1, 7, 9] });
        p.google_connection_options = Some(vec![112, 198]);
        p.initial_max_streams_bidi.value = 321;
        p.initial_max_stream_data_uni.value = 1234;
        p.discard_length = i;
        p.scone_supported = true;
        if p.server {
            p.original_destination_connection_id = Some(cid.clone());
            p.retry_source_connection_id = Some(cid.clone());
            p.stateless_reset_token = vec![0x56; 16];
            p.preferred_address =
                Some(PreferredAddress { connection_id: cid, ipv4_port: 443, ..Default::default() });
        } else {
            p.debugging_sni = Some(b"example.test".to_vec());
            p.google_handshake_message = Some(b"hello".to_vec());
        }
        let long = serialize_transport_parameters(&p, &q).unwrap();
        let mut back = parse_transport_parameters(&long, p.server).unwrap();
        degrease_transport_parameters(&mut back);
        assert!(
            back.custom_parameters.len() == 1
                && back.version_information.as_ref().unwrap().other_versions.len() == 3
                && back.debugging_sni == p.debugging_sni,
            "round trip failed {back:?}"
        );
        add(&long);
        for _ in 0..20 {
            let mut m = long.clone();
            let index = rng.intn(m.len());
            m[index] ^= 1 << rng.intn(8);
            add(&m);
        }
        for j in (0..long.len()).step_by(13) {
            add(&long[..j]);
        }
    }
    rc.run("e2bb9dba90751faf0ddca89552a8a3c1cf1795a35758bd7a07256873b32db2c0");
}


#[test]
fn test_transport_parameters_copy() {
    let mut p = TransportParameters::new(true);
    p.version_information = Some(VersionInformation { chosen_version: 1, other_versions: vec![1, 2] });
    p.original_destination_connection_id = Some(ConnectionID::new(b"dest"));
    p.initial_source_connection_id = Some(ConnectionID::new(b"src"));
    p.retry_source_connection_id = Some(ConnectionID::new(b"retry"));
    p.stateless_reset_token = b"0123456789abcdef".to_vec();
    p.min_ack_delay_us_draft10 = Some(1);
    p.preferred_address = Some(PreferredAddress { ipv4_port: 443, ..Default::default() });
    p.google_handshake_message = Some(Vec::new());
    p.debugging_sni = Some(vec![b'a']);
    p.google_connection_options = Some(vec![4]);
    p.custom_parameters.insert(88, vec![7]);
    let mut q = p.clone();
    assert!(p == q && q.google_handshake_message.is_some(), "copy changed transport parameters");
    q.version_information.as_mut().unwrap().other_versions[0] = 7;
    q.original_destination_connection_id = Some(ConnectionID::new(b"other"));
    q.initial_source_connection_id = Some(ConnectionID::new(b"other"));
    q.retry_source_connection_id = Some(ConnectionID::new(b"other"));
    q.stateless_reset_token[0] += 1;
    *q.min_ack_delay_us_draft10.as_mut().unwrap() += 1;
    q.preferred_address.as_mut().unwrap().ipv4_port += 1;
    q.debugging_sni.as_mut().unwrap()[0] += 1;
    q.google_connection_options.as_mut().unwrap()[0] += 1;
    q.custom_parameters.get_mut(&88).unwrap()[0] += 1;
    q.custom_parameters.insert(89, Vec::new());
    assert!(
        p.version_information.as_ref().unwrap().other_versions[0] == 1
            && p.original_destination_connection_id == Some(ConnectionID::new(b"dest"))
            && p.initial_source_connection_id == Some(ConnectionID::new(b"src"))
            && p.retry_source_connection_id == Some(ConnectionID::new(b"retry"))
            && p.stateless_reset_token[0] == b'0'
            && p.min_ack_delay_us_draft10 == Some(1)
            && p.preferred_address.as_ref().unwrap().ipv4_port == 443
            && p.debugging_sni.as_ref().unwrap()[0] == b'a'
            && p.google_connection_options.as_ref().unwrap()[0] == 4
            && p.custom_parameters[&88][0] == 7
            && p.custom_parameters.len() == 1
            && p != q,
        "shared mutable parameter storage"
    );
    p.google_connection_options = Some(Vec::new());
    let q = p.clone();
    assert!(q.google_connection_options.is_some() && p == q, "lost present empty options");
}

#[test]
fn test_transport_parameters_equal() {
    let mut rc = ReferenceCases::default();
    let mut test = |a: &[u8], b: &[u8]| {
        let equal = match (parse_transport_parameters(a, true), parse_transport_parameters(b, true)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        };
        rc.check(format!("E {} {}", hex_str(a), hex_str(b)), bit(equal).to_string());
    };
    let rng = SharedRand::new(125);
    let q = new_quiche_random(&rng);
    for id in KNOWN_PARAMETER_IDS {
        let mut defaults = TransportParameters::new(true);
        let Some(x) = defaults.integer(id) else {
            continue;
        };
        let mut buf = [0u8; 24];
        let mut w = QuicDataWriter::new(&mut buf);
        assert!(write_integer_tlv(&mut w, id, x.default_value), "{id}");
        test(w.data(), &[]);
    }
    for i in 0..240u16 {
        let mut a = TransportParameters::new(true);
        a.initial_max_streams_uni.value = 1 + i as u64;
        a.version_information = Some(VersionInformation { chosen_version: 1, other_versions: vec![1, 3, 7] });
        a.google_connection_options = Some(vec![42, 522]);
        a.initial_source_connection_id = Some(ConnectionID::new(b"a server"));
        a.preferred_address = Some(PreferredAddress {
            connection_id: ConnectionID::new(b"abcdefgh"),
            ipv4_port: i + 1,
            ..Default::default()
        });
        let wire = serialize_transport_parameters(&a, &q).unwrap();
        test(&wire, &wire);
        test(&wire, &[]);
        let mut permuted = Vec::new();
        let mut r = QuicDataReader::new(&wire);
        while !r.is_done_reading() {
            let start = r.pos();
            let (mut tag, mut size) = (0, 0);
            assert!(
                r.read_var_int62(&mut tag) && r.read_var_int62(&mut size) && r.seek(size as usize),
                "bad encoding"
            );
            permuted.push(&wire[start..r.pos()]);
        }
        rng.shuffle(&mut permuted);
        let mut b = permuted.concat();
        test(&wire, &b);
        let index = rng.intn(b.len());
        b[index] ^= 1 << rng.intn(8);
        test(&wire, &b);
        let end = rng.intn(b.len());
        test(&wire, &b[..end]);
    }
    rc.run("83722501a8ab4754dd82152c0914051d63c7fa44a1263bbe39e27fb5a3605a03");
}

#[test]
fn test_transport_parameter_diagnostics() {
    // ParseTransportParameters and TransportParameters::ToString from
    // the pinned QUICHE revision, with default values and invalid fields.
    for (server, wire, want) in [
        (true, "", "[Server]"),
        (false, "", "[Client]"),
        (true, "030101", "Invalid transport parameters [Server max_udp_payload_size 1 (Invalid)]"),
        (true, "0a0115", "Invalid transport parameters [Server ack_delay_exponent 21 (Invalid)]"),
        (true, "0b0480004000", "Invalid transport parameters [Server max_ack_delay 16384 (Invalid)]"),
        (true, "0e0101", "Invalid transport parameters [Server active_connection_id_limit 1 (Invalid)]"),
        (
            true,
            "01010a0002aabb0301010f000c00",
            "Invalid transport parameters [Server original_destination_connection_id aabb max_idle_timeout 10 max_udp_payload_size 1 (Invalid) disable_active_migration initial_source_connection_id 0]",
        ),
        (
            true,
            "0d29c000020101bb20010db800000000000000000000000101bb0011223344556677889900aabbccddeeff030101",
            "Invalid transport parameters [Server max_udp_payload_size 1 (Invalid) preferred_address [192.0.2.1:443 [2001:db8::1]:443 connection_id 0 stateless_reset_token 11223344556677889900aabbccddeeff]]",
        ),
        (
            true,
            "0d3e00000000000000000000000000000000000000000000000015aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "Received invalid preferred_address connection ID [0.0.0.0:0 [::]:0 connection_id aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa stateless_reset_token bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb]",
        ),
        (true, "c0000000ff04de1b0101c0000000ff04de1b0101", "Received a second min_ack_delay_us_draft10"),
        (
            true,
            "110c0000000100000001513034367128084f524947123456780a0115",
            "Invalid transport parameters [Server [chosen_version 00000001 other_versions 00000001,Q046] ack_delay_exponent 21 (Invalid) google_connection_options ORIG,12345678]",
        ),
        (true, "110c00000001414243004a4a4a4a", "[Server [chosen_version 00000001 other_versions ABC ,JJJJ]]"),
        (
            true,
            "3e21fefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefe030101",
            "Invalid transport parameters [Server max_udp_payload_size 1 (Invalid) 0x3e=fefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefe...(length 33)]",
        ),
        (true, "712800", "[Server google_connection_options ]"),
        (true, "0d00", "Failed to read preferred_address"),
        (false, "11080000000100000002", "Client chosen version not in other versions"),
        (
            true,
            "0e01010f001000",
            "Invalid transport parameters [Server active_connection_id_limit 1 (Invalid) initial_source_connection_id 0 retry_source_connection_id 0]",
        ),
    ] {
        let got = match parse_transport_parameters(&unhex(wire), server) {
            Err(err) => err.to_string(),
            Ok(p) => p.to_string(),
        };
        assert_eq!(got, want, "{wire:?}");
    }
}

impl TransportParameters {
    pub(super) fn integer(&mut self, id: u64) -> Option<&mut IntegerParameter> {
        Some(match id {
            TP_MAX_IDLE_TIMEOUT => &mut self.max_idle_timeout_ms,
            TP_MAX_PACKET_SIZE => &mut self.max_udp_payload_size,
            TP_INITIAL_MAX_DATA => &mut self.initial_max_data,
            TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => &mut self.initial_max_stream_data_bidi_local,
            TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => &mut self.initial_max_stream_data_bidi_remote,
            TP_INITIAL_MAX_STREAM_DATA_UNI => &mut self.initial_max_stream_data_uni,
            TP_INITIAL_MAX_STREAMS_BIDI => &mut self.initial_max_streams_bidi,
            TP_INITIAL_MAX_STREAMS_UNI => &mut self.initial_max_streams_uni,
            TP_ACK_DELAY_EXPONENT => &mut self.ack_delay_exponent,
            TP_MAX_ACK_DELAY => &mut self.max_ack_delay,
            TP_ACTIVE_CONNECTION_ID_LIMIT => &mut self.active_connection_id_limit,
            TP_MAX_DATAGRAM_FRAME_SIZE => &mut self.max_datagram_frame_size,
            TP_INITIAL_ROUND_TRIP_TIME => &mut self.initial_round_trip_time_us,
            _ => return None,
        })
    }
}

#[test]
fn test_transport_parameters_optional_values() {
    let mut base = TransportParameters::new(true);
    base.preferred_address =
        Some(PreferredAddress { connection_id: ConnectionID::new(b"alternate"), ..Default::default() });
    base.custom_parameters.insert(0xff01, vec![1]);
    base.custom_parameters.insert(0xff02, Vec::new());
    fn address(p: &mut TransportParameters) -> &mut PreferredAddress {
        p.preferred_address.as_mut().unwrap()
    }
    let changes: [fn(&mut TransportParameters); 13] = [
        |p| p.preferred_address = None,
        |p| address(p).ipv4_address[3] += 1,
        |p| address(p).ipv4_port += 1,
        |p| address(p).ipv6_address[15] += 1,
        |p| address(p).ipv6_port += 1,
        |p| address(p).connection_id = ConnectionID::new(b"different"),
        |p| address(p).stateless_reset_token[15] += 1,
        |p| p.google_handshake_message = Some(Vec::new()),
        |p| p.debugging_sni = Some(Vec::new()),
        |p| p.google_connection_options = Some(Vec::new()),
        |p| p.custom_parameters.get_mut(&0xff01).unwrap()[0] += 1,
        |p| {
            p.custom_parameters.remove(&0xff02);
        },
        |p| {
            p.custom_parameters.remove(&0xff02);
            p.custom_parameters.insert(0xff03, Vec::new());
        },
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut other = base.clone();
        assert!(base == other && other == base, "copy differs");
        change(&mut other);
        assert!(base != other && other != base, "changed parameters compare equal {i} {other}");
    }
    // A nil and an empty Go slice or map have one representation here.
}

#[test]
fn test_proxy_transport_parameters() {
    // ClientHello transport_parameters from the pinned AArch64 Naive binary
    // using "quic://" with a fresh cache. Ignore both GREASE placeholders.
    let captured = unhex("060480600000200480010000030245c00f000104800075300504806000007128044f524947070480600000040480f0000008024064d5169d8238ad9d8909cb48952b94eb09002f09024067110c000000017a4ada8a00000001");
    let mut want = parse_transport_parameters(&captured, false).unwrap();
    degrease_transport_parameters(&mut want);
    let q = new_quiche_random(&SharedRand::new(49));
    for _ in 0..200 {
        let conn = QuicConnection::new(q.clone(), ConnectionID::default(), TimeTicks::now()).unwrap();
        let mut config = initialize_quic_config();
        let key = empty_session_key();
        configure_session_attempt(None, &key, &conn, &mut config, false);
        let params = ClientSessionParams { pool: None, key, socket: None, require_confirmation: false };
        let s = Session::construct_session(conn, config, EXPECTED_UNIDIRECTIONAL_STATIC_STREAMS, params);
        let b = s.crypto_stream.set_transport_parameters().unwrap();
        let mut p = parse_transport_parameters(&b, false).unwrap();
        assert!(
            p.custom_parameters.len() == 1 && p.version_information.as_ref().unwrap().other_versions.len() == 2,
            "GREASE omitted"
        );
        degrease_transport_parameters(&mut p);
        for id in KNOWN_PARAMETER_IDS {
            assert_eq!(p.integer(id), want.integer(id), "{id:x}");
        }
        let version = p.version_information.as_ref().unwrap();
        assert!(
            p.custom_parameters.is_empty()
                && version.other_versions == [1]
                && version.chosen_version == 1
                && p.initial_source_connection_id == Some(ConnectionID::default())
                && p.google_connection_options.as_ref().is_some_and(|options| options.len() == 1)
                && p.google_connection_options == want.google_connection_options,
            "other values {p:?}"
        );
    }
}

#[test]
fn test_validate_connection_ids() {
    let mut c = initialize_quic_config();
    let [server, orig, retry] = [&b"server"[..], b"origin", b"retry"].map(ConnectionID::new);
    c.received_initial_source_connection_id = Some(server.clone());
    c.received_original_destination_connection_id = Some(orig.clone());
    let conn = QuicConnection::new(QuicheRandom::new(None).unwrap(), server, TimeTicks::now()).unwrap();
    let original = |id: &ConnectionID| *conn.original_destination_connection_id.borrow_mut() = Some(id.clone());
    let retried = |id: Option<&ConnectionID>| *conn.retry_source_connection_id.borrow_mut() = id.cloned();
    original(&orig);
    conn.validate_config_connection_ids(&c).unwrap();
    retried(Some(&retry));
    assert!(conn.validate_config_connection_ids(&c).is_err(), "missing retry not detected");
    c.received_retry_source_connection_id = Some(retry.clone());
    conn.validate_config_connection_ids(&c).unwrap();
    retried(None);
    assert!(conn.validate_config_connection_ids(&c).is_err(), "unexpected retry not detected");
    original(&retry);
    retried(Some(&retry));
    assert!(conn.validate_config_connection_ids(&c).is_err(), "wrong original destination not detected");
}
