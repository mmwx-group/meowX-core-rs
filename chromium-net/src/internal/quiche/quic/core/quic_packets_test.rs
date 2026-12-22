// Rust translation of internal/quiche/quic/core/quic_packets_test.go (naiveproxy-go e610e492).

use std::ops::Deref;
use std::rc::{Rc, Weak};

use super::quic_session_test::*;
use super::quiche_data_test::*;
use super::*;

/// The framer of a peer, together with the session that visits its frames.
pub(super) struct PeerFramer(pub(super) Rc<Session>);

impl Deref for PeerFramer {
    type Target = QuicFramer;
    fn deref(&self) -> &QuicFramer {
        &self.0.framer
    }
}

pub(super) fn test_peer_framer() -> PeerFramer {
    let s = bare_session(b"abcdefgh");
    s.support_key_update_for_connection.set(true);
    s.framer.set_key_update_support_for_connection(true);
    PeerFramer(s)
}

/// testPeerFramer(src). The peer starts from the state of `src`, including
/// the secrets for a key update.
pub(super) fn test_peer_framer_of(src: &Session) -> PeerFramer {
    let k = test_peer_framer();
    k.assign((*src.framer).clone());
    let connection: Weak<dyn QuicFramerConnection> = k.0.connection.weak_self.clone();
    *k.visitor.borrow_mut() = Some(connection);
    k.set_key_update_support_for_connection(true);
    let (from, to) = (&src.crypto_stream, &k.0.crypto_stream);
    for (from, to) in [
        (&from.latest_read_secret, &to.latest_read_secret),
        (&from.latest_write_secret, &to.latest_write_secret),
        (&from.one_rtt_read_header_protection_key, &to.one_rtt_read_header_protection_key),
        (&from.one_rtt_write_header_protection_key, &to.one_rtt_write_header_protection_key),
    ] {
        to.borrow_mut().clone_from(&from.borrow());
    }
    to.state.set(from.state.get());
    k
}

impl QuicFrame<'_> {
    /// The parsed frame borrows the packet.
    pub(super) fn owned(&self) -> QuicFrame<'static> {
        QuicFrame {
            data: std::borrow::Cow::Owned(self.data.to_vec()),
            ack: self.ack.clone(),
            close: self.close.clone(),
            new_id: self.new_id.clone(),
            frequency: self.frequency.clone(),
            ..QuicFrame {
                typ: self.typ,
                id: self.id,
                stream_count: self.stream_count,
                offset: self.offset,
                value: self.value,
                fin: self.fin,
                level: self.level,
                data_length: self.data_length,
                reset_code: self.reset_code,
                control_id: self.control_id,
                ..Default::default()
            }
        }
    }
}

impl QuicFramer {
    /// The frames of a plaintext payload.
    #[track_caller]
    pub(super) fn test_frames(&self, plain: &[u8], level: EncryptionLevel) -> Vec<QuicFrame<'static>> {
        let mut frames = Vec::new();
        self.collect_ietf_frame_data(&mut QuicDataReader::new(plain), level, |f| {
            frames.push(f.owned());
            Ok(())
        })
        .unwrap();
        frames
    }
}

pub(super) struct TestPacket {
    pub(super) h: PacketHeader,
    /// None when the payload did not authenticate.
    pub(super) plain: Option<Vec<u8>>,
    pub(super) remaining: Option<Vec<u8>>,
}

impl PeerFramer {
    pub(super) fn take_test_coalesced_packet(&self) -> Option<Vec<u8>> {
        let mut packets = self.0.received_coalesced_packets.borrow_mut();
        if packets.empty() {
            return None;
        }
        let packet = packets.front().clone();
        packets.pop_front();
        Some(packet)
    }

    #[track_caller]
    pub(super) fn read_packet(&self, data: &[u8]) -> TestPacket {
        let mut r = QuicDataReader::new(data);
        let mut h = PacketHeader::default();
        assert!(self.process_ietf_packet_header(&mut r, &mut h), "{}", self.detailed_error());
        assert!(self.maybe_process_ietf_length(&mut r, &mut h, &*self.0.connection), "{}", self.detailed_error());
        let remaining = self.take_test_coalesced_packet();
        let l = h.get_encryption_level();
        let largest = &self.largest_decrypted_packet_numbers[get_packet_number_space(l).idx()];
        let mut ad = vec![0; MAX_INCOMING_PACKET_SIZE];
        let mut packet_number = 0;
        let decrypter = self.decrypter(l).expect("decrypter");
        let n = remove_header_protection(&mut r, &mut h, largest.get(), &decrypter, &mut packet_number, &mut ad)
            .expect("HP");
        h.packet_number = packet_number;
        let mut plain = vec![0; data.len()];
        let length = self
            .decrypt_payload(r.read_remaining_payload(), &ad[..n], &h, &mut plain, &*self.0.connection)
            .expect("decrypt");
        let plain = length.map(|length| plain[..length].to_vec());
        if plain.is_some() {
            let mut number = largest.get();
            update_max_packet_number(&mut number, h.packet_number);
            largest.set(number);
        }
        TestPacket { h, plain, remaining }
    }
}

impl QuicFramer {
    pub(super) fn build_test_packet(
        &self,
        size: usize,
        h: &PacketHeader,
        frames: &[QuicFrame],
        c: Option<Rc<PacketCrypter>>,
        phase: bool,
    ) -> Option<Vec<u8>> {
        let c = c?;
        if size < AUTH_TAG_SIZE {
            return None;
        }
        let peer = self.clone();
        *peer.data_producer.borrow_mut() = None;
        peer.current_key_phase_bit.set(phase);
        let level = h.get_encryption_level();
        let mut dst = vec![0; size];
        let plaintext_size = c.max_plaintext_size(size);
        peer.set_encrypter(level, c);
        let n = peer.build_data_packet(h, frames, &mut dst[..plaintext_size], level);
        if n == 0 {
            return None;
        }
        let n = peer.encrypt_in_place(level, h.packet_number, h.get_packet_header_size(), n, &mut dst)?;
        dst.truncate(n);
        Some(dst)
    }
}

fn application() -> EncryptionLevel {
    EncryptionLevel::Application
}

/// A short header with a two-byte packet number.
fn short_header(packet_number: u64) -> PacketHeader {
    PacketHeader {
        form: PacketHeaderFormat::IetfShortHeaderPacket,
        destination_connection_id_included: ConnectionIDIncluded::ConnectionIDPresent,
        source_connection_id_included: ConnectionIDIncluded::ConnectionIDAbsent,
        packet_number,
        packet_number_length: 2,
        ..Default::default()
    }
}

fn padding(value: u64) -> QuicFrame<'static> {
    QuicFrame { typ: F_PADDING, value, ..Default::default() }
}

#[track_caller]
fn assert_connection_error<T: std::fmt::Debug>(result: Result<T, QuicError>, code: QuicErrorCode) -> ConnectionError {
    let err = result.unwrap_err();
    let err = err.connection().expect("not a connection error").clone();
    assert_eq!(err.internal, code, "{err:?}");
    err
}

#[test]
fn test_packet_numbers() {
    let mut rc = ReferenceCases::default();
    let rnd = SharedRand::new(58);
    let mut check = |n: usize, base: u64, v: u64| {
        rc.check(
            format!("N {n} {base} {v}"),
            format!("{} {}", calculate_packet_number_from_wire(n, base, v), get_min_packet_number_length(v)),
        );
    };
    for n in [1usize, 2, 3, 4, 6] {
        let epoch = 1u64 << (8 * n);
        for base in [
            NO_PACKET_NUMBER,
            0,
            1,
            epoch / 2 - 1,
            epoch / 2,
            epoch - 1,
            epoch,
            epoch + 1,
            2 * epoch - 3,
            MAX_VAR_INT - 100,
        ] {
            for v in [0, 1, epoch / 2 - 1, epoch / 2, epoch / 2 + 1, epoch - 2, epoch - 1] {
                check(n, base, v);
            }
        }
        for _ in 0..512 {
            let base = rnd.0.borrow_mut().uint64() & MAX_VAR_INT;
            let v = rnd.0.borrow_mut().uint64() & (epoch - 1);
            check(n, base, v);
        }
    }
    rc.run("a8bca9c044e2476fc7a11c6b6a0bdfd348535542173355058f0bb43150d7f2a3");
}

impl ReferenceCases {
    fn packet_header(&mut self, q: &QuicFramer, input: String, packet: &[u8]) {
        let mut r = QuicDataReader::new(packet);
        let mut h = PacketHeader::default();
        let out = if !q.process_ietf_packet_header(&mut r, &mut h) {
            format!("0 {}", q.detailed_error())
        } else {
            format!(
                "1 {} {} {} {} {} {}",
                h.long_packet_type as i32,
                r.bytes_remaining(),
                h.destination_connection_id.len(),
                h.source_connection_id.len(),
                h.retry_token.len(),
                bit(h.spin_bit)
            )
        };
        self.check(input, out);
    }
}

#[test]
fn test_packet_header() {
    let mut rc = ReferenceCases::default();
    let q = QuicFramer::new();
    let mut check = |packet: &[u8], expected: usize| {
        q.expected_client_connection_id_length.set(expected as u8);
        rc.packet_header(&q, format!("H {expected} {}", hex_str(packet)), packet);
    };
    let rnd = SharedRand::new(53);
    for s in [
        "",
        "41030405",
        "60010203040506070809",
        "c000000001088394c8f03e5157080000449e00000002",
        "d000000001000101",
        "e0000000010201020000",
        "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba",
        "8200000000000000000001",
    ] {
        let b = unhex(s);
        for i in 0..=b.len() {
            check(&b[..i], 0);
            check(&b[..i], 8);
        }
    }
    for _ in 0..4096 {
        let mut b = vec![0; rnd.intn(90) + 7];
        rnd.0.borrow_mut().read(&mut b);
        if b[0] & FLAG_LONG_HEADER != 0 {
            b[1..4].fill(0);
            b[4] = rnd.intn(2) as u8;
            b[5] = rnd.intn(24) as u8;
            let pos = 6 + b[5] as usize;
            if pos < b.len() {
                b[pos] = rnd.intn(24) as u8;
            }
        }
        check(&b, rnd.intn(21));
    }
    rc.run("1d0b16033bbf9b50b93b6ec3f79777ff238cd2d8af65960345f2c348d3d66fc2");
}

/// RFC 9001 A.2-A.5. Check whole protected packets as well as their fields.
#[test]
fn test_packet_vectors() {
    let cid = ConnectionID::new(&unhex("8394c8f03e515708"));
    let k = test_peer_framer();
    k.0.install_initial_crypters(&cid).unwrap();
    let frame = unhex(
        "060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868 \
         04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578 \
         616d706c652e636f6dff01000100000a 00080006001d00170018001000070005 \
         04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba \
         baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400 \
         0d0010000e0403050306030203080408 050806002d00020101001c0002400100 \
         3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000 \
         75300901100f088394c8f03e51570806 048000ffff",
    );
    let mut h = PacketHeader {
        form: PacketHeaderFormat::IetfLongHeaderPacket,
        version_flag: true,
        destination_connection_id_included: ConnectionIDIncluded::ConnectionIDPresent,
        source_connection_id_included: ConnectionIDIncluded::ConnectionIDPresent,
        destination_connection_id: cid.clone(),
        long_packet_type: QuicLongHeaderType::InitialPacket,
        type_byte: FLAG_LONG_HEADER,
        packet_number_length: 4,
        packet_number: 2,
        length_length: 2,
        retry_token_length_length: 1,
        ..Default::default()
    };
    let q = QuicFramer::new();
    let crypto = QuicFrame {
        typ: F_CRYPTO,
        data_length: frame.len() as u16 - 4,
        data: frame[4..].to_vec().into(),
        ..Default::default()
    };
    let dst = q
        .build_test_packet(1200, &h, &[crypto, padding(u64::MAX)], k.encrypter(EncryptionLevel::Initial), false)
        .unwrap();
    let want = unhex(
        "c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11 \
         d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399 \
         1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c \
         8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212 \
         30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5 \
         457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208 \
         4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec \
         4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3 \
         485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db \
         059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c \
         7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8 \
         9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556 \
         be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74 \
         68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a \
         c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00 \
         f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632 \
         291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964 \
         25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd \
         14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff \
         ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198 \
         e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd \
         c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73 \
         203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f \
         cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e \
         fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade \
         a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047 \
         90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2 \
         162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4 \
         40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0 \
         6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e \
         8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0 \
         be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400 \
         54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab \
         760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9 \
         f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4 \
         056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064 \
         7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241 \
         e221af44860018ab0856972e194cd934",
    );
    assert_eq!(hex_encode(&dst), hex_encode(&want), "client packet");
    let server = unhex(
        "cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a \
         5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3 \
         dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84 \
         022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4 \
         2158407dd074ee",
    );
    let first = k.read_packet(&[&server[..], &server].concat());
    let plain = unhex(
        "02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739 \
         88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94 \
         0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00 \
         020304",
    );
    assert_eq!((first.h.packet_number, first.h.packet_number_length), (1, 2), "server packet");
    assert_eq!(first.plain, Some(plain), "server packet");
    assert_eq!(first.remaining.as_ref(), Some(&server), "server packet");
    let rest = k.read_packet(&[&server[..], &unhex("e000000001010100")].concat()).remaining;
    assert!(rest.is_none(), "wrong destination ID");
    let retry = unhex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
    let mut r = QuicDataReader::new(&retry);
    assert!(
        q.process_ietf_packet_header(&mut r, &mut h) && h.long_packet_type == QuicLongHeaderType::RetryPacket,
        "{}",
        q.detailed_error()
    );
    let s = active_test_session();
    s.replace_initial_server_connection_id(cid.clone());
    assert_eq!(s.framer.process_retry_packet(&mut r, &h, &*s.connection), Ok(true));
    assert!(s.framer.drop_incoming_retry_packets.get() && *s.creator.token.borrow() == b"token");
    assert_eq!(*s.creator.server_id.borrow(), h.source_connection_id);
    assert_eq!(s.get_original_destination_connection_id(), cid);
    assert_eq!(*s.retry_source_connection_id.borrow(), Some(h.source_connection_id.clone()));
    assert_eq!(s.framer.process_retry_packet(&mut r, &h, &*s.connection), Ok(true), "second retry not ignored");
    let secret = unhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    k.0.crypto_stream.set_write_secret_at_level(application(), TLS_CHACHA20_POLY1305_SHA256, &secret).unwrap();
    // RFC 9001 A.5 supplies a three-byte packet number. QUICHE accepts that
    // width from a peer but never chooses it for its own packet creator.
    let mut dst = vec![0; 21];
    dst[..5].copy_from_slice(&unhex("4200bff401"));
    q.last_written_packet_number_length.set(3);
    q.set_encrypter(application(), k.encrypter(application()).unwrap());
    let n = q.encrypt_in_place(application(), 654360564, 4, 5, &mut dst).unwrap();
    assert_eq!(hex_encode(&dst[..n]), "4cfe4189655e5cd55c41f69080575d7999c25a5bfb", "short packet");
}

#[test]
fn test_packet_header_state() {
    let q = Rc::new(QuicFramer::new());
    let creator = PacketCreator::new(seeded_random([1, 2, 3, 4]), q.clone(), ConnectionID::new(b"dest"));
    *creator.client_id.borrow_mut() = ConnectionID::new(b"src");
    for level in
        [EncryptionLevel::Initial, EncryptionLevel::Handshake, EncryptionLevel::EarlyData, EncryptionLevel::Application]
    {
        let long = level != application();
        let mut h = creator.fill_packet_header(level, 2);
        assert!(
            h.get_encryption_level() == level
                && h.source_connection_id == ConnectionID::new(b"src")
                && h.destination_connection_id == ConnectionID::new(b"dest")
                && h.version_flag == long
                && (h.source_connection_id_included == ConnectionIDIncluded::ConnectionIDPresent) == long,
            "{level}: {h:?}"
        );
        let size = h.get_packet_header_size();
        let mut buffer = vec![0; size];
        let mut w = QuicDataWriter::new(&mut buffer);
        creator.assign_packet_number(&mut h);
        assert!(
            q.append_ietf_packet_header(&h, &mut w).is_some()
                && w.length() == size
                && q.last_written_packet_number_length.get() == h.packet_number_length as usize,
            "header size {size}, wrote {}",
            w.length()
        );
        assert!(long || !w.data().windows(3).any(|v| v == b"src"), "short header leaked source connection ID");
    }
    for version in [VERSION_RFC_V1, VERSION_RFC_V2] {
        for typ in [
            QuicLongHeaderType::InitialPacket,
            QuicLongHeaderType::ZeroRTTProtected,
            QuicLongHeaderType::HandshakePacket,
            QuicLongHeaderType::RetryPacket,
        ] {
            let first = FLAG_LONG_HEADER | long_header_type_to_on_wire_value(typ, version);
            assert_eq!(get_long_header_type(first, version), typ, "long header on {version:?}");
        }
    }
    for length in 0..=9 {
        let mut buffer = [0; 8];
        let mut w = QuicDataWriter::new(&mut buffer);
        let want = matches!(length, 1 | 2 | 4 | 6 | 8);
        assert_eq!(append_packet_number(length, 1, &mut w), want, "packet number width {length}");
    }
    let mut n = NO_PACKET_NUMBER;
    for v in [NO_PACKET_NUMBER, 0, 7, NO_PACKET_NUMBER, 2, 3] {
        update_max_packet_number(&mut n, v);
    }
    assert_eq!(n, 7);
}

#[test]
fn test_packet_header_failures() {
    let s = active_test_session();
    assert_eq!(s.framer.process_packet(&unhex("e00000000100004010")), Ok(false));
    assert_eq!(s.framer.error_code.get(), Q_INVALID_PACKET_HEADER);
    assert_eq!(s.framer.detailed_error(), "Long header payload length longer than packet.");
    assert!(!s.framer.is_processing_packet.get());
    *s.peer_reset_token.borrow_mut() = vec![0xae; STATELESS_RESET_TOKEN_LENGTH];
    let mut h = PacketHeader {
        form: PacketHeaderFormat::IetfLongHeaderPacket,
        has_possible_stateless_reset_token: true,
        possible_stateless_reset_token: [0xae; STATELESS_RESET_TOKEN_LENGTH],
        ..Default::default()
    };
    let is_reset = |h: &PacketHeader| s.framer.is_ietf_stateless_reset_packet(h, &*s.connection);
    assert!(!is_reset(&h), "long header carried a stateless reset");
    h.form = PacketHeaderFormat::IetfShortHeaderPacket;
    assert!(is_reset(&h), "missed the stateless reset token");
    h.possible_stateless_reset_token[0] ^= 1;
    assert!(!is_reset(&h), "accepted a different stateless reset token");
    let ping = QuicFrame { typ: F_PING, ..Default::default() };
    let wire = s.peer_packet(0, &[ping.clone(), padding(8)]);
    s.creator.packet.borrow_mut().frames = vec![ping];
    assert_connection_error(s.framer.process_packet(&wire), Q_INTERNAL_ERROR);
    assert!(
        !s.last_received_packet_info.get().decrypted && !s.framer.is_processing_packet.get(),
        "pending packet was not rejected before decryption"
    );
    s.creator.packet.borrow_mut().frames.clear();
    assert_eq!(s.framer.process_packet(&wire), Ok(true), "packet 0 was not accepted");
    let space = PacketNumberSpace::ApplicationData.idx();
    assert_eq!(s.framer.largest_decrypted_packet_numbers[space].get(), 0);
}

#[test]
fn test_key_update() {
    let k = test_peer_framer();
    k.0.last_received_packet_info.set(ReceivedPacketInfo { now: unix(0), ..Default::default() });
    k.0.crypto_stream.set_write_secret_at_level(application(), TLS_AES_128_GCM_SHA256, &[0; 32]).unwrap();
    k.0.crypto_stream.set_read_secret(boring_level(application()), TLS_AES_128_GCM_SHA256, &[0; 32]).unwrap();
    let q = QuicFramer::new();
    let send = |k: &PeerFramer, number: u64| -> Vec<u8> {
        let frames = [QuicFrame { typ: F_PING, ..Default::default() }, padding(11)];
        q.build_test_packet(
            150,
            &short_header(number),
            &frames,
            k.encrypter(application()),
            k.current_key_phase_bit.get(),
        )
        .expect("serialize")
    };
    let reads = |k: &PeerFramer, packet: &[u8]| k.read_packet(packet).plain.is_some();
    let peer = test_peer_framer_of(&k.0);
    peer.0.last_received_packet_info.set(ReceivedPacketInfo { now: unix(0), ..Default::default() });
    assert!(reads(&k, &send(&peer, 10)), "phase 0");
    let previous = send(&peer, 11);
    assert!(peer.do_key_update(), "update");
    let next = send(&peer, 12);
    let mut bad = next.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(!reads(&k, &bad) && !k.current_key_phase_bit.get(), "invalid update");
    let candidate = k.next_decrypter.borrow().clone().expect("missing candidate");
    assert_eq!(k.potential_peer_key_update_attempt_count.get(), 1, "missing candidate");
    assert_eq!(
        *k.0.crypto_stream.latest_write_secret.borrow(),
        *peer.0.crypto_stream.latest_write_secret.borrow(),
        "missing candidate"
    );
    assert!(!reads(&k, &bad));
    assert!(
        same_object(k.next_decrypter.borrow().as_ref(), Some(&candidate))
            && k.potential_peer_key_update_attempt_count.get() == 2,
        "rotated twice on invalid packet"
    );
    let first_received = || k.current_key_phase_first_received_packet_number.get();
    assert!(reads(&k, &next) && k.current_key_phase_bit.get() && first_received() == 12, "phase 1");
    assert_eq!(k.potential_peer_key_update_attempt_count.get(), 0, "phase transition");
    assert!(same_object(k.decrypter(application()).as_ref(), Some(&candidate)), "phase transition");
    assert_eq!(k.0.discard_previous_one_rtt_keys_alarm.get(), unix(0) + k.0.sent.pto_delay() * 3);
    assert!(reads(&k, &previous) && k.current_key_phase_bit.get() && first_received() == 12, "late packet");
    *k.previous_decrypter.borrow_mut() = None;
    assert!(!reads(&k, &previous), "expired key");
    assert!(reads(&peer, &send(&k, 13)) && peer.current_key_phase_bit.get(), "phase 1 reply");
    assert!(k.do_key_update(), "update");
    assert!(reads(&peer, &send(&k, 14)) && !peer.current_key_phase_bit.get(), "phase 2");
}

#[test]
fn test_public_header_version_labels() {
    let q = QuicFramer::new();
    let mut rc = ReferenceCases::default();
    for label in [
        "6b3343cf", "ff00001d", "51303436", "51303433", "51303438", "54303438", "ff00000b", "ff000015", "ff000016",
        "cabadaba", "50524f58", "1200ef45",
    ] {
        for first in ["c0", "d2", "e1", "f3"] {
            for tail in [
                "",
                "00",
                "0000",
                "000000",
                "00004000",
                "000080000001aa",
                "0000c000000000000000",
                "500102030405060708",
                "110102030405060708",
            ] {
                let header = format!("{first}{label}{tail}");
                rc.packet_header(&q, format!("H 0 {header}"), &unhex(&header));
            }
        }
    }
    rc.run("4d68ddadfdda0a9886cdbb606620e216e99c4d3fa0424ac0647e58582197e6b4");
}

#[test]
fn test_header_protection_with_non_minimal_lengths() {
    let k = test_peer_framer();
    k.0.install_initial_crypters(&ConnectionID::new(b"abcdefgh")).unwrap();
    for token_len in [1usize, 2, 4, 8] {
        for length_len in [1usize, 2, 4, 8] {
            // Build the peer packet independently of the client's default
            // two-byte long-header length and minimal token length.
            let mut buf = vec![0; 100];
            let mut w = QuicDataWriter::new(&mut buf);
            assert!(
                w.write_bytes(&unhex("c1000000010000"))
                    && w.write_var_int62_with_forced_length(1, token_len)
                    && w.write_uint8(0xaa)
                    && w.write_var_int62_with_forced_length((2 + 2 + AUTH_TAG_SIZE) as u64, length_len)
                    && w.write_uint16(9)
            );
            let ad_len = w.length();
            assert!(w.write_bytes(&[1, 0]));
            let c = k.decrypter(EncryptionLevel::Initial).unwrap();
            let (ad, payload) = buf.split_at_mut(ad_len);
            let n = c.encrypt_packet(9, ad, payload, 2).expect("encryption");
            buf.truncate(ad_len + n);
            let mut wire = buf;
            let peer = (*k.0.framer).clone();
            peer.set_encrypter(EncryptionLevel::Initial, c);
            peer.last_written_packet_number_length.set(2);
            assert!(peer.apply_header_protection(EncryptionLevel::Initial, &mut wire, ad_len), "header protection");
            let packet = k.read_packet(&wire);
            let h = &packet.h;
            assert!(
                h.packet_number == 9
                    && h.retry_token_length_length as usize == token_len
                    && h.length_length as usize == length_len
                    && h.get_packet_header_size() == ad_len
                    && h.remaining_packet_length == 20
                    && packet.plain.as_deref() == Some(&[1, 0][..])
                    && packet.remaining.is_none(),
                "lengths {token_len},{length_len}: header {h:?} payload {:x?}",
                packet.plain
            );
        }
    }
}

#[test]
fn test_packet_size_before_largest_decrypted() {
    let s = active_test_session();
    let keys = s.framer.decrypter(application());
    let p = s
        .framer
        .build_test_packet(MAX_INCOMING_PACKET_SIZE + 40, &short_header(90), &[padding(u64::MAX)], keys, false)
        .expect("serialize");
    assert_connection_error(s.process_udp_packet(&p, s.start(), s.start()), Q_PACKET_TOO_LARGE);
    assert_eq!(
        s.framer.largest_decrypted_packet_numbers[PacketNumberSpace::ApplicationData.idx()].get(),
        NO_PACKET_NUMBER,
        "oversized packet advanced the number space"
    );
}

#[test]
fn test_stateless_reset_checks_payload_only() {
    let s = active_test_session();
    *s.creator.client_id.borrow_mut() = ConnectionID::new(b"id");
    s.framer.expected_client_connection_id_length.set(2);
    let token = [&b"d"[..], &[0; 15]].concat();
    *s.peer_reset_token.borrow_mut() = token.clone();
    let packet = [&[0x40, b'i'][..], &token].concat();
    s.process_udp_packet(&packet, s.start(), s.start()).expect("counted part of the connection ID in the token");
    let packet = [&[0x40, b'i', b'd'][..], &token].concat();
    let err = assert_connection_error(s.process_udp_packet(&packet, s.start(), s.start()), Q_PUBLIC_RESET);
    assert!(err.remote, "missed stateless reset");
}

#[test]
fn test_aead_limit_checks() {
    let s = active_test_session();
    let k = &s.framer;
    let limit = k.get_one_rtt_encrypter_confidentiality_limit();
    assert_eq!(QuicFramer::new().get_one_rtt_encrypter_confidentiality_limit(), 0, "missing encrypter");
    s.lowest_packet_sent_in_current_key_phase.set(1);
    let mut packet =
        SerializedPacket { encryption_level: application(), packet_number: limit - 1000, ..Default::default() };
    let set_acked = |space: PacketNumberSpace, number| {
        let mut acked = s.sent.unacked.acked_per_space.get();
        acked[space.idx()] = number;
        s.sent.unacked.acked_per_space.set(acked);
    };
    s.sent.unacked.largest_acked.set(7);
    set_acked(PacketNumberSpace::HandshakeData, 7);
    s.last_received_packet_info.set(ReceivedPacketInfo {
        decrypted_level: application(),
        ..s.last_received_packet_info.get()
    });
    s.maybe_handle_aead_confidentiality_limits(&packet).unwrap();
    assert!(!k.current_key_phase_bit.get(), "updated with acknowledgement in a different packet number space");
    set_acked(PacketNumberSpace::ApplicationData, 1);
    packet.encryption_level = EncryptionLevel::Handshake;
    s.maybe_handle_aead_confidentiality_limits(&packet).unwrap();
    assert!(!k.current_key_phase_bit.get(), "updated on handshake packet");
    packet.encryption_level = application();
    s.maybe_handle_aead_confidentiality_limits(&packet).unwrap();
    assert!(k.current_key_phase_bit.get(), "failed to rotate");
    assert_eq!(s.lowest_packet_sent_in_current_key_phase.get(), NO_PACKET_NUMBER, "failed to rotate");
    assert_eq!(s.stats.key_update_count.get(), 1, "failed to rotate");
    s.lowest_packet_sent_in_current_key_phase.set(limit);
    packet.packet_number = limit - 1;
    assert_connection_error(s.maybe_handle_aead_confidentiality_limits(&packet), Q_INTERNAL_ERROR);
    packet.packet_number = 2 * limit - 1;
    assert_connection_error(s.maybe_handle_aead_confidentiality_limits(&packet), Q_AEAD_LIMIT_REACHED);
    let integrity_limit = k.decrypter(application()).unwrap().integrity_limit();
    s.stats.num_failed_authentication_packets_received.set(integrity_limit - 1);
    assert_connection_error(s.connection.on_undecryptable_packet(&[], application(), true), Q_AEAD_LIMIT_REACHED);
}
