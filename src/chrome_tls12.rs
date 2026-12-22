//! 服务端只肯 TLS 1.2 时（ServerHello 没有 supported_versions）接着握 1.2：ECDHE（X25519 / P-256 / P-384）+ AEAD
//! （AES-128/256-GCM、ChaCha20-Poly1305）。检查照 MeowX iOS 客户端的 TLS12ClientHandshake.swift：降级标记、只认声明过的
//! 套件 / 组 / ALPN、证书链 + ServerKeyExchange 签名、扩展主密钥（RFC 7627，Chrome 声明了，服务端回了就用）、
//! 可选的 OCSP 装订与会话票据。CBC 与 RSA 密钥交换的套件 Chrome 也声明，但代理服务端不会只支持它们，选到就报错。
//! 只给标准证书校验的节点用：REALITY 只有 1.3，ECH 要求 1.3。
use super::*;

/// 支持的套件：(套件号, AEAD, PRF 的哈希)
fn suite(id: u16) -> Option<(&'static aead::Algorithm, hmac::Algorithm, &'static digest::Algorithm)> {
    use ring::{aead::*, digest::*};
    Some(match id {
        0xC02B | 0xC02F => (&AES_128_GCM, hmac::HMAC_SHA256, &SHA256),
        0xC02C | 0xC030 => (&AES_256_GCM, hmac::HMAC_SHA384, &SHA384),
        0xCCA9 | 0xCCA8 => (&CHACHA20_POLY1305, hmac::HMAC_SHA256, &SHA256),
        _ => return None,
    })
}

/// TLS 1.2 的 PRF（RFC 5246 §5）：P_hash(secret, label ‖ seed)
fn prf(alg: hmac::Algorithm, secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let key = hmac::Key::new(alg, secret);
    let seed = [label, seed].concat();
    let mut a = hmac::sign(&key, &seed).as_ref().to_vec();
    let mut out = Vec::with_capacity(len + 64);
    while out.len() < len {
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(&a);
        ctx.update(&seed);
        out.extend_from_slice(ctx.sign().as_ref());
        a = hmac::sign(&key, &a).as_ref().to_vec();
    }
    out.truncate(len);
    out
}

/// 支持 TLS 1.3 的服务端协商到 1.2 / 更老时放在 ServerHello.random 末 8 字节的降级标记（RFC 8446 §4.1.3）
const DOWNGRADE: [&[u8]; 2] = [b"DOWNGRD\x01", b"DOWNGRD\x00"];

/// `client_hello` / `server_hello`：已收发的消息（含 4B 头）；`plain`：同一条记录里跟在 ServerHello 后面的握手字节
pub(super) async fn handshake(
    config: &Config,
    verifier: &Arc<dyn ServerCertVerifier>,
    mut io: BoxStream,
    switch: Option<Arc<Switch>>,
    client_hello: &[u8],
    server_hello: &[u8],
    mut plain: Vec<u8>,
    client_random: &[u8; 32],
    offered_alpn: &[Vec<u8>],
) -> io::Result<Stream> {
    let mut r = Reader(&server_hello[4..]);
    if r.u16()? != 0x0303 {
        return Err(bad("server chose TLS 1.1 or older"));
    }
    let server_random: [u8; 32] = r.take(32)?.try_into().unwrap();
    if DOWNGRADE.contains(&&server_random[24..]) {
        return Err(bad("downgrade to TLS 1.2 detected"));
    }
    r.u8_prefixed()?; // session_id（我们不做会话恢复）
    let suite_id = r.u16()?;
    let (algorithm, hmac_alg, hash) = suite(suite_id).ok_or_else(|| bad("unsupported TLS 1.2 cipher suite"))?;
    if r.u8()? != 0 {
        return Err(bad("TLS compression"));
    }
    let extensions = if r.0.is_empty() { vec![] } else { r.extensions()? };
    let ems = find(&extensions, 0x0017).is_some();
    if let Some(info) = find(&extensions, 0xFF01) {
        if info != [0] {
            return Err(bad("bad renegotiation_info"));
        }
    }
    let mut negotiated = Negotiated { version: 0x0303, cipher_suite: suite_id, ..Default::default() };
    if let Some(body) = find(&extensions, hello::ALPN) {
        let selected = Reader(Reader(body).u16_prefixed()?).u8_prefixed()?.to_vec();
        if !offered_alpn.contains(&selected) {
            return Err(bad("server selected an ALPN protocol we did not offer"));
        }
        negotiated.alpn = selected;
    }
    let ticket = find(&extensions, 0x0023).is_some();

    let mut transcript = digest::Context::new(hash);
    transcript.update(client_hello);
    transcript.update(server_hello);

    // Certificate、[CertificateStatus]、ServerKeyExchange、[CertificateRequest]、ServerHelloDone（明文）
    let mut certificates: Option<Vec<Vec<u8>>> = None;
    let mut key_exchange: Option<(u16, Vec<u8>)> = None;
    let mut certificate_requested = false;
    loop {
        let message = match next_message(&mut plain) {
            Some(m) => m,
            None => {
                let (header, body) = read_record(&mut io).await?;
                match header[0] {
                    HANDSHAKE => plain.extend_from_slice(&body),
                    ALERT => return Err(alert_error(body.get(1).copied().unwrap_or(0))),
                    _ => return Err(bad("unexpected record during TLS 1.2 handshake")),
                }
                continue;
            }
        };
        transcript.update(&message);
        let mut m = Reader(&message[4..]);
        match message[0] {
            11 => {
                let mut list = Reader(m.u24_prefixed()?);
                let mut out = vec![];
                while !list.0.is_empty() {
                    out.push(list.u24_prefixed()?.to_vec());
                }
                certificates = Some(out);
            }
            22 => {} // CertificateStatus（OCSP 装订，不看）
            12 => {
                let params_start = m.0;
                if m.u8()? != 3 {
                    return Err(bad("ServerKeyExchange is not a named curve"));
                }
                let group = m.u16()?;
                let point = m.u8_prefixed()?.to_vec();
                let params = &params_start[..params_start.len() - m.0.len()];
                let leaf = CertificateDer::from(
                    certificates.as_ref().and_then(|c| c.first()).ok_or_else(|| bad("missing certificate"))?.clone(),
                );
                let signature =
                    DigitallySignedStruct::read_bytes(m.0).map_err(|_| bad("bad ServerKeyExchange signature"))?;
                let signed = [&client_random[..], &server_random, params].concat();
                verifier.verify_tls12_signature(&signed, &leaf, &signature).map_err(io::Error::other)?;
                key_exchange = Some((group, point));
            }
            13 => certificate_requested = true,
            14 => break,
            _ => return Err(bad("unexpected TLS 1.2 handshake message")),
        }
    }
    if !plain.is_empty() {
        return Err(bad("unexpected data after ServerHelloDone"));
    }
    let certificates = certificates.ok_or_else(|| bad("missing certificate"))?;
    let leaf = CertificateDer::from(certificates.first().ok_or_else(|| bad("empty certificate"))?.clone());
    let intermediates: Vec<_> = certificates[1..].iter().map(|c| CertificateDer::from(c.clone())).collect();
    let name = ServerName::try_from(config.server_name.clone()).map_err(io::Error::other)?;
    verifier
        .verify_server_cert(&leaf, &intermediates, &name, &[], UnixTime::now())
        .map_err(io::Error::other)?;

    // ECDHE：组必须是我们在 supported_groups 里声明、TLS 1.2 能用的
    let (group, server_point) = key_exchange.ok_or_else(|| bad("missing ServerKeyExchange"))?;
    let (public, premaster) = match group {
        hello::X25519 => {
            let key: [u8; 32] = server_point.as_slice().try_into().map_err(|_| bad("bad X25519 key share"))?;
            let secret = StaticSecret::from(hello::random_bytes::<32>());
            let shared = secret.diffie_hellman(&PublicKey::from(key));
            if !shared.was_contributory() {
                return Err(bad("degenerate X25519 key share"));
            }
            (PublicKey::from(&secret).as_bytes().to_vec(), shared.as_bytes().to_vec())
        }
        hello::SECP256R1 | hello::SECP384R1 => {
            let curve = if group == hello::SECP256R1 { &agreement::ECDH_P256 } else { &agreement::ECDH_P384 };
            let rng = ring::rand::SystemRandom::new();
            let key = agreement::EphemeralPrivateKey::generate(curve, &rng).map_err(|_| bad("ECDHE keygen"))?;
            let public = key.compute_public_key().map_err(|_| bad("ECDHE keygen"))?.as_ref().to_vec();
            let shared = agreement::agree_ephemeral(key, &agreement::UnparsedPublicKey::new(curve, &server_point), |s| {
                s.to_vec()
            })
            .map_err(|_| bad("bad ECDHE key share"))?;
            (public, shared)
        }
        _ => return Err(bad("unsupported TLS 1.2 key exchange group")),
    };

    // 客户端这一轮：[空 Certificate] → ClientKeyExchange → CCS → Finished
    let mut flight = vec![];
    if certificate_requested {
        let certificate = [11, 0, 0, 3, 0, 0, 0];
        transcript.update(&certificate);
        flight.extend_from_slice(&certificate);
    }
    let mut client_key_exchange = vec![16, 0, 0, (public.len() + 1) as u8, public.len() as u8];
    client_key_exchange.extend_from_slice(&public);
    transcript.update(&client_key_exchange);
    flight.extend_from_slice(&client_key_exchange);
    let master = if ems {
        let session_hash = transcript.clone().finish();
        prf(hmac_alg, &premaster, b"extended master secret", session_hash.as_ref(), 48)
    } else {
        prf(hmac_alg, &premaster, b"master secret", &[&client_random[..], &server_random].concat(), 48)
    };
    let key_len = algorithm.key_len();
    let iv_len = if std::ptr::eq(algorithm, &aead::CHACHA20_POLY1305) { 12 } else { 4 };
    let block = prf(hmac_alg, &master, b"key expansion", &[&server_random[..], client_random].concat(), 2 * (key_len + iv_len));
    let (client_key, rest) = block.split_at(key_len);
    let (server_key, rest) = rest.split_at(key_len);
    let (client_iv, server_iv) = rest.split_at(iv_len);
    let mut send = Direction::tls12(algorithm, client_key, client_iv);
    let mut recv = Direction::tls12(algorithm, server_key, server_iv);

    let verify = prf(hmac_alg, &master, b"client finished", transcript.clone().finish().as_ref(), 12);
    let mut finished = vec![20, 0, 0, 12];
    finished.extend_from_slice(&verify);
    transcript.update(&finished);
    let mut out = vec![HANDSHAKE, 3, 3, (flight.len() >> 8) as u8, flight.len() as u8];
    out.extend_from_slice(&flight);
    out.extend_from_slice(&[CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]);
    send.seal(HANDSHAKE, &finished, &mut out)?;
    io.write_all(&out).await?;
    io.flush().await?;

    // 服务端：[NewSessionTicket] → CCS → Finished
    let mut changed = false;
    loop {
        let (header, body) = read_record(&mut io).await?;
        match header[0] {
            CHANGE_CIPHER_SPEC if !changed => changed = true,
            HANDSHAKE if !changed && ticket => {
                plain.extend_from_slice(&body);
                while let Some(message) = next_message(&mut plain) {
                    if message[0] != 4 {
                        return Err(bad("unexpected message before server ChangeCipherSpec"));
                    }
                    transcript.update(&message);
                }
            }
            ALERT if !changed => return Err(alert_error(body.get(1).copied().unwrap_or(0))),
            _ if changed => {
                let (kind, data) = recv.open(header, body)?;
                match kind {
                    HANDSHAKE => plain.extend_from_slice(&data),
                    ALERT => return Err(alert_error(data.get(1).copied().unwrap_or(0))),
                    _ => return Err(bad("expected server Finished")),
                }
                let Some(message) = next_message(&mut plain) else { continue };
                let expected = prf(hmac_alg, &master, b"server finished", transcript.clone().finish().as_ref(), 12);
                if message[0] != 20 || message[4..] != expected[..] || !plain.is_empty() {
                    return Err(bad("bad server Finished"));
                }
                return Ok(Stream::new(io, recv, send, switch, negotiated));
            }
            _ => return Err(bad("unexpected record during TLS 1.2 handshake")),
        }
    }
}
