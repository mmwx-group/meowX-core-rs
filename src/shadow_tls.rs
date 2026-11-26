//! ShadowTLS v3 stream wrapper used by Shadowsocks and Snell.
use crate::{carrier::pipe, config::invalid, transport::BoxStream};
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::Value;
use std::{io, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::{
    self,
    crypto::{ActiveKeyExchange, SupportedKxGroup},
    pki_types::ServerName,
    ClientConnection,
};

pub struct Plan {
    name: ServerName<'static>,
    key: hmac::Key,
    password: zeroize::Zeroizing<Vec<u8>>,
}

impl Plan {
    pub fn take(node: &mut Value) -> io::Result<Option<Arc<Self>>> {
        let snell = node["type"] == "snell";
        let options = if snell
            && node["version"] != 6
            && node["obfs-opts"]["mode"]
                .as_str()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("shadow-tls"))
        {
            "obfs-opts"
        } else if node["type"] == "ss"
            && node["plugin"]
                .as_str()
                .is_some_and(|s| s.trim() == "shadow-tls")
        {
            "plugin-opts"
        } else {
            return Ok(None);
        };
        let opts = &node[options];
        if snell && opts["version"] != 3 {
            return Err(invalid("Snell requires ShadowTLS version 3"));
        }
        // 只实现了 v3。mihomo 不写 version 时是 v2；以前 Shadowsocks 这边不检查，v2 的节点按 v3 握手，连不上也没有提示
        if opts["version"] != 3 {
            return Err(crate::config::diagnostic("仅支持 ShadowTLS v3（plugin-opts 里写 version: 3）"));
        }
        let password = opts["password"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(invalid("missing ShadowTLS password"))?;
        let host = opts["host"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or(node["server"].as_str())
            .ok_or(invalid("missing ShadowTLS host"))?;
        let plan = Self {
            name: ServerName::try_from(host.to_owned())
                .map_err(|_| invalid("invalid ShadowTLS host"))?,
            key: hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes()),
            password: zeroize::Zeroizing::new(password.as_bytes().to_owned()),
        };
        let fields = node.as_object_mut().ok_or(invalid("invalid proxy"))?;
        fields.remove(options);
        if !snell {
            fields.remove("plugin");
        }
        Ok(Some(Arc::new(plan)))
    }

    fn chain(&self, random: &[u8], direction: &[u8]) -> hmac::Context {
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(random);
        ctx.update(direction);
        ctx
    }

    pub async fn connect(&self, mut raw: BoxStream) -> io::Result<BoxStream> {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::cert::Verify(None)))
        .with_no_client_auth();
        let mut tls = ClientConnection::new_reality(
            Arc::new(config),
            self.name.clone(),
            Box::new(Hello(self.key.clone())),
        )
        .map_err(io::Error::other)?;
        let mut random = None;
        let mut handshake = None;
        let mut xor_key = [0u8; 32];
        let mut authenticated = false;
        loop {
            while tls.wants_write() {
                let mut bytes = Vec::new();
                tls.write_tls(&mut bytes)?;
                raw.write_all(&bytes).await?;
            }
            raw.flush().await?;
            if !tls.is_handshaking() {
                break;
            }
            let (mut header, mut body) = read_record(&mut raw).await?;
            if random.is_none() && header[0] == 22 && body.first() == Some(&2) && body.len() >= 38 {
                let sr: [u8; 32] = body[6..38].try_into().unwrap();
                let mut digest = digest::Context::new(&digest::SHA256);
                digest.update(&self.password);
                digest.update(&sr);
                xor_key.copy_from_slice(digest.finish().as_ref());
                handshake = Some(self.chain(&sr, b""));
                random = Some(sr);
            } else if header[0] == 23 && handshake.as_mut().is_some_and(|h| verify(h, &body, false))
            {
                authenticated = true;
                body.drain(..4);
                for (i, byte) in body.iter_mut().enumerate() {
                    *byte ^= xor_key[i % 32];
                }
                header[3..].copy_from_slice(&(body.len() as u16).to_be_bytes());
            }
            let mut record = io::Cursor::new([&header[..], &body].concat());
            while record.position() < record.get_ref().len() as u64 {
                if tls.read_tls(&mut record)? == 0 {
                    return Err(invalid("incomplete ShadowTLS handshake"));
                }
                tls.process_new_packets().map_err(io::Error::other)?;
            }
        }
        let sr = random
            .filter(|_| authenticated)
            .ok_or(invalid("ShadowTLS peer authentication failed"))?;
        let mut send = self.chain(&sr, b"C");
        let mut receive = self.chain(&sr, b"S");
        Ok(pipe(move |app| async move {
            let (mut app_in, mut app_out) = tokio::io::split(app);
            let (mut reader, mut writer) = tokio::io::split(raw);
            let upload = async {
                let mut frame = vec![0; 5 + 16384];
                frame[..3].copy_from_slice(&[23, 3, 3]);
                loop {
                    let n = app_in.read(&mut frame[9..]).await?;
                    if n == 0 {
                        return writer.shutdown().await;
                    }
                    frame[3..5].copy_from_slice(&((n + 4) as u16).to_be_bytes());
                    send.update(&frame[9..9 + n]);
                    let tag = tag(&send);
                    send.update(&tag);
                    frame[5..9].copy_from_slice(&tag);
                    writer.write_all(&frame[..9 + n]).await?;
                }
            };
            let download = async {
                loop {
                    let (head, body) = match read_record(&mut reader).await {
                        Ok(record) => record,
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                        Err(e) => return Err(e),
                    };
                    if head[0] == 21 {
                        break;
                    }
                    if head[0] != 23 {
                        continue;
                    }
                    if let Some(mut h) = handshake.take() {
                        if verify(&mut h, &body, false) {
                            handshake = Some(h);
                            continue;
                        }
                    }
                    if !verify(&mut receive, &body, true) {
                        return Err(invalid("invalid ShadowTLS data tag"));
                    }
                    app_out.write_all(&body[4..]).await?;
                }
                app_out.shutdown().await
            };
            tokio::try_join!(upload, download)?;
            Ok(())
        }))
    }
}

struct Hello(hmac::Key);
impl std::fmt::Debug for Hello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShadowTLS hello")
    }
}
impl rustls::reality::ClientHooks for Hello {
    fn start_key_exchange(
        &mut self,
        group: &'static dyn SupportedKxGroup,
    ) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        group.start()
    }
    fn session_id(&mut self, hello: &[u8]) -> Result<[u8; 32], rustls::Error> {
        if hello.len() < 71 || hello[38] != 32 {
            return Err(rustls::Error::General(
                "invalid ShadowTLS ClientHello".into(),
            ));
        }
        let mut id = [0u8; 32];
        SystemRandom::new()
            .fill(&mut id[..28])
            .map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
        let mut h = hmac::Context::with_key(&self.0);
        h.update(&hello[..39]);
        h.update(&id);
        h.update(&hello[71..]);
        id[28..].copy_from_slice(&tag(&h));
        Ok(id)
    }
    fn server_hello(&mut self, _: &[u8], _: &[u8]) -> Result<(), rustls::Error> {
        Ok(())
    }
}
fn tag(ctx: &hmac::Context) -> [u8; 4] {
    ctx.clone().sign().as_ref()[..4].try_into().unwrap()
}
fn verify(ctx: &mut hmac::Context, body: &[u8], feedback: bool) -> bool {
    use subtle::ConstantTimeEq;
    if body.len() < 4 {
        return false;
    }
    ctx.update(&body[4..]);
    let expected = tag(ctx);
    if !bool::from(expected[..].ct_eq(&body[..4])) {
        return false;
    }
    if feedback {
        ctx.update(&expected);
    }
    true
}
async fn read_record(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut header = [0; 5];
    reader.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if header[1] != 3 || len > 18436 {
        return Err(invalid("invalid ShadowTLS record"));
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).await?;
    Ok((header, body))
}
