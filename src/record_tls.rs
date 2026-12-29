use crate::{
    chrome_tls::MiuTlsParts,
    transport::{BoxStream, Tls},
};

use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, Mutex,
    },
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[derive(Default)]
pub struct Switch {
    pub(crate) inner_tls13: AtomicBool,
    pub(crate) read: AtomicBool,
    pub(crate) write: AtomicBool,
    pub(crate) miu_mode: bool,
    pub(crate) miu_parts: Mutex<Option<MiuTlsParts>>,
}

impl Switch {
    pub(crate) fn for_miu() -> Self {
        Self {
            miu_mode: true,
            ..Default::default()
        }
    }

    pub(crate) fn take_miu(&self) -> Option<MiuTlsParts> {
        self.miu_parts.lock().ok().and_then(|mut g| g.take())
    }
}

// Limit each rustls read to a single outer record. When the last padded record and
// the first raw bytes arrive in the same TCP segment, rustls must not consume both.
struct RecordIo {
    raw: BoxStream,
    header: [u8; 5],
    used: usize,
    left: usize,
    switch: Arc<Switch>,
}
impl AsyncRead for RecordIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.switch.read.load(Relaxed) {
            return Pin::new(&mut self.raw).poll_read(cx, out);
        }
        let header = self.left == 0;
        let limit = if header { 5 - self.used } else { self.left };
        let dest = out.initialize_unfilled_to(out.remaining().min(limit));
        let mut view = ReadBuf::new(dest);
        ready!(Pin::new(&mut self.raw).poll_read(cx, &mut view))?;
        let n = view.filled().len();
        if header {
            let start = self.used;
            self.header[start..start + n].copy_from_slice(view.filled());
            self.used += n;
            if self.used == 5 {
                self.left = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                self.used = 0;
            }
        } else {
            self.left -= n;
        }
        out.advance(n);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for RecordIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.raw).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}
struct Layer {
    tls: tokio_rustls::client::TlsStream<BoxStream>,
    switch: Arc<Switch>,
}
impl AsyncRead for Layer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if b.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.switch.read.load(Relaxed) {
            // TlsStream::poll_read speculatively decrypts additional records to fill
            // the caller's buffer. The next record may already belong to inner TLS.
            let mut tls = Pin::new(&mut self.tls);
            let record = ready!(tls.as_mut().poll_fill_buf(cx))?;
            let n = record.len().min(b.remaining());
            b.put_slice(&record[..n]);
            tls.consume(n);
            return Poll::Ready(Ok(()));
        }
        let (wire, conn) = self.tls.get_mut();
        match io::Read::read(&mut conn.reader(), b.initialize_unfilled()) {
            Ok(n) if n > 0 => {
                b.advance(n);
                Poll::Ready(Ok(()))
            }
            Err(e) if e.kind() != io::ErrorKind::WouldBlock => Poll::Ready(Err(e)),
            _ => Pin::new(wire).poll_read(cx, b),
        }
    }
}
impl AsyncWrite for Layer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.switch.write.load(Relaxed) {
            Pin::new(self.tls.get_mut().0).poll_write(cx, b)
        } else {
            Pin::new(&mut self.tls).poll_write(cx, b)
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.switch.write.load(Relaxed) {
            Pin::new(self.tls.get_mut().0).poll_flush(cx)
        } else {
            Pin::new(&mut self.tls).poll_flush(cx)
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.switch.write.load(Relaxed) {
            Pin::new(self.tls.get_mut().0).poll_shutdown(cx)
        } else {
            Pin::new(&mut self.tls).poll_shutdown(cx)
        }
    }
}
struct OneRecordGuard {
    raw: BoxStream,
    header: [u8; 5],
    used: usize,
    left: usize,
}
impl OneRecordGuard {
    fn new(raw: BoxStream) -> Self {
        Self {
            raw,
            header: [0; 5],
            used: 0,
            left: 0,
        }
    }
}
impl AsyncRead for OneRecordGuard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let header = self.left == 0;
        let limit = if header { 5 - self.used } else { self.left };
        let dest = out.initialize_unfilled_to(out.remaining().min(limit));
        let mut view = ReadBuf::new(dest);
        ready!(Pin::new(&mut self.raw).poll_read(cx, &mut view))?;
        let n = view.filled().len();
        if header {
            let start = self.used;
            self.header[start..start + n].copy_from_slice(view.filled());
            self.used += n;
            if self.used == 5 {
                self.left = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                self.used = 0;
            }
        } else {
            self.left -= n;
        }
        out.advance(n);
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for OneRecordGuard {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.raw).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}

fn cipher_from_rustls(
    (seq, secrets): (u64, tokio_rustls::rustls::ConnectionTrafficSecrets),
) -> io::Result<crate::miu_wire::Tls13Cipher> {
    use ring::aead;
    use tokio_rustls::rustls::ConnectionTrafficSecrets;
    match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            let iv: [u8; 12] = iv
                .as_ref()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad AES-128 IV"))?;
            crate::miu_wire::Tls13Cipher::from_raw(&aead::AES_128_GCM, key.as_ref(), iv, seq)
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let iv: [u8; 12] = iv
                .as_ref()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad AES-256 IV"))?;
            crate::miu_wire::Tls13Cipher::from_raw(&aead::AES_256_GCM, key.as_ref(), iv, seq)
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let iv: [u8; 12] = iv
                .as_ref()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ChaCha20 IV"))?;
            crate::miu_wire::Tls13Cipher::from_raw(&aead::CHACHA20_POLY1305, key.as_ref(), iv, seq)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported TLS 1.3 cipher suite for Miu v3",
        )),
    }
}

pub(crate) async fn connect_miu(tls: &Tls, raw: BoxStream) -> io::Result<MiuTlsParts> {
    if let Some(browser) = &tls.browser {
        return browser.connect_miu(raw).await;
    }
    let mut stream = tls.handshake(Box::new(OneRecordGuard::new(raw))).await?;
    if stream.get_ref().1.protocol_version() != Some(tokio_rustls::rustls::ProtocolVersion::TLSv1_3)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Miu v3 requires outer TLS 1.3",
        ));
    }
    stream.flush().await?;
    let ekm = stream
        .get_ref()
        .1
        .export_keying_material([0u8; 32], crate::miu_wire::EXPORTER_LABEL, None)
        .map_err(io::Error::other)?;
    let alpn_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
    let mut initial_plain = Vec::new();
    {
        use std::io::BufRead;
        let conn = stream.get_mut().1;
        while let Ok(chunk) = conn.reader().into_first_chunk() {
            if chunk.is_empty() {
                break;
            }
            let n = chunk.len();
            initial_plain.extend_from_slice(chunk);
            conn.reader().consume(n);
        }
    }
    let (boxed_guard, conn) = stream.into_inner();
    let secrets = conn.dangerous_extract_secrets().map_err(io::Error::other)?;
    let tx = cipher_from_rustls(secrets.tx)?;
    let rx = cipher_from_rustls(secrets.rx)?;
    let bare = (boxed_guard as Box<dyn std::any::Any>)
        .downcast::<OneRecordGuard>()
        .map(|g| g.raw)
        .map_err(|_| io::Error::other("unexpected Miu record guard"))?;
    Ok(MiuTlsParts {
        io: bare,
        tx,
        rx,
        ekm,
        alpn_h2,
        initial_plain,
    })
}

pub async fn connect(tls: &Tls, raw: BoxStream, switch: Arc<Switch>) -> io::Result<BoxStream> {
    if switch.miu_mode {
        let parts = connect_miu(tls, raw).await?;
        *switch.miu_parts.lock().unwrap() = Some(parts);
        return Ok(Box::new(tokio::io::empty()));
    }
    // 自己的 TLS 本来就按记录边界读、自己看直通开关，不用再套 RecordIo
    if let Some(browser) = &tls.browser {
        return browser.connect(raw, Some(switch)).await;
    }
    let record = RecordIo {
        raw,
        header: [0; 5],
        used: 0,
        left: 0,
        switch: switch.clone(),
    };
    let tls = tls.handshake(Box::new(record)).await?;
    Ok(Box::new(Layer { tls, switch }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{
        rustls::{
            pki_types::{CertificateDer, PrivatePkcs8KeyDer},
            ServerConfig,
        },
        TlsAcceptor,
    };

    #[tokio::test]
    async fn coalesced_switch_preserves_first_raw_record_and_resumes_tls() {
        let cert = include_bytes!("../tests/resources/record-layer-test.der");
        // PKCS#8 Ed25519 key containing the synthetic fixture seed.
        let mut der = vec![
            0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
        ];
        der.extend_from_slice(&[42; 32]);
        let server = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(&cert[..])],
                PrivatePkcs8KeyDer::from(der).into(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let client = Tls::with_trust(
            "meowx-fixture.invalid".into(),
            &[],
            &[],
            Some(Sha256::digest(cert).into()),
            false,
        )
        .unwrap();
        let switch = Arc::new(Switch::default());
        let (a, b) = duplex(65536);
        let (client_stream, server_stream) = tokio::join!(
            connect(&client, Box::new(a), Arc::clone(&switch)),
            acceptor.accept(b)
        );
        let mut client = client_stream.unwrap();
        let mut server = server_stream.unwrap();

        // Queue all three pieces before the first read so they are available
        // in a single poll. Only the middle record belongs to the inner TLS.
        let mut raw = vec![23, 3, 3, 0, 32];
        raw.extend_from_slice(&[7; 32]);
        server.write_all(b"switch").await.unwrap();
        server.flush().await.unwrap();
        server.get_mut().0.write_all(&raw).await.unwrap();
        server.write_all(b"done").await.unwrap();
        server.flush().await.unwrap();

        let mut buf = [0; 4096];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"switch");
        switch.read.store(true, Relaxed);
        client.read_exact(&mut buf[..raw.len()]).await.unwrap();
        assert_eq!(&buf[..raw.len()], raw.as_slice());
        switch.read.store(false, Relaxed);
        client.read_exact(&mut buf[..4]).await.unwrap();
        assert_eq!(&buf[..4], b"done");
    }
}
