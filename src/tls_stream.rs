use std::{
    collections::VecDeque,
    io::{self, IoSlice},
    ops::Range,
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::rustls::{
    self,
    client::{ClientConnectionData, UnbufferedClientConnection},
    crypto::cipher::{
        AeadKey, InboundOpaqueMessage, Iv, MessageDecrypter, MessageEncrypter, OutboundPlainMessage,
    },
    kernel::KernelConnection,
    pki_types::ServerName,
    unbuffered::{ConnectionState, EncodeError, UnbufferedStatus},
    AlertDescription, ClientConfig, ConnectionTrafficSecrets, ContentType, ExtractedSecrets,
    HandshakeType, ProtocolVersion, SupportedCipherSuite,
};

use crate::transport::BoxStream;

const HEADER: usize = 5;
const MAX_PLAINTEXT: usize = 16 * 1024;
const MAX_TLS12_CIPHERTEXT: usize = MAX_PLAINTEXT + 2048;
const MAX_TLS13_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
const BATCH: usize = 64 * 1024;
const MAX_HANDSHAKE: usize = 0xffff;
const HANDSHAKE_BUFFER_LIMIT: usize = 128 * 1024;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn rustls_error(error: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

struct Input {
    bytes: Vec<u8>,
    start: usize,
    end: usize,
}

impl Input {
    fn new() -> Self {
        Self {
            bytes: vec![0; HEADER + MAX_TLS12_CIPHERTEXT],
            start: 0,
            end: 0,
        }
    }

    fn unread(&mut self) -> &mut [u8] {
        &mut self.bytes[self.start..self.end]
    }

    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut BoxStream,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        } else if self.start != 0 && self.bytes.len() - self.end < MAX_PLAINTEXT {
            self.bytes.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        if self.end == self.bytes.len() {
            if self.end >= limit {
                return Poll::Ready(Err(invalid("TLS receive buffer full")));
            }
            self.bytes.resize((self.end * 2).min(limit), 0);
        }
        let mut dst = ReadBuf::new(&mut self.bytes[self.end..]);
        ready!(Pin::new(io).poll_read(cx, &mut dst))?;
        let len = dst.filled().len();
        self.end += len;
        Poll::Ready(Ok(len))
    }

    // rustls can consume all the records it sees. Advance one record at a time
    // during the handshake so the handoff retains later ciphertext verbatim.
    fn poll_handshake_record(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut BoxStream,
        visible: usize,
    ) -> Poll<io::Result<usize>> {
        loop {
            let tail = &self.bytes[self.start + visible..self.end];
            if let [_, _, _, hi, lo, ..] = *tail {
                let len = u16::from_be_bytes([hi, lo]) as usize;
                if len > MAX_TLS12_CIPHERTEXT {
                    return Poll::Ready(Err(invalid("oversized TLS handshake record")));
                }
                if tail.len() >= HEADER + len {
                    return Poll::Ready(Ok(visible + HEADER + len));
                }
            }
            if ready!(self.poll_fill(cx, io, HANDSHAKE_BUFFER_LIMIT))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }
}

fn encode_handshake(
    mut state: rustls::unbuffered::EncodeTlsData<'_, ClientConnectionData>,
    outbound: &mut Vec<u8>,
) -> io::Result<()> {
    let start = outbound.len();
    let len = match state.encode(&mut []) {
        Err(EncodeError::InsufficientSize(error)) => {
            outbound.resize(start + error.required_size, 0);
            state
                .encode(&mut outbound[start..])
                .map_err(io::Error::other)?
        }
        Ok(len) => len,
        Err(error) => return Err(io::Error::other(error)),
    };
    outbound.truncate(start + len);
    Ok(())
}

pub(crate) async fn connect(
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    mut io: BoxStream,
) -> io::Result<BoxStream> {
    let mut conn = UnbufferedClientConnection::new(config, name).map_err(rustls_error)?;
    let mut input = Input::new();
    let mut outbound = Vec::new();
    let mut early = Vec::new();
    let mut peer_closed = false;
    let mut visible = 0;
    loop {
        let UnbufferedStatus { mut discard, state } =
            conn.process_tls_records(&mut input.unread()[..visible]);
        let state = match state {
            Ok(state) => state,
            Err(error) => {
                input.start += discard;
                visible -= discard;
                // rustls exposes the queued fatal alert on the following call.
                let alert = conn.process_tls_records(&mut input.unread()[..visible]);
                if let Ok(ConnectionState::EncodeTlsData(state)) = alert.state {
                    if encode_handshake(state, &mut outbound).is_ok() {
                        std::future::poll_fn(|cx| {
                            let _ = Pin::new(&mut io).poll_write(cx, &outbound);
                            let _ = Pin::new(&mut io).poll_flush(cx);
                            Poll::Ready(())
                        })
                        .await;
                    }
                }
                return Err(rustls_error(error));
            }
        };
        let mut receive = false;
        let finished = match state {
            ConnectionState::EncodeTlsData(state) => {
                encode_handshake(state, &mut outbound)?;
                false
            }
            ConnectionState::TransmitTlsData(state) => {
                io.write_all(&outbound).await?;
                io.flush().await?;
                outbound.clear();
                state.done();
                !conn.is_handshaking()
            }
            ConnectionState::BlockedHandshake => {
                receive = true;
                false
            }
            ConnectionState::WriteTraffic(_) => true,
            ConnectionState::ReadTraffic(mut state) => {
                while let Some(record) = state.next_record() {
                    let record = record.map_err(rustls_error)?;
                    early.extend_from_slice(record.payload);
                    discard += record.discard;
                }
                false
            }
            ConnectionState::PeerClosed | ConnectionState::Closed => {
                peer_closed = true;
                !conn.is_handshaking()
            }
            _ => return Err(invalid("unexpected TLS handshake state")),
        };
        input.start += discard;
        visible -= discard;
        if finished {
            break;
        }
        if peer_closed {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if receive {
            visible = std::future::poll_fn(|cx| input.poll_handshake_record(cx, &mut io, visible))
                .await?;
        }
    }

    let (secrets, keys) = conn
        .dangerous_into_kernel_connection()
        .map_err(rustls_error)?;
    Ok(Box::new(TlsStream::new(
        io,
        input,
        early,
        peer_closed,
        secrets,
        keys,
    )?))
}

fn key_and_iv(secret: ConnectionTrafficSecrets) -> io::Result<(AeadKey, Iv)> {
    match secret {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv }
        | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
        | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => Ok((key, iv)),
        _ => Err(invalid("unsupported TLS record cipher")),
    }
}

fn decrypter(
    suite: SupportedCipherSuite,
    secret: ConnectionTrafficSecrets,
) -> io::Result<Box<dyn MessageDecrypter>> {
    let (key, iv) = key_and_iv(secret)?;
    Ok(match suite {
        SupportedCipherSuite::Tls13(suite) => suite.aead_alg.decrypter(key, iv),
        SupportedCipherSuite::Tls12(suite) => {
            let len = suite.aead_alg.key_block_shape().fixed_iv_len;
            suite.aead_alg.decrypter(key, &iv.as_ref()[..len])
        }
    })
}

fn encrypter(
    suite: SupportedCipherSuite,
    secret: ConnectionTrafficSecrets,
) -> io::Result<Box<dyn MessageEncrypter>> {
    let (key, iv) = key_and_iv(secret)?;
    Ok(match suite {
        SupportedCipherSuite::Tls13(suite) => suite.aead_alg.encrypter(key, iv),
        SupportedCipherSuite::Tls12(suite) => {
            let shape = suite.aead_alg.key_block_shape();
            let (fixed, extra) = iv.as_ref().split_at(shape.fixed_iv_len);
            suite
                .aead_alg
                .encrypter(key, fixed, &extra[..shape.explicit_nonce_len])
        }
    })
}

struct TlsStream {
    io: BoxStream,
    keys: KernelConnection<ClientConnectionData>,
    suite: SupportedCipherSuite,
    tls13: bool,
    record_limit: u64,
    rx: Box<dyn MessageDecrypter>,
    rx_seq: u64,
    input: Input,
    plain: Range<usize>,
    early: Vec<u8>,
    early_at: usize,
    read_bytes: usize,
    read_closed: bool,
    error: Option<io::Error>,
    failed: bool,
    post_handshake: Vec<u8>,
    empty_records: u8,
    key_updates: u8,
    warning_alerts: u8,
    renegotiation_answered: bool,
    tx: Box<dyn MessageEncrypter>,
    tx_seq: u64,
    output: VecDeque<Vec<u8>>,
    output_at: usize,
    control_pending: bool,
    close_sent: bool,
}

impl TlsStream {
    fn new(
        io: BoxStream,
        input: Input,
        early: Vec<u8>,
        read_closed: bool,
        secrets: ExtractedSecrets,
        keys: KernelConnection<ClientConnectionData>,
    ) -> io::Result<Self> {
        let suite = keys.negotiated_cipher_suite();
        let tls13 = keys.protocol_version() == ProtocolVersion::TLSv1_3;
        let record_limit = match suite {
            SupportedCipherSuite::Tls13(suite) => suite.common.confidentiality_limit,
            SupportedCipherSuite::Tls12(suite) => suite.common.confidentiality_limit,
        }
        .min(u64::MAX - 1);
        Ok(Self {
            io,
            keys,
            suite,
            tls13,
            record_limit,
            rx: decrypter(suite, secrets.rx.1)?,
            rx_seq: secrets.rx.0,
            input,
            plain: 0..0,
            early,
            early_at: 0,
            read_bytes: 0,
            read_closed,
            error: None,
            failed: false,
            post_handshake: Vec::new(),
            empty_records: 0,
            key_updates: 0,
            warning_alerts: 0,
            renegotiation_answered: false,
            tx: encrypter(suite, secrets.tx.1)?,
            tx_seq: secrets.tx.0,
            output: VecDeque::new(),
            output_at: 0,
            control_pending: false,
            close_sent: false,
        })
    }

    fn next_record(&mut self) -> io::Result<Option<(ContentType, Range<usize>)>> {
        let start = self.input.start;
        let available = &self.input.bytes[start..self.input.end];
        let [typ, major, minor, hi, lo, ..] = *available else {
            return Ok(None);
        };
        let len = u16::from_be_bytes([hi, lo]) as usize;
        let max_len = if self.tls13 {
            MAX_TLS13_CIPHERTEXT
        } else {
            MAX_TLS12_CIPHERTEXT
        };
        if len > max_len {
            return Err(rustls_error(rustls::Error::PeerSentOversizedRecord));
        }
        if [major, minor] != [3, 3] || (self.tls13 && typ != u8::from(ContentType::ApplicationData))
        {
            return Err(invalid("invalid encrypted TLS record header"));
        }
        if available.len() < HEADER + len {
            return Ok(None);
        }
        if self.rx_seq >= self.record_limit {
            return Err(invalid("TLS receive key record limit reached"));
        }
        let end = start + HEADER + len;
        let body = &mut self.input.bytes[start + HEADER..end];
        let base = body.as_ptr() as usize;
        let opaque =
            InboundOpaqueMessage::new(ContentType::from(typ), ProtocolVersion::TLSv1_2, body);
        let plain = self.rx.decrypt(opaque, self.rx_seq).map_err(rustls_error)?;
        let offset = if plain.payload.is_empty() {
            0
        } else {
            // Rustls's decrypter returns a view into the very same wire buffer.
            (plain.payload.as_ptr() as usize)
                .checked_sub(base)
                .filter(|offset| {
                    len.checked_sub(plain.payload.len())
                        .is_some_and(|max| *offset <= max)
                })
                .ok_or_else(|| invalid("TLS decrypter returned an invalid record"))?
        };
        let begin = start + HEADER + offset;
        self.rx_seq += 1;
        self.input.start = end;
        Ok(Some((plain.typ, begin..begin + plain.payload.len())))
    }

    fn post_handshake(&mut self, range: Range<usize>) -> io::Result<()> {
        self.post_handshake
            .extend_from_slice(&self.input.bytes[range]);
        let mut consumed = 0;
        while let [typ, a, b, c, rest @ ..] = &self.post_handshake[consumed..] {
            let len = u32::from_be_bytes([0, *a, *b, *c]) as usize;
            if len > MAX_HANDSHAKE {
                return Err(invalid("TLS post-handshake message too long"));
            }
            let Some(body) = rest.get(..len) else {
                break;
            };
            match HandshakeType::from(*typ) {
                HandshakeType::NewSessionTicket if self.tls13 => {
                    self.keys
                        .handle_new_session_ticket(body)
                        .map_err(rustls_error)?;
                }
                HandshakeType::KeyUpdate if self.tls13 => {
                    if !matches!(body, [0] | [1]) || rest.len() != len {
                        return Err(invalid("invalid TLS KeyUpdate"));
                    }
                    self.key_updates += 1;
                    if self.key_updates > 32 {
                        return Err(invalid("too many consecutive TLS KeyUpdates"));
                    }
                    let respond = body[0] == 1;
                    let (seq, secret) = self.keys.update_rx_secret().map_err(rustls_error)?;
                    self.rx = decrypter(self.suite, secret)?;
                    self.rx_seq = seq;
                    if respond && !self.close_sent {
                        self.update_tx_key()?;
                        self.control_pending = true;
                    }
                }
                HandshakeType::HelloRequest
                    if !self.tls13 && body.is_empty() && !self.renegotiation_answered =>
                {
                    self.renegotiation_answered = true;
                    if !self.close_sent {
                        self.seal(
                            ContentType::Alert,
                            &[1, AlertDescription::NoRenegotiation.into()],
                        )?;
                        self.control_pending = true;
                    }
                }
                _ => return Err(invalid("unexpected TLS post-handshake message")),
            }
            consumed += 4 + len;
        }
        self.post_handshake.drain(..consumed);
        Ok(())
    }

    fn open(&mut self, typ: ContentType, range: Range<usize>) -> io::Result<()> {
        if !range.is_empty() {
            self.empty_records = 0;
        }
        match typ {
            ContentType::ApplicationData => {
                if !self.post_handshake.is_empty() {
                    return Err(invalid("application data inside a TLS handshake message"));
                }
                if range.is_empty() {
                    self.empty_records += 1;
                    if self.empty_records > 32 {
                        return Err(invalid("too many consecutive empty TLS records"));
                    }
                } else {
                    self.key_updates = 0;
                    self.read_bytes = (self.read_bytes + range.len()).min(BATCH);
                    self.plain = range;
                }
                Ok(())
            }
            ContentType::Handshake if !range.is_empty() => self.post_handshake(range),
            ContentType::Alert => match self.input.bytes[range] {
                [1 | 2, 0] => {
                    self.read_closed = true;
                    Ok(())
                }
                [1, code] if !self.tls13 || code == 90 => {
                    self.warning_alerts += 1;
                    if self.warning_alerts > 4 {
                        return Err(invalid("too many TLS warning alerts"));
                    }
                    Ok(())
                }
                [1 | 2, code] => Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("TLS peer alert {:?}", AlertDescription::from(code)),
                )),
                _ => Err(invalid("invalid TLS alert")),
            },
            _ => Err(invalid("unexpected TLS record type")),
        }
    }

    fn seal(&mut self, typ: ContentType, payload: &[u8]) -> io::Result<()> {
        if self.tx_seq >= self.record_limit {
            return Err(invalid("TLS transmit key record limit reached"));
        }
        let message = OutboundPlainMessage {
            typ,
            version: ProtocolVersion::TLSv1_2,
            payload: payload.into(),
        };
        let record = self
            .tx
            .encrypt(message, self.tx_seq)
            .map_err(rustls_error)?;
        self.tx_seq += 1;
        self.output.push_back(record.encode());
        Ok(())
    }

    fn update_tx_key(&mut self) -> io::Result<()> {
        self.seal(ContentType::Handshake, &[24, 0, 0, 1, 0])?;
        let (seq, secret) = self.keys.update_tx_secret().map_err(rustls_error)?;
        self.tx = encrypter(self.suite, secret)?;
        self.tx_seq = seq;
        Ok(())
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(first) = self.output.front() {
            let n = if self.output.len() > 1 && self.io.is_write_vectored() {
                let mut slices = [IoSlice::new(&[]); 8];
                let count = self.output.len().min(slices.len());
                slices[0] = IoSlice::new(&first[self.output_at..]);
                for (dst, src) in slices[1..count].iter_mut().zip(self.output.iter().skip(1)) {
                    *dst = IoSlice::new(src);
                }
                ready!(Pin::new(&mut self.io).poll_write_vectored(cx, &slices[..count]))?
            } else {
                ready!(Pin::new(&mut self.io).poll_write(cx, &first[self.output_at..]))?
            };
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.output_at += n;
            while self
                .output
                .front()
                .is_some_and(|record| self.output_at >= record.len())
            {
                self.output_at -= self.output.pop_front().unwrap().len();
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_control(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.control_pending {
            if let Poll::Ready(result) = self.poll_drain(cx) {
                result?;
                if let Poll::Ready(result) = Pin::new(&mut self.io).poll_flush(cx) {
                    result?;
                    self.control_pending = false;
                }
            }
        }
        Ok(())
    }

    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_control(cx)?;
        let mut records = 0;
        while out.remaining() != 0 {
            if self.early_at < self.early.len() {
                let n = (self.early.len() - self.early_at).min(out.remaining());
                out.put_slice(&self.early[self.early_at..self.early_at + n]);
                self.early_at += n;
                if self.early_at == self.early.len() {
                    self.early = Vec::new();
                    self.early_at = 0;
                }
            } else if !self.plain.is_empty() {
                let n = self.plain.len().min(out.remaining());
                out.put_slice(&self.input.bytes[self.plain.start..self.plain.start + n]);
                self.plain.start += n;
            } else if self.read_closed {
                break;
            } else if records == 32 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            } else if let Some((typ, range)) = self.next_record()? {
                self.open(typ, range)?;
                if typ != ContentType::ApplicationData {
                    self.poll_control(cx)?;
                }
                records += 1;
            } else {
                if self.read_bytes >= BATCH && self.input.bytes.len() < BATCH {
                    self.input.bytes.resize(BATCH, 0);
                }
                if ready!(self.input.poll_fill(cx, &mut self.io, BATCH))? == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TLS peer closed without close_notify",
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn fail_read(&mut self, cx: &mut Context<'_>, error: &io::Error) {
        self.failed = true;
        if self.close_sent || error.kind() != io::ErrorKind::InvalidData {
            return;
        }
        let description = match error
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>())
        {
            Some(rustls::Error::DecryptError) => AlertDescription::BadRecordMac,
            Some(rustls::Error::PeerSentOversizedRecord) => AlertDescription::RecordOverflow,
            _ => AlertDescription::UnexpectedMessage,
        };
        if self
            .seal(ContentType::Alert, &[2, description.into()])
            .is_ok()
        {
            let _ = self.poll_drain(cx);
        }
    }
}

impl AsyncRead for TlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.error.take() {
            return Poll::Ready(Err(error));
        }
        if self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let before = out.filled().len();
        match self.poll_receive(cx, out) {
            Poll::Ready(Err(error)) => {
                self.fail_read(cx, &error);
                if out.filled().len() == before {
                    return Poll::Ready(Err(error));
                }
                self.error = Some(error);
                Poll::Ready(Ok(()))
            }
            Poll::Pending if out.filled().len() > before => Poll::Ready(Ok(())),
            result => result,
        }
    }
}

impl AsyncWrite for TlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.close_sent || self.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.poll_drain(cx))?;
        let n = buf.len().min(BATCH);
        for part in buf[..n].chunks(MAX_PLAINTEXT) {
            if self.tls13 && self.tx_seq >= self.record_limit - 1 {
                self.update_tx_key()?;
            }
            self.seal(ContentType::ApplicationData, part)?;
        }
        if let Poll::Ready(result) = self.poll_drain(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.close_sent && !self.failed {
            self.seal(ContentType::Alert, &[1, 0])?;
            self.close_sent = true;
        }
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
