//! Xray VLESS mlkem768x25519plus, between the selected carrier and VLESS.
//! Ticket state belongs to one configured node. Vision can bypass this layer
//! independently in each direction after the final authenticated padding block.
use crate::{
    config::invalid, http_carrier::random_index, record_tls::Switch, transport::BoxStream,
};
use aes::cipher::{KeyIvInit, StreamCipher};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use blake3::hazmat::HasherExt;
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768, TryKeyInit};
use ring::aead;
use std::{
    io,
    pin::Pin,
    sync::{atomic::Ordering, Arc, Mutex},
    task::{ready, Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

type KemPublic = <MlKem768 as Kem>::EncapsulationKey;
type Ctr = ctr::Ctr128BE<aes::Aes256>;
fn ctr(key: &[u8], iv: &[u8]) -> Ctr {
    Ctr::new((&blake3::derive_key("VLESS", key)).into(), iv[..16].into())
}
fn xkey() -> StaticSecret {
    StaticSecret::random_from_rng(rand_core06::OsRng)
}
fn shared(sk: &StaticSecret, pk: &[u8]) -> io::Result<[u8; 32]> {
    let pk =
        PublicKey::from(<[u8; 32]>::try_from(pk).map_err(|_| invalid("invalid VLESS X25519 key"))?);
    let secret = sk.diffie_hellman(&pk);
    if !secret.was_contributory() {
        return Err(invalid("invalid VLESS X25519 exchange"));
    }
    Ok(secret.to_bytes())
}

// The BLAKE3 high-level context API accepts UTF-8. Xray passes binary
// handshake bytes (at most 1216 bytes, i.e. one or two 1024-byte chunks).
fn binary_key(context: &[u8], material: &[u8]) -> [u8; 32] {
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];
    const START: u8 = 1;
    const END: u8 = 2;
    const PARENT: u8 = 4;
    const ROOT: u8 = 8;
    const CONTEXT: u8 = 32;
    debug_assert!(!context.is_empty() && context.len() <= 2048);
    let platform = blake3::platform::Platform::detect();
    let mut chaining = Vec::with_capacity(64);
    for (idx, chunk) in context.chunks(1024).enumerate() {
        let mut cv = IV;
        let blocks = chunk.len().div_ceil(64);
        for (b, bytes) in chunk.chunks(64).enumerate() {
            let mut block = [0; 64];
            block[..bytes.len()].copy_from_slice(bytes);
            let mut flags = CONTEXT;
            if b == 0 {
                flags |= START;
            }
            if b + 1 == blocks {
                flags |= END;
                if context.len() <= 1024 {
                    flags |= ROOT;
                }
            }
            platform.compress_in_place(&mut cv, &block, bytes.len() as u8, idx as u64, flags);
        }
        for word in cv {
            chaining.extend(word.to_le_bytes());
        }
    }
    let mut context_key = [0; 32];
    if chaining.len() == 32 {
        context_key.copy_from_slice(&chaining);
    } else {
        let mut cv = IV;
        platform.compress_in_place(
            &mut cv,
            chaining.as_slice().try_into().unwrap(),
            64,
            0,
            CONTEXT | PARENT | ROOT,
        );
        for (out, word) in context_key.chunks_exact_mut(4).zip(cv) {
            out.copy_from_slice(&word.to_le_bytes());
        }
    }
    *blake3::Hasher::new_from_context_key(&context_key)
        .update(material)
        .finalize()
        .as_bytes()
}
struct Cipher {
    key: aead::LessSafeKey,
    seq: u64,
}
impl Cipher {
    fn new(context: &[u8], material: &[u8]) -> Self {
        Self {
            key: aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_256_GCM, &binary_key(context, material)).unwrap(),
            ),
            seq: 0,
        }
    }
    fn nonce(&mut self) -> io::Result<aead::Nonce> {
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(invalid("VLESS nonce exhausted"))?;
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&self.seq.to_be_bytes());
        Ok(aead::Nonce::assume_unique_for_key(nonce))
    }
    fn seal(&mut self, data: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = data.to_vec();
        let nonce = self.nonce()?;
        self.key
            .seal_in_place_append_tag(nonce, aead::Aad::from(aad), &mut out)
            .map_err(|_| invalid("VLESS encryption failed"))?;
        Ok(out)
    }
    fn open(&mut self, mut data: Vec<u8>, aad: &[u8], maximum: bool) -> io::Result<Vec<u8>> {
        let n = if maximum {
            aead::Nonce::assume_unique_for_key([255; 12])
        } else {
            self.nonce()?
        };
        let len = self
            .key
            .open_in_place(n, aead::Aad::from(aad), &mut data)
            .map_err(|_| invalid("invalid VLESS authentication tag"))?
            .len();
        data.truncate(len);
        Ok(data)
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Native,
    Xorpub,
    Random,
}
enum Peer {
    X25519([u8; 32]),
    MlKem(Box<KemPublic>),
}
struct Key {
    peer: Peer,
    raw: Vec<u8>,
}
#[derive(Clone)]
struct Ticket {
    until: Instant,
    pfs: Zeroizing<Vec<u8>>,
    bytes: [u8; 16],
}
pub(crate) struct Plan {
    mode: Mode,
    resume: bool,
    peers: Vec<Key>,
    padding: Vec<[usize; 3]>,
    ticket: Mutex<Option<Ticket>>,
}
impl Plan {
    pub fn parse(value: &str) -> io::Result<Self> {
        let mut parts = value.split('.');
        if parts.next() != Some("mlkem768x25519plus") {
            return Err(invalid("unknown VLESS encryption"));
        }
        let mode = match parts.next() {
            Some("native") => Mode::Native,
            Some("xorpub") => Mode::Xorpub,
            Some("random") => Mode::Random,
            _ => return Err(invalid("invalid VLESS encryption mode")),
        };
        let resume = match parts.next() {
            Some("0rtt") => true,
            Some("1rtt") => false,
            _ => return Err(invalid("invalid VLESS handshake mode")),
        };
        let mut peers = Vec::new();
        let mut padding = Vec::new();
        let mut max_padding = 0;
        for field in parts {
            if field.len() < 20 {
                let numbers = field
                    .split('-')
                    .map(str::parse::<usize>)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| invalid("invalid VLESS padding"))?;
                let [prob, a, b] = <[usize; 3]>::try_from(numbers)
                    .map_err(|_| invalid("invalid VLESS padding"))?;
                if padding.is_empty() && (prob < 100 || a.min(b) < 35) {
                    return Err(invalid("invalid first VLESS padding block"));
                }
                if padding.len() % 2 == 0 {
                    max_padding += a.max(b);
                    if max_padding > 65553 {
                        return Err(invalid("VLESS padding too large"));
                    }
                }
                padding.push([prob, a, b]);
                continue;
            }
            let raw = [URL_SAFE_NO_PAD, URL_SAFE, STANDARD_NO_PAD, STANDARD]
                .iter()
                .find_map(|e| e.decode(field).ok())
                .ok_or(invalid("invalid VLESS encryption key"))?;
            let peer = match raw.len() {
                32 => Peer::X25519(raw.as_slice().try_into().unwrap()),
                1184 => {
                    // FIPS 203 encapsulation key modulus check.
                    if raw[..1152].chunks_exact(3).any(|b| {
                        let a = u16::from(b[0]) | (u16::from(b[1] & 15) << 8);
                        let c = u16::from(b[1] >> 4) | (u16::from(b[2]) << 4);
                        a >= 3329 || c >= 3329
                    }) {
                        return Err(invalid("noncanonical VLESS ML-KEM public key"));
                    }
                    Peer::MlKem(Box::new(KemPublic::new_from_slice(&raw).map_err(|_| {
                        invalid("invalid VLESS ML-KEM public key")
                    })?))
                }
                _ => return Err(invalid("invalid VLESS encryption key length")),
            };
            peers.push(Key { peer, raw });
        }
        if peers.is_empty() {
            return Err(invalid("missing VLESS encryption keys"));
        }
        if padding.is_empty() {
            padding = vec![[100, 111, 1111], [75, 0, 111], [50, 0, 3333]];
        }
        Ok(Self {
            peers,
            padding,
            mode,
            resume,
            ticket: Mutex::new(None),
        })
    }
    fn head(&self, iv: &[u8]) -> io::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let mut head = iv.to_vec();
        let mut previous: Option<Ctr> = None;
        for (idx, key) in self.peers.iter().enumerate() {
            let (mut relay, secret) = match &key.peer {
                Peer::X25519(pk) => {
                    let sk = xkey();
                    (
                        PublicKey::from(&sk).to_bytes().to_vec(),
                        shared(&sk, pk)?.to_vec(),
                    )
                }
                Peer::MlKem(pk) => {
                    let (ct, key) = pk.encapsulate();
                    (ct.to_vec(), key.to_vec())
                }
            };
            if self.mode != Mode::Native {
                ctr(&key.raw, iv).apply_keystream(&mut relay);
            }
            if let Some(mut pr) = previous.take() {
                pr.apply_keystream(&mut relay[..32]);
            }
            head.extend(relay);
            if let Some(next) = self.peers.get(idx + 1) {
                let mut next_ctr = ctr(&secret, iv);
                let mut hash = *blake3::hash(&next.raw).as_bytes();
                next_ctr.apply_keystream(&mut hash);
                head.extend(hash);
                previous = Some(next_ctr);
            } else {
                return Ok((head, Zeroizing::new(secret)));
            }
        }
        Err(invalid("missing VLESS encryption keys"))
    }
    async fn padded(
        &self,
        wire: &mut BoxStream,
        mut head: Vec<u8>,
        auth: &mut Cipher,
    ) -> io::Result<()> {
        let parts = self
            .padding
            .iter()
            .map(|[prob, a, b]| {
                Ok(if random_index(100)? < *prob {
                    a.min(b) + random_index(a.abs_diff(*b))?
                } else {
                    0
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let total: usize = parts.iter().step_by(2).sum();
        let prefix = head.len();
        head.extend(auth.seal(&((total - 18) as u16).to_be_bytes(), &[])?);
        head.extend(auth.seal(&vec![0; total - 34], &[])?);
        let mut offset = 0;
        for (i, n) in parts.into_iter().enumerate() {
            if i % 2 == 0 {
                let end = offset + n + if i == 0 { prefix } else { 0 };
                wire.write_all(&head[offset..end]).await?;
                offset = end;
            } else if n > 0 {
                tokio::time::sleep(Duration::from_millis(n as u64)).await;
            }
        }
        wire.flush().await
    }
    pub async fn connect(
        self: &Arc<Self>,
        mut wire: BoxStream,
        switch: Option<Arc<Switch>>,
    ) -> io::Result<BoxStream> {
        use rand_core06::RngCore;
        let mut iv = [0; 16];
        rand_core06::OsRng.fill_bytes(&mut iv);
        let (mut head, nfs) = self.head(&iv)?;
        let mut auth = Cipher::new(&iv, &nfs);
        let ticket = if self.resume {
            self.ticket
                .lock()
                .unwrap()
                .as_ref()
                .filter(|t| t.until > Instant::now())
                .cloned()
        } else {
            None
        };
        let (united, send, read_state) = if let Some(ticket) = ticket {
            // Length consumes nonce 1; ticket consumes nonce 2.
            head.extend(auth.seal(&32u16.to_be_bytes(), &[])?);
            let encrypted_ticket = auth.seal(&ticket.bytes, &[])?;
            head.extend(&encrypted_ticket);
            wire.write_all(&head).await?;
            wire.flush().await?;
            let united = Zeroizing::new([ticket.pfs.as_slice(), nfs.as_slice()].concat());
            let send = Cipher::new(&encrypted_ticket, &united);
            (united, send, ReceiveState::Resuming(ticket.bytes))
        } else {
            let (dk, pk) = MlKem768::generate_keypair();
            let x = xkey();
            let mut public = pk.to_bytes().to_vec();
            public.extend(PublicKey::from(&x).as_bytes());
            head.extend(auth.seal(&((public.len() + 16) as u16).to_be_bytes(), &[])?);
            head.extend(auth.seal(&public, &[])?);
            self.padded(&mut wire, head, &mut auth).await?;
            let server = auth.open(block(&mut wire, 1136).await?, &[], true)?;
            let ml = dk
                .decapsulate_slice(&server[..1088])
                .map_err(|_| invalid("VLESS ML-KEM decapsulation failed"))?;
            let pfs = Zeroizing::new([ml.as_slice(), &shared(&x, &server[1088..])?].concat());
            let united = Zeroizing::new([pfs.as_slice(), nfs.as_slice()].concat());
            let mut recv = Cipher::new(&server, &united);
            let send = Cipher::new(&public, &united);
            let bytes: [u8; 16] = recv
                .open(block(&mut wire, 32).await?, &[], false)?
                .try_into()
                .unwrap();
            let ttl = u16::from_be_bytes([bytes[0], bytes[1]]);
            let len = recv.open(block(&mut wire, 18).await?, &[], false)?;
            let pad = u16::from_be_bytes(len.try_into().unwrap());
            if self.resume && ttl > 0 {
                *self.ticket.lock().unwrap() = Some(Ticket {
                    bytes,
                    pfs,
                    until: Instant::now() + Duration::from_secs(u64::from(ttl)),
                });
            }
            let mask = (self.mode == Mode::Random).then(|| Mask::new(&united, &bytes));
            (united, send, ReceiveState::Ready { recv, mask, pad })
        };
        let mask = (self.mode == Mode::Random).then(|| Mask::new(&united, &iv));
        let (read, write) = tokio::io::split(wire);
        let reader = Reader {
            read,
            state: Some(read_state),
            united,
            plan: self.clone(),
            switch: switch.clone(),
        };
        let frames = futures_util::stream::try_unfold(reader, |mut r| async move {
            Ok::<_, io::Error>(r.next().await?.map(|buf| (bytes::Bytes::from(buf), r)))
        });
        let writer = Writer {
            wire: write,
            send,
            mask,
            switch,
            buffer: Vec::new(),
            pos: 0,
        };
        Ok(Box::new(tokio::io::join(
            tokio_util::io::StreamReader::new(Box::pin(frames)),
            writer,
        )))
    }
}
async fn block(r: &mut (impl tokio::io::AsyncRead + Unpin), len: usize) -> io::Result<Vec<u8>> {
    let mut b = vec![0; len];
    r.read_exact(&mut b).await?;
    Ok(b)
}

struct Mask {
    ctr: Ctr,
    head: [u8; 5],
    used: usize,
    skip: usize,
}
impl Mask {
    fn new(key: &[u8], iv: &[u8]) -> Self {
        Self {
            ctr: ctr(key, iv),
            head: [0; 5],
            used: 0,
            skip: 0,
        }
    }
    fn apply(&mut self, mut bytes: &mut [u8], sender: bool) {
        while !bytes.is_empty() {
            if self.skip > 0 {
                let n = bytes.len().min(self.skip);
                self.skip -= n;
                bytes = &mut bytes[n..];
                continue;
            }
            let n = bytes.len().min(5 - self.used);
            let (part, rest) = bytes.split_at_mut(n);
            let target = &mut self.head[self.used..self.used + n];
            if sender {
                target.copy_from_slice(part);
            }
            self.ctr.apply_keystream(part);
            if !sender {
                target.copy_from_slice(part);
            }
            self.used += n;
            bytes = rest;
            if self.used == 5 {
                self.skip = if self.head[..3] == [23, 3, 3] {
                    u16::from_be_bytes([self.head[3], self.head[4]]) as usize
                } else {
                    0
                };
                self.used = 0;
            }
        }
    }
}
enum ReceiveState {
    Resuming([u8; 16]),
    Ready {
        recv: Cipher,
        mask: Option<Mask>,
        pad: u16,
    },
}
struct Reader {
    read: tokio::io::ReadHalf<BoxStream>,
    state: Option<ReceiveState>,
    united: Zeroizing<Vec<u8>>,
    plan: Arc<Plan>,
    switch: Option<Arc<Switch>>,
}
impl Reader {
    async fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut resumed = None;
        let state = self.state.take().unwrap();
        let result = async {
            let (mut recv, mut mask, pad) = match state {
                ReceiveState::Ready { recv, mask, pad } => (recv, mask, pad),
                ReceiveState::Resuming(ticket) => {
                    resumed = Some(ticket);
                    let random = block(&mut self.read, 16).await?;
                    (
                        Cipher::new(&random, &self.united),
                        (self.plan.mode == Mode::Random).then(|| Mask::new(&self.united, &random)),
                        0,
                    )
                }
            };
            if pad > 0 {
                recv.open(block(&mut self.read, usize::from(pad)).await?, &[], false)?;
            }
            let direct = self
                .switch
                .as_ref()
                .is_some_and(|s| s.read.load(Ordering::Relaxed));
            let data = if direct {
                let mut data = vec![0; 16384];
                let n = self.read.read(&mut data).await?;
                data.truncate(n);
                if let Some(m) = &mut mask {
                    m.apply(&mut data, false);
                }
                data
            } else {
                let mut hdr = [0; 5];
                if self.read.read(&mut hdr[..1]).await? == 0 {
                    return Ok(None);
                }
                self.read.read_exact(&mut hdr[1..]).await?;
                if let Some(m) = &mut mask {
                    m.apply(&mut hdr, false);
                }
                let n = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                if hdr[..3] != [23, 3, 3] || !(17..=16640).contains(&n) {
                    return Err(invalid("invalid encrypted VLESS record"));
                }
                let mut body = block(&mut self.read, n).await?;
                if let Some(m) = &mut mask {
                    m.apply(&mut body, false);
                }
                recv.open(body, &hdr, false)?
            };
            self.state = Some(ReceiveState::Ready { recv, mask, pad: 0 });
            Ok((!data.is_empty()).then_some(data))
        }
        .await;
        if !matches!(result, Ok(Some(_))) {
            if let Some(old) = resumed {
                let mut cache = self.plan.ticket.lock().unwrap();
                if cache.as_ref().is_some_and(|t| t.bytes == old) {
                    *cache = None;
                }
            }
        }
        result
    }
}

struct Writer {
    wire: tokio::io::WriteHalf<BoxStream>,
    send: Cipher,
    mask: Option<Mask>,
    switch: Option<Arc<Switch>>,
    buffer: Vec<u8>,
    pos: usize,
}
impl Writer {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pos < self.buffer.len() {
            let n = ready!(Pin::new(&mut self.wire).poll_write(cx, &self.buffer[self.pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pos += n;
        }
        self.buffer.clear();
        self.pos = 0;
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx))?;
        let n = data.len().min(8192);
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut wire = if self
            .switch
            .as_ref()
            .is_some_and(|s| s.write.load(Ordering::Relaxed))
        {
            data[..n].to_vec()
        } else {
            let mut head = vec![23, 3, 3];
            head.extend(((n + 16) as u16).to_be_bytes());
            let body = self.send.seal(&data[..n], &head)?;
            head.extend(body);
            head
        };
        if let Some(m) = &mut self.mask {
            m.apply(&mut wire, true);
        }
        self.buffer = wire;
        if let Poll::Ready(r) = self.drain(cx) {
            r?;
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.wire).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.wire).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ml_kem_wire_sizes_and_round_trip() {
        use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768, TryKeyInit};
        let (dk, ek) = MlKem768::generate_keypair();
        let public = ek.to_bytes();
        assert_eq!(public.len(), 1184);
        let peer = super::KemPublic::new_from_slice(&public).unwrap();
        let (ct, key) = peer.encapsulate();
        assert_eq!(ct.len(), 1088);
        assert_eq!(dk.decapsulate_slice(&ct).unwrap(), key);
        assert!(super::KemPublic::new_from_slice(&public[1..]).is_err());
    }
    #[test]
    fn binary_context_matches_standard_blake3_for_both_tree_depths() {
        for n in [16, 32, 64, 1024, 1120, 1216] {
            let context = "a".repeat(n);
            assert_eq!(
                super::binary_key(context.as_bytes(), b"test material"),
                blake3::derive_key(&context, b"test material")
            );
        }
    }
}
