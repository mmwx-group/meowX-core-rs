//! Mieru reliable sessions over a connected UDP socket. Both the command and
//! application bytes use the same cumulative sequence space in each direction.
use super::{random, response_len, seconds};
use crate::{
    config::{invalid, Config, Proxy},
    nat::Flow,
    observe::Metered,
    relay::{Command, Network},
    udp::PacketSocket,
    udp_batch::{Batch, RECEIVE_BUFFER},
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};

const MTU: usize = 1400;
const MSS: usize = MTU - 88;
const SEND_WINDOW: usize = 128;
const RECEIVE_WINDOW: usize = 4096;
const APP_WRITE_SIZE: usize = 64 * 1024;
struct Segment {
    kind: u8,
    seq: u32,
    fragment: u8,
    bytes: Vec<u8>,
}
impl Segment {
    fn new(kind: u8, seq: u32, bytes: Vec<u8>) -> Self {
        Self {
            kind,
            seq,
            fragment: 0,
            bytes,
        }
    }
}
struct Received {
    kind: u8,
    seq: u32,
    ack: u32,
    window: u16,
    status: u8,
    bytes: Vec<u8>,
}
struct Wire<'a> {
    socket: PacketSocket,
    cipher: XChaCha20Poly1305,
    user: &'a str,
    id: u32,
}
impl Wire<'_> {
    async fn recv(&self, batch: &mut Batch) -> io::Result<()> {
        match &self.socket {
            PacketSocket::Direct(socket) => batch.recv(socket).await,
            PacketSocket::Via { incoming, .. } => {
                let mut incoming = incoming.lock().await;
                batch.recv_queued(&mut incoming).await
            }
        }
    }

    async fn send(&self, seg: &Segment, ack: u32, window: usize) -> io::Result<()> {
        let mut nonce = [0u8; 24];
        random(&mut nonce)?;
        let hint = Sha256::new()
            .chain_update(self.user)
            .chain_update(&nonce[..16])
            .finalize();
        nonce[20..].copy_from_slice(&hint[..4]);
        let mut pad = [0; 255];
        random(&mut pad)?;
        let room = (MSS - seg.bytes.len()).min(255);
        let prefix = if seg.kind <= 5 {
            0
        } else {
            usize::from(pad[0]) % (room + 1)
        };
        let suffix = usize::from(pad[1]) % (room - prefix + 1);
        let mut meta = [0; 32];
        meta[0] = seg.kind;
        meta[2..6].copy_from_slice(&((seconds()? / 60) as u32).to_be_bytes());
        meta[6..10].copy_from_slice(&self.id.to_be_bytes());
        meta[10..14].copy_from_slice(&seg.seq.to_be_bytes());
        let len = (seg.bytes.len() as u16).to_be_bytes();
        if seg.kind <= 5 {
            meta[15..17].copy_from_slice(&len);
            meta[17] = suffix as u8;
        } else {
            meta[14..18].copy_from_slice(&ack.to_be_bytes());
            meta[18..20].copy_from_slice(&(window as u16).to_be_bytes());
            meta[20] = seg.fragment;
            meta[21] = prefix as u8;
            meta[22..24].copy_from_slice(&len);
            meta[24] = suffix as u8;
        }
        let mut packet = nonce.to_vec();
        let nonce = XNonce::from_slice(&nonce);
        let seal = |plain: &[u8]| {
            self.cipher
                .encrypt(nonce, plain)
                .map_err(|_| invalid("Mieru packet encryption failed"))
        };
        packet.extend(seal(&meta)?);
        packet.extend_from_slice(&pad[..prefix]);
        if !seg.bytes.is_empty() {
            packet.extend(seal(&seg.bytes)?);
        }
        packet.extend_from_slice(&pad[prefix..prefix + suffix]);
        self.socket.send(&packet).await?;
        Ok(())
    }
    fn open(&self, wire: &[u8]) -> Option<Received> {
        let nonce = XNonce::from_slice(wire.get(..24)?);
        let m = self.cipher.decrypt(nonce, wire.get(24..72)?).ok()?;
        let u32at = |i: usize| u32::from_be_bytes(m[i..i + 4].try_into().unwrap());
        let u16at = |i: usize| u16::from_be_bytes([m[i], m[i + 1]]);
        if u32at(6) != self.id || u32at(2).abs_diff((seconds().ok()? / 60) as u32) > 2 {
            return None;
        }
        let (prefix, len, suffix) = match m[0] {
            3..=5 if u16at(15) <= 1024 => (0, usize::from(u16at(15)), usize::from(m[17])),
            7 | 9 | 11 => (
                usize::from(m[21]),
                usize::from(u16at(22)),
                usize::from(m[24]),
            ),
            _ => return None,
        };
        let start = 72 + prefix;
        let end = start + len + if len > 0 { 16 } else { 0 };
        if end + suffix != wire.len() {
            return None;
        }
        let bytes = if len > 0 {
            self.cipher.decrypt(nonce, &wire[start..end]).ok()?
        } else {
            Vec::new()
        };
        Some(Received {
            kind: m[0],
            seq: u32at(10),
            ack: u32at(14),
            window: u16at(18),
            status: m[14],
            bytes,
        })
    }
}
struct Pending {
    segment: Segment,
    sent: Instant,
    count: u8,
    duplicates: u8,
}
struct Rtt {
    mean: Option<f64>,
    spread: f64,
}
impl Rtt {
    fn sample(&mut self, d: Duration) {
        let s = d.as_secs_f64();
        if let Some(mean) = self.mean {
            self.spread = self.spread * 0.75 + (mean - s).abs() * 0.25;
            self.mean = Some(mean * 0.875 + s * 0.125);
        } else {
            self.mean = Some(s);
            self.spread = s / 2.;
        }
    }
    fn after(&self, count: u8) -> Duration {
        let rto = self
            .mean
            .map_or(2.0, |s| 1.5 * (s + (4. * self.spread).max(0.010) + 0.001));
        Duration::from_secs_f64((rto * 1.5f64.powi(i32::from(count))).min(10.))
    }
}
pub(crate) async fn relay(
    mut app: Metered,
    node: &Proxy,
    cfg: &Arc<Config>,
    net: &impl Network,
    flow: Flow,
    command: Command<'_>,
) -> io::Result<()> {
    let socket = crate::udp::node_socket(cfg, node, net).await?;
    if let PacketSocket::Direct(socket) = &socket {
        // Socket buffer limits are host-specific. Keep working at the available size.
        let _ = socket2::SockRef::from(socket).set_recv_buffer_size(RECEIVE_BUFFER);
    }
    let user = node
        .username
        .as_deref()
        .ok_or(invalid("missing Mieru user"))?;
    let key = super::session_key(
        user,
        node.password
            .as_deref()
            .ok_or(invalid("missing Mieru password"))?,
    )?;
    let mut id = [0; 4];
    random(&mut id)?;
    let wire = Wire {
        socket,
        cipher: XChaCha20Poly1305::new((&key).into()),
        user,
        id: u32::from_ne_bytes(id).max(1),
    };
    let mut socks = vec![5, 1, 0];
    match command {
        Command::MuxCarrier => socks.extend(crate::datagram::socks_address(
            flow.dst,
            Some(crate::smux::HOST),
        )?),
        Command::Tcp(name) => socks.extend(crate::datagram::socks_address(flow.dst, name)?),
        Command::Udp(..) => {
            socks[1] = 3;
            socks.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]);
        }
    }
    let start = Instant::now();
    let mut pending = BTreeMap::<u32, Pending>::new();
    let mut queued = VecDeque::from([Segment::new(2, 0, socks)]);
    let mut reorder = BTreeMap::<u32, Vec<u8>>::new();
    let mut greeting = Some(Vec::new());
    let mut next_recv = 0u32;
    let mut next_send = 1u32;
    let mut peer_window = 16usize;
    let mut cwnd = 16usize;
    let mut sent = start;
    let mut received = start;
    let mut ack_due = None;
    let mut app_eof = false;
    let mut rtt = Rtt {
        mean: None,
        spread: 0.0,
    };
    let mut datagrams = Batch::new();
    let mut download = Vec::new();
    let mut input = vec![0; 32768];
    loop {
        let now = Instant::now();
        let free = RECEIVE_WINDOW - reorder.len();
        let mut deadline = if greeting.is_some() {
            start + Duration::from_secs(10)
        } else {
            received + Duration::from_secs(60)
        };
        if deadline <= now {
            return Err(io::ErrorKind::TimedOut.into());
        }
        for p in pending.values_mut() {
            let due = p.sent + rtt.after(p.count);
            if now >= due || p.duplicates >= 3 {
                if p.count >= 20 {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                cwnd = if now >= due {
                    16
                } else {
                    (cwnd * 7 / 10).max(16)
                };
                wire.send(&p.segment, next_recv, free).await?;
                p.count += 1;
                p.duplicates = 0;
                p.sent = now;
                sent = now;
            }
            deadline = deadline.min(p.sent + rtt.after(p.count));
        }
        while pending.len() < cwnd.min(SEND_WINDOW - 1) && peer_window > 0 {
            let Some(segment) = queued.pop_front() else {
                break;
            };
            wire.send(&segment, next_recv, free).await?;
            sent = now;
            pending.insert(
                segment.seq,
                Pending {
                    segment,
                    sent: now,
                    count: 1,
                    duplicates: 0,
                },
            );
            peer_window -= 1;
            deadline = deadline.min(now + rtt.after(1));
        }
        if app_eof && pending.is_empty() && queued.is_empty() {
            wire.send(&Segment::new(4, next_send, vec![]), next_recv, free)
                .await?;
            return app.shutdown().await;
        }
        let heartbeat = sent + Duration::from_secs(15);
        if ack_due.is_some_and(|time| time <= now) || (greeting.is_none() && heartbeat <= now) {
            wire.send(&Segment::new(8, next_send - 1, vec![]), next_recv, free)
                .await?;
            ack_due = None;
            sent = now;
        }
        if let Some(ack) = ack_due {
            deadline = deadline.min(ack);
        }
        if greeting.is_none() {
            deadline = deadline.min(sent + Duration::from_secs(15));
        }
        tokio::select! {
            read=app.read(&mut input), if !app_eof && greeting.is_none() && queued.len()<32 => {
                let n=read?;
                if n==0 {app_eof=true;continue;}
                let count=n.div_ceil(MSS);
                for (i,part) in input[..n].chunks(MSS).enumerate(){
                    queued.push_back(Segment{kind:6,seq:next_send,fragment:(count-1-i) as u8,bytes:part.to_vec()});
                    next_send=next_send.checked_add(1).ok_or(invalid("Mieru session exhausted"))?;
                }
            }
            result=wire.recv(&mut datagrams) => {
                result?;
                while let Some(datagram) = datagrams.pop() {
                    let Some(packet) = wire.open(datagram) else { continue; };
                    received = Instant::now();
                    if packet.kind <= 5 && packet.status != 0 {
                        return Err(invalid("Mieru server rejected session"));
                    }
                    if packet.kind == 11 {
                        return Err(invalid("unsupported Mieru low-entropy packet"));
                    }
                    if packet.kind == 4 || packet.kind == 5 {
                        if !download.is_empty() {
                            app.write_all(&download).await?;
                        }
                        if packet.kind == 4 {
                            wire.send(&Segment::new(5, next_send, vec![]), next_recv, free).await?;
                        }
                        return app.shutdown().await;
                    }
                    if packet.kind == 7 || packet.kind == 9 {
                        if packet.ack > next_send {
                            continue;
                        }
                        peer_window = usize::from(packet.window).min(SEND_WINDOW);
                        while pending.first_key_value().is_some_and(|(&seq, _)| seq < packet.ack) {
                            let (_, item) = pending.pop_first().unwrap();
                            rtt.sample(received - item.sent);
                            cwnd = (cwnd + 1).min(SEND_WINDOW);
                        }
                        if packet.kind == 9 {
                            if let Some(p) = pending.get_mut(&packet.ack) {
                                p.duplicates = p.duplicates.saturating_add(1);
                            }
                            continue;
                        }
                    }
                    ack_due.get_or_insert(received + Duration::from_millis(1));
                    if packet.seq < next_recv || packet.seq - next_recv >= RECEIVE_WINDOW as u32 {
                        continue;
                    }
                    reorder.entry(packet.seq).or_insert(packet.bytes);
                    while let Some(bytes) = reorder.remove(&next_recv) {
                        next_recv = next_recv.checked_add(1).ok_or(invalid("Mieru peer sequence exhausted"))?;
                        if let Some(first) = &mut greeting {
                            first.extend_from_slice(&bytes);
                            if let Some(size) = response_len(first)? {
                                download.extend_from_slice(&first[size..]);
                                greeting = None;
                            }
                        } else {
                            download.extend_from_slice(&bytes);
                        }
                        if download.len() >= APP_WRITE_SIZE {
                            app.write_all(&download).await?;
                            download.clear();
                        }
                    }
                }
                if !download.is_empty() {
                    app.write_all(&download).await?;
                    download.clear();
                }
            }
            _=tokio::time::sleep_until(deadline)=>{}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    /// 上游 issue #329（官方客户端 v3.40.0 修）：官方 mita ≤3.39 可能把数据排在 openSessionResponse 前面发，
    /// 数据占掉前面的序号与初始窗口，应答要等数据被确认才发得出来。客户端在收到应答之前也得确认数据，
    /// 否则两边互等到握手超时。这里的假服务端就按这个时序来：先发数据（seq 0 起，开头是隧道内的 SOCKS5 应答），
    /// 等客户端把它们全确认了才发应答（排在数据后面的序号），再发一段尾巴。
    #[tokio::test]
    async fn data_ahead_of_the_open_response_is_acknowledged() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = serde_json::json!({
            "proxies": [{"name":"exit", "type":"mieru", "transport":"UDP", "username":"test", "password":"test",
                "server":"127.0.0.1", "port":server.local_addr().unwrap().port()}],
            "rules": ["MATCH,exit"]
        });
        let cfg = Arc::new(Config::parse(&serde_json::to_vec(&config).unwrap()).unwrap());
        let flow = Flow {
            src: "127.0.0.1:12345".parse().unwrap(),
            dst: "192.0.2.10:80".parse().unwrap(),
        };
        let (mut app, relay) = tokio::io::duplex(1 << 20);
        let client = tokio::spawn({
            let cfg = cfg.clone();
            async move {
                crate::relay::forward(
                    Metered::hop(relay), flow, &cfg, &crate::ingress::SystemNet,
                    cfg.target("exit").unwrap(), Command::Tcp(None), Vec::new(),
                )
                .await
            }
        });

        let cipher = XChaCha20Poly1305::new((&super::super::session_key("test", "test").unwrap()).into());
        let wait = Duration::from_secs(5);
        let mut packet = [0; 2048];
        let (n, peer) = tokio::time::timeout(wait, server.recv_from(&mut packet)).await.unwrap().unwrap();
        assert!(n >= 72);
        let meta = cipher.decrypt(XNonce::from_slice(&packet[..24]), &packet[24..72]).unwrap();
        assert_eq!((meta[0], &meta[10..14]), (2, &[0u8; 4][..])); // openSessionRequest, seq 0
        let id = u32::from_be_bytes(meta[6..10].try_into().unwrap());
        server.connect(peer).await.unwrap();
        let wire = Wire { socket: PacketSocket::Direct(server), cipher, user: "test", id };
        let PacketSocket::Direct(socket) = &wire.socket else { unreachable!() };

        // 一个初始窗口（16 段）的数据抢在应答前面
        let banner: Vec<u8> = (0..MSS * 15 + 100).map(|i| (i * 31 + 5) as u8).collect();
        let mut stream = vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        stream.extend_from_slice(&banner);
        let count = stream.chunks(MSS).count() as u32;
        for (seq, part) in stream.chunks(MSS).enumerate() {
            let segment = Segment { kind: 7, seq: seq as u32, fragment: 0, bytes: part.to_vec() };
            wire.send(&segment, 1, 256).await.unwrap();
        }
        // 应答还没发：客户端必须已经在确认数据
        loop {
            let n = tokio::time::timeout(wait, socket.recv(&mut packet))
                .await
                .expect("client never acknowledged data sent ahead of the open response")
                .unwrap();
            let meta = wire.cipher.decrypt(XNonce::from_slice(&packet[..24]), &packet[24..72]).unwrap();
            assert!(n >= 72);
            if matches!(meta[0], 6 | 8) && u32::from_be_bytes(meta[14..18].try_into().unwrap()) >= count {
                break;
            }
        }
        wire.send(&Segment::new(3, count, vec![]), 0, 0).await.unwrap();
        wire.send(&Segment { kind: 7, seq: count + 1, fragment: 0, bytes: b"tail".to_vec() }, 1, 256).await.unwrap();

        let mut got = vec![0; banner.len() + 4];
        tokio::time::timeout(wait, app.read_exact(&mut got)).await.unwrap().unwrap();
        assert_eq!(&got[..banner.len()], &banner[..]);
        assert_eq!(&got[banner.len()..], b"tail");
        client.abort();
    }
}
