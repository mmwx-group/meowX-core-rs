//! Mieru reliable sessions over a connected UDP socket. Both the command and
//! application bytes use the same cumulative sequence space in each direction.
use super::{random, response_len, seconds, timestamp_ok};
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
        if u32at(6) != self.id || !timestamp_ok(u32at(2), (seconds().ok()? / 60) as u32) {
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
/// 这一段现在该不该重传，以及是不是快速重传（`Some(true)`）。
/// 超时：距上次发出已过重传时限。快速重传：累计 3 个重复确认，但**只对还没重传过的段、只一次**（同 mieru 规格的
/// 早重传）——以前每 3 个重复确认就重传一次、且都算进 20 次的重传上限：路径上掉包时对端不断回同一个确认，同一段几秒内
/// 就被重传满 20 次、整个会话按超时放弃，UDP 传输上传大块数据（3MB）常常在 1–2MB 处断开（主控会话 12-12 实测）。
fn retransmit_due(now: Instant, due: Instant, count: u8, duplicates: u8) -> Option<bool> {
    if now >= due {
        Some(false)
    } else if duplicates >= 3 && count == 1 {
        Some(true)
    } else {
        None
    }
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
            if let Some(fast) = retransmit_due(now, due, p.count, p.duplicates) {
                if p.count >= 20 {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                cwnd = if fast { (cwnd * 7 / 10).max(16) } else { 16 };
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
mod retransmit_tests {
    use super::retransmit_due;
    use tokio::time::{Duration, Instant};

    #[test]
    fn fast_retransmit_only_once_and_only_for_segments_sent_once() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        // 超时：不论重复确认多少
        assert_eq!(retransmit_due(now, now, 1, 0), Some(false));
        assert_eq!(retransmit_due(later, now, 7, 9), Some(false));
        // 首发段攒够 3 个重复确认：快速重传
        assert_eq!(retransmit_due(now, later, 1, 3), Some(true));
        assert_eq!(retransmit_due(now, later, 1, 2), None);
        // 已经重传过的段再来多少重复确认也不快速重传，等超时
        assert_eq!(retransmit_due(now, later, 2, 3), None);
        assert_eq!(retransmit_due(now, later, 19, 200), None);
    }
}
