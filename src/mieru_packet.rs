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
}
/// 在途上限：最老未确认段之后最多发出这么多段。服务端的乱序缓存只收确认号之后 1024 段以内，更远的会被丢掉。
const SEND_WINDOW: usize = 896;
const MIN_CWND: f64 = 16.;
/// 排队估计（段）不超过这个值时按慢启动加窗（每确认一段加一段，发送增益 2）。
const QUEUE_START: f64 = 8.;
/// 排队估计超过这个值，丢包按拥塞算。
const QUEUE_CONGESTED: f64 = 16.;
/// 排队估计超过这个值，不再加窗；介于两者之间每个往返加一段。
const QUEUE_HOLD: f64 = 32.;
/// 每次连发最多这么多段，之后按节奏匀速发。
const BURST: u32 = 3;

/// UDP 传输上传方向的重传与拥塞控制（只有累积确认，没有选择确认）。
/// - 重传计时只看最老的未确认段，到时只重发它，超时值翻倍退避；
/// - 确认号停在最老段上、而它发出已超过约一个往返仍没被确认，判丢、立即补（每段只快速补一次）；
///   补洞后确认号停在比那次重传更早发出的段上，那就是下一个洞，也立即补；
/// - 一个恢复期最多收一次窗（×0.7，不低于 16）。线路本身有随机丢包（主控会话体检均匀发约 0.5%，
///   12-13 夜里实测 cwnd 只有 20 时也丢到 3–5%），收窗救不了随机丢包、只会把速度压死：
///   只有排队变长、一期丢了在途的一成以上或连着两次超时才算拥塞；
/// - 加窗看排队：往返没比最小往返涨多少就倍增，涨起来了线性加，再涨就停；
///   只有累积确认、cwnd 一旦收小线性加回来太慢（往返 200ms，每秒才加 5 段）；
/// - 按 cwnd ÷ srtt × 增益匀速发（倍增时 2，平时 1.25），连发不超过 [`BURST`] 段：
///   整窗一次压出去会撑爆路径上的浅队列、成串丢包；
/// - 重传过的段不取往返样本（Karn）。
///
/// 以前每段各自计时、超时就整窗重发，cwnd 每次超时回到 16：3MB 上传服务端收到的段三成是重复的，
/// 只有约 220KB/s（主控会话 12-13 实测）。
struct Control {
    srtt: Option<f64>,
    rttvar: f64,
    min_rtt: f64,
    cwnd: f64,
    backoff: i32,
    /// 恢复期：确认号到这里才结束（进入时已发出的最高序号 + 1）。
    recover: Option<u32>,
    reduced: bool,
    holes: u32,
    /// 进入恢复期时在途的段数。
    span: u32,
    retx_at: Option<Instant>,
    /// 确认号卡住期间收到的重复确认数，约等于洞后面已经送达的段数。
    delivered: usize,
    /// 上次发新段是被 cwnd 挡住的（不是没数据、也不是在途到了上限）：只有这时才加窗，
    /// 否则补洞期间确认号一跳几百段，窗会越涨越大，下次补完洞按这个窗的速度连发。
    limited: bool,
    pace_at: Instant,
}
impl Control {
    fn new(now: Instant) -> Self {
        Self {
            srtt: None,
            rttvar: 0.,
            min_rtt: f64::MAX,
            cwnd: MIN_CWND,
            backoff: 0,
            recover: None,
            reduced: false,
            holes: 0,
            span: 0,
            retx_at: None,
            delivered: 0,
            limited: false,
            pace_at: now,
        }
    }
    fn sample(&mut self, d: Duration) {
        let s = d.as_secs_f64();
        self.min_rtt = self.min_rtt.min(s);
        if let Some(mean) = self.srtt {
            self.rttvar = self.rttvar * 0.75 + (mean - s).abs() * 0.25;
            self.srtt = Some(mean * 0.875 + s * 0.125);
        } else {
            self.srtt = Some(s);
            self.rttvar = s / 2.;
        }
    }
    fn rto(&self) -> Duration {
        let base = self
            .srtt
            .map_or(1.0, |s| (s * 1.5 + 4. * self.rttvar).max(0.2));
        Duration::from_secs_f64((base * 2f64.powi(self.backoff.min(6))).min(10.))
    }
    /// 估计路径上排着的段数：cwnd × (1 − 最小往返 ÷ 平滑往返)。
    fn queue(&self) -> f64 {
        self.srtt
            .map_or(0., |s| self.cwnd * (1. - self.min_rtt / s).max(0.))
    }
    /// 最老段发出 `sent` 之后，到 `now` 还没被确认算不算丢。门槛比重传计时短，丢包多半由确认发现、不等超时。
    fn lost(&self, sent: Instant, now: Instant) -> bool {
        self.retx_at.is_some_and(|at| sent < at)
            || self.srtt.is_some_and(|s| {
                now >= sent + Duration::from_secs_f64(s + (4. * self.rttvar).max(s / 8.))
            })
    }
    /// 在途估计：未确认段数减去洞后面已送达的。
    fn room(&self, outstanding: usize) -> bool {
        (outstanding.saturating_sub(self.delivered) as f64) < self.cwnd
    }
    /// 补一个洞 `hole`（`timeout`：重传计时到期）。`sent_end`：已发出的最高序号 + 1。
    fn on_loss(&mut self, hole: u32, sent_end: u32, timeout: bool, now: Instant) {
        if self.recover.is_none() {
            self.recover = Some(sent_end);
            self.reduced = false;
            self.holes = 0;
            self.span = sent_end - hole;
        }
        self.holes += 1;
        if timeout {
            self.backoff += 1;
        }
        // 连着第二次超时、一期丢了一成以上，或排队变长，才按拥塞收窗
        let congested = (timeout && self.backoff >= 2)
            || self.holes as f64 > (self.span as f64 * 0.1).max(2.)
            || self.queue() > QUEUE_CONGESTED;
        if !self.reduced && congested {
            self.cwnd = (self.cwnd * 0.7).max(MIN_CWND);
            self.reduced = true;
        }
        self.retx_at = Some(now);
        self.paced(now);
    }
    /// 确认号前进到 `ack`、确认了 `acked` 段。
    fn on_advance(&mut self, ack: u32, acked: usize, sample: Option<Duration>) {
        self.backoff = 0;
        // 前进的这几段里除了补上的洞，其余早就到了、已按重复确认算进 delivered
        self.delivered = self.delivered.saturating_sub(acked - 1);
        if let Some(d) = sample {
            self.sample(d);
        }
        if self.recover.is_some_and(|end| ack >= end) {
            self.recover = None;
        }
        if !self.limited || (self.recover.is_some() && self.reduced) {
            return;
        }
        let queue = self.queue();
        if queue <= QUEUE_START {
            self.cwnd += acked as f64;
        } else if queue <= QUEUE_HOLD {
            self.cwnd += acked as f64 / self.cwnd;
        }
        self.cwnd = self.cwnd.min(SEND_WINDOW as f64);
    }
    fn on_duplicate(&mut self, outstanding: usize) {
        self.delivered = (self.delivered + 1).min(outstanding.saturating_sub(1));
    }
    fn interval(&self) -> Duration {
        let gain = if self.queue() <= QUEUE_START {
            2.
        } else {
            1.25
        };
        self.srtt.map_or(Duration::ZERO, |s| {
            Duration::from_secs_f64(s / (self.cwnd * gain))
        })
    }
    /// 还没到下一个发送时刻就返回那个时刻。
    fn pace_wait(&self, now: Instant) -> Option<Instant> {
        (self.pace_at > now).then_some(self.pace_at)
    }
    fn paced(&mut self, now: Instant) {
        let step = self.interval();
        let floor = now.checked_sub(step * (BURST - 1)).unwrap_or(now);
        self.pace_at = self.pace_at.max(floor) + step;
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
    let mut sent = start;
    let mut received = start;
    let mut ack_due = None;
    let mut app_eof = false;
    let mut ctl = Control::new(start);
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
        let sent_end = pending.last_key_value().map_or(0, |(&seq, _)| seq + 1);
        if let Some(mut oldest) = pending.first_entry() {
            let hole = *oldest.key();
            let p = oldest.get_mut();
            if now >= p.sent + ctl.rto() {
                if p.count >= 20 {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                ctl.on_loss(hole, sent_end, true, now);
                wire.send(&p.segment, next_recv, free).await?;
                p.count = p.count.saturating_add(1);
                p.sent = now;
                sent = now;
            }
        }
        while !queued.is_empty()
            && peer_window > 0
            && pending.len() < SEND_WINDOW
            && ctl.room(pending.len())
        {
            if let Some(at) = ctl.pace_wait(now) {
                deadline = deadline.min(at);
                break;
            }
            let segment = queued.pop_front().unwrap();
            wire.send(&segment, next_recv, free).await?;
            ctl.paced(now);
            sent = now;
            pending.insert(
                segment.seq,
                Pending {
                    segment,
                    sent: now,
                    count: 1,
                },
            );
            peer_window -= 1;
        }
        ctl.limited = !queued.is_empty()
            && peer_window > 0
            && pending.len() < SEND_WINDOW
            && !ctl.room(pending.len());
        if let Some((_, oldest)) = pending.first_key_value() {
            deadline = deadline.min(oldest.sent + ctl.rto());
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
                        let outstanding = pending.len();
                        let mut sample = None;
                        while pending.first_key_value().is_some_and(|(&seq, _)| seq < packet.ack) {
                            let (seq, item) = pending.pop_first().unwrap();
                            // Karn：重传过的段不取样；排在补上的洞后面、早就到了的段也不取（样本会算上等洞的时间）
                            if seq + 1 == packet.ack
                                && item.count == 1
                                && ctl.retx_at.is_none_or(|at| item.sent > at)
                            {
                                sample = Some(received - item.sent);
                            }
                        }
                        let acked = outstanding - pending.len();
                        if acked > 0 {
                            ctl.on_advance(packet.ack, acked, sample);
                        } else if packet.kind == 9 && pending.first_key_value().is_some_and(|(&seq, _)| seq == packet.ack) {
                            ctl.on_duplicate(outstanding);
                        }
                        let sent_end = pending.last_key_value().map_or(0, |(&seq, _)| seq + 1);
                        if let Some(mut oldest) = pending.first_entry() {
                            let p = oldest.get_mut();
                            if p.segment.seq == packet.ack && p.count == 1 && ctl.lost(p.sent, received) {
                                ctl.on_loss(packet.ack, sent_end, false, received);
                                wire.send(&p.segment, next_recv, free).await?;
                                p.count = 2;
                                p.sent = received;
                                sent = received;
                            }
                        }
                        if packet.kind == 9 {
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
mod control_tests {
    use super::{Control, BURST, MIN_CWND};
    use tokio::time::{Duration, Instant};

    fn warmed(now: Instant, cwnd: f64) -> Control {
        let mut c = Control::new(now);
        c.sample(Duration::from_millis(160));
        c.rttvar = 0.002;
        c.cwnd = cwnd;
        c
    }
    /// 往返涨到 `ms`，让排队估计变长。
    fn queued(c: &mut Control, ms: u64) {
        for _ in 0..30 {
            c.sample(Duration::from_millis(ms));
        }
    }

    #[test]
    fn rto_backs_off_only_on_timeouts_and_resets_on_progress() {
        let now = Instant::now();
        let mut c = warmed(now, 64.);
        let base = c.rto();
        c.on_loss(90, 100, true, now);
        assert_eq!(c.rto(), base * 2);
        c.on_loss(90, 100, true, now);
        assert_eq!(c.rto(), base * 4);
        c.on_advance(91, 1, None);
        assert_eq!(c.rto(), base);
        // 快速补洞不退避
        c.on_loss(91, 100, false, now);
        assert_eq!(c.rto(), base);
    }

    #[test]
    fn random_loss_keeps_window_heavy_loss_shrinks_once_per_epoch() {
        let now = Instant::now();
        let mut c = warmed(now, 100.);
        // 在途 100 段里丢 10 段（一成）以内都当随机丢包
        for _ in 0..10 {
            c.on_loss(100, 200, false, now);
        }
        assert_eq!(c.cwnd, 100.);
        c.on_loss(100, 200, false, now);
        assert_eq!(c.cwnd, 70.);
        for _ in 0..20 {
            c.on_loss(100, 200, false, now);
        }
        assert_eq!(c.cwnd, 70.);
        // 恢复期结束；单次超时不收，连着第二次才收
        c.on_advance(200, 1, None);
        assert!(c.recover.is_none());
        c.on_loss(200, 300, true, now);
        assert_eq!(c.cwnd, 70.);
        c.on_loss(200, 300, true, now);
        assert_eq!(c.cwnd, 49.);
        let mut small = warmed(now, 20.);
        small.on_loss(0, 20, true, now);
        small.on_loss(0, 20, true, now);
        assert_eq!(small.cwnd, MIN_CWND);
    }

    #[test]
    fn queueing_loss_counts_as_congestion() {
        let now = Instant::now();
        let mut c = warmed(now, 100.);
        // 往返从 160ms 涨到约 250ms：排队约 35 段
        queued(&mut c, 250);
        c.on_loss(100, 200, false, now);
        assert_eq!(c.cwnd, 70.);
    }

    #[test]
    fn window_grows_by_queue_and_only_when_it_was_the_limit() {
        let now = Instant::now();
        let mut c = warmed(now, 100.);
        c.on_advance(1, 10, None);
        assert_eq!(c.cwnd, 100., "没被 cwnd 挡住不加窗");
        c.limited = true;
        c.on_advance(11, 10, None);
        assert_eq!(c.cwnd, 110., "没排队：倍增");
        queued(&mut c, 180);
        c.on_advance(21, 11, None);
        // 排队十来段：每确认一窗加一段
        assert!((c.cwnd - 110.1).abs() < 1e-9, "{}", c.cwnd);
        queued(&mut c, 300);
        let before = c.cwnd;
        c.on_advance(32, 10, None);
        assert_eq!(c.cwnd, before, "排队太长：不加");
    }

    #[test]
    fn lost_after_a_round_trip_or_behind_a_later_retransmit() {
        let t0 = Instant::now();
        let mut c = warmed(t0, 64.);
        // 门槛 = srtt + max(4 × rttvar, srtt ÷ 8) = 180ms，比重传计时（约 248ms）短
        assert!(!c.lost(t0, t0 + Duration::from_millis(175)));
        assert!(c.lost(t0, t0 + Duration::from_millis(185)));
        assert!(c.rto() > Duration::from_millis(240));
        let t1 = t0 + Duration::from_millis(50);
        c.on_loss(0, 100, false, t1);
        // 补洞后确认号停在比那次重传更早发出的段上：立即判丢
        assert!(c.lost(
            t0 + Duration::from_millis(10),
            t1 + Duration::from_millis(1)
        ));
        assert!(!c.lost(t1 + Duration::from_millis(1), t1 + Duration::from_millis(2)));
    }

    #[test]
    fn duplicates_free_room_and_are_spent_on_advance() {
        let now = Instant::now();
        let mut c = warmed(now, 16.);
        assert!(!c.room(16));
        for _ in 0..5 {
            c.on_duplicate(16);
        }
        assert!(c.room(20));
        assert!(!c.room(21));
        // 补上洞、确认号前进 4 段：其中 3 段早已按重复确认算过
        c.on_advance(10, 4, None);
        assert_eq!(c.delivered, 2);
    }

    #[test]
    fn pacing_allows_a_short_burst_then_spaces_segments() {
        let now = Instant::now();
        let mut c = warmed(now, 100.);
        // 没排队时增益 2：间隔 = 160ms ÷ 200
        assert_eq!(c.interval(), Duration::from_secs_f64(0.16 / 200.));
        // 闲了一阵之后最多连发 BURST 段，之后每隔一个间隔发一段
        let later = now + c.interval() * 10;
        let mut burst = 0;
        while c.pace_wait(later).is_none() {
            c.paced(later);
            burst += 1;
        }
        assert_eq!(burst, BURST);
        assert_eq!(c.pace_wait(later), Some(later + c.interval()));
        // 排队起来之后增益 1.25
        queued(&mut c, 200);
        let srtt = c.srtt.unwrap();
        assert_eq!(c.interval(), Duration::from_secs_f64(srtt / 125.));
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
