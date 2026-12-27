use super::brutal::Rate;
use crate::{
    config::invalid,
    http_carrier::random_index,
    relay::Network,
    xwan::obfs::{Disguise, Obfs},
};
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, UdpPoller,
};
use serde_json::Value;
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::ReadBuf;

#[derive(Default, Clone)]
pub struct Options {
    obfs: Option<Obfs>,
    ports: Vec<(u16, u16)>,
    interval: (u64, u64),
    pub up: u64,
    pub down: u64,
    /// 网络断一会儿时不放弃连接（xwan）
    patient: bool,
}
fn text(v: Option<Value>) -> io::Result<String> {
    match v {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.trim().to_owned()),
        Some(Value::Number(n)) => Ok(n.to_string()),
        _ => Err(invalid("invalid QUIC node option")),
    }
}
pub(crate) fn bandwidth(s: &str) -> u64 {
    let n = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let Ok(number) = s[..n].parse::<f64>() else {
        return 0;
    };
    let unit = s[n..].trim();
    let rate = if unit.is_empty() {
        number * 125000.0
    } else {
        let value = unit.strip_suffix("ps").unwrap_or(unit);
        let Some(bit) = value.chars().last() else {
            return 0;
        };
        if !matches!(bit, 'B' | 'b') {
            return 0;
        }
        let k = match value[..value.len() - 1].to_ascii_lowercase().as_str() {
            "" => 1.0,
            "k" => 1e3,
            "m" => 1e6,
            "g" => 1e9,
            "t" => 1e12,
            _ => return 0,
        };
        number * k / if bit == 'b' { 8.0 } else { 1.0 }
    };
    if (1.0..1e15).contains(&rate) {
        rate.round() as u64
    } else {
        0
    }
}
impl Options {
    pub fn take(doc: &mut Value) -> io::Result<Self> {
        let patient = doc["type"] == "xwan";
        if !patient && !matches!(doc["type"].as_str(), Some("hy2" | "hysteria2")) {
            return Ok(Self::default());
        }
        let fields = doc.as_object_mut().ok_or(invalid("invalid QUIC node"))?;
        let mode = text(fields.remove("obfs"))?;
        let ps = fields.remove("obfs-password");
        let obfs = if mode.is_empty() {
            None
        } else {
            let password = ps
                .as_ref()
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(invalid("missing obfuscation password"))?;
            Some(Obfs::new(&mode, password, patient)?)
        };
        let up = bandwidth(&text(fields.remove("up"))?);
        let down = bandwidth(&text(fields.remove("down"))?);
        let raw = text(fields.remove("ports"))?;
        let interval = text(fields.remove("hop-interval"))?;
        let mut ranges = Vec::new();
        if !raw.is_empty() {
            for field in raw.split([',', '/']) {
                let (a, b) = field.split_once('-').unwrap_or((field, field));
                let port = |s: &str| {
                    s.trim()
                        .parse::<u16>()
                        .ok()
                        .filter(|p| *p > 0)
                        .ok_or(invalid("invalid port range"))
                };
                let (a, b) = (port(a)?, port(b)?);
                ranges.push((a.min(b), a.max(b)));
            }
        }
        ranges.sort_unstable();
        let mut ports: Vec<(u16, u16)> = Vec::new();
        for (a, b) in ranges {
            if let Some(last) = ports
                .last_mut()
                .filter(|last| a <= last.1.saturating_add(1))
            {
                last.1 = last.1.max(b);
            } else {
                ports.push((a, b));
            }
        }
        let interval = if interval.is_empty() || ports.is_empty() {
            (30, 30)
        } else {
            let (a, b) = interval.split_once('-').unwrap_or((&interval, &interval));
            let seconds = |v: &str| {
                v.trim()
                    .trim_end_matches('s')
                    .parse::<u32>()
                    .map(|n| u64::from(n.max(5)))
                    .map_err(|_| invalid("invalid hop interval"))
            };
            let (a, b) = (seconds(a)?, seconds(b)?);
            (a.min(b), a.max(b))
        };
        Ok(Self {
            obfs,
            ports,
            interval,
            up,
            down,
            patient,
        })
    }
    pub fn first_port(&self) -> Option<u16> {
        self.ports.first().map(|v| v.0)
    }
    pub fn choose(&self, fallback: u16) -> io::Result<u16> {
        if self.ports.is_empty() {
            return Ok(fallback);
        }
        let mut index = random_index(self.ports.iter().map(|(a, b)| usize::from(b - a) + 1).sum())?;
        for &(a, b) in &self.ports {
            let len = usize::from(b - a) + 1;
            if index < len {
                return Ok(a + index as u16);
            }
            index -= len;
        }
        Err(invalid("empty port list"))
    }
    pub(super) async fn socket(
        &self,
        net: &impl Network,
        cfg: &Arc<crate::config::Config>,
        parent: crate::config::Target,
        logical: SocketAddr,
        actual: u16,
        rate: Arc<Rate>,
        runtime: &super::io_worker::IoWorker,
        worked: bool,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let destination = SocketAddr::new(logical.ip(), actual);
        let (s, actual, bridge) = if matches!(parent, crate::config::Target::Direct) {
            let s = std::net::UdpSocket::bind(if logical.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })?;
            // Give a burst of QUIC packets room while the reactor is processing a
            // previous batch. Keep a larger system default and respect OS limits.
            let socket = socket2::SockRef::from(&s);
            if let Ok(current) = socket.recv_buffer_size() {
                for size in [4 << 20, 2 << 20, 1 << 20] {
                    if current >= size || socket.set_recv_buffer_size(size).is_ok() {
                        break;
                    }
                }
            }
            s.set_nonblocking(true)?;
            net.protect_to(crate::socket::handle(&s), logical.ip())?;
            if self.ports.is_empty() && self.obfs.is_none() && self.up == 0 {
                #[cfg(target_os="macos")]
                return super::macos::wrap(runtime,s);
                #[cfg(not(target_os="macos"))]
                return quinn::Runtime::wrap_udp_socket(runtime, s);
            }
            (s, destination, None)
        } else {
            let outer = crate::udp::packet_socket(cfg, parent, destination, net).await?;
            let (s, addr, task) = crate::quic_path::bridge(outer).await?;
            (s, addr, Some(task))
        };
        if let Some(obfs) = &self.obfs {
            // 一个 socket 只往一个地址发，换端口也是换 socket。发不出去就算了
            for greeting in obfs.greetings()? {
                let _ = if bridge.is_some() {
                    s.send(&greeting)
                } else {
                    s.send_to(&greeting, actual)
                };
            }
        }
        let udp = {
            let _entered = runtime.handle.enter();
            tokio::net::UdpSocket::from_std(s)?
        };
        Ok(Arc::new(Path {
            udp,
            logical,
            actual,
            bridge: bridge,
            obfs: self.obfs.clone().map(Disguise::new).transpose()?,
            rate,
            scratch: std::sync::Mutex::new(vec![0; 65535]),
            sealed: Default::default(),
            outage: self.patient.then(|| {
                Outage {
                    worked,
                    since: None,
                }
                .into()
            }),
        }))
    }
    pub(super) fn hop(
        &self,
        net: impl Network,
        cfg: std::sync::Weak<crate::config::Config>,
        parent: crate::config::Target,
        ep: quinn::Endpoint,
        logical: SocketAddr,
        rate: Arc<Rate>,
        runtime: Arc<super::io_worker::IoWorker>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if self.ports.is_empty() {
            return None;
        }
        let this = self.clone();
        Some(tokio::spawn(async move {
            loop {
                let (lo, hi) = this.interval;
                let Ok(jitter) = random_index((hi - lo) as usize + 1) else {
                    break;
                };
                tokio::time::sleep(Duration::from_secs(lo + jitter as u64)).await;
                let Some(cfg) = cfg.upgrade() else { break };
                if ep.open_connections() == 0 {
                    break;
                }
                let next = async {
                    let port = this.choose(logical.port())?;
                    let socket = this
                        .socket(
                            &net,
                            &cfg,
                            parent,
                            logical,
                            port,
                            rate.clone(),
                            &*runtime,
                            true,
                        )
                        .await?;
                    ep.rebind_abstract(socket)
                }
                .await;
                if let Err(e) = next {
                    crate::observe::log("warning", &format!("QUIC port hop: {e}"));
                }
            }
        }))
    }
}

struct Path {
    udp: tokio::net::UdpSocket,
    bridge: Option<Arc<crate::quic_path::Bridge>>,
    logical: SocketAddr,
    actual: SocketAddr,
    obfs: Option<Disguise>,
    rate: Arc<Rate>,
    scratch: std::sync::Mutex<Vec<u8>>,
    /// 混淆过、正要发出去的包
    sealed: std::sync::Mutex<Vec<u8>>,
    outage: Option<std::sync::Mutex<Outage>>,
}
/// quinn 遇到一次发送错误就放弃连接。用过的线路断一下不必这样：两秒以内只当是丢了包
struct Outage {
    /// 收到过包（端口跳跃换上的新 socket 算收到过）
    worked: bool,
    since: Option<Instant>,
}
impl Outage {
    fn ignore(&mut self) -> bool {
        self.worked
            && self.since.get_or_insert_with(Instant::now).elapsed() < Duration::from_secs(2)
    }
}
impl fmt::Debug for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicPath").finish_non_exhaustive()
    }
}
struct Poller {
    path: Arc<Path>,
    ready: Option<Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + Sync>>>,
}
impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QuicPathWritable")
    }
}
impl UdpPoller for Poller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.ready.is_none() {
            let p = self.path.clone();
            self.ready = Some(Box::pin(async move {
                if let Some(deadline) = p.rate.delay_until() {
                    tokio::time::sleep_until(deadline.into()).await;
                }
                p.udp.writable().await
            }));
        }
        let out = self.ready.as_mut().unwrap().as_mut().poll(cx);
        if out.is_ready() {
            self.ready = None
        }
        out
    }
}
impl AsyncUdpSocket for Path {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller {
            path: self,
            ready: None,
        })
    }
    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        if t.destination != self.logical
            || t.segment_size.is_some_and(|size| size < t.contents.len())
        {
            return Err(invalid(
                "unexpected QUIC datagram destination or segmentation",
            ));
        }
        if self.rate.delay_until().is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut sealed = self.sealed.lock().unwrap();
        let data = if let Some(obfs) = &self.obfs {
            obfs.seal(t.contents, &mut sealed)?;
            &sealed
        } else {
            t.contents
        };
        let sent = if self.bridge.is_some() {
            self.udp.try_send(data)
        } else {
            self.udp.try_send_to(data, self.actual)
        };
        if let Some(outage) = &self.outage {
            let mut outage = outage.lock().unwrap();
            match &sent {
                Ok(_) => outage.since = None,
                Err(e) if e.kind() != io::ErrorKind::WouldBlock && outage.ignore() => return Ok(()),
                Err(_) => {}
            }
        }
        self.rate.sent(sent?);
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // headroom for what the obfuscation adds, so that the end of a full datagram survives.
        let mut wire = self.scratch.lock().unwrap();
        for _ in 0..32 {
            let mut buf = ReadBuf::new(&mut wire);
            let remote = std::task::ready!(self.udp.poll_recv_from(cx, &mut buf))?;
            if remote != self.actual {
                continue;
            }
            let data = buf.filled_mut();
            let clear = if let Some(obfs) = &self.obfs {
                let Some(clear) = obfs.open(data) else {
                    continue;
                };
                clear
            } else {
                data
            };
            if clear.len() > bufs[0].len() {
                continue;
            }
            if let Some(outage) = &self.outage {
                outage.lock().unwrap().worked = true;
            }
            bufs[0][..clear.len()].copy_from_slice(clear);
            meta[0] = RecvMeta {
                addr: self.logical,
                len: clear.len(),
                stride: clear.len(),
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }
}
