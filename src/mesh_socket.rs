//! Mixed-mode outbounds can open an IP tunnel without installing an OS adapter.
//! A peer is shared by active flows, with one authenticated WireGuard session.
use crate::{
    config::{invalid, Config, Kind},
    ingress::SystemNet,
    nat::Flow,
};
use netstack_smoltcp::smoltcp::{
    iface::{Config as IfConfig, Interface, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp,
    time::Instant as Tick,
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, LazyLock, Mutex, Weak},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
    task::JoinSet,
};
const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const RX_BATCH: usize = 32;
const WG_TCP_QUEUE: usize = 512;
type Clients = Arc<Mutex<HashMap<(u16, bool), mpsc::Sender<Vec<u8>>>>>;
struct Peer {
    tx: mpsc::Sender<Vec<u8>>,
    clients: Clients,
    _tasks: JoinSet<()>,
    #[cfg(any(windows, target_os = "linux", test))]
    worker: tokio::task::AbortHandle,
    inbound: bool,
    stopped: std::sync::atomic::AtomicBool,
}
type Pool = HashMap<(usize, usize), Weak<Peer>>;
static POOL: LazyLock<Mutex<Pool>> = LazyLock::new(Default::default);
fn peer(cfg: &Arc<Config>, index: usize, inbound: bool) -> Arc<Peer> {
    let mut pool = POOL.lock().unwrap();
    pool.retain(|_, p| p.strong_count() > 0);
    let key = (Arc::as_ptr(cfg) as usize, index);
    if let Some(p) = pool.get(&key).and_then(Weak::upgrade).filter(|p| {
        !p.tx.is_closed()
            && !p.stopped.load(std::sync::atomic::Ordering::Acquire)
            && (!inbound || p.inbound)
    }) {
        return p;
    }
    let (tx, wire) = mpsc::channel(128);
    let (back, mut rx) = mpsc::channel(128);
    let cfg = cfg.clone();
    let mut tasks = JoinSet::new();
    let _worker = tasks.spawn(async move {
        let net = Arc::new(SystemNet);
        if cfg.proxies[index].kind == Kind::Tailscale {
            crate::tailscale::run(wire, back, index, LOCAL, cfg, net, inbound).await;
        } else if let Err(e) = crate::wireguard::run_peer(wire, back, index, LOCAL, cfg, net).await
        {
            crate::observe::log("warning", &e.to_string());
        }
    });
    let clients: Clients = Default::default();
    let dispatch = clients.clone();
    tasks.spawn(async move {
        let mut batch = Vec::with_capacity(RX_BATCH);
        while rx.recv_many(&mut batch, RX_BATCH).await != 0 {
            let clients = dispatch.lock().unwrap();
            for p in batch.drain(..) {
                let Some((flow, udp, _, _)) = crate::wireguard::endpoints(&p) else {
                    continue;
                };
                if flow.dst.ip() == std::net::IpAddr::V4(LOCAL)
                    || flow.dst.ip() == std::net::IpAddr::V6(crate::wireguard::LOCAL6)
                {
                    if let Some(ch) = clients.get(&(flow.dst.port(), udp)) {
                        let _ = ch.try_send(p);
                    }
                }
            }
        }
    });
    let p = Arc::new(Peer {
        tx,
        clients,
        _tasks: tasks,
        #[cfg(any(windows, target_os = "linux", test))]
        worker: _worker,
        stopped: Default::default(),
        inbound,
    });
    pool.insert(key, Arc::downgrade(&p));
    p
}
/// Keep requested mixed-mode sessions online between flows. Inbound listeners also
/// need a session before the first status query or outbound connection.
#[cfg(any(target_os = "linux", windows, test))]
#[derive(Default)]
pub(crate) struct MixedMeshSessions(HashMap<String, Arc<Peer>>);

#[cfg(any(target_os = "linux", windows, test))]
impl MixedMeshSessions {
    pub fn replace(&mut self, cfg: &Arc<Config>, enabled: bool) {
        let mut next = HashMap::new();
        if enabled {
            let _entered = crate::control::RT.enter();
            for (i, proxy) in cfg.proxies.iter().enumerate() {
                let Some(node) = &proxy.tailscale else { continue };
                if node.accept_inbound || self.0.contains_key(&proxy.name) {
                    next.insert(proxy.name.clone(), peer(cfg, i, node.accept_inbound));
                }
            }
        }
        for (name, old) in self.0.drain() {
            if !next.get(&name).is_some_and(|p| Arc::ptr_eq(p, &old)) {
                old.stopped
                    .store(true, std::sync::atomic::Ordering::Release);
                old.worker.abort();
            }
        }
        self.0 = next;
    }

    pub fn wake(&mut self, cfg: &Arc<Config>, index: usize) {
        let proxy = &cfg.proxies[index];
        if let Some(node) = &proxy.tailscale {
            let _entered = crate::control::RT.enter();
            self.0.insert(proxy.name.clone(), peer(cfg, index, node.accept_inbound));
        }
    }
}

#[cfg(any(target_os = "linux", windows, test))]
impl Drop for MixedMeshSessions {
    fn drop(&mut self) {
        for p in self.0.values() {
            p.stopped.store(true, std::sync::atomic::Ordering::Release);
            p.worker.abort();
        }
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn status_wakes_only_the_requested_outbound_and_owns_it_until_stopped() {
        let raw = json!({"proxies":[
            {"name":"喵窝","type":"tailscale","control-url":"http://127.0.0.1:1"},
            {"name":"other","type":"tailscale","control-url":"http://127.0.0.1:1"}
        ],"rules":["MATCH,DIRECT"]});
        let config = || Arc::new(Config::parse(raw.to_string().as_bytes()).unwrap());
        let first = config();
        let mut sessions = MixedMeshSessions::default();
        sessions.replace(&first, true);
        assert!(sessions.0.is_empty());
        sessions.wake(&first, 0);
        let peer = sessions.0["喵窝"].clone();
        assert!(!peer.inbound);
        sessions.wake(&first, 0);
        assert!(Arc::ptr_eq(&sessions.0["喵窝"], &peer));
        assert!(!sessions.0.contains_key("other"));
        let second = config();
        sessions.replace(&second, true);
        assert!(peer.stopped.load(std::sync::atomic::Ordering::Acquire));
        let reloaded = sessions.0["喵窝"].clone();
        assert!(!reloaded.inbound);
        assert!(!sessions.0.contains_key("other"));
        sessions.replace(&second, false);
        assert!(sessions.0.is_empty());
        assert!(reloaded.stopped.load(std::sync::atomic::Ordering::Acquire));
    }
}

struct Port {
    p: Arc<Peer>,
    num: u16,
    udp: bool,
}
impl Drop for Port {
    fn drop(&mut self) {
        self.p.clients.lock().unwrap().remove(&(self.num, self.udp));
    }
}
fn allocate(
    cfg: &Arc<Config>,
    index: usize,
    udp: bool,
) -> io::Result<(Port, mpsc::Receiver<Vec<u8>>)> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static PORT: AtomicU32 = AtomicU32::new(0);
    let p = peer(cfg, index, false);
    let mut clients = p.clients.lock().unwrap();
    if clients.len() >= 1024 {
        return Err(invalid("too many mesh flows"));
    }
    let num = loop {
        let n = (PORT.fetch_add(1, Ordering::Relaxed) % 49152 + 16384) as u16;
        if !clients.contains_key(&(n, udp)) {
            break n;
        }
    };
    let capacity = if !udp && cfg.proxies[index].kind == Kind::Wireguard {
        WG_TCP_QUEUE
    } else {
        64
    };
    let (tx, rx) = mpsc::channel(capacity);
    clients.insert((num, udp), tx);
    drop(clients);
    Ok((Port { p, num, udp }, rx))
}
struct Packet(Vec<u8>);
impl RxToken for Packet {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
struct Out<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for Out<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut p = vec![0; len];
        let r = f(&mut p);
        self.0.push_back(p);
        r
    }
}
struct Link {
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
    mtu: usize,
}
impl Device for Link {
    type RxToken<'a> = Packet;
    type TxToken<'a> = Out<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
    fn receive(&mut self, _: Tick) -> Option<(Packet, Out<'_>)> {
        Some((Packet(self.incoming.pop_front()?), Out(&mut self.outgoing)))
    }
    fn transmit(&mut self, _: Tick) -> Option<Out<'_>> {
        Some(Out(&mut self.outgoing))
    }
}
pub async fn tcp(
    cfg: &Arc<Config>,
    index: usize,
    dst: std::net::SocketAddr,
) -> io::Result<(crate::transport::BoxStream, Box<dyn Send + Sync>)> {
    let mtu = cfg.proxies[index]
        .wg
        .as_ref()
        .map_or(1280, |wg| usize::from(wg.mtu));
    let (port, rx) = allocate(cfg, index, false)?;
    let (app, pipe) = tokio::io::duplex(65536);
    let (ready, wait) = oneshot::channel();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let local = if dst.is_ipv4() {
            LOCAL.into()
        } else {
            crate::wireguard::LOCAL6.into()
        };
        let _ = drive(
            pipe,
            rx,
            &port.p.tx,
            mtu,
            Mode::Connect(dst, port.num, ready),
            local,
        )
        .await;
    });
    tokio::time::timeout(Duration::from_secs(10), wait)
        .await?
        .map_err(|_| invalid("mesh TCP connection closed"))?;
    Ok((Box::new(app), Box::new(tasks)))
}
enum Mode {
    Connect(std::net::SocketAddr, u16, oneshot::Sender<()>),
    Listen(u16),
}

fn interface(mtu: usize, local: std::net::IpAddr) -> io::Result<(Interface, Link)> {
    let mut dev = Link {
        incoming: Default::default(),
        outgoing: Default::default(),
        mtu,
    };
    let mut cfg = IfConfig::new(HardwareAddress::Ip);
    let mut seed = [0; 8];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
        .map_err(|_| invalid("random seed unavailable"))?;
    cfg.random_seed = u64::from_ne_bytes(seed);
    let mut iface = Interface::new(cfg, &mut dev, Tick::now());
    iface.update_ip_addrs(|ips| {
        ips.push(IpCidr::new(IpAddress::from(local), 0)).unwrap();
    });
    Ok((iface, dev))
}

pub(crate) async fn accept_tcp(
    app: tokio::net::TcpStream,
    dst: std::net::SocketAddr,
    rx: mpsc::Receiver<Vec<u8>>,
    tx: &mpsc::Sender<Vec<u8>>,
    mtu: usize,
) -> io::Result<()> {
    drive(app, rx, tx, mtu, Mode::Listen(dst.port()), dst.ip()).await
}

pub(crate) fn refuse_tcp(packet: Vec<u8>, dst: std::net::IpAddr, mtu: usize) -> Option<Vec<u8>> {
    let (mut iface, mut dev) = interface(mtu, dst).ok()?;
    dev.incoming.push_back(packet);
    iface.poll(Tick::now(), &mut dev, &mut SocketSet::new(vec![]));
    dev.outgoing.pop_front()
}

async fn drive(
    mut app: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    mut rx: mpsc::Receiver<Vec<u8>>,
    tx: &mpsc::Sender<Vec<u8>>,
    mtu: usize,
    mode: Mode,
    local: std::net::IpAddr,
) -> io::Result<()> {
    let (mut iface, mut dev) = interface(mtu, local)?;
    let mut sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 131072]),
        tcp::SocketBuffer::new(vec![0; 131072]),
    );
    let accepting = matches!(mode, Mode::Listen(_));
    let mut ready = match mode {
        Mode::Connect(dst, port, ready) => {
            sock.connect(
                iface.context(),
                (IpAddress::from(dst.ip()), dst.port()),
                port,
            )
            .map_err(io::Error::other)?;
            Some(ready)
        }
        Mode::Listen(port) => {
            sock.listen((IpAddress::from(local), port))
                .map_err(io::Error::other)?;
            None
        }
    };
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(sock);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut established = false;
    let mut data = [0; 16384];
    let mut batch = Vec::with_capacity(RX_BATCH);
    let mut app_eof = false;
    let mut peer_eof = false;
    loop {
        let now = Tick::now();
        iface.poll(now, &mut dev, &mut sockets);
        while let Some(pkt) = dev.outgoing.pop_front() {
            tx.send(pkt).await.map_err(io::Error::other)?;
        }
        let delay = iface
            .poll_delay(now, &sockets)
            .map_or(Duration::from_secs(30), |t| {
                Duration::from_millis(t.total_millis())
            });
        let s = sockets.get_mut::<tcp::Socket>(handle);
        if s.state() == tcp::State::Established {
            established = true;
            if let Some(tx) = ready.take() {
                let _ = tx.send(());
            }
        }
        if s.can_recv() {
            let n = s.recv_slice(&mut data).map_err(io::Error::other)?;
            app.write_all(&data[..n]).await?;
            continue;
        }
        if !s.is_active() && s.state() != tcp::State::Listen {
            return Ok(());
        }
        if established && !s.may_recv() && !peer_eof {
            app.shutdown().await?;
            peer_eof = true;
        }
        let room = (s.send_capacity() - s.send_queue()).min(data.len());
        tokio::select! {
            _=tokio::time::sleep_until(deadline), if accepting && !established => return Ok(()),
            n=app.read(&mut data[..room]),if !app_eof && room>0 && s.can_send()=>{let n=n?;if n==0{app_eof=true;s.close()}else{s.send_slice(&data[..n]).map_err(io::Error::other)?;}},
            n=rx.recv_many(&mut batch, RX_BATCH)=>{
                if n == 0 { return Ok(()); }
                dev.incoming.extend(batch.drain(..));
            },
            _=tokio::time::sleep(delay)=>{},
        }
    }
}
type Overlay6Key = (std::net::SocketAddrV6, std::net::SocketAddrV6, bool);
static FORCED6: LazyLock<Mutex<HashMap<Overlay6Key, (String, Option<std::time::Instant>)>>> =
    LazyLock::new(Default::default);
static EVER_BOUND6: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
struct Registration6(Overlay6Key);
impl Registration6 {
    fn new(
        src: std::net::SocketAddr,
        dst: std::net::SocketAddrV6,
        udp: bool,
        name: &str,
    ) -> io::Result<Self> {
        let std::net::SocketAddr::V6(src) = src else {
            return Err(invalid("expected IPv6 adapter"));
        };
        let key = (src, dst, udp);
        let mut table = FORCED6.lock().unwrap();
        table.retain(|_, (_, expiry)| expiry.is_none_or(|t| t > std::time::Instant::now()));
        if table.len() >= 8192 || table.contains_key(&key) {
            return Err(invalid("overlay connection table busy"));
        }
        table.insert(key, (name.to_owned(), None));
        EVER_BOUND6.store(true, std::sync::atomic::Ordering::Release);
        Ok(Self(key))
    }
}
impl Drop for Registration6 {
    fn drop(&mut self) {
        if let Some((_, expiry)) = FORCED6.lock().unwrap().get_mut(&self.0) {
            *expiry = Some(std::time::Instant::now() + Duration::from_secs(60));
        }
    }
}
pub(crate) fn forced6(
    src: std::net::SocketAddrV6,
    dst: std::net::SocketAddrV6,
    udp: bool,
) -> Option<String> {
    if !EVER_BOUND6.load(std::sync::atomic::Ordering::Acquire) {
        return None;
    }
    FORCED6
        .lock()
        .unwrap()
        .get(&(src, dst, udp))
        .filter(|(_, expiry)| expiry.is_none_or(|t| t > std::time::Instant::now()))
        .map(|(name, _)| name.clone())
}
fn adapter_active() -> bool {
    #[cfg(target_os = "android")]
    {
        return crate::android::underlying().is_some();
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        return crate::desktop::active();
    }
    #[cfg(not(any(target_os = "android", target_os = "linux", windows)))]
    {
        false
    }
}
fn bind6(fd: crate::socket::Handle, dst: std::net::Ipv6Addr) -> io::Result<()> {
    if dst.is_unspecified()
        || dst.is_loopback()
        || dst.is_multicast()
        || dst == crate::wireguard::LOCAL6
    {
        return Err(invalid("invalid mesh destination"));
    }
    #[cfg(target_os = "android")]
    {
        return crate::android::bind_overlay6(fd, dst);
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        return crate::desktop::bind_overlay6(fd);
    }
    #[cfg(not(any(target_os = "android", target_os = "linux", windows)))]
    {
        let _ = fd;
        Err(invalid("no active VPN adapter"))
    }
}
pub async fn tcp6(
    cfg: &Arc<Config>,
    index: usize,
    dst: std::net::SocketAddrV6,
) -> io::Result<(crate::transport::BoxStream, Box<dyn Send + Sync>)> {
    if !adapter_active() {
        return tcp(cfg, index, dst.into()).await;
    }
    let socket = tokio::net::TcpSocket::new_v6()?;
    bind6(crate::socket::handle(&socket), *dst.ip())?;
    socket.bind((crate::wireguard::LOCAL6, 0).into())?;
    let registration =
        Registration6::new(socket.local_addr()?, dst, false, &cfg.proxies[index].name)?;
    let stream = socket.connect(dst.into()).await?;
    Ok((Box::new(stream), Box::new(registration)))
}
async fn adapter_udp6(
    name: &str,
    dst: std::net::SocketAddrV6,
    assoc: &crate::udp::Association,
    mut rx: mpsc::Receiver<crate::udp::Datagram>,
) -> io::Result<()> {
    let s = std::net::UdpSocket::bind((crate::wireguard::LOCAL6, 0))?;
    bind6(crate::socket::handle(&s), *dst.ip())?;
    let _guard = Registration6::new(s.local_addr()?, dst, true, name)?;
    s.set_nonblocking(true)?;
    let s = tokio::net::UdpSocket::from_std(s)?;
    s.connect(dst).await?;
    let mut data = vec![0; 65535];
    let mut idle = crate::udp::Idle::new();
    loop {
        idle.touch();
        tokio::select! {
            msg=rx.recv()=>{let Some(msg)=msg else{return Ok(())};s.send(&msg.payload).await?;assoc.meter.count(msg.payload.len(),true);},
            n=s.recv(&mut data)=>assoc.deliver(assoc.endpoint,&data[..n?]).await?,
            _=idle.expired()=>return Ok(()),
        }
    }
}
pub async fn udp(
    cfg: &Arc<Config>,
    index: usize,
    assoc: &crate::udp::Association,
    mut from_app: mpsc::Receiver<crate::udp::Datagram>,
) -> io::Result<()> {
    let dst6 = assoc.destination6();
    if let Some(dst) = dst6 {
        if adapter_active() {
            return adapter_udp6(&cfg.proxies[index].name, dst, assoc, from_app).await;
        }
    }
    let (port, mut rx) = allocate(cfg, index, true)?;
    let addr = SocketAddrV4::new(LOCAL, port.num);
    let mtu = cfg.proxies[index]
        .wg
        .as_ref()
        .map_or(1280, |wg| usize::from(wg.mtu));
    let mut idle = crate::udp::Idle::new();
    loop {
        idle.touch();
        tokio::select! {
            msg=from_app.recv()=>{let Some(msg)=msg else{return Ok(())};
                if let Some(dst)=dst6 {
                    let local=std::net::SocketAddrV6::new(crate::wireguard::LOCAL6,port.num,0,0);
                    for p in crate::ip_stack::udp6_reply(local,dst,&msg.payload,65575){port.p.tx.send(p).await.map_err(io::Error::other)?;}
                    assoc.meter.count(msg.payload.len(),true);
                } else if let Some(p)=crate::udp::response(Flow{src:msg.dst,dst:addr},&msg.payload,mtu){
                    port.p.tx.send(p).await.map_err(io::Error::other)?;assoc.meter.count(msg.payload.len(),true);
                }
            },
            pkt=rx.recv()=>{let Some(p)=pkt else{return Ok(())};
                if let Some((flow,true,h,n))=crate::wireguard::endpoints(&p) {
                    if dst6.is_some_and(|dst|flow.src==std::net::SocketAddr::V6(dst)){assoc.deliver(assoc.endpoint,&p[h+8..n]).await?;}
                    if let std::net::SocketAddr::V4(src)=flow.src {if dst6.is_none() {if let Some((_,data))=crate::udp::parse(&p,*src.ip()){assoc.deliver(src,data).await?;}}}
                }
            },
            _=idle.expired()=>return Ok(()),
        }
    }
}

#[cfg(test)]
pub(crate) async fn test_client(
    app: tokio::io::DuplexStream,
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    local: std::net::IpAddr,
    dst: std::net::SocketAddr,
    ready: oneshot::Sender<()>,
) -> io::Result<()> {
    drive(app, rx, &tx, 1280, Mode::Connect(dst, 43123, ready), local).await
}
