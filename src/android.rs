use crate::{
    config::{invalid, Config, Live},
    nat::{Nat, Nat6},
    relay::{relay, Network},
};
use jni::{
    objects::{GlobalRef, JByteArray, JClass, JIntArray, JObject, JValue},
    sys::{jboolean, jbyteArray, jint, jlong},
    JNIEnv, JavaVM,
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use tokio::{io::unix::AsyncFd, net::TcpListener, sync::oneshot, task::JoinSet};

#[derive(Clone)]
pub(crate) struct Platform {
    generation: tokio::sync::watch::Sender<u64>,
    vm: Arc<JavaVM>,
    owner: GlobalRef,
    local: Ipv4Addr,
    has_overlays: Arc<std::sync::atomic::AtomicBool>,
    overlays: Arc<
        std::sync::Mutex<std::collections::HashMap<crate::nat::Flow, (String, Option<Instant>)>>,
    >,
}
static CURRENT: std::sync::Mutex<Option<Arc<Platform>>> = std::sync::Mutex::new(None);
pub(crate) fn underlying() -> Option<Arc<Platform>> {
    CURRENT.lock().unwrap().clone()
}
fn update_network_label() {
    let label=(||{
        let platform=underlying()?;
        let mut env=platform.vm.attach_current_thread_as_daemon().ok()?;
        env.with_local_frame(4,|env|->jni::errors::Result<String>{
            let value=env.call_method(platform.owner.as_obj(),"networkLabel","()Ljava/lang/String;",&[])?.l()?;
            let text=jni::objects::JString::from(value);
            let label=env.get_string(&text)?.into();Ok(label)
        }).ok()
    })().unwrap_or_default();
    crate::observe::ledger::network(label);
}
/// 出站连接现在绑着的物理网络，记进本机事件用（Java 的 networkDetail）；隧道没在跑时为空
pub(crate) fn network_detail() -> String {
    let Some(platform) = underlying() else { return String::new() };
    let Ok(mut env) = platform.vm.attach_current_thread_as_daemon() else { return String::new() };
    let detail = env.with_local_frame(4, |env| -> jni::errors::Result<String> {
        let value = env.call_method(platform.owner.as_obj(), "networkDetail", "()Ljava/lang/String;", &[])?.l()?;
        Ok(env.get_string(&jni::objects::JString::from(value))?.into())
    });
    // Java 抛了异常要清掉，否则会带回调用方（rebind 是从 Java 进来的）
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    detail.unwrap_or_default()
}
pub(crate) fn flow_owner(key: crate::flow_context::Key) -> crate::flow_context::Owner {
    fn lookup(key: crate::flow_context::Key) -> Option<crate::flow_context::Owner> {
        let platform = underlying()?;
        let mut env = platform.vm.attach_current_thread_as_daemon().ok()?;
        let src = env.new_string(key.src.ip().to_string()).ok()?;
        let dst = env.new_string(key.dst.ip().to_string()).ok()?;
        let result = env.call_method(
            platform.owner.as_obj(),
            "flowOwner",
            "(ILjava/lang/String;ILjava/lang/String;I)Ljava/lang/String;",
            &[
                JValue::Int(if key.udp { 17 } else { 6 }),
                JValue::Object(&src),
                JValue::Int(key.src.port().into()),
                JValue::Object(&dst),
                JValue::Int(key.dst.port().into()),
            ],
        );
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
            return None;
        }
        let value = jni::objects::JString::from(result.ok()?.l().ok()?);
        let text: String = env.get_string(&value).ok()?.into();
        let mut values = text.splitn(3, '|');
        Some(crate::flow_context::Owner {
            uid: values.next()?.parse().ok(),
            name: values.next()?.to_owned(),
            path: values.next().unwrap_or_default().to_owned(),
        })
    }
    crate::socket::blocking(|| lookup(key)).unwrap_or_default()
}
struct OverlayRegistration(Arc<Platform>, crate::nat::Flow);
impl Drop for OverlayRegistration {
    fn drop(&mut self) {
        if let Some(entry) = self.0.overlays.lock().unwrap().get_mut(&self.1) {
            // FIN/RST retransmissions still belong to the same peer.
            entry.1 = Some(Instant::now() + Duration::from_secs(120));
        }
    }
}
pub(crate) fn bind_overlay6(fd:RawFd, dst:std::net::Ipv6Addr)->io::Result<()>{
    let p=underlying().ok_or(invalid("no active overlay VPN"))?;
    let mut env=p.vm.attach_current_thread_as_daemon().map_err(io::Error::other)?;
    let bound=env.with_local_frame(8,|env|->jni::errors::Result<bool>{
        let local=env.byte_array_from_slice(&crate::wireguard::LOCAL6.octets())?;
        let dest=env.byte_array_from_slice(&dst.octets())?;
        env.call_method(p.owner.as_obj(),"bindOverlaySocket","(I[B[B)Z",&[JValue::Int(fd),JValue::Object(&local),JValue::Object(&dest)])?.z()
    });
    if env.exception_check().unwrap_or(false){let _=env.exception_clear();}
    match bound{Ok(true)=>Ok(()),_=>Err(invalid("cannot bind to this IPv6 VPN route"))}
}
pub(crate) async fn overlay(
    name: &str,
    dst: std::net::SocketAddrV4,
) -> io::Result<(crate::transport::BoxStream, Box<dyn Send + Sync>)> {
    let p = underlying().ok_or(invalid("no active overlay VPN"))?;
    let ip = *dst.ip();
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip == p.local
        || ip == Ipv4Addr::from(u32::from(p.local) ^ 3)
    {
        return Err(invalid("invalid overlay destination"));
    }
    let socket = tokio::net::TcpSocket::new_v4()?;
    {
        let mut env =
            p.vm.attach_current_thread_as_daemon()
                .map_err(io::Error::other)?;
        let bound = env
            .call_method(
                p.owner.as_obj(),
                "bindOverlaySocket",
                "(III)Z",
                &[
                    JValue::Int(socket.as_raw_fd()),
                    JValue::Int(u32::from(p.local) as i32),
                    JValue::Int(u32::from(ip) as i32),
                ],
            )
            .and_then(|v| v.z());
        if !matches!(bound, Ok(true)) {
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            return Err(invalid("cannot bind dialer to this VPN network"));
        }
    }
    socket.bind((p.local, 0).into())?;
    let SocketAddr::V4(src) = socket.local_addr()? else {
        return Err(invalid("IPv4 VPN required"));
    };
    let flow = crate::nat::Flow { src, dst };
    {
        let mut m = p.overlays.lock().unwrap();
        m.retain(|_, v| v.1.is_none_or(|deadline| deadline > Instant::now()));
        if m.len() >= 8192 || m.contains_key(&flow) {
            return Err(invalid("overlay connection table busy"));
        }
        m.insert(flow, (name.to_owned(), None));
        p.has_overlays
            .store(true, std::sync::atomic::Ordering::Release);
    }
    let registration = OverlayRegistration(p, flow);
    let stream = socket.connect(dst.into()).await?;
    stream.set_nodelay(true)?;
    Ok((Box::new(stream), Box::new(registration)))
}
/// 系统解析域名是调 Java，失败时 JNI 只说「Java exception was thrown」，用户看不懂
fn unresolved(host: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("找不到 {host}，请检查地址和网络"))
}

impl Network for Platform {
    fn network_changes(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        Some(self.generation.subscribe())
    }
    fn overlay_for(&self, flow: crate::nat::Flow) -> Option<String> {
        if !self.has_overlays.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        self.overlays
            .lock()
            .unwrap()
            .get(&flow)
            .filter(|e| e.1.is_none_or(|t| t > Instant::now()))
            .map(|e| e.0.clone())
    }
    async fn resolve6(&self, host:&str)->io::Result<Vec<std::net::Ipv6Addr>>{
        let me=self.clone();let host=host.to_owned();
        tokio::task::spawn_blocking(move||{
            let mut env=me.vm.attach_current_thread_as_daemon().map_err(io::Error::other)?;
            let result=env.with_local_frame(8,|env|->jni::errors::Result<_>{
                let name=env.new_string(&host)?;
                let array=env.call_method(me.owner.as_obj(),"resolve6","(Ljava/lang/String;)[B",&[JValue::Object(&name)])?.l()?;
                env.convert_byte_array(JByteArray::from(array))
            });
            if result.is_err() && env.exception_check().unwrap_or(false){let _=env.exception_clear();}
            let raw=result.map_err(|_|unresolved(&host))?;
            Ok(raw.chunks_exact(16).map(|b|std::net::Ipv6Addr::from(<[u8;16]>::try_from(b).unwrap())).collect())
        }).await?
    }
    async fn resolve(&self, host: &str) -> io::Result<Vec<Ipv4Addr>> {
        let platform = self.clone();
        let host = host.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut env = platform
                .vm
                .attach_current_thread_as_daemon()
                .map_err(io::Error::other)?;
            let result = env.with_local_frame(8, |env| -> jni::errors::Result<Vec<Ipv4Addr>> {
                let name = env.new_string(&host)?;
                let value = env
                    .call_method(
                        platform.owner.as_obj(),
                        "resolve4",
                        "(Ljava/lang/String;)[I",
                        &[JValue::Object(&name)],
                    )?
                    .l()?;
                let array = JIntArray::from(value);
                let mut packed = vec![0; env.get_array_length(&array)? as usize];
                env.get_int_array_region(&array, 0, &mut packed)?;
                Ok(packed
                    .into_iter()
                    .map(|ip| Ipv4Addr::from(ip as u32))
                    .collect())
            });
            if result.is_err() && env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            result.map_err(|_| unresolved(&host))
        })
        .await?
    }

    fn protect(&self, fd: RawFd) -> io::Result<()> {
        crate::socket::blocking(|| self.protect_now(fd))
    }
}
impl Platform {
    fn protect_now(&self, fd: RawFd) -> io::Result<()> {
        let mut env = self
            .vm
            .attach_current_thread_as_daemon()
            .map_err(io::Error::other)?;
        let result = env
            .call_method(
                self.owner.as_obj(),
                "protectSocket",
                "(I)Z",
                &[JValue::Int(fd)],
            )
            .and_then(|v| v.z());
        match result {
            Ok(true) => Ok(()),
            Ok(false) => Err(io::Error::other("VpnService rejected socket protection")),
            Err(e) => {
                if env.exception_check().unwrap_or(false) {
                    let _ = env.exception_clear();
                }
                Err(io::Error::other(format!(
                    "outbound socket network binding: {e}"
                )))
            }
        }
    }
}
struct Session {
    config: tokio::sync::watch::Sender<Arc<Config>>,
    live_handover: Option<tokio::sync::watch::Sender<u64>>,
    stop: oneshot::Sender<()>,
    worker: thread::JoinHandle<()>,
}
fn syscall(mut f: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        let n = f();
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}
async fn write_packet(tun: &AsyncFd<OwnedFd>, packet: &[u8]) -> io::Result<()> {
    let write = || {
        syscall(|| unsafe { libc::write(tun.as_raw_fd(), packet.as_ptr().cast(), packet.len()) })
    };
    let n = match write() {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            tun.async_io(tokio::io::Interest::WRITABLE, |_| write())
                .await?
        }
        v => v?,
    };
    if n == packet.len() {
        Ok(())
    } else {
        Err(io::Error::other("short TUN write"))
    }
}
async fn run(
    tun: AsyncFd<OwnedFd>,
    listener: TcpListener,
    nat: Nat,
    local: Ipv4Addr,
    mtu: usize,
    mut config: Live,
    platform: Arc<Platform>,
) -> io::Result<()> {
    let (mut wg, mut wg_replies) = crate::wireguard::Hub::new();
    // 含 Tailscale 的配置不走热替换（见 reload），这里按启动时的配置起组网即可
    let initial = config.borrow().clone();
    for (index, node) in initial.proxies.iter().enumerate() {
        if node.tailscale.is_some() {
            wg.start(index, local, &initial, &platform);
        }
    }
    drop(initial);
    let mut changes = platform.generation.subscribe();
    let mut bindings = (listener, nat);
    loop {
        let (listener, nat) = bindings;
        tokio::select! {
            biased;
            _ = changes.changed() => {}
            result = run_network(&tun, listener, nat, bind6().await, local, mtu, &mut config, &platform, &mut wg, &mut wg_replies) => return result,
        }
        // TCP proxies, DNS requests and ordinary UDP sockets bound to the old
        // transport have their original reset semantics. Mesh peers outlive them.
        let cfg = config.borrow().clone();
        crate::dns::network_changed(&cfg);
        let listener = TcpListener::bind((local, 0)).await?;
        let nat = Nat::new(local, listener.local_addr()?.port());
        bindings = (listener, nat);
    }
}

/// IPv6 的 TCP 也交给系统协议栈：在 TUN 的 IPv6 地址上监听。TUN 没有 IPv6 地址（IPv6 关闭）时绑定失败，
/// 返回 None，IPv6 TCP 照旧走用户态栈。
async fn bind6() -> Option<(TcpListener, Nat6)> {
    let local = crate::wireguard::LOCAL6;
    let listener = TcpListener::bind(std::net::SocketAddrV6::new(local, 0, 0, 0)).await.ok()?;
    let port = listener.local_addr().ok()?.port();
    Some((listener, Nat6::new(local, port)))
}

#[derive(Default)]
struct Tun6Counters {
    input: std::sync::atomic::AtomicU64,
    allocated: std::sync::atomic::AtomicU64,
    reused: std::sync::atomic::AtomicU64,
    dropped: std::sync::atomic::AtomicU64,
}
static V6_COUNTS: std::sync::LazyLock<Tun6Counters> = std::sync::LazyLock::new(Default::default);
pub(crate) fn tun6_counters() -> serde_json::Value {
    use std::sync::atomic::Ordering::Relaxed;
    serde_json::json!({"input": V6_COUNTS.input.load(Relaxed),"allocated":V6_COUNTS.allocated.load(Relaxed),
        "reused":V6_COUNTS.reused.load(Relaxed),"queueDrops":V6_COUNTS.dropped.load(Relaxed)})
}
async fn run_network(
    tun: &AsyncFd<OwnedFd>,
    listener: TcpListener,
    mut nat: Nat,
    v6: Option<(TcpListener, Nat6)>,
    local: Ipv4Addr,
    mtu: usize,
    live: &mut Live,
    platform: &Arc<Platform>,
    wg: &mut crate::wireguard::Hub,
    wg_replies: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    // 每条新连接、每个包按当前快照处理；已建立的连接各自持有接收时的快照，换配置不打断它们
    let mut config = live.borrow_and_update().clone();
    let config_rx = live.clone();
    let config = &mut config;
    let (listener6, mut nat6) = match v6 {
        Some((listener, nat)) => (Some(listener), Some(nat)),
        None => (None, None),
    };
    let (mut udp, mut replies) = crate::udp::Hub::new(mtu);
    let mut fragments6 = crate::ipv6_packets::Decoder::default();
    let mut fragments = crate::ipv4_fragments::Reassembly::default();
    let mut tasks = JoinSet::new();
    let dns_jobs = Arc::new(tokio::sync::Semaphore::new(256));
    let mut dns_tasks = JoinSet::new();
    let (dns_tx, mut dns_rx) = tokio::sync::mpsc::channel(64);
    use std::sync::atomic::Ordering::Relaxed;
    let mut buf = vec![0u8; mtu];
    let mut spare = Vec::<Vec<u8>>::new();
    let (v6_tx,v6_input) = tokio::sync::mpsc::channel(128);
    let (v6_reply,mut v6_output) = tokio::sync::mpsc::channel(128);
    let v6 = crate::ip_stack::run(v6_input,v6_reply,config_rx,platform.clone(),mtu,true);
    tokio::pin!(v6);
    let mut sweep = Instant::now();
    // accept 出错（多半是 fd 用尽）后歇一会儿再接：以前 IPv4 这边任何 accept 错误都让整个主循环退出、隧道重启，
    // IPv6 这边不歇，持续出错时会空转。连续错到 ACCEPT_GIVE_UP 次才当监听坏了，交给 Java 重建
    const ACCEPT_PAUSE: Duration = Duration::from_millis(200);
    const ACCEPT_GIVE_UP: u32 = 50;
    let mut accept_pause: Option<tokio::time::Instant> = None;
    let mut accept_errors = 0u32;
    loop {
        tokio::select! {
            _=async{match accept_pause{Some(until)=>tokio::time::sleep_until(until).await,None=>std::future::pending().await}}=>{accept_pause=None;},
            ready=tun.readable()=>{
                let mut guard=ready?;
                let now=Instant::now();
                if now>=sweep{nat.sweep(now);if let Some(nat6)=nat6.as_mut(){nat6.sweep(now);}fragments.sweep(now);sweep=now+Duration::from_secs(30);}
                for _ in 0..64{
                    let bytes=match guard.try_io(|io|syscall(||unsafe{libc::read(io.as_raw_fd(),buf.as_mut_ptr().cast(),buf.len())})){
                        Ok(r)=>r?,Err(_)=>break
                    };
                    if bytes==0{return Ok(())}
                    if buf[0] >> 4 == 6 {
                        V6_COUNTS.input.fetch_add(1,Relaxed);
                        let simple = bytes >= 40 && matches!(buf[6],6|17|58);
                        if simple {
                            let n = 40 + usize::from(u16::from_be_bytes([buf[4],buf[5]]));
                            if n > bytes { continue }
                            if wg.accept(&buf[..n],local,config,platform) { continue }
                            // TCP：改写后交给系统协议栈，同 IPv4。改写不了的（没见过 SYN 的零散包等）仍给用户态栈
                            if buf[6] == 6 {
                                if let Some(nat6) = nat6.as_mut() {
                                    crate::flow_context::observe_packet(&buf[..n]);
                                    if let Some(n) = nat6.rewrite(&mut buf[..n], now) {
                                        write_packet(tun, &buf[..n]).await?;
                                        continue;
                                    }
                                }
                            }
                        }
                        let next = if let Some(mut recycled) = spare.pop() {
                            recycled.resize(mtu,0);
                            V6_COUNTS.reused.fetch_add(1,Relaxed);
                            recycled
                        } else {
                            V6_COUNTS.allocated.fetch_add(1,Relaxed);
                            vec![0;mtu]
                        };
                        let mut packet = std::mem::replace(&mut buf,next);
                        packet.truncate(bytes);
                        if simple {
                            packet.truncate(40 + usize::from(u16::from_be_bytes([packet[4],packet[5]])));
                        } else {
                            let Some(decoded) = fragments6.accept(packet,now) else { continue };
                            packet = decoded;
                            if wg.accept(&packet,local,config,platform) {continue}
                        }
                        if let Err(err) = v6_tx.try_send(packet) {
                            V6_COUNTS.dropped.fetch_add(1,Relaxed);
                            let packet = err.into_inner();
                            if spare.len()<16 && packet.capacity()>=mtu && packet.capacity()<=2*mtu {spare.push(packet)}
                        }
                        continue;
                    }
                    let Some(packet)=fragments.accept(&buf[..bytes],local,now) else {continue};
                    if wg.accept(&packet,local,config,platform){continue;}
                    crate::flow_context::observe_packet(&packet);
                    if let Some((flow,data))=crate::udp::parse(&packet,local){if (config.local_dns(flow.dst).is_some() || config.hijacks_dns(flow.dst.port())) && crate::control::config().is_some(){
                            if let Ok(slot)=dns_jobs.clone().try_acquire_owned(){let (cfg,net,tx,q)=(config.clone(),platform.clone(),dns_tx.clone(),data.to_vec());
                            dns_tasks.spawn(async move{let _slot=slot;if let Ok(a)=crate::dns::tun_lookup(flow,&cfg,&q,net.as_ref()).await {let a=crate::dns::fit_udp(a,&q,mtu.saturating_sub(28));if let Some(packet)=crate::udp::response(flow,&a,mtu){let _=tx.send(packet).await;}}});} else if let Some(answer)=crate::dns::busy(flow.src.into(),flow.dst.into(),config,data) {if let Some(packet)=crate::udp::response(flow,&answer,mtu){write_packet(tun,&packet).await?;}}
                        }else{udp.send(flow,data,config,platform.clone());}continue;}
                    if let Some(n)=nat.rewrite(&mut buf[..bytes],now){write_packet(tun,&buf[..n]).await?;}
                }
            },
            result=&mut v6=>return result,
            Some(packet)=v6_output.recv()=>{
                write_packet(tun,&packet).await?;
                if spare.len()<16 && packet.capacity()>=mtu && packet.capacity()<=2*mtu { spare.push(packet); }
            },
            Some(packet)=dns_rx.recv()=>{write_packet(tun,&packet).await?;},
            _=dns_tasks.join_next(),if !dns_tasks.is_empty()=>{},
            Some(packet)=wg_replies.recv()=>{write_packet(tun,&packet).await?;},
            _=udp.resume_v4(platform)=>{},
            Some(packet)=replies.recv()=>{write_packet(tun,&packet).await?;},
            accepted=listener.accept(), if accept_pause.is_none()=>{
                let (client,addr)=match accepted {
                    Ok(pair)=>{accept_errors=0;pair},
                    Err(err)=>{
                        accept_errors+=1;
                        if accept_errors>=ACCEPT_GIVE_UP {return Err(err)}
                        accept_pause=Some(tokio::time::Instant::now()+ACCEPT_PAUSE);
                        continue;
                    }
                };
                if let SocketAddr::V4(remote)=addr{
                    if tasks.len()<crate::socket::flow_limit(){
                        if let Some(flow)=nat.accept(remote){
                            let (cfg,p)=(config.clone(),platform.clone());
                            tasks.spawn(async move{
                                let _=client.set_nodelay(true);
                                // 这条连接 panic 也要还回端口，否则 NAT 条目一直算在用
                                use futures_util::FutureExt;
                                let _=std::panic::AssertUnwindSafe(relay(client,flow,&cfg,p.as_ref())).catch_unwind().await;
                                (false,remote.port())
                            });
                        }
                    }
                }
            },
            accepted=async{match &listener6{Some(l)=>l.accept().await,None=>std::future::pending().await}}, if accept_pause.is_none()=>{
                // IPv6 监听出错不拖垮整条隧道，歇一会儿再接
                let Ok((client,addr))=accepted else {accept_pause=Some(tokio::time::Instant::now()+ACCEPT_PAUSE);continue};
                if let (SocketAddr::V6(remote),Some(nat6))=(addr,nat6.as_mut()){
                    if tasks.len()<crate::socket::flow_limit(){
                        if let Some(flow)=nat6.accept(remote){
                            let (cfg,p)=(config.clone(),platform.clone());
                            let (src,dst):(SocketAddr,SocketAddr)=(flow.src.into(),flow.dst.into());
                            tasks.spawn(crate::flow_context::Facts::new(src,dst,false,"Tun").scope(async move{
                                let _=client.set_nodelay(true);
                                use futures_util::FutureExt;
                                let result=std::panic::AssertUnwindSafe(crate::relay::relay6(client,flow.src,flow.dst,&cfg,p.as_ref())).catch_unwind().await;
                                if let Ok(Err(e))=result {crate::observe::log("warning",&format!("TCP {dst}: {e}"));}
                                (true,remote.port())
                            }));
                        }
                    }
                }
            },
            Some(done)=tasks.join_next(), if !tasks.is_empty()=>match done {
                Ok((false,port))=>nat.release(port),
                Ok((true,port))=>if let Some(nat6)=nat6.as_mut(){nat6.release(port)},
                Err(_)=>{}
            },
            changed=live.changed()=>match changed {
                Ok(())=>{*config=live.borrow_and_update().clone();wg.reset();},
                // Session 持有发送端，发送端没了说明正在停止
                Err(_)=>return Ok(()),
            },
        }
    }
}
fn start(
    env: &mut JNIEnv,
    owner: JObject,
    fd: jint,
    yaml: JByteArray,
    local: jint,
    mtu: jint,
    network_handover: bool,
) -> io::Result<Session> {
    let ip = Ipv4Addr::from(local as u32);
    if !(1280..=65535).contains(&mtu) || !matches!(local & 3, 1 | 2) {
        return Err(invalid("invalid MTU or /30 address"));
    }
    let yaml = env.convert_byte_array(yaml).map_err(io::Error::other)?;
    // 和控制面当前的配置是同一批输入时直接共用它（见 control::shared_config）。含组网节点的不共用：
    // 下面要往节点里写入经 JNI 取到的身份
    let shared = crate::control::shared_config(&yaml)
        .filter(|cfg| cfg.proxies.iter().all(|p| p.tailscale.is_none()));
    let cfg = match shared {
        Some(cfg) => cfg,
        None => Arc::new(private_config(env, &owner, &yaml, network_handover)?),
    };
    let has_mesh = cfg.proxies.iter().any(|proxy| proxy.tailscale.is_some());
    let (config, live) = tokio::sync::watch::channel(cfg);
    start_with(env, owner, fd, ip, mtu, has_mesh, config, live)
}
/// 隧道自己解析一份配置，并给组网节点装上身份
fn private_config(env: &mut JNIEnv, owner: &JObject, yaml: &[u8], network_handover: bool) -> io::Result<Config> {
    let mut cfg = Config::parse(yaml)?;
    for proxy in &mut cfg.proxies {
        if let Some(node) = proxy.tailscale.as_mut() {
            node.network_handover = network_handover;
            node.identity = env
                .with_local_frame(8, |env| -> jni::errors::Result<_> {
                    let id = env.new_string(&node.storage_id)?;
                    let data = [
                        node.identity.machine.to_bytes(),
                        node.identity.node.to_bytes(),
                        node.identity.disco.to_bytes(),
                    ]
                    .concat();
                    let bytes = env.byte_array_from_slice(&data)?;
                    let result = env
                        .call_method(
                            &owner,
                            "meshIdentity",
                            "(Ljava/lang/String;[B)[B",
                            &[JValue::Object(&id), JValue::Object(&bytes)],
                        )?
                        .l()?;
                    env.convert_byte_array(JByteArray::from(result))
                })
                .map_err(|_| invalid("Tailscale identity storage unavailable"))
                .and_then(|buf| {
                    let bytes: [u8; 96] = buf
                        .try_into()
                        .map_err(|_| invalid("invalid stored identity"))?;
                    let part = |i: usize| {
                        meow_ts_control::StaticSecret::from(
                            <[u8; 32]>::try_from(&bytes[i..i + 32]).unwrap(),
                        )
                    };
                    Ok(meow_ts_control::Identity {
                        machine: part(0),
                        node: part(32),
                        disco: part(64),
                    })
                })?;
        }
    }
    Ok(cfg)
}
#[allow(clippy::too_many_arguments)]
fn start_with(
    env: &mut JNIEnv,
    owner: JObject,
    fd: jint,
    ip: Ipv4Addr,
    mtu: jint,
    has_mesh: bool,
    config: tokio::sync::watch::Sender<Arc<Config>>,
    live: Live,
) -> io::Result<Session> {
    let (generation, _) = tokio::sync::watch::channel(0);
    let live_handover = has_mesh.then(|| generation.clone());
    let p = Arc::new(Platform {
        generation,
        local: ip,
        has_overlays: Default::default(),
        overlays: Default::default(),
        vm: Arc::new(env.get_java_vm().map_err(io::Error::other)?),
        owner: env.new_global_ref(owner).map_err(io::Error::other)?,
    });
    let raw = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let listener = std::net::TcpListener::bind((ip, 0))?;
    listener.set_nonblocking(true)?;
    let nat = Nat::new(ip, listener.local_addr()?.port());
    // 收发包的主循环跑在 meow-rust-tun 线程（block_on），每条连接的转发、TLS、AEAD 分到 worker 上。
    // 以前整个数据面挤在一个线程，JNI 一卡所有流一起卡
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(crate::runtime::worker_threads(if crate::runtime::low_memory() { 2 } else { 4 }))
        .thread_name("meow-rust-tun-worker")
        .enable_all()
        .build()?;
    let guard = runtime.enter();
    // SAFETY: OwnedFd exclusively owns the duplicated descriptor until deregistration.
    let tun = unsafe { AsyncFd::register(owned) }?;
    let listener = TcpListener::from_std(listener)?;
    drop(guard);
    let (stop, rx) = oneshot::channel();
    let current_platform = p.clone();
    let worker = thread::Builder::new().name("meow-rust-tun".into()).spawn(move || {
        // 主循环 panic 也要告诉 Java，交给它原有的自动恢复（以前 abort 会带崩整个 App）
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(async {
            tokio::select! {
                biased;
                _ = rx => None,
                result = run(tun, listener, nat, ip, mtu as usize, live, p.clone()) => Some(result),
            }
        })))
        .unwrap_or_else(|_| Some(Err(io::Error::other("内核内部错误，详见日志"))));
        if let Some(result) = result {
            let reason = match result {
                Ok(()) => "TUN packet stream ended".to_owned(),
                Err(error) => error.to_string(),
            };
            if let Ok(mut env) = p.vm.attach_current_thread() {
                if let Ok(message) = env.new_string(reason) {
                    let _ = env.call_method(p.owner.as_obj(), "workerExited", "(Ljava/lang/String;)V",
                        &[JValue::Object(&message)]);
                }
            }
        }
        runtime.shutdown_timeout(Duration::from_millis(100));
    })?;
    *CURRENT.lock().unwrap() = Some(current_platform);
    update_network_label();
    crate::event_log::record("隧道已启动", &network_detail());
    crate::control::started();
    Ok(Session { config, stop, worker, live_handover })
}
#[no_mangle]
pub extern "system" fn Java_com_meowx_rustcore_RustTunnel_start(
    mut env: JNIEnv,
    owner: JObject,
    fd: jint,
    yaml: JByteArray,
    local: jint,
    mtu: jint,
    network_handover: jboolean,
) -> jlong {
    crate::control::install_panic_log();
    let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        start(&mut env, owner, fd, yaml, local, mtu, network_handover != 0)
    }))
    .unwrap_or_else(|_| Err(io::Error::other("内核内部错误，详见日志")));
    match started {
        Ok(s) => Box::into_raw(Box::new(s)) as jlong,
        Err(e) => {
            let _ = env.throw_new("java/io/IOException", e.to_string());
            0
        }
    }
}
/// 控制动作的 JNI 入口，给不经 Dart FFI 的宿主（安卓 TV 版是原生 Kotlin）用，请求 / 应答同 `meow_action`。
/// 进出都是 UTF-8 字节：JNI 的字符串是变种 UTF-8，节点名里的 emoji 来回转换会坏。
#[no_mangle]
pub extern "system" fn Java_com_meowx_rustcore_RustCore_action(
    mut env: JNIEnv,
    _: JClass,
    input: JByteArray,
) -> jbyteArray {
    crate::control::install_panic_log();
    let reply = env
        .convert_byte_array(input)
        .map_err(io::Error::other)
        .and_then(|raw| {
            if raw.len() > 8 << 20 {
                return Err(invalid("request exceeds 8 MiB"));
            }
            Ok(crate::control::action(&raw))
        })
        .and_then(|reply| env.byte_array_from_slice(reply.as_bytes()).map_err(io::Error::other));
    match reply {
        Ok(bytes) => bytes.into_raw(),
        Err(e) => {
            if !env.exception_check().unwrap_or(false) {
                let _ = env.throw_new("java/io/IOException", e.to_string());
            }
            std::ptr::null_mut()
        }
    }
}
#[no_mangle]
pub extern "system" fn Java_com_meowx_rustcore_RustTunnel_rebind(
    _: JNIEnv, _: JClass, handle: jlong,
) -> jboolean {
    // RustTunnel serializes rebind and close on the Java handle.
    let Some(s) = (unsafe { (handle as *const Session).as_ref() }) else { return 0; };
    if s.worker.is_finished() { return 0; }
    // panic 不能穿出 JNI 边界
    if std::panic::catch_unwind(update_network_label).is_err() { return 0; }
    // 换到了哪个网络记进本机事件：连不上节点时对照着看是不是绑在了不能用的网络上
    let _ = std::panic::catch_unwind(|| crate::event_log::record("网络已切换", &network_detail()));
    if let Some(generation) = &s.live_handover {
        generation.send_modify(|n| *n = n.wrapping_add(1));
        return 1;
    }
    0
}
/// 换配置而不重建隧道：已有连接不断，新连接按新配置分流。
/// 新旧配置有一方含 Tailscale 时返回 false，由调用方关掉重建（组网身份要经 JNI 读取，WireGuard 状态在启动时建立）。
fn reload(env: &mut JNIEnv, s: &Session, yaml: JByteArray) -> io::Result<bool> {
    let mesh = |c: &Config| c.proxies.iter().any(|p| p.tailscale.is_some());
    if s.worker.is_finished() || mesh(&s.config.borrow()) {
        return Ok(false);
    }
    let yaml = env.convert_byte_array(yaml).map_err(io::Error::other)?;
    // 控制面已经编好同一份配置时直接换上它，不再编译第二份（见 control::shared_config）
    let cfg = match crate::control::shared_config(&yaml) {
        Some(cfg) => cfg,
        None => Arc::new(Config::parse(&yaml)?),
    };
    if mesh(&cfg) {
        return Ok(false);
    }
    let same = Arc::ptr_eq(&cfg, &s.config.borrow());
    if !same {
        // 新旧配置里同名的代理组沿用延迟记录，免得自动组落回第一个成员
        let previous = s.config.borrow().clone();
        cfg.groups.inherit(&previous.groups, &cfg.renamed_from(&previous));
        s.config.send_replace(cfg);
    }
    Ok(true)
}
#[no_mangle]
pub extern "system" fn Java_com_meowx_rustcore_RustTunnel_reload(
    mut env: JNIEnv,
    _: JClass,
    handle: jlong,
    yaml: JByteArray,
) -> jboolean {
    // RustTunnel serializes reload and close on the Java handle.
    let Some(s) = (unsafe { (handle as *const Session).as_ref() }) else { return 0; };
    let reloaded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reload(&mut env, s, yaml)))
        .unwrap_or_else(|_| Err(io::Error::other("内核内部错误，详见日志")));
    match reloaded {
        Ok(applied) => applied.into(),
        Err(e) => {
            let _ = env.throw_new("java/io/IOException", e.to_string());
            0
        }
    }
}
#[no_mangle]
pub extern "system" fn Java_com_meowx_rustcore_RustTunnel_stop(
    _: JNIEnv,
    _: JClass,
    handle: jlong,
) {
    if handle != 0 {
        let s = unsafe { Box::from_raw(handle as *mut Session) };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _ = s.stop.send(());
            let _ = s.worker.join();
            CURRENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
            // 换网重建和休眠只关 TUN，不一定经过 stopListener。隧道也可能持有独立配置。
            let cfg = s.config.borrow().clone();
            crate::dns::network_changed(&cfg);
            crate::control::stopped();
        }));
    }
}
