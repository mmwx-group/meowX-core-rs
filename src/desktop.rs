use crate::{
    config::{invalid, Config},
    desktop_plan::{Plan, LOCAL, NAME},
    ingress::SystemNet,
    socket::Handle,
};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener},
    process::Command,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
#[cfg(target_os = "linux")]
use std::process::Stdio;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, watch},
    task::JoinHandle,
};
#[derive(Clone, Copy, Default)]
struct Interfaces {
    v4: u32,
    v6: u32,
    tun: u32,
    #[cfg(windows)] strict_dns:bool,
}
// The helper owns system routes from the first plan write through process exit.
static EGRESS: Mutex<Option<Interfaces>> = Mutex::new(None);
static ACTIVE: Mutex<Option<Interfaces>> = Mutex::new(None);

pub(crate) fn physical_index() -> Option<u32> {
    ACTIVE.lock().unwrap().and_then(|i| [i.v4, i.v6].into_iter().find(|idx| *idx != 0 && *idx != i.tun))
}
#[cfg(target_os = "linux")]
fn indexes() -> io::Result<Interfaces> {
    fn index(family: &str) -> u32 {
        let Ok(res) = Command::new("ip")
            .args(["-j", family, "route", "show", "default"])
            .output()
        else {
            return 0;
        };
        let Ok(rows) = serde_json::from_slice::<Vec<serde_json::Value>>(&res.stdout) else {
            return 0;
        };
        rows.iter()
            .filter(|r| r["dev"].as_str().is_some_and(|d| d != NAME))
            .min_by_key(|r| r["metric"].as_u64().unwrap_or(0))
            .and_then(|r| std::ffi::CString::new(r["dev"].as_str()?).ok())
            .map(|s| unsafe { libc::if_nametoindex(s.as_ptr()) })
            .unwrap_or(0)
    }
    Ok(Interfaces {
        v4: index("-4"),
        v6: index("-6"),
        tun: 0,
    })
}
#[cfg(windows)]
fn hidden(cmd: &mut Command) -> &mut Command {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x08000000)
}
#[cfg(windows)]
fn indexes() -> io::Result<Interfaces> {
    // 默认路由所在的物理网卡：直接查路由表（IP Helper），不再起 PowerShell（以前约 1 秒）
    let (v4, v6) = crate::desktop_windows_route::default_interfaces(NAME);
    Ok(Interfaces {
        v4,
        v6,
        tun: 0,
        strict_dns: false,
    })
}
#[cfg(windows)]
pub fn strict_dns()->bool {EGRESS.lock().unwrap().is_some_and(|i|i.strict_dns)}
#[cfg(windows)]
fn read_physical_dns(v4: u32, v6: u32) -> io::Result<String> {
    if v4 == 0 && v6 == 0 {
        return Ok(String::new());
    }
    let script = format!("$ErrorActionPreference='Stop'; Get-DnsClientServerAddress | Where-Object {{ $_.InterfaceIndex -ne 0 -and $_.InterfaceIndex -in @({v4},{v6}) }} | ForEach-Object {{ $_.ServerAddresses }}");
    let r = hidden(&mut Command::new("powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()?;
    if !r.status.success() {
        return Err(invalid("无法读取物理网卡 DNS"));
    }
    Ok(String::from_utf8_lossy(&r.stdout)
        .split_whitespace()
        .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
        .filter(|ip| !ip.is_unspecified() && *ip != std::net::IpAddr::V4(*Config::DNS_ADDRESS.ip()))
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(","))
}

#[cfg(windows)]
pub(crate) struct NetworkUpdate {
    v4: u32,
    v6: u32,
    dns: Option<String>,
}

#[cfg(windows)]
impl NetworkUpdate {
    pub(crate) fn read() -> Self {
        let (v4, v6) = crate::desktop_windows_route::default_interfaces(NAME);
        let dns = strict_dns().then(|| {
            read_physical_dns(v4, v6).unwrap_or_else(|err| {
                crate::observe::log("warning", &format!("无法刷新物理网卡 DNS：{err}"));
                String::new()
            })
        });
        Self { v4, v6, dns }
    }

    fn update(&self, active: &mut Interfaces, egress: &mut Interfaces) {
        // Keep the TUN and strict mode even when both families lose their route.
        for interface in [active, egress] {
            interface.v4 = self.v4;
            interface.v6 = self.v6;
        }
    }

    pub(crate) fn apply(self) {
        let mut active = ACTIVE.lock().unwrap();
        let mut egress = EGRESS.lock().unwrap();
        let (Some(active), Some(egress)) = (active.as_mut(), egress.as_mut()) else {
            return;
        };
        self.update(active, egress);
        if let Some(servers) = self.dns {
            crate::dns::set_servers(&servers);
        }
        crate::observe::ledger::network(format!("网卡 {}", self.v4));
    }
}

#[cfg(target_os = "linux")]
fn bind_interface(fd: Handle, if4: u32, if6: u32) -> io::Result<()> {
    let mut family = 0i32;
    let mut len = 4;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&mut family as *mut i32).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let (level, opt, index) = if family == libc::AF_INET6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_IF, if6)
    } else {
        (libc::IPPROTO_IP, libc::IP_UNICAST_IF, if4)
    };
    if index == 0 {
        return Err(invalid("no physical route for address family"));
    }
    let val = index.to_be();
    if unsafe { libc::setsockopt(fd, level, opt, (&val as *const u32).cast(), 4) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
#[cfg(windows)]
fn bind_interface(fd: Handle, if4: u32, if6: u32) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::*;
    let mut addr: SOCKADDR_STORAGE = unsafe { std::mem::zeroed() };
    let mut n = std::mem::size_of_val(&addr) as i32;
    // SO_PROTOCOL_INFOW also identifies the family before the socket is bound.
    let mut info: WSAPROTOCOL_INFOW = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&info) as i32;
    let family = if unsafe {
        getsockname(fd as _, (&mut addr as *mut SOCKADDR_STORAGE).cast(), &mut n)
    } == 0
    {
        addr.ss_family as i32
    } else {
        if unsafe {
            getsockopt(
                fd as _,
                SOL_SOCKET,
                SO_PROTOCOL_INFOW,
                (&mut info as *mut WSAPROTOCOL_INFOW).cast(),
                &mut length,
            )
        } != 0
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        info.iAddressFamily
    };
    let (level, opt, val) = if family == AF_INET6 as i32 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, if6)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, if4.to_be())
    };
    if val == 0 {
        return Err(invalid("no physical route for address family"));
    }
    if unsafe { setsockopt(fd as _, level, opt, (&val as *const u32).cast(), 4) } != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}
pub fn active() -> bool {
    ACTIVE.lock().unwrap().is_some()
}
pub fn protect(fd: Handle) -> io::Result<()> {
    if let Some(i) = *EGRESS.lock().unwrap() {
        bind_interface(fd, i.v4, i.v6)
    } else {
        Ok(())
    }
}
type BrokerExit = std::sync::mpsc::Receiver<()>;
/// 以管理员身份拉起 TUN 组件。以前经 PowerShell 的 Start-Process -Verb RunAs：浏览器下载的便携版解压出来的文件带
/// 「来自网络」标记，ShellExecute 打开没签名的程序前会弹「打开文件 - 安全警告」，窗口又是隐藏的，内核就一直等着
/// （实测卡 30 多秒，这期间控制面的锁一直被占着，停止、测延迟都没反应）。现在直接 ShellExecuteExW，带
/// SEE_MASK_NOZONECHECKS 不做下载来源检查（组件是随主程序一起的，主程序已经被允许运行），UAC 照旧
/// 拉起 TUN 组件：先请常驻的辅助服务（不弹 UAC，见 desktop_helper.rs）；服务不可用时退回本次提权启动
#[cfg(windows)]
enum Launched {
    Service(helper_service::Child),
    Elevated(elevated::Child),
}
#[cfg(windows)]
impl Launched {
    fn try_wait(&mut self) -> io::Result<Option<()>> {
        match self {
            Self::Service(c) => c.try_wait(),
            Self::Elevated(c) => c.try_wait(),
        }
    }
    fn wait(&mut self) -> io::Result<()> {
        match self {
            Self::Service(c) => c.wait(),
            Self::Elevated(c) => c.wait(),
        }
    }
}
#[cfg(windows)]
fn launch(helper: &std::path::Path, port: &str, token: &str) -> io::Result<Launched> {
    match helper_service::launch(helper, port, token) {
        Ok(child) => return Ok(Launched::Service(child)),
        // 用户在 UAC 里点了「否」：不再弹第二次
        Err(e) if e.raw_os_error() == Some(1223) => return Err(invalid("已取消管理员授权，虚拟网卡没有开启")),
        Err(e) => crate::observe::log("warning", &format!("TUN 辅助服务不可用，本次改为提权启动：{e}")),
    }
    elevated::spawn(helper, &format!("{port} {token}")).map(Launched::Elevated)
}

/// 请辅助服务拉起 TUN 组件。服务没装、或装的不是这一版（应用升级后）：以管理员运行一次 meowx-helper install
#[cfg(windows)]
mod helper_service {
    use crate::desktop_helper as shared;
    use std::{
        io::{self, BufRead, BufReader, Write},
        path::Path,
        sync::mpsc,
        time::Duration,
    };
    pub struct Child(mpsc::Receiver<()>);
    impl Child {
        pub fn try_wait(&mut self) -> io::Result<Option<()>> {
            match self.0.try_recv() {
                Err(mpsc::TryRecvError::Empty) => Ok(None),
                _ => Ok(Some(())),
            }
        }
        pub fn wait(&mut self) -> io::Result<()> {
            let _ = self.0.recv();
            Ok(())
        }
    }
    fn other(e: impl std::fmt::Display) -> io::Error {
        io::Error::other(e.to_string())
    }
    pub fn launch(component: &Path, port: &str, token: &str) -> io::Result<Child> {
        let app_dir = component.parent().ok_or_else(|| other("找不到程序目录"))?;
        let fresh = shared::installed_matches(app_dir);
        if !fresh {
            install(app_dir)?;
        }
        match request(port, token) {
            Ok(child) => Ok(child),
            // 文件都对、服务却连不上（被停掉、被禁用）：重装一次会重新启动它
            Err(_) if fresh => {
                install(app_dir)?;
                request(port, token)
            }
            Err(e) => Err(e),
        }
    }
    fn install(app_dir: &Path) -> io::Result<()> {
        let exe = app_dir.join(shared::HELPER_EXE);
        if !exe.is_file() {
            return Err(other("找不到 TUN 辅助服务程序"));
        }
        super::elevated::spawn(&exe, "install")?.wait()?;
        if shared::installed_matches(app_dir) {
            Ok(())
        } else {
            Err(other("TUN 辅助服务没有装好"))
        }
    }
    fn open_pipe() -> io::Result<std::fs::File> {
        let mut last = None;
        // 刚装好的服务要一会儿才建出管道；管道忙（ERROR_PIPE_BUSY）也稍等
        for _ in 0..30 {
            match std::fs::OpenOptions::new().read(true).write(true).open(shared::PIPE) {
                Ok(f) => return Ok(f),
                Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(231) => last = Some(e),
                Err(e) => return Err(e),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(last.unwrap_or_else(|| other("连不上 TUN 辅助服务")))
    }
    fn request(port: &str, token: &str) -> io::Result<Child> {
        let port: u16 = port.parse().map_err(other)?;
        let key = shared::read_key(&shared::install_dir())?;
        let ts = shared::now();
        let mut pipe = open_pipe()?;
        writeln!(pipe, "tun {ts} {port} {token} {}", shared::sign(&key, ts, port, token))?;
        pipe.flush()?;
        // 第一行回「ok 进程号」或「error 原因」；组件退出后再回「exit 退出码」（或管道断开）
        let (first_tx, first_rx) = mpsc::channel();
        let (exit_tx, exit_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(pipe);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let ok = line.starts_with("ok ");
            let _ = first_tx.send(line);
            if ok {
                let mut rest = String::new();
                let _ = reader.read_line(&mut rest);
            }
            let _ = exit_tx.send(());
        });
        let first = first_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| other("TUN 辅助服务没有回应"))?;
        if first.starts_with("ok ") {
            Ok(Child(exit_rx))
        } else {
            Err(other(format!("TUN 辅助服务：{}", first.trim())))
        }
    }
}

#[cfg(windows)]
mod elevated {
    use std::{ffi::OsStr, io, os::windows::ffi::OsStrExt, path::Path};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::{
            Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE},
            Threading::{WaitForSingleObject, INFINITE},
        },
        UI::{
            Shell::{
                ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NOZONECHECKS,
                SHELLEXECUTEINFOW,
            },
            WindowsAndMessaging::SW_HIDE,
        },
    };
    pub struct Child(HANDLE);
    // 进程句柄可以在线程之间传
    unsafe impl Send for Child {}
    impl Drop for Child {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    impl Child {
        pub fn try_wait(&mut self) -> io::Result<Option<()>> {
            match unsafe { WaitForSingleObject(self.0, 0) } {
                WAIT_OBJECT_0 => Ok(Some(())),
                WAIT_TIMEOUT => Ok(None),
                _ => Err(io::Error::last_os_error()),
            }
        }
        pub fn wait(&mut self) -> io::Result<()> {
            unsafe { WaitForSingleObject(self.0, INFINITE) };
            Ok(())
        }
    }
    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }
    pub fn spawn(exe: &Path, args: &str) -> io::Result<Child> {
        let (verb, file, params) = (wide("runas".as_ref()), wide(exe.as_os_str()), wide(args.as_ref()));
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOZONECHECKS | SEE_MASK_FLAG_NO_UI;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_HIDE as _;
        // ShellExecuteEx 要求调用线程初始化过 COM（单线程套间）；已经初始化过的线程照常用
        let com = unsafe { CoInitializeEx(std::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as _) };
        let ok = unsafe { ShellExecuteExW(&mut info) };
        let err = io::Error::last_os_error();
        if com >= 0 {
            unsafe { CoUninitialize() };
        }
        if ok == 0 {
            return Err(err);
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other("未能取得虚拟网卡组件的进程"));
        }
        Ok(Child(info.hProcess))
    }
}
struct Broker {
    stream: std::net::TcpStream,
    exited: BrokerExit,
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        let _ = self.exited.recv_timeout(Duration::from_secs(6));
    }
}

fn broker(plan: &Plan) -> io::Result<(Broker, Interfaces)> {
    use ring::rand::{SecureRandom, SystemRandom};
    // configure is serialized by the control lock. A slow previous helper
    // keeps its physical binding until the system has removed its routes.
    if EGRESS.lock().unwrap().is_some() {
        return Err(invalid("上一轮虚拟网卡仍在清理，请稍后再试"));
    }
    let mut idx = indexes()?;
    if idx.v4 == 0 && idx.v6 == 0 {
        return Err(invalid("未找到可用于虚拟网卡出站的物理网卡"));
    }
    #[cfg(windows)]
    let physical_dns = if plan.strict_route {
        idx.strict_dns = true;
        Some(read_physical_dns(idx.v4, idx.v6)?)
    } else {
        None
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port().to_string();
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| invalid("random token unavailable"))?;
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let helper = std::env::current_exe()?.with_file_name(if cfg!(windows) {
        "meowx-tun.exe"
    } else {
        "meowx-tun"
    });
    if !helper.is_file() {
        return Err(invalid("找不到 MeowX 虚拟网卡组件"));
    }
    #[cfg(target_os = "linux")]
    let mut child = {
        let mut cmd = if unsafe { libc::geteuid() } == 0 {
            Command::new(&helper)
        } else {
            let mut c = Command::new("/usr/bin/pkexec");
            c.arg(&helper);
            c
        };
        cmd.args([&port, &token]);
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).spawn()?
    };
    #[cfg(windows)]
    let mut child = launch(&helper, &port, &token)?;
    // 服务或提权进程启动后，等待它连接本地控制通道。
    let deadline = Instant::now() + Duration::from_secs(50);
    let conn = loop {
        if Instant::now() > deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if child.try_wait()?.is_some() {
            return Err(invalid("虚拟网卡授权未完成或组件启动失败"));
        }
        match listener.accept() {
            Ok((mut c, _)) => {
                // Winsock inherits the listener's nonblocking mode on accept.
                // The startup handshake below uses blocking reads with deadlines.
                c.set_nonblocking(false)?;
                c.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut hello = [0u8; 64];
                if c.read_exact(&mut hello).is_ok() && hello == token.as_bytes() {
                    break c;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(30))
            }
            Err(e) => return Err(e),
        }
    };
    let (stopped, exited) = std::sync::mpsc::channel();
    #[cfg(windows)]
    if let Some(servers) = physical_dns { crate::dns::set_servers(&servers); }
    *EGRESS.lock().unwrap() = Some(idx);
    std::thread::spawn(move || {
        let _ = child.wait();
        let mut route = EGRESS.lock().unwrap();
        #[cfg(windows)] if idx.strict_dns { crate::dns::set_servers(""); }
        *route = None;
        let _ = stopped.send(());
    });
    let mut broker = Broker { stream: conn, exited };
    let conn = &mut broker.stream;
    conn.set_read_timeout(Some(Duration::from_secs(60)))?;
    conn.set_nodelay(true)?;
    let data = serde_json::to_vec(plan)?;
    conn.write_all(&(data.len() as u32).to_be_bytes())?;
    conn.write_all(&data)?;
    let mut n = [0; 2];
    conn.read_exact(&mut n)?;
    let n = u16::from_be_bytes(n) as usize;
    if n != 0 {
        let mut error = vec![0; n];
        conn.read_exact(&mut error)?;
        return Err(io::Error::other(
            String::from_utf8_lossy(&error).into_owned(),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        idx.tun = unsafe { libc::if_nametoindex(c"MeowX-Tun".as_ptr()) };
    }
    #[cfg(windows)]
    {
        // 按网卡名取序号（IP Helper），不再起 PowerShell（以前约 1 秒）
        idx.tun = crate::desktop_windows_route::index_of(NAME)?;
    }
    if idx.tun == 0 {
        return Err(invalid("找不到已启动的虚拟网卡"));
    }
    conn.set_read_timeout(None)?;
    conn.set_nonblocking(true)?;
    Ok((broker, idx))
}
pub struct Session {
    pub(super) generation: u64,
    plan: Plan,
    task: JoinHandle<()>,
    config: watch::Sender<Arc<Config>>,
    _broker: Broker,
}
impl Drop for Session {
    fn drop(&mut self) {
        *ACTIVE.lock().unwrap() = None;
        crate::observe::ledger::network(String::new());
        self.task.abort();
    }
}
pub fn configure(
    slot: &mut Option<Session>,
    raw: &serde_json::Value,
    cfg: &Arc<Config>,
    on: bool,
    rt: &tokio::runtime::Runtime,
) -> io::Result<()> {
    if !on || raw["tun"]["enable"] != true {
        slot.take();
        return Ok(());
    }
    let plan = Plan::read(raw)?;
    if let Some(s) = slot
        .as_ref()
        .filter(|s| s.plan == plan && !s.task.is_finished())
    {
        s.config.send_replace(cfg.clone());
        return Ok(());
    }
    slot.take();
    let (broker, index) = broker(&plan)?;
    static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let generation = GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let _entered = rt.enter();
    let conn = TcpStream::from_std(broker.stream.try_clone()?)?;
    let (tx, rx) = watch::channel(cfg.clone());
    let mtu = usize::from(plan.mtu);
    *ACTIVE.lock().unwrap() = Some(index);
    crate::observe::ledger::network(format!("网卡 {}",index.v4));
    let task = rt.spawn(async move {
        if let Err(e) = run(conn, rx, mtu).await {
            crate::observe::log("error", &format!("虚拟网卡已停止：{e}"));
        }
        // Session::drop waits for the helper, so perform cleanup off the async runtime.
        tokio::task::spawn_blocking(move || crate::control::desktop_disconnected(generation));
    });
    *slot = Some(Session {
        generation,
        plan,
        task,
        config: tx,
        _broker: broker,
    });
    Ok(())
}
async fn run(
    conn: TcpStream,
    mut updates: watch::Receiver<Arc<Config>>,
    mtu: usize,
) -> io::Result<()> {
    let (mut read, mut write) = conn.into_split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let (incoming, mut packets) = mpsc::channel(256);
    let receive = async {
        loop {
            let n = read.read_u32().await? as usize;
            if !(20..=65575).contains(&n) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut p = vec![0; n];
            read.read_exact(&mut p).await?;
            incoming.send(p).await.map_err(io::Error::other)?;
        }
    };
    let output = async {
        while let Some(p) = rx.recv().await {
            write.write_u32(p.len() as u32).await?;
            write.write_all(&p).await?;
        }
        Ok(())
    };
    let process = async {
        // 网卡参数未变时沿用同一套 TCP 状态。重建栈会丢掉已确认的流，
        // 应用端收不到 FIN/RST。新连接读最新配置，旧连接由关闭连接策略处理。
        let net = Arc::new(SystemNet);
        let (queue, input) = mpsc::channel(128);
        let stack = crate::ip_stack::run(input, tx.clone(), updates.clone(), net.clone(), mtu, false);
        tokio::pin!(stack);
        loop {
            let cfg = updates.borrow_and_update().clone();
            let (mut wg, mut replies) = crate::wireguard::Hub::new();
            for (index, node) in cfg.proxies.iter().enumerate() {
            if node.tailscale.is_some() { wg.start(index, LOCAL, &cfg, &net); }
        }
            let mut ipv6 = crate::ipv6_packets::Decoder::default();
            let mut parts = crate::ipv4_fragments::Reassembly::default();
            loop {
                tokio::select! {
                    result=&mut stack=>return result,
                    changed=updates.changed()=>{changed.map_err(io::Error::other)?;break;},
                    p=packets.recv()=>{let Some(p)=p else{return Ok(())};let now=Instant::now();parts.sweep(now);
                        if p.first().is_some_and(|v|v>>4==6){if let Some(ip)=ipv6.accept(p,now){if !wg.accept(&ip,LOCAL,&cfg,&net){let _=queue.try_send(ip);}}continue;}
                        if let Some(ip)=parts.accept(&p,LOCAL,now){if !wg.accept(&ip,LOCAL,&cfg,&net){let _=queue.try_send(ip.into_owned());}}},
                    Some(p)=replies.recv()=>tx.send(p).await.map_err(io::Error::other)?,
                }
            }
        }
    };
    tokio::select! {v=receive=>v,v=output=>v,v=process=>v}
}
static FLOWS: std::sync::LazyLock<
    Mutex<std::collections::HashMap<(crate::nat::Flow, bool), (String, Option<Instant>)>>,
> = std::sync::LazyLock::new(Default::default);
pub fn forced(flow: crate::nat::Flow, udp: bool) -> Option<String> {
    FLOWS
        .lock()
        .unwrap()
        .get(&(flow, udp))
        .filter(|e| e.1.is_none_or(|t| t > Instant::now()))
        .map(|e| e.0.clone())
}
struct Registration((crate::nat::Flow, bool));
impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(e) = FLOWS.lock().unwrap().get_mut(&self.0) {
            e.1 = Some(Instant::now() + Duration::from_secs(60));
        }
    }
}
pub(crate) fn bind_overlay6(fd:Handle)->io::Result<()> {
    let idx=ACTIVE.lock().unwrap().ok_or(invalid("virtual adapter unavailable"))?.tun;
    bind_interface(fd,idx,idx)
}
pub async fn overlay(
    name: &str,
    dst: std::net::SocketAddrV4,
) -> io::Result<(crate::transport::BoxStream, Box<dyn Send + Sync>)> {
    let idx = ACTIVE
        .lock()
        .unwrap()
        .ok_or(invalid("此出站需要开启虚拟网卡"))?
        .tun;
    let socket = tokio::net::TcpSocket::new_v4()?;
    bind_interface(crate::socket::handle(&socket), idx, idx)?;
    socket.bind((LOCAL, 0).into())?;
    let std::net::SocketAddr::V4(src) = socket.local_addr()? else {
        return Err(invalid("invalid overlay address"));
    };
    let flow = crate::nat::Flow { src, dst };
    {
        let mut m = FLOWS.lock().unwrap();
        m.retain(|_, v| v.1.is_none_or(|t| t > Instant::now()));
        if m.len() >= 8192 || m.contains_key(&(flow, false)) {
            return Err(invalid("overlay busy"));
        }
        m.insert((flow, false), (name.to_owned(), None));
    }
    let guard = Registration((flow, false));
    let stream = socket.connect(dst.into()).await?;
    Ok((Box::new(stream), Box::new(guard)))
}
pub async fn overlay_datagrams(
    name: &str,
    assoc: &crate::udp::Association,
    mut outgoing: mpsc::Receiver<crate::udp::Datagram>,
) -> io::Result<()> {
    let sock = std::net::UdpSocket::bind((LOCAL, 0))?;
    let tun = ACTIVE
        .lock()
        .unwrap()
        .ok_or(invalid("virtual adapter unavailable"))?
        .tun;
    bind_interface(crate::socket::handle(&sock), tun, tun)?;
    let std::net::SocketAddr::V4(src) = sock.local_addr()? else {
        return Err(invalid("invalid mesh source"));
    };
    sock.set_nonblocking(true)?;
    let sock = tokio::net::UdpSocket::from_std(sock)?;
    let mut guards = std::collections::HashMap::new();
    let mut buf = vec![0; 65535];
    loop {
        tokio::select! {
            item=outgoing.recv()=>{let Some(msg)=item else{return Ok(())};
                if !guards.contains_key(&msg.dst){
                    if guards.len()>=256{continue}
                    let flow=crate::nat::Flow{src,dst:msg.dst};
                    let mut map=FLOWS.lock().unwrap();map.retain(|_,v|v.1.is_none_or(|t|t>Instant::now()));
                    if map.len()>=8192{continue}
                    map.insert((flow,true),(name.to_owned(),None));
                    guards.insert(msg.dst,Registration((flow,true)));
                }
                sock.send_to(&msg.payload,msg.dst).await?;assoc.meter.count(msg.payload.len(),true);
            },
            result=sock.recv_from(&mut buf)=>{let (n,peer)=result?;
                if let std::net::SocketAddr::V4(v)=peer {assoc.deliver(v,&buf[..n]).await?;}
            },
            _=tokio::time::sleep(Duration::from_secs(60))=>return Ok(()),
        }
    }
}
#[cfg(windows)]
pub fn identity_blob(data: &[u8], seal: bool) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        if seal {
            CryptProtectData(
                &input,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    unsafe {
        let memory = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let result = memory.to_vec();
        zeroize::Zeroize::zeroize(memory);
        LocalFree(out.pbData.cast());
        Ok(result)
    }
}

#[cfg(test)]
mod broker_tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn network_change_preserves_tun_and_strict_binding_during_outage() {
        let mut active = Interfaces { v4: 3, v6: 4, tun: 7, strict_dns: true };
        let mut egress = Interfaces { tun: 0, ..active };
        for (v4, v6) in [(0, 0), (12, 0), (12, 13)] {
            NetworkUpdate { v4, v6, dns: None }.update(&mut active, &mut egress);
            assert_eq!((active.v4, active.v6, active.tun), (v4, v6, 7));
            assert_eq!((egress.v4, egress.v6, egress.tun), (v4, v6, 0));
            assert!(active.strict_dns && egress.strict_dns);
        }
    }

    #[test]
    fn broker_drop_closes_ipc_and_waits_for_route_cleanup() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut helper, _) = listener.accept().unwrap();
        helper.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (stopped, exited) = std::sync::mpsc::channel();
        let (cleaned, observed) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            assert_eq!(helper.read(&mut [0]).unwrap(), 0);
            cleaned.send(()).unwrap();
            stopped.send(()).unwrap();
        });
        drop(Broker { stream, exited });
        assert!(observed.try_recv().is_ok());
        worker.join().unwrap();
    }
}
