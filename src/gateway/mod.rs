//! Headless Linux gateway. Only this binary activates the process-wide egress
//! mark. Mobile, desktop and library users keep their existing network policy.
mod api;
mod feed;
pub(crate) use feed::log;
mod dns;
mod settings;
mod tproxy;

use self::settings::{Args, Settings};
use crate::{config::invalid, control, ingress::SystemNet};
use serde_json::{json, Value};
use std::{
    io,
    net::SocketAddr,
    os::fd::{AsRawFd, BorrowedFd, RawFd},
    process::ExitCode,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    signal::unix::{signal, SignalKind},
    task::JoinSet,
};
pub(crate) use tproxy::udp_reply;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static MARK: AtomicU32 = AtomicU32::new(0);
pub(crate) fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}
pub(crate) fn mark(fd: RawFd) -> io::Result<()> {
    let value = MARK.load(Ordering::Relaxed);
    if value != 0 {
        // SAFETY: callers own the open socket for this synchronous setsockopt.
        let socket = unsafe { BorrowedFd::borrow_raw(fd) };
        socket2::SockRef::from(&socket)
            .set_mark(value)
            .map_err(|e| {
                io::Error::other(format!("SO_MARK={value} failed, check CAP_NET_ADMIN: {e}"))
            })?;
    }
    Ok(())
}

struct Live {
    args: Args,
    settings: Settings,
    raw: Value,
    selections: Value,
    policy: tokio::sync::watch::Sender<Arc<crate::ingress::Policy>>,
}
type State = Arc<Mutex<Live>>;

fn preflight(raw: &Value) -> io::Result<()> {
    let view = control::compile_view(raw)?;
    if let Some(warnings) = view["profile-warnings"].as_array() {
        for item in warnings {
            if item["code"] == "rule-skipped" {
                return Err(io::Error::other(format!(
                    "rule would be skipped at {}",
                    item["node"]
                )));
            }
        }
    }
    if let Some(items) = view["disabled-nodes"].as_array().filter(|a| !a.is_empty()) {
        return Err(io::Error::other(format!(
            "{} unsupported proxy nodes, refusing partial routing",
            items.len()
        )));
    }
    Ok(())
}

impl Live {
    fn load(args: Args) -> io::Result<Self> {
        let mut raw = args.read()?;
        let settings = Settings::check(&mut raw)?;
        crate::geodata::set_home(&args.home);
        preflight(&raw)?;
        let selections = if raw["profile"]["store-selected"] == true {
            std::fs::read(args.home.join("gateway-selected.json"))
                .ok()
                .and_then(|v| serde_json::from_slice::<Value>(&v).ok())
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}))
        } else {
            json!({})
        };
        let (policy, _) =
            tokio::sync::watch::channel(Arc::new(crate::ingress::Policy::parse(&raw)?));
        Ok(Self {
            args,
            raw,
            settings,
            selections,
            policy,
        })
    }
    fn select(&mut self, group: &str, member: &str) -> io::Result<()> {
        control::dispatch(
            "changeProxy",
            &json!({"group-name":group,"proxy-name":member}),
        )?;
        self.selections[group] = json!(member);
        if self.raw["profile"]["store-selected"] == true {
            let mut out = tempfile::NamedTempFile::new_in(&self.args.home)?;
            serde_json::to_writer(out.as_file_mut(), &self.selections)?;
            out.persist(self.args.home.join("gateway-selected.json"))
                .map_err(|e| e.error)?;
        }
        Ok(())
    }
    fn reload(&mut self, patch: Option<Value>) -> io::Result<()> {
        let mut raw = if let Some(patch) = patch {
            let mut raw = self.raw.clone();
            let obj = patch
                .as_object()
                .ok_or(invalid("PATCH expects an object"))?;
            for (k, v) in obj {
                if !matches!(
                    k.as_str(),
                    "mode"
                        | "log-level"
                        | "ipv6"
                        | "allow-lan"
                        | "mixed-port"
                        | "tcp-concurrent"
                        | "unified-delay"
                ) {
                    return Err(invalid("unsupported setting"));
                }
                raw[k] = v.clone();
            }
            raw
        } else {
            self.args.read()?
        };
        let settings = Settings::check(&mut raw)?;
        if settings.tproxy != self.settings.tproxy
            || settings.dns != self.settings.dns
            || settings.controller != self.settings.controller
            || settings.mark != self.settings.mark
            || settings.secret != self.settings.secret
            || settings.explicit != self.settings.explicit
        {
            return Err(invalid(
                "listeners, mark or secret changed; restart required",
            ));
        }
        preflight(&raw)?;
        let policy = crate::ingress::Policy::parse(&raw)?;
        control::install_gateway(raw.clone(), self.selections.clone())?;
        self.policy.send_replace(Arc::new(policy));
        crate::dns::set_servers(&settings.bootstrap);
        self.settings = settings;
        self.raw = raw;
        Ok(())
    }
}
pub(crate) async fn accept(server: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    loop {
        match server.accept().await {
            Ok(pair) => return Ok(pair),
            Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
            Err(e) if crate::socket::local_exhaustion(&e) => {
                tokio::time::sleep(Duration::from_millis(250)).await
            }
            Err(e) => return Err(e),
        }
    }
}
async fn serve(live: Live) -> io::Result<()> {
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;
    let settings = live.settings.clone();
    crate::observe::logging(true);
    let mut tasks: JoinSet<io::Result<()>> = JoinSet::new();
    let tp = if settings.tproxy > 0 {
        Some(tproxy::bind(settings.tproxy)?)
    } else {
        None
    };
    let dns = if let Some(addr) = settings.dns {
        let udp = UdpSocket::bind(addr).await?;
        let tcp = TcpListener::bind(addr).await?;
        mark(udp.as_raw_fd())?;
        mark(tcp.as_raw_fd())?;
        Some((udp, tcp))
    } else {
        None
    };
    let api = if let Some(addr) = settings.controller {
        let tcp = TcpListener::bind(addr).await?;
        mark(tcp.as_raw_fd())?;
        Some(tcp)
    } else {
        None
    };
    let mut explicit = Vec::new();
    for (addr, socks) in &settings.explicit {
        let listener = TcpListener::bind(addr).await?;
        mark(listener.as_raw_fd())?;
        explicit.push((listener, live.policy.subscribe(), *socks));
    }
    let state = Arc::new(Mutex::new(live));
    let shared = state.clone();
    tokio::task::spawn_blocking(move || {
        let live = shared.lock().unwrap();
        control::dispatch("initClash", &json!({"home-dir":live.args.home}))?;
        control::install_gateway(live.raw.clone(), live.selections.clone())?;
        control::dispatch("startListener", &json!({}))?;
        Ok::<_, io::Error>(())
    })
    .await??;
    for (listener, policy, socks) in explicit {
        tasks.spawn(crate::ingress::explicit_listener(listener, policy, socks));
    }
    if let Some((tcp, udp)) = tp {
        tasks.spawn(tproxy::tcp(tcp));
        tasks.spawn(tproxy::udp(udp));
    }
    if let Some((udp, tcp)) = dns {
        tasks.spawn(dns::udp(udp));
        tasks.spawn(dns::tcp(tcp));
    }
    if let Some(tcp) = api {
        tasks.spawn(api::serve(tcp, state.clone(), settings.secret));
    }
    eprintln!(
        "meowx-core ready tproxy={} mark={} dns={:?} controller={:?} mixed={}",
        settings.tproxy, settings.mark, settings.dns, settings.controller, settings.mixed
    );
    loop {
        tokio::select! {
            _=term.recv()=>break,
            _=interrupt.recv()=>break,
            _=hup.recv()=>{
                let shared=state.clone();
                tokio::task::spawn_blocking(move||{
                    match shared.lock().unwrap().reload(None){
                        Ok(())=>eprintln!("gateway configuration reloaded"),
                        Err(e)=>eprintln!("reload failed, keeping previous configuration: {e}"),
                    }
                });
            },
            Some(result)=tasks.join_next(),if !tasks.is_empty()=>{
                result??;
                return Err(io::Error::other("listener stopped unexpectedly"))
            }
        }
    }
    tasks.shutdown().await;
    Ok(())
}

fn run() -> io::Result<()> {
    let Some(args) = Args::parse()? else {
        return Ok(());
    };
    let live = Live::load(args)?;
    if live.args.test {
        println!(
            "configuration file {} test is successful",
            live.args.path.display()
        );
        return Ok(());
    }
    MARK.store(live.settings.mark, Ordering::Relaxed);
    ACTIVE.store(true, Ordering::Release);
    crate::dns::set_servers(&live.settings.bootstrap);
    let result = control::RT.block_on(serve(live));
    crate::fake_ip::flush();
    let _ = control::dispatch("shutdown", &Value::Null);
    result
}
pub fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("meowx-core: {e}");
            ExitCode::FAILURE
        }
    }
}
