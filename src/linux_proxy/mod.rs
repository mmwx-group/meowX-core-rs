//! Linux socket handling shared by the desktop library and standalone gateway.
mod common;
pub(crate) mod dns;
pub(crate) mod tproxy;
use crate::{config::invalid, ingress::SystemNet};
pub(crate) use common::{address, bootstrap, number, routing_mark};
use serde_json::Value;
use std::{
    io,
    net::SocketAddr,
    os::fd::{AsRawFd, BorrowedFd, RawFd},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
};

static MARK: AtomicU32 = AtomicU32::new(0);

fn headless() -> bool {
    #[cfg(feature = "gateway")]
    {
        crate::gateway::active()
    }
    #[cfg(not(feature = "gateway"))]
    {
        false
    }
}
pub(crate) fn active() -> bool {
    MARK.load(Ordering::Acquire) != 0 || headless()
}
pub(crate) fn set_mark(mark: u32) {
    MARK.store(mark, Ordering::Release)
}
pub(crate) fn mark(fd: RawFd) -> io::Result<()> {
    apply_mark(fd, MARK.load(Ordering::Acquire))
}
fn apply_mark(fd: RawFd, value: u32) -> io::Result<()> {
    if value != 0 {
        // SAFETY: callers keep the socket open for this synchronous setsockopt.
        let socket = unsafe { BorrowedFd::borrow_raw(fd) };
        socket2::SockRef::from(&socket)
            .set_mark(value)
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("SO_MARK={value} failed, check CAP_NET_ADMIN: {e}"),
                )
            })?;
    }
    Ok(())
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

// The CLI owns its own event loop. A desktop listener exists only between
// startListener and stopListener, even when the profile was loaded earlier.
#[derive(Debug, Default, PartialEq, Eq)]
struct Plan {
    port: u16,
    mark: u32,
    dns: Option<SocketAddr>,
    bootstrap: String,
}
impl Plan {
    fn read(raw: &Value) -> io::Result<Self> {
        let port = u16::try_from(number(&raw["tproxy-port"])?)
            .map_err(|_| invalid("invalid tproxy-port"))?;
        if port == 0 {
            return Ok(Self::default());
        }
        if raw["tun"]["enable"] == true {
            return Err(invalid("启用 TProxy 前请先关闭 TUN，避免重复接管流量"));
        }
        let mark = routing_mark(raw, port)?;
        let dns = if raw["dns"]["enable"] == false {
            None
        } else {
            address(&raw["dns"]["listen"])?
        };
        // A subscription may contain a wildcard DNS listener. Respect the
        // desktop client's local-only setting even when TProxy is enabled.
        let dns = dns.map(|addr| {
            if raw["allow-lan"] != true && !addr.ip().is_loopback() {
                let local = if addr.is_ipv4() {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                } else {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                };
                SocketAddr::new(local, addr.port())
            } else {
                addr
            }
        });
        let mixed = number(&raw["mixed-port"])?;
        if mixed == u32::from(port)
            || dns.is_some_and(|d| d.port() == port || u32::from(d.port()) == mixed)
        {
            return Err(invalid("TProxy、DNS 和混合代理端口不能重复"));
        }
        let bootstrap = bootstrap(raw, dns)?;
        Ok(Self {
            port,
            mark,
            dns,
            bootstrap,
        })
    }
}

type Sockets = (TcpListener, UdpSocket);
fn start(port: u16, (tcp, udp): Sockets, transparent: bool) -> JoinHandle<()> {
    let reserved = crate::mesh_inbound::ListenerPort::reserve(port);
    crate::control::RT.spawn(async move {
        let _reserved = reserved;
        let result = if transparent {
            tokio::select! {
                r=tproxy::tcp(tcp)=>r,
                r=tproxy::udp(udp)=>r,
            }
        } else {
            tokio::select! {
                r=dns::tcp(tcp)=>r,
                r=dns::udp(udp)=>r,
            }
        };
        if let Err(e) = result {
            crate::observe::log("error", &format!("Linux 端口 {port} 已停止监听：{e}"));
        }
    })
}
#[derive(Default)]
pub(crate) struct Listeners {
    plan: Plan,
    proxy: Option<JoinHandle<()>>,
    dns: Option<JoinHandle<()>>,
    pub(crate) retired: Vec<JoinHandle<()>>,
}
pub(crate) struct Pending {
    plan: Plan,
    proxy: Option<Sockets>,
    dns: Option<Sockets>,
}
fn dns_pair(addr: SocketAddr, value: u32) -> io::Result<Sockets> {
    let tcp = std::net::TcpListener::bind(addr)?;
    let udp = std::net::UdpSocket::bind(addr)?;
    tcp.set_nonblocking(true)?;
    udp.set_nonblocking(true)?;
    apply_mark(tcp.as_raw_fd(), value)?;
    apply_mark(udp.as_raw_fd(), value)?;
    Ok((TcpListener::from_std(tcp)?, UdpSocket::from_std(udp)?))
}

impl Listeners {
    pub(crate) fn retire(&mut self, task: JoinHandle<()>) {
        task.abort();
        self.retired.push(task);
    }
    fn stop_proxy(&mut self) {
        if let Some(task) = self.proxy.take() {
            self.retire(task);
        }
    }
    fn stop_dns(&mut self) {
        if let Some(task) = self.dns.take() {
            self.retire(task);
        }
    }
    // Reserve every new socket before touching TUN, the mixed listener or
    // the active configuration. Failed updates simply drop these handles.
    pub(crate) fn prepare(&self, raw: &Value) -> io::Result<Pending> {
        let plan = if headless() {
            Plan::default()
        } else {
            Plan::read(raw)?
        };
        if self.plan.port != 0 && plan.port != 0 && self.plan.mark != plan.mark {
            return Err(invalid("修改 routing-mark 前请先停止代理"));
        }
        let _entered = crate::control::RT.enter();
        let port = plan.port;
        let proxy = if port != 0
            && (port != self.plan.port || self.proxy.as_ref().is_none_or(|w| w.is_finished()))
        {
            Some(tproxy::bind(port, plan.mark).map_err(|e| {
                let hint = if e.kind() == io::ErrorKind::PermissionDenied {
                    "，请检查 CAP_NET_ADMIN 和透明代理权限"
                } else {
                    ""
                };
                io::Error::new(
                    e.kind(),
                    format!("TProxy TCP/UDP 端口 {port} 启动失败{hint}：{e}"),
                )
            })?)
        } else {
            None
        };
        let dns = match plan.dns {
            Some(addr)
                if plan.dns != self.plan.dns
                    || self.dns.as_ref().is_none_or(|w| w.is_finished()) =>
            {
                Some(dns_pair(addr, plan.mark).map_err(|e| {
                    io::Error::new(e.kind(), format!("DNS TCP/UDP {addr} 启动失败：{e}"))
                })?)
            }
            _ => None,
        };
        Ok(Pending { plan, proxy, dns })
    }
    pub(crate) fn install(&mut self, pending: Pending) {
        let Pending { plan, proxy, dns } = pending;
        if plan.port == 0 {
            self.stop();
            return;
        }
        if self.plan.port == 0 || self.plan.bootstrap != plan.bootstrap {
            crate::dns::transparent_servers(Some(&plan.bootstrap));
        }
        set_mark(plan.mark);
        if let Some(sockets) = proxy {
            self.stop_proxy();
            self.proxy = Some(start(plan.port, sockets, true));
        }
        if let Some(sockets) = dns {
            self.stop_dns();
            self.dns = Some(start(plan.dns.unwrap().port(), sockets, false));
        } else if plan.dns.is_none() {
            self.stop_dns();
        }
        self.plan = plan;
    }
    pub(crate) fn stop(&mut self) {
        if self.plan.port == 0 {
            return;
        }
        self.stop_proxy();
        self.stop_dns();
        set_mark(0);
        crate::dns::transparent_servers(None);
        self.plan = Plan::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn disabled_by_default_and_tun_still_works() {
        for raw in [
            json!({"dns":{"listen":"0.0.0.0:10053"},"routing-mark":666}),
            json!({"tproxy-port":0,"tun":{"enable":true}}),
        ] {
            assert_eq!(Plan::read(&raw).unwrap(), Plan::default());
        }
    }
    #[test]
    fn validates_listener_policy() {
        let mut raw = json!({"tproxy-port":"9888","dns":{"listen":"0.0.0.0:1053","default-nameserver":["192.0.2.2:5353"]}});
        let plan = Plan::read(&raw).unwrap();
        assert_eq!((plan.port, plan.mark), (9888, 666));
        assert_eq!(plan.dns.unwrap().to_string(), "127.0.0.1:1053");
        raw["allow-lan"] = json!(true);
        raw["routing-mark"] = json!("0x2a");
        let plan = Plan::read(&raw).unwrap();
        assert_eq!(plan.mark, 42);
        assert_eq!(plan.dns.unwrap().to_string(), "0.0.0.0:1053");
        for (k, v) in [
            ("mixed-port", json!(9888)),
            ("mixed-port", json!(1053)),
            ("routing-mark", json!(0)),
            ("tproxy-port", json!(65536)),
            ("tproxy-port", json!(-4)),
            ("tun", json!({"enable":true})),
            ("dns", json!({"listen":"127.0.0.1:9888"})),
            (
                "dns",
                json!({"listen":"127.0.0.1:1054","nameserver":["127.0.0.1:1054"]}),
            ),
        ] {
            let mut test = raw.clone();
            test[k] = v;
            assert!(Plan::read(&test).is_err(), "{test}");
        }
    }
}
