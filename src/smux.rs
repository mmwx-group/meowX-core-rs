use crate::{
    config::{invalid, Config, Target},
    datagram::socks_address,
    nat::Flow,
    observe::Metered,
    relay::{Command, Network},
    transport::BoxStream,
};
use serde::Deserialize;
use serde_json::Value;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Weak,
    },
    time::Duration,
};
use tokio::{
    io::{self as aio, AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
    time::timeout,
};
#[path = "smux_wire.rs"]
mod wire;
pub(crate) const HOST: &str = "sp.mux.sing-box.arpa";
const PORT: u16 = 444;
#[derive(Clone, Copy)]
#[repr(u8)]
enum Protocol {
    Smux = 0,
    Yamux = 1,
    H2mux = 2,
}
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Options {
    enabled: bool,
    protocol: String,
    max_connections: i64,
    max_streams: i64,
    min_streams: i64,
    padding: bool,
    only_tcp: bool,
    brutal_opts: Value,
}
pub(crate) struct Plan {
    proto: Protocol,
    padding: bool,
    pub only_tcp: bool,
    max_conn: usize,
    max_streams: usize,
    min_streams: usize,
    brutal: Option<u64>,
    disable_brutal: AtomicBool,
    sessions: Mutex<Vec<Arc<Session>>>,
}
impl Options {
    pub fn build(self, allowed: bool) -> io::Result<Option<Arc<Plan>>> {
        if !self.enabled || !allowed {
            return Ok(None);
        }
        let proto = match self.protocol.trim().to_ascii_lowercase().as_str() {
            "" | "h2mux" => Protocol::H2mux,
            "smux" => Protocol::Smux,
            "yamux" => Protocol::Yamux,
            _ => return Err(invalid("unsupported smux protocol")),
        };
        let brutal = if self.brutal_opts["enabled"] == true {
            {
                let rate = &self.brutal_opts["down"];
                let n = rate.as_u64().map_or_else(
                    || crate::hysteria2::bandwidth(rate.as_str().unwrap_or("")),
                    |v| v.saturating_mul(125000),
                );
                (n >= 65536).then_some(n)
            }
        } else {
            None
        };
        Ok(Some(Arc::new(Plan {
            proto,
            padding: self.padding,
            only_tcp: self.only_tcp,
            max_conn: self.max_connections.max(0) as usize,
            max_streams: self.max_streams.max(0) as usize,
            min_streams: self.min_streams.max(0) as usize,
            brutal,
            disable_brutal: AtomicBool::new(false),
            sessions: Default::default(),
        })))
    }
}
struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct Session {
    network: u64,
    link: wire::Link,
    _driver: Driver,
    active: AtomicUsize,
}
struct Lease {
    session: Arc<Session>,
    plan: Weak<Plan>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        if self.session.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            let session = Arc::downgrade(&self.session);
            let plan = self.plan.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                if let (Some(p), Some(s)) = (plan.upgrade(), session.upgrade()) {
                    p.sessions
                        .lock()
                        .await
                        .retain(|x| !Arc::ptr_eq(x, &s) || x.active.load(Ordering::Acquire) > 0);
                }
            });
        }
    }
}
fn physical<N: Network>(
    cfg: Arc<Config>,
    net: N,
    flow: Flow,
    target: Target,
    path: Vec<usize>,
) -> (BoxStream, Driver) {
    let (app, peer) = aio::duplex(65536);
    let driver = tokio::spawn(async move {
        let magic = Flow {
            src: flow.src,
            dst: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT),
        };
        let _ = crate::relay::forward(
            Metered::hop(peer),
            magic,
            &cfg,
            &net,
            target,
            Command::MuxCarrier,
            path,
        )
        .await;
    });
    (Box::new(app), Driver(driver))
}
impl Plan {
    async fn lease<N: Network>(
        self: &Arc<Self>,
        cfg: &Arc<Config>,
        net: &N,
        flow: Flow,
        target: Target,
        path: &[usize],
    ) -> io::Result<Lease> {
        let mut pool = self.sessions.lock().await;
        let network = crate::dns::network_epoch();
        pool.retain(|s| s.network == network && !s._driver.0.is_finished());
        let best = pool.iter().min_by_key(|s| s.active.load(Ordering::Acquire));
        let brutal = self
            .brutal
            .filter(|_| !self.disable_brutal.load(Ordering::Relaxed));
        let reuse = best.filter(|s| {
            let n = s.active.load(Ordering::Acquire);
            brutal.is_some()
                || n == 0
                || if self.max_conn > 0 {
                    pool.len() >= self.max_conn || n < self.min_streams
                } else {
                    n < self.max_streams
                }
        });
        let session = if let Some(s) = reuse {
            s.clone()
        } else {
            let (socket, driver) = physical(cfg.clone(), net.clone(), flow, target, path.to_vec());
            let link = wire::Link::new(
                wire::prepare(socket, self.proto, self.padding).await?,
                self.proto,
            )
            .await?;
            if let Some(rate) = brutal {
                let mut ctrl = link.open().await?;
                let mut msg = vec![0, 0];
                msg.extend(socks_address(
                    SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
                    Some("_BrutalBwExchange"),
                )?);
                msg.extend(rate.to_be_bytes());
                ctrl.write_all(&msg).await?;
                ctrl.flush().await?;
                if ctrl.read_u8().await? != 0 || ctrl.read_u8().await? != 1 {
                    self.disable_brutal.store(true, Ordering::Relaxed);
                    return Err(invalid("smux server rejected brutal option"));
                }
                let _peer_rate = ctrl.read_u64().await?;
            }
            let session = Arc::new(Session {
                network,
                link,
                _driver: driver,
                active: AtomicUsize::new(0),
            });
            if network == crate::dns::network_epoch() {
                pool.push(session.clone());
            }
            session
        };
        session.active.fetch_add(1, Ordering::AcqRel);
        Ok(Lease {
            session,
            plan: Arc::downgrade(self),
        })
    }
    pub async fn relay<N: Network>(
        self: &Arc<Self>,
        mut client: Metered,
        flow: Flow,
        cfg: &Arc<Config>,
        net: &N,
        target: Target,
        command: Command<'_>,
        path: &[usize],
    ) -> io::Result<()> {
        let mut header = Vec::new();
        match command {
            Command::Tcp(name) => {
                header.extend([0, 0]);
                header.extend(socks_address(flow.dst, name)?);
            }
            Command::Udp(..) => {
                header.extend([0, 3]);
                header.extend(socks_address(
                    SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT),
                    Some(HOST),
                )?);
            }
            Command::MuxCarrier => return Err(invalid("recursive smux carrier")),
        }
        let (_lease, stream) = timeout(Duration::from_secs(12), async {
            for _ in 0..2 {
                let lease = match self.lease(cfg, net, flow, target, path).await {
                    Ok(s) => s,
                    Err(e) if self.disable_brutal.load(Ordering::Relaxed) => {
                        let _ = e;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                if let Ok(mut socket) = lease.session.link.open().await {
                    if socket.write_all(&header).await.is_ok() && socket.flush().await.is_ok() {
                        return Ok((lease, socket));
                    }
                }
                self.sessions
                    .lock()
                    .await
                    .retain(|s| !Arc::ptr_eq(s, &lease.session));
            }
            Err(invalid("smux session unavailable"))
        })
        .await??;
        let (mut r, mut w) = aio::split(stream);
        let (mut input, mut output) = client.split();
        let upload = async {
            aio::copy(&mut input, &mut w).await?;
            w.shutdown().await
        };
        let download = async {
            if r.read_u8().await? != 0 {
                return Err(invalid("smux outbound refused stream"));
            }
            aio::copy(&mut r, &mut output).await?;
            output.shutdown().await
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_live_driver_on_the_previous_network_is_not_reused() {
        let plan = Options {
            enabled: true,
            protocol: "smux".into(),
            ..Default::default()
        }
        .build(true)
        .unwrap()
        .unwrap();
        let (wire, _peer) = aio::duplex(128);
        let old = Arc::new(Session {
            network: crate::dns::network_epoch().wrapping_sub(1),
            link: wire::Link::new(Box::new(wire), Protocol::Smux)
                .await
                .unwrap(),
            _driver: Driver(tokio::spawn(std::future::pending())),
            active: AtomicUsize::new(0),
        });
        plan.sessions.lock().await.push(old.clone());
        let cfg = Arc::new(Config::parse(b"rules: ['MATCH,DIRECT']").unwrap());
        let flow = Flow {
            src: "127.0.0.1:1234".parse().unwrap(),
            dst: "127.0.0.1:4321".parse().unwrap(),
        };
        let lease = plan
            .lease(&cfg, &crate::ingress::SystemNet, flow, Target::Reject, &[])
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&lease.session, &old));
        assert!(!old._driver.0.is_finished());
    }
}
