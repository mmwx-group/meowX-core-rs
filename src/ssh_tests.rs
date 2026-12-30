//! Offline SSH outbound tests against an in-process russh server that implements
//! `direct-tcpip` by dialing the requested target.

use crate::{config::Config, nat::Flow, relay::relay};
use russh::{
    keys::{PrivateKey, PublicKey},
    server::{self, Auth, Msg, Session},
    Channel, ChannelOpenFailure,
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/resources/ssh");
fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).unwrap()
}

#[derive(Default)]
struct Counters {
    connections: AtomicUsize,
    channels: AtomicUsize,
    sessions: Mutex<Vec<JoinHandle<()>>>,
    /// Set to stop forwarding while keeping the sockets open (a silent NAT drop).
    frozen: tokio::sync::watch::Sender<bool>,
    closed: AtomicUsize,
}

struct Server {
    addr: SocketAddr,
    counters: Arc<Counters>,
}

impl Server {
    async fn start(allowed_keys: Vec<PublicKey>) -> io::Result<Self> {
        let host = russh::keys::decode_secret_key(&fixture("host"), None).unwrap();
        let config = Arc::new(server::Config {
            keys: vec![host],
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let counters = Arc::<Counters>::default();
        let shared = counters.clone();
        let allowed: Arc<[PublicKey]> = allowed_keys.into();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                shared.connections.fetch_add(1, Ordering::SeqCst);
                let handler = Peer {
                    counters: shared.clone(),
                    allowed: allowed.clone(),
                };
                let config = config.clone();
                // The session runs on one end of a pipe; the cuttable copy task carries the TCP.
                let (inner, mut outer) = tokio::io::duplex(1 << 16);
                tokio::spawn(async move {
                    if let Ok(running) = server::run_stream(config, inner, handler).await {
                        let _ = running.await;
                    }
                });
                let mut frozen = shared.frozen.subscribe();
                frozen.mark_unchanged();
                let already = *frozen.borrow();
                let counters = shared.clone();
                let wire = tokio::spawn(async move {
                    let mut tcp = tcp;
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut tcp, &mut outer) => {
                            counters.closed.fetch_add(1, Ordering::SeqCst);
                        }
                        _ = async { if already { frozen.changed().await.ok(); } frozen.wait_for(|f| *f).await.ok(); } => std::future::pending().await,
                    }
                });
                shared.sessions.lock().unwrap().push(wire);
            }
        });
        Ok(Self { addr, counters })
    }
    fn connections(&self) -> usize {
        self.counters.connections.load(Ordering::SeqCst)
    }
    fn channels(&self) -> usize {
        self.counters.channels.load(Ordering::SeqCst)
    }
    fn closed(&self) -> usize {
        self.counters.closed.load(Ordering::SeqCst)
    }
    /// Blackholes current connections without closing them; later ones work normally.
    fn freeze(&self) {
        self.counters.frozen.send_replace(true);
    }
    /// Kills every server-side session without a goodbye, like a NAT drop or server restart.
    fn kill_sessions(&self) {
        for task in self.counters.sessions.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

struct Peer {
    counters: Arc<Counters>,
    allowed: Arc<[PublicKey]>,
}

impl server::Handler for Peer {
    type Error = russh::Error;
    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if user == "u" && password == "p" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let known = self
            .allowed
            .iter()
            .any(|k| k.key_data() == key.public_key.key_data());
        Ok(if user == "u" && known {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.counters.channels.fetch_add(1, Ordering::SeqCst);
        if port == 9 {
            // A target the server takes too long to reach; confirms only after the client gave up.
            tokio::spawn(async move {
                tokio::time::sleep(super::OPEN_TIMEOUT * 2).await;
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
            });
            return Ok(());
        }
        match TcpStream::connect((host, port as u16)).await {
            Ok(mut target) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                });
            }
            Err(_) => reply.reject(ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }
}

/// Echo target: replies "echo:" + everything it read, after the client half-closes.
async fn echo_target() -> io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut data = Vec::new();
                s.read_to_end(&mut data).await?;
                s.write_all(b"echo:").await?;
                s.write_all(&data).await?;
                s.shutdown().await
            });
        }
    });
    Ok(addr)
}

fn config(server: &Server, auth: &str) -> io::Result<Arc<Config>> {
    let host_key = fixture("host.pub");
    Config::parse(
        format!(
            "proxies: [{{name: S, type: ssh, server: 127.0.0.1, port: {}, username: u, {auth}, host-key: ['{}']}}]\nrules: ['MATCH,S']",
            server.addr.port(),
            host_key.trim(),
        )
        .as_bytes(),
    )
    .map(Arc::new)
}

async fn flow(cfg: &Arc<Config>, target: SocketAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let ingress = TcpListener::bind("127.0.0.1:0").await?;
    let mut app = TcpStream::connect(ingress.local_addr()?).await?;
    let client = ingress.accept().await?.0;
    let SocketAddr::V4(dst) = target else { unreachable!() };
    let flow = Flow {
        src: "10.77.0.1:2222".parse().unwrap(),
        dst,
    };
    let cfg = cfg.clone();
    let task = tokio::spawn(async move { relay(client, flow, &cfg, &Net).await });
    app.write_all(payload).await?;
    app.shutdown().await?;
    let mut observed = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), app.read_to_end(&mut observed)).await;
    let relayed = task.await.unwrap();
    relayed?;
    read??;
    Ok(observed)
}

#[derive(Clone, Copy)]
struct Net;
impl crate::relay::Network for Net {
    fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
        Ok(())
    }
    async fn resolve(&self, _: &str) -> io::Result<Vec<Ipv4Addr>> {
        Ok(vec![Ipv4Addr::LOCALHOST])
    }
}

fn ssh_pool(cfg: &Config) -> &super::Pool {
    &cfg.proxies[0].ssh.as_ref().unwrap().pool
}

#[tokio::test]
async fn password_flows_share_one_connection() -> io::Result<()> {
    let _isolation = crate::CONNECTION_TEST.lock().unwrap();
    let server = Server::start(Vec::new()).await?;
    let target = echo_target().await?;
    let cfg = config(&server, "password: p")?;
    for i in 0..3 {
        let body = format!("seq{i}");
        assert_eq!(flow(&cfg, target, body.as_bytes()).await?, format!("echo:{body}").as_bytes());
    }
    let parallel = (0..4).map(|i| {
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let body = vec![b'a' + i as u8; 200_000];
            let out = flow(&cfg, target, &body).await?;
            assert_eq!(&out[..5], b"echo:");
            assert_eq!(&out[5..], &body[..]);
            Ok::<_, io::Error>(())
        })
    });
    for task in futures_util::future::join_all(parallel).await {
        task.unwrap()?;
    }
    assert_eq!(server.connections(), 1);
    assert_eq!(server.channels(), 7);
    assert_eq!(ssh_pool(&cfg).handshakes.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn a_live_ssh_session_is_not_reused_across_networks() -> io::Result<()> {
    let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let server = Server::start(Vec::new()).await?;
        let target = echo_target().await?;
        let cfg = config(&server, "password: p")?;
        assert_eq!(flow(&cfg, target, b"old").await?, b"echo:old");
        let pool = ssh_pool(&cfg);
        pool.slot.lock().await.as_mut().unwrap().0 = crate::dns::network_epoch().wrapping_sub(1);
        assert!(pool.cached().await.is_none());
        assert_eq!(flow(&cfg, target, b"new").await?, b"echo:new");
        assert_eq!(server.connections(), 2);
        Ok(())
    })
}

#[tokio::test]
async fn private_keys_inline_file_and_passphrase() -> io::Result<()> {
    let _isolation = crate::CONNECTION_TEST.lock().unwrap();
    let keys = ["client.pub", "rsa.pub", "enc.pub"]
        .map(|f| PublicKey::from_openssh(fixture(f).trim()).unwrap());
    let server = Server::start(keys.to_vec()).await?;
    let target = echo_target().await?;
    let inline = serde_json::to_string(&fixture("client")).unwrap();
    for auth in [
        format!("private-key: {inline}"),
        format!("private-key: '{DIR}/rsa'"),
        format!("private-key: '{DIR}/enc', private-key-passphrase: meow"),
        // A rejected key falls back to the password.
        format!("private-key: '{DIR}/rsa', password: p"),
    ] {
        let cfg = config(&server, &auth)?;
        assert_eq!(flow(&cfg, target, b"key").await?, b"echo:key", "{auth}");
    }
    let wrong = config(&server, &format!("private-key: '{DIR}/enc', private-key-passphrase: nope"));
    assert!(wrong.is_err());
    let missing = config(&server, &format!("private-key: '{DIR}/enc'"));
    assert!(missing.is_err());
    // Keys that the server does not know and no password: rejected at authentication.
    let other = Server::start(Vec::new()).await?;
    let cfg = config(&other, &format!("private-key: '{DIR}/rsa'"))?;
    let err = flow(&cfg, target, b"x").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    Ok(())
}

#[tokio::test]
async fn wrong_password_and_host_key_mismatch_fail() -> io::Result<()> {
    let _isolation = crate::CONNECTION_TEST.lock().unwrap();
    let server = Server::start(Vec::new()).await?;
    let target = echo_target().await?;
    let cfg = config(&server, "password: wrong")?;
    let err = flow(&cfg, target, b"x").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");

    let other = fixture("other.pub");
    let mismatch = Arc::new(Config::parse(
        format!(
            "proxies: [{{name: S, type: ssh, server: 127.0.0.1, port: {}, username: u, password: p, host-key: ['{}']}}]\nrules: ['MATCH,S']",
            server.addr.port(),
            other.trim()
        )
        .as_bytes(),
    )?);
    let err = flow(&mismatch, target, b"x").await.unwrap_err();
    assert!(err.to_string().contains("host key"), "{err}");

    // Without host-key the server is not verified (same as mihomo).
    let open = Arc::new(Config::parse(
        format!(
            "proxies: [{{name: S, type: ssh, server: 127.0.0.1, port: {}, username: u, password: p}}]\nrules: ['MATCH,S']",
            server.addr.port()
        )
        .as_bytes(),
    )?);
    assert_eq!(flow(&open, target, b"ok").await?, b"echo:ok");
    Ok(())
}

#[tokio::test]
async fn dead_connection_is_replaced_and_target_refusal_is_not_retried() -> io::Result<()> {
    let _isolation = crate::CONNECTION_TEST.lock().unwrap();
    let server = Server::start(Vec::new()).await?;
    let target = echo_target().await?;
    let cfg = config(&server, "password: p")?;
    assert_eq!(flow(&cfg, target, b"one").await?, b"echo:one");
    server.kill_sessions();
    // Whether or not the client noticed the drop yet, the flow reconnects.
    assert_eq!(flow(&cfg, target, b"two").await?, b"echo:two");
    assert_eq!(server.connections(), 2);

    // The server cannot reach this target; the connection is fine and stays shared.
    let closed = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let err = flow(&cfg, closed, b"x").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "{err}");
    assert_eq!(flow(&cfg, target, b"three").await?, b"echo:three");
    assert_eq!(server.connections(), 2);
    Ok(())
}

#[test]
fn options_are_validated() {
    let node = |extra: &str| {
        Config::parse(format!("proxies: [{{name: S, type: ssh, server: h, port: 22{extra}}}]\nrules: ['MATCH,S']").as_bytes())
    };
    assert!(node(", username: u, password: p").is_ok());
    assert!(node(", username: u, password: p, udp: false, host-key-algorithms: [ssh-ed25519, rsa-sha2-512]").is_ok());
    assert!(node(", username: u").is_err(), "no credentials");
    assert!(node(", password: p").is_err(), "no username");
    assert!(node(", username: u, password: p, host-key: [garbage]").is_err());
    assert!(node(", username: u, password: p, host-key-algorithms: [nope]").is_err());
    assert!(Config::parse(b"proxies: [{name: T, type: trojan, server: h, port: 1, password: p, host-key: [x]}]\nrules: ['MATCH,T']").is_err());
    let _ = PrivateKey::from_openssh(fixture("client")).unwrap();
}

#[tokio::test]
async fn silent_dead_connection_is_probed_and_idle_connection_closes() -> io::Result<()> {
    let _isolation = crate::CONNECTION_TEST.lock().unwrap();
    let server = Server::start(Vec::new()).await?;
    let target = echo_target().await?;
    let cfg = config(&server, "password: p")?;
    assert_eq!(flow(&cfg, target, b"one").await?, b"echo:one");
    server.freeze();
    tokio::time::sleep(super::PROBE_AFTER).await;
    // The quiet connection's ping goes unanswered; the flow moves to a new connection.
    let started = std::time::Instant::now();
    assert_eq!(flow(&cfg, target, b"two").await?, b"echo:two");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    assert_eq!(server.connections(), 2);
    // No channel for IDLE_CLOSE: the client hangs up and the next flow dials again.
    tokio::time::sleep(super::IDLE_CLOSE + Duration::from_millis(500)).await;
    assert_eq!(server.closed(), 1);
    assert_eq!(flow(&cfg, target, b"three").await?, b"echo:three");
    assert_eq!(server.connections(), 3);
    Ok(())
}

/// Live check against a real sshd: `SSH_LIVE=host:port SSH_LIVE_USER=… (SSH_LIVE_PASS=… |
/// SSH_LIVE_KEY=<file>) [SSH_LIVE_HOSTKEY='ssh-ed25519 AAAA…'] cargo test --lib ssh_live -- --ignored`.
/// Fetches http://1.1.1.1/ through two flows on one connection.
#[tokio::test]
#[ignore]
async fn ssh_live() -> io::Result<()> {
    let _isolation = crate::CONNECTION_TEST.lock().unwrap();
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let addr = env("SSH_LIVE").expect("SSH_LIVE=host:port");
    let (host, port) = addr.rsplit_once(':').unwrap();
    let mut node = format!(
        "{{name: S, type: ssh, server: '{host}', port: {port}, username: '{}'",
        env("SSH_LIVE_USER").unwrap()
    );
    if let Some(p) = env("SSH_LIVE_PASS") {
        node += &format!(", password: '{p}'");
    }
    if let Some(k) = env("SSH_LIVE_KEY") {
        node += &format!(", private-key: '{k}'");
    }
    if let Some(k) = env("SSH_LIVE_HOSTKEY") {
        node += &format!(", host-key: ['{k}']");
    }
    let cfg = Arc::new(Config::parse(format!("proxies: [{node}}}]\nrules: ['MATCH,S']").as_bytes())?);
    let target: SocketAddr = "1.1.1.1:80".parse().unwrap();
    for _ in 0..2 {
        let started = std::time::Instant::now();
        let reply = flow(&cfg, target, b"GET / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n").await?;
        let head = String::from_utf8_lossy(&reply[..reply.len().min(40)]).into_owned();
        eprintln!("{:?} {head:?}", started.elapsed());
        assert!(head.starts_with("HTTP/1.1 "), "{head}");
    }
    assert_eq!(ssh_pool(&cfg).handshakes.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn slow_target_does_not_tear_down_the_shared_connection() -> io::Result<()> {
    let _isolation = crate::CONNECTION_TEST.lock().unwrap();
    let server = Server::start(Vec::new()).await?;
    let target = echo_target().await?;
    let cfg = config(&server, "password: p")?;
    // A long flow on the shared connection, open while another flow's target times out.
    let ingress = TcpListener::bind("127.0.0.1:0").await?;
    let mut app = TcpStream::connect(ingress.local_addr()?).await?;
    let client = ingress.accept().await?.0;
    let SocketAddr::V4(dst) = target else { unreachable!() };
    let long_cfg = cfg.clone();
    let long = tokio::spawn(async move {
        relay(client, Flow { src: "10.77.0.1:2223".parse().unwrap(), dst }, &long_cfg, &Net).await
    });
    app.write_all(b"long").await?;
    let slow: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let err = flow(&cfg, slow, b"x").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    app.shutdown().await?;
    let mut out = Vec::new();
    app.read_to_end(&mut out).await?;
    assert_eq!(out, b"echo:long");
    long.await.unwrap()?;
    assert_eq!(flow(&cfg, target, b"after").await?, b"echo:after");
    assert_eq!(server.connections(), 1);
    Ok(())
}
