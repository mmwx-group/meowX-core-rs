//! 会话的保活与重拨，对着本进程里的 Hysteria2 服务端
use crate::{
    config::{Config, Target},
    ingress::SystemNet,
    nat::Flow,
    observe::Metered,
    relay::{forward, Command},
};
use serde_json::json;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::UdpSocket,
    time::{sleep, timeout},
};

/// 这个目标一直连不上，服务端不应答
const SLOW: &str = "192.0.2.1:9";
const ECHO: &str = "192.0.2.1:7";

/// 服务端接过的会话数，和其中还开着的
#[derive(Default)]
pub(crate) struct Sessions {
    pub(crate) all: AtomicUsize,
    pub(crate) open: AtomicUsize,
}

/// 密码不看，每条流原样发回。`idle`：多久没有包就放弃连接
fn server(idle: Duration) -> (quinn::Endpoint, Arc<Sessions>) {
    server_with(idle, |_| (Duration::ZERO, 233))
}

/// `answer`：第几个会话的认证过多久答复、答什么
pub(crate) fn server_with(
    idle: Duration,
    answer: fn(usize) -> (Duration, u16),
) -> (quinn::Endpoint, Arc<Sessions>) {
    use tokio_rustls::rustls::{self, pki_types::PrivatePkcs8KeyDer};
    let made = rcgen::generate_simple_self_signed(vec!["hy2.test".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key.into())
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(idle.try_into().unwrap()));
    config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let sessions = Arc::<Sessions>::default();
    let (listener, count) = (endpoint.clone(), sessions.clone());
    tokio::spawn(async move {
        while let Some(incoming) = listener.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                let answer = answer(count.all.fetch_add(1, Relaxed));
                count.open.fetch_add(1, Relaxed);
                let _ = serve(incoming, answer).await;
                count.open.fetch_sub(1, Relaxed);
            });
        }
    });
    (endpoint, sessions)
}

async fn serve(incoming: quinn::Incoming, (wait, status): (Duration, u16)) -> Option<()> {
    let quic = incoming.await.ok()?;
    let http = h3_quinn::Connection::new(quic.clone());
    let mut http = h3::server::Connection::<_, bytes::Bytes>::new(http).await.ok()?;
    let (_, mut auth) = http.accept().await.ok()??.resolve_request().await.ok()?;
    tokio::select! {
        _ = sleep(wait) => {}
        _ = quic.closed() => return None,
    }
    let answer = http::Response::builder().status(status).body(()).unwrap();
    auth.send_response(answer).await.ok()?;
    auth.finish().await.ok()?;
    auth.stop_sending(h3::error::Code::H3_NO_ERROR); // 同官方服务端
    while let Ok((mut wr, mut rr)) = quic.accept_bi().await {
        tokio::spawn(async move {
            let mut head = [0; 3];
            rr.read_exact(&mut head).await.ok()?;
            let mut rest = vec![0; usize::from(head[2]) + 1];
            rr.read_exact(&mut rest).await.ok()?;
            if rest.starts_with(SLOW.as_bytes()) {
                std::future::pending::<()>().await;
            }
            wr.write_all(&[0, 0, 0]).await.ok()?;
            let mut data = [0; 1024];
            while let Some(n) = rr.read(&mut data).await.ok()? {
                wr.write_all(&data[..n]).await.ok()?;
            }
            wr.finish().ok()
        });
    }
    Some(())
}

/// 客户端到服务端之间的线路
struct Line {
    port: u16,
    clients: Arc<Mutex<HashMap<SocketAddr, (Arc<UdpSocket>, Arc<AtomicBool>)>>>,
}
impl Line {
    async fn to(server: SocketAddr) -> Self {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let line = Self {
            port: front.local_addr().unwrap().port(),
            clients: Default::default(),
        };
        let clients = line.clients.clone();
        tokio::spawn(async move {
            let mut packet = [0; 2048];
            loop {
                let Ok((n, client)) = front.recv_from(&mut packet).await else {
                    continue; // Windows：对方的端口关了
                };
                let known = clients.lock().unwrap().get(&client).cloned();
                let (back, cut) = if let Some(known) = known {
                    known
                } else {
                    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    back.connect(server).await.unwrap();
                    let new = (back, Arc::<AtomicBool>::default());
                    clients.lock().unwrap().insert(client, new.clone());
                    let (front, (back, cut)) = (front.clone(), new.clone());
                    tokio::spawn(async move {
                        let mut packet = [0; 2048];
                        while let Ok(n) = back.recv(&mut packet).await {
                            if !cut.load(Relaxed) {
                                let _ = front.send_to(&packet[..n], client).await;
                            }
                        }
                    });
                    new
                };
                if !cut.load(Relaxed) {
                    let _ = back.send(&packet[..n]).await;
                }
            }
        });
        line
    }
    /// 现有的会话收发都丢掉，新的照常：服务端重启之后就是这样
    fn cut(&self, cut: bool) {
        for (_, state) in self.clients.lock().unwrap().values() {
            state.store(cut, Relaxed);
        }
    }
}

fn config(port: u16) -> Arc<Config> {
    config_with(port, json!({}))
}

fn config_with(port: u16, extra: serde_json::Value) -> Arc<Config> {
    let mut node = json!({"name":"hy2","type":"hysteria2","server":"127.0.0.1","port":port,"password":"p",
        "sni":"hy2.test","skip-cert-verify":true});
    node.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let doc = json!({"proxies":[node],"rules":["MATCH,hy2"]});
    Arc::new(Config::parse(doc.to_string().as_bytes()).unwrap())
}

/// App 的一条连接
fn open(cfg: &Arc<Config>, target: &str) -> DuplexStream {
    let (app, inner) = tokio::io::duplex(1024);
    let flow = Flow {
        src: "198.51.100.1:51234".parse().unwrap(),
        dst: target.parse().unwrap(),
    };
    let cfg = cfg.clone();
    tokio::spawn(async move {
        let (client, to) = (Metered::hop(inner), Target::Proxy(0));
        forward(client, flow, &cfg, &SystemNet, to, Command::Tcp(None), vec![]).await
    });
    app
}

async fn echo(app: &mut DuplexStream) -> io::Result<()> {
    app.write_all(b"hello").await?;
    let mut got = [0; 5];
    app.read_exact(&mut got).await?;
    assert_eq!(&got, b"hello");
    Ok(())
}

/// 手机忙的时候，服务端叫停认证请求可能赶在客户端收尾之前
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_counts_when_the_request_was_stopped() {
    use tokio_rustls::rustls;
    let (server, _) = server(Duration::from_secs(30));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::cert::Verify(None)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let quic = client.connect(server.local_addr().unwrap(), "hy2.test");
    let quic = h3_quinn::Connection::new(quic.unwrap().await.unwrap());
    let (mut driver, mut sender) = h3::client::new(quic).await.unwrap();
    tokio::spawn(async move { driver.wait_idle().await });
    let request = http::Request::post("https://hysteria/auth")
        .body(())
        .unwrap();
    let stream = sender.send_request(request).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    assert_eq!(super::answer(stream).await.unwrap().status(), 233);
}

/// 以前没有保活，两边 30 秒没有数据就断。这里服务端只等 12 秒，不必真等那么久
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quiet_connection_stays_open() {
    let (server, sessions) = server(Duration::from_secs(12));
    let cfg = config(server.local_addr().unwrap().port());
    let mut app = open(&cfg, ECHO);
    echo(&mut app).await.unwrap();
    sleep(Duration::from_secs(16)).await;
    echo(&mut app).await.expect("没有数据的连接被切断了");
    assert_eq!(sessions.all.load(Relaxed), 1);
}

/// 以前服务端重启后的 30 秒里，新连接都交给已经没用的会话
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_without_answers_is_replaced() {
    let (server, sessions) = server(Duration::from_secs(30));
    let line = Line::to(server.local_addr().unwrap()).await;
    let cfg = config(line.port);
    let mut old = open(&cfg, ECHO);
    echo(&mut old).await.unwrap();
    // 断线前发出的确认要是在下一条连接之后才到，会当成还有回音，多等一轮
    sleep(Duration::from_millis(500)).await;
    line.cut(true);
    // App 等不到 10 秒就放弃，也算数
    let mut lost = open(&cfg, ECHO);
    let answer = timeout(Duration::from_secs(6), echo(&mut lost)).await;
    assert!(answer.is_err(), "线路断了还有回音");
    drop(lost);
    let mut new = open(&cfg, ECHO);
    let answer = timeout(Duration::from_secs(5), echo(&mut new)).await;
    answer.expect("新连接还在用没有回音的会话").unwrap();
    assert_eq!(sessions.all.load(Relaxed), 2);
    // 只是断了一会儿的话，旧会话上的连接不受影响
    line.cut(false);
    let answer = timeout(Duration::from_secs(10), echo(&mut old)).await;
    answer.expect("旧会话上的连接没有恢复").unwrap();
}

/// 目标连不上不是服务端的问题，不重拨
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_target_does_not_cost_the_session() {
    let (server, sessions) = server(Duration::from_secs(30));
    let cfg = config(server.local_addr().unwrap().port());
    let _slow = open(&cfg, SLOW);
    sleep(Duration::from_secs(6)).await;
    echo(&mut open(&cfg, ECHO)).await.unwrap();
    assert_eq!(sessions.all.load(Relaxed), 1);
}

/// 换了网，旧会话的线路可能已经断了：新的连接马上另拨，不等它没有回音；已有的连接照常
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_network_gets_a_new_session() {
    let (server, sessions) = server(Duration::from_secs(30));
    let line = Line::to(server.local_addr().unwrap()).await;
    let cfg = config(line.port);
    let mut old = open(&cfg, ECHO);
    echo(&mut old).await.unwrap();
    line.cut(true);
    cfg.proxies[0].quic.network_changed();
    for _ in 0..2 {
        let app = &mut open(&cfg, ECHO);
        let done = timeout(Duration::from_secs(2), echo(app)).await;
        done.unwrap().unwrap();
    }
    assert_eq!(sessions.all.load(Relaxed), 2);
    line.cut(false);
    echo(&mut old).await.unwrap();
}

/// 和电源键相同，用原配置停、启。旧线路只丢包不报错，新连接也要立即重拨。
#[test]
fn reconnect_replaces_a_silent_session_without_reloading_the_profile() {
    use crate::control::dispatch;
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let (server, sessions) = rt.block_on(async { server(Duration::from_secs(30)) });
    let line = rt.block_on(Line::to(server.local_addr().unwrap()));
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let raw = json!({
        "proxies": [{"name":"hy2","type":"hysteria2","server":"127.0.0.1","port":line.port,
                     "password":"p","sni":"hy2.test","skip-cert-verify":true}],
        "rules": ["MATCH,hy2"]
    });
    std::fs::write(home.join("config.yaml"), raw.to_string()).unwrap();
    dispatch("initClash", &json!({"home-dir":home})).unwrap();
    dispatch("setupConfig", &json!({})).unwrap();
    let call = |method| dispatch(method, &json!(null)).unwrap();
    call("startListener");
    let cfg = crate::control::config().unwrap();
    let ping = || rt.block_on(async {
        timeout(Duration::from_secs(3), echo(&mut open(&cfg, ECHO))).await
    });
    ping().unwrap().unwrap();
    call("startListener");
    ping().unwrap().unwrap();
    assert_eq!(sessions.all.load(Relaxed), 1, "重复启动不应丢弃健康会话");
    line.cut(true);
    call("stopListener");
    call("startListener");
    assert!(Arc::ptr_eq(&cfg, &crate::control::config().unwrap()));
    let result = ping();
    call("shutdown");
    crate::event_log::detach_test_home(home);
    crate::observe::ledger::detach_test_home(home);
    result.expect("重连仍在使用断线前的会话").unwrap();
    assert_eq!(sessions.all.load(Relaxed), 2);
}

/// 没有连接了，过 30 秒由客户端关掉会话，不再保活
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "takes a minute"]
async fn an_unused_session_is_closed() {
    let (server, sessions) = server(Duration::from_secs(60));
    let port = server.local_addr().unwrap().port();
    let cfg = config_with(port, json!({"ports":port.to_string(),"hop-interval":5}));
    for _ in 0..3 {
        echo(&mut open(&cfg, ECHO)).await.unwrap();
    }
    sleep(Duration::from_secs(25)).await;
    assert_eq!(sessions.open.load(Relaxed), 1);
    sleep(Duration::from_secs(8)).await;
    assert_eq!(sessions.open.load(Relaxed), 0);
    // 端口跳跃也停了，不再每隔一会儿换一个 socket
    let socket = || async {
        match cfg.proxies[0].quic.0.session.lock().await.as_ref() {
            Some((_, super::CachedSession::Direct(s))) => (**s).as_ref().local_addr(),
            _ => panic!("没有会话"),
        }
    };
    sleep(Duration::from_secs(6)).await;
    let last = socket().await;
    sleep(Duration::from_secs(11)).await;
    assert_eq!(socket().await, last, "会话关了还在换端口");
    // 之后要用，重拨就是
    echo(&mut open(&cfg, ECHO)).await.unwrap();
    assert_eq!(sessions.all.load(Relaxed), 2);
}

#[tokio::test(start_paused = true)]
async fn only_an_unused_session_retires() {
    let (streams, open) = tokio::sync::watch::channel(0);
    let closed = Arc::<AtomicBool>::default();
    let done = closed.clone();
    let task = tokio::spawn(super::retire(open, move || done.store(true, Relaxed)));
    let later = |seconds| sleep(Duration::from_secs(seconds));
    // 开着流就一直留着；关了不久又有新的，重新算
    streams.send_replace(1);
    later(3600).await;
    streams.send_replace(0);
    later(29).await;
    streams.send_replace(1);
    streams.send_replace(0);
    later(29).await;
    assert!(!closed.load(Relaxed));
    later(2).await;
    assert!(closed.load(Relaxed));
    task.await.unwrap();
    // 会话先没了，就没有要关的
    let (streams, open) = tokio::sync::watch::channel(1);
    drop(streams);
    super::retire(open, || panic!("会话已经没了")).await;
}
