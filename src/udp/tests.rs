use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::time::timeout;

const CDN: &str = "redirector.gvt1.com";
#[derive(Clone, Default)]
struct Loopback(Arc<AtomicUsize>);
impl Network for Loopback {
    fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
        Ok(())
    }
    async fn resolve(&self, name: &str) -> io::Result<Vec<Ipv4Addr>> {
        assert_eq!(name, CDN);
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(vec![Ipv4Addr::LOCALHOST])
    }
}
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        crate::fake_ip::configure(&serde_json::Value::Null).unwrap();
    }
}
fn fake_flow(port: u16) -> (Reset, Flow) {
    crate::fake_ip::configure(&serde_json::json!({
        "enhanced-mode":"fake-ip", "fake-ip-range6":"fd12:1234::/64"
    }))
    .unwrap();
    crate::fake_ip::clear();
    let fake = crate::fake_ip::allocate(CDN).unwrap();
    (
        Reset,
        Flow {
            src: "198.51.100.7:46789".parse().unwrap(),
            dst: SocketAddrV4::new(fake, port),
        },
    )
}

#[tokio::test]
async fn play_cdn_first_datagrams_survive_fake_ip_lookup() -> io::Result<()> {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let (_reset, flow) = fake_flow(echo.local_addr()?.port());
    let cfg = Arc::new(Config::parse(
        b"rules: ['IP-CIDR,127.0.0.0/8,DIRECT','MATCH,REJECT']",
    )?);
    let net = Arc::new(Loopback::default());
    let (mut hub, mut replies) = Hub::new(1500);
    for n in 1..=2 {
        hub.send(flow, &[n; 1200], &cfg, net.clone());
    }
    timeout(Duration::from_secs(2), hub.resume_v4(&net)).await?;
    let mut buf = [0; 1500];
    let mut peer = None;
    for n in 1..=2 {
        let (size, source) = timeout(Duration::from_secs(2), echo.recv_from(&mut buf)).await??;
        assert_eq!(&buf[..size], &[n; 1200]);
        assert_eq!(*peer.get_or_insert(source), source);
        echo.send_to(&[n], source).await?;
        let reply = timeout(Duration::from_secs(2), replies.recv())
            .await?
            .unwrap();
        let (reverse, body) = parse(&reply, *flow.dst.ip()).unwrap();
        assert_eq!(
            reverse,
            Flow {
                src: flow.dst,
                dst: flow.src
            }
        );
        assert_eq!(body, &[n]);
    }
    assert_eq!(net.0.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn play_udp_reject_skips_dns_and_reports_unreachable_but_drop_is_silent() -> io::Result<()> {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for action in ["REJECT", "REJECT-DROP"] {
        let (_reset, flow) = fake_flow(443);
        let yaml = format!("rules: ['AND,((NETWORK,UDP),(DST-PORT,443)),{action}','MATCH,DIRECT']");
        let cfg = Arc::new(Config::parse(yaml.as_bytes())?);
        assert!(cfg.select_udp(flow.src, flow.dst).rejects());
        assert!(matches!(cfg.select(flow.src, flow.dst), Target::Direct));
        let net = Arc::new(Loopback::default());
        let (mut hub, mut replies) = Hub::new(1280);
        hub.send(flow, &[1; 1200], &cfg, net.clone());
        let src = "[fd00::1]:46789".parse().unwrap();
        let dst = SocketAddrV6::new(crate::fake_ip::allocate6(CDN).unwrap(), 443, 0, 0);
        hub.send_v6(src, dst, &[1; 1200], &cfg, net.clone(), 1280);
        tokio::task::yield_now().await;
        assert_eq!(net.0.load(Ordering::Relaxed), 0);
        if action == "REJECT" {
            let v4 = replies.try_recv().unwrap();
            assert_eq!(&v4[20..22], &[3, 3]);
            assert_eq!(checksum(&v4[..20], 0), 0);
            assert!(crate::icmp::valid(&v4, 20));
            assert_eq!(&v4[12..16], &flow.dst.ip().octets());
            assert_eq!(&v4[16..20], &flow.src.ip().octets());
            assert_eq!(&v4[48..52], &[0xb6, 0xc5, 1, 187]);
            let v6 = replies.try_recv().unwrap();
            assert_eq!(&v6[40..42], &[1, 4]);
            assert!(crate::icmp::valid(&v6, 40));
            assert_eq!(&v6[8..24], &dst.ip().octets());
            assert_eq!(&v6[24..40], &src.ip().octets());
            assert_eq!(&v6[88..92], &[0xb6, 0xc5, 1, 187]);
            assert!(v6.len() <= 1280);
        }
        assert!(replies.try_recv().is_err());
        assert!(hub.workers.is_empty() && hub.resolving6.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn late_fake_ip_lookup_cannot_forward_on_a_new_network_or_reused_slot() -> io::Result<()> {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let net = Arc::new(Loopback::default());
    for case in ["network", "slot", "retired"] {
        let (_reset, flow) = fake_flow(443);
        let cfg = Arc::new(Config::parse(
            b"rules: ['IP-CIDR,127.0.0.0/8,REJECT','MATCH,DIRECT']",
        )?);
        let (mut hub, mut replies) = Hub::new(1500);
        hub.send(flow, b"queued", &cfg, net.clone());
        match case {
            "network" => crate::dns::network_changed(&cfg),
            "slot" => {
                crate::fake_ip::clear();
                assert_eq!(crate::fake_ip::allocate("other.test"), Some(*flow.dst.ip()));
            }
            _ => cfg.retired.cancel(),
        }
        timeout(Duration::from_secs(2), hub.resume_v4(&net)).await?;
        assert!(replies.try_recv().is_err(), "{case}");
        assert!(hub.workers.is_empty());
        assert!(crate::fake_ip::resolve(*flow.dst.ip())?
            .unwrap()
            .1
            .is_none());
    }
    Ok(())
}

#[tokio::test]
async fn rejection_never_writes_icmp_into_socks_and_avoids_multicast() -> io::Result<()> {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let cfg = Arc::new(Config::parse(b"rules: ['MATCH,REJECT']")?);
    let net = Arc::new(Loopback::default());
    let (mut socks, mut replies) = Hub::socks();
    let mut flow = Flow {
        src: "127.0.0.1:3456".parse().unwrap(),
        dst: "192.0.2.32:443".parse().unwrap(),
    };
    socks.send(flow, b"rejected", &cfg, net.clone());
    socks.send_v6(
        "[::1]:3456".parse().unwrap(),
        "[2001:db8::1]:443".parse().unwrap(),
        b"rejected",
        &cfg,
        net.clone(),
        1500,
    );
    assert!(replies.try_recv().is_err());
    let (mut tun, mut replies) = Hub::new(1500);
    flow.dst.set_ip(Ipv4Addr::new(224, 0, 0, 1));
    tun.send(flow, b"rejected", &cfg, net);
    assert!(replies.try_recv().is_err());
    Ok(())
}
