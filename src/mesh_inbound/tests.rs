use super::*;
use crate::wireguard::{self, Link, WireSession};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde_json::json;
use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
    time::timeout,
};

const CLIENT: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const HOST: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
fn policy() -> Policy {
    Policy::from_map(
        &json!({"PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}]}),
        [CLIENT.into()].into_iter(),
        [Some(HOST.into()), None],
    )
}

#[test]
fn admission_requires_peer_address_local_destination_protocol_and_port() {
    let rule = json!({"SrcIPs":["100.64.0.0/10"],"DstPorts":[{"IP":HOST,"Ports":{"First":22,"Last":24}}],"IPProto":[6]});
    let allow = Policy::from_map(
        &json!({"PacketFilters":{"ssh":[rule.clone()]}}),
        [CLIENT.into()].into_iter(),
        [Some(HOST.into()), None],
    );
    let flow = Ends {
        src: (CLIENT, 12000).into(),
        dst: (HOST, 22).into(),
    };
    assert!(allow.permits(flow, false));
    assert!(!allow.permits(flow, true));
    assert!(!allow.permits(
        Ends {
            dst: (HOST, 25).into(),
            ..flow
        },
        false
    ));
    assert!(!allow.permits(
        Ends {
            src: ("100.64.0.3".parse::<Ipv4Addr>().unwrap(), 12000).into(),
            ..flow
        },
        false
    ));
    assert!(!allow.permits(
        Ends {
            dst: (Ipv4Addr::LOCALHOST, 22).into(),
            ..flow
        },
        false
    ));
    let revoked = json!({"PacketFilter":[rule.clone()],"PacketFilters":{"base":[]}});
    assert!(Policy::from_map(
        &revoked,
        [CLIENT.into()].into_iter(),
        [Some(HOST.into()), None]
    )
    .is_empty());
    assert!(Policy::from_map(
        &json!({}),
        [CLIENT.into()].into_iter(),
        [Some(HOST.into()), None]
    )
    .is_empty());
    let reset = json!({"PacketFilter":[rule],"PacketFilters":{"*":null}});
    assert!(Policy::from_map(
        &reset,
        [CLIENT.into()].into_iter(),
        [Some(HOST.into()), None]
    )
    .is_empty());
    let ports = reserved_ports(
        &json!({"mixed-port":7890,"port":7891,"external-controller":"[::1]:9090","dns":{"listen":"0.0.0.0:1053"},"listeners":[{"port":9999}]}),
    );
    assert_eq!(ports, HashSet::from([7890, 7891, 9090, 1053, 9999]));
    for ip in [
        "127.0.10.1",
        "::1",
        "::ffff:127.0.0.1",
        "169.254.0.1",
        "fe80::1",
        "224.0.0.1",
        "0.0.0.0",
    ] {
        assert!(!usable(ip.parse().unwrap()));
    }
}

#[test]
fn option_defaults_off_and_is_desktop_only() {
    for value in [None, Some(false), Some(true)] {
        let mut p = json!({"name":"mesh","type":"tailscale","hostname":"desktop"});
        if let Some(on) = value {
            p["accept-inbound"] = json!(on);
        }
        let cfg = crate::config::Config::parse(
            &serde_json::to_vec(&json!({"proxies":[p],"rules":["MATCH,mesh"]})).unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg.proxies[0].tailscale.as_ref().unwrap().accept_inbound,
            value == Some(true) && cfg!(any(windows, target_os = "linux"))
        );
    }
}

// A real pair of WireGuard peers over UDP. Only the client initiates traffic.
struct Pair {
    send: mpsc::Sender<Vec<u8>>,
    recv: mpsc::Receiver<Vec<u8>>,
    _host: mpsc::Sender<Vec<u8>>,
    tasks: JoinSet<()>,
}
async fn pair(inbound: Option<Peer>) -> Pair {
    let mut tasks = JoinSet::new();
    let (client, mut crx) = mpsc::channel(64);
    let (back, recv) = mpsc::channel(64);
    let (host, mut hrx) = mpsc::channel(64);
    let (drop_tx, _drop_rx) = mpsc::channel(1);
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    a.connect(b.local_addr().unwrap()).await.unwrap();
    b.connect(a.local_addr().unwrap()).await.unwrap();
    let peer = |local: Ipv4Addr, other: Ipv4Addr, me, remote| {
        wireguard::Peer::mesh(
            [Some(local.into()), None],
            [me; 32],
            PublicKey::from(&StaticSecret::from([remote; 32])).to_bytes(),
            vec![ipnet::IpNet::new(other.into(), 32).unwrap()],
        )
    };
    let cp = peer(CLIENT, HOST, 17, 44);
    let hp = peer(HOST, CLIENT, 44, 17);
    tasks.spawn(async move {
        let mut state = WireSession::new(&cp).unwrap();
        wireguard::transfer_session(
            &mut crx,
            back,
            LOCAL,
            &cp,
            Link::Udp(a, Ipv4Addr::LOCALHOST.into()),
            &mut state,
            None,
        )
        .await
        .unwrap();
    });
    tasks.spawn(async move {
        let mut state = WireSession::new(&hp).unwrap();
        wireguard::transfer_session(
            &mut hrx,
            drop_tx,
            LOCAL,
            &hp,
            Link::Udp(b, Ipv4Addr::LOCALHOST.into()),
            &mut state,
            inbound,
        )
        .await
        .unwrap();
    });
    Pair {
        send: client,
        recv,
        _host: host,
        tasks,
    }
}

fn target() -> Ipv4Addr {
    if let Some(IpAddr::V4(ip)) = physical_addresses(None)[0] {
        return ip;
    }
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("192.0.2.1:9").unwrap();
    let IpAddr::V4(ip) = socket.local_addr().unwrap().ip() else {
        unreachable!()
    };
    ip
}

fn listener(ip: Ipv4Addr, blocked: &[u16]) -> Peer {
    let mut p = Peer::new(
        policy(),
        Arc::new(Host {
            ports: blocked.iter().copied().collect(),
            ..Default::default()
        }),
        1280,
    );
    p.targets = Some((Instant::now(), [Some(ip.into()), None]));
    p
}

#[tokio::test]
async fn udp_round_trip_and_fragments_require_opt_in() {
    let ip = target();
    eprintln!("mesh inbound test interface: {ip}");
    let echo = UdpSocket::bind((ip, 0)).await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let payload = vec![42; 3101];
    let packet = crate::udp::response(
        crate::nat::Flow {
            src: SocketAddrV4::new(HOST, port),
            dst: SocketAddrV4::new(LOCAL, 54321),
        },
        &payload,
        65535,
    )
    .unwrap();
    for p in [None, Some(listener(ip, &[port]))] {
        let tunnel = pair(p).await;
        tunnel.send.send(packet.clone()).await.unwrap();
        assert!(
            timeout(Duration::from_millis(300), echo.recv_from(&mut [0; 4096]))
                .await
                .is_err()
        );
    }
    let mut tunnel = pair(Some(listener(ip, &[]))).await;
    tunnel.send.send(packet).await.unwrap();
    let mut buf = [0; 4096];
    let (n, from) = timeout(Duration::from_secs(3), echo.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from.ip(), IpAddr::V4(ip));
    assert_eq!(&buf[..n], payload);
    echo.send_to(&buf[..n], from).await.unwrap();
    let p = timeout(Duration::from_secs(3), tunnel.recv.recv())
        .await
        .unwrap()
        .unwrap();
    let (f, bytes) = crate::udp::parse(&p, HOST).unwrap();
    assert_eq!(f.src, SocketAddrV4::new(HOST, port));
    assert_eq!(f.dst, SocketAddrV4::new(LOCAL, 54321));
    assert_eq!(bytes, payload);
}

#[tokio::test]
async fn tcp_round_trip_and_loopback_only_refusal() {
    let ip = target();
    let tcp = TcpListener::bind((ip, 0)).await.unwrap();
    for open in [true, false] {
        let loopback = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = if open {
            tcp.local_addr().unwrap().port()
        } else {
            loopback.local_addr().unwrap().port()
        };
        let mut tunnel = pair(Some(listener(ip, &[]))).await;
        let (mut app, driver) = tokio::io::duplex(16384);
        let (ready, wait) = oneshot::channel();
        tunnel.tasks.spawn(async move {
            mesh_socket::test_client(
                driver,
                tunnel.recv,
                tunnel.send,
                LOCAL.into(),
                (HOST, port).into(),
                ready,
            )
            .await
            .unwrap()
        });
        let established = timeout(Duration::from_secs(3), wait)
            .await
            .expect("peer must receive SYN-ACK or RST");
        if !open {
            assert!(established.is_err());
            assert!(timeout(Duration::from_millis(50), loopback.accept())
                .await
                .is_err());
            continue;
        }
        established.unwrap();
        let (mut service, source) = tcp.accept().await.unwrap();
        assert_eq!(source.ip(), IpAddr::V4(ip));
        app.write_all(b"ping").await.unwrap();
        let mut bytes = [0; 4];
        timeout(Duration::from_secs(3), service.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes, b"ping");
        service.write_all(b"pong").await.unwrap();
        timeout(Duration::from_secs(3), app.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes, b"pong");
        // Revoking the owner/snapshot drops the bridge and its connected host socket.
        drop(tunnel.tasks);
        assert_eq!(
            timeout(Duration::from_secs(1), service.read(&mut bytes))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

// Use an isolated Headscale with a reachable TLS DERP and a reusable, ephemeral auth key.
// No OS adapter or existing mesh profile is needed.
#[tokio::test]
#[ignore = "requires MEOWX_INBOUND_TEST_URL, MEOWX_INBOUND_TEST_KEY and optional MEOWX_INBOUND_TEST_CA"]
async fn idle_mixed_host_accepts_new_peer_through_headscale_and_derp() {
    let url = std::env::var("MEOWX_INBOUND_TEST_URL").unwrap();
    let key = std::env::var("MEOWX_INBOUND_TEST_KEY").unwrap();
    let ca = std::env::var("MEOWX_INBOUND_TEST_CA")
        .ok()
        .map(|path| std::fs::read_to_string(path).unwrap());
    let config = |name: &str, inbound| {
        let mut raw = json!({"proxies":[{"name":name,"type":"tailscale","hostname":name,"control-url":url,"auth-key":key,"accept-inbound":inbound}],"rules":[format!("MATCH,{name}")]});
        if let Some(pem) = &ca {
            raw["tls"] = json!({"custom-certificates":[pem]});
        }
        let mut cfg = crate::config::Config::parse(&serde_json::to_vec(&raw).unwrap()).unwrap();
        // Other host OSes exercise the same data plane in this explicit integration test.
        if !cfg!(any(windows, target_os = "linux")) {
            cfg.proxies[0].tailscale.as_mut().unwrap().accept_inbound = inbound;
        }
        Arc::new(cfg)
    };
    let host = config("mesh-qa-host", true);
    let client = config("mesh-qa-peer", false);
    let ip = target();
    let tcp = TcpListener::bind((ip, 0)).await.unwrap();
    let mut owners = mesh_socket::MixedMeshSessions::default();
    owners.replace(&host, true);
    let addr = timeout(Duration::from_secs(40), async {
        loop {
            let status = crate::tailscale::status(host.proxies[0].tailscale.as_ref().unwrap());
            if let Some(ip) = status["self"]["addresses"]
                .as_array()
                .into_iter()
                .flatten()
                .find_map(|v| v.as_str()?.parse::<Ipv4Addr>().ok())
            {
                break ip;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("idle mesh host did not join");
    let dst = (addr, tcp.local_addr().unwrap().port()).into();
    let (mut connection, _owner) = timeout(Duration::from_secs(35), async {
        loop {
            if let Ok(c) = mesh_socket::tcp(&client, 0, dst).await {
                break c;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("client failed to reach passive mesh host");
    let (mut service, from) = tcp.accept().await.unwrap();
    assert_eq!(from.ip(), IpAddr::V4(ip));
    connection.write_all(b"hello").await.unwrap();
    let mut buf = [0; 5];
    timeout(Duration::from_secs(3), service.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"hello");
    service.write_all(b"world").await.unwrap();
    timeout(Duration::from_secs(3), connection.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"world");
    owners.replace(&host, false);
    assert_eq!(
        timeout(Duration::from_secs(2), service.read(&mut buf))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn ipv6_udp_replies_from_the_mesh_address_on_the_requested_port() {
    use std::net::{Ipv6Addr, SocketAddrV6};
    let ip = physical_addresses(None)[1].unwrap_or(IpAddr::V6(Ipv6Addr::LOCALHOST));
    let echo = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
    let src: SocketAddrV6 = "[fd7a:115c:a1e0::2]:34567".parse().unwrap();
    let dst = SocketAddrV6::new(
        "fd7a:115c:a1e0::1".parse().unwrap(),
        echo.local_addr().unwrap().port(),
        0,
        0,
    );
    let allow = Policy::from_map(
        &json!({"PacketFilter":[{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":dst.port(),"Last":dst.port()}}],"IPProto":[17]}]}),
        [IpAddr::V6(*src.ip())].into_iter(),
        [None, Some((*dst.ip()).into())],
    );
    let mut peer = Peer::new(allow, Default::default(), 1280);
    peer.targets = Some((Instant::now(), [None, Some(ip)]));
    let packet = crate::ip_stack::udp6_reply(src, dst, b"ipv6", 1280)
        .pop()
        .unwrap();
    let (flow, udp, h, n) = wireguard::endpoints(&packet).unwrap();
    peer.accept(flow, udp, h, &packet[..n]);
    let mut buf = [0; 4];
    let (n, from) = timeout(Duration::from_secs(3), echo.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((n, from.ip(), &buf), (4, ip, b"ipv6"));
    let payload = vec![0x42; 2501];
    echo.send_to(&payload, from).await.unwrap();
    let reply = timeout(Duration::from_secs(3), peer.replies.recv())
        .await
        .unwrap()
        .unwrap();
    let (flow, udp, h, n) = wireguard::endpoints(&reply).unwrap();
    assert!(udp);
    assert_eq!((flow.src, flow.dst), (dst.into(), src.into()));
    let packet = UdpPacket::new_checked(&reply[h..n]).unwrap();
    assert!(packet.verify_checksum(&flow.src.ip().into(), &flow.dst.ip().into()));
    assert_eq!(packet.payload(), payload);
}
