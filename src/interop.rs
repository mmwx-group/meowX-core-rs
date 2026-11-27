//! Opt-in against the local interoperability fixture (fixed documentation-prefix destination).
use crate::{
    config::Config,
    nat::Flow,
    relay::{relay, Network},
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

#[derive(Clone, Copy)]
struct Loopback;
impl Network for Loopback {
    fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
        Ok(())
    }
    async fn resolve(&self, _: &str) -> io::Result<Vec<Ipv4Addr>> {
        Err(io::Error::other("loopback fixtures use literal endpoints"))
    }
}

#[tokio::test]
#[ignore = "requires local reference listeners"]
async fn local_reference_interop() -> io::Result<()> {
    for path in std::env::split_paths(
        &std::env::var_os("MEOW_TEST_PROFILES")
            .ok_or(io::Error::other("set MEOW_TEST_PROFILES"))?,
    ) {
        let cfg = std::sync::Arc::new(Config::parse(&std::fs::read(&path)?)?);
        let name = path.file_stem().unwrap().to_string_lossy();
        if cfg.proxies.iter().any(|p| {
            matches!(
                p.kind,
                crate::config::Kind::Wireguard | crate::config::Kind::Tailscale
            )
        }) {
            let net = std::sync::Arc::new(Loopback);
            let (mut hub, mut returned) = crate::wireguard::Hub::new();
            let app: SocketAddrV4 = "198.51.100.1:50100".parse().unwrap();
            let target: SocketAddrV4 = "192.0.2.17:19081".parse().unwrap();
            for n in [
                1,
                17,
                if cfg
                    .proxies
                    .iter()
                    .any(|p| p.kind == crate::config::Kind::Tailscale)
                {
                    1201
                } else {
                    1311
                },
            ] {
                let payload = vec![0x5a; n];
                let packet = crate::udp::response(
                    Flow {
                        src: target,
                        dst: app,
                    },
                    &payload,
                    1500,
                )
                .unwrap();
                assert!(hub.accept(&packet, *app.ip(), &cfg, &net));
                let result = tokio::time::timeout(Duration::from_secs(8), returned.recv())
                    .await?
                    .ok_or(io::Error::other("WG worker closed"))?;
                let (flow, actual) = crate::udp::parse(&result, *target.ip())
                    .ok_or(io::Error::other("invalid WG reply"))?;
                assert_eq!(
                    flow,
                    Flow {
                        src: target,
                        dst: app
                    }
                );
                assert_eq!(actual, payload);
            }
            println!("PASS {name} real UDP echo");
            continue;
        }
        for (op, size) in [(0u8, 0usize), (2, 2 << 20), (1, 2 << 20), (0, 0)] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let mut app = TcpStream::connect(listener.local_addr()?).await?;
            let incoming = listener.accept().await?.0;
            let flow = Flow {
                src: "198.51.100.1:51234".parse().unwrap(),
                dst: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 17), 19081),
            };
            let exercise = async move {
                app.write_u8(op).await?;
                app.write_u32(size as u32).await?;
                match op {
                    0 => assert_eq!(app.read_u8().await?, 42),
                    1 => {
                        let bytes = vec![17; size];
                        app.write_all(&bytes).await?;
                        assert_eq!(app.read_u64().await?, crc(&bytes));
                    }
                    _ => {
                        let mut bytes = vec![0; size];
                        app.read_exact(&mut bytes).await?;
                        assert_eq!(app.read_u64().await?, crc(&bytes));
                    }
                }
                drop(app);
                Ok::<_, io::Error>(())
            };
            tokio::time::timeout(Duration::from_secs(8), async {
                tokio::try_join!(relay(incoming, flow, &cfg, &Loopback), exercise)?;
                Ok::<_, io::Error>(())
            })
            .await
            .map_err(|_| io::Error::other(format!("{name} op={op} timeout")))??;
        }
        println!("PASS {name}");
    }
    Ok(())
}
fn crc(data: &[u8]) -> u64 {
    let mut crc = u32::MAX;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ ((0u32.wrapping_sub(crc & 1)) & 0xedb88320);
        }
    }
    u64::from(!crc)
}

#[tokio::test]
#[ignore = "requires independent UDP relay listeners and an echo server"]
async fn udp_reference_interop() -> io::Result<()> {
    use std::sync::Arc;
    let profiles =
        std::env::var_os("MEOW_TEST_PROFILES").ok_or(io::Error::other("missing profiles"))?;
    let dst: SocketAddrV4 = std::env::var("MEOW_TEST_UDP_TARGET")
        .map_err(io::Error::other)?
        .parse()
        .map_err(io::Error::other)?;
    let src: SocketAddrV4 = "198.51.100.1:50281".parse().unwrap();
    let other = std::env::var("MEOW_TEST_UDP_SECOND")
        .ok()
        .map(|s| s.parse::<SocketAddrV4>())
        .transpose()
        .map_err(io::Error::other)?
        .unwrap_or(dst);
    // Split DNS fixture. Only the remote resolver can reach the echo endpoint.
    let fake = if std::env::var_os("MEOW_TEST_UDP_FAKE").is_some() {
        crate::fake_ip::configure(
            &serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16"}),
        )?;
        Some(
            crate::fake_ip::map("localhost", "192.0.2.9".parse().unwrap(), 120)?
                .ok_or(io::Error::other("no fake address"))?,
        )
    } else {
        None
    };
    let dst = SocketAddrV4::new(fake.unwrap_or(*dst.ip()), dst.port());
    let other = SocketAddrV4::new(fake.unwrap_or(*other.ip()), other.port());
    let mut failures = Vec::new();
    for path in std::env::split_paths(&profiles) {
        let cfg = Arc::new(Config::parse(&std::fs::read(&path)?)?);
        let (mut hub, mut replies) = crate::udp::Hub::new(1500);
        let mut expected = Vec::new();
        let mut fragments = crate::ipv4_fragments::Reassembly::default();
        for (index, len) in [16, 31, 257, 1101, 3231].into_iter().enumerate() {
            let address = if index % 2 == 0 { dst } else { other };
            let mut data = vec![index as u8; len];
            data[..5].copy_from_slice(b"MXUDP");
            hub.send(Flow { src, dst: address }, &data, &cfg, Arc::new(Loopback));
            expected.push((address, data));
        }
        let wait_hop = std::env::var_os("MEOW_TEST_UDP_HOP").is_some();
        let result =
            tokio::time::timeout(Duration::from_secs(if wait_hop { 12 } else { 4 }), async {
                if wait_hop {
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    let probe = b"MXUDP-after-hop".to_vec();
                    hub.send(Flow { src, dst }, &probe, &cfg, Arc::new(Loopback));
                    expected.push((dst, probe));
                }
                while !expected.is_empty() {
                    let packet = replies
                        .recv()
                        .await
                        .ok_or(io::Error::other("relay closed"))?;
                    let addr = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
                    let Some(packet) = fragments.accept(&packet, addr, std::time::Instant::now())
                    else {
                        continue;
                    };
                    let (flow, data) = crate::udp::parse(&packet, addr)
                        .ok_or(io::Error::other("invalid reply"))?;
                    if flow.dst != src {
                        return Err(io::Error::other("wrong reply address"));
                    }
                    let i = expected
                        .iter()
                        .position(|(address, p)| *address == flow.src && p == data)
                        .ok_or(io::Error::other("unexpected datagram"))?;
                    expected.swap_remove(i);
                }
                Ok::<_, io::Error>(())
            })
            .await;
        let name = path.file_stem().unwrap().to_string_lossy();
        if !matches!(result, Ok(Ok(()))) {
            failures.push(format!("{name} ({result:?}, {} missing)", expected.len()));
        } else {
            println!("PASS {name} five datagrams");
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(failures.join(", ")))
    }
}

/// Host-side gateway for the same HTTP CONNECT workload used with Swift's mmprobe.
/// Accept only the local fixture and its fixed documentation-prefix target.
#[tokio::test]
#[ignore = "requires a local benchmark driver"]
async fn host_benchmark_gateway() -> io::Result<()> {
    use std::sync::Arc;
    let config = Arc::new(Config::parse(&std::fs::read(
        std::env::var_os("MEOW_TEST_PROFILES").ok_or(io::Error::other("missing test profile"))?,
    )?)?);
    let destination: SocketAddrV4 = std::env::var("MEOW_TEST_TARGET")
        .unwrap_or_else(|_| "192.0.2.17:19081".into())
        .parse()
        .map_err(io::Error::other)?;
    let local = TcpListener::bind((Ipv4Addr::LOCALHOST, 31530)).await?;
    println!("gateway ready");
    loop {
        let (mut client, peer) = local.accept().await?;
        let cfg = config.clone();
        tokio::spawn(async move {
            let header = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n");
            let header = header.as_bytes();
            let mut got = vec![0; header.len()];
            if client.read_exact(&mut got).await.is_err() || got != header {
                return;
            }
            if client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_err() {
                return;
            }
            let flow = Flow {
                src: SocketAddrV4::new(Ipv4Addr::LOCALHOST, peer.port()),
                dst: destination,
            };
            let _ = relay(client, flow, &cfg, &Loopback).await;
        });
    }
}

#[tokio::test]
async fn tun_tcp_keeps_fake_ip_name_on_the_wire() -> io::Result<()> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    crate::fake_ip::configure(&serde_json::json!({"enhanced-mode":"fake-ip"}))?;
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            let _ = crate::fake_ip::configure(&serde_json::Value::Null);
        }
    }
    let _reset = Reset;
    let fake = crate::fake_ip::map("target.invalid", Ipv4Addr::new(192, 0, 2, 8), 60)?.unwrap();
    let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let config = serde_json::json!({"proxies":[{"type":"http","name":"front","server":"127.0.0.1","port":proxy.local_addr()?.port()}],"rules":["MATCH,front"]});
    let cfg = std::sync::Arc::new(Config::parse(&serde_json::to_vec(&config)?)?);
    let entry = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut app = TcpStream::connect(entry.local_addr()?).await?;
    let (incoming, _) = entry.accept().await?;
    let flow = Flow {
        src: "198.51.100.1:52333".parse().unwrap(),
        dst: SocketAddrV4::new(fake, 8443),
    };
    let server = async {
        let (socket, _) = proxy.accept().await?;
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        assert_eq!(line, "CONNECT target.invalid:8443 HTTP/1.1\r\n");
        loop {
            line.clear();
            if reader.read_line(&mut line).await? == 0 || line == "\r\n" {
                break;
            }
        }
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nx")
            .await?;
        Ok::<_, io::Error>(())
    };
    let client = async {
        assert_eq!(app.read_u8().await?, b'x');
        drop(app);
        Ok::<_, io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::try_join!(server, client, relay(incoming, flow, &cfg, &Loopback))
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn direct_fake_ips_share_one_udp_port_and_restore_per_peer_source() -> io::Result<()> {
    use std::sync::Arc;
    // The fake-IP cache and running test services are shared by this crate's integration tests.
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let dns = serde_json::json!({"enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16"});
    crate::fake_ip::configure(&dns)?;
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            let _ = crate::fake_ip::configure(&serde_json::Value::Null);
        }
    }
    let _reset = Reset;
    let cfg = Arc::new(Config::parse(b"rules: ['MATCH,DIRECT']")?);
    let (mut hub, mut replies) = crate::udp::Hub::new(1500);
    let src: SocketAddrV4 = "198.51.100.1:50321".parse().unwrap();
    let mut shared_port = None;
    let mut sockets = Vec::new();
    for (index, name) in ["first.test", "second.test"].iter().enumerate() {
        let echo = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let fake = crate::fake_ip::map(name, Ipv4Addr::LOCALHOST, 60)?.unwrap();
        let dest = SocketAddrV4::new(fake, echo.local_addr()?.port());
        let payload = [index as u8; 9];
        hub.send(Flow { src, dst: dest }, &payload, &cfg, Arc::new(Loopback));
        let mut buf = [0; 12];
        let (n, peer) =
            tokio::time::timeout(Duration::from_secs(2), echo.recv_from(&mut buf)).await??;
        assert_eq!(&buf[..n], payload);
        assert_eq!(*shared_port.get_or_insert(peer), peer);
        sockets.push((echo, dest, payload));
    }
    for (echo, dest, payload) in sockets.into_iter().rev() {
        echo.send_to(&payload, shared_port.unwrap()).await?;
        let frame = tokio::time::timeout(Duration::from_secs(2), replies.recv())
            .await?
            .unwrap();
        let (flow, data) = crate::udp::parse(&frame, *dest.ip()).unwrap();
        assert_eq!(
            flow,
            Flow {
                src: dest,
                dst: src
            }
        );
        assert_eq!(data, payload);
    }
    Ok(())
}

/// 经统一出站接口分派的握手：SOCKS5 与明文 VLESS 的请求字节不变，握手后数据照常转发
#[tokio::test]
async fn outbound_dispatch_keeps_socks5_and_vless_handshakes() -> io::Result<()> {
    let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let uuid = "00112233-4455-6677-8899-aabbccddeeff";
    for kind in ["socks5", "vless"] {
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mut node = serde_json::json!({"type":kind,"name":"front","server":"127.0.0.1","port":proxy.local_addr()?.port()});
        if kind == "vless" {
            node["uuid"] = uuid.into();
        }
        let config = serde_json::json!({"proxies":[node],"rules":["MATCH,front"]});
        let cfg = std::sync::Arc::new(Config::parse(&serde_json::to_vec(&config)?)?);
        let entry = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mut app = TcpStream::connect(entry.local_addr()?).await?;
        let (incoming, _) = entry.accept().await?;
        let flow = Flow {
            src: "198.51.100.1:52334".parse().unwrap(),
            dst: "192.0.2.8:8443".parse().unwrap(),
        };
        let server = async {
            let (mut socket, _) = proxy.accept().await?;
            if kind == "socks5" {
                let mut greeting = [0; 3];
                socket.read_exact(&mut greeting).await?;
                assert_eq!(greeting, [5, 1, 0]);
                socket.write_all(&[5, 0]).await?;
                let mut request = [0; 10];
                socket.read_exact(&mut request).await?;
                assert_eq!(request, [5, 1, 0, 1, 192, 0, 2, 8, 0x20, 0xfb]);
                socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            } else {
                // 版本 0、UUID、无附加项、命令 1（TCP）、端口、地址类型 1（IPv4）、地址
                let mut request = [0; 1 + 16 + 1 + 1 + 2 + 1 + 4];
                socket.read_exact(&mut request).await?;
                assert_eq!(request[0], 0);
                assert_eq!(request[1..17], *uuid::Uuid::parse_str(uuid).unwrap().as_bytes());
                assert_eq!(request[17..], [0, 1, 0x20, 0xfb, 1, 192, 0, 2, 8]);
                socket.write_all(&[0, 0]).await?;
            }
            let mut echoed = [0; 4];
            socket.read_exact(&mut echoed).await?;
            assert_eq!(&echoed, b"ping");
            socket.write_all(b"pong").await?;
            Ok::<_, io::Error>(())
        };
        let client = async {
            app.write_all(b"ping").await?;
            let mut reply = [0; 4];
            app.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"pong");
            drop(app);
            Ok::<_, io::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(server, client, async {
                // 两端都读写完后，转发以连接关闭结束，结果不作要求
                let _ = relay(incoming, flow, &cfg, &Loopback).await;
                Ok(())
            })
        })
        .await??;
    }
    Ok(())
}

/// REJECT-DROP 的 TCP 连接不回任何数据，App 关掉后转发随即结束（不必等满时限）
#[tokio::test]
async fn reject_drop_holds_tcp_silently_until_app_closes() -> io::Result<()> {
    let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = std::sync::Arc::new(Config::parse(b"rules: ['MATCH,REJECT-DROP']")?);
    let entry = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut app = TcpStream::connect(entry.local_addr()?).await?;
    let (incoming, _) = entry.accept().await?;
    let flow = Flow {
        src: "198.51.100.1:52335".parse().unwrap(),
        dst: "192.0.2.9:443".parse().unwrap(),
    };
    let relayed = tokio::spawn(async move { relay(incoming, flow, &cfg, &Loopback).await });
    app.write_all(b"hello").await?;
    // 半秒内既没有数据也没有被断开
    let mut byte = [0; 1];
    assert!(tokio::time::timeout(Duration::from_millis(500), app.read(&mut byte)).await.is_err());
    assert!(!relayed.is_finished());
    drop(app);
    let result = tokio::time::timeout(Duration::from_secs(3), relayed).await?.unwrap();
    assert!(result.is_err());
    Ok(())
}

/// 只放行回环地址的网络：别的地址在 protect 这一步就失败，模拟「这个候选连不上」
#[derive(Clone, Copy)]
struct LoopbackOnly;
impl Network for LoopbackOnly {
    fn protect(&self, _: crate::socket::Handle) -> io::Result<()> {
        Ok(())
    }
    fn protect_to(&self, _: crate::socket::Handle, ip: std::net::IpAddr) -> io::Result<()> {
        if ip.is_loopback() {
            Ok(())
        } else {
            Err(io::Error::other("unreachable candidate"))
        }
    }
    async fn resolve(&self, _: &str) -> io::Result<Vec<Ipv4Addr>> {
        Err(io::Error::other("loopback fixtures use literal endpoints"))
    }
}

/// tcp-concurrent：候选地址里排在前面的石沉大海时，开启则同时连接、立刻用上能通的那个；
/// 关闭则逐个试，但不通的候选最多占 3 秒，不会把整个握手时限耗光
#[tokio::test]
async fn tcp_concurrent_races_candidates_and_serial_dial_bounds_each_attempt() -> io::Result<()> {
    use crate::relay::first_connected;
    let black_hole: std::net::SocketAddr = "192.0.2.1:443".parse().unwrap();
    let live: std::net::SocketAddr = "192.0.2.2:443".parse().unwrap();
    let refused: std::net::SocketAddr = "192.0.2.3:443".parse().unwrap();
    // 第一个候选永远不返回，第二个立刻连上，第三个立刻被拒
    let dial = |addr: std::net::SocketAddr| async move {
        if addr == black_hole {
            std::future::pending::<()>().await;
        }
        if addr == refused {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"));
        }
        Ok(addr)
    };
    let started = std::time::Instant::now();
    assert_eq!(first_connected(&[black_hole, refused, live], true, dial).await?, live);
    assert!(started.elapsed() < Duration::from_millis(500), "{:?}", started.elapsed());

    let started = std::time::Instant::now();
    assert_eq!(first_connected(&[black_hole, live], false, dial).await?, live);
    let serial = started.elapsed();
    assert!(serial >= Duration::from_millis(2900) && serial < Duration::from_millis(4000), "{serial:?}");

    // 全部失败时报错而不是挂住；只有一个候选时不加单独的时限
    assert_eq!(first_connected(&[refused, refused], true, dial).await.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(first_connected(&[refused, refused], false, dial).await.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    assert!(first_connected::<std::net::SocketAddr, _, _>(&[], true, dial).await.is_err());
    assert_eq!(first_connected(&[live], false, dial).await?, live);

    // 接到真实拨号上：节点域名在 hosts 里有两个地址，第一个连不上，两种模式都落到能通的那个
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    for concurrent in [true, false] {
        let profile = serde_json::json!({"tcp-concurrent":concurrent,"hosts":{"node.test":["192.0.2.1","127.0.0.1"]},"rules":["MATCH,DIRECT"]});
        let cfg = Config::parse(&serde_json::to_vec(&profile)?)?;
        assert_eq!(cfg.tcp_concurrent, concurrent);
        let stream = tokio::time::timeout(Duration::from_secs(5), crate::relay::dial_host(&cfg, &LoopbackOnly, "node.test", port)).await??;
        assert_eq!(stream.peer_addr()?, (Ipv4Addr::LOCALHOST, port).into());
    }
    Ok(())
}

/// 半关闭后的空闲窗口：另一方向没有数据在走就结束，有数据就续期；出错立即返回
#[tokio::test(start_paused = true)]
async fn half_closed_relay_ends_after_idle_window_but_not_while_data_flows() -> io::Result<()> {
    use crate::relay::{join_half_closed, HALF_CLOSE_IDLE};
    let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = std::sync::Arc::new(Config::parse(b"rules: ['MATCH,DIRECT']")?);
    let session = || {
        let (local, _peer) = tokio::io::duplex(64);
        let (meter, _stop) = crate::observe::Traffic::addresses(
            "10.0.0.1:1".parse().unwrap(), "198.51.100.1:443".parse().unwrap(), &cfg, crate::config::Target::Direct, "Tun", "", "tcp");
        crate::observe::Metered::tracked(local, meter).session()
    };
    let done = || async { Ok::<(), io::Error>(()) };
    let never = || std::future::pending::<io::Result<()>>();

    // 上行结束、下行一直没数据：一个窗口后结束
    let started = tokio::time::Instant::now();
    join_half_closed(session(), done(), never()).await?;
    assert_eq!(started.elapsed(), HALF_CLOSE_IDLE);

    // 下行每 20 秒来一点数据，共 5 次，之后才安静：数据在走时不断，安静满一个窗口后结束
    let live = session();
    let counter = live.clone().unwrap();
    let trickle = async move {
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(20)).await;
            counter.count(100, false);
        }
        never().await
    };
    let started = tokio::time::Instant::now();
    join_half_closed(live, done(), trickle).await?;
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_secs(100 + 30) && elapsed <= Duration::from_secs(100 + 60), "{elapsed:?}");

    // 另一方向自己正常结束：立刻返回，不等窗口
    let started = tokio::time::Instant::now();
    join_half_closed(session(), done(), async { tokio::time::sleep(Duration::from_secs(5)).await; Ok(()) }).await?;
    assert_eq!(started.elapsed(), Duration::from_secs(5));

    // 任一方向出错立即返回错误
    let failed = join_half_closed(session(), never(), async { Err(io::Error::other("reset")) }).await;
    assert_eq!(failed.unwrap_err().to_string(), "reset");

    // 没有流量统计的内层连接不加窗口：等两个方向都结束
    let started = tokio::time::Instant::now();
    join_half_closed(None, done(), async { tokio::time::sleep(Duration::from_secs(300)).await; Ok(()) }).await?;
    assert_eq!(started.elapsed(), Duration::from_secs(300));
    Ok(())
}

/// UDP 空闲计时：没有收发时一个周期到期；有收发就顺延，停下后 1 到 2 个周期内到期
#[tokio::test(start_paused = true)]
async fn udp_idle_expires_only_after_a_quiet_period() {
    let started = tokio::time::Instant::now();
    let mut idle = crate::udp::Idle::new();
    idle.expired().await;
    assert_eq!(started.elapsed(), Duration::from_secs(60));

    // 照转发循环的用法：每轮先 touch，再在 select! 里等包或等空闲
    let started = tokio::time::Instant::now();
    let mut idle = crate::udp::Idle::new();
    let mut packets = 0;
    loop {
        idle.touch();
        tokio::select! {
            // 每 10 秒一个包，共 30 个（300 秒），之后不再有包
            _ = tokio::time::sleep(Duration::from_secs(10)), if packets < 30 => packets += 1,
            _ = idle.expired() => break,
        }
    }
    let elapsed = started.elapsed();
    assert_eq!(packets, 30);
    assert!(elapsed >= Duration::from_secs(300 + 60) && elapsed <= Duration::from_secs(300 + 120), "{elapsed:?}");
}

/// Miu 经 RAW 直通转 HTTPS 大流量（测速、Twitter 图片视频的情形）：对着 meowx-core 的 Go 服务端跑。
/// MIU_SERVER=127.0.0.1:端口（外层 TLS 上的 Miu 服务端；或用 INTEROP_NODE 给整个节点定义），MIU_HTTPS=127.0.0.1:端口（TLS 1.3 源，/big?n=字节数，
/// 第 i 字节是 (i*31+7)%251），MIU_PSK 缺省 meowx-interop-psk-0123456789。测试服务端见提交说明
#[tokio::test]
#[ignore = "requires a local Miu server and an HTTPS origin"]
async fn miu_inner_tls_download() -> io::Result<()> {
    use std::sync::Arc;
    let origin: SocketAddrV4 = std::env::var("MIU_HTTPS").map_err(io::Error::other)?.parse().map_err(io::Error::other)?;
    let psk = std::env::var("MIU_PSK").unwrap_or_else(|_| "meowx-interop-psk-0123456789".into());
    // MIU_EXTRA：原样拼进节点定义的额外键，如 REALITY 外层：", reality-opts: {public-key: 公钥, short-id: ''}, client-fingerprint: chrome"
    let extra = std::env::var("MIU_EXTRA").unwrap_or_default();
    // INTEROP_NODE：把节点定义整个换掉（同样的大流量用例跑别的协议，如 VLESS + Vision + REALITY），节点名要叫 m
    let node = match std::env::var("INTEROP_NODE") {
        Ok(node) => node,
        Err(_) => {
            let server: std::net::SocketAddrV4 =
                std::env::var("MIU_SERVER").map_err(io::Error::other)?.parse().map_err(io::Error::other)?;
            format!(
                "{{name: m, type: miu, server: {}, port: {}, psk: {psk}, sni: localhost, skip-cert-verify: true{extra}}}",
                server.ip(),
                server.port()
            )
        }
    };
    let yaml = format!("proxies:\n  - {node}\nrules:\n  - MATCH,m\n");
    let cfg = Arc::new(Config::parse(yaml.as_bytes())?);
    let tls = tokio_rustls::TlsConnector::from(Arc::new(
        tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::cert::Verify(None)))
        .with_no_client_auth(),
    ));
    for (up, n) in [(false, 64usize << 10), (false, 4 << 20), (false, 32 << 20), (true, 64 << 10), (true, 4 << 20), (true, 32 << 20)] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let app = TcpStream::connect(listener.local_addr()?).await?;
        let incoming = listener.accept().await?.0;
        let flow = Flow { src: "198.51.100.1:51235".parse().unwrap(), dst: origin };
        let tls = tls.clone();
        let fetch = async move {
            let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut s = tls.connect(name, app).await?;
            if up {
                s.write_all(format!("POST /up HTTP/1.1\r\nHost: localhost\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
                let body: Vec<u8> = (0..n).map(|i| ((i * 31 + 7) % 251) as u8).collect();
                let sum = body.iter().fold(0u64, |a, b| (a + u64::from(*b)) % 1_000_000_007);
                for chunk in body.chunks(65536) {
                    s.write_all(chunk).await?;
                }
                // 不 flush 的话 rustls 在套接字写满时留在自己缓冲区里的最后几条记录不会发出
                s.flush().await?;
                let mut all = Vec::new();
                let got = s.read_to_end(&mut all).await;
                let text = String::from_utf8_lossy(&all);
                let tail = text.rsplit("\r\n\r\n").next().unwrap_or("");
                if tail != format!("{n} {sum} 0") {
                    return Err(io::Error::other(format!("upload n={n}: server saw [{tail}] (want len sum 0), read result {got:?}")));
                }
                return Ok(());
            }
            s.write_all(format!("GET /big?n={n} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await?;
            s.flush().await?;
            let mut all = Vec::with_capacity(n + 512);
            let got = s.read_to_end(&mut all).await;
            let head = all.windows(4).position(|w| w == b"\r\n\r\n").ok_or(io::Error::other("no HTTP head"))? + 4;
            let body = &all[head..];
            let bad = body.iter().enumerate().position(|(i, b)| *b != ((i * 31 + 7) % 251) as u8);
            if body.len() != n || bad.is_some() {
                return Err(io::Error::other(format!("n={n}: got {} bytes, first mismatch at {bad:?}, read result {got:?}", body.len())));
            }
            Ok::<_, io::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(60), async {
            let (relayed, fetched) = tokio::join!(relay(incoming, flow, &cfg, &Loopback), fetch);
            fetched?;
            relayed.or_else(|e| if e.kind() == io::ErrorKind::ConnectionReset { Ok(()) } else { Err(e) })
        })
        .await
        .map_err(|_| io::Error::other(format!("n={n} timeout")))??;
        println!("PASS miu inner TLS {} {n} bytes", if up { "upload" } else { "download" });
    }
    Ok(())
}
