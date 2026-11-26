use super::*;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

async fn request(stream: &mut TcpStream, command: u8) -> (u8, Vec<u8>) {
    let mut bytes = [0; 4];
    stream.read_exact(&mut bytes[..3]).await.unwrap();
    assert_eq!(bytes[..3], [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes[..3], [5, command, 0]);
    let len = match bytes[3] {
        1 => 4,
        4 => 16,
        3 => stream.read_u8().await.unwrap() as usize,
        _ => panic!("bad SOCKS address type"),
    };
    let mut dst = vec![0; len + 2];
    stream.read_exact(&mut dst).await.unwrap();
    (bytes[3], dst)
}

async fn fixture(listener: TcpListener, ip: IpAddr, truncated: bool) {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (mut control, _) = listener.accept().await.unwrap();
    request(&mut control, 3).await;
    let mut ack = vec![5, 0, 0, 1, 127, 0, 0, 1];
    ack.extend(relay.local_addr().unwrap().port().to_be_bytes());
    control.write_all(&ack).await.unwrap();
    let mut buf = [0; 1024];
    let (n, client) = relay.recv_from(&mut buf).await.unwrap();
    let encoded = match ip {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    };
    let start = encoded.len() + 6;
    assert_eq!(buf[3], if ip.is_ipv6() { 4 } else { 1 });
    assert_eq!(&buf[4..start - 2], encoded.as_slice());
    assert_eq!(&buf[start - 2..start], &53u16.to_be_bytes());
    let mut frame = buf[..n].to_vec();
    frame[start + 2] |= 0x80;
    // An otherwise valid response from a different DNS peer must be discarded.
    frame[4] ^= 1;
    frame[start + 3] = 5;
    relay.send_to(&frame, client).await.unwrap();
    frame[4] ^= 1;
    frame[start] ^= 1;
    relay.send_to(&frame, client).await.unwrap();
    frame[start] ^= 1;
    frame[start + 3] = 0;
    if truncated {
        frame[start + 2] |= 2;
    }
    relay.send_to(&frame, client).await.unwrap();
    if truncated {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let (_, dst) = request(&mut tcp, 1).await;
        assert_eq!(&dst[..encoded.len()], encoded.as_slice());
        tcp.write_all(&ack).await.unwrap();
        let size = tcp.read_u16().await.unwrap();
        let mut wire = vec![0; size as usize];
        tcp.read_exact(&mut wire).await.unwrap();
        wire[2] |= 128;
        tcp.write_u16(size).await.unwrap();
        tcp.write_all(&wire).await.unwrap();
    }
    // A real SOCKS association lives until its client closes the control socket.
    assert_eq!(control.read(&mut [0u8; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn tun_dns_uses_selected_udp_proxy_and_same_proxy_for_truncation() {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (ip, truncated, respect) in [
        ("192.0.2.53", false, false),
        ("2001:db8::53", false, true),
        ("192.0.2.54", true, true),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let addr = SocketAddr::new(ip.parse().unwrap(), 53);
        let endpoint = if respect {
            format!("udp://{addr}")
        } else {
            format!("udp://{addr}#chosen")
        };
        let raw = json!({"ipv6":true,"dns":{"nameserver":[endpoint],"respect-rules":respect},
            "proxies":[{"name":"chosen","type":"socks5","udp":true,"server":"127.0.0.1","port":port}],
            "rules":["NETWORK,udp,chosen","MATCH,REJECT"]});
        {
            let mut state = STATE.lock().unwrap();
            apply(&mut state, raw, V::Null).unwrap();
        }
        let cfg = config().unwrap();
        let task = tokio::spawn(fixture(listener, addr.ip(), truncated));
        let q = b"\x8e\x12\x01\0\0\x01\0\0\0\0\0\0\x04unit\x04test\0\0\x01\0\x01";
        let flow = crate::nat::Flow {
            src: "127.0.0.1:5543".parse().unwrap(),
            dst: Config::DNS_ADDRESS,
        };
        let wire = crate::dns::tun_lookup(flow, &cfg, q, &ingress::SystemNet)
            .await
            .unwrap();
        assert_eq!(wire[3] & 15, 0, "unexpected DNS result via {addr}");
        assert_eq!(wire[2] & 2, 0, "truncated UDP escaped");
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }
    *STATE.lock().unwrap() = State::default();
}

#[tokio::test]
async fn udp_only_dns_name_is_resolved_by_socks_and_validates_domain_reply() {
    let _guard = crate::CONNECTION_TEST
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw = json!({"dns":{"nameserver":["udp://udp-only.invalid#chosen"]},
        "proxies":[{"name":"chosen","type":"socks5","udp":true,"server":"127.0.0.1","port":listener.local_addr().unwrap().port()}],
        "rules":["MATCH,REJECT"]});
    apply(&mut STATE.lock().unwrap(), raw, V::Null).unwrap();
    let server = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        request(&mut tcp, 3).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut ack = vec![5, 0, 0, 1, 127, 0, 0, 1];
        ack.extend(relay.local_addr().unwrap().port().to_be_bytes());
        tcp.write_all(&ack).await.unwrap();
        let mut buf = [0; 1024];
        let (n, peer) = relay.recv_from(&mut buf).await.unwrap();
        assert_eq!(buf[3], 3);
        let end = 5 + buf[4] as usize;
        assert_eq!(&buf[5..end], b"udp-only.invalid");
        let dns = end + 2;
        buf[dns + 2] |= 128;
        buf[dns + 3] = 5;
        buf[5] = b'X';
        relay.send_to(&buf[..n], peer).await.unwrap();
        buf[5] = b'u';
        buf[end + 1] = 52;
        relay.send_to(&buf[..n], peer).await.unwrap();
        buf[end + 1] = 53;
        buf[dns + 3] = 0;
        relay.send_to(&buf[..n], peer).await.unwrap();
        let _ = tcp.read(&mut [0; 1]).await;
    });
    let cfg = config().unwrap();
    let q = b"\x9a\x12\x01\0\0\x01\0\0\0\0\0\0\x04unit\x04test\0\0\x01\0\x01";
    let result = crate::dns::lookup(&cfg, q, &ingress::SystemNet)
        .await
        .unwrap();
    assert_eq!(result[3] & 15, 0);
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    *STATE.lock().unwrap() = State::default();
}
