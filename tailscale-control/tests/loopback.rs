use meow_ts_control::{Identity, PublicKey, Session};
use std::{io, time::Duration};
use tokio::net::TcpStream;

#[tokio::test]
#[ignore = "requires the local testcontrol server and its ephemeral public key"]
async fn register_and_map() -> io::Result<()> {
    let text = std::env::var("MEOW_TEST_CONTROL_PUB").map_err(io::Error::other)?;
    let key = text
        .strip_prefix("mkey:")
        .ok_or(io::Error::other("missing mkey prefix"))?;
    if key.len() != 64 || !key.is_ascii() {
        return Err(io::Error::other("invalid fixture key"));
    }
    let mut pubkey = [0; 32];
    for (i, b) in pubkey.iter_mut().enumerate() {
        *b = u8::from_str_radix(&key[i * 2..i * 2 + 2], 16).map_err(io::Error::other)?
    }
    tokio::time::timeout(Duration::from_secs(12), async {
        let id = Identity::generate()?;
        let dest = "127.0.0.1:31640";
        let mut session = Session::connect(
            TcpStream::connect(dest).await?,
            dest.parse().unwrap(),
            &id.machine,
            PublicKey::from(pubkey),
        )
        .await?;
        session
            .register_ephemeral(&id, "meow-rust-fixture", "meow-fixture-only")
            .await?;
        let map = session.first_network_map(&id, "meow-rust-fixture").await?;
        assert!(map["Node"]["Addresses"]
            .as_array()
            .is_some_and(|a| !a.is_empty()));
        assert!(map["DERPMap"]["Regions"]
            .as_object()
            .is_some_and(|v| v.contains_key("1")));
        Ok(())
    })
    .await?
}

#[tokio::test]
#[ignore = "requires loopback reference DERP"]
async fn wireguard_through_derp() -> io::Result<()> {
    use boringtun::noise::{Tunn, TunnResult};
    use meow_ts_control::derp::Relay;
    fn output(result: TunnResult<'_>) -> io::Result<Vec<u8>> {
        match result {
            TunnResult::WriteToNetwork(b) => Ok(b.to_vec()),
            _ => Err(io::Error::other("unexpected WG output")),
        }
    }
    let addr = "127.0.0.1:31642";
    tokio::time::timeout(Duration::from_secs(6), async {
        let a = Identity::generate()?;
        let b = Identity::generate()?;
        let ka = PublicKey::from(&a.node);
        let kb = PublicKey::from(&b.node);
        let mut sa = Relay::connect(
            TcpStream::connect(addr).await?,
            &addr.parse().unwrap(),
            &a.node,
        )
        .await?;
        let mut sb = Relay::connect(
            TcpStream::connect(addr).await?,
            &addr.parse().unwrap(),
            &b.node,
        )
        .await?;
        let mut wa = Tunn::new(a.node, kb, None, None, 1, None);
        let mut wb = Tunn::new(b.node, ka, None, None, 2, None);
        let mut buf = vec![0; 65536];
        let mut packet = vec![
            0x45, 0, 0, 33, 0, 0, 0, 0, 64, 17, 0, 0, 100, 64, 0, 1, 100, 64, 0, 2, 0x1f, 0x90,
            0x1f, 0x91, 0, 13, 0, 0, 1, 2, 3, 4, 5,
        ];
        let mut sum: u32 = packet[..20]
            .chunks_exact(2)
            .map(|x| u32::from(u16::from_be_bytes([x[0], x[1]])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16)
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        let init = output(wa.encapsulate(&packet, &mut buf))?;
        sa.send(kb, &init).await?;
        let (src, msg) = sb.receive().await?;
        assert_eq!(src, ka);
        let response = output(wb.decapsulate(None, &msg, &mut buf))?;
        sb.send(ka, &response).await?;
        let (src, msg) = sa.receive().await?;
        assert_eq!(src, kb);
        let confirm = output(wa.decapsulate(None, &msg, &mut buf))?;
        sa.send(kb, &confirm).await?;
        let (_, msg) = sb.receive().await?;
        let _ = wb.decapsulate(None, &msg, &mut buf);
        let encrypted = output(wa.decapsulate(None, &[], &mut buf))?;
        sa.send(kb, &encrypted).await?;
        let (src, ciphertext) = sb.receive().await?;
        assert_eq!(src, ka);
        match wb.decapsulate(None, &ciphertext, &mut buf) {
            TunnResult::WriteToTunnelV4(plain, _) => assert_eq!(plain, packet),
            _ => return Err(io::Error::other("no decrypted IPv4 payload from DERP")),
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
#[ignore = "requires the local testcontrol server"]
async fn reject_wrong_control_key() -> io::Result<()> {
    let id = Identity::generate()?;
    let wrong = Identity::generate()?;
    let dest = "127.0.0.1:31640";
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        Session::connect(
            TcpStream::connect(dest).await?,
            dest.parse().unwrap(),
            &id.machine,
            PublicKey::from(&wrong.machine),
        ),
    )
    .await?;
    assert!(result.is_err());
    Ok(())
}
