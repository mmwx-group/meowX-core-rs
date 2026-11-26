//! QUIC Initial protection uses a public salt and the destination connection ID.
//! Inspect only a complete ClientHello in the Initial, leaving the datagram untouched.
use tokio_rustls::rustls::{
    self,
    quic::{Keys, Version},
    server::Acceptor,
};
fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (v, tail) = b.split_at_checked(n)?;
    *b = tail;
    Some(v)
}
fn var(b: &mut &[u8]) -> Option<usize> {
    let width = 1usize << (*b.first()? >> 6);
    let raw = take(b, width)?;
    raw[1..].iter().try_fold(usize::from(raw[0] & 63), |v, x| {
        v.checked_mul(256)?.checked_add(usize::from(*x))
    })
}
fn cid<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = usize::from(take(b, 1)?[0]);
    if n > 20 {
        return None;
    }
    take(b, n)
}
pub(super) fn name(packet: &[u8]) -> Option<String> {
    if packet.len() < 1200 || packet[0] & 0xc0 != 0xc0 {
        return None;
    }
    let mut rest = &packet[1..];
    let version = match (
        u32::from_be_bytes(take(&mut rest, 4)?.try_into().ok()?),
        (packet[0] >> 4) & 3,
    ) {
        (1, 0) => Version::V1,
        (0x6b3343cf, 1) => Version::V2,
        _ => return None,
    };
    let dcid = cid(&mut rest)?;
    cid(&mut rest)?;
    let skip = var(&mut rest)?;
    take(&mut rest, skip)?;
    let len = var(&mut rest)?;
    let start = packet.len() - rest.len();
    if len > 8192 {
        return None;
    }
    let mut body = take(&mut rest, len)?.to_vec();
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13()?;
    let keys = Keys::initial(version, suite, suite.quic?, dcid, rustls::Side::Server).remote;
    let (pn, sample) = body.split_at_mut_checked(4)?;
    let mut flags = packet[0];
    keys.header
        .decrypt_in_place(sample.get(..keys.header.sample_len())?, &mut flags, pn)
        .ok()?;
    let n = usize::from(flags & 3) + 1;
    let mut header = packet[..start].to_vec();
    header[0] = flags;
    header.extend_from_slice(&body[..n]);
    let number = body[..n].iter().fold(0u64, |v, b| (v << 8) | u64::from(*b));
    let mut plain = keys
        .packet
        .decrypt_in_place(number, &header, &mut body[n..])
        .ok()?;
    let mut crypto = Vec::new();
    while !plain.is_empty() {
        match var(&mut plain)? {
            0 | 1 => {}
            2 | 3 => return None,
            6 => {
                let offset = var(&mut plain)?;
                let extent = var(&mut plain)?;
                let piece = take(&mut plain, extent)?;
                if offset != crypto.len() || offset.checked_add(extent)? > 16384 {
                    return None;
                }
                crypto.extend_from_slice(piece);
                if crypto.len() >= 4 && crypto[0] == 1 {
                    let need = 4
                        + (usize::from(crypto[1]) << 16)
                        + (usize::from(crypto[2]) << 8)
                        + usize::from(crypto[3]);
                    if crypto.len() >= need {
                        break;
                    }
                }
            }
            _ => return None,
        }
    }
    if crypto.len() < 4 {
        return None;
    }
    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&(crypto.len() as u16).to_be_bytes());
    record.extend_from_slice(&crypto);
    let mut acceptor = Acceptor::default();
    acceptor.read_tls(&mut &record[..]).ok()?;
    acceptor
        .accept()
        .ok()??
        .client_hello()
        .server_name()
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn reads_name_from_a_real_quinn_client() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let client = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(client)));
        let _dial = endpoint
            .connect(peer.local_addr().unwrap(), "inside.example.test")
            .unwrap();
        let mut buf = [0; 2048];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), peer.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(name(&buf[..n]).as_deref(), Some("inside.example.test"));
        buf[50] ^= 1;
        assert!(name(&buf[..n]).is_none());
    }
}
