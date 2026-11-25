//! DERP v2 framing over a caller-authenticated TLS stream.
//! Only already-encrypted peer packets belong on this transport.
use crate::bad;
use crypto_box::{aead::Aead, PublicKey as BoxPublic, SalsaBox, SecretKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

pub struct Relay<S> {
    socket: S,
}
async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let kind = r.read_u8().await?;
    let n = r.read_u32().await? as usize;
    if n > 65536 + 128 {
        return Err(bad("oversized DERP frame"));
    }
    let mut data = vec![0; n];
    r.read_exact(&mut data).await?;
    Ok((kind, data))
}
async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, kind: u8, data: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(5 + data.len());
    frame.push(kind);
    frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
    frame.extend_from_slice(data);
    w.write_all(&frame).await
}
/// A TLS-verified server greeting. Reading it does not register our node or
/// displace its current relay connection.
pub struct Greeting<S> {
    socket: S,
    public: [u8; 32],
}
impl<S: AsyncRead + AsyncWrite + Unpin> Greeting<S> {
    pub async fn read(mut socket: S, host: &http::uri::Authority) -> io::Result<Self> {
        socket.write_all(format!("GET /derp HTTP/1.1\r\nHost: {host}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n").as_bytes()).await?;
        super::check_upgrade(&mut socket, "derp").await?;
        let (kind, data) = read_frame(&mut socket).await?;
        if kind != 1 || data.len() < 40 || data[..8] != *b"DERP\xf0\x9f\x94\x91" {
            return Err(bad("missing DERP server key"));
        }
        let public = <[u8; 32]>::try_from(&data[8..40]).unwrap();
        Ok(Self { socket, public })
    }
    pub async fn authenticate(self, node: &StaticSecret) -> io::Result<Relay<S>> {
        self.authenticate_with_discovery(node, Vec::new).await
    }
    /// Send sealed discovery hints after ClientInfo. The TCP stream preserves
    /// this ordering; acceptance still requires authenticated ServerInfo.
    pub async fn authenticate_with_discovery(
        self,
        node: &StaticSecret,
        hints: impl FnOnce() -> Vec<(PublicKey, Vec<u8>)>,
    ) -> io::Result<Relay<S>> {
        let Self { mut socket, public } = self;
        if !node
            .diffie_hellman(&PublicKey::from(public))
            .was_contributory()
        {
            return Err(bad("invalid DERP server key"));
        }
        let cipher = SalsaBox::new(&BoxPublic::from(public), &SecretKey::from(node.to_bytes()));
        let mut nonce = [0; 24];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| bad("randomness unavailable"))?;
        let sealed = cipher
            .encrypt(
                (&nonce).into(),
                &br#"{"version":2,"CanAckPings":true,"AppName":"MeowX"}"#[..],
            )
            .map_err(|_| bad("DERP client authentication failed"))?;
        let mut auth = PublicKey::from(node).to_bytes().to_vec();
        auth.extend_from_slice(&nonce);
        auth.extend_from_slice(&sealed);
        write_frame(&mut socket, 2, &auth).await?;
        for (peer, discovery) in hints() {
            if !crate::disco::Disco::is_message(&discovery) || discovery.len() > 256 {
                return Err(bad("invalid DERP discovery announcement"));
            }
            let mut frame = peer.as_bytes().to_vec();
            frame.extend_from_slice(&discovery);
            write_frame(&mut socket, 4, &frame).await?;
        }
        let (kind, info) = read_frame(&mut socket).await?;
        if kind != 3 || info.len() < 40 {
            return Err(bad("missing authenticated DERP server information"));
        }
        cipher
            .decrypt((&info[..24]).into(), &info[24..])
            .map_err(|_| bad("invalid DERP server information"))?;
        Ok(Relay { socket })
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> Relay<S> {
    pub async fn connect(
        socket: S,
        host: &http::uri::Authority,
        node: &StaticSecret,
    ) -> io::Result<Self> {
        Greeting::read(socket, host).await?.authenticate(node).await
    }
    /// A single authenticated regional connection carries traffic for all peers.
    /// Each direction retains its partial frame while the opposite direction progresses.
    pub async fn pump(
        self,
        outgoing: &mut tokio::sync::mpsc::Receiver<(PublicKey, Vec<u8>)>,
        incoming: &tokio::sync::mpsc::Sender<(PublicKey, Vec<u8>)>,
    ) -> io::Result<()> {
        let (mut read, mut write) = tokio::io::split(self.socket);
        let (pong, mut pongs) = tokio::sync::mpsc::channel(4);
        let reader = async {
            loop {
                let (kind, data) = read_frame(&mut read).await?;
                match kind {
                    5 if data.len() >= 32 => {
                        let key = PublicKey::from(<[u8; 32]>::try_from(&data[..32]).unwrap());
                        incoming
                            .send((key, data[32..].to_vec()))
                            .await
                            .map_err(|_| bad("peer receiver closed"))?;
                    }
                    5 => return Err(bad("truncated DERP peer packet")),
                    0x12 if data.len() == 8 => pong
                        .send(data)
                        .await
                        .map_err(|_| bad("DERP writer closed"))?,
                    0x15 => return Err(bad("DERP server restarting")),
                    _ => {}
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        };
        let writer = async {
            loop {
                tokio::select! {
                    frame=outgoing.recv()=>{let (key,packet)=frame.ok_or(bad("DERP sender closed"))?;
                        if packet.len()>65536{return Err(bad("oversized DERP peer packet"));}
                        let mut frame=key.as_bytes().to_vec();frame.extend_from_slice(&packet);
                        write_frame(&mut write,4,&frame).await?;
                    }
                    ack=pongs.recv()=>{write_frame(&mut write,0x13,&ack.ok_or(bad("DERP reader closed"))?).await?;}
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        };
        tokio::try_join!(reader, writer)?;
        Ok(())
    }
    pub async fn send(&mut self, peer: PublicKey, encrypted: &[u8]) -> io::Result<()> {
        if encrypted.len() > 65536 {
            return Err(bad("oversized DERP peer packet"));
        }
        let mut data = peer.as_bytes().to_vec();
        data.extend_from_slice(encrypted);
        write_frame(&mut self.socket, 4, &data).await
    }
    pub async fn receive(&mut self) -> io::Result<(PublicKey, Vec<u8>)> {
        loop {
            let (kind, data) = read_frame(&mut self.socket).await?;
            match kind {
                5 if data.len() >= 32 => {
                    return Ok((
                        PublicKey::from(<[u8; 32]>::try_from(&data[..32]).unwrap()),
                        data[32..].to_vec(),
                    ))
                }
                5 => return Err(bad("truncated DERP peer packet")),
                0x12 if data.len() == 8 => write_frame(&mut self.socket, 0x13, &data).await?,
                0x15 => return Err(bad("DERP server restarting")),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[tokio::test]
    async fn discovery_follows_client_info_and_invalid_server_info_fails() {
        let (client, mut server) = tokio::io::duplex(4096);
        let keys = crate::Identity::generate().unwrap();
        let peer = crate::Identity::generate().unwrap();
        let peer_key = PublicKey::from(&peer.node);
        let discovery = crate::disco::Disco::new(&keys, PublicKey::from(&peer.disco)).unwrap()
            .call_me_maybe("127.0.0.1:1234".parse().unwrap()).unwrap();
        let server_key = PublicKey::from(&StaticSecret::from([3; 32])).to_bytes();
        let greeting = Greeting { socket: client, public: server_key };
        let handshake = greeting.authenticate_with_discovery(&keys.node, || vec![(peer_key, discovery.clone())]);
        let verify = async {
            assert_eq!(read_frame(&mut server).await.unwrap().0, 2);
            let (kind, frame) = read_frame(&mut server).await.unwrap();
            assert_eq!(kind, 4);
            assert_eq!(&frame[..32], peer_key.as_bytes());
            assert_eq!(&frame[32..], discovery.as_slice());
            write_frame(&mut server, 3, &[0; 40]).await.unwrap();
        };
        let (result, ()) = tokio::join!(handshake, verify);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn greeting_only_connection_never_registers_or_forwards_packets() {
        let (client, mut server) = tokio::io::duplex(4096);
        let reply = async {
            let mut request = vec![];
            while !request.ends_with(b"\r\n\r\n") {
                request.push(server.read_u8().await.unwrap());
            }
            server
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\n\r\n")
                .await
                .unwrap();
            let public = PublicKey::from(&StaticSecret::from([3; 32]));
            let mut data = b"DERP\xf0\x9f\x94\x91".to_vec();
            data.extend_from_slice(public.as_bytes());
            write_frame(&mut server, 1, &data).await.unwrap();
        };
        let authority = "relay.example:443".parse().unwrap();
        let (prepared, ()) = tokio::join!(Greeting::read(client, &authority), reply);
        let greeting = prepared.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), server.read_u8())
                .await
                .is_err()
        );
        drop(greeting);
        assert_eq!(server.read(&mut [0u8; 1]).await.unwrap(), 0);
    }
}
