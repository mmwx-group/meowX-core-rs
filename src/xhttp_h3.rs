use super::*;
use crate::quic_path::Bridge;
use bytes::Buf;

pub(super) type Socket = (
    std::net::UdpSocket,
    std::net::SocketAddr,
    Option<Arc<Bridge>>,
    Option<crate::ech::Selected>,
);
pub(super) struct Session {
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _endpoint: quinn::Endpoint,
    _bridge: Option<Arc<Bridge>>,
}
impl Session {
    pub async fn open(e: &Endpoint, f: &Factory) -> io::Result<Self> {
        let tls = e.tls.as_ref().ok_or(invalid("XHTTP/3 requires TLS"))?;
        let (tx, rx) = oneshot::channel();
        f.send(Open::Packet {
            server: e.server.clone(),
            port: e.port,
            ech: tls.ech.clone(),
            reply: tx,
        })
        .await
        .map_err(|_| invalid("XHTTP dial closed"))?;
        let (sock, peer, bridge, mode) =
            rx.await.map_err(|_| invalid("XHTTP dial cancelled"))??;
        let endpoint = crate::quic_path::endpoint(sock, bridge.is_some())?;
        let ech = mode.map(|m| tls.encrypted(m)).transpose()?;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(
            ech.as_ref().unwrap_or(tls).config().clone(),
        )
        .map_err(io::Error::other)?;
        let client = quinn::ClientConfig::new(Arc::new(crypto));
        let conn = endpoint
            .connect_with(client, peer, &tls.server_name())
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            driver.wait_idle().await;
        });
        Ok(Self {
            sender,
            _endpoint: endpoint,
            _bridge: bridge,
        })
    }
    pub async fn request(
        &self,
        req: http::Request<()>,
        input: &mut (impl tokio::io::AsyncRead + Unpin),
        output: &mut (impl tokio::io::AsyncWrite + Unpin),
    ) -> io::Result<()> {
        let mut sender = self.sender.clone();
        let (mut tx, mut rx) = sender
            .send_request(req)
            .await
            .map_err(io::Error::other)?
            .split();
        let upload = async {
            let mut buf = vec![0; 32768];
            loop {
                let n = input.read(&mut buf).await?;
                if n == 0 {
                    return tx.finish().await.map_err(io::Error::other);
                }
                tx.send_data(Bytes::copy_from_slice(&buf[..n]))
                    .await
                    .map_err(io::Error::other)?;
            }
        };
        let download = async {
            let response = rx.recv_response().await.map_err(io::Error::other)?;
            if response.status() != 200 {
                return Err(invalid("XHTTP/3 request refused"));
            }
            while let Some(mut chunk) = rx.recv_data().await.map_err(io::Error::other)? {
                while chunk.has_remaining() {
                    let bytes = chunk.chunk();
                    output.write_all(bytes).await?;
                    chunk.advance(bytes.len());
                }
            }
            output.shutdown().await
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    }
}
