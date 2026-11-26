//! Expose a connected proxy datagram association to UDP consumers such as Quinn.
//! Both loopback sockets are connected to one another before packets are accepted.
use crate::udp::PacketSocket;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::net::UdpSocket;

pub(crate) struct Bridge(tokio::task::JoinHandle<()>);
impl Drop for Bridge {
    fn drop(&mut self) {
        self.0.abort();
    }
}
pub(crate) async fn bridge(
    outer: PacketSocket,
) -> io::Result<(std::net::UdpSocket, SocketAddr, Arc<Bridge>)> {
    let local = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let peer = relay.local_addr()?;
    relay.connect(local.local_addr()?).await?;
    local.connect(peer).await?;
    let job = tokio::spawn(async move {
        let up = async {
            let mut packet = vec![0; 65535];
            loop {
                let n = relay.recv(&mut packet).await?;
                outer.send(&packet[..n]).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        };
        let down = async {
            let mut packet = vec![0; 65535];
            loop {
                let n = outer.recv(&mut packet).await?;
                relay.send(&packet[..n]).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        };
        tokio::select! { _ = up => {}, _ = down => {} }
    });
    Ok((local.into_std()?, peer, Arc::new(Bridge(job))))
}

// Quinn's standard socket passes an explicit destination to sendmsg, which
// Darwin rejects on connected sockets. Keep the peer filter on the socket and
// supply its address to Quinn as receive metadata.
pub(crate) fn endpoint(raw: std::net::UdpSocket, via_bridge: bool) -> io::Result<quinn::Endpoint> {
    let runtime = Arc::new(quinn::TokioRuntime);
    if !via_bridge {
        return quinn::Endpoint::new(Default::default(), None, raw, runtime);
    }
    let peer = raw.peer_addr()?;
    let path = Arc::new(Connected {
        socket: UdpSocket::from_std(raw)?,
        peer,
    });
    quinn::Endpoint::new_with_abstract_socket(Default::default(), None, path, runtime)
}

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
#[derive(Debug)]
struct Connected {
    socket: UdpSocket,
    peer: SocketAddr,
}
impl quinn::AsyncUdpSocket for Connected {
    fn try_send(&self, t: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        if t.destination != self.peer || t.segment_size.is_some_and(|s| s < t.contents.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid connected QUIC datagram",
            ));
        }
        self.socket.try_send(t.contents).map(|_| ())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut b = tokio::io::ReadBuf::new(&mut bufs[0]);
        std::task::ready!(self.socket.poll_recv(cx, &mut b))?;
        let len = b.filled().len();
        meta[0] = quinn::udp::RecvMeta {
            addr: self.peer,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(Writable {
            path: self,
            waiting: None,
        })
    }
}
struct Writable {
    path: Arc<Connected>,
    waiting: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}
impl std::fmt::Debug for Writable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Connected UDP writability")
    }
}
impl quinn::UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.waiting.is_none() {
            let path = self.path.clone();
            self.waiting = Some(Box::pin(async move { path.socket.writable().await }));
        }
        let result = self.waiting.as_mut().unwrap().as_mut().poll(cx);
        if result.is_ready() {
            self.waiting = None
        }
        result
    }
}
