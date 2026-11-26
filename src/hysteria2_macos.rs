//! Darwin's batched UDP interface is useful for receiving and segmented sends.
//! Send an ordinary IPv4 datagram directly when it needs no source override.
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, Runtime, UdpPoller,
};
use std::{
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

#[derive(Debug)]
struct Socket {
    quic: Arc<dyn AsyncUdpSocket>,
    udp: UdpSocket,
    tos: Mutex<u32>,
}

pub(super) fn wrap(runtime: &dyn Runtime, udp: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let Ok(sender) = udp.try_clone() else {
        return runtime.wrap_udp_socket(udp);
    };
    let quic = runtime.wrap_udp_socket(udp)?;
    let Ok(tos) = socket2::SockRef::from(&sender).tos_v4() else {
        return Ok(quic);
    };
    Ok(Arc::new(Socket {
        quic,
        udp: sender,
        tos: Mutex::new(tos),
    }))
}
impl AsyncUdpSocket for Socket {
    fn try_send(&self, t: &Transmit<'_>) -> io::Result<()> {
        if t.src_ip.is_none()
            && t.destination.is_ipv4()
            && t.segment_size.is_none_or(|n| n >= t.contents.len())
        {
            let mut tos = self.tos.lock().unwrap_or_else(|e| e.into_inner());
            let mark = (*tos & !3) | t.ecn.map_or(0, |e| e as u32);
            if mark == *tos || socket2::SockRef::from(&self.udp).set_tos_v4(mark).is_ok() {
                *tos = mark;
                match self.udp.send_to(t.contents, t.destination) {
                    Ok(n) if n == t.contents.len() => return Ok(()),
                    Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        }
        // Quinn's registered socket handles ancillary data, segmented sends and
        // writable readiness after EWOULDBLOCK. Both descriptors share a port.
        self.quic.try_send(t)
    }
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.quic.clone().create_io_poller()
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.quic.poll_recv(cx, bufs, meta)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.quic.local_addr()
    }
    fn may_fragment(&self) -> bool {
        self.quic.may_fragment()
    }
    fn max_transmit_segments(&self) -> usize {
        self.quic.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.quic.max_receive_segments()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::udp::EcnCodepoint;
    #[tokio::test]
    async fn fast_and_ancillary_sends_preserve_ecn_and_port() {
        let bind = || {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_nonblocking(true).unwrap();
            s
        };
        let rx = quinn::TokioRuntime.wrap_udp_socket(bind()).unwrap();
        let tx = wrap(&quinn::TokioRuntime, bind()).unwrap();
        let dest = rx.local_addr().unwrap();
        for (i, ecn) in [
            Some(EcnCodepoint::Ect0),
            None,
            Some(EcnCodepoint::Ect1),
            Some(EcnCodepoint::Ect0),
        ]
        .into_iter()
        .enumerate()
        {
            let data = [i as u8; 128];
            let t = Transmit {
                destination: dest,
                ecn,
                contents: &data,
                segment_size: None,
                src_ip: (i == 2).then_some(dest.ip()),
            };
            let mut poller = tx.clone().create_io_poller();
            loop {
                match tx.try_send(&t) {
                    Ok(()) => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                            .await
                            .unwrap()
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            let mut buf = [0; 256];
            let mut meta = [RecvMeta::default()];
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                std::future::poll_fn(|cx| {
                    rx.poll_recv(cx, &mut [IoSliceMut::new(&mut buf)], &mut meta)
                }),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(meta[0].addr.port(), tx.local_addr().unwrap().port());
            assert_eq!(meta[0].ecn, ecn);
            assert_eq!(&buf[..meta[0].len], &data);
        }
    }
}
