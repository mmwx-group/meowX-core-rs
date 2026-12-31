//! Linux nftables TPROXY preserves the original tuple. TCP exposes it via
//! getsockname on the accepted socket. UDP needs ancillary data for *each* packet.
use super::{mark, SystemNet};
use crate::{bounded_map::BoundedMap, control, flow_context::Facts, nat::Flow};
use socket2::{Domain, Socket, Type};
use std::{
    io, mem,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::AsRawFd,
    sync::Arc,
};
use tokio::{
    io::Interest,
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
};

fn transparent(kind: Type, address: SocketAddrV4, value: u32) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, kind, None)?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    socket.set_ip_transparent_v4(true)?;
    super::apply_mark(socket.as_raw_fd(), value)?;
    socket.bind(&address.into())?;
    Ok(socket)
}

pub(crate) fn bind(port: u16, value: u32) -> io::Result<(TcpListener, UdpSocket)> {
    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    let tcp = transparent(Type::STREAM, addr, value)?;
    tcp.listen(1024)?;
    let udp = transparent(Type::DGRAM, addr, value)?;
    let yes: libc::c_int = 1;
    // SAFETY: IP_RECVORIGDSTADDR consumes one int, copied during setsockopt.
    let rc = unsafe {
        libc::setsockopt(
            udp.as_raw_fd(),
            libc::SOL_IP,
            libc::IP_RECVORIGDSTADDR,
            (&yes as *const libc::c_int).cast(),
            mem::size_of_val(&yes) as _,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let _ = udp.set_recv_buffer_size(crate::udp_batch::RECEIVE_BUFFER);
    Ok((
        TcpListener::from_std(tcp.into())?,
        UdpSocket::from_std(udp.into())?,
    ))
}

fn valid(flow: Flow, port: u16) -> bool {
    [flow.src, flow.dst].iter().all(|a| {
        a.port() != 0
            && !a.ip().is_unspecified()
            && !a.ip().is_multicast()
            && !a.ip().is_broadcast()
    }) && flow.src != flow.dst
        && (flow.dst.port() != port || !is_local(*flow.dst.ip()))
}

// A direct connection to the listener would route back to itself. A remote
// server can legitimately have the same port as the local TProxy service.
fn is_local(ip: Ipv4Addr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    let Ok(iter) = getifaddrs::getifaddrs() else {
        return true;
    };
    let interfaces: getifaddrs::Interfaces = iter.collect();
    interfaces.values().any(|nic| {
        nic.address
            .iter()
            .flatten()
            .any(|a| a.ip_addr() == Some(ip.into()))
    })
}

pub(crate) async fn tcp(socket: TcpListener) -> io::Result<()> {
    let port = socket.local_addr()?.port();
    let limit = Arc::new(Semaphore::new(crate::socket::flow_limit()));
    loop {
        let permit = limit.clone().acquire_owned().await.unwrap();
        let (stream, peer) = super::accept(&socket).await?;
        let (SocketAddr::V4(src), Ok(SocketAddr::V4(dst))) = (peer, stream.local_addr()) else {
            continue;
        };
        let flow = Flow { src, dst };
        if !valid(flow, port) {
            continue;
        }
        mark(stream.as_raw_fd())?;
        let Some(cfg) = control::config() else {
            continue;
        };
        let mut facts = Facts::new(src.into(), dst.into(), false, "TProxy");
        facts.port = port;
        tokio::spawn(facts.scope(async move {
            let _permit = permit;
            let _ = stream.set_nodelay(true);
            let _ = crate::relay::relay_tun(stream, flow, &cfg, &SystemNet, "TProxy").await;
        }));
    }
}

fn v4(addr: libc::sockaddr_in) -> SocketAddrV4 {
    SocketAddrV4::new(
        Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
        u16::from_be(addr.sin_port),
    )
}

fn receive(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<Option<(Flow, usize)>> {
    // SAFETY: the sockaddr and aligned cmsg storage live throughout recvmsg.
    // The kernel supplies msg_controllen; check truncation, family and cmsg_len
    // before copying a sockaddr_in. No buffer pointers escape this call.
    unsafe {
        let mut src: libc::sockaddr_in = mem::zeroed();
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut storage = [0usize; 32];
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_name = (&mut src as *mut libc::sockaddr_in).cast();
        msg.msg_namelen = mem::size_of_val(&src) as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = storage.as_mut_ptr().cast();
        msg.msg_controllen = mem::size_of_val(&storage) as _;
        let n = libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || msg.msg_namelen as usize != mem::size_of_val(&src)
            || src.sin_family as i32 != libc::AF_INET
        {
            return Ok(None);
        }
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_IP
                && (*c).cmsg_type == libc::IP_ORIGDSTADDR
                && (*c).cmsg_len as usize >= libc::CMSG_LEN(mem::size_of_val(&src) as _) as usize
            {
                let dst = libc::CMSG_DATA(c)
                    .cast::<libc::sockaddr_in>()
                    .read_unaligned();
                if dst.sin_family as i32 == libc::AF_INET {
                    return Ok(Some((
                        Flow {
                            src: v4(src),
                            dst: v4(dst),
                        },
                        n as usize,
                    )));
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
        Ok(None)
    }
}

// The shared UDP hub carries Vec<u8> responses. Prefix both app-visible
// endpoints, so replies cannot switch clients when datagrams are interleaved.
pub(crate) fn udp_reply(flow: Flow, data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(data.len() + 12);
    for addr in [flow.dst, flow.src] {
        frame.extend(addr.ip().octets());
        frame.extend(addr.port().to_be_bytes());
    }
    frame.extend(data);
    frame
}
fn endpoint(bytes: &[u8]) -> SocketAddrV4 {
    SocketAddrV4::new(
        Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]),
        u16::from_be_bytes([bytes[4], bytes[5]]),
    )
}

#[derive(Default)]
struct Replies(BoundedMap<SocketAddrV4, Socket, 256>);
impl Replies {
    fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        if frame.len() < 12 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let source = endpoint(frame);
        let client = endpoint(&frame[6..]);
        if self.0.get(&source).is_none() {
            let s = transparent(
                Type::DGRAM,
                source,
                super::MARK.load(std::sync::atomic::Ordering::Acquire),
            )?;
            self.0.insert(source, s);
        }
        self.0
            .get(&source)
            .unwrap()
            .send_to(&frame[12..], &client.into())?;
        Ok(())
    }
}

pub(crate) async fn udp(socket: UdpSocket) -> io::Result<()> {
    let port = socket.local_addr()?.port();
    let (mut hub, mut returned) = crate::udp::Hub::tproxy(port);
    let mut replies = Replies::default();
    let net = Arc::new(SystemNet);
    let mut buf = vec![0; 65535];
    let mut errors = 0u64;
    loop {
        tokio::select! {
            _=hub.resume_v4(&net)=>{},
            packet=socket.async_io(Interest::READABLE,||receive(&socket,&mut buf))=>{
                let Some((flow,n))=packet? else {continue};
                if !valid(flow,port){continue}
                if let Some(cfg)=control::config(){hub.send(flow,&buf[..n],&cfg,net.clone())}
            }
            Some(frame)=returned.recv()=>{
                if let Err(e)=replies.send(&frame){
                    errors+=1;
                    if errors.is_power_of_two(){eprintln!("TProxy UDP reply error ({errors}): {e}")}
                }
            }
        }
    }
}
