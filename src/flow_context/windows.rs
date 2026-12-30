//! IP Helper owner tables are the supported source of socket PIDs on Windows.
use std::{
    ffi::OsString,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    ptr,
    sync::{Arc, LazyLock},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER},
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6},
    System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    },
};
fn endpoint(ip: IpAddr, raw: u32) -> SocketAddr {
    SocketAddr::new(ip, u16::from_be(raw as u16))
}
fn v4(word: u32) -> IpAddr {
    Ipv4Addr::from(word.to_ne_bytes()).into()
}
fn v6(bytes: [u8; 16]) -> IpAddr {
    Ipv6Addr::from(bytes).into()
}
fn table(udp: bool, family: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut size = 0;
    for _ in 0..4 {
        let buf = if bytes.is_empty() {
            ptr::null_mut()
        } else {
            bytes.as_mut_ptr() as *mut _
        };
        let code = unsafe {
            if udp {
                GetExtendedUdpTable(buf, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0)
            } else {
                GetExtendedTcpTable(buf, &mut size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
            }
        };
        if code == 0 {
            bytes.truncate(size as usize);
            return bytes;
        }
        if code != ERROR_INSUFFICIENT_BUFFER || size > 16 * 1024 * 1024 {
            break;
        }
        bytes.resize(size as usize, 0);
    }
    Vec::new()
}
fn rows<T: Copy>(
    buf: &[u8],
    f: impl Fn(T) -> (SocketAddr, Option<SocketAddr>, u32),
    src: SocketAddr,
    peer: Option<SocketAddr>,
) -> Option<u32> {
    let count = u32::from_ne_bytes(buf.get(..4)?.try_into().ok()?) as usize;
    let mut best = None;
    let mut ambiguous = false;
    for b in buf[4..].chunks_exact(std::mem::size_of::<T>()).take(count) {
        let (local, remote, pid) = f(unsafe { ptr::read_unaligned(b.as_ptr().cast::<T>()) });
        if pid == 0 || local.port() != src.port() || remote != peer {
            continue;
        }
        let exact = local.ip() == src.ip();
        if !exact && !(peer.is_none() && local.ip().is_unspecified()) {
            continue;
        }
        match best {
            Some((quality, id)) if quality == exact => ambiguous |= id != pid,
            Some((true, _)) => {}
            _ => {
                best = Some((exact, pid));
                ambiguous = false;
            }
        }
    }
    if ambiguous {
        None
    } else {
        best.map(|(_, pid)| pid)
    }
}
/// TCP 按两端地址精确匹配，UDP（peer 为 None）也匹配绑定到通配地址的套接字。
pub(super) fn executable(src: SocketAddr, peer: Option<SocketAddr>) -> io::Result<PathBuf> {
    let v = src.is_ipv6();
    let udp = peer.is_none();
    let data = table(udp, u32::from(if v { AF_INET6 } else { AF_INET }));
    executable_from_table(src, peer, &data)
}

// Only callers already waiting when an enumeration starts can use its result.
// Keep the lock asynchronous so short HTTP downloads don't stall both I/O workers.
#[derive(Default)]
struct TcpTable(tokio::sync::Mutex<Option<(Instant, Arc<Vec<u8>>)>>);

impl TcpTable {
    async fn snapshot(&self, requested: Instant, v6: bool) -> io::Result<Arc<Vec<u8>>> {
        let mut latest = self.0.lock().await;
        if let Some((started, data)) = &*latest {
            if *started > requested {
                return Ok(Arc::clone(data));
            }
        }
        let (started, data) = tokio::task::spawn_blocking(move || {
            let family = u32::from(if v6 { AF_INET6 } else { AF_INET });
            (Instant::now(), Arc::new(table(false, family)))
        })
        .await?;
        *latest = Some((started, Arc::clone(&data)));
        Ok(data)
    }
}

pub(super) async fn tcp_executable(src: SocketAddr, dst: SocketAddr) -> io::Result<PathBuf> {
    static TABLES: LazyLock<[TcpTable; 2]> = LazyLock::new(Default::default);
    let v6 = src.is_ipv6();
    let data = TABLES[usize::from(v6)].snapshot(Instant::now(), v6).await?;
    executable_from_table(src, Some(dst), &data)
}

fn executable_from_table(
    src: SocketAddr,
    peer: Option<SocketAddr>,
    data: &[u8],
) -> io::Result<PathBuf> {
    let pid = match (src.is_ipv6(), peer.is_none()) {
        (false, false) => rows(
            data,
            |r: MIB_TCPROW_OWNER_PID| {
                (
                    endpoint(v4(r.dwLocalAddr), r.dwLocalPort),
                    Some(endpoint(v4(r.dwRemoteAddr), r.dwRemotePort)),
                    r.dwOwningPid,
                )
            },
            src,
            peer,
        ),
        (true, false) => rows(
            data,
            |r: MIB_TCP6ROW_OWNER_PID| {
                (
                    endpoint(v6(r.ucLocalAddr), r.dwLocalPort),
                    Some(endpoint(v6(r.ucRemoteAddr), r.dwRemotePort)),
                    r.dwOwningPid,
                )
            },
            src,
            peer,
        ),
        (false, true) => rows(
            data,
            |r: MIB_UDPROW_OWNER_PID| {
                (
                    endpoint(v4(r.dwLocalAddr), r.dwLocalPort),
                    None,
                    r.dwOwningPid,
                )
            },
            src,
            peer,
        ),
        (true, true) => rows(
            data,
            |r: MIB_UDP6ROW_OWNER_PID| {
                (
                    endpoint(v6(r.ucLocalAddr), r.dwLocalPort),
                    None,
                    r.dwOwningPid,
                )
            },
            src,
            peer,
        ),
    };
    let pid = pid.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "无法确定连接所属进程"))?;
    let proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(proc, 0, buf.as_mut_ptr(), &mut len) };
    let result = if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
    };
    unsafe { CloseHandle(proc) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn tcp_snapshot_only_serves_lookups_queued_before_a_scan() {
        let table = TcpTable::default();
        let queued = Instant::now() - std::time::Duration::from_secs(1);
        let first = table.snapshot(queued, false).await.unwrap();
        let shared = table.snapshot(queued, false).await.unwrap();
        assert!(Arc::ptr_eq(&first, &shared));
        let next = table.snapshot(Instant::now(), false).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &next));
    }

    #[tokio::test]
    async fn identifies_current_executable_from_a_live_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(dst).unwrap();
        let found = executable(stream.local_addr().unwrap(), Some(dst)).unwrap();
        assert_eq!(found, std::env::current_exe().unwrap());
        let owner = tcp_executable(stream.local_addr().unwrap(), dst).await.unwrap();
        assert_eq!(owner, found);
    }
}
