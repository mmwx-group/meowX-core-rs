//! IP Helper owner tables are the supported source of socket PIDs on Windows.
use super::{Key, Owner};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr,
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
    key: Key,
) -> Option<u32> {
    let count = u32::from_ne_bytes(buf.get(..4)?.try_into().ok()?) as usize;
    let mut best = None;
    let mut ambiguous = false;
    for b in buf[4..].chunks_exact(std::mem::size_of::<T>()).take(count) {
        let (local, remote, pid) = f(unsafe { ptr::read_unaligned(b.as_ptr().cast::<T>()) });
        if pid == 0 || local.port() != key.src.port() || remote.is_some_and(|r| r != key.dst) {
            continue;
        }
        let exact = local.ip() == key.src.ip();
        if !exact && !(key.udp && local.ip().is_unspecified()) {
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
pub(super) fn lookup(key: Key) -> Owner {
    let v = key.src.is_ipv6();
    let data = table(key.udp, u32::from(if v { AF_INET6 } else { AF_INET }));
    let pid = match (v, key.udp) {
        (false, false) => rows(
            &data,
            |r: MIB_TCPROW_OWNER_PID| {
                (
                    endpoint(v4(r.dwLocalAddr), r.dwLocalPort),
                    Some(endpoint(v4(r.dwRemoteAddr), r.dwRemotePort)),
                    r.dwOwningPid,
                )
            },
            key,
        ),
        (true, false) => rows(
            &data,
            |r: MIB_TCP6ROW_OWNER_PID| {
                (
                    endpoint(v6(r.ucLocalAddr), r.dwLocalPort),
                    Some(endpoint(v6(r.ucRemoteAddr), r.dwRemotePort)),
                    r.dwOwningPid,
                )
            },
            key,
        ),
        (false, true) => rows(
            &data,
            |r: MIB_UDPROW_OWNER_PID| {
                (
                    endpoint(v4(r.dwLocalAddr), r.dwLocalPort),
                    None,
                    r.dwOwningPid,
                )
            },
            key,
        ),
        (true, true) => rows(
            &data,
            |r: MIB_UDP6ROW_OWNER_PID| {
                (
                    endpoint(v6(r.ucLocalAddr), r.dwLocalPort),
                    None,
                    r.dwOwningPid,
                )
            },
            key,
        ),
    };
    let Some(pid) = pid else {
        return Owner::default();
    };
    let proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc.is_null() {
        return Owner::default();
    }
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(proc, 0, buf.as_mut_ptr(), &mut len) };
    unsafe { CloseHandle(proc) };
    if ok == 0 {
        return Owner::default();
    }
    let path = String::from_utf16_lossy(&buf[..len as usize]);
    let name = path.rsplit('\\').next().unwrap_or("").into();
    Owner {
        uid: None,
        name,
        path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identifies_current_executable_from_a_live_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(dst).unwrap();
        let found = lookup(Key {
            src: stream.local_addr().unwrap(),
            dst,
            udp: false,
        });
        let exe = std::env::current_exe().unwrap();
        assert!(found
            .name
            .eq_ignore_ascii_case(exe.file_name().unwrap().to_str().unwrap()));
        assert!(std::path::Path::new(&found.path).is_absolute());
    }
}
