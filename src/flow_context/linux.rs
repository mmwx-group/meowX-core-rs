//! Join the kernel socket table to executable paths, without launching a helper.
use super::{Key, Owner};
use std::{
    collections::HashMap,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
#[derive(Default)]
struct Owners {
    scanned: Option<Instant>,
    paths: HashMap<u64, (u32, Arc<str>)>,
    recent: Vec<u32>,
}
static PATHS: LazyLock<Mutex<Owners>> = LazyLock::new(Default::default);

fn socket_inodes(process: &Path) -> impl Iterator<Item = u64> {
    fs::read_dir(process.join("fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|fd| {
            let link = fs::read_link(fd.path()).ok()?;
            link.to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?
                .parse()
                .ok()
        })
}

impl Owners {
    fn remember_pid(&mut self, pid: u32) {
        self.recent.retain(|p| *p != pid);
        self.recent.insert(0, pid);
        self.recent.truncate(4);
    }

    fn executable(&mut self, inode: u64, root: &Path) -> String {
        if self
            .scanned
            .is_some_and(|at| at.elapsed() < Duration::from_secs(1))
        {
            if let Some((pid, path)) = self.paths.get(&inode).cloned() {
                self.remember_pid(pid);
                return path.to_string();
            }
        }
        // A browser often opens many short-lived sockets. Check its current FDs and
        // executable before walking the other processes; never trust a remembered PID alone.
        for i in 0..self.recent.len() {
            let pid = self.recent[i];
            let process = root.join(pid.to_string());
            if socket_inodes(&process).any(|n| n == inode) {
                if let Ok(exe) = fs::read_link(process.join("exe")) {
                    self.remember_pid(pid);
                    return exe.to_string_lossy().into_owned();
                }
            }
        }
        self.paths.clear();
        for proc in fs::read_dir(root).into_iter().flatten().flatten() {
            let Some(pid) = proc
                .file_name()
                .to_str()
                .and_then(|p| p.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(exe) = fs::read_link(proc.path().join("exe")) else {
                continue;
            };
            let path: Arc<str> = exe.to_string_lossy().as_ref().into();
            for n in socket_inodes(&proc.path()) {
                if self.paths.len() < 65536 || n == inode {
                    self.paths.insert(n, (pid, path.clone()));
                }
            }
        }
        self.scanned = Some(Instant::now());
        if let Some((pid, path)) = self.paths.get(&inode).cloned() {
            self.remember_pid(pid);
            return path.to_string();
        }
        String::new()
    }
}
fn address(s: &str) -> Option<SocketAddr> {
    let (hex, port) = s.split_once(':')?;
    let ip = match hex.len() {
        8 => IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(hex, 16).ok()?.to_ne_bytes(),
        )),
        32 => {
            let mut out = [0; 16];
            for i in 0..4 {
                out[i * 4..i * 4 + 4].copy_from_slice(
                    &u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16)
                        .ok()?
                        .to_ne_bytes(),
                );
            }
            IpAddr::V6(Ipv6Addr::from(out)).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
}
pub(super) fn lookup(key: Key) -> Owner {
    let protocol = if key.udp { "udp" } else { "tcp" };
    let mut matches = Vec::new();
    for suffix in ["", "6"] {
        if let Ok(table) = fs::read_to_string(format!("/proc/net/{protocol}{suffix}")) {
            for row in table.lines().skip(1) {
                let mut fields = row.split_ascii_whitespace().skip(1);
                let (Some(local), Some(remote)) = (
                    fields.next().and_then(address),
                    fields.next().and_then(address),
                ) else {
                    continue;
                };
                if local.port() != key.src.port()
                    || !(local.ip() == key.src.ip() || key.udp && local.ip().is_unspecified())
                {
                    continue;
                }
                if !(remote == key.dst || key.udp && remote.port() == 0) {
                    continue;
                }
                let Some(uid) = fields.nth(4).and_then(|s| s.parse::<u32>().ok()) else {
                    continue;
                };
                let Some(inode) = fields
                    .nth(1)
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|n| *n != 0)
                else {
                    continue;
                };
                matches.push(((remote == key.dst, local == key.src), inode, uid));
            }
        }
    }
    let Some(best) = matches.iter().map(|m| m.0).max() else {
        return Owner::default();
    };
    let mut candidates = matches.iter().filter(|m| m.0 == best);
    let (_, inode, uid) = *candidates.next().unwrap();
    if candidates.any(|m| m.1 != inode) {
        return Owner::default();
    }
    let path = PATHS.lock().unwrap().executable(inode, Path::new("/proc"));
    let name = std::path::Path::new(&path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_owned();
    Owner {
        uid: Some(uid),
        name,
        path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new_socket_from_recent_process_skips_system_wide_scan_and_revalidates_pid() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("51");
        fs::create_dir_all(first.join("fd")).unwrap();
        symlink("/usr/bin/browser", first.join("exe")).unwrap();
        symlink("socket:[500]", first.join("fd/1")).unwrap();
        let mut owners = Owners::default();
        assert_eq!(owners.executable(500, temp.path()), "/usr/bin/browser");
        let scanned = owners.scanned;
        symlink("socket:[501]", first.join("fd/2")).unwrap();
        assert_eq!(owners.executable(501, temp.path()), "/usr/bin/browser");
        assert_eq!(owners.scanned, scanned);
        fs::remove_file(first.join("fd/2")).unwrap();
        let second = temp.path().join("98");
        fs::create_dir_all(second.join("fd")).unwrap();
        symlink("/usr/bin/other", second.join("exe")).unwrap();
        symlink("socket:[501]", second.join("fd/3")).unwrap();
        assert_eq!(owners.executable(501, temp.path()), "/usr/bin/other");
    }

    #[test]
    fn owns_loopback_pair() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(dst).unwrap();
        let found = lookup(Key {
            src: stream.local_addr().unwrap(),
            dst,
            udp: false,
        });
        assert!(found.uid.is_some());
        assert_eq!(
            std::path::Path::new(&found.path),
            std::env::current_exe().unwrap()
        );
    }
}
