use std::io;
/// 同时转发的连接上限。每条连接约占两个文件描述符（App 侧和出站），按软上限的 3/4 留余量；
/// 先尽量把软上限抬到硬上限（同 mihomo / concord），以前写死 192。
pub fn flow_limit() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        #[cfg(unix)]
        {
            let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: getrlimit/setrlimit only read or write the struct passed by pointer.
            unsafe {
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
                    return 192;
                }
                if lim.rlim_cur < lim.rlim_max {
                    let raised = libc::rlimit { rlim_cur: lim.rlim_max, rlim_max: lim.rlim_max };
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                        lim = raised;
                    }
                }
            }
            (usize::try_from(lim.rlim_cur).unwrap_or(usize::MAX).saturating_mul(3) / 4 / 2).clamp(192, 8192)
        }
        #[cfg(not(unix))]
        {
            4096
        }
    })
}

/// 本机资源耗尽造成的错误：文件描述符、内核缓冲区或内存不够。这类失败和节点好坏无关，
/// 不计入节点的失败次数（同 concord 的 exhaustion 判断）。
pub fn local_exhaustion(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM))
    }
    #[cfg(windows)]
    {
        // WSAEMFILE、WSAENOBUFS
        matches!(err.raw_os_error(), Some(10024 | 10055)) || err.kind() == io::ErrorKind::OutOfMemory
    }
}

/// 同步的平台调用（JNI 的 protect、查连接归属）可能卡在 binder 上。多线程运行时里先把本 worker
/// 上的其它任务交出去再调用；current_thread 运行时（如 hy2 的 IO 线程）不支持 block_in_place，直接调用。
pub fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// keep-alive 设置：高 32 位是空闲多久开始探测，低 32 位是探测间隔，单位秒；0 表示不开。
/// 进程级，同 mihomo 的 keepalive 包。
static KEEPALIVE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 按配置里的 keep-alive-interval / keep-alive-idle / disable-keep-alive 设置出站 TCP 的 keepalive，
/// 对端悄悄消失的连接由系统探测出来并关掉。Android 上不开：同 mihomo（它在 Android 强制
/// disable-keep-alive），探测包会不停唤醒基带。
pub fn configure_keepalive(raw: &serde_json::Value) {
    let seconds = |key: &str| raw[key].as_u64().unwrap_or(0).min(u64::from(u32::MAX));
    let interval = seconds("keep-alive-interval");
    let idle = match seconds("keep-alive-idle") {
        0 => interval,
        n => n,
    };
    let enabled = cfg!(not(target_os = "android")) && raw["disable-keep-alive"] != true && interval > 0;
    KEEPALIVE.store(if enabled { idle << 32 | interval } else { 0 }, std::sync::atomic::Ordering::Relaxed);
}
/// 给一个即将拨出的 TCP socket 套上当前的 keepalive 设置
pub fn apply_keepalive(socket: &tokio::net::TcpSocket) {
    let packed = KEEPALIVE.load(std::sync::atomic::Ordering::Relaxed);
    if packed == 0 {
        return;
    }
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(packed >> 32))
        .with_interval(std::time::Duration::from_secs(packed & u64::from(u32::MAX)));
    let _ = socket2::SockRef::from(socket).set_tcp_keepalive(&keepalive);
}

#[cfg(unix)]
pub type Handle = std::os::fd::RawFd;
#[cfg(windows)]
pub type Handle = std::os::windows::io::RawSocket;
#[cfg(unix)]
pub fn handle(socket: &impl std::os::fd::AsRawFd) -> Handle {
    socket.as_raw_fd()
}
#[cfg(windows)]
pub fn handle(socket: &impl std::os::windows::io::AsRawSocket) -> Handle {
    socket.as_raw_socket()
}

#[cfg(test)]
mod keepalive_tests {
    use serde_json::json;

    #[test]
    fn keepalive_follows_config_and_can_be_disabled() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let enabled = |raw: serde_json::Value| {
            super::configure_keepalive(&raw);
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            super::apply_keepalive(&socket);
            socket2::SockRef::from(&socket).keepalive().unwrap()
        };
        assert!(!enabled(json!({})));
        assert!(enabled(json!({"keep-alive-interval":30})));
        assert!(enabled(json!({"keep-alive-interval":15,"keep-alive-idle":600})));
        assert!(!enabled(json!({"keep-alive-interval":30,"disable-keep-alive":true})));
        assert!(!enabled(json!({"keep-alive-interval":0})));
        super::configure_keepalive(&json!({}));
    }
}

#[cfg(test)]
mod exhaustion_tests {
    #[test]
    fn only_local_resource_errors_count_as_exhaustion() {
        use std::io::Error;
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(super::local_exhaustion(&Error::from_raw_os_error(code)));
        }
        for code in [libc::ECONNREFUSED, libc::ETIMEDOUT, libc::ECONNRESET] {
            assert!(!super::local_exhaustion(&Error::from_raw_os_error(code)));
        }
        assert!(!super::local_exhaustion(&Error::other("handshake failed")));
    }
}
