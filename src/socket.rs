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
