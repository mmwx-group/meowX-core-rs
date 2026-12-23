// Rust 侧新增（Go 没有对应文件）：短等待用的高精度定时器。
//
// tokio 的定时器按毫秒向上取整，在 Windows 上还受 15.6 ms 的系统节拍限制；QUIC 要在零点几毫秒后发确认、按微秒安排发包，
// 晚一两毫秒对端就跟着慢。Go 的运行时没有这个问题。这里直接用系统的定时器：Linux / 安卓是 timerfd，苹果是 kqueue，
// Windows 是高精度可等待定时器。都是睡着等，不自旋。建不出来时 `new` 返回 None，由 tokio 的定时器兜底。

use std::time::Duration;

/// 比这长的等待差一两毫秒无所谓，不值得多几次系统调用。
pub(super) const HIGH_RESOLUTION_LIMIT: Duration = Duration::from_millis(50);

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;

    use tokio::io::unix::AsyncFd;
    use tokio::io::Interest;

    pub(crate) struct HighResolutionTimer(AsyncFd<OwnedFd>);

    impl HighResolutionTimer {
        pub(crate) fn new() -> Option<HighResolutionTimer> {
            // SAFETY: no pointers; a non-negative result is a new descriptor that nothing else owns.
            let fd = unsafe {
                let fd = libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC);
                if fd < 0 {
                    return None;
                }
                OwnedFd::from_raw_fd(fd)
            };
            // SAFETY: the AsyncFd owns the open descriptor, which is never replaced or closed before it.
            unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }.ok().map(HighResolutionTimer)
        }

        /// Replaces the deadline of an earlier, abandoned wait.
        pub(crate) async fn sleep(&self, delay: Duration) {
            // A zero it_value would disarm the timer.
            let value = delay.max(Duration::from_nanos(1));
            // SAFETY: itimerspec is plain data, and zero is its "no interval".
            let mut spec: libc::itimerspec = unsafe { std::mem::zeroed() };
            spec.it_value.tv_sec = value.as_secs() as _;
            spec.it_value.tv_nsec = value.subsec_nanos() as _;
            // SAFETY: the descriptor is open and `spec` outlives the call.
            if unsafe { libc::timerfd_settime(self.0.as_raw_fd(), 0, &spec, std::ptr::null_mut()) } != 0 {
                return std::future::pending().await;
            }
            loop {
                let Ok(mut ready) = self.0.readable().await else {
                    return std::future::pending().await;
                };
                let expired = ready.try_io(|fd| {
                    let mut count = 0u64;
                    // SAFETY: reads at most the eight bytes of `count`.
                    let n = unsafe { libc::read(fd.as_raw_fd(), (&raw mut count).cast(), size_of::<u64>()) };
                    if n < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
                match expired {
                    Ok(Ok(())) => return,
                    Ok(Err(_)) => return std::future::pending().await,
                    // Readiness left over from an abandoned wait.
                    Err(_) => {}
                }
            }
        }
    }
}

#[cfg(target_vendor = "apple")]
mod imp {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::ptr;
    use std::time::Duration;

    use tokio::io::unix::AsyncFd;
    use tokio::io::Interest;

    /// A kqueue with one timer. The runtime watches it like any other descriptor.
    pub(crate) struct HighResolutionTimer(AsyncFd<OwnedFd>);

    impl HighResolutionTimer {
        pub(crate) fn new() -> Option<HighResolutionTimer> {
            // SAFETY: no pointers; a non-negative result is a new descriptor that nothing else owns.
            let fd = unsafe {
                let fd = libc::kqueue();
                if fd < 0 {
                    return None;
                }
                OwnedFd::from_raw_fd(fd)
            };
            // SAFETY: the AsyncFd owns the open descriptor, which is never replaced or closed before it.
            unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }.ok().map(HighResolutionTimer)
        }

        /// Replaces the deadline of an earlier, abandoned wait.
        pub(crate) async fn sleep(&self, delay: Duration) {
            let timer = libc::kevent {
                ident: 1,
                filter: libc::EVFILT_TIMER,
                flags: libc::EV_ADD | libc::EV_ONESHOT,
                fflags: libc::NOTE_NSECONDS,
                data: delay.as_nanos() as isize,
                udata: ptr::null_mut(),
            };
            // SAFETY: the descriptor is open, one change is passed and no event is asked for.
            if unsafe { libc::kevent(self.0.as_raw_fd(), &timer, 1, ptr::null_mut(), 0, ptr::null()) } != 0 {
                return std::future::pending().await;
            }
            loop {
                let Ok(mut ready) = self.0.readable().await else {
                    return std::future::pending().await;
                };
                let expired = ready.try_io(|fd| {
                    let mut event = timer;
                    let now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
                    // SAFETY: there is room for the one event that is asked for.
                    match unsafe { libc::kevent(fd.as_raw_fd(), ptr::null(), 0, &mut event, 1, &now) } {
                        0 => Err(io::ErrorKind::WouldBlock.into()),
                        n if n < 0 => Err(io::Error::last_os_error()),
                        _ => Ok(()),
                    }
                });
                match expired {
                    Ok(Ok(())) => return,
                    Ok(Err(_)) => return std::future::pending().await,
                    // Readiness left over from an abandoned wait.
                    Err(_) => {}
                }
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::Notify;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Threading::{
        CreateWaitableTimerExW, RegisterWaitForSingleObject, SetWaitableTimer, UnregisterWaitEx,
        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, INFINITE, TIMER_ALL_ACCESS, WT_EXECUTEINWAITTHREAD,
    };

    /// An auto-reset waitable timer. A thread of the system's pool waits for it and wakes the sequence.
    pub(crate) struct HighResolutionTimer {
        timer: HANDLE,
        wait: HANDLE,
        fired: Arc<Notify>,
    }

    unsafe extern "system" fn on_fired(fired: *mut c_void, _: bool) {
        // SAFETY: `drop` keeps the Notify alive until no callback runs any more.
        unsafe { &*fired.cast::<Notify>() }.notify_one();
    }

    impl HighResolutionTimer {
        /// None before Windows 10 1803, which has no such timers.
        pub(crate) fn new() -> Option<HighResolutionTimer> {
            let fired = Arc::new(Notify::new());
            // SAFETY: the name and the attributes are optional. The handles are closed once, here or in `drop`,
            // and the context points into `fired`, which outlives the registration.
            unsafe {
                let timer = CreateWaitableTimerExW(
                    ptr::null(),
                    ptr::null(),
                    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                    TIMER_ALL_ACCESS,
                );
                if timer.is_null() {
                    return None;
                }
                let mut wait = ptr::null_mut();
                let context = Arc::as_ptr(&fired).cast();
                let flags = WT_EXECUTEINWAITTHREAD;
                if RegisterWaitForSingleObject(&mut wait, timer, Some(on_fired), context, INFINITE, flags) == 0 {
                    CloseHandle(timer);
                    return None;
                }
                Some(HighResolutionTimer { timer, wait, fired })
            }
        }

        /// Replaces the deadline of an earlier, abandoned wait. That one may still end this wait early.
        pub(crate) async fn sleep(&self, delay: Duration) {
            // Negative: relative, in units of 100 ns. Zero would be an absolute time.
            let due = -((delay.as_nanos() / 100).max(1) as i64);
            // SAFETY: the handle is open and `due` outlives the call.
            if unsafe { SetWaitableTimer(self.timer, &due, 0, None, ptr::null(), 0) } == 0 {
                return std::future::pending().await;
            }
            self.fired.notified().await;
        }
    }

    impl Drop for HighResolutionTimer {
        fn drop(&mut self) {
            // SAFETY: both handles are open. INVALID_HANDLE_VALUE waits for a running callback.
            unsafe {
                UnregisterWaitEx(self.wait, INVALID_HANDLE_VALUE);
                CloseHandle(self.timer);
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple", windows)))]
mod imp {
    use std::time::Duration;

    pub(crate) enum HighResolutionTimer {}

    impl HighResolutionTimer {
        pub(crate) fn new() -> Option<HighResolutionTimer> {
            None
        }

        pub(crate) async fn sleep(&self, _: Duration) {
            match *self {}
        }
    }
}

pub(super) use imp::HighResolutionTimer;
