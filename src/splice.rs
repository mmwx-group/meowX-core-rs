use crate::{
    observe::{Metered, Traffic},
    transport::BoxStream,
};
use std::{
    cell::Cell,
    fs::File,
    io::{self, Read},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};
use tokio::{
    io::{BufReader, Interest},
    net::TcpStream,
};

thread_local! {
    static SIGPIPE_BLOCKED: Cell<bool> = const { Cell::new(false) };
}

// splice(2) has no MSG_NOSIGNAL. Block SIGPIPE on the core's own worker threads
// so an EPIPE cannot terminate the app that loaded the library.
pub(crate) fn prepare_thread() {
    let blocked = unsafe {
        let mut mask = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGPIPE);
        libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) == 0
    };
    SIGPIPE_BLOCKED.set(blocked);
}

const BULK_PIPE: usize = 1024 * 1024;

struct Pipe {
    input: File,
    output: OwnedFd,
    capacity: usize,
}

impl Pipe {
    fn new() -> io::Result<Self> {
        let mut fds = [-1; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
        let input = unsafe { File::from_raw_fd(fds[0]) };
        let output = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let capacity = unsafe { libc::fcntl(output.as_raw_fd(), libc::F_GETPIPE_SZ) };
        if capacity <= 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            input,
            output,
            capacity: capacity as usize,
        })
    }

    fn grow(&mut self) {
        let size = unsafe {
            libc::fcntl(
                self.output.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                if crate::runtime::low_memory() { BULK_PIPE / 4 } else { BULK_PIPE } as libc::c_int,
            )
        };
        if size > 0 {
            self.capacity = size as usize;
        }
    }
}

fn splice(from: RawFd, to: RawFd, bytes: usize) -> io::Result<usize> {
    // A caller may drive the runtime from its own thread. Never issue the
    // syscall on a thread whose signal mask the core does not own.
    if !SIGPIPE_BLOCKED.get() {
        return Err(io::Error::from_raw_os_error(libc::ENOSYS));
    }
    loop {
        let result = unsafe {
            libc::splice(
                from,
                std::ptr::null_mut(),
                to,
                std::ptr::null_mut(),
                bytes,
                libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE,
            )
        };
        if result >= 0 {
            return Ok(result as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn unavailable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | libc::EPERM | libc::EACCES)
    )
}

struct Direction<'a> {
    from: &'a TcpStream,
    to: &'a TcpStream,
    traffic: Option<&'a Traffic>,
    up: bool,
}

impl Direction<'_> {
    fn failed(&self, reading: bool) {
        if self.up == reading {
            if let Some(traffic) = self.traffic {
                traffic.mark_app_error();
            }
        }
    }

    fn count(&self, n: usize, reading: bool) {
        if self.up == reading && n != 0 {
            if let Some(traffic) = self.traffic {
                traffic.count(n, self.up);
            }
        }
    }

    async fn write_all(&self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            self.to
                .writable()
                .await
                .inspect_err(|_| self.failed(false))?;
            let n = match self.to.try_write(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => result.inspect_err(|_| self.failed(false))?,
            };
            if n == 0 {
                self.failed(false);
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.count(n, false);
            bytes = &bytes[n..];
        }
        Ok(())
    }

    async fn buffered(&self, mut pipe: Pipe, mut remaining: usize) -> io::Result<()> {
        let mut buffer = vec![0; 32 * 1024];
        // If only socket output rejected splice, deliver the bytes already in
        // the pipe before reading any more from the source.
        while remaining > 0 {
            let n = buffer.len().min(remaining);
            pipe.input.read_exact(&mut buffer[..n])?;
            self.write_all(&buffer[..n]).await?;
            remaining -= n;
        }
        drop(pipe);
        loop {
            self.from
                .readable()
                .await
                .inspect_err(|_| self.failed(true))?;
            let n = match self.from.try_read(&mut buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => result.inspect_err(|_| self.failed(true))?,
            };
            if n == 0 {
                return self.shutdown();
            }
            self.count(n, true);
            self.write_all(&buffer[..n]).await?;
        }
    }

    fn shutdown(&self) -> io::Result<()> {
        if unsafe { libc::shutdown(self.to.as_raw_fd(), libc::SHUT_WR) } == -1 {
            self.failed(false);
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    async fn run(self, mut pipe: Pipe, prefix: &[u8]) -> io::Result<()> {
        self.count(prefix.len(), true);
        self.write_all(prefix).await?;
        let mut before_growth = 256 * 1024_usize;
        loop {
            tokio::task::consume_budget().await;
            let pulled = self
                .from
                .async_io(Interest::READABLE, || {
                    splice(
                        self.from.as_raw_fd(),
                        pipe.output.as_raw_fd(),
                        pipe.capacity,
                    )
                })
                .await;
            let mut remaining = match pulled {
                Err(e) if unavailable(&e) => return self.buffered(pipe, 0).await,
                result => result.inspect_err(|_| self.failed(true))?,
            };
            if remaining == 0 {
                return self.shutdown();
            }
            self.count(remaining, true);
            if before_growth > 0 {
                before_growth = before_growth.saturating_sub(remaining);
                if before_growth == 0 && pipe.capacity < BULK_PIPE {
                    pipe.grow();
                }
            }
            while remaining > 0 {
                let pushed = self
                    .to
                    .async_io(Interest::WRITABLE, || {
                        splice(pipe.input.as_raw_fd(), self.to.as_raw_fd(), remaining)
                    })
                    .await;
                let n = match pushed {
                    Err(e) if unavailable(&e) => return self.buffered(pipe, remaining).await,
                    result => result.inspect_err(|_| self.failed(false))?,
                };
                if n == 0 {
                    self.failed(false);
                    return Err(io::ErrorKind::WriteZero.into());
                }
                self.count(n, false);
                remaining -= n;
            }
        }
    }
}

pub(crate) async fn relay(
    client: &mut Metered,
    peer: &mut BufReader<BoxStream>,
) -> Option<io::Result<()>> {
    if !SIGPIPE_BLOCKED.get() {
        return None;
    }
    let (app, prefix) = client.plain_tcp()?;
    let remote = crate::transport::plain_tcp(peer.get_ref().as_ref())?;
    let up = Pipe::new().ok()?;
    let down = Pipe::new().ok()?;
    let session = client.session();
    let traffic = session.as_deref();
    Some(
        crate::relay::join_half_closed(
            session.clone(),
            Direction {
                from: app,
                to: remote,
                traffic,
                up: true,
            }
            .run(up, prefix),
            Direction {
                from: remote,
                to: app,
                traffic,
                up: false,
            }
            .run(down, peer.buffer()),
        )
        .await,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, peer) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (client.unwrap(), peer.unwrap().0)
    }

    #[tokio::test]
    async fn splices_both_directions_with_handshake_prefixes_and_exact_traffic_counts() {
        crate::control::RT
            .spawn(timeout(Duration::from_secs(3), async {
                let (mut app, inbound) = pair().await;
                let (outbound, mut server) = pair().await;
                let cfg = crate::config::Config::parse(b"rules: ['MATCH,DIRECT']").unwrap();
                let flow = crate::nat::Flow {
                    src: app.local_addr().unwrap().to_string().parse().unwrap(),
                    dst: server.local_addr().unwrap().to_string().parse().unwrap(),
                };
                let (mut meter, _stop) = Metered::new(
                    inbound,
                    flow,
                    &cfg,
                    crate::config::Target::Direct,
                    "Mixed",
                    "",
                    b"request-prefix".to_vec(),
                );
                let traffic = meter.session().unwrap();
                let mut remote = BufReader::new(Box::new(outbound) as BoxStream);
                server.write_all(b"OKreply-prefix").await.unwrap();
                assert_eq!(remote.read_u16().await.unwrap(), u16::from_be_bytes(*b"OK"));
                assert_eq!(remote.buffer(), b"reply-prefix");
                let application = async {
                    app.write_all(&vec![42; 600_000]).await.unwrap();
                    app.shutdown().await.unwrap();
                    let mut download = Vec::new();
                    app.read_to_end(&mut download).await.unwrap();
                    assert_eq!(&download[..12], b"reply-prefix");
                    assert_eq!(download.len(), 600_012);
                    assert!(download[12..].iter().all(|b| *b == 7));
                };
                let upstream = async {
                    let mut upload = Vec::new();
                    server.read_to_end(&mut upload).await.unwrap();
                    assert_eq!(&upload[..14], b"request-prefix");
                    assert_eq!(upload.len(), 600_014);
                    assert!(upload[14..].iter().all(|b| *b == 42));
                    server.write_all(&vec![7; 600_000]).await.unwrap();
                    server.shutdown().await.unwrap();
                };
                let (copied, _, _) =
                    tokio::join!(relay(&mut meter, &mut remote), application, upstream);
                copied.expect("splice unavailable").unwrap();
                assert_eq!(traffic.bytes(), (600_014, 600_012));
            }))
            .await
            .unwrap()
            .unwrap();
    }
}
