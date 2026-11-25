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
