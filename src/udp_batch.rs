//! Bounded batches for connected UDP sockets. Wait for the first packet only.
use std::{io, ops::Range};
use tokio::net::UdpSocket;

const BATCH: usize = 32;
const DATAGRAM_SIZE: usize = 65_536;

pub(crate) const RECEIVE_BUFFER: usize = 2 * 1024 * 1024;

pub(crate) struct Batch {
    bytes: Box<[u8]>,
    lengths: [usize; BATCH],
    pending: Range<usize>,
}

impl Batch {
    pub(crate) fn new() -> Self {
        Self {
            bytes: vec![0; BATCH * DATAGRAM_SIZE].into_boxed_slice(),
            lengths: [0; BATCH],
            pending: 0..0,
        }
    }

    pub(crate) async fn recv(&mut self, socket: &UdpSocket) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        let count = socket
            .async_io(tokio::io::Interest::READABLE, || self.recv_many(socket))
            .await?;
        #[cfg(not(target_os = "linux"))]
        let count = {
            let mut slots = self.bytes.chunks_exact_mut(DATAGRAM_SIZE);
            self.lengths[0] = socket.recv(slots.next().unwrap()).await?;
            let mut count = 1;
            for slot in slots {
                match socket.try_recv(slot) {
                    Ok(len) => self.lengths[count] = len,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
                count += 1;
            }
            count
        };
        self.pending = 0..count;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn recv_many(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        use std::os::fd::AsRawFd;

        let mut slots = self.bytes.chunks_exact_mut(DATAGRAM_SIZE);
        let mut iov: [_; BATCH] = std::array::from_fn(|_| {
            let slot = slots.next().unwrap();
            libc::iovec {
                iov_base: slot.as_mut_ptr().cast(),
                iov_len: slot.len(),
            }
        });
        let mut msgs: [_; BATCH] = std::array::from_fn(|i| {
            // SAFETY: These C fields are integers and nullable raw pointers.
            let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
            header.msg_iov = &mut iov[i];
            header.msg_iovlen = 1;
            libc::mmsghdr {
                msg_hdr: header,
                msg_len: 0,
            }
        });
        let count = loop {
            // SAFETY: Each header points to a separate live iovec and writable
            // slot. The call is nonblocking and retains none of these pointers.
            let count = unsafe {
                libc::recvmmsg(
                    socket.as_raw_fd(),
                    msgs.as_mut_ptr(),
                    BATCH as libc::c_uint,
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if count >= 0 {
                break count as usize;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        };
        for (len, msg) in self.lengths.iter_mut().zip(&msgs[..count]) {
            *len = msg.msg_len as usize;
        }
        Ok(count)
    }

    pub(crate) async fn recv_queued(
        &mut self,
        incoming: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<()> {
        let mut count = 0;
        let first = incoming.recv().await.ok_or(io::ErrorKind::UnexpectedEof)?;
        let queued = std::iter::once(first).chain(std::iter::from_fn(|| incoming.try_recv().ok()));
        for (slot, data) in self.bytes.chunks_exact_mut(DATAGRAM_SIZE).zip(queued) {
            let dst = slot
                .get_mut(..data.len())
                .ok_or_else(|| crate::config::invalid("oversized datagram from dialer"))?;
            dst.copy_from_slice(&data);
            self.lengths[count] = dst.len();
            count += 1;
        }
        self.pending = 0..count;
        Ok(())
    }

    pub(crate) fn pop(&mut self) -> Option<&mut [u8]> {
        let index = self.pending.next()?;
        let start = index * DATAGRAM_SIZE;
        Some(&mut self.bytes[start..start + self.lengths[index]])
    }

    pub(crate) async fn next(&mut self, socket: &UdpSocket) -> io::Result<&mut [u8]> {
        if self.pending.is_empty() {
            self.recv(socket).await?;
        }
        self.pop().ok_or(io::ErrorKind::UnexpectedEof.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connected_socket_reads_single_packet_then_bursts_in_order() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tx.connect(rx.local_addr().unwrap()).await.unwrap();
        rx.connect(tx.local_addr().unwrap()).await.unwrap();

        let mut batch = Batch::new();
        tx.send(&[]).await.unwrap();
        assert!(batch.next(&rx).await.unwrap().is_empty());
        let large = vec![
            0x5a;
            if cfg!(target_os = "linux") {
                60_000
            } else {
                8192
            }
        ];
        tx.send(&large).await.unwrap();
        for index in 1..=BATCH {
            tx.send(&[index as u8]).await.unwrap();
        }
        assert_eq!(batch.next(&rx).await.unwrap(), large.as_slice());
        for index in 1..=BATCH {
            assert_eq!(batch.next(&rx).await.unwrap(), [index as u8]);
        }
    }

    #[tokio::test]
    async fn queued_receive_keeps_the_packet_after_a_full_batch() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(BATCH + 1);
        for index in 0..=BATCH {
            tx.send(vec![index as u8]).await.unwrap();
        }
        drop(tx);

        let mut batch = Batch::new();
        batch.recv_queued(&mut rx).await.unwrap();
        for index in 0..BATCH {
            assert_eq!(batch.pop().unwrap(), [index as u8]);
        }
        assert!(batch.pop().is_none());
        batch.recv_queued(&mut rx).await.unwrap();
        assert_eq!(batch.pop().unwrap(), [BATCH as u8]);
        assert_eq!(
            batch.recv_queued(&mut rx).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
