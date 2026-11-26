//! Limit how much one continuously readable node can deliver in one burst.
//! A real socket wait starts a fresh budget. Short exchanges incur no extra wait.
use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, Take};

pub(crate) struct CooperativeRead<S> {
    stream: Take<S>,
    burst: u64,
}

impl<S: AsyncRead> CooperativeRead<S> {
    pub(crate) fn new(stream: S, burst: u64) -> Self {
        debug_assert!(burst > 0);
        Self {
            stream: stream.take(burst),
            burst,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CooperativeRead<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.stream.limit() == 0 {
            // An exhausted burst is a scheduling boundary, never a stream EOF.
            this.stream.set_limit(this.burst);
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let result = Pin::new(&mut this.stream).poll_read(cx, buf);
        if result.is_pending() {
            this.stream.set_limit(this.burst);
        }
        result
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for CooperativeRead<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.stream.get_mut()).poll_write(cx, data)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.stream.get_mut()).poll_write_vectored(cx, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.get_ref().is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{task::noop_waker_ref, FutureExt};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::task::{Wake, Waker};
    use tokio::io::AsyncWriteExt;

    #[derive(Default)]
    struct Wakes(AtomicUsize);
    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn exhausted_burst_wakes_again_and_preserves_duplex_eof() {
        let (node, mut peer) = tokio::io::duplex(32);
        let mut stream = CooperativeRead::new(node, 4);
        peer.write_all(b"abcdefgh").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut data = [0; 16];
        assert_eq!(stream.read(&mut data).await.unwrap(), 4);
        assert_eq!(&data[..4], b"abcd");
        assert_eq!(stream.read(&mut []).now_or_never().unwrap().unwrap(), 0);
        let wakes = Arc::new(Wakes::default());
        let waker: Waker = wakes.clone().into();
        assert!(Pin::new(&mut stream)
            .poll_read(
                &mut Context::from_waker(&waker),
                &mut ReadBuf::new(&mut data)
            )
            .is_pending());
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        let mut remaining = Vec::new();
        stream.read_to_end(&mut remaining).await.unwrap();
        assert_eq!(remaining, b"efgh");
        stream.write_all(b"reply").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
    }

    #[tokio::test]
    async fn waiting_for_node_resets_partly_used_budget() {
        let (node, mut peer) = tokio::io::duplex(32);
        let mut stream = CooperativeRead::new(node, 4);
        peer.write_all(b"ab").await.unwrap();
        let mut data = [0; 8];
        assert_eq!(stream.read(&mut data).await.unwrap(), 2);
        assert!(Pin::new(&mut stream)
            .poll_read(
                &mut Context::from_waker(noop_waker_ref()),
                &mut ReadBuf::new(&mut data)
            )
            .is_pending());
        peer.write_all(b"cdef").await.unwrap();
        assert_eq!(stream.read(&mut data).now_or_never().unwrap().unwrap(), 4);
        assert_eq!(&data[..4], b"cdef");
    }
}
