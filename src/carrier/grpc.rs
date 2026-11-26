use super::{h2_connect, invalid, BoxStream};
use bytes::{Bytes, BytesMut};
use futures_util::{stream, TryStreamExt};
use http::{Request, Uri, Version};
use prost::Message;
use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncReadExt, AsyncWrite, SimplexStream, WriteHalf};
use tokio::task::JoinHandle;
use tokio_util::io::StreamReader;

#[derive(Message)]
struct Hunk {
    #[prost(bytes = "bytes", tag = "1")]
    data: Bytes,
}

fn message_size(header: &[u8]) -> io::Result<usize> {
    let n = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
    if header[0] != 0 || n > 4 << 20 {
        return Err(invalid("invalid gRPC message"));
    }
    Ok(5 + n)
}

// Keep complete protobuf messages in their HTTP/2 Bytes allocation. Copy only a
// message that crosses DATA frames, preserving subsequent messages in the frame.
fn next_hunk(partial: &mut BytesMut, data: &mut Bytes) -> io::Result<Option<Bytes>> {
    let message = if partial.is_empty() && data.len() >= 5 && data.len() >= message_size(data)? {
        let size = message_size(data)?;
        data.split_to(size)
    } else {
        if partial.len() < 5 {
            let n = data.len().min(5 - partial.len());
            partial.extend_from_slice(&data.split_to(n));
            if partial.len() < 5 {
                return Ok(None);
            }
        }
        let size = message_size(partial)?;
        let n = data.len().min(size - partial.len());
        partial.extend_from_slice(&data.split_to(n));
        if partial.len() < size {
            return Ok(None);
        }
        partial.split().freeze()
    };
    Hunk::decode(message.slice(5..))
        .map(|hunk| Some(hunk.data))
        .map_err(io::Error::other)
}

// The uplink must keep consuming application writes while h2 grants credit.
// Coalesce small protocol records in this bounded, one-way buffer.
struct Writer {
    socket: WriteHalf<SimplexStream>,
    worker: JoinHandle<io::Result<()>>,
    ended: bool,
}

impl Writer {
    fn new(mut tx: h2::SendStream<Bytes>) -> Self {
        // The pipe allocates as data arrives. Grow the message only on sustained
        // writes, so a new or interactive RPC starts with a small allocation.
        const MAX_HUNK: usize = 128 * 1024;
        let (mut reader, socket) = tokio::io::simplex(2 * MAX_HUNK);
        let worker = tokio::spawn(async move {
            const HEADER: usize = 9;
            let mut capacity = 4096;
            loop {
                let mut frame = BytesMut::with_capacity(HEADER + capacity);
                frame.resize(HEADER, 0);
                let n = reader.read_buf(&mut frame).await?;
                if n == 0 {
                    break;
                }
                if n >= capacity {
                    capacity = (capacity * 2).min(MAX_HUNK);
                } else if n < capacity / 4 {
                    capacity = (n * 2).max(4096);
                }
                let varint = prost::encoding::encoded_len_varint(n as u64);
                let start = HEADER - (6 + varint);
                let body = n + 1 + varint;
                frame[start + 1..start + 5].copy_from_slice(&(body as u32).to_be_bytes());
                frame[start + 5] = 0x0a;
                prost::encoding::encode_varint(n as u64, &mut &mut frame[start + 6..HEADER]);
                super::send_h2(&mut tx, frame.freeze().slice(start..)).await?;
            }
            tx.send_data(Bytes::new(), true).map_err(io::Error::other)
        });
        Self {
            socket,
            worker,
            ended: false,
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.worker.abort();
    }
}
impl AsyncWrite for Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        ready!(Pin::new(&mut self.socket).poll_shutdown(cx))?;
        let result = ready!(std::future::Future::poll(Pin::new(&mut self.worker), cx));
        self.ended = true;
        Poll::Ready(result.map_err(io::Error::other)?)
    }
}
pub(super) async fn connect(wire: BoxStream, uri: &Uri) -> io::Result<BoxStream> {
    let mut client = h2_connect(wire)
        .await?
        .ready()
        .await
        .map_err(io::Error::other)?;
    let req = Request::post(uri)
        .version(Version::HTTP_2)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(io::Error::other)?;
    let (response, tx) = client.send_request(req, false).map_err(io::Error::other)?;
    let stream = stream::once(async move {
        let response = response.await.map_err(io::Error::other)?;
        if response.status() != 200
            || response
                .headers()
                .get("grpc-status")
                .is_some_and(|s| s != "0")
        {
            return Err(invalid("gRPC request refused"));
        }
        let state = (response.into_body(), BytesMut::new(), Bytes::new());
        Ok(stream::try_unfold(
            state,
            |(mut rx, mut partial, mut data)| async move {
                loop {
                    if let Some(hunk) = next_hunk(&mut partial, &mut data)? {
                        if !hunk.is_empty() {
                            return Ok(Some((hunk, (rx, partial, data))));
                        }
                        continue;
                    }
                    match rx.data().await {
                        Some(chunk) => {
                            data = chunk.map_err(io::Error::other)?;
                            rx.flow_control()
                                .release_capacity(data.len())
                                .map_err(io::Error::other)?;
                        }
                        None => {
                            if !partial.is_empty()
                                || rx
                                    .trailers()
                                    .await
                                    .map_err(io::Error::other)?
                                    .as_ref()
                                    .and_then(|t| t.get("grpc-status"))
                                    .is_some_and(|s| s != "0")
                            {
                                return Err(invalid("incomplete or unsuccessful gRPC stream"));
                            }
                            return Ok(None);
                        }
                    }
                }
            },
        ))
    })
    .try_flatten();
    Ok(Box::new(tokio::io::join(
        StreamReader::new(Box::pin(stream)),
        Writer::new(tx),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn handles_fragmented_and_coalesced_messages() {
        let frame = [0, 0, 0, 0, 4, 0x0a, 2, 10, 20];
        let twice = frame.repeat(2);
        for split in 0..=twice.len() {
            let mut partial = BytesMut::new();
            let mut out = Vec::new();
            for part in [&twice[..split], &twice[split..]] {
                let mut bytes = Bytes::copy_from_slice(part);
                while let Some(hunk) = next_hunk(&mut partial, &mut bytes).unwrap() {
                    out.push(hunk);
                }
                assert!(bytes.is_empty());
            }
            assert!(partial.is_empty());
            assert_eq!(out, vec![Bytes::from_static(&[10, 20]); 2]);
        }
        for invalid in [[1, 0, 0, 0, 0], [0, 0, 0x40, 0, 1]] {
            assert!(
                next_hunk(&mut BytesMut::new(), &mut Bytes::copy_from_slice(&invalid)).is_err()
            );
        }
    }

    #[tokio::test]
    async fn tiny_h2_window_allows_half_close_and_reports_failed_trailers() {
        let (a, b) = tokio::io::duplex(256);
        let peer = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .initial_window_size(7)
                .handshake::<_, Bytes>(b)
                .await
                .unwrap();
            let (req, mut response) = conn.accept().await.unwrap().unwrap();
            let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut rx = req.into_body();
            let mut partial = BytesMut::new();
            let mut plain = Vec::new();
            while let Some(data) = rx.data().await {
                let mut data = data.unwrap();
                rx.flow_control().release_capacity(data.len()).unwrap();
                while let Some(hunk) = next_hunk(&mut partial, &mut data).unwrap() {
                    plain.extend_from_slice(&hunk);
                }
            }
            assert!(partial.is_empty());
            assert_eq!(plain, [17; 128]);
            let mut tx = response
                .send_response(http::Response::new(()), false)
                .unwrap();
            tx.send_data(Bytes::from_static(&[0, 0, 0, 0, 3, 10, 1, 42]), false)
                .unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", "7".parse().unwrap());
            tx.send_trailers(trailers).unwrap();
            driver.await.unwrap();
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async move {
            let mut stream = connect(Box::new(a), &"http://local/service/Tun".parse().unwrap())
                .await
                .unwrap();
            stream.write_all(&[17; 128]).await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), 42);
            assert!(stream
                .read_u8()
                .await
                .unwrap_err()
                .to_string()
                .contains("gRPC"));
            drop(stream);
            peer.await.unwrap();
        })
        .await
        .unwrap();
    }
}
