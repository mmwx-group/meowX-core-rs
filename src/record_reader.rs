//! Deliver authenticated records that arrived together in one socket write. A partial
//! following record must never hold up an interactive request or response.
use std::io::{self, IoSlice};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) trait Decode {
    const HEADER: usize;
    const READ_SIZE: usize = 64 * 1024;
    const MAX_BATCH: usize = 16;
    const EMPTY_IS_FIN: bool;
    fn body_len(&mut self, header: &mut [u8]) -> io::Result<usize>;
    /// Return the authenticated plaintext length at the beginning of the body.
    fn open(&mut self, sealed: &mut [u8]) -> io::Result<usize>;
}

/// Write authenticated ranges in wire order. Short vectored writes can end in
/// the middle of any range. Writers without scatter/gather get one compact batch.
pub(crate) async fn write_batch<const SLOTS: usize>(
    writer: &mut (impl AsyncWrite + Unpin),
    buffer: &mut [u8],
    ranges: &[(usize, usize); SLOTS],
    count: usize,
) -> io::Result<()> {
    if count == 1 {
        let (a, b) = ranges[0];
        writer.write_all(&buffer[a..b]).await?;
    } else if count > 1 && !writer.is_write_vectored() {
        let (first, mut end) = ranges[0];
        for &(start, stop) in &ranges[1..count] {
            buffer.copy_within(start..stop, end);
            end += stop - start;
        }
        writer.write_all(&buffer[first..end]).await?;
    } else if count > 1 {
        let mut slices = [IoSlice::new(&[]); SLOTS];
        for (slice, &(a, b)) in slices.iter_mut().zip(&ranges[..count]) {
            *slice = IoSlice::new(&buffer[a..b]);
        }
        let mut rest = &mut slices[..count];
        while !rest.is_empty() {
            let n = writer.write_vectored(rest).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            IoSlice::advance_slices(&mut rest, n);
        }
    }
    Ok(())
}

pub(crate) async fn download<D: Decode>(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    mut decoder: D,
    length_prefix: bool,
) -> io::Result<()> {
    const SLOTS: usize = 16;
    const {
        assert!(D::MAX_BATCH > 0 && D::MAX_BATCH <= SLOTS);
    }
    let mut buffer = vec![0; D::READ_SIZE];
    let mut used = 0;
    let mut offset = 0;
    let mut pending_len = None;
    loop {
        let mut ranges = [(0, 0); SLOTS];
        let mut count = 0;
        let mut terminal = None;
        while count < D::MAX_BATCH && used - offset >= D::HEADER {
            let body = offset + D::HEADER;
            let len = match pending_len {
                Some(len) => len,
                None => match decoder.body_len(&mut buffer[offset..body]) {
                    Ok(len) => len,
                    Err(err) => {
                        terminal = Some(Err(err));
                        break;
                    }
                },
            };
            if used - body < len {
                pending_len = Some(len);
                break;
            }
            let plain = match decoder.open(&mut buffer[body..body + len]) {
                Ok(n) => n,
                Err(err) => {
                    terminal = Some(Err(err));
                    break;
                }
            };
            offset = body + len;
            pending_len = None;
            if plain == 0 && D::EMPTY_IS_FIN {
                terminal = Some(Ok(()));
                break;
            }
            if plain > 0 {
                let start = if length_prefix {
                    buffer[body - 2..body].copy_from_slice(&(plain as u16).to_be_bytes());
                    body - 2
                } else {
                    body
                };
                ranges[count] = (start, body + plain);
                count += 1;
            }
        }
        write_batch(&mut writer, &mut buffer, &ranges, count).await?;
        if let Some(result) = terminal {
            result?;
            break;
        }
        if count == D::MAX_BATCH {
            continue;
        }
        // Preserve the decoded length across an incomplete encrypted body: decoding
        // the same Shadowsocks length twice would consume a second nonce.
        buffer.copy_within(offset..used, 0);
        used -= offset;
        offset = 0;
        if let Some(n) = pending_len {
            if D::HEADER + n > buffer.len() {
                buffer.resize(D::HEADER + n, 0);
            }
        }
        let n = reader.read(&mut buffer[used..]).await?;
        if n == 0 {
            if used != 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            break;
        }
        used += n;
    }
    writer.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn vectored_short_writes_preserve_record_order() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };
        #[derive(Default)]
        struct PartialWriter(Vec<u8>);
        impl AsyncWrite for PartialWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                panic!("expected a vectored write")
            }
            fn is_write_vectored(&self) -> bool {
                true
            }
            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                chunks: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let mut written = 0;
                for chunk in chunks {
                    let n = chunk.len().min(3 - written);
                    self.0.extend_from_slice(&chunk[..n]);
                    written += n;
                    if written == 3 {
                        break;
                    }
                }
                Poll::Ready(Ok(written))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let mut writer = PartialWriter::default();
        let mut buf = *b"XabXcdefXghi";
        write_batch(&mut writer, &mut buf, &[(1, 3), (4, 8), (9, 12)], 3)
            .await
            .unwrap();
        assert_eq!(writer.0, b"abcdefghi");
    }

    struct Checked;
    impl Decode for Checked {
        const HEADER: usize = 2;
        const EMPTY_IS_FIN: bool = true;
        fn body_len(&mut self, head: &mut [u8]) -> io::Result<usize> {
            let n = u16::from_be_bytes(head.try_into().unwrap());
            head.fill(0); // Re-decoding a partial body would corrupt its length.
            Ok(usize::from(n))
        }
        fn open(&mut self, body: &mut [u8]) -> io::Result<usize> {
            if body.last() != Some(&0xaa) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(body.len() - 1)
        }
    }
    #[tokio::test]
    async fn partial_next_record_never_holds_up_a_reply() {
        let (mut peer, rx) = tokio::io::duplex(32);
        let (tx, mut app) = tokio::io::duplex(1);
        let task = tokio::spawn(download(rx, tx, Checked, true));
        peer.write_all(&[0, 2, 1, 0xaa, 0, 3, 2]).await.unwrap();
        let mut first = [0; 3];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            app.read_exact(&mut first),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(first, [0, 1, 1]);
        peer.write_all(&[3, 0xaa, 0, 1, 0xaa]).await.unwrap();
        let mut rest = Vec::new();
        app.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, [0, 2, 2, 3]);
        task.await.unwrap().unwrap();
    }
    #[tokio::test]
    async fn backpressure_maximum_frame_and_truncation() {
        let mut input = [0, 2, 42, 0xaa].repeat(35);
        input.extend([0xff, 0xff]);
        input.extend(vec![7; 65534]);
        input.push(0xaa);
        let (tx, mut rx) = tokio::io::duplex(127);
        let mut out = Vec::new();
        let (a, b) = tokio::join!(
            download(input.as_slice(), tx, Checked, false),
            rx.read_to_end(&mut out)
        );
        a.unwrap();
        b.unwrap();
        assert_eq!(out.len(), 35 + 65534);
        assert!(out[..35].iter().all(|&x| x == 42));
        assert!(out[35..].iter().all(|&x| x == 7));
        for bytes in [&[0][..], &[0, 2, 7][..], &[0, 2, 7, 0][..]] {
            assert!(download(bytes, tokio::io::sink(), Checked, false)
                .await
                .is_err());
        }
    }
}
