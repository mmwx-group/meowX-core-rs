//! Authenticate records in place and send available plaintext before waiting for
//! more ciphertext. Bounded socket reads keep the node and app moving together.
use crate::{config::invalid, record::Cipher, record_reader::write_batch};
use futures_util::FutureExt;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const TAG: usize = 16;
const HEADER: usize = 2 + TAG;
const MAX_RECORDS: usize = 8;

struct Decoder {
    cipher: Cipher,
    limit: usize,
    pending_len: Option<usize>,
}

impl Decoder {
    /// None means this record needs more bytes. Its authenticated length must
    /// survive fragmentation because decoding it advances the nonce.
    fn record(&mut self, input: &mut [u8]) -> io::Result<Option<usize>> {
        if input.len() < HEADER {
            return Ok(None);
        }
        let len = match self.pending_len {
            Some(len) => len,
            None => {
                let header = self.cipher.open(&mut input[..HEADER])?;
                let len = usize::from(u16::from_be_bytes([header[0], header[1]]));
                if len > self.limit {
                    return Err(invalid("oversized Shadowsocks record"));
                }
                self.pending_len = Some(len);
                len
            }
        };
        let end = HEADER + len + TAG;
        if input.len() < end {
            return Ok(None);
        }
        self.cipher.open(&mut input[HEADER..end])?;
        self.pending_len = None;
        Ok(Some(len))
    }
}

pub(super) async fn download(
    mut wire: impl AsyncRead + Unpin,
    mut app: impl AsyncWrite + Unpin,
    cipher: Cipher,
    limit: usize,
    classic_aes128: bool,
) -> io::Result<()> {
    // Read ahead while the app has nothing to consume. Once plaintext is ready,
    // keep speculative reads small and flush immediately when the socket stalls.
    let (first_read, ready_read, write_target) = if classic_aes128 {
        (24 * 1024, 4 * 1024, 64 * 1024)
    } else {
        (10 * 1024, 10 * 1024, 48 * 1024)
    };
    let mut decoder = Decoder {
        cipher,
        limit,
        pending_len: None,
    };
    let mut buffer = vec![0; limit + HEADER + TAG + write_target + first_read];
    let (mut start, mut end) = (0, 0);
    loop {
        if start == end {
            start = 0;
            end = 0;
        } else if buffer.len() - end < first_read {
            buffer.copy_within(start..end, 0);
            end -= start;
            start = 0;
        }
        let mut ranges = [(0, 0); MAX_RECORDS];
        let (mut count, mut bytes) = (0, 0);
        let terminal = loop {
            match decoder.record(&mut buffer[start..end]) {
                Ok(Some(len)) => {
                    let body = start + HEADER;
                    start = body + len + TAG;
                    if len > 0 {
                        ranges[count] = (body, body + len);
                        count += 1;
                        bytes += len;
                        if count == MAX_RECORDS || bytes >= write_target {
                            break None;
                        }
                    }
                }
                Err(err) => break Some(Err(err)),
                Ok(None) => {
                    if end == buffer.len() {
                        break None;
                    }
                    let step = if count == 0 { first_read } else { ready_read };
                    let stop = buffer.len().min(end + step);
                    let read = wire.read(&mut buffer[end..stop]);
                    let result = if count == 0 {
                        Some(read.await)
                    } else {
                        read.now_or_never()
                    };
                    match result {
                        None => break None,
                        Some(Ok(0)) if start == end => break Some(Ok(())),
                        Some(Ok(0)) => break Some(Err(io::ErrorKind::UnexpectedEof.into())),
                        Some(Ok(n)) => end += n,
                        Some(Err(err)) => break Some(Err(err)),
                    }
                }
            }
        };
        write_batch(&mut app, &mut buffer, &ranges, count).await?;
        if let Some(result) = terminal {
            result?;
            return app.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::aead;
    use tokio::io::{self as aio, AsyncReadExt, AsyncWriteExt};
    use tokio::time::{timeout, Duration};

    fn key() -> Cipher {
        Cipher::stream(&aead::AES_128_GCM, &[42; 16]).unwrap()
    }

    #[tokio::test]
    async fn partial_next_record_does_not_delay_authenticated_data() {
        let (mut peer, reader) = aio::duplex(256);
        let (writer, mut app) = aio::duplex(2);
        let run = tokio::spawn(download(reader, writer, key(), 16_383, true));
        let mut tx = key();
        let mut wire = Vec::new();
        tx.record(b"hello", &mut wire).unwrap();
        let first = wire.len();
        tx.record(b"world", &mut wire).unwrap();
        peer.write_all(&wire[..first + 5]).await.unwrap();
        let mut hello = [0; 5];
        timeout(Duration::from_secs(2), app.read_exact(&mut hello))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&hello, b"hello");
        peer.write_all(&wire[first + 5..]).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut rest = Vec::new();
        app.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"world");
        run.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn maximum_records_empty_frames_and_failed_authentication() {
        for limit in [16_383, 65_535] {
            let mut tx = key();
            let mut wire = Vec::new();
            let payload: Vec<u8> = (0..limit).map(|n| (n % 251) as u8).collect();
            for _ in 0..9 {
                tx.record(b"", &mut wire).unwrap();
                tx.record(&payload, &mut wire).unwrap();
            }
            let good = wire.len();
            tx.record(b"corrupt", &mut wire).unwrap();
            let last = wire.len() - 1;
            wire[last] ^= 1;
            for (end, error) in [
                (good, None),
                (good + 1, Some(io::ErrorKind::UnexpectedEof)),
                (last, Some(io::ErrorKind::UnexpectedEof)),
                (wire.len(), Some(io::ErrorKind::InvalidData)),
            ] {
                let mut app = Vec::new();
                let result = download(&wire[..end], &mut app, key(), limit, limit == 16_383).await;
                assert_eq!(result.err().map(|e| e.kind()), error);
                assert_eq!(app, payload.repeat(9));
            }
        }
        let mut oversized = Vec::new();
        key().record(&vec![9; 16_384], &mut oversized).unwrap();
        let mut sink = Vec::new();
        assert_eq!(
            download(oversized.as_slice(), &mut sink, key(), 16_383, true)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(sink.is_empty());
    }
}
