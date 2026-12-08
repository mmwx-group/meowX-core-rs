use crate::{config::invalid, record_tls::Switch};
use ring::rand::{SecureRandom, SystemRandom};
use std::{io, sync::atomic::Ordering::Relaxed};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};
pub async fn upload<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut app: R,
    mut peer: W,
    uuid: &[u8; 16],
    switch: &Switch,
    allow_direct: bool,
) -> io::Result<()> {
    let mut first = true;
    let mut records = crate::inner_tls::Records::default();
    let mut data = vec![0; 65536];
    let mut block = Vec::with_capacity(8192);
    loop {
        let n = app.read(&mut data).await?;
        if n == 0 {
            break;
        }
        let boundary = allow_direct
            .then(|| records.observe(&data[..n], false, &switch.inner_tls13))
            .flatten();
        let padded = boundary.unwrap_or(n);
        let direct = boundary.is_some();
        // End padding for non-TLS traffic while keeping the outer TLS stream.
        let end_padding = !allow_direct || direct || records.is_non_tls();
        let mut chunks = data[..padded].chunks(8171).peekable();
        while let Some(chunk) = chunks.next() {
            let mut random = [0; 2];
            SystemRandom::new()
                .fill(&mut random)
                .map_err(|_| invalid("random source unavailable"))?;
            let r = u16::from_be_bytes(random) as usize;
            let padding = if chunk.len() < 900 {
                900 - chunk.len() + r % 500
            } else {
                r % 256
            };
            let padding = padding.min(8171 - chunk.len());
            block.clear();
            if first {
                block.extend_from_slice(uuid);
                first = false;
            }
            let command = match (end_padding && chunks.peek().is_none(), direct) {
                (true, true) => 2,
                (true, false) => 1,
                _ => 0,
            };
            block.push(command);
            block.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            block.extend_from_slice(&(padding as u16).to_be_bytes());
            block.extend_from_slice(chunk);
            block.resize(block.len() + padding, 0);
            peer.write_all(&block).await?;
        }
        // rustls can accept plaintext while the socket is backpressured.
        // Flush before waiting for another application read or its response.
        peer.flush().await?;
        if end_padding {
            switch.write.store(direct, Relaxed);
            peer.write_all(&data[padded..n]).await?;
            tokio::io::copy(&mut app, &mut peer).await?;
            break;
        }
    }
    peer.shutdown().await
}
pub async fn download<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    mut peer: R,
    mut app: W,
    uuid: &[u8; 16],
    switch: &Switch,
    allow_direct: bool,
) -> io::Result<()> {
    let mut records = crate::inner_tls::Records::default();
    let mut data = Vec::new();
    let mut id = [0; 16];
    let n = peer.read(&mut id[..1]).await?;
    if n == 0 {
        return app.shutdown().await;
    }
    peer.read_exact(&mut id[1..]).await?;
    if &id != uuid {
        app.write_all(&id).await?;
        tokio::io::copy_buf(&mut peer, &mut app).await?;
        return app.shutdown().await;
    }
    loop {
        let mut hdr = [0; 5];
        if peer.read(&mut hdr[..1]).await? == 0 {
            break;
        }
        peer.read_exact(&mut hdr[1..]).await?;
        if hdr[0] > 2 || (hdr[0] == 2 && !allow_direct) {
            return Err(invalid("invalid Vision block command"));
        }
        let body = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
        let mut pad = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        // One padded block can span several outer TLS records. Send it to
        // the app in a single piece during the inner TLS handshake.
        data.resize(body, 0);
        peer.read_exact(&mut data).await?;
        if allow_direct {
            records.observe(&data, true, &switch.inner_tls13);
        }
        app.write_all(&data).await?;
        while pad > 0 {
            let n = peer.fill_buf().await?.len().min(pad);
            if n == 0 {
                return Err(invalid("truncated Vision block"));
            }
            peer.consume(n);
            pad -= n;
        }
        if hdr[0] != 0 {
            switch.read.store(hdr[0] == 2, Relaxed);
            tokio::io::copy_buf(&mut peer, &mut app).await?;
            break;
        }
    }
    app.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, BufWriter};

    #[tokio::test]
    async fn forwards_padded_request_while_application_waits_for_reply() {
        let (mut app, reader) = duplex(256);
        let (writer, mut peer) = duplex(4096);
        let task = tokio::spawn(async move {
            upload(
                reader,
                BufWriter::with_capacity(8192, writer),
                &[7; 16],
                &Switch::default(),
                true,
            )
            .await
        });
        let request = [22, 3, 1, 0, 3, 1, 2, 3];
        app.write_all(&request).await.unwrap();
        let mut received = [0; 29];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&received[..16], &[7; 16]);
        assert_eq!(received[16], 0);
        assert_eq!(&received[21..], &request);
        app.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    }
}
