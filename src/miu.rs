//! Miu v2 TCP stream over TLS or REALITY.
use crate::{
    config::invalid,
    inner_tls::{ciphertext_len, Records},
    observe::Metered,
    record_tls::Switch,
    transport::BoxStream,
};
use bytes::{Buf, BytesMut};
use sha2::{Digest, Sha256};
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

fn frame(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}
async fn framed(w: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
    let mut packet = Vec::with_capacity(data.len() + 3 * (1 + data.len() / 16000));
    for b in data.chunks(16000).filter(|c| !c.is_empty()) {
        frame(&mut packet, 5, b)
    }
    w.write_all(&packet).await?;
    w.flush().await
}
async fn raw(w: &mut (impl AsyncWrite + Unpin), switch: &Switch, data: &[u8]) -> io::Result<()> {
    let mut packet = Vec::with_capacity(7);
    frame(&mut packet, 6, &(data.len() as u32).to_be_bytes());
    w.write_all(&packet).await?;
    w.flush().await?;
    switch.write.store(true, Relaxed);
    w.write_all(data).await?;
    w.flush().await?;
    switch.write.store(false, Relaxed);
    Ok(())
}
pub async fn relay(
    mut app: Metered,
    mut wire: BoxStream,
    address: Vec<u8>,
    psk: &str,
    switch: &Switch,
    raw_ok: bool,
) -> io::Result<()> {
    let half_close = app.session();
    let mut header = Sha256::digest(psk.trim().as_bytes()).to_vec();
    header.extend_from_slice(&0u16.to_be_bytes());
    frame(&mut header, 1, if raw_ok { b"v=2\nraw=1" } else { b"v=2\nraw=0" });
    frame(&mut header, 4, &address);
    wire.write_all(&header).await?;
    wire.flush().await?;
    let (mut input, mut output) = app.split();
    let (mut read, mut write) = tokio::io::split(wire);
    let peer_raw = AtomicBool::new(false);
    let upload = async {
        let mut scan = Records::default();
        let mut aligned = false;
        let mut disabled = false;
        let mut pending = BytesMut::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let n = input.read(&mut buf).await?;
            if n == 0 {
                framed(&mut write, &pending).await?;
                write.write_all(&[7, 0, 0]).await?;
                return write.flush().await;
            }
            let mut bytes = &buf[..n];
            if disabled {
                framed(&mut write, bytes).await?;
                continue;
            }
            if !aligned {
                if let Some(end) = scan.observe(bytes, false, &switch.inner_tls13) {
                    framed(&mut write, &bytes[..end]).await?;
                    bytes = &bytes[end..];
                    aligned = true;
                } else {
                    framed(&mut write, bytes).await?;
                    continue;
                }
            }
            // A RAW segment must contain whole TLS 1.3 ciphertext records.
            // Keep at most one incomplete record between reads.
            pending.extend_from_slice(bytes);
            let mut end = 0;
            while pending.len() - end >= 5 {
                let Some(len) = ciphertext_len(&pending[end..end + 5]) else {
                    disabled = true;
                    break;
                };
                if pending.len() - end < len {
                    break;
                }
                end += len;
            }
            if end != 0 {
                if raw_ok && peer_raw.load(Relaxed) && end >= 4096 {
                    raw(&mut write, switch, &pending[..end]).await?
                } else {
                    framed(&mut write, &pending[..end]).await?
                }
                pending.advance(end);
            }
            if disabled {
                framed(&mut write, &pending).await?;
                pending.clear();
            }
        }
    };
    let download = async {
        let mut bytes = vec![0u8; 65535];
        let mut scan = Records::default();
        loop {
            let kind = read.read_u8().await?;
            let n = usize::from(read.read_u16().await?);
            read.read_exact(&mut bytes[..n]).await?;
            match kind {
                0 | 3 => {}
                2 => {
                    peer_raw.store(
                        std::str::from_utf8(&bytes[..n])
                            .unwrap_or("")
                            .lines()
                            .any(|l| l.trim() == "raw=1"),
                        Relaxed,
                    );
                }
                5 => {
                    if !switch.inner_tls13.load(Relaxed) {
                        scan.observe(&bytes[..n], true, &switch.inner_tls13);
                    }
                    output.write_all(&bytes[..n]).await?;
                }
                6 if n == 4 && raw_ok => {
                    let len = u32::from_be_bytes(bytes[..4].try_into().unwrap());
                    if len == 0 || len > 1 << 20 {
                        return Err(invalid("invalid Miu raw segment length"));
                    }
                    switch.read.store(true, Relaxed);
                    let got =
                        tokio::io::copy(&mut (&mut read).take(len as u64), &mut output).await?;
                    if got != len as u64 {
                        return Err(invalid("truncated Miu raw segment"));
                    }
                    switch.read.store(false, Relaxed);
                }
                7 if n == 0 => return output.shutdown().await,
                _ => return Err(invalid("unexpected Miu frame")),
            }
        }
    };
    crate::relay::join_half_closed(half_close, upload, download).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, BufWriter};

    #[tokio::test]
    async fn framed_request_reaches_peer_before_the_next_write() {
        let (stream, mut peer) = duplex(1024);
        let mut writer = BufWriter::new(stream);
        framed(&mut writer, b"request").await.unwrap();
        let mut received = [0; 10];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&received, b"\x05\x00\x07request");
    }
}
