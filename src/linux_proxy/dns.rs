use super::SystemNet;
use crate::{control, dns, mesh_dns};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    time::timeout,
};

fn udp_size(query: &[u8]) -> usize {
    if let Some((_, end, _)) = mesh_dns::question(query) {
        if let Some(opt) = query.get(end..end + 11) {
            if query[10..12] == [0, 1] && opt[..3] == [0, 0, 41] {
                return usize::from(u16::from_be_bytes([opt[3], opt[4]])).clamp(512, 1232);
            }
        }
    }
    512
}
fn failure(query: &[u8]) -> Vec<u8> {
    let end = mesh_dns::question(query).map_or(12, |(_, end, _)| end);
    dns::header_reply(query, end, 2)
}
async fn answer(query: &[u8]) -> Vec<u8> {
    let Some(cfg) = control::config() else {
        return failure(query);
    };
    if let Ok(Ok(bytes)) = timeout(
        Duration::from_secs(10),
        dns::lookup(&cfg, query, &SystemNet),
    )
    .await
    {
        bytes
    } else {
        failure(query)
    }
}

pub(crate) async fn udp(listener: UdpSocket) -> io::Result<()> {
    let listener = Arc::new(listener);
    let limit = Arc::new(Semaphore::new(256));
    let mut buf = vec![0; 65535];
    loop {
        let (n, peer) = listener.recv_from(&mut buf).await?;
        if n < 12 || buf[2] & 128 != 0 {
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            let _ = listener.try_send_to(&failure(&buf[..n]), peer);
            continue;
        };
        let query = buf[..n].to_owned();
        let socket = Arc::downgrade(&listener);
        tokio::spawn(async move {
            let _permit = permit;
            let reply = dns::fit_udp(answer(&query).await, &query, udp_size(&query));
            // An outstanding DNS lookup must not keep a stopped port open.
            if let Some(socket) = socket.upgrade() {
                let _ = socket.try_send_to(&reply, peer);
            }
        });
    }
}

async fn session(mut stream: TcpStream) -> io::Result<()> {
    loop {
        let n = timeout(Duration::from_secs(30), stream.read_u16()).await??;
        if n < 12 {
            return Ok(());
        }
        let mut query = vec![0; n as usize];
        timeout(Duration::from_secs(10), stream.read_exact(&mut query)).await??;
        if query[2] & 128 != 0 {
            return Ok(());
        }
        let reply = answer(&query).await;
        timeout(Duration::from_secs(10), async {
            stream
                .write_u16(u16::try_from(reply.len()).map_err(|_| io::ErrorKind::InvalidData)?)
                .await?;
            stream.write_all(&reply).await
        })
        .await??;
    }
}
pub(crate) async fn tcp(listener: TcpListener) -> io::Result<()> {
    let limit = Arc::new(Semaphore::new(128));
    loop {
        let permit = limit.clone().acquire_owned().await.unwrap();
        let (stream, _) = super::accept(&listener).await?;
        tokio::spawn(async move {
            let _permit = permit;
            let _ = session(stream).await;
        });
    }
}
