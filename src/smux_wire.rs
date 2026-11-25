//! sing-mux session framing and its three interoperable stream transports.
use super::Protocol;
use crate::{
    carrier::{h2_connect, pipe, send_h2},
    config::invalid,
    transport::BoxStream,
};
use bytes::Bytes;
use std::{
    collections::HashMap,
    io,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex,
    },
    task::Poll,
};
use tokio::{
    io::{self as aio, AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

pub(super) async fn prepare(
    mut wire: BoxStream,
    protocol: Protocol,
    pad: bool,
) -> io::Result<BoxStream> {
    let mut hello = vec![u8::from(pad), protocol as u8];
    if pad {
        let n = 256 + crate::http_carrier::random_index(512)?;
        hello.push(1);
        hello.extend((n as u16).to_be_bytes());
        hello.resize(5 + n, 0);
    }
    wire.write_all(&hello).await?;
    wire.flush().await?;
    if !pad {
        return Ok(wire);
    }
    Ok(pipe(move |app| async move {
        let (mut input, mut out) = aio::split(app);
        let (mut r, mut w) = aio::split(wire);
        let up = async {
            let mut data = vec![0; 32768];
            for _ in 0..16 {
                let n = input.read(&mut data).await?;
                if n == 0 {
                    return w.shutdown().await;
                }
                let padding = 256 + crate::http_carrier::random_index(512)?;
                let mut record = Vec::with_capacity(n + padding + 4);
                record.extend((n as u16).to_be_bytes());
                record.extend((padding as u16).to_be_bytes());
                record.extend(&data[..n]);
                record.resize(n + padding + 4, 0);
                w.write_all(&record).await?;
            }
            aio::copy(&mut input, &mut w).await?;
            w.shutdown().await
        };
        let down = async {
            let mut tmp = Vec::new();
            for _ in 0..16 {
                let n = r.read_u16().await? as usize;
                let skip = r.read_u16().await? as usize;
                tmp.resize(n, 0);
                r.read_exact(&mut tmp).await?;
                out.write_all(&tmp).await?;
                tmp.resize(skip, 0);
                r.read_exact(&mut tmp).await?;
            }
            aio::copy(&mut r, &mut out).await?;
            out.shutdown().await
        };
        tokio::try_join!(up, down)?;
        Ok(())
    }))
}

pub(super) enum Link {
    Smux(V1),
    Yamux(mpsc::Sender<oneshot::Sender<BoxStream>>),
    H2(h2::client::SendRequest<Bytes>),
}
impl Link {
    pub async fn new(wire: BoxStream, proto: Protocol) -> io::Result<Self> {
        match proto {
            Protocol::Smux => Ok(Self::Smux(V1::new(wire))),
            Protocol::Yamux => {
                let mut conn = yamux::Connection::new(
                    wire.compat(),
                    yamux::Config::default(),
                    yamux::Mode::Client,
                );
                let (tx, mut requests) = mpsc::channel::<oneshot::Sender<BoxStream>>(32);
                tokio::spawn(async move {
                    let mut opening = None;
                    futures_util::future::poll_fn(move |cx| {
                        if opening.is_none() {
                            match requests.poll_recv(cx) {
                                Poll::Ready(Some(req)) => opening = Some(req),
                                Poll::Ready(None) => return Poll::Ready(()),
                                Poll::Pending => {}
                            }
                        }
                        if opening.is_some() {
                            match conn.poll_new_outbound(cx) {
                                Poll::Ready(Ok(stream)) => {
                                    let _ = opening.take().unwrap().send(Box::new(stream.compat()));
                                    cx.waker().wake_by_ref();
                                }
                                Poll::Ready(Err(_)) => return Poll::Ready(()),
                                Poll::Pending => {}
                            }
                        }
                        match conn.poll_next_inbound(cx) {
                            Poll::Ready(Some(Ok(unwanted))) => {
                                drop(unwanted);
                                cx.waker().wake_by_ref();
                                Poll::Pending
                            }
                            Poll::Ready(_) => Poll::Ready(()),
                            Poll::Pending => Poll::Pending,
                        }
                    })
                    .await;
                });
                Ok(Self::Yamux(tx))
            }
            Protocol::H2mux => Ok(Self::H2(h2_connect(wire).await?)),
        }
    }
    pub async fn open(&self) -> io::Result<BoxStream> {
        match self {
            Self::Smux(v) => v.open().await,
            Self::Yamux(tx) => {
                let (reply, rx) = oneshot::channel();
                tx.send(reply)
                    .await
                    .map_err(|_| invalid("yamux session closed"))?;
                rx.await.map_err(|_| invalid("yamux open failed"))
            }
            Self::H2(conn) => {
                let mut ready = conn.clone().ready().await.map_err(io::Error::other)?;
                let req = http::Request::connect("localhost")
                    .version(http::Version::HTTP_2)
                    .body(())
                    .map_err(io::Error::other)?;
                let (response, mut tx) =
                    ready.send_request(req, false).map_err(io::Error::other)?;
                Ok(pipe(move |app| async move {
                    let (mut app_in, mut app_out) = aio::split(app);
                    let up = async {
                        let mut buf = vec![0; 32768];
                        loop {
                            let n = app_in.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            send_h2(&mut tx, Bytes::copy_from_slice(&buf[..n])).await?;
                        }
                        tx.send_data(Bytes::new(), true).map_err(io::Error::other)
                    };
                    let down = async {
                        let response = response.await.map_err(io::Error::other)?;
                        if response.status() != 200 {
                            return Err(invalid("h2mux CONNECT rejected"));
                        }
                        let mut rx = response.into_body();
                        while let Some(data) = rx.data().await {
                            let data = data.map_err(io::Error::other)?;
                            app_out.write_all(&data).await?;
                            rx.flow_control()
                                .release_capacity(data.len())
                                .map_err(io::Error::other)?;
                        }
                        app_out.shutdown().await
                    };
                    tokio::try_join!(up, down)?;
                    Ok(())
                }))
            }
        }
    }
}

type Channels = Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;
struct Frame {
    cmd: u8,
    id: u32,
    payload: Vec<u8>,
}
pub(super) struct V1 {
    next: AtomicU32,
    tx: mpsc::Sender<Frame>,
    channels: Channels,
}
struct OpenStream {
    id: u32,
    tx: mpsc::Sender<Frame>,
    channels: Channels,
}
impl Drop for OpenStream {
    fn drop(&mut self) {
        self.channels.lock().unwrap().remove(&self.id);
        let fin = Frame {
            cmd: 1,
            id: self.id,
            payload: vec![],
        };
        if let Err(mpsc::error::TrySendError::Full(frame)) = self.tx.try_send(fin) {
            let tx = self.tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(frame).await;
            });
        }
    }
}
impl V1 {
    fn new(wire: BoxStream) -> Self {
        let channels: Channels = Default::default();
        let sinks = channels.clone();
        let (tx, mut queue) = mpsc::channel::<Frame>(64);
        let (mut r, mut w) = aio::split(wire);
        tokio::spawn(async move {
            let up = async {
                while let Some(frame) = queue.recv().await {
                    let mut out = vec![1, frame.cmd];
                    out.extend((frame.payload.len() as u16).to_le_bytes());
                    out.extend(frame.id.to_le_bytes());
                    out.extend(frame.payload);
                    w.write_all(&out).await?;
                    w.flush().await?;
                }
                w.shutdown().await
            };
            let down = async {
                loop {
                    let mut hdr = [0; 8];
                    r.read_exact(&mut hdr).await?;
                    if hdr[0] != 1 {
                        return Err::<(), _>(invalid("unsupported smux frame version"));
                    }
                    let n = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                    let id = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
                    let mut body = vec![0; n];
                    r.read_exact(&mut body).await?;
                    match hdr[1] {
                        0 | 3 => {}
                        1 => {
                            sinks.lock().unwrap().remove(&id);
                        }
                        2 => {
                            let target = sinks.lock().unwrap().get(&id).cloned();
                            if let Some(tx) = target {
                                let _ = tx.send(body).await;
                            }
                        }
                        _ => return Err(invalid("unknown smux frame command")),
                    }
                }
            };
            tokio::select! {_=up=>{},_=down=>{}}
            sinks.lock().unwrap().clear();
        });
        Self {
            next: AtomicU32::new(3),
            tx,
            channels,
        }
    }
    async fn open(&self) -> io::Result<BoxStream> {
        let id = self
            .next
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(2))
            .map_err(|_| invalid("smux stream IDs exhausted"))?;
        let (sink, mut incoming) = mpsc::channel(16);
        self.channels.lock().unwrap().insert(id, sink);
        let stream = OpenStream {
            id,
            tx: self.tx.clone(),
            channels: self.channels.clone(),
        };
        stream
            .tx
            .send(Frame {
                cmd: 0,
                id,
                payload: vec![],
            })
            .await
            .map_err(|_| invalid("smux session closed"))?;
        Ok(pipe(move |socket| async move {
            let (mut r, mut w) = aio::split(socket);
            let upload = async {
                let mut buf = vec![0; 32768];
                loop {
                    let n = r.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    stream
                        .tx
                        .send(Frame {
                            cmd: 2,
                            id,
                            payload: buf[..n].to_vec(),
                        })
                        .await
                        .map_err(|_| invalid("smux session closed"))?;
                }
                // v1 FIN ends both directions. Keep receiving after a local half-close.
                std::future::pending::<io::Result<()>>().await
            };
            let download = async {
                while let Some(data) = incoming.recv().await {
                    w.write_all(&data).await?;
                }
                w.shutdown().await
            };
            let result = tokio::select! {r=upload=>r,r=download=>r};
            drop(stream);
            result
        }))
    }
}
