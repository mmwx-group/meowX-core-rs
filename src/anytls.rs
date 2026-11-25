use crate::{config::invalid, transport::BoxStream};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    future::Future,
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, Mutex as AsyncMutex},
    time::timeout,
};

/// How long a stream whose app side has finished uploading is kept open without any download
/// activity (same as the Swift core's half-close grace).
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(30);

type Payload = io::Result<Vec<u8>>;
struct State {
    streams: HashMap<u32, mpsc::Sender<Payload>>,
    next: u32,
    closed: bool,
}
#[derive(Clone)]
struct Session {
    state: Arc<Mutex<State>>,
    send: mpsc::Sender<Vec<u8>>,
}
#[derive(Default)]
pub struct Pool {
    session: AsyncMutex<Option<Session>>,
}
struct Channel {
    id: u32,
    session: Session,
    recv: mpsc::Receiver<Payload>,
}

fn frame(cmd: u8, id: u32, data: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(7 + data.len());
    bytes.push(cmd);
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}
async fn send(tx: &mpsc::Sender<Vec<u8>>, raw: Vec<u8>) -> io::Result<()> {
    tx.send(raw)
        .await
        .map_err(|_| invalid("AnyTLS session closed"))
}
impl Session {
    async fn start(mut stream: BoxStream, password: &str) -> io::Result<Self> {
        let mut auth = Sha256::digest(password.as_bytes()).to_vec();
        auth.extend_from_slice(&[0, 0]);
        auth.extend(frame(
            4,
            0,
            b"v=2\nclient=MeowX/rust\npadding-md5=47edb1f4ed8a99480bf416d178311f10",
        ));
        stream.write_all(&auth).await?;
        stream.flush().await?;
        let (mut input, mut output) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
        let state = Arc::new(Mutex::new(State {
            streams: HashMap::new(),
            next: 1,
            closed: false,
        }));
        let shared = state.clone();
        let feedback = tx.downgrade();
        tokio::spawn(async move {
            let writer = async {
                while let Some(data) = rx.recv().await {
                    output.write_all(&data).await?;
                    output.flush().await?;
                }
                Ok::<_, io::Error>(())
            };
            let reader = async {
                loop {
                    let mut header = [0; 7];
                    input.read_exact(&mut header).await?;
                    let id = u32::from_be_bytes(header[1..5].try_into().unwrap());
                    let mut data = vec![0; u16::from_be_bytes([header[5], header[6]]) as usize];
                    input.read_exact(&mut data).await?;
                    match header[0] {
                        2 => {
                            let tx = shared.lock().unwrap().streams.get(&id).cloned();
                            if let Some(tx) = tx {
                                let _ = tx.send(Ok(data)).await;
                            }
                        }
                        3 => {
                            shared.lock().unwrap().streams.remove(&id);
                        }
                        5 => return Err::<(), _>(invalid("AnyTLS peer closed session")),
                        7 if !data.is_empty() => {
                            let tx = shared.lock().unwrap().streams.remove(&id);
                            if let Some(tx) = tx {
                                let _ = tx.send(Err(invalid("AnyTLS refused stream"))).await;
                            }
                        }
                        8 => {
                            if let Some(tx) = feedback.upgrade() {
                                send(&tx, frame(9, 0, &[])).await?;
                            }
                        }
                        _ => {}
                    }
                }
            };
            let idle = async {
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    let mut state = shared.lock().unwrap();
                    if state.streams.is_empty() {
                        state.closed = true;
                        break;
                    }
                }
            };
            tokio::select! {_ = writer=>{}, _ = reader=>{}, _ = idle=>{}}
            let mut state = shared.lock().unwrap();
            state.closed = true;
            state.streams.clear();
        });
        Ok(Self { state, send: tx })
    }
    fn reserve(&self) -> Option<Channel> {
        let mut state = self.state.lock().unwrap();
        if state.closed || state.next == u32::MAX {
            return None;
        }
        let id = state.next;
        state.next += 1;
        let (tx, recv) = mpsc::channel(8);
        state.streams.insert(id, tx);
        Some(Channel {
            id,
            session: self.clone(),
            recv,
        })
    }
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.session.state.lock().unwrap().streams.remove(&self.id);
        let tx = self.session.send.clone();
        let fin = frame(3, self.id, &[]);
        if let Err(mpsc::error::TrySendError::Full(fin)) = tx.try_send(fin) {
            tokio::spawn(async move {
                let _ = tx.send(fin).await;
            });
        }
    }
}
impl Pool {
    pub async fn relay<F>(
        &self,
        mut client: crate::observe::Metered,
        address: Vec<u8>,
        password: &str,
        connect: F,
    ) -> io::Result<()>
    where
        F: Future<Output = io::Result<BoxStream>>,
    {
        let mut channel = timeout(Duration::from_secs(10), async {
            let mut holder = self.session.lock().await;
            let channel = match holder.as_ref().and_then(Session::reserve) {
                Some(c) => c,
                None => {
                    let session = Session::start(connect.await?, password).await?;
                    let c = session.reserve().ok_or(invalid("AnyTLS session closed"))?;
                    *holder = Some(session);
                    c
                }
            };
            // Keep SYN and the address-only first PSH together, in stream-ID order.
            let mut opening = frame(1, channel.id, &[]);
            opening.extend(frame(2, channel.id, &address));
            send(&channel.session.send, opening).await?;
            Ok::<_, io::Error>(channel)
        })
        .await??;
        let (mut app_read, mut app_write) = client.split();
        let tx = &channel.session.send;
        let id = channel.id;
        // AnyTLS has no half-close: FIN (sent when `channel` drops) ends both directions. When the app
        // finishes its upload first (request sent, write side shut down), keep the stream open so the
        // reply can still arrive, until the server ends it or nothing has come down for HALF_CLOSE_IDLE.
        let started = Instant::now();
        let last_activity = AtomicU64::new(0);
        let touch = || last_activity.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        let upload = async {
            let mut buf = vec![0; 32768];
            loop {
                let n = app_read.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                send(tx, frame(2, id, &buf[..n])).await?;
            }
            touch();
            loop {
                let last = Duration::from_millis(last_activity.load(Ordering::Relaxed));
                let idle = started.elapsed().saturating_sub(last);
                if idle >= HALF_CLOSE_IDLE {
                    return Ok::<_, io::Error>(());
                }
                tokio::time::sleep(HALF_CLOSE_IDLE - idle).await;
            }
        };
        let download = async {
            while let Some(data) = channel.recv.recv().await {
                app_write.write_all(&data?).await?;
                touch();
            }
            app_write.shutdown().await
        };
        tokio::select! {res=upload=>res,res=download=>res}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    async fn read_frame(wire: &mut tokio::io::DuplexStream) -> io::Result<(u8, u32, Vec<u8>)> {
        let mut header = [0; 7];
        wire.read_exact(&mut header).await?;
        let mut data = vec![0; u16::from_be_bytes([header[5], header[6]]) as usize];
        wire.read_exact(&mut data).await?;
        Ok((
            header[0],
            u32::from_be_bytes(header[1..5].try_into().unwrap()),
            data,
        ))
    }

    /// The app sends its request and shuts down its write side at once (`nc`, some HTTP/1.0 clients).
    /// The reply must still be delivered: the stream may only be closed (FIN) after the server is done.
    #[tokio::test]
    async fn reply_survives_app_half_close() {
        let (mut app, core_side) = duplex(4096);
        let (wire_core, mut wire) = duplex(4096);
        let server = tokio::spawn(async move {
            let mut auth = [0; 34];
            wire.read_exact(&mut auth).await.unwrap();
            let mut payloads = 0;
            loop {
                let (cmd, id, data) = read_frame(&mut wire).await.unwrap();
                match cmd {
                    2 if id != 0 => {
                        payloads += 1; // 1st PSH = target address, 2nd = request
                        if payloads == 2 {
                            assert_eq!(data, b"ping");
                            tokio::time::sleep(Duration::from_millis(150)).await;
                            wire.write_all(&frame(2, id, b"pong")).await.unwrap();
                            wire.write_all(&frame(3, id, &[])).await.unwrap();
                            return true;
                        }
                    }
                    3 => return false, // client closed the stream before the reply
                    _ => {}
                }
            }
        });
        let pool = Pool::default();
        let relay = tokio::spawn(async move {
            pool.relay(
                crate::observe::Metered::hop(core_side),
                vec![1, 127, 0, 0, 1, 0, 80],
                "pw",
                async { Ok(Box::new(wire_core) as BoxStream) },
            )
            .await
        });
        app.write_all(b"ping").await.unwrap();
        app.shutdown().await.unwrap();
        let mut reply = Vec::new();
        app.read_to_end(&mut reply).await.unwrap();
        assert!(server.await.unwrap(), "stream was closed before the reply was sent");
        assert_eq!(reply, b"pong");
        relay.await.unwrap().unwrap();
    }
}
