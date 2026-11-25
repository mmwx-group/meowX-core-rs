use crate::{config::invalid, transport::BoxStream};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    future::Future,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, Mutex as AsyncMutex},
    time::timeout,
};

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
        let upload = async {
            let mut buf = vec![0; 32768];
            loop {
                let n = app_read.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<_, io::Error>(());
                }
                send(tx, frame(2, id, &buf[..n])).await?;
            }
        };
        let download = async {
            while let Some(data) = channel.recv.recv().await {
                app_write.write_all(&data?).await?;
            }
            app_write.shutdown().await
        };
        // FIN closes the entire AnyTLS stream.
        tokio::select! {res=upload=>res,res=download=>res}
    }
}
