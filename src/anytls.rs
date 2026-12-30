use crate::{config::invalid, transport::BoxStream};
use sha2::{Digest, Sha256};
use std::{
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
    sync::mpsc,
    time::timeout,
};

/// How long a stream whose app side has finished uploading is kept open without any download
/// activity (same as the Swift core's half-close grace).
const HALF_CLOSE_IDLE: Duration = Duration::from_secs(30);
const MAX_IDLE_SESSIONS: usize = 4;

type Payload = io::Result<Vec<u8>>;
struct State {
    active: Option<(u32, mpsc::Sender<Payload>)>,
    next: u32,
    closed: bool,
}
impl State {
    fn remove(&mut self, id: u32) -> Option<mpsc::Sender<Payload>> {
        if self
            .active
            .as_ref()
            .is_some_and(|(active, _)| *active == id)
        {
            self.active.take().map(|(_, sender)| sender)
        } else {
            None
        }
    }
}
struct Session {
    network: u64,
    state: Arc<Mutex<State>>,
    send: mpsc::Sender<Vec<u8>>,
    driver: tokio::task::AbortHandle,
}
#[derive(Default)]
pub struct Pool {
    idle: Mutex<Vec<Session>>,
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
    async fn start(mut stream: BoxStream, password: &str, network: u64) -> io::Result<Self> {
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
            active: None,
            next: 1,
            closed: false,
        }));
        let shared = state.clone();
        let feedback = tx.downgrade();
        let driver = tokio::spawn(async move {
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
                            let tx = shared
                                .lock()
                                .unwrap()
                                .active
                                .as_ref()
                                .filter(|(active, _)| *active == id)
                                .map(|(_, sender)| sender.clone());
                            if let Some(tx) = tx {
                                let _ = tx.send(Ok(data)).await;
                            }
                        }
                        3 => {
                            shared.lock().unwrap().remove(id);
                        }
                        5 => return Err::<(), _>(invalid("AnyTLS peer closed session")),
                        7 if !data.is_empty() => {
                            let tx = shared.lock().unwrap().remove(id);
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
                    if state.active.is_none() {
                        state.closed = true;
                        break;
                    }
                }
            };
            tokio::select! {_ = writer=>{}, _ = reader=>{}, _ = idle=>{}}
            let mut state = shared.lock().unwrap();
            state.closed = true;
            state.active = None;
        });
        Ok(Self {
            network,
            state,
            send: tx,
            driver: driver.abort_handle(),
        })
    }
    fn reserve(self) -> Option<Channel> {
        let mut state = self.state.lock().unwrap();
        if state.closed || state.active.is_some() || state.next == u32::MAX {
            return None;
        }
        let id = state.next;
        state.next += 1;
        let (tx, recv) = mpsc::channel(8);
        state.active = Some((id, tx));
        drop(state);
        Some(Channel {
            id,
            session: self,
            recv,
        })
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
impl Pool {
    fn take_idle(&self) -> Option<Channel> {
        let mut idle = self.idle.lock().unwrap();
        while let Some(session) = idle.pop() {
            if session.network != crate::dns::network_epoch() {
                continue;
            }
            if let Some(channel) = session.reserve() {
                return Some(channel);
            }
        }
        None
    }

    fn return_idle(&self, channel: Channel) {
        let Channel { id, session, .. } = channel;
        // Queue the old FIN before releasing the session for another SYN.
        // A cancelled or failed flow drops the session and closes its TLS wire.
        if session.state.lock().unwrap().closed || session.send.try_send(frame(3, id, &[])).is_err()
        {
            return;
        }
        let mut idle = self.idle.lock().unwrap();
        if session.network == crate::dns::network_epoch() && idle.len() < MAX_IDLE_SESSIONS {
            idle.push(session);
        }
    }

    async fn open<F>(&self, address: Vec<u8>, password: &str, connect: F) -> io::Result<Channel>
    where
        F: Future<Output = io::Result<BoxStream>>,
    {
        timeout(Duration::from_secs(10), async {
            // A busy stream owns its TLS session. A full receive queue on
            // that session can backpressure only that stream.
            let channel = match self.take_idle() {
                Some(c) => c,
                None => {
                    let network = crate::dns::network_epoch();
                    Session::start(connect.await?, password, network)
                        .await?
                        .reserve()
                        .ok_or(invalid("AnyTLS session closed"))?
                }
            };
            let mut opening = frame(1, channel.id, &[]);
            opening.extend(frame(2, channel.id, &address));
            send(&channel.session.send, opening).await?;
            Ok(channel)
        })
        .await?
    }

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
        let mut channel = self.open(address, password, connect).await?;
        let (mut app_read, mut app_write) = client.split();
        let tx = &channel.session.send;
        let id = channel.id;
        // AnyTLS has no half-close: FIN ends both directions. When the app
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
        tokio::select! {
            result = upload => result,
            result = download => {
                result?;
                self.return_idle(channel);
                Ok(())
            }
        }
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

    async fn read_opening(wire: &mut tokio::io::DuplexStream, id: u32) {
        assert_eq!(read_frame(wire).await.unwrap(), (1, id, vec![]));
        assert_eq!(read_frame(wire).await.unwrap(), (2, id, vec![42]));
    }

    #[tokio::test]
    async fn slow_download_does_not_block_another_connection() {
        timeout(Duration::from_secs(2), async {
            let pool = Pool::default();
            let (first_wire, mut first_peer) = duplex(4096);
            let slow = tokio::spawn(async move {
                first_peer.read_exact(&mut [0; 34]).await.unwrap();
                assert_eq!(read_frame(&mut first_peer).await.unwrap().0, 4);
                read_opening(&mut first_peer, 1).await;
                for _ in 0..32 {
                    if first_peer
                        .write_all(&frame(2, 1, &[42; 512]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
            let first = pool
                .open(vec![42], "pw", async {
                    Ok(Box::new(first_wire) as BoxStream)
                })
                .await
                .unwrap();
            while first.recv.len() < 8 {
                tokio::task::yield_now().await;
            }

            let (second_wire, mut second_peer) = duplex(4096);
            let fast = tokio::spawn(async move {
                second_peer.read_exact(&mut [0; 34]).await.unwrap();
                assert_eq!(read_frame(&mut second_peer).await.unwrap().0, 4);
                read_opening(&mut second_peer, 1).await;
                second_peer.write_all(&frame(2, 1, b"pong")).await.unwrap();
            });
            let mut second = pool
                .open(vec![42], "pw", async {
                    Ok(Box::new(second_wire) as BoxStream)
                })
                .await
                .unwrap();
            assert_eq!(second.recv.recv().await.unwrap().unwrap(), b"pong");
            drop(first);
            slow.await.unwrap();
            fast.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn idle_session_reuses_wire_after_peer_fin() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::control::RT.block_on(idle_roundtrip());
    }

    async fn idle_roundtrip() {
        timeout(Duration::from_secs(2), async {
            let pool = Pool::default();
            let (core, mut peer) = duplex(4096);
            let server = tokio::spawn(async move {
                peer.read_exact(&mut [0; 34]).await.unwrap();
                assert_eq!(read_frame(&mut peer).await.unwrap().0, 4);
                read_opening(&mut peer, 1).await;
                peer.write_all(&frame(3, 1, &[])).await.unwrap();
                assert_eq!(read_frame(&mut peer).await.unwrap(), (3, 1, vec![]));
                read_opening(&mut peer, 2).await;
                peer.write_all(&frame(2, 2, b"reused")).await.unwrap();
            });
            let mut first = pool
                .open(vec![42], "pw", async { Ok(Box::new(core) as BoxStream) })
                .await
                .unwrap();
            assert!(first.recv.recv().await.is_none());
            pool.return_idle(first);
            let mut second = pool
                .open(vec![42], "pw", async { panic!("idle wire was not reused") })
                .await
                .unwrap();
            assert_eq!(second.recv.recv().await.unwrap().unwrap(), b"reused");
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn old_network_sessions_are_neither_reused_nor_returned() {
        let pool = Pool::default();
        let old = crate::dns::network_epoch().wrapping_sub(1);
        let (wire, _peer) = duplex(4096);
        let idle = Session::start(Box::new(wire), "pw", old).await.unwrap();
        pool.idle.lock().unwrap().push(idle);
        assert!(pool.take_idle().is_none());

        let (wire, _peer) = duplex(4096);
        let late = Session::start(Box::new(wire), "pw", old).await.unwrap();
        let channel = late.reserve().unwrap();
        channel.session.state.lock().unwrap().remove(channel.id);
        pool.return_idle(channel);
        assert!(pool.idle.lock().unwrap().is_empty());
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
        assert!(
            server.await.unwrap(),
            "stream was closed before the reply was sent"
        );
        assert_eq!(reply, b"pong");
        relay.await.unwrap().unwrap();
    }
}
