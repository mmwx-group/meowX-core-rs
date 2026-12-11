use super::{framed, invalid, NETWORK_EPOCH};
use crate::transport::BoxStream;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    io,
    sync::Mutex,
    time::{Duration, Instant},
};

pub(super) enum Connection {
    Framed(BoxStream),
    Quic(std::sync::Arc<super::quic::Session>),
    Http(http1::SendRequest<Full<Bytes>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

impl Connection {
    pub fn shared(&self) -> Option<Self> {
        match self {
            Self::H2(s) if !s.is_closed() => Some(Self::H2(s.clone())),
            Self::Quic(s) if s.alive() => Some(Self::Quic(s.clone())),
            _ => None,
        }
    }
    pub async fn http(stream: BoxStream, multiplex: bool) -> io::Result<Self> {
        if multiplex {
            let (sender, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(io::Error::other)?;
            tokio::spawn(async move {
                let _ = driver.await;
            });
            return Ok(Self::H2(sender));
        }
        let (sender, driver) = http1::Builder::new()
            .max_buf_size(16384)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            let _ = driver.await;
        });
        Ok(Self::Http(sender))
    }

    pub async fn query(&mut self, uri: &http::Uri, q: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Quic(s) => s.query(uri, q).await,
            Self::Framed(stream) => framed(stream.as_mut(), q).await,
            Self::Http(_) | Self::H2(_) => {
                // RFC 8484 §4.1: send ID 0 and put the caller's ID back on the answer. Some DoH servers
                // (xns.one) answer with ID 0 whatever the query carried, and `matches_question` would
                // otherwise throw every answer from them away.
                if q.len() < 12 {
                    return Err(invalid("short DNS query"));
                }
                let mut wire = q.to_vec();
                wire[..2].copy_from_slice(&[0, 0]);
                let path = uri
                    .path_and_query()
                    .map(|p| p.as_str())
                    .filter(|p| !p.is_empty() && *p != "/")
                    .unwrap_or("/dns-query");
                let authority = uri.authority().ok_or(invalid("missing DNS authority"))?;
                let target = if matches!(self, Self::H2(_)) {
                    format!("https://{authority}{path}")
                } else {
                    path.to_owned()
                };
                let req = http::Request::post(target)
                    .header("host", authority.as_str())
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(Full::new(Bytes::from(wire)))
                    .map_err(io::Error::other)?;
                let reply = match self {
                    Self::Http(s) => {
                        s.ready().await.map_err(io::Error::other)?;
                        s.send_request(req).await
                    }
                    Self::H2(s) => {
                        s.ready().await.map_err(io::Error::other)?;
                        s.send_request(req).await
                    }
                    _ => unreachable!(),
                }
                .map_err(io::Error::other)?;
                if reply.status() != http::StatusCode::OK {
                    return Err(invalid("DoH HTTP request failed"));
                }
                let body = Limited::new(reply.into_body(), 65535)
                    .collect()
                    .await
                    .map_err(io::Error::other)?;
                let mut reply = body.to_bytes().to_vec();
                if reply.len() < 12 {
                    return Err(invalid("short DoH response"));
                }
                reply[..2].copy_from_slice(&q[..2]);
                Ok(reply)
            }
        }
    }
}

// A checked-out stream belongs to exactly one question. Cancellation drops it.
#[derive(Default)]
pub(super) struct Pool {
    idle: std::sync::Arc<Mutex<Vec<Idle>>>,
    reap: Mutex<Option<tokio::task::JoinHandle<()>>>,
    opens: Mutex<std::collections::HashMap<(String, u64), std::sync::Weak<tokio::sync::Mutex<()>>>>,
}
struct Idle {
    generation: u64,
    endpoint: String,
    stream: Connection,
    used: Instant,
}

impl Pool {
    pub fn clear(&self) {
        self.idle.lock().unwrap().clear();
        self.opens.lock().unwrap().clear();
    }

    pub fn open_lock(
        &self,
        endpoint: &str,
        generation: u64,
    ) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        let mut opens = self.opens.lock().unwrap();
        opens.retain(|_, v| v.strong_count() > 0);
        let key = (endpoint.to_owned(), generation);
        if let Some(existing) = opens.get(&key).and_then(std::sync::Weak::upgrade) {
            return existing;
        }
        let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        opens.insert(key, std::sync::Arc::downgrade(&lock));
        lock
    }

    pub fn take(&self, endpoint: &str, generation: u64) -> Option<Connection> {
        let mut idle = self.idle.lock().unwrap();
        // A waiter from the previous network must not evict the current network's sessions.
        if generation != *NETWORK_EPOCH.borrow() { return None; }
        idle.retain(|s| s.generation == generation && s.used.elapsed() < Duration::from_secs(15));
        let index = idle.iter().rposition(|s| s.endpoint == endpoint)?;
        if let Some(copy) = idle[index].stream.shared() {
            idle[index].used = Instant::now();
            return Some(copy);
        }
        let conn = idle.remove(index).stream;
        (!matches!(conn, Connection::H2(_) | Connection::Quic(_))).then_some(conn)
    }

    pub fn put(&self, endpoint: &str, generation: u64, stream: Connection) {
        let mut idle = self.idle.lock().unwrap();
        if *NETWORK_EPOCH.borrow() != generation {
            return;
        }
        idle.retain(|s| s.generation == generation && s.used.elapsed() < Duration::from_secs(15));
        if matches!(stream, Connection::H2(_) | Connection::Quic(_)) {
            idle.retain(|s| {
                s.endpoint != endpoint
                    || !matches!(s.stream, Connection::H2(_) | Connection::Quic(_))
            });
        }
        if idle.iter().filter(|s| s.endpoint == endpoint).count() >= 4 {
            return;
        }
        if idle.len() >= 32 {
            idle.remove(0);
        }
        let mut reaper = self.reap.lock().unwrap();
        if reaper.as_ref().is_none_or(|task| task.is_finished()) {
            let entries = std::sync::Arc::downgrade(&self.idle);
            *reaper = Some(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    let Some(entries) = entries.upgrade() else {
                        return;
                    };
                    let mut entries = entries.lock().unwrap();
                    entries.retain(|s| s.used.elapsed() < Duration::from_secs(15));
                    if entries.is_empty() {
                        return;
                    }
                }
            }));
        }
        idle.push(Idle {
            generation,
            endpoint: endpoint.to_owned(),
            stream,
            used: Instant::now(),
        });
    }
}
