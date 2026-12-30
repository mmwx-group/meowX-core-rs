//! SSH outbound (mihomo `type: ssh`): TCP flows ride `direct-tcpip` channels of one SSH
//! connection per node. UDP is not supported (mihomo has none either).
//!
//! The connection is shared by every flow of the node, closed 45 s after its last channel
//! (a server's keepalive would otherwise keep the radio waking), and replaced when it dies:
//! a reused connection that cannot open a channel is dropped and the flow retries once on a
//! fresh one.

use crate::{config::invalid, transport::BoxStream};
use russh::{
    client,
    keys::{Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey},
    Disconnect,
};
use serde_json::Value;
use std::{
    borrow::Cow,
    future::Future,
    io,
    net::SocketAddrV4,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, Weak,
    },
    time::{Duration, Instant},
};
use tokio::{sync::Notify, time::timeout};

/// Connection closes this long after its last channel ends.
#[cfg(not(test))]
const IDLE_CLOSE: Duration = Duration::from_secs(45);
#[cfg(test)]
const IDLE_CLOSE: Duration = Duration::from_millis(1500);
/// A reused connection that has been quiet this long is probed while the channel opens.
#[cfg(not(test))]
const PROBE_AFTER: Duration = Duration::from_secs(20);
#[cfg(test)]
const PROBE_AFTER: Duration = Duration::from_millis(300);
#[cfg(not(test))]
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
#[cfg(test)]
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(not(test))]
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const OPEN_TIMEOUT: Duration = Duration::from_millis(800);
/// Marks a session the idle reaper has closed; flows must not take it any more.
const CLOSED: usize = usize::MAX;

/// SSH-only node fields, removed from the node before the generic decoder sees it.
#[derive(Default)]
pub struct Options {
    private_key: Option<String>,
    passphrase: Option<String>,
    host_keys: Vec<String>,
    algorithms: Vec<String>,
}

impl Options {
    pub fn take(fields: &mut Value) -> io::Result<Option<Self>> {
        let Some(map) = fields.as_object_mut() else {
            return Ok(None);
        };
        let text = |v: Value| match v {
            Value::String(s) => Ok(Some(s)),
            Value::Null => Ok(None),
            _ => Err(invalid("invalid SSH option")),
        };
        let list = |v: Value| -> io::Result<Vec<String>> {
            match v {
                Value::Null => Ok(Vec::new()),
                Value::String(s) => Ok(vec![s]),
                Value::Array(items) => items
                    .into_iter()
                    .map(|v| v.as_str().map(str::to_owned).ok_or(invalid("invalid SSH option")))
                    .collect(),
                _ => Err(invalid("invalid SSH option")),
            }
        };
        let mut o = Self::default();
        let mut any = false;
        if let Some(v) = map.remove("private-key") {
            o.private_key = text(v)?.filter(|s| !s.trim().is_empty());
            any = true;
        }
        if let Some(v) = map.remove("private-key-passphrase") {
            o.passphrase = text(v)?.filter(|s| !s.is_empty());
            any = true;
        }
        if let Some(v) = map.remove("host-key") {
            o.host_keys = list(v)?;
            any = true;
        }
        if let Some(v) = map.remove("host-key-algorithms") {
            o.algorithms = list(v)?;
            any = true;
        }
        Ok(any.then_some(o))
    }
}

pub struct Plan {
    key: Option<Arc<PrivateKey>>,
    host_keys: Arc<[PublicKey]>,
    config: Arc<client::Config>,
    pool: Pool,
}

impl Plan {
    pub fn build(options: Option<Options>, password: Option<&str>) -> io::Result<Self> {
        let o = options.unwrap_or_default();
        let key = o
            .private_key
            .map(|text| load_key(&text, o.passphrase.as_deref()))
            .transpose()?
            .map(Arc::new);
        if key.is_none() && password.is_none_or(str::is_empty) {
            return Err(invalid("SSH needs a password or private-key"));
        }
        let host_keys = o
            .host_keys
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| parse_public(s))
            .collect::<io::Result<Vec<_>>>()?;
        let mut algorithms = o
            .algorithms
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().parse::<Algorithm>().map_err(|_| invalid("unsupported SSH host-key-algorithms")))
            .collect::<io::Result<Vec<_>>>()?;
        if algorithms.is_empty() && !host_keys.is_empty() {
            // A server with several host keys may otherwise negotiate a type we were not given.
            for default in russh::Preferred::DEFAULT.key.iter() {
                if host_keys.iter().any(|k| same_family(&k.algorithm(), default)) {
                    algorithms.push(default.clone());
                }
            }
        }
        let mut preferred = russh::Preferred::DEFAULT.clone();
        preferred.cipher.to_mut().sort_by_key(|cipher| {
            use russh::cipher::{AES_128_GCM, AES_256_GCM};
            match *cipher {
                AES_128_GCM => 0,
                AES_256_GCM => 1,
                _ => 2,
            }
        });
        if !algorithms.is_empty() {
            preferred.key = Cow::Owned(algorithms);
        }
        let config = client::Config {
            client_id: russh::SshId::Standard(Cow::Borrowed("SSH-2.0-OpenSSH_9.9")),
            preferred,
            window_size: 1 << 20,
            channel_buffer_size: 32,
            nodelay: true,
            ..Default::default()
        };
        Ok(Self {
            key,
            host_keys: host_keys.into(),
            config: Arc::new(config),
            pool: Pool::default(),
        })
    }
}

fn same_family(a: &Algorithm, b: &Algorithm) -> bool {
    match (a, b) {
        (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
        _ => a == b,
    }
}

fn parse_public(text: &str) -> io::Result<PublicKey> {
    let text = text.trim();
    // authorized_keys / known_hosts style "type base64 [comment]", or the bare base64 blob.
    PublicKey::from_openssh(text)
        .or_else(|_| {
            let fields: Vec<&str> = text.split_whitespace().collect();
            let blob = fields.iter().find(|f| f.starts_with("AAAA")).ok_or(())?;
            russh::keys::parse_public_key_base64(blob).map_err(|_| ())
        })
        .map_err(|_| invalid("invalid SSH host-key"))
}

fn load_key(text: &str, passphrase: Option<&str>) -> io::Result<PrivateKey> {
    let owned;
    let pem = if text.contains("-----BEGIN") {
        text
    } else {
        let path = text.trim();
        let path = match path.strip_prefix("~/") {
            Some(rest) => std::env::var("HOME").map(|h| format!("{h}/{rest}")).unwrap_or_else(|_| path.into()),
            None => path.into(),
        };
        owned = std::fs::read_to_string(&path).map_err(|_| invalid("unreadable SSH private-key file"))?;
        &owned
    };
    russh::keys::decode_secret_key(pem, passphrase).map_err(|e| match e {
        russh::keys::Error::KeyIsEncrypted => invalid("SSH private-key needs private-key-passphrase"),
        _ => invalid("invalid SSH private-key or passphrase"),
    })
}

struct Handler {
    host_keys: Arc<[PublicKey]>,
}

impl client::Handler for Handler {
    type Error = russh::Error;
    async fn check_server_key(&mut self, key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        if self.host_keys.is_empty() {
            return Ok(true);
        }
        Ok(match key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => {
                self.host_keys.iter().any(|k| k.key_data() == key.key_data())
            }
            russh::keys::PublicKeyOrCertificate::Certificate(_) => false,
        })
    }
}

struct Session {
    handle: client::Handle<Handler>,
    /// Open channels, or `CLOSED` once the reaper took the session down.
    active: AtomicUsize,
    last: Mutex<Instant>,
    idle: Notify,
}

impl Session {
    fn acquire(&self) -> bool {
        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n != CLOSED).then_some(n + 1))
            .is_ok()
    }
    fn release(&self) {
        *self.last.lock().unwrap() = Instant::now();
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle.notify_one();
        }
    }
    fn quiet_for(&self) -> Duration {
        self.last.lock().unwrap().elapsed()
    }
}

struct Lease(Arc<Session>);
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.release();
    }
}

async fn reaper(session: Weak<Session>) {
    loop {
        let Some(s) = session.upgrade() else { return };
        if s.handle.is_closed() {
            return;
        }
        let busy = s.active.load(Ordering::Acquire) != 0;
        let wait = IDLE_CLOSE.saturating_sub(s.quiet_for());
        if !busy && wait.is_zero() {
            if s.active.compare_exchange(0, CLOSED, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                let _ = s.handle.disconnect(Disconnect::ByApplication, "", "").await;
                return;
            }
            continue;
        }
        // Hold no strong reference while sleeping, so a dropped session ends this task.
        let notified = async {
            let s = s;
            if busy {
                s.idle.notified().await;
            } else {
                tokio::select! {
                    _ = s.idle.notified() => {},
                    _ = tokio::time::sleep(wait) => {},
                }
            }
        };
        notified.await;
    }
}

type CachedSession = (u64, Arc<Session>);

#[derive(Default)]
pub struct Pool {
    slot: tokio::sync::Mutex<Option<CachedSession>>,
    #[cfg(test)]
    pub(crate) handshakes: AtomicUsize,
}

impl Pool {
    async fn fresh(&self, plan: &Plan, user: &str, password: Option<&str>, wire: BoxStream) -> io::Result<Arc<Session>> {
        #[cfg(test)]
        self.handshakes.fetch_add(1, Ordering::Relaxed);
        let handler = Handler { host_keys: plan.host_keys.clone() };
        let mut handle = client::connect_stream(plan.config.clone(), wire, handler)
            .await
            .map_err(|e| match e {
                russh::Error::UnknownKey => invalid("SSH host key mismatch"),
                e => io::Error::other(format!("SSH handshake failed: {e}")),
            })?;
        let mut ok = false;
        if let Some(key) = &plan.key {
            let hash = key.algorithm().is_rsa().then_some(HashAlg::Sha256);
            ok = handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key.clone(), hash))
                .await
                .map_err(|e| io::Error::other(format!("SSH auth failed: {e}")))?
                .success();
        }
        if !ok {
            if let Some(password) = password.filter(|p| !p.is_empty()) {
                ok = handle
                    .authenticate_password(user, password)
                    .await
                    .map_err(|e| io::Error::other(format!("SSH auth failed: {e}")))?
                    .success();
            }
        }
        if !ok {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SSH authentication rejected"));
        }
        let session = Arc::new(Session {
            handle,
            active: AtomicUsize::new(0),
            last: Mutex::new(Instant::now()),
            idle: Notify::new(),
        });
        tokio::spawn(reaper(Arc::downgrade(&session)));
        Ok(session)
    }

    fn usable(slot: &Option<CachedSession>, network: u64) -> Option<Arc<Session>> {
        let (epoch, session) = slot.as_ref()?;
        (*epoch == network && !session.handle.is_closed() && session.active.load(Ordering::Acquire) != CLOSED)
            .then(|| session.clone())
    }

    async fn cached(&self) -> Option<Arc<Session>> {
        let slot = self.slot.lock().await;
        Self::usable(&slot, crate::dns::network_epoch())
    }

    async fn forget(&self, dead: &Arc<Session>) {
        let mut slot = self.slot.lock().await;
        if slot.as_ref().is_some_and(|(_, s)| Arc::ptr_eq(s, dead)) {
            *slot = None;
        }
    }
}

async fn open(s: &Session, host: &str, port: u16, probe: bool) -> Result<russh::Channel<client::Msg>, russh::Error> {
    let open = timeout(OPEN_TIMEOUT, s.handle.channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0));
    if !probe {
        return open.await?;
    }
    // NAT drops leave no FIN; a dead reused connection is noticed by its silence.
    tokio::pin!(open);
    tokio::select! {
        r = &mut open => r?,
        alive = timeout(PROBE_TIMEOUT, s.handle.send_ping()) => match alive {
            Ok(Ok(())) => open.await?,
            _ => Err(russh::Error::Disconnect),
        },
    }
}

/// Whether a failed channel open says the connection is unusable (rather than the target).
/// A slow open is the target's problem (the server confirms after reaching it); tearing the
/// connection down would also cut every other flow on it. Dead connections show up as a
/// failed probe, a closed session or a send error instead.
fn connection_failed(e: &russh::Error) -> bool {
    !matches!(e, russh::Error::ChannelOpenFailure(_) | russh::Error::Elapsed(_))
}

fn open_error(e: russh::Error) -> io::Error {
    match e {
        russh::Error::ChannelOpenFailure(_) => io::Error::new(io::ErrorKind::ConnectionRefused, "SSH server could not reach target"),
        russh::Error::Elapsed(_) => io::Error::new(io::ErrorKind::TimedOut, "SSH channel open timed out"),
        e => io::Error::other(format!("SSH channel failed: {e}")),
    }
}

async fn start<F: Future<Output = io::Result<BoxStream>>>(
    pool: &Pool,
    plan: &Plan,
    user: &str,
    password: Option<&str>,
    connect: F,
) -> io::Result<Arc<Session>> {
    let mut slot = pool.slot.lock().await;
    let network = crate::dns::network_epoch();
    if let Some(s) = Pool::usable(&slot, network) {
        // Another flow finished the handshake while this one waited for the lock.
        return Ok(s);
    }
    let s = timeout(HANDSHAKE_TIMEOUT, async {
        pool.fresh(plan, user, password, connect.await?).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SSH handshake timed out"))??;
    if network == crate::dns::network_epoch() {
        *slot = Some((network, s.clone()));
    }
    Ok(s)
}

/// Relays one TCP flow through a `direct-tcpip` channel.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay<F>(
    mut client: crate::observe::Metered,
    plan: &Plan,
    user: &str,
    password: Option<&str>,
    dst: SocketAddrV4,
    hostname: Option<&str>,
    chained: bool,
    connect: F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<BoxStream>>,
{
    let host = hostname.filter(|h| !h.is_empty()).map_or_else(|| dst.ip().to_string(), str::to_owned);
    let port = dst.port();
    // A connection carried by this flow's dialer hop ends with the hop, so it is not shared.
    let isolated = Pool::default();
    let pool = if chained { &isolated } else { &plan.pool };
    let mut connect = Some(connect);
    let (channel, lease) = loop {
        let (session, reused) = match pool.cached().await {
            Some(s) => (s, true),
            None => {
                let connect = connect.take().ok_or(invalid("SSH connection lost"))?;
                (start(pool, plan, user, password, connect).await?, false)
            }
        };
        if !session.acquire() {
            pool.forget(&session).await;
            continue;
        }
        let lease = Lease(session.clone());
        let probe = reused && session.quiet_for() >= PROBE_AFTER;
        match open(&session, &host, port, probe).await {
            Ok(channel) => break (channel, lease),
            Err(e) if connection_failed(&e) && connect.is_some() => {
                drop(lease);
                pool.forget(&session).await;
                let _ = session.handle.disconnect(Disconnect::ByApplication, "", "").await;
            }
            Err(e) => return Err(open_error(e)),
        }
    };
    let mut stream = channel.into_stream();
    let result = tokio::io::copy_bidirectional(&mut client, &mut stream).await.map(|_| ());
    drop(stream);
    drop(lease);
    result
}

#[cfg(test)]
#[path = "ssh_tests.rs"]
mod tests;
