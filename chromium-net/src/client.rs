// Rust counterpart of naiveproxy-go e610e492 client.go. See LICENSE.

use std::fmt;
use std::net::Ipv6Addr;
use std::rc::Rc;
use std::sync::{Mutex, OnceLock};

use tokio::sync::{mpsc, oneshot};

use crate::internal::net::base::{proxy_uri, HostPortPair, NetError, ERR_ABORTED, ERR_ADDRESS_INVALID};
use crate::internal::net::cert::Verifier;
use crate::internal::net::tools::naive;
use crate::transport::{Host, NetworkThread};

pub use crate::internal::net::socket::ConnectFailure;
pub use crate::internal::net::tools::naive::{DialError, TunnelStream};

/// The transport to the proxy. QUIC carries HTTP/3 over a connected UDP socket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Protocol {
    #[default]
    Https,
    Http,
    Quic,
}

/// How the certificate of an HTTPS or QUIC proxy is judged.
#[derive(Clone)]
pub enum Trust {
    /// The compiled Chrome Root Store and these additional roots (PEM or DER).
    ChromeRoots(Vec<Vec<u8>>),
    /// A PEM bundle that replaces the Chrome Root Store. Go: RootCAs.
    Roots(Vec<u8>),
    /// The SHA-256 of the leaf certificate instead of its chain and name.
    Pinned([u8; 32]),
    /// Any certificate.
    Unverified,
}

impl Default for Trust {
    fn default() -> Trust {
        Trust::ChromeRoots(Vec::new())
    }
}

impl Trust {
    fn verifier(&self) -> Result<Rc<Verifier>, &'static str> {
        match self {
            Trust::ChromeRoots(additional) => Verifier::with_additional_roots(additional),
            Trust::Roots(roots) => Verifier::new(Some(roots)),
            Trust::Pinned(leaf) => Verifier::leaf_only(Some(*leaf)),
            Trust::Unverified => Verifier::leaf_only(None),
        }
    }
}

/// Config describes a single proxy. Only `server_name` and `port` are
/// required. The host connects to the proxy (see [`Host`]), so the dial
/// address is not part of it.
#[derive(Clone, Default)]
pub struct Config {
    /// The proxy origin and certificate name, without a port.
    pub server_name: String,
    pub port: u16,
    /// Basic authentication without URL escaping.
    pub username: String,
    pub password: String,
    pub protocol: Protocol,

    /// The number of network partitions used in round-robin order. Zero uses
    /// one partition, which supports concurrent streams. More partitions
    /// weaken traffic analysis protection.
    pub insecure_concurrency: i32,
    /// Additional CONNECT headers separated by CRLF.
    pub extra_headers: String,

    /// Limits tunnel inactivity, in seconds. Zero selects 10 minutes (5 on
    /// Android). Cleanup runs once per minute.
    pub idle_timeout: i32,
    /// The HTTPS or QUIC partition lifetime in seconds. Zero selects 30
    /// minutes (10 on Android). Expired partitions rotate on their next use
    /// and keep existing streams with a shorter idle limit.
    pub tunnel_timeout: i32,

    /// HTTP ignores this field.
    pub trust: Trust,
    /// Whether the host's resolver supplies an ECHConfigList. HTTPS and QUIC
    /// then require ECH and cleartext HTTP is invalid. Otherwise the client
    /// keeps NaiveProxy's default ECH GREASE behavior.
    pub ech: bool,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // No credentials.
        f.debug_struct("Config")
            .field("server_name", &self.server_name)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

pub(crate) struct Dial {
    pub(crate) endpoint: crate::internal::url::SchemeHostPort,
    /// Resolves once the caller has stopped waiting.
    pub(crate) canceled: oneshot::Receiver<()>,
    pub(crate) done: oneshot::Sender<Result<TunnelStream, DialError>>,
}

type HostFactory = Box<dyn FnOnce() -> Host + Send>;

/// Client manages the sessions and tunnels for one proxy. Dropping it closes
/// all of them.
pub struct Client {
    tls: Option<Tls>,
    settings: naive::Config,
    host: Mutex<Option<HostFactory>>,
    proxy: OnceLock<Option<Running>>,
}

/// What the network thread needs to build its TLS context.
#[derive(Clone)]
pub(crate) struct Tls {
    trust: Trust,
    pub(crate) ech: bool,
}

impl Tls {
    pub(crate) fn verifier(&self) -> Option<Rc<Verifier>> {
        // Client::new has built the same verifier once.
        self.trust.verifier().ok()
    }
}

struct Running {
    dials: mpsc::UnboundedSender<Dial>,
    _thread: NetworkThread,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Client {
    /// Validates the proxy configuration without opening a socket. `host`
    /// runs on the network thread before the first dial.
    pub fn new(cfg: &Config, host: impl FnOnce() -> Host + Send + 'static) -> Result<Client, &'static str> {
        Ok(Client {
            settings: cfg.settings()?,
            tls: (cfg.protocol != Protocol::Http).then(|| Tls { trust: cfg.trust.clone(), ech: cfg.ech }),
            host: Mutex::new(Some(Box::new(host))),
            proxy: OnceLock::new(),
        })
    }

    /// Opens a TCP tunnel to a destination, which only the proxy resolves. A
    /// proxy may use port zero for a reserved CONNECT destination. Dropping
    /// the future cancels the dial. The error is a negative NetError.
    pub async fn dial(&self, host: &str, port: u16) -> Result<TunnelStream, DialError> {
        let endpoint = request_endpoint(host, port)?;
        let running = self.proxy.get_or_init(|| self.start_proxy()).as_ref().ok_or(ERR_ABORTED)?;
        let (_waiting, canceled) = oneshot::channel();
        let (done, result) = oneshot::channel();
        running.dials.send(Dial { endpoint, canceled, done }).map_err(|_| ERR_ABORTED)?;
        // The client closed if the sender is gone.
        result.await.unwrap_or(Err(ERR_ABORTED.into()))
    }

    /// The proxy shares one network context across its transient keys.
    fn start_proxy(&self) -> Option<Running> {
        let host = self.host.lock().unwrap_or_else(|e| e.into_inner()).take()?;
        let thread = NetworkThread::acquire().ok()?;
        let (dials, requests) = mpsc::unbounded_channel();
        let (settings, tls) = (self.settings.clone(), self.tls.clone());
        thread.spawn(Box::new(move || {
            Box::pin(crate::transport::run_proxy(settings, tls, host(), requests))
        }));
        Some(Running { dials, _thread: thread })
    }
}

impl Config {
    /// The checks of [`Client::new`], for a host that validates its
    /// configuration before it can supply a [`Host`].
    pub fn check(&self) -> Result<(), &'static str> {
        self.settings().map(|_| ())
    }

    fn settings(&self) -> Result<naive::Config, &'static str> {
        if self.protocol == Protocol::Http && self.ech {
            return Err("naive: ECH requires https or quic");
        }
        if self.port == 0 {
            return Err("naive: invalid server or port");
        }
        if !valid_host(&self.server_name) {
            return Err("naive: invalid server name");
        }
        let mut settings = naive::Config::new();
        settings.parse(&self.naive_options())?;
        if self.protocol != Protocol::Http {
            self.trust.verifier()?;
        }
        Ok(settings)
    }

    /// Converts the fields to the proxy URI accepted by NaiveConfig. parse
    /// applies the proxy defaults and positive-value checks.
    fn naive_options(&self) -> naive::Options {
        let scheme = match self.protocol {
            Protocol::Https => "https",
            Protocol::Http => "http",
            Protocol::Quic => "quic",
        };
        let address = HostPortPair { host: self.server_name.clone(), port: self.port };
        naive::Options {
            insecure_concurrency: self.insecure_concurrency,
            tunnel_timeout: self.tunnel_timeout,
            idle_timeout: self.idle_timeout,
            extra_headers: self.extra_headers.clone().into_bytes(),
            proxy: proxy_uri(scheme, &address, self.username.as_bytes(), self.password.as_bytes()),
        }
    }
}

fn valid_host(host: &str) -> bool {
    if host.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= 254
        && host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
}

fn request_endpoint(host: &str, port: u16) -> Result<crate::internal::url::SchemeHostPort, NetError> {
    // A literal with a zone does not parse.
    if host.len() > 255 || host.contains(':') && host.parse::<Ipv6Addr>().is_err() {
        return Err(ERR_ADDRESS_INVALID);
    }
    naive::request_endpoint(&HostPortPair { host: host.to_string(), port })
}
