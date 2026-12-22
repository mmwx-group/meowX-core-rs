// Rust counterpart of naiveproxy-go e610e492 transport.go and of the listener
// setup in naive_proxy_bin.cc. See LICENSE.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::mpsc;
use tokio::task::LocalSet;

use crate::client::{Dial, Tls};
use crate::internal::base::SingleThreadTaskExecutor;
use crate::internal::net::base::{direct_proxy_chain, EchMode};
use crate::internal::net::tools::naive;
use crate::internal::net::{http, http3, socket, ssl};

pub use crate::internal::net::base::{
    error_to_string, is_certificate_error, map_system_error, HostConn, HostPortPair, NetError,
};
pub use crate::internal::net::{base as net_base, http3 as net_http3, socket as net_socket};
pub use crate::internal::quiche::quic::core::{HostDatagram, HostDatagramConn};

/// What the embedder supplies for one proxy: the connection to it.
/// A tunnel destination never reaches the host. It lives on the network
/// thread, so none of it has to be Send.
pub struct Host {
    pub network: socket::Network,
    /// Required for [`Protocol::Quic`](crate::Protocol).
    pub datagram: Option<http3::Network>,
}

type LocalTask = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()>>> + Send>;

/// All clients share one network thread. Each client is a separate network
/// sequence on it, as a Go client is a goroutine of its own. The thread ends
/// after its last client has shut down.
#[derive(Clone)]
pub(crate) struct NetworkThread(Arc<mpsc::UnboundedSender<LocalTask>>);

impl NetworkThread {
    pub(crate) fn acquire() -> io::Result<NetworkThread> {
        static THREAD: Mutex<Weak<mpsc::UnboundedSender<LocalTask>>> = Mutex::new(Weak::new());
        let mut thread = THREAD.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(running) = thread.upgrade() {
            return Ok(NetworkThread(running));
        }
        let (tasks, mut requests) = mpsc::unbounded_channel::<LocalTask>();
        let (started, ready) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new().name("meow-naive-net".into()).spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(runtime) => runtime,
                Err(err) => {
                    let _ = started.send(Err(err));
                    return;
                }
            };
            let _ = started.send(Ok(()));
            let local = LocalSet::new();
            local.spawn_local(async move {
                while let Some(task) = requests.recv().await {
                    tokio::task::spawn_local(task());
                }
            });
            // Returns when every client has finished its shutdown.
            runtime.block_on(local);
        })?;
        ready.recv().map_err(io::Error::other)??;
        let running = Arc::new(tasks);
        *thread = Arc::downgrade(&running);
        Ok(NetworkThread(running))
    }

    pub(crate) fn spawn(&self, task: LocalTask) {
        let _ = self.0.send(task);
    }
}

/// Runs one client until its handle is dropped.
pub(crate) async fn run_proxy(
    settings: naive::Config,
    tls: Option<Tls>,
    host: Host,
    mut requests: mpsc::UnboundedReceiver<Dial>,
) {
    let executor = SingleThreadTaskExecutor::new();
    let context = http::NetworkSessionContext {
        runner: executor.task_runner(),
        client_socket_factory: http::new_client_socket_factory(host.network, host.datagram),
        proxy_delegate: None,
        chain: direct_proxy_chain(),
        origins_to_force_quic_on: Default::default(),
        cert_verifier: tls.as_ref().and_then(Tls::verifier),
        ssl_config_service: tls
            .filter(|tls| tls.ech)
            .map(|_| ssl::new_naive_config_service_with_ech_mode(EchMode::EchStrict)),
    };
    let proxy = naive::new_proxy(&settings, context);
    let sequence = tokio::task::spawn_local(async move { executor.run().await });
    while let Some(Dial { endpoint, canceled, done }) = requests.recv().await {
        proxy.dial(
            endpoint,
            async move {
                let _ = canceled.await;
            },
            Box::new(move |result| {
                let _ = done.send(result);
            }),
        );
    }
    proxy.close();
    let _ = sequence.await;
}
