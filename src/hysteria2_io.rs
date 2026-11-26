//! Keep each QUIC socket and its connection driver on one reactor. Two active
//! endpoints can use separate workers. The last owner releases its worker.
use quinn::{AsyncTimer, AsyncUdpSocket, Runtime};
use std::{
    future::Future,
    io,
    net::UdpSocket,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    time::Instant,
};
use tokio::{runtime::Handle, sync::oneshot};

#[derive(Debug)]
pub(super) struct IoWorker {
    pub(super) handle: Handle,
    _stop: oneshot::Sender<()>,
}
impl IoWorker {
    pub(super) fn acquire() -> io::Result<Arc<Self>> {
        static WORKERS: Mutex<[Weak<IoWorker>; 2]> = Mutex::new([Weak::new(), Weak::new()]);
        let mut workers = WORKERS.lock().unwrap_or_else(|e| e.into_inner());
        let slot = workers.iter_mut().min_by_key(|s| s.strong_count()).unwrap();
        if let Some(lane) = slot.upgrade() {
            return Ok(lane);
        }
        let lane = Arc::new(Self::start()?);
        *slot = Arc::downgrade(&lane);
        Ok(lane)
    }

    fn start() -> io::Result<Self> {
        let (stop, wait) = oneshot::channel();
        let (started, ready) = std::sync::mpsc::sync_channel(1);
        // Create and destroy the runtime on its worker, including startup errors.
        std::thread::Builder::new()
            .name("meow-hy2-io".into())
            .spawn(move || {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => {
                        if started.send(Ok(runtime.handle().clone())).is_ok() {
                            let _ = runtime.block_on(wait);
                        }
                    }
                    Err(err) => {
                        let _ = started.send(Err(err));
                    }
                }
            })?;
        Ok(Self {
            handle: ready.recv().map_err(io::Error::other)??,
            _stop: stop,
        })
    }
}
impl Runtime for IoWorker {
    fn spawn(&self, task: Pin<Box<dyn Future<Output = ()> + Send>>) {
        self.handle.spawn(task);
    }
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn AsyncTimer>> {
        let _entered = self.handle.enter();
        quinn::TokioRuntime.new_timer(at)
    }
    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let _entered = self.handle.enter();
        quinn::TokioRuntime.wrap_udp_socket(socket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn dropping_the_last_owner_stops_its_runtime() {
        let worker = IoWorker::start().unwrap();
        let task = worker.handle.spawn(std::future::pending::<()>());
        drop(worker);
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .unwrap();
        assert!(result.unwrap_err().is_cancelled());
    }
}
