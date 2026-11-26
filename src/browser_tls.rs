use crate::{config::invalid, record_tls::Switch, transport::BoxStream};
use meow_transport::{
    tls::{TlsConfig, TlsLayer},
    Stream, Transport,
};
use std::{
    io,
    pin::Pin,
    sync::{atomic::Ordering::Relaxed, Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// The transport only polls its inner socket through &mut. Mutex::get_mut avoids
// acquiring a runtime lock while satisfying the transport's Sync trait bound.
struct Inner(Mutex<BoxStream>);
impl AsyncRead for Inner {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.0.get_mut().unwrap()).poll_read(cx, buf)
    }
}
impl AsyncWrite for Inner {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.0.get_mut().unwrap()).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.0.get_mut().unwrap()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.0.get_mut().unwrap()).poll_shutdown(cx)
    }
}

pub(crate) struct Browser {
    pub config: TlsConfig,
    layer: TlsLayer,
}
impl Browser {
    pub fn new(config: TlsConfig) -> io::Result<Self> {
        let layer = TlsLayer::new(&config).map_err(io::Error::other)?;
        Ok(Self { config, layer })
    }
    pub async fn connect(
        &self,
        raw: BoxStream,
        switch: Option<Arc<Switch>>,
    ) -> io::Result<BoxStream> {
        let io = if self.config.reality.is_some() {
            Wire::Reality(
                self.layer
                    .connect(Box::new(Inner(Mutex::new(raw))))
                    .await
                    .map_err(io::Error::other)?,
            )
        } else {
            let tls = self
                .layer
                .connect_typed(raw)
                .await
                .map_err(|e| io::Error::other(e.into_transport()))?;
            if let Some(pin) = self.config.cert_pin {
                let cert = tls
                    .ssl()
                    .peer_certificate()
                    .ok_or(invalid("missing pinned certificate"))?
                    .to_der()
                    .map_err(io::Error::other)?;
                if ring::digest::digest(&ring::digest::SHA256, &cert).as_ref() != pin {
                    return Err(invalid("TLS leaf certificate pin mismatch"));
                }
            }
            Wire::Tls(tls)
        };
        Ok(Box::new(Connection {
            io,
            switch,
            raw_read: false,
            raw_write: false,
        }))
    }
}
enum Wire {
    Tls(tokio_boring::SslStream<BoxStream>),
    Reality(Box<dyn Stream>),
}
struct Connection {
    io: Wire,
    switch: Option<Arc<Switch>>,
    raw_read: bool,
    raw_write: bool,
}
impl Connection {
    fn writer(&mut self) -> io::Result<Pin<&mut (dyn AsyncWrite + Unpin)>> {
        let raw = self.switch.as_ref().is_some_and(|s| s.write.load(Relaxed));
        match &mut self.io {
            Wire::Reality(s) => {
                if raw && !self.raw_write {
                    if !meow_transport::enable_raw_write_passthrough(s.as_mut()) {
                        return Err(invalid("Vision raw write transition failed"));
                    }
                    self.raw_write = true;
                }
                Ok(Pin::new(s))
            }
            Wire::Tls(s) => {
                if raw {
                    Ok(Pin::new(s.get_mut()))
                } else {
                    Ok(Pin::new(s))
                }
            }
        }
    }
}
impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let raw = this.switch.as_ref().is_some_and(|s| s.read.load(Relaxed));
        match &mut this.io {
            Wire::Reality(s) => {
                if raw && !this.raw_read {
                    if !meow_transport::enable_raw_read_passthrough(s.as_mut()) {
                        return Poll::Ready(Err(invalid("Vision raw read transition failed")));
                    }
                    this.raw_read = true;
                }
                Pin::new(s).poll_read(cx, buf)
            }
            Wire::Tls(s) if raw && s.ssl().pending() == 0 => {
                Pin::new(s.get_mut()).poll_read(cx, buf)
            }
            Wire::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writer()?.poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer()?.poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer()?.poll_shutdown(cx)
    }
}
