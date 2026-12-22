// The application side of a tunnel on its own. The Go port covers it through
// naive_connection_test.go, over a relay.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Wake, Waker};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::*;
use crate::internal::net::base::{ERR_CONNECTION_RESET, ERR_IO_PENDING, OK};

#[derive(Default)]
struct Count(AtomicUsize);
impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
impl Count {
    fn get(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}
fn counter() -> (Arc<Count>, Waker) {
    let c = Arc::<Count>::default();
    (c.clone(), Waker::from(c))
}

fn data(p: Option<Pulled>) -> Vec<u8> {
    match p {
        Some(Pulled::Data(b)) => b,
        _ => panic!("no data"),
    }
}

#[tokio::test]
async fn test_client_socket_upload() {
    let (closed, on_close) = counter();
    let socket = ClientSocket::new(on_close);
    let mut app = socket.application_side(None);
    let (pulled, resume) = counter();
    assert!(socket.pull(&resume).is_none());
    app.write_all(b"ab").await.unwrap();
    app.write_all(b"cd").await.unwrap();
    assert_eq!(pulled.get(), 1);
    assert_eq!(data(socket.pull(&resume)), b"abcd");

    // Writes accumulate up to the bound while a Push is outstanding.
    app.write_all(&vec![1; MAX_BUFFER_SIZE]).await.unwrap();
    assert!(timeout(Duration::from_millis(20), app.write(&[2])).await.is_err());
    assert_eq!(data(socket.pull(&resume)).len(), MAX_BUFFER_SIZE);
    app.write_all(&[2]).await.unwrap();

    // CloseWrite drains before FIN and returns once FIN has been sent.
    let shutdown = tokio::spawn(async move {
        let rv = app.shutdown().await;
        (app, rv)
    });
    tokio::task::yield_now().await;
    assert_eq!(data(socket.pull(&resume)), [2]);
    assert!(matches!(socket.pull(&resume), Some(Pulled::Fin)));
    assert!(!shutdown.is_finished());
    socket.finish_write(OK);
    let (mut app, rv) = shutdown.await.unwrap();
    rv.unwrap();
    assert!(app.write(b"after FIN").await.is_err());
    assert_eq!(closed.get(), 0);
    drop(app);
    assert_eq!(closed.get(), 1);
}

#[tokio::test]
async fn test_client_socket_download() {
    let socket = ClientSocket::new(counter().1);
    let mut app = socket.application_side(None);
    let (pushed, resume) = counter();
    assert_eq!(socket.push(b"abc", &resume), ERR_IO_PENDING);
    let mut b = [0; 2];
    app.read_exact(&mut b).await.unwrap();
    // A short read keeps the block.
    assert_eq!((&b, pushed.get()), (b"ab", 0));
    app.read_exact(&mut b[..1]).await.unwrap();
    assert_eq!((b[0], pushed.get()), (b'c', 1));
    socket.disconnect(OK);
    assert_eq!(app.read(&mut b).await.unwrap(), 0);
    assert!(app.write(b"x").await.is_err());

    let socket = ClientSocket::new(counter().1);
    let mut app = socket.application_side(None);
    socket.disconnect(ERR_CONNECTION_RESET);
    assert!(app.read(&mut b).await.unwrap_err().to_string().contains("ERR_CONNECTION_RESET"));
    assert_eq!(socket.push(b"abc", &resume), ERR_CONNECTION_RESET);
}

#[tokio::test]
async fn test_client_socket_drop_with_pending_writes() {
    let (closed, on_close) = counter();
    let socket = ClientSocket::new(on_close);
    let mut app = socket.application_side(None);
    app.write_all(b"last").await.unwrap();
    drop(app);
    // The Pull owns the remaining drain, then reports the local close.
    let (_, resume) = counter();
    assert_eq!(data(socket.pull(&resume)), b"last");
    assert!(matches!(socket.pull(&resume), Some(Pulled::Err(ERR_CLOSED))));
    assert_eq!(socket.push(b"abc", &resume), ERR_CLOSED);
    assert_eq!(closed.get(), 0);
}
