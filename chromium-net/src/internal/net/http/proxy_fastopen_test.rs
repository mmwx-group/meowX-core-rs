// Rust translation of naiveproxy-go e610e492 internal/net/http/proxy_fastopen_test.go.
//
// The h3 cases are in quic_proxy_client_socket_test.rs. A socket
// refused after Fast Open reports one error, the cause, where Go joins it with
// ERR_SOCKET_NOT_CONNECTED (see fastopen.rs).

use std::cell::Cell;
use std::rc::Rc;

use super::proxy_client_socket_test::{
    endpoint, inline_runner, new_spdy_socket, read_now, test_proxy, write_now, TestDelegate,
    TestStream,
};
use crate::internal::net::base::{self, AsyncStream, IOBuffer, StreamSocket};
use crate::internal::testutil::result_cell;

#[test]
fn test_fast_open_pending_and_late_io() {
    // name, transport error, pending read, late read, late write
    for (name, transport_error, pending, late_read, late_write) in [
        // The end of the stream is Go's io.EOF.
        (
            "h2-reset",
            base::ERR_HTTP2_SERVER_REFUSED_STREAM,
            0,
            0,
            base::ERR_SOCKET_NOT_CONNECTED,
        ),
        (
            "h2-refusal",
            base::OK,
            base::ERR_TUNNEL_CONNECTION_FAILED,
            base::ERR_TUNNEL_CONNECTION_FAILED,
            base::ERR_TUNNEL_CONNECTION_FAILED,
        ),
    ] {
        let st = TestStream::new();
        let client = test_proxy(&inline_runner(), &TestDelegate::fast_open());
        let conn = st.connect(&client, endpoint()).expect("Fast Open");
        let (result, cb) = result_cell();
        assert_eq!(
            conn.read_async(IOBuffer::new(1), cb),
            base::ERR_IO_PENDING,
            "{name}"
        );
        if transport_error != base::OK {
            st.deliver_error(transport_error);
        } else {
            st.deliver_headers(&[(":status", "403")]);
        }
        assert_eq!(result.get(), Some(pending), "{name}: pending callback");
        assert_eq!(read_now(&*conn, 1), late_read, "{name}: late Read");
        assert_eq!(write_now(&*conn, b"late"), late_write, "{name}: late Write");
        assert!(st.written.borrow().is_empty(), "{name}");
        conn.close();
    }
}

// The QUIC half of the Go test is in quic_proxy_client_socket_test.rs.
// ReadHeadersPending is private:
// a value of false keeps the last callback from being taken for a stray one.
#[test]
fn test_fast_open_read_headers_optional() {
    let st = TestStream::new();
    let d = TestDelegate::fast_open();
    let client = test_proxy(&inline_runner(), &d);
    let h2 = new_spdy_socket(&client, &st);
    assert_eq!(st.run_connect(&h2), base::OK, "pending SPDY reply");
    assert!(h2.is_connected() && d.result.borrow().is_none());
    st.deliver_headers(&[(":status", "200")]);
    assert!(h2.is_connected(), "completed SPDY reply");
    assert_eq!(d.result.borrow().as_ref().unwrap().status_code, 200);
    // The first completion sets the contained bool to false. Another callback
    // still sees the optional, even though its value is false.
    st.deliver_headers(&[(":status", "407"), ("proxy-authenticate", "Basic")]);
    assert_eq!(d.result.borrow().as_ref().unwrap().status_code, 407);
    assert!(!h2.is_connected());
    assert_eq!(
        read_now(&*h2, 1),
        base::ERR_PROXY_AUTH_REQUESTED,
        "late SPDY authentication"
    );
}

// A stream can synchronously reenter the proxy socket during teardown.
#[test]
fn test_fast_open_reject_before_stream_close() {
    let st = TestStream::new();
    let client = test_proxy(&inline_runner(), &TestDelegate::fast_open());
    let conn = st.connect(&client, endpoint()).expect("Fast Open");
    let closes = Rc::new(Cell::new(0));
    let (c, reentered) = (closes.clone(), Rc::downgrade(&conn));
    st.on_close.replace(Some(Box::new(move || {
        c.set(c.get() + 1);
        let conn = reentered.upgrade().expect("the socket is closing");
        assert_eq!(read_now(&*conn, 4), base::ERR_TUNNEL_CONNECTION_FAILED);
        assert_eq!(
            write_now(&*conn, b"late"),
            base::ERR_TUNNEL_CONNECTION_FAILED
        );
    })));
    st.deliver_headers(&[(":status", "403")]);
    assert_eq!(
        closes.get(),
        0,
        "CONNECT refusal closed the stream before Disconnect"
    );
    conn.close();
    assert_eq!(closes.get(), 1);
    conn.close();
    assert_eq!(closes.get(), 1, "the stream was closed again");
}

// Go sets the initial states directly. The sockets get there by themselves
// here. A disconnected socket refuses to read, a closed one drains its stream.
#[test]
fn test_spdy_proxy_close_before_headers() {
    // Connecting: ReadReplyComplete, then Disconnected.
    let st = TestStream::new();
    let d = Rc::<TestDelegate>::default();
    let client = test_proxy(&inline_runner(), &d);
    let socket = new_spdy_socket(&client, &st);
    let (got, cb) = result_cell();
    assert_eq!(socket.connect(cb), base::ERR_IO_PENDING);
    st.headers_sent();
    assert_eq!(got.get(), None);
    st.deliver_error(base::ERR_HTTP2_SERVER_REFUSED_STREAM);
    assert_eq!(got.get(), Some(base::ERR_HTTP2_SERVER_REFUSED_STREAM));
    assert_eq!(read_now(&*socket, 1), base::ERR_SOCKET_NOT_CONNECTED);
    assert!(d.result.borrow().is_none());

    // Fast Open: Open, then Closed.
    let st = TestStream::new();
    let d = TestDelegate::fast_open();
    let client = test_proxy(&inline_runner(), &d);
    let socket = new_spdy_socket(&client, &st);
    assert_eq!(st.run_connect(&socket), base::OK);
    let (got, cb) = result_cell();
    assert_eq!(
        socket.read_async(IOBuffer::new(1), cb),
        base::ERR_IO_PENDING
    );
    st.deliver_error(base::ERR_HTTP2_SERVER_REFUSED_STREAM);
    assert_eq!(got.get(), Some(0));
    assert_eq!(read_now(&*socket, 1), 0);
    assert!(!socket.is_connected() && d.result.borrow().is_none());

    // Canceled: Open, then Disconnected.
    let st = TestStream::new();
    let d = TestDelegate::fast_open();
    let client = test_proxy(&inline_runner(), &d);
    let socket = new_spdy_socket(&client, &st);
    assert_eq!(st.run_connect(&socket), base::OK);
    let (got, cb) = result_cell();
    assert_eq!(
        socket.read_async(IOBuffer::new(1), cb),
        base::ERR_IO_PENDING
    );
    socket.close();
    assert_eq!(got.get(), None);
    assert_eq!(read_now(&*socket, 1), base::ERR_SOCKET_NOT_CONNECTED);
    assert!(!socket.is_connected() && d.result.borrow().is_none());
}
