// Rust-only file: whole connections of SslClientSocketImpl, with the Chromium certificate
// verifier and naive's own configuration, to servers in other processes.

use std::rc::Rc;

use tokio::io::AsyncReadExt;

use super::*;
use crate::internal::base::{SingleThreadTaskExecutor, SingleThreadTaskRunner};
use crate::internal::net::base::*;
use crate::internal::net::cert;

fn on_sequence<Fut: std::future::Future<Output = ()> + 'static>(f: impl FnOnce(Rc<SingleThreadTaskRunner>) -> Fut) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let executor = SingleThreadTaskExecutor::new();
    let runner = executor.task_runner();
    let test = f(runner.clone());
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        let join = tokio::task::spawn_local(async move { executor.run().await });
        test.await;
        runner.stop();
        join.await.unwrap();
    });
}

/// Waits for an operation which takes a completion callback.
async fn wait(start: impl FnOnce(CompletionOnceCallback) -> i32) -> i32 {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let rv = start(Box::new(move |rv| {
        let _ = tx.send(rv);
    }));
    if rv != ERR_IO_PENDING {
        return rv;
    }
    let result = tokio::time::timeout(std::time::Duration::from_secs(20), rx);
    result.await.expect("timeout").expect("the callback was dropped")
}

/// What ConnectJobParamsFactory and SSLConnectJob ask for.
fn proxy_config(context: &NativeClientContext, alpn: &str) -> SocketConfig {
    SocketConfig {
        alpn_protos: alpn.split_whitespace().map(str::to_string).collect(),
        application_settings: [("h2".to_string(), Vec::new())].into(),
        trust_anchor_ids: context.select_all_trust_anchor_ids(),
        ..Default::default()
    }
}

/// Two connections to each server, so that the second can resume.
///
/// TLS_INTEROP is a list of `echo|http host port server-name roots error`, separated by commas.
/// `roots` is a file of trusted certificates, or - for the Chrome Root Store. `error` is the net
/// error to expect from the handshake, 0 for none. An echo server returns what it receives (see
/// `testdata/goserver` in boringssl/ssl), an http one is asked for `/`. TLS_INTEROP_ALPN replaces
/// the protocols which are offered.
#[test]
#[ignore]
fn test_external_server() {
    let targets = std::env::var("TLS_INTEROP").expect("TLS_INTEROP is not set");
    let alpn = std::env::var("TLS_INTEROP_ALPN").unwrap_or_else(|_| "h2 http/1.1".to_string());
    on_sequence(|runner| async move {
        let mut failures = 0;
        for target in targets.split(',') {
            let fields: Vec<&str> = target.split_whitespace().collect();
            let [mode, host, port, name, roots, want] = fields[..] else { panic!("bad target {target:?}") };
            let roots = (roots != "-").then(|| std::fs::read(roots).unwrap());
            let verifier = cert::Verifier::new(roots.as_deref()).unwrap();
            let context = NativeClientContext::new(&runner, Some(new_naive_config_service()), Some(verifier));
            let config = proxy_config(&context, &alpn);
            for i in 0..2 {
                let c = external_socket(&context, &format!("{host}:{port}"), name, &config).await;
                let result = external_connection(&c, mode, name).await;
                let rv = result.as_ref().map_or_else(|(rv, _)| *rv, |_| 0);
                failures += (rv.to_string() != want) as usize;
                println!("{name}:{port} #{i} {}", result.unwrap_or_else(|(rv, err)| format!("error {rv} {err}")));
            }
        }
        assert_eq!(failures, 0);
    });
}

async fn external_socket(
    context: &Rc<NativeClientContext>,
    addr: &str,
    name: &str,
    config: &SocketConfig,
) -> Rc<SslClientSocketImpl> {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let (local_addr, remote_addr) = (stream.local_addr().ok(), stream.peer_addr().ok());
    let conn = HostConn { local_addr, remote_addr, ..HostConn::new(stream) };
    context.create_ssl_client_socket(conn, HostPortPair { host: name.to_string(), port: 443 }, config.clone())
}

async fn external_connection(c: &Rc<SslClientSocketImpl>, mode: &str, name: &str) -> Result<String, (i32, String)> {
    let check = |rv: i32| if rv < 0 { Err((rv, c.handshake_error().unwrap_or_default())) } else { Ok(rv as usize) };
    check(wait(|callback| c.connect(callback)).await)?;
    assert!(c.is_connected());

    let data: Vec<u8> = if mode == "echo" {
        (0..300_000u32).map(|i| (i * 7 >> 3) as u8).collect()
    } else {
        format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n").into_bytes()
    };
    let answered = tokio::sync::Notify::new();
    // Both directions at once, or the echo server would stop reading.
    let write = async {
        let mut sent = 0;
        while sent < data.len() {
            let part = IOBuffer::from_slice(&data[sent..data.len().min(sent + 40_000)]);
            sent += check(wait(|callback| c.write_async(part, callback)).await)?;
        }
        if mode == "echo" {
            // Like SSL_shutdown, this does nothing in False Start until the handshake is complete.
            answered.notified().await;
            check(wait(|callback| c.close_write_async(callback)).await)?;
        }
        Ok(())
    };
    let read = async {
        let mut got = Vec::new();
        loop {
            let buf = IOBuffer::new(20_000);
            match wait(|callback| c.read_async(buf.clone(), callback)).await {
                0 => return Ok(got),
                // Some web servers leave out the close_notify.
                rv if rv < 0 && mode == "http" && !got.is_empty() => return Ok(got),
                rv => {
                    let n = check(rv)?;
                    buf.with(|buf| got.extend(&buf[..n]));
                }
            }
            answered.notify_one();
        }
    };
    let ((), got) = tokio::try_join!(write, read)?;
    if mode == "echo" {
        assert!(got == data, "the server echoed other data");
    } else {
        assert!(got.starts_with(b"HTTP/1."), "not an HTTP response");
    }
    let mut info = Info::default();
    assert!(c.get_ssl_info(&mut info));
    let summary = c.with_tls(|tls| {
        format!(
            "ok version={:04x} suite={:04x} group={:04x} sig={:04x} alpn={:?} resumed={} false_start={} received={}",
            tls.version(),
            tls.cipher_suite(),
            tls.group_id(),
            tls.peer_signature_algorithm(),
            c.negotiated_protocol(),
            tls.did_resume(),
            c.false_start.get(),
            got.len(),
        )
    });
    c.close();
    assert!(!c.is_connected());
    Ok(summary)
}

/// Encrypted ClientHello as SSLConnectJob uses it: accepted, rejected for an outdated
/// configuration, and accepted with the retry configurations of the rejection.
///
/// TLS_INTEROP_ECH is a list of `host port good-list stale-list roots`, separated by commas, for
/// `testdata/goserver -ech`. The certificate has to be valid for its public name as well.
#[test]
#[ignore]
fn test_external_ech() {
    let targets = std::env::var("TLS_INTEROP_ECH").expect("TLS_INTEROP_ECH is not set");
    let hex = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    on_sequence(|runner| async move {
        for target in targets.split(',') {
            let fields: Vec<&str> = target.split_whitespace().collect();
            let [host, port, good, stale, roots] = fields[..] else { panic!("bad target {target:?}") };
            let addr = format!("{host}:{port}");
            let verifier = cert::Verifier::new(Some(&std::fs::read(roots).unwrap())).unwrap();
            let context = NativeClientContext::new(&runner, Some(new_naive_config_service()), Some(verifier));
            let mut config = proxy_config(&context, "h2 http/1.1");

            config.ech_config_list = hex(stale);
            let c = external_socket(&context, &addr, "interop.test", &config).await;
            assert_eq!(wait(|callback| c.connect(callback)).await, ERR_ECH_NOT_NEGOTIATED);
            let retry_configs = c.get_ech_retry_configs();
            assert_eq!(retry_configs, hex(good));
            c.close();

            for resumed in [false, true] {
                config.ech_config_list = retry_configs.clone();
                let c = external_socket(&context, &addr, "interop.test", &config).await;
                let summary = external_connection(&c, "echo", "interop.test").await.unwrap();
                assert!(summary.contains(&format!("resumed={resumed}")), "{summary}");
                println!("ech {addr} {summary}");
            }
        }
    });
}

/// Prints TLS_HELLO_COUNT ClientHello messages for the server TLS_HELLO_NAME in hex, each of a
/// new client like `capturehello` of naiveproxy-go does.
#[test]
#[ignore]
fn test_print_client_hello() {
    let count: usize = std::env::var("TLS_HELLO_COUNT").expect("TLS_HELLO_COUNT is not set").parse().unwrap();
    let name = std::env::var("TLS_HELLO_NAME").expect("TLS_HELLO_NAME is not set");
    on_sequence(|runner| async move {
        for _ in 0..count {
            let verifier = cert::Verifier::new(None).unwrap();
            let context = NativeClientContext::new(&runner, Some(new_naive_config_service()), Some(verifier));
            let (ours, mut theirs) = tokio::io::duplex(1 << 16);
            let host_and_port = HostPortPair { host: name.clone(), port: 443 };
            let config = proxy_config(&context, "h2 http/1.1");
            let c = context.create_ssl_client_socket(HostConn::new(ours), host_and_port, config);
            assert_eq!(c.connect(Box::new(|_| {})), ERR_IO_PENDING);
            let mut header = [0; 5];
            theirs.read_exact(&mut header).await.unwrap();
            assert_eq!(header[..3], [22, 3, 1]);
            let mut hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
            theirs.read_exact(&mut hello).await.unwrap();
            println!("HELLO {}", hello.iter().map(|b| format!("{b:02x}")).collect::<String>());
            c.close();
        }
    });
}
