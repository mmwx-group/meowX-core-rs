use super::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[tokio::test]
async fn measures_local_download_and_upload_through_the_selected_node() -> io::Result<()> {
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let tap = TcpListener::bind(("127.0.0.1", 0)).await?;
    let cfg = crate::config::Config::parse(&serde_json::to_vec(
        &json!({"proxies":[{"name":"only","type":"http","server":"127.0.0.1","port":tap.local_addr()?.port()}],"rules":["MATCH,REJECT"]}),
    )?)?;
    let route = Route {
        cfg: Arc::new(cfg),
        target: Target::Proxy(0),
    };
    let plan = Plan::paths(
        "http://source.invalid",
        "local".into(),
        "/latency",
        "/download",
        Some(("/upload", 32768)),
    )?;
    let counts = Arc::new([AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)]);
    let stats = counts.clone();
    let srv = tokio::spawn(async move {
        while let Ok((s, _)) = tap.accept().await {
            let stats = stats.clone();
            tokio::spawn(async move {
                let mut conn = BufReader::new(s);
                let mut line = String::new();
                conn.read_line(&mut line).await?;
                assert_eq!(line, "CONNECT source.invalid:80 HTTP/1.1\r\n");
                loop {
                    line.clear();
                    if conn.read_line(&mut line).await? == 0 || line == "\r\n" {
                        break;
                    }
                }
                conn.get_mut().write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                loop {
                    line.clear();
                    if conn.read_line(&mut line).await? == 0 {
                        break;
                    }
                    let idx = if line.starts_with("GET /latency ") {
                        0
                    } else if line.starts_with("GET /download ") {
                        1
                    } else if line.starts_with("POST /upload ") {
                        2
                    } else {
                        return Err(invalid("unexpected request"));
                    };
                    let mut size = 0;
                    loop {
                        line.clear();
                        if conn.read_line(&mut line).await? == 0 {
                            return Ok(());
                        }
                        if line == "\r\n" {
                            break;
                        }
                        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            size = n.trim().parse().unwrap();
                        }
                    }
                    let mut data = vec![0; size];
                    conn.read_exact(&mut data).await?;
                    if idx == 2 {
                        assert_eq!(size, 32768);
                    }
                    stats[idx].fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(6)).await;
                    let len = if idx == 1 { 16384 } else { 1 };
                    conn.get_mut()
                        .write_all(
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").as_bytes(),
                        )
                        .await?;
                    conn.get_mut().write_all(&vec![7; len]).await?;
                }
                Ok::<(), io::Error>(())
            });
        }
    });
    let id = {
        let mut state = RUN.lock().unwrap();
        state.id += 1;
        state.progress = json!({"phase":"preparing","uploadSamples":[],"downloadSamples":[]});
        state.id
    };
    measure(
        id,
        route,
        plan,
        2,
        Window {
            duration: Duration::from_millis(1100),
            warm: Duration::from_millis(250),
        },
    )
    .await?;
    let reported = status();
    assert_eq!(reported["phase"], "done");
    for k in [
        "downloadMbps",
        "uploadMbps",
        "downloadPeakMbps",
        "uploadPeakMbps",
    ] {
        assert!(reported[k].as_f64().is_some_and(|n| n > 0.));
    }
    assert!(reported["bytesUsed"].as_u64().unwrap() > 65536);
    assert_eq!(counts[0].load(Ordering::Relaxed), 6);
    assert!(counts[1..].iter().all(|n| n.load(Ordering::Relaxed) > 2));
    srv.abort();
    Ok(())
}
