//! 把一个文件下到本地：边下边写盘、边算 SHA-256，大小和摘要都对上才改成正式的名字。安卓电视的 App 内更新用
//! （老系统不认 Let's Encrypt 的证书，不能用系统网络库；整包放进内存对 1 GB 的盒子太重）。
//!
//! 动作 `meowDownload`：`start {url, path, sha256, size}` 立刻返回 → `status` 看进度 `{received, total, done, error}` → `cancel`。
use crate::{config::invalid, firewall};
use http_body_util::BodyExt;
use ring::digest::{Context, SHA256};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{task::AbortHandle, time::timeout};
use url::Url;

const IDLE: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Job {
    received: AtomicU64,
    total: AtomicU64,
    result: Mutex<Option<Result<(), String>>>,
}
static JOB: Mutex<Option<(Arc<Job>, AbortHandle)>> = Mutex::new(None);

async fn run(arg: &Value, job: &Job) -> io::Result<()> {
    let text = |k: &str| arg[k].as_str().unwrap_or_default();
    let mut url = Url::parse(text("url")).map_err(|_| invalid("无效的下载地址"))?;
    let (size, sha256) = (arg["size"].as_u64().unwrap_or(0), text("sha256").to_ascii_lowercase());
    if size == 0 || sha256.len() != 64 {
        return Err(invalid("缺少文件大小或校验值"));
    }
    job.total.store(size, Ordering::Relaxed);
    let mut hops = 0;
    let response = loop {
        let response = timeout(IDLE, firewall::open(&url, http::Method::GET, &[("user-agent", "MeowX")], vec![], false, None))
            .await
            .map_err(|_| invalid("连接超时"))??;
        let next = response.headers().get(http::header::LOCATION).and_then(|v| v.to_str().ok()).and_then(|v| url.join(v).ok());
        match (response.status().as_u16(), next) {
            (200, _) => break response,
            (301 | 302 | 303 | 307 | 308, Some(next)) if hops < 5 && (next.scheme() == "https" || url.scheme() == "http") => {
                hops += 1;
                url = next;
            }
            (status, _) => return Err(io::Error::other(format!("下载服务器回了 HTTP {status}"))),
        }
    };
    let path = PathBuf::from(text("path"));
    let part = path.with_extension("part");
    let _ = fs::remove_file(&path);
    let mut file = fs::File::create(&part)?;
    let mut digest = Context::new(&SHA256);
    let mut body = response.into_body();
    let mut received = 0;
    while let Some(frame) = timeout(IDLE, body.frame()).await.map_err(|_| invalid("下载中断"))? {
        if let Ok(data) = frame.map_err(|_| invalid("下载中断"))?.into_data() {
            received += data.len() as u64;
            if received > size {
                break;
            }
            digest.update(&data);
            file.write_all(&data)?;
            job.received.store(received, Ordering::Relaxed);
        }
    }
    file.sync_all()?;
    let actual: String = digest.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect();
    if received != size || actual != sha256 {
        let _ = fs::remove_file(&part);
        return Err(invalid("文件不完整或校验不对"));
    }
    fs::rename(&part, &path)
}

pub fn action(arg: &Value) -> io::Result<Value> {
    let mut current = JOB.lock().unwrap();
    match arg["op"].as_str().unwrap_or_default() {
        "start" => {
            if let Some((_, task)) = current.take() {
                task.abort();
            }
            let job = Arc::new(Job::default());
            let task = crate::control::RT.spawn({
                let (arg, job) = (arg.clone(), job.clone());
                async move {
                    let result = run(&arg, &job).await.map_err(|e| e.to_string());
                    *job.result.lock().unwrap() = Some(result);
                }
            });
            *current = Some((job, task.abort_handle()));
            Ok(json!({}))
        }
        "status" => {
            let (job, _) = current.as_ref().ok_or(invalid("没有在下载"))?;
            let result = job.result.lock().unwrap().clone();
            Ok(json!({
                "received": job.received.load(Ordering::Relaxed), "total": job.total.load(Ordering::Relaxed),
                "done": result == Some(Ok(())), "error": result.and_then(Result::err),
            }))
        }
        "cancel" => {
            if let Some((_, task)) = current.take() {
                task.abort();
            }
            Ok(json!({}))
        }
        op => Err(io::Error::other(format!("unknown download op {op}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, net::TcpListener, time::Instant};

    fn finish(arg: Value) -> Value {
        action(&arg).unwrap();
        let start = Instant::now();
        loop {
            let v = action(&json!({"op": "status"})).unwrap();
            if v["done"] == true || v["error"].is_string() || start.elapsed() > Duration::from_secs(10) {
                return v;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn keeps_the_file_only_when_size_and_digest_match() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let content: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        let served = content.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut head = [0; 1024];
                let n = stream.read(&mut head).unwrap();
                if head[..n].starts_with(b"GET /old ") {
                    stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                } else {
                    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", served.len()).as_bytes()).unwrap();
                    let _ = stream.write_all(&served);
                }
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.apk");
        let good: String = ring::digest::digest(&SHA256, &content).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let arg = |sha: &str, size: usize| json!({"op": "start", "url": format!("{base}/old"), "path": path, "sha256": sha, "size": size});
        for (sha, size) in [("0".repeat(64), content.len()), (good.clone(), content.len() - 1), (good.clone(), content.len() + 1), (String::new(), content.len())] {
            let v = finish(arg(&sha, size));
            assert!(v["error"].is_string(), "{v}");
            assert!(!path.exists());
        }
        let v = finish(arg(&good.to_uppercase(), content.len()));
        assert_eq!((v["done"].clone(), v["received"].clone()), (json!(true), json!(content.len())), "{v}");
        assert_eq!(fs::read(&path).unwrap(), content);
    }
}
