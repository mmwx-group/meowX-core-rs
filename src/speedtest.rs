use crate::{
    config::{invalid, Target},
    speed_http::{small, Client, Payload, Route},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, LazyLock, Mutex,
    },
    time::Duration,
};
use tokio::{
    task::{JoinHandle, JoinSet},
    time::{timeout, Instant},
};
use url::Url;

struct Run {
    id: u64,
    progress: Value,
    job: Option<JoinHandle<()>>,
}
static RUN: LazyLock<Mutex<Run>> = LazyLock::new(|| {
    Mutex::new(Run {
        id: 0,
        progress: json!({"runID":0,"phase":"idle","downloadSamples":[],"uploadSamples":[],"bytesUsed":0}),
        job: None,
    })
});
#[cfg(test)]
#[path = "speedtest_tests.rs"]
mod tests;
pub fn status() -> Value {
    RUN.lock().unwrap().progress.clone()
}
fn edit(id: u64, f: impl FnOnce(&mut Value)) {
    let mut s = RUN.lock().unwrap();
    if s.id == id && s.progress["phase"] != "cancelled" {
        f(&mut s.progress);
    }
}
pub fn stop() {
    let mut s = RUN.lock().unwrap();
    if let Some(job) = s.job.take() {
        job.abort();
    }
    if matches!(
        s.progress["phase"].as_str(),
        Some("preparing" | "latency" | "download" | "upload")
    ) {
        s.progress["phase"] = json!("cancelled");
        s.progress["currentMbps"] = json!(0);
        s.progress["exitPending"] = json!(false);
    }
}
fn route(arg: &Value) -> io::Result<Route> {
    let cfg = crate::control::config().ok_or(invalid("没有活动配置"))?;
    let name = arg["proxy"].as_str().unwrap_or("");
    let target = if name == "DIRECT" {
        Target::Direct
    } else {
        Target::Proxy(
            cfg.proxies
                .iter()
                .position(|p| p.name == name)
                .ok_or(invalid("找不到测速节点"))?,
        )
    };
    Ok(Route { cfg, target })
}
pub async fn board(arg: &Value) -> Value {
    let route = match route(arg) {
        Ok(r) => r,
        Err(e) => return json!({"status":0,"noProxy":true,"error":e.to_string()}),
    };
    let exchange = async {
        let method = match arg["method"]
            .as_str()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase()
            .as_str()
        {
            "POST" => Method::POST,
            "DELETE" => Method::DELETE,
            _ => return Err(invalid("不支持的请求方法")),
        };
        let url = parse(arg["url"].as_str().unwrap_or(""))?;
        let data = STANDARD
            .decode(arg["body"].as_str().unwrap_or(""))
            .map_err(|_| invalid("正文无效"))?;
        let mut headers = HeaderMap::new();
        for (k, v) in arg["headers"].as_object().into_iter().flatten() {
            headers.insert(
                http::HeaderName::from_bytes(k.as_bytes()).map_err(|_| invalid("请求头无效"))?,
                HeaderValue::from_str(v.as_str().unwrap_or(""))
                    .map_err(|_| invalid("请求头无效"))?,
            );
        }
        let (status, h, body) = small(&route, &url, method, &headers, data.into(), 65536).await?;
        Ok(
            json!({"status":status,"retryAfter":h.get("retry-after").and_then(|v|v.to_str().ok()),"body":String::from_utf8_lossy(&body)}),
        )
    };
    match timeout(Duration::from_secs(10), exchange).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => json!({"status":0,"error":e.to_string()}),
        Err(_) => json!({"status":0,"error":"连接超时"}),
    }
}
fn parse(s: &str) -> io::Result<Url> {
    Url::parse(s).map_err(|_| invalid("地址无效"))
}

#[derive(Clone)]
struct Plan {
    label: String,
    latency: Url,
    down: Url,
    up: Option<(Url, usize)>,
    range_size: u64,
    nonce: bool,
}
impl Plan {
    fn paths(
        base: &str,
        label: String,
        lat: &str,
        down: &str,
        upload: Option<(&str, usize)>,
    ) -> io::Result<Self> {
        let url = parse(base)?;
        let at = |p: &str| url.join(p).map_err(io::Error::other);
        Ok(Self {
            label,
            latency: at(lat)?,
            down: at(down)?,
            up: upload.map(|(p, n)| at(p).map(|v| (v, n))).transpose()?,
            range_size: 0,
            nonce: false,
        })
    }
}
async fn plan(source: &str, route: &Route) -> io::Result<Plan> {
    match source {
        "apple" => Plan::paths(
            "https://mensura.cdn-apple.com",
            "mensura.cdn-apple.com".into(),
            "/api/v1/gm/small",
            "/api/v1/gm/large",
            Some(("/api/v1/gm/slurp", 32 << 20)),
        ),
        "cloudflare" => Plan::paths(
            "https://speed.cloudflare.com",
            "speed.cloudflare.com".into(),
            "/__down?bytes=0",
            "/__down?bytes=25000000",
            Some(("/__up", 10_000_000)),
        ),
        "speedtest" => {
            let url = parse(
                "https://www.speedtest.net/api/js/servers?engine=js&limit=5&https_functional=true",
            )?;
            let fetch = || small(route, &url, Method::GET, &EMPTY, Bytes::new(), 512 << 10);
            let list = async {
                let (s, _, b) = fetch().await?;
                if !(200..300).contains(&s) {
                    return Err(invalid("测速源列表请求失败"));
                }
                serde_json::from_slice::<Vec<Value>>(&b).map_err(io::Error::other)
            };
            let rows = timeout(Duration::from_secs(12), list).await??;
            let mut candidates = JoinSet::new();
            for (idx, row) in rows.into_iter().take(3).enumerate() {
                let Some(host) = row["host"].as_str() else {
                    continue;
                };
                let base = format!("https://{host}/");
                let Ok(url) = parse(&base) else {
                    continue;
                };
                if url.host().is_none() || !url.username().is_empty() || url.path() != "/" {
                    continue;
                }
                let mut label = ["name", "sponsor"]
                    .iter()
                    .filter_map(|k| row[k].as_str())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" · ");
                if label.is_empty() {
                    label = host.to_owned();
                }
                let mut p = Plan::paths(
                    &base,
                    label,
                    "/hello",
                    "/download?size=25000000",
                    Some(("/upload", 25_000_000)),
                )?;
                p.nonce = true;
                let r = route.clone();
                candidates.spawn(async move {
                    let start = Instant::now();
                    let ok = matches!(
                        timeout(
                            Duration::from_millis(2500),
                            small(&r, &p.latency, Method::GET, &EMPTY, Bytes::new(), 4096)
                        )
                        .await,
                        Ok(Ok((200..=399, _, _)))
                    );
                    (
                        (
                            if ok {
                                start.elapsed().as_micros()
                            } else {
                                u128::MAX
                            },
                            idx,
                        ),
                        p,
                    )
                });
            }
            let mut rows = Vec::new();
            while let Some(Ok(v)) = candidates.join_next().await {
                rows.push(v);
            }
            rows.into_iter()
                .min_by_key(|r| r.0)
                .map(|r| r.1)
                .ok_or(invalid("没有可用的测速服务器"))
        }
        "google" | "microsoft" => {
            let (host, path, size) = if source == "google" {
                (
                    "dl.google.com",
                    "/dl/android/studio/install/3.4.1.0/android-studio-ide-183.5522156-windows.exe",
                    1_018_566_480,
                )
            } else {
                ("vscode.download.prss.microsoft.com","/dbazure/download/stable/ddc367ed5c8936efe395cffeec279b04ffd7db78/VSCodeUserSetup-x64-1.98.2.exe",107_513_920)
            };
            let mut p = Plan::paths(&format!("https://{host}"), host.into(), path, path, None)?;
            p.range_size = size;
            Ok(p)
        }
        _ => Err(invalid("未知的测速源")),
    }
}
static EMPTY: LazyLock<HeaderMap> = LazyLock::new(HeaderMap::new);
async fn exit_info(route: &Route) -> Option<Value> {
    let url = parse("https://speed.cloudflare.com/meta").ok()?;
    let mut h = HeaderMap::new();
    h.insert(
        "referer",
        HeaderValue::from_static("https://speed.cloudflare.com/"),
    );
    h.insert("accept", HeaderValue::from_static("application/json"));
    let (s, _, b) = timeout(
        Duration::from_secs(5),
        small(route, &url, Method::GET, &h, Bytes::new(), 8192),
    )
    .await
    .ok()?
    .ok()?;
    if !(200..300).contains(&s) {
        return None;
    }
    let doc: Value = serde_json::from_slice(&b).ok()?;
    let ip = doc["clientIp"].as_str()?.parse::<std::net::IpAddr>().ok()?;
    let asn = doc["asn"]
        .as_i64()
        .or_else(|| doc["asn"].as_str()?.trim_start_matches("AS").parse().ok());
    Some(
        json!({"ip":ip.to_string(),"org":doc["asOrganization"],"country":doc["country"],"asn":asn}),
    )
}
async fn latency(route: &Route, p: &Plan, used: &AtomicU64) -> io::Result<u128> {
    let mut c = Client::open(route, &p.latency).await?;
    let mut h = HeaderMap::new();
    if p.range_size > 0 {
        h.insert("range", HeaderValue::from_static("bytes=0-0"));
    }
    let mut times = Vec::new();
    for round in 0..6 {
        let now = Instant::now();
        let mut res = c
            .send(&p.latency, Method::GET, &h, Payload::Data(Bytes::new()))
            .await?;
        if !res.status().is_success() {
            return Err(invalid("测速源拒绝延迟请求"));
        }
        let mut received = 0;
        while let Some(f) = res.body_mut().frame().await {
            if let Ok(b) = f.map_err(io::Error::other)?.into_data() {
                received += b.len();
                used.fetch_add(b.len() as u64, Ordering::Relaxed);
                if received > 1 << 20 {
                    return Err(invalid("测速源未接受范围请求"));
                }
            }
        }
        if round > 0 {
            times.push(now.elapsed().as_millis());
        }
    }
    times.sort_unstable();
    Ok(times[times.len() / 2])
}
async fn worker(
    route: Route,
    p: Plan,
    upload: bool,
    index: usize,
    workers: usize,
    count: Arc<AtomicU64>,
) -> io::Result<()> {
    let (base, size) = if upload {
        p.up.as_ref()
            .map(|(u, n)| (u, *n))
            .ok_or(invalid("测速源不支持上传"))?
    } else {
        (&p.down, 0)
    };
    let mut round = 0usize;
    let mut failures = 0;
    loop {
        let mut c = Client::open(&route, base).await?;
        let result = async {
            loop {
                let mut h = HeaderMap::new();
                let mut url = base.clone();
                if p.nonce {
                    url.query_pairs_mut().append_pair(
                        "nocache",
                        &format!("{index}-{round}-{}", crate::panel_wire::now()),
                    );
                }
                if p.range_size > 0 {
                    let chunk = 32u64 << 20;
                    let begin = ((index + round * workers) as u64 % (p.range_size / chunk)) * chunk;
                    h.insert(
                        "range",
                        HeaderValue::from_str(&format!("bytes={begin}-{}", begin + chunk - 1))
                            .map_err(io::Error::other)?,
                    );
                }
                let payload = if upload {
                    h.insert(
                        "content-type",
                        HeaderValue::from_static("application/octet-stream"),
                    );
                    Payload::Upload(size, count.clone())
                } else {
                    Payload::Data(Bytes::new())
                };
                let mut res = c
                    .send(
                        &url,
                        if upload { Method::POST } else { Method::GET },
                        &h,
                        payload,
                    )
                    .await?;
                if !res.status().is_success() {
                    return Err(invalid("测速源拒绝传输请求"));
                }
                let mut received = 0usize;
                while let Some(f) = res.body_mut().frame().await {
                    if let Ok(b) = f.map_err(io::Error::other)?.into_data() {
                        received += b.len();
                        if !upload {
                            count.fetch_add(b.len() as u64, Ordering::Relaxed);
                        }
                    }
                }
                if !upload && received == 0 {
                    return Err(invalid("测速源返回空数据"));
                }
                round = round.wrapping_add(1);
                failures = 0;
            }
        }
        .await;
        failures += 1;
        if failures >= 3 {
            return result;
        }
    }
}
#[derive(Clone, Copy)]
struct Window {
    duration: Duration,
    warm: Duration,
}
async fn transfer(
    id: u64,
    p: &Plan,
    r: &Route,
    upload: bool,
    workers: usize,
    used: &AtomicU64,
    w: Window,
) -> io::Result<(f64, f64)> {
    let count = Arc::new(AtomicU64::new(0));
    let endpoint = if upload {
        &p.up.as_ref().ok_or(invalid("测速源不支持上传"))?.0
    } else {
        &p.down
    };
    let host = endpoint.host_str().ok_or(invalid("测速地址无效"))?;
    let flow = crate::nat::Flow {
        src: std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0),
        dst: std::net::SocketAddrV4::new(
            host.parse().unwrap_or(std::net::Ipv4Addr::UNSPECIFIED),
            endpoint.port_or_known_default().unwrap_or(443),
        ),
    };
    let (traffic, mut closed) =
        crate::observe::Traffic::new(flow, &r.cfg, r.target, "SpeedTest", host, "tcp");
    let mut jobs = JoinSet::new();
    for i in 0..workers {
        jobs.spawn(worker(
            r.clone(),
            p.clone(),
            upload,
            i,
            workers,
            count.clone(),
        ));
    }
    let start = Instant::now();
    let mut history = VecDeque::from([(start, 0u64)]);
    let mut warm = None;
    let mut peak = 0f64;
    let before = used.load(Ordering::Relaxed);
    let mut counted = 0u64;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let sample_key = if upload {
        "uploadSamples"
    } else {
        "downloadSamples"
    };
    loop {
        tokio::select! {
            _ = &mut closed => return Err(invalid("测速连接已关闭")),
            res=jobs.join_next()=>{if jobs.is_empty(){let e=res.and_then(Result::ok).and_then(Result::err).unwrap_or_else(||invalid("测速连接中断"));return Err(e);}}
            _=tick.tick()=>{
                let now=Instant::now();let elapsed=now-start;let n=count.load(Ordering::Relaxed);
                traffic.count((n - counted) as usize, upload);
                counted = n;
                used.store(before.saturating_add(n),Ordering::Relaxed);
                while history.len()>1 && now.duration_since(history[1].0)>=Duration::from_secs(1){history.pop_front();}
                let (from,old)=history[0];let rate=((n-old) as f64*8e-6)/(now-from).as_secs_f64().max(0.001);
                history.push_back((now,n));if elapsed>=w.warm {warm.get_or_insert((now,n));}
                if elapsed>=Duration::from_secs(1){peak=peak.max(rate);}
                edit(id,|v|{v[sample_key].as_array_mut().unwrap().push(json!(rate));v["phaseProgress"]=json!((elapsed.as_secs_f64()/w.duration.as_secs_f64()).min(1.));v["currentMbps"]=json!(rate);v["bytesUsed"]=json!(before+n);});
                if elapsed>=w.duration{
                    let (at,skip)=warm.unwrap_or((start,0));if n<=skip{return Err(invalid("测速时段没有有效流量"));}
                    return Ok((((n-skip) as f64*8e-6)/(now-at).as_secs_f64().max(0.001),peak));
                }
            }
        }
    }
}
async fn measure(id: u64, route: Route, p: Plan, workers: usize, w: Window) -> io::Result<()> {
    let used = AtomicU64::new(0);
    edit(id, |v| {
        v["server"] = json!(p.label);
        v["phase"] = json!("latency");
    });
    let start = Instant::now();
    let mut delay = None;
    for _ in 0..2 {
        if let Ok(Ok(value)) = timeout(Duration::from_secs(10), latency(&route, &p, &used)).await {
            delay = Some(value);
            break;
        }
    }
    edit(id, |v| {
        v["latencyMs"] = json!(delay);
        v["phase"] = json!("download");
    });
    for upload in [false, true] {
        if upload && p.up.is_none() {
            break;
        }
        if upload {
            edit(id, |v| {
                v["phase"] = json!("upload");
                v["currentMbps"] = json!(0);
                v["phaseProgress"] = json!(0);
            });
        }
        let (avg, peak) = transfer(id, &p, &route, upload, workers, &used, w).await?;
        edit(id, |v| {
            let (a, b) = if upload {
                ("uploadMbps", "uploadPeakMbps")
            } else {
                ("downloadMbps", "downloadPeakMbps")
            };
            v[a] = json!(avg);
            v[b] = json!(peak);
        });
    }
    edit(id, |v| {
        v["durationMs"] = json!(start.elapsed().as_millis());
        v["phase"] = json!("done");
        v["phaseProgress"] = json!(1);
        v["currentMbps"] = json!(0);
    });
    Ok(())
}
pub fn start(arg: &Value) -> String {
    let route = match route(arg) {
        Ok(r) => r,
        Err(e) => return e.to_string(),
    };
    let source = arg["source"].as_str().unwrap_or("google").to_owned();
    let workers = arg["connections"].as_u64().unwrap_or(1).clamp(1, 16) as usize;
    let mut s = RUN.lock().unwrap();
    if let Some(old) = s.job.take() {
        old.abort();
    }
    s.id = s.id.wrapping_add(1);
    let id = s.id;
    s.progress = json!({"runID":id,"phase":"preparing","source":source,"via":arg["proxy"],"currentMbps":0,"downloadSamples":[],"uploadSamples":[],"phaseProgress":0,"bytesUsed":0,"exitPending":true});
    s.job = Some(crate::control::RT.spawn(async move {
        let lookup = async {
            let info = exit_info(&route).await;
            edit(id, |v| {
                v["exit"] = json!(info);
                v["exitPending"] = json!(false);
            });
        };
        let task = async {
            let p = plan(&source, &route).await?;
            measure(
                id,
                route.clone(),
                p,
                workers,
                Window {
                    duration: Duration::from_secs(10),
                    warm: Duration::from_secs(2),
                },
            )
            .await
        };
        let (_, res) = tokio::join!(lookup, task);
        if let Err(e) = res {
            edit(id, |v| {
                v["phase"] = json!("failed");
                v["error"] = json!(e.to_string());
                v["currentMbps"] = json!(0);
                v["exitPending"] = json!(false);
            });
        }
    }));
    String::new()
}
