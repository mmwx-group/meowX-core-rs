//! 一批节点一起测延迟（界面的「全部测速」、启动后自动测）。做法同 MeowX iOS 的 `GroupProbe.measureAll`：整批名单一次交进来，
//! 滑动窗口限并发，测完一个补一个；每个节点的超时从真正开测才算，排队不占；测完一个经事件通道回一个。
//!
//! 动作 `meowDelayBatch` 立刻返回。以前界面给每个节点各发一个阻塞的 `asyncTestDelay`，几百个一起发会占满 Dart 的
//! isolate 名额，界面跟着冻住。事件也叫 `meowDelayBatch`，带着批次号，和健康检查推的 `delay` 分开：
//! - `{"batch","name","url","value"}`：一个节点的结果，-1 = 超时 / 失败
//! - `{"batch","done":true,"canceled"}`：这一批结束，每批必有一条（取消、中途 panic 也有）
use serde_json::{json, Value as V};
use std::{
    future::Future,
    sync::Mutex,
    time::Duration,
};
use tokio::task::{AbortHandle, JoinSet};

static RUNNING: Mutex<Vec<AbortHandle>> = Mutex::new(Vec::new());

/// 随任务一起销毁时报「结束」：任务被取消时不会再往下执行，只有析构一定会走到
struct End {
    batch: V,
    completed: bool,
}
impl Drop for End {
    fn drop(&mut self) {
        crate::observe::push("meowDelayBatch", json!({"batch":self.batch,"done":true,"canceled":!self.completed}));
    }
}

/// 调用方持着控制面的锁（见 control.rs），和换配置时的 [`cancel`] 不会错开
pub fn start(arg: &V) {
    let text = |v: &V| v.as_str().unwrap_or("").to_owned();
    let nodes: Vec<_> = arg["nodes"].as_array().into_iter().flatten()
        .map(|n| (text(&n["name"]), text(&n["url"]))).collect();
    let mode = text(&arg["mode"]);
    let timeout = Duration::from_millis(arg["timeout"].as_u64().unwrap_or(5000).clamp(100, 10000));
    let concurrency = arg["concurrency"].as_u64().unwrap_or(10).clamp(1, 256) as usize;
    let mut end = End { batch: arg["batch"].clone(), completed: false };
    let task = crate::control::RT.spawn(async move {
        let batch = end.batch.clone();
        window(nodes, concurrency, |(name, url)| {
            let mode = mode.clone();
            async move {
                // 轮到它才取配置：排队期间切过节点、刷新过节点集的，按当前这份测，结果也记进当前的代理组
                let value = match crate::control::config().and_then(|cfg| Some((cfg.target(&name)?, cfg))) {
                    Some((target, cfg)) => crate::control::test_delay(cfg, target, &name, &url, &mode, timeout).await,
                    None => -1,
                };
                (name, url, value)
            }
        }, |(name, url, value)| {
            crate::observe::push("meowDelayBatch", json!({"batch":batch,"name":name,"url":url,"value":value}));
        }).await;
        end.completed = true;
    });
    let mut running = RUNNING.lock().unwrap();
    running.retain(|t| !t.is_finished());
    running.push(task.abort_handle());
}

/// 换了配置 / 停内核：在测的批次都作废
pub fn cancel() {
    for task in RUNNING.lock().unwrap().drain(..) {
        task.abort();
    }
}

/// 滑动窗口：同时至多 `concurrency` 个，完成一个先补一个，再报结果
async fn window<T, R, F>(items: Vec<T>, concurrency: usize, probe: impl Fn(T) -> F, mut report: impl FnMut(R))
where
    F: Future<Output = R> + Send + 'static,
    R: Send + 'static,
{
    let mut waiting = items.into_iter();
    let mut flying = JoinSet::new();
    for item in waiting.by_ref().take(concurrency) {
        flying.spawn(probe(item));
    }
    while let Some(done) = flying.join_next().await {
        if let Some(item) = waiting.next() {
            flying.spawn(probe(item));
        }
        if let Ok(result) = done {
            report(result);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{dispatch, RT};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{atomic::{AtomicUsize, Ordering}, Arc},
        time::Instant,
    };

    #[test]
    fn window_refills_as_soon_as_one_finishes() {
        let (now, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let mut order = Vec::new();
        let start = Instant::now();
        RT.block_on(window((0..20).collect(), 4, |i: usize| {
            let (now, peak) = (now.clone(), peak.clone());
            async move {
                peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                // 第一个很慢：按批等齐的话后面的全得等它
                tokio::time::sleep(Duration::from_millis(if i == 0 { 1500 } else { 20 })).await;
                now.fetch_sub(1, Ordering::SeqCst);
                i
            }
        }, |i| order.push((i, start.elapsed()))));
        assert_eq!(peak.load(Ordering::SeqCst), 4);
        assert_eq!(order.len(), 20);
        assert_eq!(order[19].0, 0);
        assert!(order[18].1 < Duration::from_millis(1400), "{order:?}");
    }

    /// 假的 SOCKS5 节点：收下连接，等 `delay` 再替目标回 204；`None` = 一直不回
    fn node(delay: Option<Duration>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                std::thread::spawn(move || -> std::io::Result<()> {
                    let mut buf = [0; 1024];
                    socket.read_exact(&mut buf[..2])?;
                    let methods = buf[1] as usize;
                    socket.read_exact(&mut buf[..methods])?;
                    socket.write_all(&[5, 0])?;
                    let _ = socket.read(&mut buf)?;
                    socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
                    let _ = socket.read(&mut buf)?;
                    match delay {
                        Some(delay) => std::thread::sleep(delay),
                        None => std::thread::sleep(Duration::from_secs(30)),
                    }
                    socket.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                });
            }
        });
        port
    }
    const URL: &str = "http://192.0.2.1/generate_204";
    fn setup(home: &std::path::Path, port: u16, count: usize) {
        let names: Vec<_> = (0..count).map(|i| format!("n{i}")).collect();
        let proxies: Vec<_> = names.iter()
            .map(|n| json!({"name":n,"type":"socks5","server":"127.0.0.1","port":port})).collect();
        let raw = json!({"proxies":proxies,"rules":["MATCH,Auto"],"proxy-groups":[
            {"name":"Auto","type":"url-test","proxies":names,"url":URL,"interval":3600}]});
        std::fs::write(home.join("config.yaml"), raw.to_string()).unwrap();
        dispatch("initClash", &json!({"home-dir":home})).unwrap();
        dispatch("setupConfig", &json!({})).unwrap();
    }
    fn begin(batch: &str, names: &[&str], concurrency: usize, timeout: u64) {
        let nodes: Vec<_> = names.iter().map(|n| json!({"name":n,"url":URL})).collect();
        let begun = Instant::now();
        dispatch("meowDelayBatch", &json!({"batch":batch,"nodes":nodes,"mode":"url","timeout":timeout,"concurrency":concurrency})).unwrap();
        assert!(begun.elapsed() < Duration::from_millis(300), "要立刻返回");
    }
    /// 收这一批的事件，到「结束」为止
    fn collect(batch: &str) -> Vec<V> {
        let (start, mut seen) = (Instant::now(), Vec::new());
        while start.elapsed() < Duration::from_secs(10) {
            for event in crate::observe::events().as_array().unwrap() {
                if event["data"]["type"] == "meowDelayBatch" && event["data"]["data"]["batch"] == batch {
                    seen.push(event["data"]["data"].clone());
                }
            }
            if seen.last().is_some_and(|e| e["done"] == true) {
                return seen;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("没有收到结束事件：{seen:?}");
    }

    #[test]
    fn queueing_does_not_use_up_the_timeout_and_every_node_reports() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let home = tempfile::tempdir().unwrap();
        setup(home.path(), node(Some(Duration::from_millis(300))), 8);
        // 8 个、同时 2 个、每个 0.3 秒：排在最后的要等 0.9 秒才轮到，超时只给 0.8 秒
        begin("queue", &["n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7", "gone"], 2, 800);
        let mut events = collect("queue");
        assert_eq!(events.pop().unwrap(), json!({"batch":"queue","done":true,"canceled":false}));
        assert_eq!(events.len(), 9);
        for event in &events {
            let value = event["value"].as_i64().unwrap();
            assert_eq!(event["url"], URL);
            if event["name"] == "gone" {
                assert_eq!(value, -1);
            } else {
                assert!((300..800).contains(&value), "{event}");
            }
        }
        dispatch("shutdown", &V::Null).unwrap();
        crate::event_log::detach_test_home(home.path());
        crate::observe::ledger::detach_test_home(home.path());
    }

    #[test]
    fn new_profile_or_shutdown_ends_the_batch_at_once() {
        let _guard = crate::CONNECTION_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let home = tempfile::tempdir().unwrap();
        let silent = node(None);
        setup(home.path(), silent, 4);
        for (batch, action) in [("profile", "setupConfig"), ("shutdown", "shutdown")] {
            begin(batch, &["n0", "n1", "n2", "n3"], 2, 10000);
            std::thread::sleep(Duration::from_millis(100));
            let start = Instant::now();
            dispatch(action, &json!({})).unwrap();
            assert_eq!(collect(batch), [json!({"batch":batch,"done":true,"canceled":true})]);
            assert!(start.elapsed() < Duration::from_secs(3));
        }
        // 没有配置时不开始，界面当场就知道
        assert!(dispatch("meowDelayBatch", &json!({"batch":"none","nodes":[]})).is_err());
        crate::event_log::detach_test_home(home.path());
        crate::observe::ledger::detach_test_home(home.path());
    }
}
