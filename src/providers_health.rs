use crate::{
    config::{Config, Target},
    ingress::{measure, DelayMode},
    providers::Provider,
};
use futures_util::{stream, StreamExt};
use serde_json::Value;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::{
    sync::{watch, Semaphore},
    task::JoinHandle,
};

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

#[derive(Default)]
pub struct Activity {
    opened: AtomicBool,
    active: AtomicUsize,
}
impl Activity {
    pub fn enter(&self) {
        self.active.fetch_add(1, Relaxed);
        self.opened.store(true, Relaxed);
    }
    pub fn leave(&self) {
        self.active.fetch_sub(1, Relaxed);
    }
    fn used(&self) -> bool {
        self.opened.swap(false, Relaxed) || self.active.load(Relaxed) > 0
    }
}

#[derive(Clone)]
struct Batch {
    cfg: Arc<Config>,
    members: Vec<String>,
    revision: String,
}
struct Worker {
    provider: Arc<Provider>,
    tx: watch::Sender<Batch>,
    task: JoinHandle<()>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.task.abort();
    }
}
#[derive(Default)]
pub struct Checks {
    workers: BTreeMap<String, Worker>,
}
impl Checks {
    pub fn update(&mut self, cfg: &Arc<Config>, catalog: &crate::providers::Catalog, view: &Value) {
        self.workers.retain(|name, w| {
            catalog
                .proxies
                .get(name)
                .is_some_and(|p| Arc::ptr_eq(p, &w.provider))
        });
        static LIMIT: std::sync::LazyLock<Arc<Semaphore>> =
            std::sync::LazyLock::new(|| Arc::new(Semaphore::new(8)));
        for (name, p) in &catalog.proxies {
            let raw = &p.cfg["health-check"];
            let Some(url) = raw["url"]
                .as_str()
                .filter(|s| !s.is_empty() && raw["enable"] == true)
            else {
                continue;
            };
            let interval = raw["interval"].as_u64().unwrap_or(300);
            if interval == 0 {
                continue;
            }
            let members = view["provider-members"][name]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            let batch = Batch {
                cfg: cfg.clone(),
                members,
                revision: p.revision(),
            };
            if let Some(w) = self.workers.get(name) {
                w.tx.send_if_modified(|old| {
                    let changed = old.members != batch.members || old.revision != batch.revision;
                    *old = batch;
                    changed
                });
                continue;
            }
            let (tx, mut rx) = watch::channel(batch);
            let worker = p.clone();
            let url = url.to_owned();
            let limit = LIMIT.clone();
            let status = crate::group_health::expected(raw["expected-status"].as_str());
            let timeout =
                Duration::from_millis(raw["timeout"].as_u64().unwrap_or(5000).clamp(1, 60000));
            let lazy = raw["lazy"] != false;
            let task=crate::control::RT.spawn(async move{
                let mut force = true;
                loop{
                    let batch=rx.borrow_and_update().clone();
                    let run=async {
                        if !force && lazy && !worker.activity.used() {
                            tokio::time::sleep(Duration::from_secs(interval.min(365*86400))).await;
                            return;
                        }
                        let mut jobs=stream::iter(batch.members.into_iter()).map(|name|{
                            let cfg=batch.cfg.clone();let url=&url;let status=&status;let limit=&limit;
                            async move{
                                let Target::Proxy(i)=cfg.target(&name)? else{return None;};
                                let _slot=limit.acquire().await.ok()?;
                                let ms=measure(cfg,Target::Proxy(i),url,DelayMode::Full,Some(status),timeout).await.ok();
                                Some((name.clone(),ms))
                            }
                        }).buffer_unordered(8);
                        let mut results=BTreeMap::new();
                        while let Some(result)=jobs.next().await{
                            if let Some((name,ms))=result{
                                crate::observe::push("delay",serde_json::json!({"name":name,"url":url,"value":ms.map_or(-1,|v|v as i64)}));
                                results.insert(name,ms);
                            }
                        }
                        *worker.health.write().unwrap()=results;
                        tokio::time::sleep(Duration::from_secs(interval.min(365*86400))).await;
                    };
                    force = tokio::select! { _ = run => false, changed = rx.changed() => { if changed.is_err() {return;} true } };
                }
            });
            self.workers.insert(
                name.clone(),
                Worker {
                    provider: p.clone(),
                    task,
                    tx,
                },
            );
        }
    }
}
