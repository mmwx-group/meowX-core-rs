//! 手机扫电视上的二维码，经局域网把登录码 / 订阅加密发过来（规格 miaomiaowuC Design/tvos.md「方案 A」，安卓电视用同一套）。
//!
//! 线上格式（TCP，一条连接一问一答）：
//! - 请求：`01` ‖ 手机临时 X25519 公钥 32B ‖ 密文长度 4B 大端 ‖ nonce 12B ‖ 密文 ‖ tag 16B（ChaCha20-Poly1305）
//! - 应答：密文长度 4B 大端 ‖ 同一把密钥的 nonce ‖ 密文 ‖ tag
//! - 密钥 = HKDF-SHA256(X25519, salt = 手机公钥 ‖ 电视公钥, info = "meowx-tv-pair-v1")
//!
//! 动作 `meowPair`：`start {host, name}` 开监听 → `wait {timeout_ms}` 等一份内容 → `reply {ok, message}` 回给手机 → `stop`。
//! 收下一份（ok）后换一把新密钥，旧二维码作废。公钥只画在电视屏幕上，看不到屏幕的人发不来能解开的内容。
use crate::{config::invalid, panel_wire};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::{
    io,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Mutex as AsyncMutex, Semaphore},
    task::AbortHandle,
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

const HEADER: usize = 1 + 32 + 4;
const LIMIT: usize = 64 * 1024;

struct Request {
    // 从解开请求到发完应答都占用。wait 取走请求后，收件队列已经空了，不能靠队列容量挡住下一份。
    _active: tokio::sync::OwnedMutexGuard<()>,
    payload: Value,
    phone: TcpStream,
    key: ring::aead::LessSafeKey,
}
struct Server {
    host: String,
    name: String,
    port: u16,
    key: Mutex<StaticSecret>,
    active: Arc<AsyncMutex<()>>,
    inbox: AsyncMutex<mpsc::Receiver<Request>>,
    waiting: AsyncMutex<Option<Request>>,
    task: Mutex<Option<AbortHandle>>,
}
impl Drop for Server {
    fn drop(&mut self) {
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
    }
}
static SERVER: Mutex<Option<Arc<Server>>> = Mutex::new(None);

impl Server {
    fn url(&self) -> String {
        let public = PublicKey::from(&*self.key.lock().unwrap());
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("v", "1")
            .append_pair("name", &self.name)
            .append_pair("pk", &URL_SAFE_NO_PAD.encode(public.as_bytes()))
            .append_pair("host", &self.host)
            .append_pair("port", &self.port.to_string())
            .append_pair("os", "android")
            .finish();
        // 苹果的 URLComponents 不把 + 当空格
        format!("meowx://tv-pair?{}", query.replace('+', "%20"))
    }
}

fn current() -> io::Result<Arc<Server>> {
    SERVER.lock().unwrap().clone().ok_or(invalid("配对没有开着"))
}

fn session(own: &StaticSecret, peer: [u8; 32]) -> io::Result<ring::aead::LessSafeKey> {
    let public = PublicKey::from(own);
    let shared = own.diffie_hellman(&PublicKey::from(peer));
    if !shared.was_contributory() {
        return Err(invalid("bad pairing key"));
    }
    panel_wire::derive(shared.as_bytes(), &[peer.as_slice(), public.as_bytes()].concat(), b"meowx-tv-pair-v1")
}

/// 二维码：`{size, rows: ["0110…", …]}`（纠错级 M，不含四周留白）。界面照着画方块
pub fn qr(text: &str) -> io::Result<Value> {
    let code = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium).map_err(|_| invalid("内容太长，画不成二维码"))?;
    let row = |y| (0..code.size()).map(|x| if code.get_module(x, y) { '1' } else { '0' }).collect::<String>();
    Ok(json!({"size": code.size(), "rows": (0..code.size()).map(row).collect::<Vec<_>>()}))
}

async fn read(mut phone: TcpStream, server: &Server) -> io::Result<Request> {
    let mut header = [0; HEADER];
    phone.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header[33..].try_into().unwrap()) as usize;
    if header[0] != 1 || !(28..=LIMIT).contains(&length) {
        return Err(invalid("bad pairing frame"));
    }
    let mut body = vec![0; length];
    phone.read_exact(&mut body).await?;
    let active = server.active.clone().try_lock_owned().map_err(|_| invalid("电视正在处理上一份内容"))?;
    let key = session(&server.key.lock().unwrap(), header[1..33].try_into().unwrap())?;
    let nonce = body[..12].try_into().unwrap();
    let payload = panel_wire::open(&key, nonce, &mut body[12..])?;
    Ok(Request { _active: active, payload, phone, key })
}

async fn start(arg: &Value) -> io::Result<Value> {
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    let (tx, rx) = mpsc::channel(1);
    let server = Arc::new(Server {
        host: arg["host"].as_str().unwrap_or_default().into(),
        name: arg["name"].as_str().unwrap_or("MeowX TV").into(),
        port: listener.local_addr()?.port(),
        key: Mutex::new(StaticSecret::from(panel_wire::random::<32>()?)),
        active: Default::default(),
        inbox: AsyncMutex::new(rx),
        waiting: Default::default(),
        task: Default::default(),
    });
    let weak = Arc::downgrade(&server);
    let slots = Arc::new(Semaphore::new(4));
    let task = tokio::spawn(async move {
        loop {
            let Ok((phone, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            };
            let (Ok(slot), Some(server)) = (slots.clone().try_acquire_owned(), weak.upgrade()) else { continue };
            let tx = tx.clone();
            tokio::spawn(async move {
                let _slot = slot;
                if let Ok(Ok(request)) = timeout(Duration::from_secs(10), read(phone, &server)).await {
                    let _ = tx.try_send(request);   // 上一份还没处理完：直接断开，手机会提示重试
                }
            });
        }
    });
    *server.task.lock().unwrap() = Some(task.abort_handle());
    let url = server.url();
    *SERVER.lock().unwrap() = Some(server);
    Ok(json!({ "url": url }))
}

async fn wait(arg: &Value) -> io::Result<Value> {
    let server = current()?;
    let limit = Duration::from_millis(arg["timeout_ms"].as_u64().unwrap_or(10_000));
    let request = timeout(limit, async { server.inbox.lock().await.recv().await }).await;
    match request {
        Ok(Some(request)) => {
            let payload = request.payload.clone();
            *server.waiting.lock().await = Some(request);
            Ok(json!({ "payload": payload }))
        }
        _ => Ok(json!({})),
    }
}

async fn reply(arg: &Value) -> io::Result<Value> {
    let server = current()?;
    let ok = arg["ok"] == true;
    if let Some(mut request) = server.waiting.lock().await.take() {
        let nonce = panel_wire::random()?;
        let sealed = panel_wire::seal(&request.key, nonce, &json!({"ok": ok, "message": arg["message"]}))?;
        let frame = [&(sealed.len() as u32 + 12).to_be_bytes()[..], &nonce, &sealed].concat();
        let _ = timeout(Duration::from_secs(5), async {
            request.phone.write_all(&frame).await?;
            request.phone.shutdown().await
        })
        .await;
        // 成功后先换码再允许下一次提交。失败时同一码可以重试。
        if ok {
            *server.key.lock().unwrap() = StaticSecret::from(panel_wire::random::<32>()?);
        }
    }
    Ok(json!({ "url": server.url() }))
}

pub async fn action(arg: &Value) -> io::Result<Value> {
    match arg["op"].as_str().unwrap_or_default() {
        "start" => start(arg).await,
        "wait" => wait(arg).await,
        "reply" => reply(arg).await,
        "stop" => {
            SERVER.lock().unwrap().take();
            Ok(json!({}))
        }
        op => Err(io::Error::other(format!("unknown pairing op {op}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_has_finder_patterns_and_rejects_oversized_text() {
        let v = qr("meowx://tv-pair?v=1").unwrap();
        let size = v["size"].as_u64().unwrap() as usize;
        assert_eq!(v["rows"].as_array().unwrap().len(), size);
        assert!(v["rows"][0].as_str().unwrap().starts_with("11111110"));
        assert!(v["rows"][size - 1].as_str().unwrap().starts_with("11111110"));
        assert!(qr(&"x".repeat(5000)).is_err());
    }

    async fn send(url: &str, payload: &Value) -> io::Result<Value> {
        let url = url::Url::parse(url).unwrap();
        let get = |k: &str| url.query_pairs().find(|(n, _)| n == k).unwrap().1.into_owned();
        assert_eq!((url.scheme(), get("v").as_str(), get("os").as_str()), ("meowx", "1", "android"));
        let tv: [u8; 32] = URL_SAFE_NO_PAD.decode(get("pk")).unwrap().try_into().unwrap();
        let own = StaticSecret::from(panel_wire::random::<32>()?);
        let public = PublicKey::from(&own);
        let shared = own.diffie_hellman(&PublicKey::from(tv));
        let key = panel_wire::derive(shared.as_bytes(), &[public.as_bytes().as_slice(), &tv].concat(), b"meowx-tv-pair-v1")?;
        let nonce = panel_wire::random()?;
        let sealed = panel_wire::seal(&key, nonce, payload)?;
        let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, get("port").parse::<u16>().unwrap())).await?;
        let length = (sealed.len() as u32 + 12).to_be_bytes();
        tcp.write_all(&[&[1][..], public.as_bytes(), &length, &nonce, &sealed].concat()).await?;
        let size = tcp.read_u32().await? as usize;
        let mut body = vec![0; size];
        tcp.read_exact(&mut body).await?;
        let nonce = body[..12].try_into().unwrap();
        panel_wire::open(&key, nonce, &mut body[12..])
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn phone_payload_round_trips_and_the_code_works_once() {
        assert!(action(&json!({"op": "wait"})).await.is_err());
        let first = action(&json!({"op": "start", "host": "192.168.1.9", "name": "MeowX TV a+b"})).await.unwrap()["url"].as_str().unwrap().to_owned();
        assert!(first.contains("name=MeowX%20TV%20a%2Bb&"), "{first}");
        let payload = json!({"login": "miaomiaowu://login?host=x&code=y", "subscriptions": ["https://a/b"], "sender": "手机"});
        let phone = tokio::spawn({
            let (url, payload) = (first.clone(), payload.clone());
            async move { send(&url, &payload).await }
        });
        let got = action(&json!({"op": "wait", "timeout_ms": 5000})).await.unwrap();
        assert_eq!(got["payload"], payload);
        // 手机重试或两台手机同时扫码时，正在导入的那一份已经被 wait 取走。
        // 在 reply 之前必须拒收第二份，不能留在队列里等二维码失效之后再处理。
        let duplicate = timeout(Duration::from_secs(2), send(&first, &payload)).await;
        assert!(matches!(duplicate, Ok(Err(_))), "busy TV accepted or queued a second send: {duplicate:?}");
        let second = action(&json!({"op": "reply", "ok": true, "message": "好了"})).await.unwrap()["url"].as_str().unwrap().to_owned();
        assert_eq!(phone.await.unwrap().unwrap(), json!({"ok": true, "message": "好了"}));
        assert_ne!(first, second);
        // 旧二维码解不开，乱发的也不会冒出来
        assert!(send(&first, &payload).await.is_err());
        // 导入失败保留二维码，再次提交能收到正常应答。
        for ok in [false, true] {
            let retry = tokio::spawn({
                let (url, payload) = (second.clone(), payload.clone());
                async move { send(&url, &payload).await }
            });
            assert_eq!(action(&json!({"op":"wait", "timeout_ms":5000})).await.unwrap()["payload"], payload);
            let next = action(&json!({"op":"reply", "ok":ok, "message":"重试"})).await.unwrap();
            assert_eq!(retry.await.unwrap().unwrap()["ok"], ok);
            assert_eq!(next["url"] == second, !ok);
        }
        let port = url::Url::parse(&second).unwrap().query_pairs().find(|(k, _)| k == "port").unwrap().1.parse::<u16>().unwrap();
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap().write_all(&[1; 200]).await.unwrap();
        assert_eq!(action(&json!({"op": "wait", "timeout_ms": 300})).await.unwrap(), json!({}));
        action(&json!({"op": "stop"})).await.unwrap();
        assert!(send(&second, &payload).await.is_err());
    }
}
