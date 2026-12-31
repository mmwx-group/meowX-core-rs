//! Bounded controller streams for dashboard traffic, memory, logs and connections.
use super::api::{connections, memory, Reply};
use crate::observe;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::Full;
use hyper::{body::Incoming, Request, Response, StatusCode as Code};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::{
    sync::{broadcast, OwnedSemaphorePermit},
    time::timeout,
};
use tokio_tungstenite::{
    tungstenite::{
        handshake::derive_accept_key,
        protocol::{Role, WebSocketConfig},
        Message,
    },
    WebSocketStream,
};

static LOGS: LazyLock<broadcast::Sender<Value>> = LazyLock::new(|| broadcast::channel(128).0);
pub(crate) fn log(level: &str, message: &str) {
    if LOGS.receiver_count() != 0 {
        let _ = LOGS.send(json!({"type":level,"payload":message}));
    }
}
pub(super) fn upgrade(
    mut req: Request<Incoming>,
    permit: Arc<OwnedSemaphorePermit>,
) -> Result<Reply, Code> {
    let path = req.uri().path().to_owned();
    if !matches!(
        path.as_str(),
        "/connections" | "/traffic" | "/memory" | "/logs"
    ) {
        return Err(Code::NOT_FOUND);
    }
    let key = req
        .headers()
        .get("sec-websocket-key")
        .ok_or(Code::BAD_REQUEST)?;
    if req.method() != http::Method::GET
        || !req
            .headers()
            .get("sec-websocket-version")
            .is_some_and(|v| v == "13")
    {
        return Err(Code::BAD_REQUEST);
    }
    let accept = derive_accept_key(key.as_bytes());
    let interval = url::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
        .find_map(|(k, v)| (k == "interval").then(|| v.parse::<u64>().ok()).flatten())
        .unwrap_or(1000)
        .clamp(250, 60000);
    let upgraded = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let _permit = permit;
        let Ok(Ok(io)) = timeout(Duration::from_secs(5), upgraded).await else {
            return;
        };
        let mut ws = WebSocketStream::from_raw_socket(
            TokioIo::new(io),
            Role::Server,
            Some(
                WebSocketConfig::default()
                    .max_frame_size(Some(65536))
                    .max_message_size(Some(65536)),
            ),
        )
        .await;
        let mut logs = LOGS.subscribe();
        let mut tick = tokio::time::interval(Duration::from_millis(interval));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let item = tokio::select! {
                incoming=ws.next()=>match incoming{
                    Some(Ok(Message::Close(_)))|None|Some(Err(_))=>break,
                    Some(Ok(Message::Ping(_)))=>{
                        if !matches!(timeout(Duration::from_secs(5),ws.flush()).await,Ok(Ok(()))){break}
                        continue
                    }
                    _=>continue,
                },
                msg=logs.recv(),if path=="/logs"=>match msg{Ok(v)=>v,Err(_)=>continue},
                _=tick.tick(),if path!="/logs"=>match path.as_str(){
                    "/connections"=>connections(),"/memory"=>memory(),_=>observe::traffic(false,true)
                }
            };
            if !matches!(
                timeout(
                    Duration::from_secs(5),
                    ws.send(Message::Text(item.to_string().into()))
                )
                .await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    });
    Ok(Response::builder()
        .status(101)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Accept", accept)
        .body(Full::new(Bytes::new()))
        .unwrap())
}
