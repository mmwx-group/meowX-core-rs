use super::*;
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

#[tokio::test]
async fn local_whitelists_use_direct_requests_and_preserve_result_order() {
    let server = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let hits = Arc::new(Mutex::new(Vec::new()));
    let record = hits.clone();
    let job = tokio::spawn(async move {
        loop {
            let (s, _) = server.accept().await.unwrap();
            let record = record.clone();
            tokio::spawn(async move {
                let mut input = BufReader::new(s);
                let mut first = String::new();
                input.read_line(&mut first).await.unwrap();
                let mut length = 0usize;
                let mut headers = String::new();
                loop {
                    let mut h = String::new();
                    input.read_line(&mut h).await.unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    let h = h.to_ascii_lowercase();
                    if let Some(n) = h.strip_prefix("content-length:") {
                        length = n.trim().parse().unwrap();
                    }
                    headers.push_str(&h);
                }
                let mut bytes = vec![0; length];
                input.read_exact(&mut bytes).await.unwrap();
                let target = first.split_whitespace().nth(1).unwrap();
                let (status,body)=match target{
                    "/exit"=>(200,"203.0.113.14".to_owned()),
                    "/rules?listen_port=443"=>(200,r#"{"data":{"items":[{"id":"2","listen_port":"443","name":"ak_example1234"},{"id":3,"listen_port":80}]}}"#.to_owned()),
                    "/rules/2/entry-whitelist"=>(200,r#"{"data":{"id":2,"changed":true}}"#.to_owned()),
                    "/rules/3/entry-whitelist"=>(429,"{}".to_owned()),
                    "/api/firewall/pgnfw_fixture1234/add"=>(403,"bad token".to_owned()),
                    "/ggy"=>(200,r#"{"status":400}"#.to_owned()),
                    _=>(500,"unexpected".to_owned()),
                };
                record.lock().unwrap().push((first, headers, bytes));
                input.into_inner().write_all(format!("HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            });
        }
    });
    let exit = format!("{origin}/exit");
    let exits = [exit.as_str()];
    let key = "ak_example1234";
    let rules = run(&json!({"op":"rules","port":443,"key":key}), &origin, &exits)
        .await
        .unwrap();
    assert_eq!(rules["rules"].as_array().unwrap().len(), 1);
    assert_eq!(rules["rules"][0]["summary"], "ak_••••1234");
    let report=run(&json!({"op":"report","timer":true,"key":key,"nodes":[{"rule_id":1,"skip_ip":"203.0.113.14"},{"rule_id":2},{"rule_id":3},{"rule_id":4}]}),&origin,&exits).await.unwrap();
    let kinds: Vec<_> = report["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        ["skipped", "updated", "rate_limited", "rate_limited"]
    );
    let po0 = crate::firewall::report(
        &json!({"urls":[format!("{origin}/api/firewall/pgnfw_fixture1234/add")]}),
    )
    .await;
    assert_eq!(po0[0]["status"], 403);
    let ggy =
        crate::firewall::report(&json!({"kind":"ggy","urls":[format!("{origin}/ggy")]})).await;
    assert_eq!(ggy[0]["body"], r#"{"status":400}"#);
    let calls = hits.lock().unwrap();
    assert_eq!(calls.len(), 6);
    let puts: Vec<_> = calls
        .iter()
        .filter(|(op, _, _)| op.starts_with("PUT "))
        .collect();
    assert_eq!(puts.len(), 2);
    for (_, headers, body) in puts {
        assert!(headers.contains("x-api-key: ak_example1234"));
        assert_eq!(
            serde_json::from_slice::<Value>(body).unwrap()["entry_whitelist"],
            "203.0.113.14"
        );
    }
    assert!(calls
        .iter()
        .any(|(op, h, b)| op.starts_with("POST /api/firewall/")
            && h.contains("content-type: application/json")
            && b.is_empty()));
    assert!(calls
        .iter()
        .any(|(op, h, _)| op.starts_with("GET /ggy ") && !h.contains("user-agent:")));
    job.abort();
}
