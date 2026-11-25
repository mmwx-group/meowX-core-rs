use super::*;
use crate::{
    control::RT,
    panel::{self, Channel},
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[test]
fn signed_panel_push_survives_restart_and_stale_ack() {
    let _guard = crate::CONNECTION_TEST.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    panel::running(false);
    panel::home(tmp.path()).unwrap();
    RT.block_on(async {
 let net=TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=net.local_addr().unwrap();
 let c=Channel{base:format!("http://{addr}"),rt:"test-readonly".into(),..Default::default()};
 let signer=Ed25519KeyPair::from_seed_unchecked(&[11;32]).unwrap();let license=signer.public_key().as_ref().to_vec();
 let master=StaticSecret::from([18;32]);let public=PublicKey::from(&master);
 let key=STANDARD.encode(public.as_bytes());let exp=now()/1000+300;let signed=format!("mmx-cert-v1\n{key}\n127.0.0.1\n{exp}");
 let cert=json!({"masterPub":key,"expireUnix":exp,"domain":"127.0.0.1","sig":STANDARD.encode(signer.sign(signed.as_bytes()).as_ref())});
 let parsed:Cert=serde_json::from_value(cert.clone()).unwrap();assert!(parsed.verify("other.test",&license).is_err());assert!(parsed.verify("127.0.0.1",&[0;32]).is_err());
 panel::action(&json!({"op":"configure","activeSource":c.base,"channels":[&c],"subs":[{"base":c.base,"key":"sub","rev":"a"}]}),None).unwrap();
 let peer=tokio::spawn(async move{
 let (raw,_)=net.accept().await.unwrap();let mut reader=BufReader::new(raw);let mut line=String::new();reader.read_line(&mut line).await.unwrap();assert!(line.starts_with("GET /api/secure/cert "));
 loop{line.clear();reader.read_line(&mut line).await.unwrap();if line=="\r\n"{break}}let body=cert.to_string();reader.into_inner().write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
 let (raw,_)=net.accept().await.unwrap();let mut ws=tokio_tungstenite::accept_hdr_async(raw,|r:&tokio_tungstenite::tungstenite::handshake::server::Request,response|{assert_eq!(r.uri(),"/api/secure/ws");Ok(response)}).await.unwrap();
 let hello=ws.next().await.unwrap().unwrap().into_data();let ephemeral=PublicKey::from(<[u8;32]>::try_from(hello.as_ref()).unwrap());
 let shared=master.diffie_hellman(&ephemeral);let salt=[hello.as_ref(),public.as_bytes()].concat();
 let from_client=derive(shared.as_bytes(),&salt,b"mmx-secure-ws-c2s-v1").unwrap();let to_client=derive(shared.as_bytes(),&salt,b"mmx-secure-ws-s2c-v1").unwrap();
 let auth=ws.next().await.unwrap().unwrap().into_data();assert_eq!(&auth[..8],&[0;8]);let data=open(&from_client,counter(0),&mut auth[8..].to_vec()).unwrap();assert_eq!(data["rt"],"test-readonly");assert!(data["token"].is_null());
 let frame=|n:u64,r:&str|[n.to_be_bytes().as_slice(),&seal(&to_client,counter(n),&json!({"type":"subscription_changed","subs":[{"key":"sub","rev":r}]})).unwrap()].concat();
 for b in [frame(0,"b"),frame(0,"forged-replay"),{let mut b=frame(1,"tampered");b[12]^=1;b},frame(1,"c")]{ws.send(Message::Binary(b.into())).await.unwrap()}
 ws.close(None).await.unwrap();
 });
 let mut received=Vec::new();
 timeout(Duration::from_secs(8),listen(&c,&license,||{},|v,t|{
 received.push(v["subs"][0]["rev"].clone());panel::test_apply(&c,v,t)
 })).await.unwrap().unwrap();peer.await.unwrap();assert_eq!(received,vec![json!("b"),json!("c")]);
 let events=crate::observe::events();assert!(events.as_array().unwrap().iter().any(|e|e["data"]["type"]=="meowSubChanged" && e["data"]["data"]["rev"]=="c"));
 let empty=tempfile::tempdir().unwrap();panel::home(empty.path()).unwrap();panel::home(tmp.path()).unwrap();
 let pending=panel::action(&json!({"op":"pending"}),None).unwrap();assert_eq!(pending["items"][0]["rev"],"c");
 for (rev,removed) in [("b",0),("c",1)]{assert_eq!(panel::action(&json!({"op":"ack","items":[{"base":c.base,"key":"sub","rev":rev}]}),None).unwrap()["removed"],removed)}
 let ack=panel::test_apply(&c,json!({"type":"entry_failover","rev":17,"chainId":4,"domain":"peer.test","ports":[8443],"healthyIPs":["192.0.2.9"]}),now()).unwrap();assert_eq!(ack[0]["rev"],17);
 assert!(panel::override_ips("peer.test",443).is_none());assert_eq!(panel::override_ips("PEER.test.",8443).unwrap()[0].to_string(),"192.0.2.9");
 });
    panel::action(&json!({"op":"configure","channels":[]}), None).unwrap();
}
