use crate::{
    carrier::{h2_connect, pipe, send_h2, Carrier},
    config::invalid,
    transport::BoxStream,
};
use bytes::Bytes;
use http::{uri::PathAndQuery, HeaderName, HeaderValue, Method, Request, Uri, Version};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use std::{collections::BTreeMap, io, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpOptions {
    method: String,
    path: Vec<String>,
    headers: BTreeMap<String, Vec<String>>,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct H2Options {
    host: Vec<String>,
    path: String,
}

pub fn random_index(len: usize) -> io::Result<usize> {
    if len <= 1 {
        return Ok(0);
    }
    let count = u32::try_from(len).map_err(|_| invalid("too many choices"))?;
    let threshold = count.wrapping_neg() % count;
    loop {
        let mut bytes = [0; 4];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| invalid("random generator unavailable"))?;
        let n = u32::from_ne_bytes(bytes);
        if n >= threshold {
            return Ok((n % count) as usize);
        }
    }
}
fn path(raw: &str) -> io::Result<PathAndQuery> {
    let p = if raw.starts_with('/') {
        raw.to_owned()
    } else {
        format!("/{raw}")
    };
    p.parse().map_err(io::Error::other)
}
impl H2Options {
    pub fn carrier(self, tls: bool) -> io::Result<Carrier> {
        let path = path(&self.path)?;
        let mut uris = Vec::new();
        let mut hosts = self.host;
        hosts.retain(|s| !s.is_empty());
        if hosts.is_empty() {
            hosts.push("www.example.com".into());
        }
        for host in hosts {
            uris.push(
                Uri::builder()
                    .scheme(if tls { "https" } else { "http" })
                    .authority(host)
                    .path_and_query(path.clone())
                    .build()
                    .map_err(io::Error::other)?,
            );
        }
        Ok(Carrier::H2(uris))
    }
}
pub struct HttpHeader {
    method: Method,
    paths: Vec<PathAndQuery>,
    fields: BTreeMap<String, Vec<String>>,
}
impl HttpOptions {
    pub fn carrier(self, host: &str) -> io::Result<Carrier> {
        let method = if self.method.trim().is_empty() {
            Method::GET
        } else {
            self.method.trim().parse().map_err(io::Error::other)?
        };
        let mut paths = self
            .path
            .iter()
            .filter(|p| !p.is_empty())
            .map(|p| path(p))
            .collect::<io::Result<Vec<_>>>()?;
        if paths.is_empty() {
            paths.push(PathAndQuery::from_static("/"));
        }
        let mut fields = BTreeMap::<String, Vec<String>>::new();
        for (name, values) in self.headers {
            if values.is_empty() {
                continue;
            }
            let name: HeaderName = name.trim().parse().map_err(io::Error::other)?;
            if name == http::header::CONTENT_LENGTH {
                continue;
            }
            for v in &values {
                HeaderValue::from_str(v).map_err(io::Error::other)?;
            }
            fields
                .entry(name.as_str().to_owned())
                .or_default()
                .extend(values);
        }
        HeaderValue::from_str(host).map_err(io::Error::other)?;
        fields
            .entry("host".into())
            .or_insert_with(|| vec![host.to_owned()]);
        fields
            .entry("user-agent".into())
            .or_insert_with(|| vec!["Go-http-client/1.1".to_owned()]);
        Ok(Carrier::Http(HttpHeader {
            method,
            paths,
            fields,
        }))
    }
}
impl HttpHeader {
    pub fn stream(&self, wire: BoxStream) -> io::Result<BoxStream> {
        let mut prefix = format!(
            "{} {} HTTP/1.1\r\n",
            self.method,
            self.paths[random_index(self.paths.len())?]
        );
        for (name, values) in &self.fields {
            let value = &values[random_index(values.len())?];
            prefix.push_str(&format!("{name}: {value}\r\n"));
        }
        Ok(pipe(move |app| async move {
            let (mut reader, mut writer) = tokio::io::split(app);
            let (mut rx, mut tx) = tokio::io::split(wire);
            let up = async {
                let mut first = vec![0; 16384];
                let n = reader.read(&mut first).await?;
                if n > 0 {
                    let header = format!("{prefix}Content-Length: {n}\r\n\r\n");
                    tx.write_all(header.as_bytes()).await?;
                    tx.write_all(&first[..n]).await?;
                    tx.flush().await?;
                    tokio::io::copy(&mut reader, &mut tx).await?;
                }
                tx.shutdown().await
            };
            let down = async {
                let mut r = tokio::io::BufReader::new(&mut rx);
                let mut tail = 0u32;
                let mut complete = false;
                for _ in 0..8192 {
                    tail = (tail << 8) | u32::from(r.read_u8().await?);
                    if tail == 0x0d0a0d0a {
                        complete = true;
                        break;
                    }
                }
                if !complete {
                    return Err(invalid("oversized HTTP transport response header"));
                }
                tokio::io::copy_buf(&mut r, &mut writer).await?;
                writer.shutdown().await
            };
            tokio::try_join!(up, down)?;
            Ok(())
        }))
    }
}
pub async fn h2(wire: BoxStream, uris: &[Uri]) -> io::Result<BoxStream> {
    let mut conn = h2_connect(wire)
        .await?
        .ready()
        .await
        .map_err(io::Error::other)?;
    let req = Request::put(&uris[random_index(uris.len())?])
        .version(Version::HTTP_2)
        .header("accept-encoding", "identity")
        .header("user-agent", "Go-http-client/2.0")
        .body(())
        .map_err(io::Error::other)?;
    let (response, mut stream) = conn.send_request(req, false).map_err(io::Error::other)?;
    Ok(pipe(move |app| async move {
        let (mut reader, mut writer) = tokio::io::split(app);
        let up = async {
            let mut chunk = vec![0; 32768];
            loop {
                let n = reader.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                send_h2(&mut stream, Bytes::copy_from_slice(&chunk[..n])).await?;
            }
            stream
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)
        };
        let down = async {
            let resp = tokio::time::timeout(Duration::from_secs(10), response)
                .await?
                .map_err(io::Error::other)?;
            if resp.status() != 200 {
                return Err(invalid("HTTP/2 transport request rejected"));
            }
            let mut body = resp.into_body();
            while let Some(data) = body.data().await {
                let data = data.map_err(io::Error::other)?;
                writer.write_all(&data).await?;
                body.flow_control()
                    .release_capacity(data.len())
                    .map_err(io::Error::other)?;
            }
            writer.shutdown().await
        };
        tokio::try_join!(up, down)?;
        Ok(())
    }))
}
