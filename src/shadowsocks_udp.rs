use super::{epoch, Method};
use crate::{
    config::{invalid, Config, Proxy},
    datagram::socks_address,
    relay::Network,
    udp::{Association, Datagram},
};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use chacha20poly1305::{aead::Aead, XChaCha20Poly1305, XNonce};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::{io, net::SocketAddrV4, time::Duration};
use tokio::sync::mpsc;

fn fill(b: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(b)
        .map_err(|_| invalid("random generator unavailable"))
}
fn ecb(key: &[u8], block: &mut [u8; 16], encrypt: bool) {
    if key.len() == 16 {
        let aes = aes::Aes128::new_from_slice(key).unwrap();
        if encrypt {
            aes.encrypt_block(block.into())
        } else {
            aes.decrypt_block(block.into())
        }
    } else {
        let aes = aes::Aes256::new_from_slice(key).unwrap();
        if encrypt {
            aes.encrypt_block(block.into())
        } else {
            aes.decrypt_block(block.into())
        }
    }
}
impl Method {
    fn udp_key(&self, sid: &[u8]) -> io::Result<aead::LessSafeKey> {
        let key = blake3::derive_key(
            "shadowsocks 2022 session subkey",
            &[self.keys.last().unwrap(), sid].concat(),
        );
        Ok(aead::LessSafeKey::new(
            aead::UnboundKey::new(self.alg, &key[..self.alg.key_len()])
                .map_err(|_| invalid("invalid SS key"))?,
        ))
    }
    fn udp_seal(
        &self,
        id: [u8; 8],
        seq: u64,
        packet: &Datagram,
        host: Option<&str>,
    ) -> io::Result<Vec<u8>> {
        let mut addr = socks_address(packet.dst, host)?;
        addr.extend_from_slice(&packet.payload);
        if !self.modern {
            let mut out = vec![0; self.alg.key_len()];
            fill(&mut out)?;
            self.direction(&out)?.seal(&addr, &mut out)?;
            return Ok(out);
        }
        let mut body = vec![0];
        body.extend_from_slice(&epoch()?.to_be_bytes());
        let pad = crate::http_carrier::random_index(901usize.saturating_sub(packet.payload.len()))?;
        body.extend_from_slice(&(pad as u16).to_be_bytes());
        let off = body.len();
        body.resize(off + pad, 0);
        fill(&mut body[off..])?;
        body.extend_from_slice(&addr);
        let mut head = [0; 16];
        head[..8].copy_from_slice(&id);
        head[8..].copy_from_slice(&seq.to_be_bytes());
        let last = self.keys.last().unwrap();
        if self.alg == &aead::CHACHA20_POLY1305 {
            let mut nonce = [0; 24];
            fill(&mut nonce)?;
            let mut out = nonce.to_vec();
            out.extend(
                XChaCha20Poly1305::new_from_slice(last)
                    .unwrap()
                    .encrypt(
                        XNonce::from_slice(&nonce),
                        [&head[..], &body].concat().as_ref(),
                    )
                    .map_err(|_| invalid("SS UDP seal failed"))?,
            );
            return Ok(out);
        }
        let mut first = head;
        ecb(&self.keys[0], &mut first, true);
        let mut out = first.to_vec();
        for pair in self.keys.windows(2) {
            let mut block = head;
            for (b, h) in block.iter_mut().zip(blake3::hash(&pair[1]).as_bytes()) {
                *b ^= *h;
            }
            ecb(&pair[0], &mut block, true);
            out.extend_from_slice(&block);
        }
        let nonce = aead::Nonce::assume_unique_for_key(head[4..].try_into().unwrap());
        self.udp_key(&id)?
            .seal_in_place_append_tag(nonce, aead::Aad::empty(), &mut body)
            .map_err(|_| invalid("SS UDP seal failed"))?;
        out.extend(body);
        Ok(out)
    }
    fn udp_open(
        &self,
        id: [u8; 8],
        data: &mut [u8],
        assoc: &Association,
    ) -> Option<(SocketAddrV4, Vec<u8>)> {
        let decoded;
        let plain = if !self.modern {
            let (salt, body) = data.split_at_mut_checked(self.alg.key_len())?;
            self.direction(salt).ok()?.open(body).ok()?
        } else {
            let last = self.keys.last()?;
            let body = if self.alg == &aead::CHACHA20_POLY1305 {
                let (nonce, cipher) = data.split_at_checked(24)?;
                decoded = XChaCha20Poly1305::new_from_slice(last)
                    .ok()?
                    .decrypt(XNonce::from_slice(nonce), cipher)
                    .ok()?;
                decoded.get(16..)?
            } else {
                let (encrypted, cipher) = data.split_at_mut_checked(16)?;
                let mut head: [u8; 16] = encrypted.try_into().ok()?;
                ecb(last, &mut head, false);
                self.udp_key(&head[..8])
                    .ok()?
                    .open_in_place(
                        aead::Nonce::assume_unique_for_key(head[4..].try_into().ok()?),
                        aead::Aad::empty(),
                        cipher,
                    )
                    .ok()?
            };
            if body.len() < 19
                || body[0] != 1
                || body[9..17] != id
                || epoch()
                    .ok()?
                    .abs_diff(u64::from_be_bytes(body[1..9].try_into().ok()?))
                    > 30
            {
                return None;
            }
            let padding = u16::from_be_bytes([body[17], body[18]]) as usize;
            body.get(19 + padding..)?
        };
        let (source, offset) = assoc.socks_source(plain)?;
        Some((source, plain[offset..].to_vec()))
    }
    pub(crate) async fn udp(
        &self,
        cfg: &std::sync::Arc<Config>,
        node: &Proxy,
        net: &impl Network,
        assoc: &Association,
        mut queue: mpsc::Receiver<Datagram>,
    ) -> io::Result<()> {
        let endpoint = crate::udp::node_address(cfg, node, net).await?;
        let socket =
            crate::udp::packet_socket(cfg, cfg.packet_parent(node)?, endpoint.into(), net).await?;
        let mut id = [0; 8];
        fill(&mut id)?;
        let mut sequence = 0u64;
        let mut buf = vec![0; 65535];
        let mut idle = crate::udp::Idle::new();
        loop {
            idle.touch();
            tokio::select! {
                out=queue.recv()=>{let Some(packet)=out else{break};
                    let sealed=self.udp_seal(id,sequence,&packet,assoc.remote_name.as_deref())?;sequence=sequence.checked_add(1).ok_or(invalid("SS UDP sequence exhausted"))?;
                    if sealed.len()<=65507 {socket.send(&sealed).await?;assoc.meter.count(packet.payload.len(),true);}
                },
                n=socket.recv(&mut buf)=>{let n=n?;if let Some((source,body))=self.udp_open(id,&mut buf[..n],assoc){
                    assoc.deliver(source,&body).await?;
                }},
                _=idle.expired()=>break,
            }
        }
        Ok(())
    }
}
