//! REJECT on a TUN can tell a connected UDP socket to stop retrying (e.g. QUIC).
//! Quote the app-facing tuple, including a Fake-IP, never the resolved endpoint.
use super::*;

impl Inbound {
    fn unreachable(self, flow: Flow, payload: &[u8]) -> Option<Vec<u8>> {
        let (mut original, header, limit, kind, code) = match self {
            Self::Tun { mtu } => {
                let src = flow.src.ip();
                let dst = flow.dst.ip();
                if [src, dst]
                    .iter()
                    .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
                {
                    return None;
                }
                let reverse = Flow {
                    src: flow.dst,
                    dst: flow.src,
                };
                (response(reverse, payload, 65535)?, 20, mtu.min(576), 3, 3)
            }
            Self::V6 {
                src,
                dst,
                mtu,
                socks: false,
                ..
            } => {
                if src.ip().is_unspecified()
                    || src.ip().is_multicast()
                    || dst.ip().is_multicast()
                    || dst.ip().is_unspecified()
                {
                    return None;
                }
                let wire = crate::ip_stack::udp6_reply(src, dst, payload, 40 + 65535).pop()?;
                (wire, 40, mtu.min(1280), 1, 4)
            }
            _ => return None,
        };
        let outer = header + 8;
        if limit < 2 * outer {
            return None;
        }
        original.truncate(limit - outer);
        let mut packet = vec![0; outer];
        packet[header] = kind;
        packet[header + 1] = code;
        let total = (outer + original.len()) as u16;
        if header == 20 {
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            packet[8] = 64;
            packet[9] = 1;
            packet[12..16].copy_from_slice(&original[16..20]);
            packet[16..20].copy_from_slice(&original[12..16]);
            let sum = checksum(&packet[..20], 0);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
        } else {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(total - 40).to_be_bytes());
            packet[6] = 58;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&original[24..40]);
            packet[24..40].copy_from_slice(&original[8..24]);
        }
        packet.extend_from_slice(&original);
        let pseudo = if header == 20 {
            0
        } else {
            u32::from(!checksum(&packet[8..40], 0)) + 58 + u32::from(total - 40)
        };
        let sum = checksum(&packet[header..], pseudo);
        packet[header + 2..header + 4].copy_from_slice(&sum.to_be_bytes());
        Some(packet)
    }

    pub(super) fn reject(self, tx: &mpsc::Sender<Vec<u8>>, flow: Flow, payload: &[u8]) {
        if let Ok(slot) = tx.try_reserve() {
            if let Some(packet) = self.unreachable(flow, payload) {
                slot.send(packet);
            }
        }
    }
}
