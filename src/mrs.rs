use crate::{
    config::invalid,
    ruleset::{self, Set},
};
use std::io;

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (value, next) = self.0.split_at_checked(n).ok_or(invalid("truncated MRS"))?;
        self.0 = next;
        Ok(value)
    }
    fn count(&mut self) -> io::Result<usize> {
        usize::try_from(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
            .map_err(|_| invalid("invalid MRS size"))
    }
    fn words(&mut self) -> io::Result<Vec<u64>> {
        let n = self.count()?;
        let bytes = self.take(n.checked_mul(8).ok_or(invalid("invalid MRS bitmap size"))?)?;
        Ok(bytes
            .chunks_exact(8)
            .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
            .collect())
    }
}
pub struct Domains {
    leaves: Vec<u64>,
    first: Vec<u32>,
    labels: Vec<u8>,
}
impl Domains {
    fn read(r: &mut Reader) -> io::Result<Self> {
        let leaves = r.words()?;
        let bitmap = r.words()?;
        let len = r.count()?;
        if len > 16 << 20 {
            return Err(invalid("MRS domain tree too large"));
        }
        let labels = r.take(len)?.to_vec();
        let nodes = len + 1;
        if leaves.len() < nodes.div_ceil(64) {
            return Err(invalid("missing MRS leaf bits"));
        }
        let mut first = Vec::with_capacity(nodes + 1);
        first.push(0);
        let mut edges = 0;
        for word in bitmap {
            for bit in 0..64 {
                if (word >> bit) & 1 == 0 {
                    edges += 1;
                    if edges > len {
                        return Err(invalid("invalid MRS tree edge"));
                    }
                } else {
                    first.push(edges as u32);
                    if first.len() == nodes + 1 {
                        break;
                    }
                }
            }
            if first.len() == nodes + 1 {
                break;
            }
        }
        if first.len() != nodes + 1
            || edges != len
            || first
                .windows(2)
                .enumerate()
                .any(|(i, w)| w[0] != w[1] && (w[0] as usize) < i)
        {
            return Err(invalid("invalid MRS domain tree"));
        }
        Ok(Self {
            leaves,
            first,
            labels,
        })
    }
    pub fn matches(&self, host: &str) -> bool {
        if host.is_empty() || host.len() > 253 {
            return false;
        }
        let bytes = host.as_bytes();
        let mut pending = vec![(0usize, bytes.len())];
        while let Some((node, i)) = pending.pop() {
            if i == 0 {
                if (self.leaves[node / 64] >> (node % 64)) & 1 == 1 {
                    return true;
                }
                continue;
            }
            for edge in self.first[node] as usize..self.first[node + 1] as usize {
                let label = self.labels[edge];
                match label {
                    b'+' => return true,
                    b'*' if bytes[i - 1] != b'.' => pending.push((
                        edge + 1,
                        bytes[..i]
                            .iter()
                            .rposition(|&c| c == b'.')
                            .map_or(0, |n| n + 1),
                    )),
                    c if c == bytes[i - 1] => pending.push((edge + 1, i - 1)),
                    _ => {}
                }
            }
        }
        false
    }
}
pub fn decode(data: &[u8], behavior: &str) -> io::Result<(Set, usize)> {
    let decoder = ruzstd::decoding::StreamingDecoder::new(data)
        .map_err(|_| invalid("invalid MRS zstd frame"))?;
    let bytes = ruleset::bounded(decoder)?;
    let mut r = Reader(&bytes);
    if r.take(4)? != b"MRS\x01" {
        return Err(invalid("invalid MRS magic"));
    }
    let kind = r.take(1)?[0];
    let count = r.count()?;
    let extra = r.count()?;
    r.take(extra)?;
    if r.take(1)? != [1] {
        return Err(invalid("unsupported MRS version"));
    }
    let set = match (kind, behavior) {
        (0, "domain") => Set::BinaryDomains(Domains::read(&mut r)?),
        (1, "ipcidr") => {
            let n = r.count()?;
            let body = r.take(
                n.checked_mul(32)
                    .ok_or(invalid("invalid MRS range count"))?,
            )?;
            let mut ranges = Vec::with_capacity(n);
            for pair in body.chunks_exact(32) {
                let a = u128::from_be_bytes(pair[..16].try_into().unwrap());
                let b = u128::from_be_bytes(pair[16..].try_into().unwrap());
                if a > b {
                    return Err(invalid("reversed MRS IP range"));
                }
                ranges.push((a, b));
            }
            Set::Ranges(ruleset::merge(ranges))
        }
        _ => return Err(invalid("MRS behavior mismatch or unsupported type")),
    };
    if !r.0.is_empty() {
        return Err(invalid("trailing MRS data"));
    }
    Ok((set, count))
}
