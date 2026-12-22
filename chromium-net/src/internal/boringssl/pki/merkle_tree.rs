// Copyright 2025 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/merkle_tree.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use crate::internal::boringssl::crypto::fipsmodule::sha::{sha256, SHA256_DIGEST_LENGTH};
use crate::internal::boringssl::crypto::internal::crypto_memcmp;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Subtree {
    pub start: u64,
    pub end: u64,
}

fn pow2_smaller(mut n: u64) -> u64 {
    n = n.wrapping_sub(1);
    n |= n >> 1;
    n |= n >> 2;
    n |= n >> 4;
    n |= n >> 8;
    n |= n >> 16;
    n |= n >> 32;
    (n >> 1) + 1
}

impl Subtree {
    pub fn less(&self, t: &Subtree) -> bool {
        self.start < t.start || self.start == t.start && self.end < t.end
    }

    pub fn size(&self) -> u64 {
        self.end.wrapping_sub(self.start)
    }

    pub fn split(&self) -> u64 {
        let n = self.size();
        if n < 2 {
            return self.end;
        }
        self.start.wrapping_add(pow2_smaller(n))
    }

    pub fn left(&self) -> Subtree {
        Subtree { start: self.start, end: self.split() }
    }

    pub fn right(&self) -> Subtree {
        Subtree { start: self.split(), end: self.end }
    }

    pub fn is_valid(&self) -> bool {
        if self.start >= self.end {
            return false;
        }
        let k = self.start & self.start.wrapping_neg();
        self.start == 0 || self.size() <= k
    }

    pub fn contains(&self, i: u64) -> bool {
        self.start <= i && i < self.end
    }

    pub fn contains_subtree(&self, t: &Subtree) -> bool {
        self.start <= t.start && t.end <= self.end
    }
}

pub type TreeHash = [u8; SHA256_DIGEST_LENGTH];

fn next_proof_hash(proof: &mut &[u8]) -> Option<TreeHash> {
    let (ret, rest) = proof.split_first_chunk::<SHA256_DIGEST_LENGTH>()?;
    *proof = rest;
    Some(*ret)
}

pub fn hash_node(left: &TreeHash, right: &TreeHash) -> TreeHash {
    let mut data = [1; 1 + 2 * SHA256_DIGEST_LENGTH];
    data[1..1 + SHA256_DIGEST_LENGTH].copy_from_slice(left);
    data[1 + SHA256_DIGEST_LENGTH..].copy_from_slice(right);
    sha256(&data)
}

pub fn hash_leaf(entry: &[u8]) -> TreeHash {
    sha256(&[&[0], entry].concat())
}

pub fn evaluate_merkle_subtree_consistency_proof(n: u64, subtree: Subtree, mut proof: &[u8], node_hash: &TreeHash) -> Option<TreeHash> {
    if !subtree.is_valid() || n < subtree.end {
        return None;
    }
    let (mut r#fn, mut sn, mut tn) = (subtree.start, subtree.end - 1, n - 1);
    if sn == tn {
        while r#fn != sn {
            r#fn >>= 1;
            sn >>= 1;
            tn >>= 1;
        }
    } else {
        while r#fn != sn && sn & 1 == 1 {
            r#fn >>= 1;
            sn >>= 1;
            tn >>= 1;
        }
    }
    let (mut computed_node, mut computed_root);
    if r#fn == sn {
        (computed_node, computed_root) = (*node_hash, *node_hash);
    } else {
        let first = next_proof_hash(&mut proof)?;
        (computed_node, computed_root) = (first, first);
    }
    while !proof.is_empty() {
        let p = next_proof_hash(&mut proof)?;
        if tn == 0 {
            return None;
        }
        if sn & 1 == 1 || sn == tn {
            if r#fn < sn {
                computed_node = hash_node(&p, &computed_node);
            }
            computed_root = hash_node(&p, &computed_root);
            while sn & 1 == 0 {
                r#fn >>= 1;
                sn >>= 1;
                tn >>= 1;
            }
        } else {
            computed_root = hash_node(&computed_root, &p);
        }
        r#fn >>= 1;
        sn >>= 1;
        tn >>= 1;
    }
    if tn != 0 || crypto_memcmp(&computed_node, node_hash) != 0 {
        return None;
    }
    Some(computed_root)
}

pub fn evaluate_merkle_subtree_inclusion_proof(proof: &[u8], index: u64, entry_hash: &TreeHash, subtree: Subtree) -> Option<TreeHash> {
    if !subtree.is_valid() || !subtree.contains(index) {
        return None;
    }
    let index = index - subtree.start;
    evaluate_merkle_subtree_consistency_proof(subtree.size(), Subtree { start: index, end: index + 1 }, proof, entry_hash)
}

#[derive(Clone, Debug)]
pub struct MerkleTreeInMemory {
    levels: Vec<Vec<TreeHash>>,
}

impl MerkleTreeInMemory {
    pub fn new(entries: &[&[u8]]) -> MerkleTreeInMemory {
        let mut tree = MerkleTreeInMemory { levels: vec![entries.iter().map(|entry| hash_leaf(entry)).collect()] };
        tree.update_levels();
        tree
    }

    pub fn subtree_hash(&self, subtree: Subtree) -> TreeHash {
        assert!(subtree.is_valid() && subtree.end <= self.size(), "invalid subtree");
        let (mut start, mut last) = (subtree.start, subtree.end - 1);
        let mut level = (last - start).trailing_ones() as usize;
        start >>= level;
        last >>= level;
        let mut ret = *self.get_node(level, last);
        while start < last {
            if last & 1 != 0 {
                ret = hash_node(self.get_node(level, last - 1), &ret);
            }
            level += 1;
            start >>= 1;
            last >>= 1;
        }
        ret
    }

    pub fn subtree_inclusion_proof(&self, mut index: u64, subtree: Subtree) -> Vec<u8> {
        assert!(subtree.is_valid() && subtree.end <= self.size() && subtree.contains(index), "invalid inclusion proof input");
        let mut proof = Vec::new();
        let (mut start, mut last) = (subtree.start, subtree.end - 1);
        let mut level = 0;
        while start < last {
            let neighbor = index ^ 1;
            if neighbor < last {
                proof.extend_from_slice(self.get_node(level, neighbor));
            } else if neighbor == last {
                proof.extend_from_slice(&self.subtree_hash(Subtree { start: last << level, end: subtree.end }));
            }
            level += 1;
            start >>= 1;
            index >>= 1;
            last >>= 1;
        }
        proof
    }

    pub fn size(&self) -> u64 {
        self.levels[0].len() as u64
    }

    pub fn get_node(&self, level: usize, index: u64) -> &TreeHash {
        &self.levels[level][index as usize]
    }

    pub fn append(&mut self, entry: &[u8]) {
        self.levels[0].push(hash_leaf(entry));
        self.update_levels();
    }

    fn update_levels(&mut self) {
        let (mut level, mut n) = (1, self.levels[0].len() / 2);
        while n != 0 {
            if level == self.levels.len() {
                self.levels.push(Vec::with_capacity(n));
            }
            while self.levels[level].len() < n {
                let i = self.levels[level].len();
                let h = hash_node(&self.levels[level - 1][2 * i], &self.levels[level - 1][2 * i + 1]);
                self.levels[level].push(h);
            }
            level += 1;
            n /= 2;
        }
    }
}
