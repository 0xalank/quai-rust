//! Post-quantum hash-only UTXO Merkle accumulator (Keccak-256 compressed binary
//! radix Merkle tree / Utreexo-style stateless inclusion proofs).
//!
//! Replaces quantum-vulnerable `MuHash3072` (broken by Shor's algorithm over
//! $\mathbb{F}_p^*$) behind a fork/feature gate while preserving:
//! - **Canonical, insertion/deletion order-independent 32-byte roots**
//! - **Hash-only post-quantum security** (pure Keccak-256, domain-separated:
//!   ~2^85 generic quantum query collision resistance per BHT/CNS 2^(n/3) and
//!   2^128 quantum preimage resistance per Grover 2^(n/2); switching to a 384-bit
//!   hash such as SHA3-384 raises generic quantum collision resistance to ~2^128)
//! - **Compact stateless inclusion proofs**: `~log2(N)` 32-byte sibling hashes
//!   (~320–640 B for 1k–1M UTXOs) verified in microseconds.
use quai_primitives::{transaction::keccak, Hash};
use std::sync::Arc;

const LEAF_DOMAIN_TAG: u8 = 0x00;
const INTERNAL_DOMAIN_TAG: u8 = 0x01;

/// Empty accumulator root (`[0u8; 32]`).
pub const EMPTY_UTXO_MERKLE_ROOT: Hash = [0u8; 32];

fn hash_leaf(key: &Hash) -> Hash {
    let mut pre = [0u8; 33];
    pre[0] = LEAF_DOMAIN_TAG;
    pre[1..].copy_from_slice(key);
    keccak(&pre)
}

fn hash_internal(left: &Hash, right: &Hash) -> Hash {
    let mut pre = [0u8; 65];
    pre[0] = INTERNAL_DOMAIN_TAG;
    pre[1..33].copy_from_slice(left);
    pre[33..65].copy_from_slice(right);
    keccak(&pre)
}

#[inline]
fn bit_at(key: &Hash, depth: usize) -> bool {
    let byte_idx = depth >> 3;
    let bit_idx = 7 - (depth & 7);
    ((key[byte_idx] >> bit_idx) & 1) != 0
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Empty,
    Leaf {
        key: Hash,
        hash: Hash,
    },
    Branch {
        hash: Hash,
        left: Arc<Node>,
        right: Arc<Node>,
    },
}

impl Node {
    fn hash(&self) -> Hash {
        match self {
            Self::Empty => EMPTY_UTXO_MERKLE_ROOT,
            Self::Leaf { hash, .. } | Self::Branch { hash, .. } => *hash,
        }
    }

    fn branch(left: Arc<Node>, right: Arc<Node>) -> Arc<Node> {
        match (&*left, &*right) {
            (Self::Empty, Self::Empty) => Arc::new(Self::Empty),
            (Self::Leaf { .. }, Self::Empty) => left,
            (Self::Empty, Self::Leaf { .. }) => right,
            _ => {
                let hash = hash_internal(&left.hash(), &right.hash());
                Arc::new(Self::Branch { hash, left, right })
            }
        }
    }

    fn insert(node: &Arc<Node>, key: Hash, depth: usize) -> (Arc<Node>, bool) {
        match &**node {
            Self::Empty => (
                Arc::new(Self::Leaf {
                    key,
                    hash: hash_leaf(&key),
                }),
                true,
            ),
            Self::Leaf { key: existing, .. } => {
                if *existing == key {
                    return (Arc::clone(node), false);
                }
                // Distinct 256-bit keys must split at some bit depth < 256.
                if depth >= 256 {
                    return (Arc::clone(node), false);
                }
                let existing_key = *existing;
                let existing_leaf = Arc::clone(node);
                let new_leaf = Arc::new(Self::Leaf {
                    key,
                    hash: hash_leaf(&key),
                });
                (Self::split_two(existing_key, existing_leaf, key, new_leaf, depth), true)
            }
            Self::Branch { left, right, .. } => {
                if depth >= 256 {
                    return (Arc::clone(node), false);
                }
                if bit_at(&key, depth) {
                    let (new_right, inserted) = Self::insert(right, key, depth + 1);
                    if !inserted {
                        return (Arc::clone(node), false);
                    }
                    (Self::branch(Arc::clone(left), new_right), true)
                } else {
                    let (new_left, inserted) = Self::insert(left, key, depth + 1);
                    if !inserted {
                        return (Arc::clone(node), false);
                    }
                    (Self::branch(new_left, Arc::clone(right)), true)
                }
            }
        }
    }

    fn split_two(
        k1: Hash,
        n1: Arc<Node>,
        k2: Hash,
        n2: Arc<Node>,
        depth: usize,
    ) -> Arc<Node> {
        // Find the first bit depth >= `depth` where `k1` and `k2` differ,
        // then build the canonical branch path bottom-up (no deep recursion).
        let mut split = depth;
        while split < 256 && bit_at(&k1, split) == bit_at(&k2, split) {
            split += 1;
        }
        let mut acc = if split < 256 && bit_at(&k1, split) {
            Self::branch(n2, n1)
        } else {
            Self::branch(n1, n2)
        };
        let empty = Arc::new(Self::Empty);
        for d in (depth..split).rev() {
            acc = if bit_at(&k1, d) {
                Self::branch(Arc::clone(&empty), acc)
            } else {
                Self::branch(acc, Arc::clone(&empty))
            };
        }
        acc
    }

    fn remove(node: &Arc<Node>, key: &Hash, depth: usize) -> (Arc<Node>, bool) {
        match &**node {
            Self::Empty => (Arc::clone(node), false),
            Self::Leaf { key: existing, .. } => {
                if existing == key {
                    (Arc::new(Self::Empty), true)
                } else {
                    (Arc::clone(node), false)
                }
            }
            Self::Branch { left, right, .. } => {
                if depth >= 256 {
                    return (Arc::clone(node), false);
                }
                if bit_at(key, depth) {
                    let (new_right, removed) = Self::remove(right, key, depth + 1);
                    if !removed {
                        return (Arc::clone(node), false);
                    }
                    (Self::branch(Arc::clone(left), new_right), true)
                } else {
                    let (new_left, removed) = Self::remove(left, key, depth + 1);
                    if !removed {
                        return (Arc::clone(node), false);
                    }
                    (Self::branch(new_left, Arc::clone(right)), true)
                }
            }
        }
    }

    fn contains(&self, key: &Hash, depth: usize) -> bool {
        let mut cur = self;
        let mut d = depth;
        loop {
            match cur {
                Self::Empty => return false,
                Self::Leaf { key: existing, .. } => return existing == key,
                Self::Branch { left, right, .. } => {
                    if d >= 256 {
                        return false;
                    }
                    cur = if bit_at(key, d) { right } else { left };
                    d += 1;
                }
            }
        }
    }

    fn prove(&self, key: &Hash) -> Option<UtxoInclusionProof> {
        let mut siblings = Vec::new();
        let mut cur = self;
        let mut d = 0usize;
        loop {
            match cur {
                Self::Empty => return None,
                Self::Leaf { key: existing, .. } => {
                    if existing == key {
                        return Some(UtxoInclusionProof { siblings });
                    }
                    return None;
                }
                Self::Branch { left, right, .. } => {
                    if d >= 256 {
                        return None;
                    }
                    if bit_at(key, d) {
                        siblings.push(left.hash());
                        cur = right;
                    } else {
                        siblings.push(right.hash());
                        cur = left;
                    }
                    d += 1;
                }
            }
        }
    }
}

/// Compact stateless inclusion proof for a single UTXO hash in `UtxoMerkleAccumulator`.
///
/// `siblings[d]` holds the 32-byte sibling hash at bit depth `d` (`0` = root child).
/// Wire format: `depth_u16_be (2 B) || siblings (depth * 32 B)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoInclusionProof {
    pub siblings: Vec<Hash>,
}

impl UtxoInclusionProof {
    /// Serialized proof size in bytes (`2 + siblings.len() * 32`).
    pub fn wire_len(&self) -> usize {
        2 + self.siblings.len() * 32
    }

    /// Encode proof into canonical compact bytes.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        if self.siblings.len() > 256 {
            return Err("proof depth exceeds 256 bits");
        }
        let len_u16 = self.siblings.len() as u16;
        let mut out = Vec::with_capacity(self.wire_len());
        out.extend_from_slice(&len_u16.to_be_bytes());
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        Ok(out)
    }

    /// Decode proof from canonical compact bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 2 {
            return Err("proof too short");
        }
        let count = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
        if count > 256 {
            return Err("proof depth exceeds 256 bits");
        }
        if bytes.len() != 2 + count * 32 {
            return Err("proof length mismatch");
        }
        let mut siblings = Vec::with_capacity(count);
        for chunk in bytes[2..].chunks_exact(32) {
            let mut h = [0u8; 32];
            h.copy_from_slice(chunk);
            siblings.push(h);
        }
        Ok(Self { siblings })
    }

    /// Statelessly compute the implied Merkle root for `leaf_key` given this proof.
    pub fn implied_root(&self, leaf_key: &Hash) -> Option<Hash> {
        if self.siblings.len() > 256 {
            return None;
        }
        let mut acc = hash_leaf(leaf_key);
        for (depth, sibling) in self.siblings.iter().enumerate().rev() {
            acc = if bit_at(leaf_key, depth) {
                hash_internal(sibling, &acc)
            } else {
                hash_internal(&acc, sibling)
            };
        }
        Some(acc)
    }

    /// Statelessly verify that `leaf_key` is committed in `expected_root`.
    pub fn verify(&self, expected_root: &Hash, leaf_key: &Hash) -> bool {
        if *expected_root == EMPTY_UTXO_MERKLE_ROOT {
            return false;
        }
        self.implied_root(leaf_key)
            .is_some_and(|root| root == *expected_root)
    }
}

/// Persistent copy-on-write hash-only UTXO Merkle accumulator (Keccak-256).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoMerkleAccumulator {
    root: Arc<Node>,
    len: u64,
}

impl Default for UtxoMerkleAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl UtxoMerkleAccumulator {
    pub fn new() -> Self {
        Self {
            root: Arc::new(Node::Empty),
            len: 0,
        }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn root(&self) -> Hash {
        self.root.hash()
    }

    /// Insert a UTXO hash. Returns `true` if newly inserted, `false` if already present.
    pub fn add(&mut self, utxo_hash: Hash) -> bool {
        let (new_root, inserted) = Node::insert(&self.root, utxo_hash, 0);
        if inserted {
            self.root = new_root;
            self.len = self.len.saturating_add(1);
        }
        inserted
    }

    /// Remove a spent UTXO hash. Returns `true` if present and removed.
    pub fn remove(&mut self, utxo_hash: &Hash) -> bool {
        let (new_root, removed) = Node::remove(&self.root, utxo_hash, 0);
        if removed {
            self.root = new_root;
            self.len = self.len.saturating_sub(1);
        }
        removed
    }

    /// Check membership in O(log N).
    pub fn contains(&self, utxo_hash: &Hash) -> bool {
        self.root.contains(utxo_hash, 0)
    }

    /// Generate a compact stateless inclusion proof for `utxo_hash` in O(log N).
    pub fn prove(&self, utxo_hash: &Hash) -> Option<UtxoInclusionProof> {
        self.root.prove(utxo_hash)
    }

    /// Statelessly verify an inclusion proof against `root`.
    pub fn verify_proof(root: &Hash, utxo_hash: &Hash, proof: &UtxoInclusionProof) -> bool {
        proof.verify(root, utxo_hash)
    }

    /// Statelessly verify a batch of `(utxo_hash, proof)` pairs against `root`.
    pub fn verify_batch(root: &Hash, items: &[(Hash, UtxoInclusionProof)]) -> bool {
        items
            .iter()
            .all(|(leaf, proof)| proof.verify(root, leaf))
    }
}
