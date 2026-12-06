//! Post-quantum hash-only UTXO Merkle accumulator: Flat-Bucketed Sharded Merkle Tree
//! with 384-bit (`BLAKE2b-384`) internal nodes compressed to a 32-byte header root.
//!
//! Replaces quantum-vulnerable `MuHash3072` (broken by Shor's algorithm over
//! $\mathbb{F}_p^*$) behind the opt-in QIP-B fork gate while providing:
//! - **Canonical, insertion/deletion order-independent 32-byte roots**
//! - **Full 128-bit post-quantum collision resistance**: domain-separated `BLAKE2b-384`
//!   (512-bit chaining state, 48-byte internal nodes -> ~2^128 BHT quantum collision and
//!   ~2^192 classical collision), compressed via domain-separated `BLAKE2b-256` at the
//!   32-byte header `utxo_root` (`~2^128` Grover preimage / second-preimage).
//! - **Cache-friendly flat-bucketed sharded layout**: 2^16 = 65,536 flat buckets split
//!   into 256 copy-on-write `Arc<Shard>` segments (each a contiguous 511-hash top array +
//!   256 sorted leaf `Vec<Hash>` buckets) beneath a 511-hash upper array (~24.5 KB).
//!   Avoids per-node heap fragmentation, supports fast batched per-block updates
//!   (`apply_batch`), preserves $O(1)$ speculative cloning via `Arc<Shard>` CoW, and maps
//!   cleanly to flat key-value persistence (`u16 -> sorted leaves`).
//! - **Compact stateless inclusion proofs**: 16 top-tree siblings + in-bucket radix
//!   siblings (~20 siblings * 48 B ≈ 960 B at 1M UTXOs) for light wallets and zkVM blocks.
//! - **Resumable, early-reject bucket snap-sync**: any bucket `0..65,535` can be fetched
//!   from any peer in any order and verified immediately against the header root via a
//!   fixed 16-sibling `BucketProof`.
use blake2::{
    digest::{
        consts::{U32, U48},
        Digest,
    },
    Blake2b,
};
use quai_primitives::Hash;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

type Blake2b384 = Blake2b<U48>;
type Blake2b256 = Blake2b<U32>;

/// 48-byte internal Merkle node digest (`BLAKE2b-384`).
pub type InternalHash = [u8; 48];

/// Size of each internal Merkle digest in bytes.
pub const INTERNAL_HASH_LEN: usize = 48;

/// Prefix bit depth of the flat bucket table (`2^16 = 65,536` buckets).
pub const BUCKET_BITS: usize = 16;

/// Number of flat buckets (`65,536`).
pub const NUM_BUCKETS: usize = 1 << BUCKET_BITS;

/// Upper shard prefix depth (`2^8 = 256` CoW shards, each holding 256 buckets).
const SHARD_PREFIX_BITS: usize = 8;
const NUM_SHARDS: usize = 1 << SHARD_PREFIX_BITS;
const BUCKETS_PER_SHARD_BITS: usize = BUCKET_BITS - SHARD_PREFIX_BITS; // 8
const BUCKETS_PER_SHARD: usize = 1 << BUCKETS_PER_SHARD_BITS; // 256
const SHARD_TREE_NODES: usize = 2 * BUCKETS_PER_SHARD - 1; // 511
const UPPER_TREE_NODES: usize = 2 * NUM_SHARDS - 1; // 511

const LEAF_DOMAIN_TAG: u8 = 0x00;
const INTERNAL_DOMAIN_TAG: u8 = 0x01;
const ROOT_DOMAIN_TAG: u8 = 0x02;

/// Empty accumulator 32-byte header root (`[0u8; 32]`).
pub const EMPTY_UTXO_MERKLE_ROOT: Hash = [0u8; 32];

/// Canonical empty 48-byte subtree/bucket sentinel.
pub const EMPTY_INTERNAL_HASH: InternalHash = [0u8; INTERNAL_HASH_LEN];

fn hash_leaf(key: &Hash) -> InternalHash {
    let mut h = Blake2b384::new();
    h.update([LEAF_DOMAIN_TAG]);
    h.update(key);
    let digest = h.finalize();
    let mut out = [0u8; INTERNAL_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

fn hash_internal(left: &InternalHash, right: &InternalHash) -> InternalHash {
    let mut h = Blake2b384::new();
    h.update([INTERNAL_DOMAIN_TAG]);
    h.update(left);
    h.update(right);
    let digest = h.finalize();
    let mut out = [0u8; INTERNAL_HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

fn hash_root_32(top_root: &InternalHash) -> Hash {
    let mut h = Blake2b256::new();
    h.update([ROOT_DOMAIN_TAG]);
    h.update(top_root);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Precomputed canonical empty hashes at top-tree depths `0..=16`:
/// `empty_top_hashes()[16] = EMPTY_INTERNAL_HASH`,
/// `empty_top_hashes()[d]  = hash_internal(empty[d+1], empty[d+1])`.
fn empty_top_hashes() -> &'static [InternalHash; BUCKET_BITS + 1] {
    static CACHE: OnceLock<[InternalHash; BUCKET_BITS + 1]> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut table = [EMPTY_INTERNAL_HASH; BUCKET_BITS + 1];
        for d in (0..BUCKET_BITS).rev() {
            let child = table[d + 1];
            table[d] = hash_internal(&child, &child);
        }
        table
    })
}

#[inline]
fn bit_at(key: &Hash, depth: usize) -> bool {
    let byte_idx = depth >> 3;
    let bit_idx = 7 - (depth & 7);
    ((key[byte_idx] >> bit_idx) & 1) != 0
}

#[inline]
pub fn bucket_id_of(key: &Hash) -> u16 {
    u16::from_be_bytes([key[0], key[1]])
}

/// Compute the canonical 48-byte hash of a sorted slice of distinct UTXO hashes
/// all sharing the same 16-bit bucket prefix (depth starts at `BUCKET_BITS = 16`).
/// Uses zero heap allocations and iterative shared-prefix folding so even a 240-bit
/// shared prefix never overflows the stack.
pub fn compute_bucket_hash(sorted_keys: &[Hash]) -> InternalHash {
    bucket_subtree_hash(sorted_keys, BUCKET_BITS)
}

fn bucket_subtree_hash(keys: &[Hash], depth: usize) -> InternalHash {
    match keys.len() {
        0 => EMPTY_INTERNAL_HASH,
        1 => hash_leaf(&keys[0]),
        _ => {
            if depth >= 256 {
                return hash_leaf(&keys[0]);
            }
            // Fast iterative walk over any common prefix shared by first and last sorted keys.
            let first = &keys[0];
            let last = &keys[keys.len() - 1];
            let mut split_depth = depth;
            while split_depth < 256 && bit_at(first, split_depth) == bit_at(last, split_depth) {
                split_depth += 1;
            }
            let mut acc = if split_depth >= 256 {
                hash_leaf(first)
            } else {
                let mid = keys.partition_point(|k| !bit_at(k, split_depth));
                let left_h = bucket_subtree_hash(&keys[..mid], split_depth + 1);
                let right_h = bucket_subtree_hash(&keys[mid..], split_depth + 1);
                hash_internal(&left_h, &right_h)
            };
            // Fold the shared prefix bits from `split_depth - 1` back up to `depth`.
            for d in (depth..split_depth).rev() {
                acc = if bit_at(first, d) {
                    hash_internal(&EMPTY_INTERNAL_HASH, &acc)
                } else {
                    hash_internal(&acc, &EMPTY_INTERNAL_HASH)
                };
            }
            acc
        }
    }
}

/// Append the in-bucket radix sibling hashes for `target` (starting at depth `BUCKET_BITS`)
/// onto `siblings`. Assumes `keys` is strictly sorted and contains `target`.
fn append_bucket_siblings(keys: &[Hash], target: &Hash, depth: usize, siblings: &mut Vec<InternalHash>) {
    if keys.len() <= 1 || depth >= 256 {
        return;
    }
    let first = &keys[0];
    let last = &keys[keys.len() - 1];
    let mut split_depth = depth;
    while split_depth < 256 && bit_at(first, split_depth) == bit_at(last, split_depth) {
        siblings.push(EMPTY_INTERNAL_HASH);
        split_depth += 1;
    }
    if split_depth >= 256 {
        return;
    }
    let mid = keys.partition_point(|k| !bit_at(k, split_depth));
    if bit_at(target, split_depth) {
        siblings.push(bucket_subtree_hash(&keys[..mid], split_depth + 1));
        append_bucket_siblings(&keys[mid..], target, split_depth + 1, siblings);
    } else {
        siblings.push(bucket_subtree_hash(&keys[mid..], split_depth + 1));
        append_bucket_siblings(&keys[..mid], target, split_depth + 1, siblings);
    }
}

/// One copy-on-write shard covering 256 contiguous flat buckets (`bucket_id >> 8 == shard_id`).
/// Stores its 8-level binary Merkle subtree in a single contiguous 511-node flat array
/// (0-indexed heap layout: root at `0`, children of `i` at `2*i+1` and `2*i+2`,
/// bucket `b` at leaf index `255 + b`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Shard {
    nodes: Box<[InternalHash; SHARD_TREE_NODES]>,
    buckets: Box<[Vec<Hash>; BUCKETS_PER_SHARD]>,
    live_count: u64,
}

impl Shard {
    fn new_empty() -> Self {
        let empties = empty_top_hashes();
        let mut nodes = Box::new([EMPTY_INTERNAL_HASH; SHARD_TREE_NODES]);
        // Level `l` inside a shard corresponds to global depth `SHARD_PREFIX_BITS + l`.
        for l in 0..=BUCKETS_PER_SHARD_BITS {
            let start = (1usize << l) - 1;
            let count = 1usize << l;
            let h = empties[SHARD_PREFIX_BITS + l];
            for idx in start..(start + count) {
                nodes[idx] = h;
            }
        }
        let buckets: Vec<Vec<Hash>> = (0..BUCKETS_PER_SHARD).map(|_| Vec::new()).collect();
        let buckets: Box<[Vec<Hash>; BUCKETS_PER_SHARD]> =
            buckets.into_boxed_slice().try_into().expect("256 buckets");
        Self {
            nodes,
            buckets,
            live_count: 0,
        }
    }

    #[inline]
    fn root_hash(&self) -> InternalHash {
        self.nodes[0]
    }

    /// Recompute internal nodes along the path from local bucket `local_b` (`0..256`) up to shard root.
    #[inline]
    fn update_leaf_path(&mut self, local_b: usize, leaf_hash: InternalHash) {
        let mut idx = (BUCKETS_PER_SHARD - 1) + local_b;
        self.nodes[idx] = leaf_hash;
        while idx > 0 {
            let parent = (idx - 1) >> 1;
            let left = self.nodes[(parent << 1) + 1];
            let right = self.nodes[(parent << 1) + 2];
            self.nodes[parent] = hash_internal(&left, &right);
            idx = parent;
        }
    }

    /// Batch-recompute dirty ancestors inside the 511-node shard array in a single bottom-up pass.
    fn recompute_dirty_buckets(&mut self, dirty_local: &[usize]) {
        if dirty_local.is_empty() {
            return;
        }
        if dirty_local.len() <= 4 {
            for &b in dirty_local {
                let h = compute_bucket_hash(&self.buckets[b]);
                self.update_leaf_path(b, h);
            }
            return;
        }
        let mut cur_dirty = [false; BUCKETS_PER_SHARD];
        for &b in dirty_local {
            self.nodes[(BUCKETS_PER_SHARD - 1) + b] = compute_bucket_hash(&self.buckets[b]);
            cur_dirty[b] = true;
        }
        let mut level_len = BUCKETS_PER_SHARD;
        let mut level_start = BUCKETS_PER_SHARD - 1;
        while level_len > 1 {
            let parent_len = level_len >> 1;
            let parent_start = level_start - parent_len;
            let mut next_dirty = [false; BUCKETS_PER_SHARD];
            for p in 0..parent_len {
                if cur_dirty[p << 1] || cur_dirty[(p << 1) + 1] {
                    let l = self.nodes[level_start + (p << 1)];
                    let r = self.nodes[level_start + (p << 1) + 1];
                    self.nodes[parent_start + p] = hash_internal(&l, &r);
                    next_dirty[p] = true;
                }
            }
            cur_dirty = next_dirty;
            level_len = parent_len;
            level_start = parent_start;
        }
    }

    /// Collect the 8 sibling hashes along the path from global depth 8 to depth 15 for `local_b`.
    fn push_siblings(&self, local_b: usize, out: &mut Vec<InternalHash>) {
        let mut idx = 0usize;
        for bit in (0..BUCKETS_PER_SHARD_BITS).rev() {
            let go_right = ((local_b >> bit) & 1) != 0;
            let left_idx = (idx << 1) + 1;
            let right_idx = left_idx + 1;
            if go_right {
                out.push(self.nodes[left_idx]);
                idx = right_idx;
            } else {
                out.push(self.nodes[right_idx]);
                idx = left_idx;
            }
        }
    }
}

/// Compact stateless inclusion proof for a single UTXO hash in `UtxoMerkleAccumulator`.
///
/// `siblings[d]` holds the 48-byte (`BLAKE2b-384`) sibling hash at bit depth `d`
/// (`0` = root child; `0..16` = fixed flat-bucket top tree, `16..` = in-bucket radix path).
/// Wire format: `depth_u16_be (2 B) || siblings (depth * 48 B)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoInclusionProof {
    pub siblings: Vec<InternalHash>,
}

impl UtxoInclusionProof {
    /// Serialized proof size in bytes (`2 + siblings.len() * 48`).
    pub fn wire_len(&self) -> usize {
        2 + self.siblings.len() * INTERNAL_HASH_LEN
    }

    /// Encode proof into canonical compact bytes.
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        if self.siblings.len() < BUCKET_BITS || self.siblings.len() > 256 {
            return Err("proof depth out of range [16, 256]");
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
        if count < BUCKET_BITS || count > 256 {
            return Err("proof depth out of range [16, 256]");
        }
        if bytes.len() != 2 + count * INTERNAL_HASH_LEN {
            return Err("proof length mismatch");
        }
        let mut siblings = Vec::with_capacity(count);
        for chunk in bytes[2..].chunks_exact(INTERNAL_HASH_LEN) {
            let mut h = [0u8; INTERNAL_HASH_LEN];
            h.copy_from_slice(chunk);
            siblings.push(h);
        }
        Ok(Self { siblings })
    }

    /// Statelessly compute the implied 32-byte header Merkle root for `leaf_key` given this proof.
    pub fn implied_root(&self, leaf_key: &Hash) -> Option<Hash> {
        if self.siblings.len() < BUCKET_BITS || self.siblings.len() > 256 {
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
        Some(hash_root_32(&acc))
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

/// Fixed-size 16-sibling proof authenticating an entire flat bucket (`bucket_id in 0..65,536`)
/// against the 32-byte header `utxo_root` for parallel, resumable, early-reject snapshot sync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketProof {
    pub bucket_id: u16,
    pub siblings: [InternalHash; BUCKET_BITS],
}

impl BucketProof {
    /// Wire size in bytes (`2 + 16 * 48 = 770 B`).
    pub const WIRE_LEN: usize = 2 + BUCKET_BITS * INTERNAL_HASH_LEN;

    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[..2].copy_from_slice(&self.bucket_id.to_be_bytes());
        for (i, s) in self.siblings.iter().enumerate() {
            let off = 2 + i * INTERNAL_HASH_LEN;
            out[off..off + INTERNAL_HASH_LEN].copy_from_slice(s);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != Self::WIRE_LEN {
            return Err("bucket proof length mismatch");
        }
        let bucket_id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let mut siblings = [EMPTY_INTERNAL_HASH; BUCKET_BITS];
        for (i, slot) in siblings.iter_mut().enumerate() {
            let off = 2 + i * INTERNAL_HASH_LEN;
            slot.copy_from_slice(&bytes[off..off + INTERNAL_HASH_LEN]);
        }
        Ok(Self {
            bucket_id,
            siblings,
        })
    }

    /// Statelessly verify that `sorted_leaves` is the exact canonical content of `bucket_id`
    /// under `expected_root` (validates strict ascending order, prefix match, and Merkle path).
    pub fn verify(&self, expected_root: &Hash, sorted_leaves: &[Hash]) -> bool {
        if *expected_root == EMPTY_UTXO_MERKLE_ROOT {
            return false;
        }
        for i in 0..sorted_leaves.len() {
            if bucket_id_of(&sorted_leaves[i]) != self.bucket_id {
                return false;
            }
            if i > 0 && sorted_leaves[i - 1] >= sorted_leaves[i] {
                return false;
            }
        }
        let mut acc = compute_bucket_hash(sorted_leaves);
        for d in (0..BUCKET_BITS).rev() {
            let go_right = ((self.bucket_id >> (BUCKET_BITS - 1 - d)) & 1) != 0;
            acc = if go_right {
                hash_internal(&self.siblings[d], &acc)
            } else {
                hash_internal(&acc, &self.siblings[d])
            };
        }
        hash_root_32(&acc) == *expected_root
    }
}

/// Persistent copy-on-write Flat-Bucketed Sharded Merkle Tree (`BLAKE2b-384` internals,
/// 32-byte `BLAKE2b-256` header root).
#[derive(Clone, Debug)]
pub struct UtxoMerkleAccumulator {
    /// Upper 8-level binary tree (511 nodes = 24.5 KB) over the 256 shard roots.
    /// Lazily initialized to `None` when empty so empty accumulators cost almost zero RAM.
    upper: Option<Box<[InternalHash; UPPER_TREE_NODES]>>,
    /// 256 copy-on-write shards (`None` = completely empty shard, zero memory until populated).
    shards: Option<Box<[Option<Arc<Shard>>; NUM_SHARDS]>>,
    len: u64,
}

impl PartialEq for UtxoMerkleAccumulator {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.root() == other.root()
    }
}

impl Eq for UtxoMerkleAccumulator {}

impl Default for UtxoMerkleAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl UtxoMerkleAccumulator {
    pub fn new() -> Self {
        Self {
            upper: None,
            shards: None,
            len: 0,
        }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of non-empty CoW shards currently allocated (at most 256).
    pub fn active_shards(&self) -> usize {
        self.shards
            .as_ref()
            .map_or(0, |s| s.iter().filter(|x| x.is_some()).count())
    }

    pub fn root(&self) -> Hash {
        if self.len == 0 {
            return EMPTY_UTXO_MERKLE_ROOT;
        }
        let top = self
            .upper
            .as_ref()
            .map_or_else(|| empty_top_hashes()[0], |u| u[0]);
        hash_root_32(&top)
    }

    fn ensure_tables(
        &mut self,
    ) -> (
        &mut [InternalHash; UPPER_TREE_NODES],
        &mut [Option<Arc<Shard>>; NUM_SHARDS],
    ) {
        if self.upper.is_none() {
            let empties = empty_top_hashes();
            let mut upper = Box::new([EMPTY_INTERNAL_HASH; UPPER_TREE_NODES]);
            for l in 0..=SHARD_PREFIX_BITS {
                let start = (1usize << l) - 1;
                let count = 1usize << l;
                let h = empties[l];
                for idx in start..(start + count) {
                    upper[idx] = h;
                }
            }
            self.upper = Some(upper);
        }
        if self.shards.is_none() {
            let v: Vec<Option<Arc<Shard>>> = (0..NUM_SHARDS).map(|_| None).collect();
            let boxed: Box<[Option<Arc<Shard>>; NUM_SHARDS]> =
                v.into_boxed_slice().try_into().expect("256 shards");
            self.shards = Some(boxed);
        }
        (
            self.upper.as_deref_mut().unwrap(),
            self.shards.as_deref_mut().unwrap(),
        )
    }

    #[inline]
    fn update_upper_path(
        upper: &mut [InternalHash; UPPER_TREE_NODES],
        shard_id: usize,
        shard_root: InternalHash,
    ) {
        let mut idx = (NUM_SHARDS - 1) + shard_id;
        upper[idx] = shard_root;
        while idx > 0 {
            let parent = (idx - 1) >> 1;
            let left = upper[(parent << 1) + 1];
            let right = upper[(parent << 1) + 2];
            upper[parent] = hash_internal(&left, &right);
            idx = parent;
        }
    }

    fn recompute_dirty_upper(
        upper: &mut [InternalHash; UPPER_TREE_NODES],
        dirty_shards: &[(usize, InternalHash)],
    ) {
        if dirty_shards.is_empty() {
            return;
        }
        if dirty_shards.len() <= 4 {
            for &(sid, sroot) in dirty_shards {
                Self::update_upper_path(upper, sid, sroot);
            }
            return;
        }
        let mut cur_dirty = [false; NUM_SHARDS];
        for &(sid, sroot) in dirty_shards {
            upper[(NUM_SHARDS - 1) + sid] = sroot;
            cur_dirty[sid] = true;
        }
        let mut level_len = NUM_SHARDS;
        let mut level_start = NUM_SHARDS - 1;
        while level_len > 1 {
            let parent_len = level_len >> 1;
            let parent_start = level_start - parent_len;
            let mut next_dirty = [false; NUM_SHARDS];
            for p in 0..parent_len {
                if cur_dirty[p << 1] || cur_dirty[(p << 1) + 1] {
                    let l = upper[level_start + (p << 1)];
                    let r = upper[level_start + (p << 1) + 1];
                    upper[parent_start + p] = hash_internal(&l, &r);
                    next_dirty[p] = true;
                }
            }
            cur_dirty = next_dirty;
            level_len = parent_len;
            level_start = parent_start;
        }
    }

    /// Insert a single UTXO hash. Returns `true` if newly inserted, `false` if already present.
    pub fn add(&mut self, utxo_hash: Hash) -> bool {
        let bid = bucket_id_of(&utxo_hash) as usize;
        let sid = bid >> BUCKETS_PER_SHARD_BITS;
        let local_b = bid & (BUCKETS_PER_SHARD - 1);

        let (upper, shards) = self.ensure_tables();
        let shard_arc = shards[sid].get_or_insert_with(|| Arc::new(Shard::new_empty()));
        let bucket = &shard_arc.buckets[local_b];
        let pos = match bucket.binary_search(&utxo_hash) {
            Ok(_) => return false,
            Err(p) => p,
        };
        let shard = Arc::make_mut(shard_arc);
        shard.buckets[local_b].insert(pos, utxo_hash);
        shard.live_count += 1;
        let b_hash = compute_bucket_hash(&shard.buckets[local_b]);
        shard.update_leaf_path(local_b, b_hash);
        let s_root = shard.root_hash();
        Self::update_upper_path(upper, sid, s_root);
        self.len = self.len.saturating_add(1);
        true
    }

    /// Remove a single spent UTXO hash. Returns `true` if present and removed.
    pub fn remove(&mut self, utxo_hash: &Hash) -> bool {
        let bid = bucket_id_of(utxo_hash) as usize;
        let sid = bid >> BUCKETS_PER_SHARD_BITS;
        let local_b = bid & (BUCKETS_PER_SHARD - 1);

        let (Some(upper), Some(shards)) = (self.upper.as_deref_mut(), self.shards.as_deref_mut())
        else {
            return false;
        };
        let Some(shard_arc) = shards[sid].as_mut() else {
            return false;
        };
        let Ok(pos) = shard_arc.buckets[local_b].binary_search(utxo_hash) else {
            return false;
        };
        let shard = Arc::make_mut(shard_arc);
        shard.buckets[local_b].remove(pos);
        shard.live_count -= 1;
        let s_root = if shard.live_count == 0 {
            shards[sid] = None;
            empty_top_hashes()[SHARD_PREFIX_BITS]
        } else {
            let b_hash = compute_bucket_hash(&shard.buckets[local_b]);
            shard.update_leaf_path(local_b, b_hash);
            shard.root_hash()
        };
        Self::update_upper_path(upper, sid, s_root);
        self.len = self.len.saturating_sub(1);
        if self.len == 0 {
            self.upper = None;
            self.shards = None;
        }
        true
    }

    /// Apply a full block's removals and additions in a single batched pass:
    /// groups operations by shard/bucket, updates each touched bucket once, and sweeps
    /// dirty shard arrays + upper tree bottom-up once (eliminating redundant top-tree hashing).
    /// Returns `(removed_count, added_count)`.
    pub fn apply_batch(&mut self, removed: &[Hash], added: &[Hash]) -> (u64, u64) {
        if removed.is_empty() && added.is_empty() {
            return (0, 0);
        }
        // Group removals and additions by shard_id (0..256)
        let mut by_shard: BTreeMap<usize, (Vec<(usize, Hash)>, Vec<(usize, Hash)>)> =
            BTreeMap::new();
        for &h in removed {
            let bid = bucket_id_of(&h) as usize;
            by_shard
                .entry(bid >> BUCKETS_PER_SHARD_BITS)
                .or_default()
                .0
                .push((bid & (BUCKETS_PER_SHARD - 1), h));
        }
        for &h in added {
            let bid = bucket_id_of(&h) as usize;
            by_shard
                .entry(bid >> BUCKETS_PER_SHARD_BITS)
                .or_default()
                .1
                .push((bid & (BUCKETS_PER_SHARD - 1), h));
        }

        if added.is_empty() && self.len == 0 {
            return (0, 0);
        }
        let (upper, shards) = self.ensure_tables();
        let empty_shard_hash = empty_top_hashes()[SHARD_PREFIX_BITS];
        let mut dirty_upper: Vec<(usize, InternalHash)> = Vec::with_capacity(by_shard.len());
        let mut total_removed = 0u64;
        let mut total_added = 0u64;

        for (sid, (rems, adds)) in by_shard {
            if adds.is_empty() && shards[sid].is_none() {
                continue;
            }
            let shard_arc = shards[sid].get_or_insert_with(|| Arc::new(Shard::new_empty()));
            let shard = Arc::make_mut(shard_arc);
            let mut dirty_buckets: Vec<usize> = Vec::new();

            // Apply removals first (matches UtxoState::apply_delta semantics for spend+recreate)
            for (local_b, h) in rems {
                if let Ok(pos) = shard.buckets[local_b].binary_search(&h) {
                    shard.buckets[local_b].remove(pos);
                    shard.live_count -= 1;
                    total_removed += 1;
                    dirty_buckets.push(local_b);
                }
            }
            for (local_b, h) in adds {
                if let Err(pos) = shard.buckets[local_b].binary_search(&h) {
                    shard.buckets[local_b].insert(pos, h);
                    shard.live_count += 1;
                    total_added += 1;
                    dirty_buckets.push(local_b);
                }
            }

            if dirty_buckets.is_empty() {
                if shard.live_count == 0 {
                    shards[sid] = None;
                }
                continue;
            }
            dirty_buckets.sort_unstable();
            dirty_buckets.dedup();

            let s_root = if shard.live_count == 0 {
                shards[sid] = None;
                empty_shard_hash
            } else {
                shard.recompute_dirty_buckets(&dirty_buckets);
                shard.root_hash()
            };
            dirty_upper.push((sid, s_root));
        }

        Self::recompute_dirty_upper(upper, &dirty_upper);
        self.len = self
            .len
            .saturating_sub(total_removed)
            .saturating_add(total_added);
        if self.len == 0 {
            self.upper = None;
            self.shards = None;
        }
        (total_removed, total_added)
    }

    /// Check membership in O(log(bucket_size)).
    pub fn contains(&self, utxo_hash: &Hash) -> bool {
        let bid = bucket_id_of(utxo_hash) as usize;
        let sid = bid >> BUCKETS_PER_SHARD_BITS;
        let local_b = bid & (BUCKETS_PER_SHARD - 1);
        self.shards
            .as_ref()
            .and_then(|s| s[sid].as_ref())
            .is_some_and(|sh| sh.buckets[local_b].binary_search(utxo_hash).is_ok())
    }

    /// Export the canonical sorted UTXO hashes stored in flat bucket `bucket_id` (`0..65,536`).
    pub fn bucket_leaves(&self, bucket_id: u16) -> &[Hash] {
        let sid = (bucket_id as usize) >> BUCKETS_PER_SHARD_BITS;
        let local_b = (bucket_id as usize) & (BUCKETS_PER_SHARD - 1);
        self.shards
            .as_ref()
            .and_then(|s| s[sid].as_ref())
            .map_or(&[], |sh| sh.buckets[local_b].as_slice())
    }

    /// Generate a fixed 16-sibling `BucketProof` authenticating bucket `bucket_id` against `root()`.
    pub fn prove_bucket(&self, bucket_id: u16) -> BucketProof {
        let bid = bucket_id as usize;
        let sid = bid >> BUCKETS_PER_SHARD_BITS;
        let local_b = bid & (BUCKETS_PER_SHARD - 1);
        let empties = empty_top_hashes();
        let mut siblings = Vec::with_capacity(BUCKET_BITS);

        // Depths 0..8 from upper 511-node tree
        if let Some(upper) = self.upper.as_ref() {
            let mut idx = 0usize;
            for bit in (0..SHARD_PREFIX_BITS).rev() {
                let go_right = ((sid >> bit) & 1) != 0;
                let left_idx = (idx << 1) + 1;
                let right_idx = left_idx + 1;
                if go_right {
                    siblings.push(upper[left_idx]);
                    idx = right_idx;
                } else {
                    siblings.push(upper[right_idx]);
                    idx = left_idx;
                }
            }
        } else {
            for d in 0..SHARD_PREFIX_BITS {
                siblings.push(empties[d + 1]);
            }
        }

        // Depths 8..16 from shard 511-node tree
        if let Some(sh) = self.shards.as_ref().and_then(|s| s[sid].as_ref()) {
            sh.push_siblings(local_b, &mut siblings);
        } else {
            for d in SHARD_PREFIX_BITS..BUCKET_BITS {
                siblings.push(empties[d + 1]);
            }
        }

        let arr: [InternalHash; BUCKET_BITS] = siblings.try_into().expect("16 top siblings");
        BucketProof {
            bucket_id,
            siblings: arr,
        }
    }

    /// Statelessly verify a bucket's contents against `expected_root` (early-reject snap-sync).
    pub fn verify_bucket(
        expected_root: &Hash,
        sorted_leaves: &[Hash],
        proof: &BucketProof,
    ) -> bool {
        proof.verify(expected_root, sorted_leaves)
    }

    /// Reconstruct an accumulator directly from verified `(bucket_id, sorted_leaves)` buckets
    /// downloaded in arbitrary order during resumable snap-sync.
    pub fn from_verified_buckets(buckets: impl IntoIterator<Item = (u16, Vec<Hash>)>) -> Result<Self, &'static str> {
        let mut acc = Self::new();
        let mut by_shard: BTreeMap<usize, Vec<(usize, Vec<Hash>)>> = BTreeMap::new();
        let mut total_len = 0u64;

        for (bid, leaves) in buckets {
            if leaves.is_empty() {
                continue;
            }
            for i in 0..leaves.len() {
                if bucket_id_of(&leaves[i]) != bid {
                    return Err("bucket leaf prefix mismatch");
                }
                if i > 0 && leaves[i - 1] >= leaves[i] {
                    return Err("bucket leaves not strictly sorted");
                }
            }
            total_len = total_len
                .checked_add(leaves.len() as u64)
                .ok_or("bucket leaf count overflow")?;
            let b = bid as usize;
            by_shard
                .entry(b >> BUCKETS_PER_SHARD_BITS)
                .or_default()
                .push((b & (BUCKETS_PER_SHARD - 1), leaves));
        }

        if total_len == 0 {
            return Ok(acc);
        }
        let (upper, shards) = acc.ensure_tables();
        let mut dirty_upper = Vec::with_capacity(by_shard.len());
        for (sid, entries) in by_shard {
            let mut sh = Shard::new_empty();
            let mut dirty_local = Vec::with_capacity(entries.len());
            for (local_b, leaves) in entries {
                if !sh.buckets[local_b].is_empty() {
                    return Err("duplicate bucket id in snapshot");
                }
                sh.live_count += leaves.len() as u64;
                sh.buckets[local_b] = leaves;
                dirty_local.push(local_b);
            }
            sh.recompute_dirty_buckets(&dirty_local);
            let s_root = sh.root_hash();
            shards[sid] = Some(Arc::new(sh));
            dirty_upper.push((sid, s_root));
        }
        Self::recompute_dirty_upper(upper, &dirty_upper);
        acc.len = total_len;
        Ok(acc)
    }

    /// Generate a compact stateless inclusion proof for `utxo_hash`.
    pub fn prove(&self, utxo_hash: &Hash) -> Option<UtxoInclusionProof> {
        let bid = bucket_id_of(utxo_hash);
        let sid = (bid as usize) >> BUCKETS_PER_SHARD_BITS;
        let local_b = (bid as usize) & (BUCKETS_PER_SHARD - 1);
        let sh = self.shards.as_ref()?.get(sid)?.as_ref()?;
        let leaves = &sh.buckets[local_b];
        leaves.binary_search(utxo_hash).ok()?;

        let bproof = self.prove_bucket(bid);
        let mut siblings = Vec::with_capacity(BUCKET_BITS + 8);
        siblings.extend_from_slice(&bproof.siblings);
        append_bucket_siblings(leaves, utxo_hash, BUCKET_BITS, &mut siblings);
        Some(UtxoInclusionProof { siblings })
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
