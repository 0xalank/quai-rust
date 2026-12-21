//! Checkpoint state-trie, storage-trie, ETX-trie, and contract-bytecode syncer
//! over the `/quai/1.0.0` `GetTrieNode` / `GetTrieNodes` P2P protocol.
//!
//! Starting from independently authenticated tree roots, [`TrieSyncer`]
//! downloads all referenced MPT nodes (branch, extension, leaf), every
//! account's storage trie root, and every non-empty contract `codeHash`,
//! cryptographically verifying `keccak256(blob) == expected_hash` for every
//! single byte before persisting to a [`TrieSink`].
use quai_network::{public::PublicNode, MAX_TRIE_NODE_BATCH_SIZE};
use quai_primitives::{mpt, transaction::keccak, Hash};
use redb::{Database, ReadableDatabase, TableDefinition};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::path::Path;
use std::sync::Arc;

/// Keccak-256 of empty bytecode (`0xc5d24601...`). Never needs to be fetched.
pub const EMPTY_CODE_HASH: Hash = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

const TRIE_NODES_TABLE: TableDefinition<&[u8; 32], &[u8]> =
    TableDefinition::new("checkpoint.trie_nodes.v1");

/// What kind of trie blob a queued hash represents so the walker knows
/// whether to parse MPT children / account leaves or treat the blob as opaque bytecode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeKind {
    AccountTrie,
    StorageTrie,
    EtxTrie,
    AuxiliaryTrie,
    ContractCode,
}

/// Statistics produced by a checkpoint trie sync run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub account_nodes: u64,
    pub storage_nodes: u64,
    pub etx_nodes: u64,
    pub auxiliary_nodes: u64,
    pub code_blobs: u64,
    pub total_bytes: u64,
    pub batches_requested: u64,
}

/// Persistence sink for verified trie nodes and contract bytecode.
pub trait TrieSink: Send + Sync {
    /// A resumable sink must return the bytes for revalidation and traversal.
    /// Write-only sinks deliberately refetch instead of assuming completeness.
    fn cached(&self, _hash: &Hash) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn contains(&self, hash: &Hash) -> io::Result<bool>;
    fn put_batch(&mut self, entries: &[(Hash, Vec<u8>)]) -> io::Result<()>;
}

/// Durable `redb`-backed trie node store that also implements `serve::TrieNodeReader`
/// so synced nodes can immediately serve `GetTrieNode`/`GetTrieNodes` to peers.
pub struct RedbTrieStore {
    db: Arc<Database>,
}

impl RedbTrieStore {
    pub fn open(path: &Path) -> io::Result<Self> {
        let db = Database::create(path).map_err(|e| io::Error::other(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let _ = tx
                .open_table(TRIE_NODES_TABLE)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        tx.commit().map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self { db: Arc::new(db) })
    }

    pub fn get(&self, hash: &Hash) -> io::Result<Option<Vec<u8>>> {
        let tx = self
            .db
            .begin_read()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let table = tx
            .open_table(TRIE_NODES_TABLE)
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(table
            .get(hash)
            .map_err(|e| io::Error::other(e.to_string()))?
            .map(|v| v.value().to_vec()))
    }
}

impl crate::serve::TrieNodeReader for RedbTrieStore {
    fn trie_node(&self, hash: &Hash) -> Option<Vec<u8>> {
        self.get(hash).ok().flatten()
    }
}

impl TrieSink for RedbTrieStore {
    fn cached(&self, hash: &Hash) -> io::Result<Option<Vec<u8>>> {
        self.get(hash)
    }
    fn contains(&self, hash: &Hash) -> io::Result<bool> {
        Ok(self.get(hash)?.is_some())
    }

    fn put_batch(&mut self, entries: &[(Hash, Vec<u8>)]) -> io::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let tx = self
            .db
            .begin_write()
            .map_err(|e| io::Error::other(e.to_string()))?;
        {
            let mut table = tx
                .open_table(TRIE_NODES_TABLE)
                .map_err(|e| io::Error::other(e.to_string()))?;
            for (h, blob) in entries {
                table
                    .insert(h, blob.as_slice())
                    .map_err(|e| io::Error::other(e.to_string()))?;
            }
        }
        tx.commit().map_err(|e| io::Error::other(e.to_string()))?;
        Ok(())
    }
}

/// In-memory trie sink for tests and ephemeral checkpoint verification.
#[derive(Default)]
pub struct MemoryTrieSink {
    pub nodes: BTreeMap<Hash, Vec<u8>>,
}

impl TrieSink for MemoryTrieSink {
    fn cached(&self, hash: &Hash) -> io::Result<Option<Vec<u8>>> {
        Ok(self.nodes.get(hash).cloned())
    }
    fn contains(&self, hash: &Hash) -> io::Result<bool> {
        Ok(self.nodes.contains_key(hash))
    }

    fn put_batch(&mut self, entries: &[(Hash, Vec<u8>)]) -> io::Result<()> {
        for (h, blob) in entries {
            self.nodes.insert(*h, blob.clone());
        }
        Ok(())
    }
}

/// Abstract P2P fetcher so [`TrieSyncer`] works over both live [`PublicNode`]
/// peers and deterministic in-memory test peers.
#[async_trait::async_trait]
pub trait TrieFetcher: Send + Sync {
    /// Independent responders that can each work on a different batch.
    /// A single backing store or peer need only accept one at a time.
    fn parallel_batches(&self) -> usize {
        1
    }
    async fn fetch_batch(&self, hashes: Vec<Hash>) -> io::Result<Vec<(Hash, Vec<u8>)>>;
    async fn fetch_single(&self, hash: Hash) -> io::Result<Option<Vec<u8>>>;
}

/// Live P2P fetcher backed by [`PublicNode::get_trie_nodes`] and [`PublicNode::get_trie_node`].
pub struct P2pTrieFetcher {
    pub node: Arc<PublicNode>,
    pub location: Vec<u8>,
}

#[async_trait::async_trait]
impl TrieFetcher for P2pTrieFetcher {
    async fn fetch_batch(&self, hashes: Vec<Hash>) -> io::Result<Vec<(Hash, Vec<u8>)>> {
        self.node.get_trie_nodes(&self.location, hashes).await
    }

    async fn fetch_single(&self, hash: Hash) -> io::Result<Option<Vec<u8>>> {
        self.node.get_trie_node(&self.location, hash).await
    }
}

/// Batched, depth-first checkpoint state and bytecode downloader.
pub struct TrieSyncer {
    batch_size: usize,
    max_retries_per_batch: usize,
}

impl Default for TrieSyncer {
    fn default() -> Self {
        Self {
            batch_size: MAX_TRIE_NODE_BATCH_SIZE,
            max_retries_per_batch: 4,
        }
    }
}

impl TrieSyncer {
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size.clamp(1, MAX_TRIE_NODE_BATCH_SIZE);
        self
    }

    /// Download and cryptographically verify all nodes reachable from `evm_root`
    /// (including account storage tries and contract bytecode) and `etx_root`.
    pub async fn sync_checkpoint(
        &self,
        fetcher: &dyn TrieFetcher,
        sink: &mut dyn TrieSink,
        evm_root: Hash,
        etx_root: Hash,
    ) -> io::Result<SyncStats> {
        self.sync_roots(
            fetcher,
            sink,
            &[
                (evm_root, NodeKind::AccountTrie),
                (etx_root, NodeKind::EtxTrie),
            ],
        )
        .await
    }

    /// Walk every requested secure trie, including auxiliary execution trees.
    /// Presence of a parent in a partial download says nothing about its children.
    pub async fn sync_roots(
        &self,
        fetcher: &dyn TrieFetcher,
        sink: &mut dyn TrieSink,
        roots: &[(Hash, NodeKind)],
    ) -> io::Result<SyncStats> {
        let mut queue = VecDeque::new();
        let mut seen = HashSet::new();
        let empty = mpt::empty_root();
        for &(hash, kind) in roots {
            let item = (hash, kind, 0);
            if hash != Hash::default() && hash != empty && seen.insert(item) {
                queue.push_back(item);
            }
        }
        let mut stats = SyncStats::default();
        let width = self.batch_size * fetcher.parallel_batches().clamp(1, 4);
        while !queue.is_empty() {
            // The on-disk content store is the durable cache. Limit the
            // in-memory deduplication window even on multi-million leaf
            // states. A repeated reference outside the window is rechecked
            // from disk. Secure-key depth and the account -> storage/code
            // transition bound traversal independently of this cache.
            if seen.len() >= 128 * 1024 {
                seen.clear();
            }
            let batch = queue.drain(..width.min(queue.len())).collect::<Vec<_>>();
            let mut blobs = HashMap::new();
            let mut missing = Vec::new();
            for (h, _, _) in &batch {
                if blobs.contains_key(h) {
                    continue;
                }
                if let Some(blob) = sink.cached(h)?.filter(|v| !v.is_empty() && keccak(v) == *h) {
                    blobs.insert(*h, blob);
                } else if !missing.contains(h) {
                    missing.push(*h);
                }
            }
            let mut attempts = 0;
            while !missing.is_empty() {
                // Distinct requests, never duplicate the entire workload
                // across providers. Keep wire bounds per request, verify
                // each reply against its own keys, and retry just the gaps.
                let replies = futures_util::future::join_all(missing.chunks(self.batch_size).map(
                    |hashes| async move {
                        if hashes.len() == 1 {
                            let h = hashes[0];
                            fetcher
                                .fetch_single(h)
                                .await
                                .map(|v| v.into_iter().map(|v| (h, v)).collect())
                        } else {
                            fetcher.fetch_batch(hashes.to_vec()).await
                        }
                    },
                ))
                .await;
                stats.batches_requested += replies.len() as u64;
                let mut fresh = Vec::new();
                let mut last_error = None;
                let mut received = HashSet::new();
                for (keys, answer) in missing.chunks(self.batch_size).zip(replies) {
                    match answer {
                        Err(e) => last_error = Some(e),
                        Ok(entries) => {
                            for (h, blob) in entries {
                                if !blob.is_empty()
                                    && keys.contains(&h)
                                    && keccak(&blob) == h
                                    && received.insert(h)
                                {
                                    fresh.push((h, blob));
                                }
                            }
                        }
                    }
                }
                missing.retain(|h| !received.contains(h));
                if fresh.is_empty() {
                    if attempts == self.max_retries_per_batch {
                        return Err(last_error.unwrap_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!(
                                    "checkpoint sync missing {} verified blobs in batch",
                                    missing.len()
                                ),
                            )
                        }));
                    }
                    attempts += 1;
                    // A capped responder may always return only the first item.
                    missing.rotate_left(1);
                    continue;
                }
                // Persist the successful part even if another peer is needed for the rest.
                sink.put_batch(&fresh)?;
                attempts = 0;
                stats.total_bytes += fresh.iter().map(|(_, v)| v.len() as u64).sum::<u64>();
                blobs.extend(fresh);
            }
            for (h, kind, depth) in batch {
                let blob = blobs
                    .get(&h)
                    .ok_or_else(|| io::Error::other("missing verified blob"))?;
                match kind {
                    NodeKind::AccountTrie => stats.account_nodes += 1,
                    NodeKind::StorageTrie => stats.storage_nodes += 1,
                    NodeKind::EtxTrie => stats.etx_nodes += 1,
                    NodeKind::AuxiliaryTrie => stats.auxiliary_nodes += 1,
                    NodeKind::ContractCode => {
                        stats.code_blobs += 1;
                        continue;
                    }
                }
                for child in children(blob, kind, depth)? {
                    if seen.insert(child) {
                        // Depth-first batches keep the frontier small for large Qi trees.
                        queue.push_front(child);
                    }
                }
            }
        }
        Ok(stats)
    }
}

type Item = (Hash, NodeKind, usize);

fn children(raw: &[u8], kind: NodeKind, depth: usize) -> io::Result<Vec<Item>> {
    let mut links = Vec::new();
    let mut subtries = Vec::new();
    mpt::inspect_node(
        raw,
        depth,
        |hash, at| links.push((hash, kind, at)),
        |value| {
            if kind != NodeKind::AccountTrie {
                return Ok(());
            }
            // Quai appends storageSize to the four Ethereum account fields.
            if value.len() > 256 {
                return Err(mpt::Error::Invalid("account RLP width"));
            }
            let fields = mpt::rlp_list_items(value)?;
            if !matches!(fields.len(), 4 | 5) {
                return Err(mpt::Error::Invalid("account RLP fields"));
            }
            let hash = |i: usize| -> Result<Hash, mpt::Error> {
                fields[i]
                    .as_slice()
                    .try_into()
                    .map_err(|_| mpt::Error::Invalid("account hash width"))
            };
            let storage = hash(2)?;
            let code = hash(3)?;
            if storage != mpt::empty_root() {
                subtries.push((storage, NodeKind::StorageTrie, 0));
            }
            if code != EMPTY_CODE_HASH {
                subtries.push((code, NodeKind::ContractCode, 0));
            }
            Ok(())
        },
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    links.extend(subtries);
    Ok(links)
}

/// Inspect a root node using the same canonical decoder as the execution engine.
pub fn extract_mpt_children(node_rlp: &[u8], kind: NodeKind) -> io::Result<Vec<(Hash, NodeKind)>> {
    Ok(children(node_rlp, kind, 0)?
        .into_iter()
        .map(|(h, k, _)| (h, k))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use quai_primitives::trie;

    struct MockPeer {
        blobs: HashMap<Hash, Vec<u8>>,
        max_per_response: usize,
    }

    #[async_trait::async_trait]
    impl TrieFetcher for MockPeer {
        async fn fetch_batch(&self, hashes: Vec<Hash>) -> io::Result<Vec<(Hash, Vec<u8>)>> {
            let mut out = Vec::new();
            for h in hashes {
                if out.len() >= self.max_per_response {
                    break;
                }
                if let Some(blob) = self.blobs.get(&h) {
                    out.push((h, blob.clone()));
                }
            }
            Ok(out)
        }

        async fn fetch_single(&self, hash: Hash) -> io::Result<Option<Vec<u8>>> {
            Ok(self.blobs.get(&hash).cloned())
        }
    }

    #[tokio::test]
    async fn syncs_account_storage_etx_tries_and_contract_code() {
        let mut blobs: HashMap<Hash, Vec<u8>> = HashMap::new();

        // 1. Contract bytecode
        let code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0xfe];
        let code_hash = keccak(&code);
        blobs.insert(code_hash, code.clone());

        // 2. Storage trie leaf (>32 bytes so it is hash-referenced)
        let storage_leaf = trie::list([trie::bytes(&[0x20; 33]), trie::bytes(&[0x11; 32])]);
        let storage_root = keccak(&storage_leaf);
        blobs.insert(storage_root, storage_leaf.clone());

        // 3. Account RLP referencing storage_root + code_hash
        let account_rlp = trie::list([
            trie::uint(7),
            trie::uint(1_000_000),
            trie::bytes(&storage_root),
            trie::bytes(&code_hash),
        ]);
        let account_leaf = trie::list([trie::bytes(&[0x31; 32]), trie::bytes(&account_rlp)]);
        let account_leaf_hash = keccak(&account_leaf);
        blobs.insert(account_leaf_hash, account_leaf.clone());

        // Branch root pointing to account_leaf_hash in slot 0
        let mut branch_items: Vec<Vec<u8>> = (0..17).map(|_| trie::bytes(&[])).collect();
        branch_items[0] = trie::bytes(&account_leaf_hash);
        branch_items[1] = trie::bytes(&account_leaf_hash);
        let evm_root_node = trie::list(branch_items);
        let evm_root = keccak(&evm_root_node);
        blobs.insert(evm_root, evm_root_node.clone());

        // 4. ETX trie root
        let etx_leaf = trie::list([trie::bytes(&[0x20; 33]), trie::bytes(&[0x42; 40])]);
        let etx_root = keccak(&etx_leaf);
        blobs.insert(etx_root, etx_leaf.clone());

        let peer = MockPeer {
            blobs: blobs.clone(),
            max_per_response: 2, // Force multi-round partial batch re-queueing!
        };
        let mut sink = MemoryTrieSink::default();
        let syncer = TrieSyncer::default().with_batch_size(4);

        let stats = syncer
            .sync_checkpoint(&peer, &mut sink, evm_root, etx_root)
            .await
            .unwrap();

        assert_eq!(stats.account_nodes, 2); // branch + leaf
        assert_eq!(stats.storage_nodes, 1);
        assert_eq!(stats.etx_nodes, 1);
        assert_eq!(stats.code_blobs, 1);
        assert_eq!(sink.nodes.len(), blobs.len());
        // Only the root and a damaged child survived. Both must be walked again.
        sink.nodes.retain(|h, _| *h == evm_root);
        sink.nodes.insert(account_leaf_hash, vec![0xff]);
        let resumed = syncer
            .sync_checkpoint(&peer, &mut sink, evm_root, etx_root)
            .await
            .unwrap();
        assert_eq!(resumed.code_blobs, 1);
        assert_eq!(
            resumed.total_bytes,
            stats.total_bytes - evm_root_node.len() as u64
        );
        let cached = syncer
            .sync_checkpoint(&peer, &mut sink, evm_root, etx_root)
            .await
            .unwrap();
        assert_eq!(cached.batches_requested, 0);
        assert_eq!(cached.storage_nodes, 1);
        for (h, expected) in &blobs {
            assert_eq!(sink.nodes.get(h), Some(expected));
        }
    }

    #[tokio::test]
    async fn incomplete_parent_cannot_hide_invalid_or_missing_children() {
        let first = trie::list([trie::bytes(&[0x31; 32]), trie::bytes(&[17; 32])]);
        let second = trie::list([trie::bytes(&[0x32; 32]), trie::bytes(&[18; 32])]);
        let mut branch = vec![trie::bytes(&[]); 17];
        branch[0] = trie::bytes(&keccak(&first));
        branch[1] = trie::bytes(&keccak(&second));
        let root = trie::list(branch);
        let mut peer = MockPeer {
            blobs: HashMap::from([
                (keccak(&root), root.clone()),
                (keccak(&first), first.clone()),
                (keccak(&second), first.clone()),
            ]),
            max_per_response: 1,
        };
        let mut sink = MemoryTrieSink::default();
        let syncer = TrieSyncer::default();
        let roots = [(keccak(&root), NodeKind::EtxTrie)];
        assert!(syncer.sync_roots(&peer, &mut sink, &roots).await.is_err());
        assert!(sink.nodes.contains_key(&keccak(&first)));
        assert!(!sink.nodes.contains_key(&keccak(&second)));
        peer.blobs.clear();
        peer.blobs.insert(keccak(&second), second);
        let stats = syncer.sync_roots(&peer, &mut sink, &roots).await.unwrap();
        assert_eq!(stats.etx_nodes, 3);
        assert_eq!(stats.batches_requested, 1);
    }

    #[test]
    fn invalid_account_or_compact_path_is_rejected() {
        for path in [vec![0x20; 33], vec![0x40; 33], vec![0x20; 3]] {
            let node = trie::list([trie::bytes(&path), trie::bytes(&[0xc0])]);
            assert!(extract_mpt_children(&node, NodeKind::AccountTrie).is_err());
        }
    }

    #[tokio::test]
    async fn different_peers_can_fill_disjoint_batches_without_accepting_crossed_replies() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        #[derive(Default)]
        struct Split {
            requests: AtomicUsize,
            active: AtomicUsize,
            peak: AtomicUsize,
        }
        let code = |i: u8| vec![i; 9];
        #[async_trait::async_trait]
        impl TrieFetcher for Split {
            fn parallel_batches(&self) -> usize {
                usize::MAX
            }
            async fn fetch_single(&self, _: Hash) -> io::Result<Option<Vec<u8>>> {
                panic!("unexpected single fetch")
            }
            async fn fetch_batch(&self, hashes: Vec<Hash>) -> io::Result<Vec<(Hash, Vec<u8>)>> {
                assert_eq!(hashes.len(), 2);
                let n = self.requests.fetch_add(1, SeqCst);
                let active = self.active.fetch_add(1, SeqCst) + 1;
                self.peak.fetch_max(active, SeqCst);
                tokio::task::yield_now().await;
                self.active.fetch_sub(1, SeqCst);
                let bytes = |h| {
                    (0u8..8)
                        .map(|i| vec![i; 9])
                        .find(|v| keccak(v) == h)
                        .unwrap()
                };
                let mut reply = vec![(hashes[0], bytes(hashes[0]))];
                if n < 4 {
                    // A valid hash from another request and bad bytes for
                    // our own missing key must both be ignored.
                    let other = vec![((2 * n + 3) % 8) as u8; 9];
                    reply.push((keccak(&other), other));
                    reply.push((hashes[1], vec![9; 9]));
                } else {
                    assert!(bytes(hashes[0])[0] % 2 == 1 && bytes(hashes[1])[0] % 2 == 1);
                    reply.push((hashes[1], bytes(hashes[1])));
                }
                Ok(reply)
            }
        }
        let split = Split::default();
        let mut sink = MemoryTrieSink::default();
        let roots = (0..8)
            .map(|i| (keccak(&code(i)), NodeKind::ContractCode))
            .collect::<Vec<_>>();
        let stats = TrieSyncer::default()
            .with_batch_size(2)
            .sync_roots(&split, &mut sink, &roots)
            .await
            .unwrap();
        assert_eq!(stats.batches_requested, 6);
        assert_eq!(split.peak.load(SeqCst), 4);
        assert_eq!(sink.nodes.len(), 8);
        assert_eq!(stats.total_bytes, 72);
    }
}
