//! Discovery is separate from admission. A discovery response only changes
//! download order. Each object is authenticated by the caller's manifest pin.
use super::bad;
use crate::trie_sync::TrieFetcher;
use futures_util::{stream, StreamExt};
use libp2p::PeerId;
use quai_network::public::{
    checkpoints::{Offer, Status},
    Outcome, PublicNode, Query, Want,
};
use quai_primitives::{
    schema::quaiprotocol::quai_response_message as rs, transaction::keccak, Hash,
};
use std::{
    collections::BTreeMap,
    io,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Search {
    Latest,
    Exact(Hash),
    /// The pinned manifest and the history file are present. Prefer peers
    /// advertising snapshots, but ordinary trie servers can also help.
    CachedHistory,
}

/// Probe independent, genesis-checked connections. Never turn a vote count
/// or a successful handshake into permission to install a state snapshot.
pub async fn discover(
    node: &PublicNode,
    search: Search,
    limit: usize,
    timeout: Duration,
    stop: &AtomicBool,
) -> io::Result<Vec<(PeerId, Offer)>> {
    let pin = match search {
        Search::Exact(pin) => Some(pin),
        Search::Latest | Search::CachedHistory => None,
    };
    let deadline = Instant::now() + timeout;
    let mut ready = BTreeMap::new();
    let mut retry = BTreeMap::new();
    let mut settle = None;
    let mut find_after = Instant::now();
    let limit = limit.clamp(1, 8);
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let peers = node.verified_peers();
        ready.retain(|p, _| peers.contains(p));
        retry.retain(|p, _| peers.contains(p));
        if peers.is_empty() || (ready.is_empty() && search != Search::CachedHistory) {
            settle = None;
        } else if search == Search::CachedHistory {
            // Wait for a real connection before starting the grace period.
            // A legacy trie server need not implement the discovery stream.
            settle.get_or_insert(now + Duration::from_secs(5));
        }
        if settle.is_some_and(|time| now >= time) {
            break;
        }
        if matches!(node.policy, quai_network::public::DialPolicy::Public)
            && !peers.is_empty()
            && now >= find_after
        {
            let _ = node.find_checkpoint_peers().await;
            find_after = now + Duration::from_secs(60);
        }
        let candidates = peers
            .into_iter()
            .filter(|p| !ready.contains_key(p) && retry.get(p).is_none_or(|(at, _)| now >= *at))
            .collect::<Vec<_>>();
        let mut requests = stream::iter(candidates)
            .map(|p| async move { (p, node.checkpoint_from(p, pin).await) })
            .buffer_unordered(limit);
        while let Ok(Some((peer, reply))) = tokio::time::timeout(
            settle
                .unwrap_or(deadline)
                .min(deadline)
                .saturating_duration_since(Instant::now()),
            requests.next(),
        )
        .await
        {
            let delay = match reply {
                Ok(Status::Ready(offer)) => {
                    ready.insert(peer, offer);
                    if ready.len() >= limit {
                        break;
                    }
                    let until = Instant::now() + Duration::from_secs(2);
                    settle = Some(settle.unwrap_or(deadline).min(until));
                    continue;
                }
                Ok(Status::Preparing) => Duration::from_millis(750),
                Ok(Status::Unavailable) => Duration::from_secs(10),
                // We may have checked the remote genesis just before the
                // other side checks ours. Retry transient stream failures
                // within the collection window, then back off per peer.
                Err(_) => retry
                    .get(&peer)
                    .map_or(Duration::from_millis(350), |(_, last)| *last * 2)
                    .min(Duration::from_secs(10)),
            };
            retry.insert(peer, (Instant::now() + delay, delay));
        }
        if ready.len() >= limit {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(ready.into_iter().collect())
}

/// Prefer peers advertising the requested checkpoint. Any connected
/// compatible peer can fill in missing trie nodes or bytecode by hash.
pub struct PeerPool {
    node: Arc<PublicNode>,
    location: [u8; 2],
    preferred: Vec<PeerId>,
    cursor: AtomicUsize,
    stop: Arc<AtomicBool>,
    target: Option<u64>,
}

impl PeerPool {
    pub fn new(
        node: Arc<PublicNode>,
        location: [u8; 2],
        mut preferred: Vec<PeerId>,
        stop: Arc<AtomicBool>,
    ) -> Self {
        preferred.sort_unstable();
        preferred.dedup();
        Self {
            node,
            location,
            preferred,
            cursor: AtomicUsize::new(0),
            stop,
            target: None,
        }
    }

    pub(crate) fn with_target(mut self, target: Option<u64>) -> Self {
        self.target = target;
        self
    }

    async fn request(&self, hashes: &[Hash]) -> io::Result<Vec<(Hash, Vec<u8>)>> {
        if hashes.is_empty() || hashes.len() > quai_network::MAX_TRIE_NODE_BATCH_SIZE {
            return Err(bad("peer state batch size"));
        }
        let mut connected = self.node.verified_peers();
        let mut peers: Vec<_> = self
            .preferred
            .iter()
            .copied()
            .filter(|p| connected.contains(p))
            .collect();
        connected.retain(|p| !peers.contains(p));
        let offset = self.cursor.fetch_add(1, Ordering::Relaxed);
        for group in [&mut peers, &mut connected] {
            let n = group.len();
            if n > 1 {
                group.rotate_left(offset % n);
            }
        }
        // Probe a rotating subset of ordinary peers if all advertised
        // sources miss, without waiting on every legacy peer for one key.
        peers.extend(connected.into_iter().take(4));
        if peers.is_empty() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let (query, want) = if hashes.len() == 1 {
            (Query::Hash(hashes[0]), Want::TrieNode)
        } else {
            (Query::Hashes(hashes.to_vec()), Want::TrieNodes)
        };
        let mut limited = false;
        for peer in peers {
            if self.stop.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let answer = self
                .node
                .request_from(peer, &self.location, query.clone(), want)
                .await;
            let values = match answer {
                Ok((Outcome::Valid, Some(rs::Response::TrieNode(r)))) => vec![r.node_data],
                Ok((Outcome::Valid, Some(rs::Response::TrieNodes(r)))) => r.nodes,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    limited = true;
                    continue;
                }
                _ => continue,
            };
            let entries = values
                .into_iter()
                .filter_map(|bytes| {
                    let hash = keccak(&bytes);
                    (!bytes.is_empty() && hashes.contains(&hash)).then_some((hash, bytes))
                })
                .collect::<Vec<_>>();
            if !entries.is_empty() {
                return Ok(entries);
            }
        }
        if limited {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        Ok(vec![])
    }
}

#[async_trait::async_trait]
impl super::CheckpointSource for PeerPool {
    async fn check_block(&self, height: u64, block: Hash) -> io::Result<()> {
        if self.target.is_some_and(|to| height > to) {
            return Err(bad("peer checkpoint is above the requested --to height"));
        }
        for _ in 0..3 {
            if self.stop.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let mut peers = self.node.verified_peers();
            peers.sort_by_key(|p| !self.preferred.contains(p));
            let answers = stream::iter(peers.iter().take(8).copied())
                .map(|p| async move {
                    self.node
                        .request_from(p, &self.location, Query::Number(height), Want::BlockHash)
                        .await
                })
                .buffer_unordered(8)
                .collect::<Vec<_>>()
                .await;
            let mut agree = 0;
            let mut disagree = 0;
            for answer in answers {
                if let Ok((Outcome::Valid, Some(rs::Response::BlockHash(h)))) = answer {
                    if h.value == block {
                        agree += 1;
                    } else {
                        disagree += 1;
                    }
                }
            }
            // This is only a veto on stale data. No number of matching
            // responses may replace the separately supplied manifest pin.
            if agree > disagree {
                return Ok(());
            }
            if disagree != 0 {
                return Err(bad(format!(
                    "peer checkpoint at {height} conflicts with the current chain"
                )));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err(bad(format!(
            "no canonical block response at checkpoint {height}"
        )))
    }
}

#[async_trait::async_trait]
impl TrieFetcher for PeerPool {
    fn parallel_batches(&self) -> usize {
        self.preferred.len().clamp(1, 4)
    }
    async fn fetch_single(&self, hash: Hash) -> io::Result<Option<Vec<u8>>> {
        Ok(self.request(&[hash]).await?.pop().map(|(_, v)| v))
    }
    async fn fetch_batch(&self, hashes: Vec<Hash>) -> io::Result<Vec<(Hash, Vec<u8>)>> {
        self.request(&hashes).await
    }
}
