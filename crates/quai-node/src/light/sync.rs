//! Header-only P2P synchronization for `quai-node light`.
//!
//! Requests `WorkObjectHeaderView` (never full block bodies when catching up),
//! verifies proof-of-work (ProgPoW / KAWPOW / SHA-256d / Scrypt AuxPoW) and
//! ancestry rules locally, maintains a header-only work estimate in
//! [`LightHeaderStore`], and subscribes to live block, workshare, and
//! AuxTemplate gossip topics.
use super::store::LightHeaderStore;
use crate::log::Log;
use crate::metrics::Metrics;
use crate::miner::Miner;
use prost::Message;
use quai_consensus::{
    pow::SharedCaches,
    share_rules::{self, Classification},
    validation,
    verifier::PINNED_SCHEDULE,
};
use quai_network::{
    public::{Event, PublicNode, Query, Want},
    TopicKind,
};
use quai_primitives::{
    schema::{
        block::{ProtoWorkObjectBlockView, ProtoWorkObjectHeaderView, ProtoWorkObjectShareView},
        quaiprotocol::quai_response_message::Response as P2pResponse,
    },
    Hash,
};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;

/// Verify a candidate header/block's PoW and parent linkage, then insert into
/// `store`. Returns `Ok(true)` if it became the new canonical head.
pub fn validate_and_insert_header(
    store: &LightHeaderStore,
    caches: &SharedCaches,
    raw: &[u8],
) -> Result<bool, String> {
    validate_header(store, caches, raw, None)
}

/// Only the explicit bootstrap request may introduce an unlinked header.
/// Ordinary queries, parent recovery and gossip never supply a trust anchor.
fn validate_header(
    store: &LightHeaderStore,
    caches: &SharedCaches,
    raw: &[u8],
    anchor: Option<(u64, Hash)>,
) -> Result<bool, String> {
    let (block, record) = store.decode_block_data(raw, 2)?;
    record
        .verify_binding()
        .map_err(|e| format!("light header binding: {e}"))?;
    let header = &block.header;
    if let Some(pin) = anchor {
        if (block.number, block.hash) != pin || store.head().0 != 0 {
            return Err("checkpoint height/hash mismatch or nonempty light store".into());
        }
    }
    let parent_hash = record.parent(2).map_err(|e| format!("parent hash: {e}"))?;
    let parent = store.stored_by_hash(&parent_hash);
    if let Some(parent) = &parent {
        let history = store.history_window(&parent_hash, 4);
        if parent.block.number > 0
            && history
                .get(&parent.record.parent(2).map_err(|e| e.to_string())?)
                .is_err()
        {
            return Err("missing light difficulty ancestry".into());
        }
        let profile = store.chain().zone_profile();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        validation::check_header_ancestry(&history, &record, &profile, now, false)
            .map_err(|e| format!("light header ancestry: {e}"))?;
        let w = header.wire();
        let expected = validation::derive_next_header_rules(
            &history,
            &parent.record,
            &profile,
            parent.block.order,
            w.time.ok_or("missing header time")?,
        )
        .map_err(|e| format!("light header rules: {e}"))?;
        if record.prime() != expected.prime_terminus_number {
            return Err("light prime terminus mismatch".into());
        }
        if record.prime() >= quai_primitives::spec::FORKS.kawpow {
            for (field, target) in [
                (&w.sha_share_target, expected.sha_share_target),
                (&w.scrypt_share_target, expected.scrypt_share_target),
                (&w.kawpow_difficulty, expected.kawpow_difficulty),
            ] {
                let value = share_rules::uint(field.as_deref().ok_or("missing share field")?)
                    .map_err(|e| format!("share field: {e}"))?;
                if value != target {
                    return Err("light share field mismatch".into());
                }
            }
        }
    } else if anchor.is_none() {
        return Err("missing light header parent".into());
    }
    let pow_hash = crate::uncles::pow_hash(caches, header)
        .map_err(|e| format!("light header PoW verify: {e}"))?;

    // Check block target classification.
    let class = share_rules::classify(header, pow_hash, store.chain().spec().header.p2p_threshold)
        .map_err(|e| format!("header PoW classify: {e}"))?;
    if class != Classification::Block {
        return Err(format!(
            "header #{} fails block PoW target (got {class:?})",
            block.number
        ));
    }

    let (order, total_entropy) = store.compute_next_entropy(parent.as_ref(), &record, pow_hash)?;
    store.insert_verified_raw(raw, order, total_entropy, true)
}

/// Request a single `WorkObjectHeaderView` by number from connected peers.
async fn fetch_header_by_number(
    node: &PublicNode,
    location: [u8; 2],
    number: u64,
) -> Option<Vec<u8>> {
    let (_, resp) = node
        .request(&location, Query::Number(number), Want::BlockHash)
        .await
        .ok()??;
    let hash: Hash = match resp {
        P2pResponse::BlockHash(h) => h.value.try_into().ok()?,
        _ => return None,
    };
    let raw = fetch_header_by_hash(node, location, hash).await?;
    let record = quai_consensus::history::Record::decode(&raw).ok()?;
    (record.number(2).ok()? == number).then_some(raw)
}

/// Request a single `WorkObjectHeaderView` by hash from connected peers.
async fn fetch_header_by_hash(node: &PublicNode, location: [u8; 2], hash: Hash) -> Option<Vec<u8>> {
    let (_, resp) = node
        .request(&location, Query::Hash(hash), Want::Header)
        .await
        .ok()??;
    let raw = match resp {
        P2pResponse::WorkObjectHeaderView(v) => v.work_object.map(|wo| wo.encode_to_vec()),
        P2pResponse::WorkObjectBlockView(v) => v.work_object.map(|wo| wo.encode_to_vec()),
        _ => None,
    }?;
    (quai_consensus::history::Record::decode(&raw).ok()?.id() == hash).then_some(raw)
}

/// Run the background header-only sync + gossip intake loop for `quai-node light`.
#[allow(clippy::too_many_arguments)]
pub async fn run_header_sync(
    node: Arc<PublicNode>,
    store: Arc<LightHeaderStore>,
    caches: Arc<SharedCaches>,
    miner: Option<Arc<Miner>>,
    peer_head: Arc<AtomicU64>,
    metrics: Arc<Metrics>,
    anchor: Option<(u64, Hash)>,
    stop: Arc<AtomicBool>,
    log: Log,
) {
    let location = store.chain().location();
    let topic_gen = store
        .chain()
        .topic_genesis()
        .unwrap_or_else(|_| store.chain().genesis_hash());

    let blocks_topic = quai_network::topic(&topic_gen, &location, TopicKind::Blocks).ok();
    let ws_topic = quai_network::topic(&topic_gen, &location, TopicKind::Workshares).ok();
    let aux_topic = quai_network::topic(&topic_gen, &location, TopicKind::AuxTemplate).ok();

    for topic in [&blocks_topic, &ws_topic, &aux_topic].into_iter().flatten() {
        if let Err(e) = node.subscribe(topic.clone()).await {
            log.warn(&format!("light subscribe {topic}: {e}"));
        }
    }

    // Retry only the operator's exact pin. A peer failure cannot silently
    // change the trust policy or seed the cache with an unrelated chain.
    if let Some((height, hash)) = anchor {
        while !stop.load(Ordering::Relaxed) && store.head().0 <= height {
            if node.peer_counts().0 > 0 {
                if store.head().0 == 0 {
                    if let Some(raw) = fetch_header_by_hash(&node, location, hash).await {
                        if let Err(e) = validate_header(&store, &caches, &raw, anchor) {
                            log.warn(&format!("light anchor rejected: {e}"));
                        }
                    }
                }
                if store.canonical_hash(height) == Some(hash) {
                    metrics.head.store(height, Ordering::Relaxed);
                    if height == 1 {
                        break;
                    }
                    if let Some(parent) = store
                        .stored_by_hash(&hash)
                        .and_then(|h| h.record.parent(2).ok())
                    {
                        if let Some(raw) = fetch_header_by_hash(&node, location, parent).await {
                            if store.seed_anchor_context(&raw, parent).is_ok() {
                                break;
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    // On progress, issue the next query immediately. Idle peers and an
    // unchanged tip keep the normal three-second polling interval.
    let mut poll = tokio::time::interval(Duration::from_secs(3));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        tokio::select! {
            _ = poll.tick() => {
                if node.peer_counts().0 == 0 {
                    continue;
                }
                let next_num = store.head().0.saturating_add(1);
                if let Some(raw) = fetch_header_by_number(&node, location, next_num).await {
                    match validate_and_insert_header(&store, &caches, &raw) {
                        Ok(is_head) => {
                            peer_head.fetch_max(next_num, Ordering::Relaxed);
                            metrics.blocks.fetch_add(1, Ordering::Relaxed);
                            metrics.head.store(store.head().0, Ordering::Relaxed);
                            metrics.sample_now();
                            if is_head {
                                poll.reset_immediately();
                                if let Some(m) = &miner {
                                    m.notify_new_head();
                                }
                            }
                        }
                        Err(e) => log.debug(&format!("light sync #{next_num}: {e}")),
                    }
                }
            }
            ev = node.next() => {
                let Ok(ev) = ev else {
                    break;
                };
                match ev {
                    Event::Connected { peer, .. } => {
                        log.info(&format!("light p2p: connected peer {peer}"));
                    }
                    Event::Gossip { topic, data, verdict, .. } => {
                        if blocks_topic.as_deref() == Some(topic.as_str()) {
                            metrics.gossip_blocks.fetch_add(1, Ordering::Relaxed);
                            let raw = ProtoWorkObjectBlockView::decode(data.as_slice())
                                .ok()
                                .and_then(|v| v.work_object)
                                .map(|wo| wo.encode_to_vec())
                                .or_else(|| {
                                    ProtoWorkObjectHeaderView::decode(data.as_slice())
                                        .ok()
                                        .and_then(|v| v.work_object)
                                        .map(|wo| wo.encode_to_vec())
                                });
                            if let Some(wo_bytes) = raw {
                                // Recover one missing parent by hash before trying the child.
                                if let Ok((b, rec)) = store.decode_block_data(&wo_bytes, 2) {
                                    if anchor.is_some_and(|(floor, _)| b.number <= floor) {
                                        continue;
                                    }
                                    if let Ok(parent_h) = rec.parent(2) {
                                        if store.block_by_hash(&parent_h).is_none() && b.number > 0 {
                                            if let Some(p_raw) = fetch_header_by_hash(&node, location, parent_h).await {
                                                let _ = validate_and_insert_header(&store, &caches, &p_raw);
                                            }
                                        }
                                    }
                                }
                                match validate_and_insert_header(&store, &caches, &wo_bytes) {
                                    Ok(is_head) => {
                                        peer_head.fetch_max(store.head().0, Ordering::Relaxed);
                                        metrics.blocks.fetch_add(1, Ordering::Relaxed);
                                        metrics.head.store(store.head().0, Ordering::Relaxed);
                                        metrics.sample_now();
                                        if is_head {
                                            if let Some(m) = &miner {
                                                m.notify_new_head();
                                            }
                                        }
                                    }
                                    Err(e) => log.debug(&format!("light gossip block ignored: {e}")),
                                }
                            }
                        } else if ws_topic.as_deref() == Some(topic.as_str()) {
                            metrics.gossip_workshares.fetch_add(1, Ordering::Relaxed);
                            if let Some(m) = &miner {
                                if let Ok(view) = ProtoWorkObjectShareView::decode(data.as_slice()) {
                                    if let Some(wo) = view.work_object {
                                        if let Some(hdr) = wo.wo_header {
                                            if let Ok(h) = quai_primitives::Header::decode_auxiliary(
                                                &hdr.encode_to_vec(),
                                                PINNED_SCHEDULE,
                                            ) {
                                                if m.receive_workshare_header(h).is_ok() {
                                                    metrics.workshares_valid.fetch_add(1, Ordering::Relaxed);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else if aux_topic.as_deref() == Some(topic.as_str())
                            && verdict == quai_network::public::Verdict::Accept
                        {
                            if let Some(m) = &miner {
                                let _ = m.receive_aux_template(&data);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qex::{ExportReader, Manifest};
    use crate::spec::Chain;

    #[test]
    fn only_linked_headers_advance_a_normal_store() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/mainnet/qex1-0-8");
        let mut reader =
            ExportReader::starting_at(&path, Manifest::load(&path).unwrap(), 1, Some(8));
        let store =
            LightHeaderStore::in_memory(Chain::for_environment("colosseum").unwrap(), 64).unwrap();
        let caches = SharedCaches::new(2).unwrap();
        let first = reader.next_height().unwrap().unwrap();
        let second = reader.next_height().unwrap().unwrap();
        let missing =
            validate_and_insert_header(&store, &caches, &second.zone().block).unwrap_err();
        assert!(missing.contains("missing light header parent"), "{missing}");
        assert!(
            validate_header(&store, &caches, &second.zone().block, Some((2, [0; 32]))).is_err()
        );
        assert_eq!(store.head().0, 0);
        let chain = Chain::for_environment("colosseum").unwrap();
        let path = std::env::temp_dir().join(format!(
            "quai-pin-{}-{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pinned = LightHeaderStore::open(chain.clone(), &path, 64).unwrap();
        assert!(validate_header(
            &pinned,
            &caches,
            &second.zone().block,
            Some((2, second.zone().hash))
        )
        .unwrap());
        let third = reader.next_height().unwrap().unwrap();
        assert!(
            validate_and_insert_header(&pinned, &caches, &third.zone().block)
                .unwrap_err()
                .contains("difficulty ancestry")
        );
        assert!(pinned
            .seed_anchor_context(&first.zone().block, [0; 32])
            .is_err());
        pinned
            .seed_anchor_context(&first.zone().block, first.zone().hash)
            .unwrap();
        assert!(pinned.block_by_number(1).is_none());
        assert!(validate_and_insert_header(&pinned, &caches, &third.zone().block).unwrap());
        drop(pinned);
        let reopened = LightHeaderStore::open(chain, &path, 64).unwrap();
        assert_eq!(reopened.head(), (3, third.zone().hash));
        drop(reopened);
        std::fs::remove_file(path).unwrap();
        for h in [first, second, third] {
            assert!(validate_and_insert_header(&store, &caches, &h.zone().block).unwrap());
            assert_eq!(store.head(), (h.zone_height, h.zone().hash));
        }
        while let Some(h) = reader.next_height().unwrap() {
            assert!(validate_and_insert_header(&store, &caches, &h.zone().block).unwrap());
            assert_eq!(store.head(), (h.zone_height, h.zone().hash));
        }
    }
}
