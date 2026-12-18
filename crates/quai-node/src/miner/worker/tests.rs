use super::*;
use crate::light::{LightHeaderStore, LightView};
use quai_network::public::validate::{Heads, Validator, Verdict};
use quai_primitives::decode_hex;

fn miner(environment: &str) -> Arc<Miner> {
    let chain = Chain::for_environment(environment).unwrap();
    let store = LightHeaderStore::in_memory(chain.clone(), 128).unwrap();
    let caches = Arc::new(SharedCaches::new(2).unwrap());
    let view = LightView::new(store, caches.clone(), None);
    Miner::new(chain, view, caches, MinerConfig::default())
}

#[test]
fn jobs_wait_for_sync_only_outside_the_gossip_window() {
    let chain = Chain::for_environment("local").unwrap();
    let store = LightHeaderStore::in_memory(chain.clone(), 128).unwrap();
    let caches = Arc::new(SharedCaches::new(2).unwrap());
    let view = LightView::new(store, caches.clone(), None);
    let m = Miner::new(chain, view.clone(), caches, MinerConfig::default());
    let build = || m.generate_pending_header(POW_SHA_BCH, None, &[], None);
    let sync_to = |n| {
        view.set_syncing(Box::new(
            move || json!({"highestBlock": format!("0x{n:x}")}),
        ))
    };
    sync_to(MAX_WORKSHARE_DISTANCE + 2);
    assert!(matches!(build(), Err(e) if e.contains("waiting for sync")));
    sync_to(MAX_WORKSHARE_DISTANCE + 1);
    assert!(build().is_ok());
    view.set_syncing(Box::new(|| Value::Bool(false)));
    assert!(build().is_ok());
}

// Existing, public, signed mainnet fixtures. No network or clock override.
fn samples(suffix: &str) -> impl Iterator<Item = (String, Vec<u8>, u64)> + '_ {
    include_str!("../../../../quai-network/tests/data/mainnet-gossip.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(move |v| v["topic"].as_str().unwrap().ends_with(suffix))
        .map(|v| {
            (
                v["topic"].as_str().unwrap().to_owned(),
                decode_hex(v["data"].as_str().unwrap()).unwrap(),
                v["received_unix"].as_u64().unwrap(),
            )
        })
}

#[test]
fn public_jobs_wait_for_signed_templates_and_ignore_repeats() {
    let m = miner("colosseum");
    let config = m.config();
    assert!(!config.allow_unsigned_fallback);
    assert!(m
        .mining_template(POW_SHA_BCH, unix_now(), 1, &config)
        .is_err());
    let mut events = m.subscribe_template_updates();
    let mut accepted = 0;
    for (_, data, _) in samples("/0,0/auxtemplate") {
        let t = aux_codec::canonical_template(&data).unwrap();
        let signed = u64::from(t.signature_time.unwrap());
        let id = u8::try_from(t.chain_id.unwrap()).unwrap();
        assert!(m
            .accept_aux_template(&data, signed + AUX_TEMPLATE_LIVENESS + 1)
            .is_err());
        let mut bad = t.clone();
        bad.sigs = None;
        assert!(m.accept_aux_template(&bad.encode_to_vec(), signed).is_err());
        if !m.accept_aux_template(&data, signed).unwrap() {
            continue;
        }
        accepted += 1;
        assert_eq!(events.try_recv().unwrap(), id);
        assert!(!m.accept_aux_template(&data, signed).unwrap());
        let mut older = t.clone();
        older.signature_time = Some(t.signature_time.unwrap() - 1);
        assert!(!m.install_template(older).unwrap());
        assert!(events.try_recv().is_err());
        assert_eq!(
            m.mining_template(id, signed, 1, &config).unwrap().as_ref(),
            Some(&t)
        );
        assert!(m
            .mining_template(id, signed + AUX_TEMPLATE_STALE + 1, 1, &config)
            .is_err());

        // Genesis predates AuxPoW. Use a post-fork work header, just as a
        // synchronized public miner does.
        let (_, bytes, _) = samples("/0,0/worksharev2").next().unwrap();
        let mut header = ProtoWorkObjectShareView::decode(bytes.as_slice())
            .unwrap()
            .work_object
            .unwrap()
            .wo_header
            .unwrap();
        header.time = Some(signed);
        m.attach_aux_pow(&mut header, id, signed, 1, Some(&t), m.aux_schedule())
            .unwrap();
        let h = Header::decode_auxiliary(&header.encode_to_vec(), m.aux_schedule()).unwrap();
        let aux = Auxiliary::decode(h.wire().aux_pow.as_deref().unwrap()).unwrap();
        let admission = aux.admit(h.seal_hash(), signed, &m.quorum).unwrap();
        assert!(admission.signature_verified());
    }
    assert!(accepted > 0);
}

#[test]
fn pending_keys_separate_donors_with_the_same_seal_and_signature_time() {
    let mut keys = std::collections::HashSet::new();
    for id in [POW_KAWPOW, POW_SHA_BTC, POW_SHA_BCH, POW_SCRYPT] {
        assert!(keys.insert(aux_lookup_key(id, [42; 32], 123)));
    }
}

#[test]
fn empty_subshares_are_not_relayed() {
    let wo = ProtoWorkObject {
        wo_body: Some(Default::default()),
        ..Default::default()
    };
    assert!(share_view(wo, Classification::Sub).is_none());
}

#[test]
fn header_only_rpc_preserves_captured_sha_and_scrypt_shares() {
    let m = miner("colosseum");
    let (tx, rx) = std::sync::mpsc::channel();
    m.set_publish_hook(Arc::new(move |topic, payload| {
        tx.send((topic, payload)).unwrap()
    }));
    let mut algorithms = std::collections::BTreeSet::new();
    for (topic, bytes, _) in samples("/0,0/worksharev2") {
        let share = ProtoWorkObjectShareView::decode(bytes.as_slice()).unwrap();
        let header = share
            .work_object
            .as_ref()
            .unwrap()
            .wo_header
            .as_ref()
            .unwrap();
        algorithms.insert(header.aux_pow.as_ref().unwrap().chain_id.unwrap());
        assert_eq!(
            m.receive_raw_workshare(&header.encode_to_vec()).unwrap(),
            Classification::Valid
        );
        let (sent, payload) = rx.try_recv().unwrap();
        assert_eq!(sent, topic);
        assert_eq!(
            ProtoWorkObjectShareView::decode(payload.as_slice()).unwrap(),
            share
        );
    }
    assert_eq!(
        algorithms,
        [u32::from(POW_SHA_BCH), u32::from(POW_SCRYPT)].into()
    );
}

#[test]
fn workshare_transaction_cap_does_not_truncate_the_executed_body() {
    let mut wo = samples("/0,0/blocks")
        .filter_map(|(_, raw, _)| {
            ProtoWorkObjectBlockView::decode(raw.as_slice())
                .ok()?
                .work_object
        })
        .find(|wo| {
            !wo.wo_body
                .as_ref()
                .unwrap()
                .transactions
                .as_ref()
                .unwrap()
                .transactions
                .is_empty()
        })
        .unwrap();
    let txs = &mut wo
        .wo_body
        .as_mut()
        .unwrap()
        .transactions
        .as_mut()
        .unwrap()
        .transactions;
    txs.resize(MAX_TX_IN_WORKSHARE + 1, txs[0].clone());
    let txs: Vec<_> = txs
        .iter()
        .map(|t| quai_primitives::transaction::Transaction::decode(&t.encode_to_vec()).unwrap())
        .collect();
    set_share_root(wo.wo_header.as_mut().unwrap(), &txs).unwrap();
    let share = share_view(wo.clone(), Classification::Valid)
        .unwrap()
        .work_object
        .unwrap();
    let root = share.wo_header.unwrap().tx_hash.unwrap().value;
    assert_eq!(
        root,
        work::transactions_root(&txs[..MAX_TX_IN_WORKSHARE]).unwrap()
    );
    assert_ne!(root, work::transactions_root(&txs).unwrap());
    assert_eq!(
        share
            .wo_body
            .unwrap()
            .transactions
            .unwrap()
            .transactions
            .len(),
        MAX_TX_IN_WORKSHARE
    );
    assert_eq!(
        wo.wo_body.unwrap().transactions.unwrap().transactions.len(),
        MAX_TX_IN_WORKSHARE + 1
    );
}

#[test]
fn checked_shares_are_never_echoed_or_reused_on_the_wrong_branch() {
    let m = miner("local");
    m.set_publish_hook(Arc::new(|_, _| panic!("peer workshare echoed")));
    let view = m.view().as_ref();
    let genesis = view.block_by_number(0).unwrap().unwrap();
    let wo = m
        .generate_pending_header(POW_SHA_BCH, None, &[], None)
        .unwrap();
    let h = wo.auxiliary_work_header(m.aux_schedule()).unwrap();
    let select = |p| m.pending_inclusions(view, p, FORKS.polaris);
    // A block meeting a stronger target is handled by fork choice.
    m.workshares
        .lock()
        .unwrap()
        .record(&h, true, Classification::Block);
    assert!(select(&genesis).is_empty());
    // Other tests verify the proof. Exercise only the post-admission path here.
    m.remember_checked_workshare(&h);
    m.remember_checked_workshare(&h);
    assert_eq!(select(&genesis).len(), 1);
    let mut orphan = (*genesis).clone();
    orphan.hash[0] ^= 1;
    assert!(select(&orphan).is_empty());
    let mut included = (*genesis).clone();
    included.uncles.push(h.clone());
    assert!(select(&included).is_empty());
    // A reorg that removes the including block makes the share eligible again.
    assert_eq!(select(&genesis).len(), 1);
}

#[test]
#[cfg_attr(debug_assertions, ignore)]
fn share_projection_passes_network_validation_with_a_full_body() {
    let mut validator = Validator::new(
        Arc::new(SharedCaches::new(4).unwrap()),
        Arc::new(RwLock::new(Heads::default())),
    );
    for (topic, bytes, when) in samples("/0,0/blocks") {
        validator.validate(&topic, &bytes, when);
    }
    let (topic, bytes, when) = samples("/0,0/worksharev2")
        .find(|(topic, bytes, when)| {
            validator.validate(topic, bytes, *when).verdict == Verdict::Accept
        })
        .unwrap();
    let mut full = ProtoWorkObjectShareView::decode(bytes.as_slice())
        .unwrap()
        .work_object
        .unwrap();
    let m = miner("colosseum");
    let (tx, rx) = std::sync::mpsc::channel();
    m.set_publish_hook(Arc::new(move |topic, payload| {
        tx.send((topic, payload)).unwrap()
    }));
    let raw = full.wo_header.as_ref().unwrap().encode_to_vec();
    assert_eq!(
        m.receive_raw_workshare(&raw).unwrap(),
        Classification::Valid
    );
    let (relayed_topic, relayed) = rx.try_recv().unwrap();
    assert_eq!(relayed_topic, topic);
    assert_eq!(
        validator.validate(&topic, &relayed, when).verdict,
        Verdict::Accept
    );
    let body = full.wo_body.as_mut().unwrap();
    assert!(body.header.is_none());
    body.header = Some(Default::default());
    body.uncles = Some(ProtoWorkObjectHeaders {
        wo_headers: vec![full.wo_header.clone().unwrap()],
    });
    body.outbound_etxs = Some(ProtoTransactions {
        transactions: vec![Default::default()],
    });
    let old_payload = ProtoWorkObjectShareView {
        work_object: Some(full.clone()),
    }
    .encode_to_vec();
    assert!(matches!(
        validator.validate(&topic, &old_payload, when).verdict,
        Verdict::Reject(_)
    ));
    let share = share_view(full.clone(), Classification::Valid).unwrap();
    assert_eq!(
        validator
            .validate(&topic, &share.encode_to_vec(), when)
            .verdict,
        Verdict::Accept
    );
    let original = full.wo_body.unwrap();
    let projected = share.work_object.unwrap().wo_body.unwrap();
    assert_eq!(original.transactions, projected.transactions);
    assert!(original.header.is_some() && projected.header.is_none());
    assert!(projected.uncles.is_none() && projected.outbound_etxs.is_none());
    assert_eq!(original.uncles.unwrap().wo_headers.len(), 1);
}

#[test]
#[cfg_attr(debug_assertions, ignore)]
fn captured_kawpow_block_round_trips_through_submission_with_the_same_hash() {
    let m = miner("colosseum");
    let (_, data, _) = samples("/0,0/blocks").next().unwrap();
    let mut wo = ProtoWorkObjectBlockView::decode(data.as_slice())
        .unwrap()
        .work_object
        .unwrap();
    let header = wo.wo_header.as_mut().unwrap();
    let expected = Header::decode_auxiliary(&header.encode_to_vec(), m.aux_schedule()).unwrap();
    let aux = header.aux_pow.as_mut().unwrap();
    assert_eq!(aux.chain_id, Some(u32::from(POW_KAWPOW)));
    let mut raw = aux.header.clone().unwrap();
    raw.push(1);
    raw.extend_from_slice(aux.transaction.as_ref().unwrap());
    // Recreate the issued template before the nonce and mix were found.
    aux.header.as_mut().unwrap()[80..].fill(0);
    let pending = wo.encode_to_vec();
    let submitted = m
        .submit_stratum(&raw, POW_KAWPOW, &pending, U256::MAX, false)
        .unwrap();
    let DonorResult::Qualified(out) = submitted else {
        panic!("captured block was not classified")
    };
    assert_eq!(out.classification, Classification::Block);
    assert_eq!(out.hash, expected.block_hash().unwrap());
    assert_eq!(
        out.work_object
            .auxiliary_work_header(m.aux_schedule())
            .unwrap()
            .encode(),
        expected.encode()
    );
}
