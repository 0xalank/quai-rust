//! Build 3B live local benchmark & integration test (`--features leanvm-prover`):
//! Verifies asynchronous `leanEthereum/leanVM` stateless `leanSPHINCS` 250-sig
//! STARK batch sealing wired into `quai-rust`'s `Miner` + live TCP `StratumServer`
//! on `--network local`:
//! - Immediate 0 ms startup with automatic `RawFallback` when a PoW nonce hits
//!   before the background STARK bundle completes.
//! - Background 250-sig STARK sealing + Merkle root hot-swap pushing a live
//!   Stratum `mining.notify` with `clean_jobs = false` and updated coinbase commitment.
//! - 0 ms post-nonce broadcast delay on PoW hit after STARK sealing completes.
//! - Strict refusal on non-local networks (`colosseum`).
#![cfg(feature = "leanvm-prover")]

use quai_consensus::pow::SharedCaches;
use quai_node::log::{Level, Log};
use quai_node::miner::{
    pq_prover::{AsyncPqTemplateProver, DEFAULT_LOG_INV_RATE},
    Miner, MinerConfig, PqWitnessMode,
};
use quai_node::spec::Chain;
use quai_node::stratum::{StratumConfig, StratumServer};
use quai_primitives::transaction::Address;
use quai_primitives::{encode_hex, Hash};
use quai_rpc::view::{
    AccountState, BlockData, CallError, CallRequest, CallResult, ChainView, OutpointData,
    ReceiptData, TxPosition, UncleKind, UtxoData, ViewError, U256 as ViewU256,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

struct LocalMockView {
    chain: Arc<Chain>,
    genesis: Arc<BlockData>,
    miner: RwLock<Option<Arc<Miner>>>,
}

impl LocalMockView {
    fn new(env: &str) -> Arc<Self> {
        let chain = Chain::for_environment(env).unwrap();
        let rec = chain.genesis();
        let genesis = Arc::new(BlockData {
            hash: rec.id(),
            number: 0,
            object: rec.object().clone(),
            header: rec.header().clone(),
            uncles: vec![],
            size: rec.bytes().len() as u64,
            order: 0,
            tx_hashes: vec![],
            etx_hashes: vec![],
        });
        Arc::new(Self {
            chain,
            genesis,
            miner: RwLock::new(None),
        })
    }
    fn set_miner(&self, miner: Arc<Miner>) {
        *self.miner.write().unwrap() = Some(miner);
    }
}

struct EmptyAcct;
impl AccountState for EmptyAcct {
    fn balance(&self, _: &Address) -> Result<ViewU256, ViewError> {
        Ok([0u8; 32])
    }
    fn nonce(&self, _: &Address) -> Result<u64, ViewError> {
        Ok(0)
    }
    fn code(&self, _: &Address) -> Result<Vec<u8>, ViewError> {
        Ok(vec![])
    }
    fn storage(&self, _: &Address, _: &Hash) -> Result<Hash, ViewError> {
        Ok([0u8; 32])
    }
}

impl ChainView for LocalMockView {
    fn chain_id(&self) -> u64 {
        self.chain.spec().chain_id
    }
    fn location(&self) -> [u8; 2] {
        self.chain.location()
    }
    fn head(&self) -> u64 {
        0
    }
    fn block_by_number(&self, number: u64) -> Result<Option<Arc<BlockData>>, ViewError> {
        Ok((number == 0).then(|| self.genesis.clone()))
    }
    fn block_by_hash(&self, hash: &Hash) -> Result<Option<Arc<BlockData>>, ViewError> {
        Ok((*hash == self.genesis.hash).then(|| self.genesis.clone()))
    }
    fn uncle_kinds(&self, _: &BlockData) -> Result<Arc<Vec<UncleKind>>, ViewError> {
        Ok(Arc::new(vec![]))
    }
    fn total_entropy(&self, _: &BlockData) -> Result<ViewU256, ViewError> {
        Ok([0u8; 32])
    }
    fn transaction(&self, _: &Hash) -> Result<Option<TxPosition>, ViewError> {
        Ok(None)
    }
    fn receipts(&self, _: &BlockData) -> Result<Arc<Vec<ReceiptData>>, ViewError> {
        Ok(Arc::new(vec![]))
    }
    fn state(&self, _: &BlockData) -> Result<Arc<dyn AccountState>, ViewError> {
        Ok(Arc::new(EmptyAcct))
    }
    fn utxo(&self, _: &Hash, _: u16) -> Result<Option<UtxoData>, ViewError> {
        Ok(None)
    }
    fn outpoints_by_address(&self, _: &Address) -> Result<Vec<OutpointData>, ViewError> {
        Ok(vec![])
    }
    fn outpoints_by_address_and_range(
        &self,
        _: &Address,
        _: u32,
        _: u32,
    ) -> Result<Vec<OutpointData>, ViewError> {
        Ok(vec![])
    }
    fn call(&self, _: &BlockData, _: &CallRequest) -> Result<CallResult, CallError> {
        Ok(CallResult {
            used_gas: 21_000,
            error: None,
            reverted: false,
            return_data: vec![],
            access_list: None,
        })
    }
    fn get_block_template(&self, params: Option<&Value>) -> Result<Value, ViewError> {
        let miner = self
            .miner
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| ViewError::Unavailable("no miner".into()))?;
        let p = quai_node::miner::BlockTemplateParams::from_json(params)
            .map_err(ViewError::Unavailable)?;
        miner
            .get_block_template(&p)
            .map_err(ViewError::Unavailable)
    }
}

async fn stratum_send(w: &mut tokio::net::tcp::OwnedWriteHalf, msg: &Value) {
    let mut s = msg.to_string();
    s.push('\n');
    w.write_all(s.as_bytes()).await.unwrap();
}

async fn stratum_recv(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    timeout: Duration,
) -> Value {
    let mut line = String::new();
    let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
        .await
        .expect("stratum read timed out")
        .expect("stratum read io error");
    assert!(n > 0, "unexpected Stratum EOF");
    serde_json::from_str(line.trim()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_local_leanvm_250_sig_async_template_and_stratum_hot_swap() {
    let view = LocalMockView::new("local");
    let parent_hash = view.genesis.hash;
    let caches = Arc::new(SharedCaches::new(2).unwrap());
    let mut coinbase = [0u8; 20];
    coinbase[0] = view.chain.spec().address_prefix();
    coinbase[19] = 0x42;

    let miner_cfg = MinerConfig {
        enabled: true,
        primary_coinbase: coinbase,
        allow_unsigned_fallback: true,
        ..MinerConfig::default()
    };
    let miner = Miner::new(view.chain.clone(), view.clone(), caches, miner_cfg);
    view.set_miner(miner.clone());

    // Start live local Stratum v1 SHA-256d server on an ephemeral loopback port
    let stop = Arc::new(AtomicBool::new(false));
    let log = Log::new(Level::Error);
    let stratum_cfg = StratumConfig {
        enabled: true,
        sha_addr: Some("127.0.0.1:0".into()),
        scrypt_addr: None,
        kawpow_addr: None,
        api_addr: None,
        pool_name: "quai-pq-local".into(),
        pool_tag: "quaipq".into(),
        vardiff_enabled: false,
        ..StratumConfig::default()
    };
    let server = StratumServer::new(stratum_cfg, miner.clone(), stop.clone(), log);
    let handle = server.start().await.unwrap();
    let sha_addr = handle.sha_addr.unwrap();

    // Connect a real Stratum TCP miner client
    let stream = TcpStream::connect(sha_addr).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);

    stratum_send(
        &mut w,
        &json!({"id": 1, "method": "mining.subscribe", "params": ["pq-asic-sim/1.0"]}),
    )
    .await;
    let sub = stratum_recv(&mut reader, Duration::from_secs(5)).await;
    assert_eq!(sub["id"], 1);
    assert!(sub["error"].is_null());

    let worker_login = format!("{}.rig0", encode_hex(&coinbase));
    stratum_send(
        &mut w,
        &json!({"id": 2, "method": "mining.authorize", "params": [&worker_login, "d=1"]}),
    )
    .await;
    // Drain authorize response + set_difficulty + initial mining.notify
    let mut init_notify = None;
    for _ in 0..4 {
        let msg = stratum_recv(&mut reader, Duration::from_secs(5)).await;
        if msg["method"] == "mining.notify" {
            init_notify = Some(msg);
            break;
        }
    }
    let _init_notify = init_notify.expect("expected initial Stratum mining.notify");

    // Initialize leanVM prover once (0 = all physical cores) and synthesize 250 stateless leanSPHINCS sigs
    let prover = AsyncPqTemplateProver::new(miner.clone(), 0).unwrap();
    let t_synth = Instant::now();
    let batch_250 = AsyncPqTemplateProver::synthesize_stateless_batch(b"quai-local-pq-250", 250);
    let synth_ms = t_synth.elapsed().as_millis();

    // Start background 250-sig STARK sealing: immediate RawFallback template installed at 0 ms!
    let t_start = Instant::now();
    let (fallback_state, job_handle) = prover
        .start_template_batch(parent_hash, batch_250.clone(), DEFAULT_LOG_INV_RATE)
        .unwrap();
    let start_delay_us = t_start.elapsed().as_micros();
    assert_eq!(
        fallback_state.mode,
        PqWitnessMode::RawFallback { sig_count: 250 }
    );

    // Receive the immediate RawFallback Stratum mining.notify (clean_jobs = true)
    let raw_notify = loop {
        let msg = stratum_recv(&mut reader, Duration::from_secs(5)).await;
        if msg["method"] == "mining.notify" {
            break msg;
        }
    };
    assert_eq!(
        raw_notify["params"][8], true,
        "initial batch start should send clean_jobs=true"
    );
    let raw_coinb1 = raw_notify["params"][2].as_str().unwrap().to_string();
    let raw_coinb2 = raw_notify["params"][3].as_str().unwrap().to_string();

    // Verify early PoW nonce-hit fallback BEFORE background STARK finishes -> 0 ms delay!
    let (early_bundle, early_delay_ns) = prover.finalize_on_nonce_hit().unwrap();
    assert_eq!(
        early_bundle.mode,
        PqWitnessMode::RawFallback { sig_count: 250 },
        "early nonce hit before STARK completes must attach valid RawFallback immediately"
    );
    assert!(
        early_delay_ns < 1_000_000,
        "raw-PQ fallback attach must have 0 ms delay (got {early_delay_ns} ns)"
    );

    // Wait for background leanVM 250-sig STARK proving to hot-swap into Stratum with clean_jobs = false!
    let stark_notify = loop {
        let msg = stratum_recv(&mut reader, Duration::from_secs(60)).await;
        if msg["method"] == "mining.notify" && msg["params"][8] == false {
            break msg;
        }
    };
    let stark_coinb1 = stark_notify["params"][2].as_str().unwrap().to_string();
    let stark_coinb2 = stark_notify["params"][3].as_str().unwrap().to_string();
    assert!(
        raw_coinb1 != stark_coinb1 || raw_coinb2 != stark_coinb2,
        "STARK Merkle root hot-swap MUST update the live AuxPoW coinbase commitment"
    );

    // Join background prover report and verify proof independently
    let report = job_handle.join().expect("leanVM 250-sig STARK proving must succeed");
    assert_eq!(report.sig_count, 250);
    assert!(report.swapped_into_miner);
    assert_ne!(report.raw_merkle_root, report.stark_merkle_root);

    // Post-swap PoW nonce hit attaches the sealed STARK proof with 0 ms post-nonce broadcast delay!
    let (sealed_bundle, post_nonce_ns) = prover.finalize_on_nonce_hit().unwrap();
    assert_eq!(sealed_bundle.merkle_root, report.stark_merkle_root);
    assert!(matches!(
        sealed_bundle.mode,
        PqWitnessMode::StarkSealed { sig_count: 250, .. }
    ));
    assert!(
        post_nonce_ns < 1_000_000,
        "post-nonce broadcast attach delay must be 0 ms (got {post_nonce_ns} ns)"
    );
    assert!(
        AsyncPqTemplateProver::verify_stark_bundle(&sealed_bundle.proof_blob, &batch_250)
            .expect("independent STARK verification must decode"),
        "independent STARK verification of 250-sig leanSPHINCS bundle must pass"
    );

    stop.store(true, Ordering::Relaxed);

    println!(
        "LEANVM_ASYNC_TEMPLATE_BENCH sigs={} synth_ms={} start_delay_us={} prove_ms={} verify_ms={} proof_bytes={} proof_kib={:.2} early_fallback_delay_us={:.2} post_nonce_delay_us={:.2} stratum_clean_jobs=false",
        report.sig_count,
        synth_ms,
        start_delay_us,
        report.prove_ms,
        report.verify_ms,
        report.proof_bytes,
        report.proof_bytes as f64 / 1024.0,
        early_delay_ns as f64 / 1e3,
        post_nonce_ns as f64 / 1e3,
    );
}

#[test]
fn mainnet_colosseum_refuses_pq_template_prover() {
    let view = LocalMockView::new("colosseum");
    let caches = Arc::new(SharedCaches::new(2).unwrap());
    let miner = Miner::new(
        view.chain.clone(),
        view.clone(),
        caches,
        MinerConfig::default(),
    );
    assert!(AsyncPqTemplateProver::new(miner, 0).is_err());
}
