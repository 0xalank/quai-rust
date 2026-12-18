//! Pending header builder, workshare pool & LRU cache, PoW submission
//! verifier, and live miner control (`go-quai/core/worker.go`, `core/slice.go`,
//! `core/core.go`).
use super::auxpow::{
    aux_commitment, build_coinbase_tx, build_donor_header, default_fallback_template, hex_plain,
    parse_submitted_donor_block, POW_KAWPOW, POW_PROGPOW, POW_SCRYPT, POW_SHA_BCH, POW_SHA_BTC,
};
use super::template::{marshal_aux_pow_template, BlockTemplateParams};
use crate::spec::Chain;
use crypto_bigint::{Encoding as _, U256};
use prost::Message;
use quai_consensus::{
    auxiliary::{coinbase, Auxiliary, Quorum},
    donor,
    pow::{Algorithm, SharedCaches},
    rules,
    share_rules::{self, Classification, Triple},
    validation,
    verifier::PINNED_SCHEDULE,
};
use quai_network::public::validate::{
    AUX_TEMPLATE_LIVENESS, AUX_TEMPLATE_STALE, MAX_TX_IN_WORKSHARE, MAX_WORKSHARE_DISTANCE,
};
use quai_primitives::{
    auxiliary as aux_codec, encode_hex,
    schema::{
        block::{
            ProtoAuxPow, ProtoAuxTemplate, ProtoPowShareDiffAndCount, ProtoTransactions,
            ProtoWorkObject, ProtoWorkObjectBlockView, ProtoWorkObjectBody, ProtoWorkObjectHeader,
            ProtoWorkObjectHeaders, ProtoWorkObjectShareView,
        },
        common::{ProtoAddress, ProtoHash, ProtoLocation},
    },
    spec::{self, FORKS},
    transaction::Address,
    work::{self, WorkObject},
    Hash, Header,
};
use quai_rpc::view::ChainView;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex, RwLock,
};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;

mod inclusions;
mod publication;
#[cfg(test)]
mod tests;

const PENDING_CACHE_CAP: usize = 1000;
const WORKSHARE_LRU_CAP: usize = 1000;

/// Operating mode of the local mining worker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MinerMode {
    /// Stateful full-block & workshare mining (executes ETXs, lockups, and
    /// txpool transactions when a [`StateBlockBuilder`] is attached).
    #[default]
    Full,
    /// Stateless workshare-only mining: requires zero chain state, computes
    /// exact consensus header targets and share controllers from the parent
    /// header, and broadcasts valid workshares (never publishing unexecuted
    /// full blocks).
    WorksharesOnly,
    /// Zero-storage full-block + workshare mining backed by an upstream
    /// stateful builder node (`--builder-rpc <URL>`) whose executed pending
    /// templates are independently verified against our local validated head.
    BuilderRelay,
}

/// Miner runtime configuration (editable live via `miner_*` RPCs).
#[derive(Clone, Debug)]
pub struct MinerConfig {
    pub enabled: bool,
    pub mode: MinerMode,
    pub primary_coinbase: Address,
    pub extra: Vec<u8>,
    pub gas_ceil: u64,
    pub gas_price: U256,
    pub lockup_byte: u8,
    pub miner_preference: f64,
    pub recommit_ms: u64,
    pub workshare_threshold: u16,
    pub workshare_p2p_threshold: u16,
    pub pool_tag: String,
    /// When true, allow local/solo mining with unsigned fallback AuxTemplates
    /// if no signed quorum template has been received yet (useful for local
    /// devnets and standalone Stratum testing).
    pub allow_unsigned_fallback: bool,
}

impl Default for MinerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: MinerMode::Full,
            primary_coinbase: [0u8; 20],
            extra: b"quai-rust".to_vec(),
            gas_ceil: spec::STATE_CEIL,
            gas_price: U256::from_u64(1_000_000_000),
            lockup_byte: 0,
            miner_preference: 0.5,
            recommit_ms: 2000,
            workshare_threshold: spec::WORKSHARES_THRESHOLD_DIFF,
            workshare_p2p_threshold: spec::WORKSHARE_P2P_THRESHOLD_DIFF,
            pool_tag: "quai-rust".into(),
            allow_unsigned_fallback: true,
        }
    }
}

/// Outcome of `SubmitBlock` (`quai_submitShaBlock`, `quai_submitScryptBlock`, `quai_submitKawpowBlock`).
#[derive(Clone)]
pub struct SubmitOutcome {
    pub hash: Hash,
    pub number: u64,
    /// 0 = Sub, 1 = Valid workshare, 2 = Full Quai block.
    pub status: u64,
    pub classification: Classification,
    pub work_object: WorkObject,
}

/// The pool target can be easier than the network target. Only a verified
/// pool share is eligible for local credit. Processing failures stay errors.
pub(crate) enum DonorResult {
    LowDifficulty,
    PoolOnly,
    Qualified(Box<SubmitOutcome>),
}

/// Compact dump returned by `debug_getWorkshareLRUDump`.
#[derive(Clone, Debug)]
pub struct WorkshareLruDump {
    pub received: Vec<Value>,
    pub mined: Vec<Value>,
}

struct BoundedMap<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
    cap: usize,
}
impl<K: Eq + std::hash::Hash + Clone, V> BoundedMap<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }
    fn insert(&mut self, key: K, value: V) {
        if self.map.insert(key.clone(), value).is_none() {
            self.order.push_back(key);
            while self.order.len() > self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }
    fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }
    fn values_recent(&self, limit: usize) -> Vec<&V> {
        let iter = self.order.iter().rev().filter_map(|k| self.map.get(k));
        if limit == 0 {
            iter.collect()
        } else {
            iter.take(limit).collect()
        }
    }
}

struct WorkshareCaches {
    kawpow: BoundedMap<Hash, Header>,
    sha: BoundedMap<Hash, Header>,
    scrypt: BoundedMap<Hash, Header>,
    received: BoundedMap<Hash, Value>,
    mined: BoundedMap<Hash, Value>,
}
impl WorkshareCaches {
    fn new() -> Self {
        Self {
            kawpow: BoundedMap::new(WORKSHARE_LRU_CAP),
            sha: BoundedMap::new(WORKSHARE_LRU_CAP),
            scrypt: BoundedMap::new(WORKSHARE_LRU_CAP),
            received: BoundedMap::new(WORKSHARE_LRU_CAP),
            mined: BoundedMap::new(WORKSHARE_LRU_CAP),
        }
    }
    fn record(&mut self, header: &Header, mined: bool, class: Classification) {
        let Ok(hash) = header.block_hash() else {
            return;
        };
        let hw = header.wire();
        let pow_id = hw
            .aux_pow
            .as_deref()
            .and_then(|b| Auxiliary::decode(b).ok())
            .map_or(POW_PROGPOW, |a| a.id());
        // Keep blocks in the activity log. Only actual workshares are
        // candidates for AddWorkShare and its three inclusion queues.
        if class == Classification::Valid {
            match pow_id {
                POW_SHA_BTC | POW_SHA_BCH => self.sha.insert(hash, header.clone()),
                POW_SCRYPT => self.scrypt.insert(hash, header.clone()),
                _ => self.kawpow.insert(hash, header.clone()),
            }
        }
        let number = share_rules::number(hw.number.as_deref().unwrap_or_default()).unwrap_or(0);
        let summary = json!({
            "hash": encode_hex(&hash),
            "number": format!("0x{number:x}"),
            "powId": pow_id,
            "time": hw.time.unwrap_or(0),
            "coinbase": hw.primary_coinbase.as_ref().map(|c| encode_hex(&c.value)).unwrap_or_default(),
        });
        if mined {
            self.mined.insert(hash, summary);
        } else {
            self.received.insert(hash, summary);
        }
    }
}

/// Optional callback invoked when a valid block or workshare should be
/// published to P2P gossip (wired by `node.rs` when `--p2p-publish` is set).
pub type PublishHook = Arc<dyn Fn(String, Vec<u8>) + Send + Sync>;

/// Optional callback invoked when a full Quai block is mined locally so the
/// node's processor can immediately ingest it.
pub type BlockSink = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// Optional stateful block-execution hook supplied by a stateful node
/// (`ExportView::make_state_block_builder`) so `generate_pending_header`
/// executes incoming ETXs, matured lockups, and txpool transactions to produce
/// 100% consensus-valid EVM/UTXO/ETX/receipt roots.
pub type StateBlockBuilder = Arc<
    dyn Fn(
            &quai_consensus::history::Record,
            &[quai_primitives::transaction::Transaction],
        ) -> Result<quai_consensus::zone_execution::BuiltBlock, String>
        + Send
        + Sync,
>;

/// Optional callback invoked in `MinerMode::BuilderRelay` to submit a solved
/// full block back to the upstream builder node (`quai_receiveMinedHeader`).
pub type BuilderSubmitHook = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Thread-safe Quai miner, pending header generator, AuxPoW template store and
/// workshare manager.
pub struct Miner {
    chain: Arc<Chain>,
    view: Arc<dyn ChainView>,
    caches: Arc<SharedCaches>,
    quorum: Quorum,
    config: RwLock<MinerConfig>,
    mining: AtomicBool,
    hashrate: AtomicU64,
    aux_templates: RwLock<HashMap<u8, ProtoAuxTemplate>>,
    pending_by_seal: Mutex<BoundedMap<Hash, Arc<[u8]>>>,
    pending_by_aux_key: Mutex<BoundedMap<Hash, Arc<[u8]>>>,
    workshares: Mutex<WorkshareCaches>,
    pending_header_tx: broadcast::Sender<Vec<u8>>,
    template_update_tx: broadcast::Sender<u8>,
    workshare_tx: broadcast::Sender<Arc<WorkObject>>,
    publish_hook: RwLock<Option<PublishHook>>,
    publication: Arc<publication::Counters>,
    block_sink: RwLock<Option<BlockSink>>,
    state_builder: RwLock<Option<StateBlockBuilder>>,
    builder_template: RwLock<Option<Arc<super::relay::VerifiedBuilderTemplate>>>,
    builder_submit_hook: RwLock<Option<BuilderSubmitHook>>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn trim_be(v: U256) -> Vec<u8> {
    let b = v.to_be_bytes();
    b[b.iter().position(|x| *x != 0).unwrap_or(32)..].to_vec()
}

fn trim_u64(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    b[b.iter().position(|x| *x != 0).unwrap_or(8)..].to_vec()
}

fn aux_lookup_key(pow_id: u8, commitment: Hash, signature_time: u32) -> Hash {
    // SHA and KawPoW can commit to the same Quai seal in the same second.
    let mut buf = [0u8; 37];
    buf[..32].copy_from_slice(&commitment);
    buf[32..36].copy_from_slice(&signature_time.to_be_bytes());
    buf[36] = pow_id;
    quai_primitives::transaction::keccak(&buf)
}

// The work header commits to the broadcast transaction set. The body header
// separately commits to every transaction in the executed block.
fn set_share_root(
    header: &mut ProtoWorkObjectHeader,
    transactions: &[quai_primitives::transaction::Transaction],
) -> Result<(), String> {
    let broadcast = &transactions[..transactions.len().min(MAX_TX_IN_WORKSHARE)];
    header.tx_hash = Some(ProtoHash {
        value: work::transactions_root(broadcast)?.to_vec(),
    });
    Ok(())
}

// go-quai WorkObject.ConvertToWorkObjectShareView strips block-only lists.
// Never edit the pending block itself. A KawPoW solution may still need it.
fn share_view(mut wo: ProtoWorkObject, class: Classification) -> Option<ProtoWorkObjectShareView> {
    let body = wo.wo_body.as_mut()?;
    let txs = &mut body.transactions.get_or_insert_default().transactions;
    txs.truncate(MAX_TX_IN_WORKSHARE);
    if class == Classification::Sub && txs.is_empty() {
        return None;
    }
    // Post-fork peers send only transactions in the share body. Preserve
    // the legacy body header for ProgPoW.
    if wo.wo_header.as_ref().is_some_and(|h| h.aux_pow.is_some()) {
        body.header = None;
    }
    body.uncles = None;
    body.outbound_etxs = None;
    body.manifest = None;
    body.interlink_hashes = None;
    wo.tx = None;
    Some(ProtoWorkObjectShareView {
        work_object: Some(wo),
    })
}

impl Miner {
    pub fn new(
        chain: Arc<Chain>,
        view: Arc<dyn ChainView>,
        caches: Arc<SharedCaches>,
        mut config: MinerConfig,
    ) -> Arc<Self> {
        // A locally constructed unsigned donor is never a usable public job.
        config.allow_unsigned_fallback &= chain.spec().environment == "local";
        let enabled = config.enabled;
        let (pending_header_tx, _) = broadcast::channel(64);
        let (template_update_tx, _) = broadcast::channel(64);
        let (workshare_tx, _) = broadcast::channel(256);
        Arc::new(Self {
            chain,
            view,
            caches,
            quorum: Quorum::pinned(),
            config: RwLock::new(config),
            mining: AtomicBool::new(enabled),
            hashrate: AtomicU64::new(0),
            aux_templates: RwLock::new(HashMap::new()),
            pending_by_seal: Mutex::new(BoundedMap::new(PENDING_CACHE_CAP)),
            pending_by_aux_key: Mutex::new(BoundedMap::new(PENDING_CACHE_CAP)),
            workshares: Mutex::new(WorkshareCaches::new()),
            pending_header_tx,
            template_update_tx,
            workshare_tx,
            publish_hook: RwLock::new(None),
            publication: Arc::default(),
            block_sink: RwLock::new(None),
            state_builder: RwLock::new(None),
            builder_template: RwLock::new(None),
            builder_submit_hook: RwLock::new(None),
        })
    }

    pub fn set_publish_hook(&self, hook: PublishHook) {
        *self.publish_hook.write().unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    pub fn set_block_sink(&self, sink: BlockSink) {
        *self.block_sink.write().unwrap_or_else(|e| e.into_inner()) = Some(sink);
    }

    pub fn set_state_builder(&self, builder: StateBlockBuilder) {
        *self
            .state_builder
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(builder);
    }

    pub fn set_builder_template(&self, tpl: super::relay::VerifiedBuilderTemplate) {
        let mut current = self
            .builder_template
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if current.as_ref().is_some_and(|prev| prev.raw == tpl.raw) {
            return;
        }
        *current = Some(Arc::new(tpl));
        drop(current);
        for donor in [POW_KAWPOW, POW_SHA_BTC, POW_SHA_BCH, POW_SCRYPT] {
            let _ = self.template_update_tx.send(donor);
        }
    }

    pub fn set_builder_submit_hook(&self, hook: BuilderSubmitHook) {
        *self
            .builder_submit_hook
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    pub fn mode(&self) -> MinerMode {
        self.config.read().unwrap_or_else(|e| e.into_inner()).mode
    }

    /// Stratum reads the chain's head events directly. Only build an extra
    /// pending header for RPC listeners. finish_pending sends the event once.
    pub fn notify_new_head(&self) {
        if self.pending_header_tx.receiver_count() != 0 {
            let _ = self.generate_pending_header(POW_KAWPOW, None, &[], None);
        }
    }

    pub(crate) fn current_head(&self) -> Option<(u64, Hash)> {
        let pinned = self.view.pinned();
        let view = pinned.as_ref().unwrap_or(&self.view);
        let height = view.head();
        Some((height, view.canonical_hash(height).ok()??))
    }

    pub(crate) fn template_superseded(&self, pow_id: u8, signed: u32) -> bool {
        self.aux_templates
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pow_id)
            .and_then(|t| t.signature_time)
            .is_some_and(|latest| latest > signed)
    }

    pub fn chain(&self) -> &Arc<Chain> {
        &self.chain
    }

    pub fn view(&self) -> &Arc<dyn ChainView> {
        &self.view
    }

    pub fn location(&self) -> [u8; 2] {
        self.chain.location()
    }

    /// Schedule for decoding AuxPoW work objects on this chain: on `local`
    /// devnets AuxPoW is active from genesis (prime 0); on public networks it
    /// uses `PINNED_SCHEDULE` (`kawpow_fork = 3_050_000`).
    pub fn aux_schedule(&self) -> quai_primitives::Schedule {
        if self.chain.spec().environment == "local" {
            quai_primitives::Schedule {
                kawpow_fork: 0,
                ..PINNED_SCHEDULE
            }
        } else {
            PINNED_SCHEDULE
        }
    }

    pub fn is_mining(&self) -> bool {
        self.mining.load(Ordering::Relaxed)
    }

    pub fn start_mining(&self) {
        self.mining.store(true, Ordering::Relaxed);
        self.config
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .enabled = true;
    }

    pub fn stop_mining(&self) {
        self.mining.store(false, Ordering::Relaxed);
        self.config
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .enabled = false;
    }

    pub fn hashrate(&self) -> u64 {
        self.hashrate.load(Ordering::Relaxed)
    }

    pub fn set_hashrate(&self, rate: u64) {
        self.hashrate.store(rate, Ordering::Relaxed);
    }

    pub fn config(&self) -> MinerConfig {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn primary_coinbase(&self) -> Address {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .primary_coinbase
    }

    pub fn set_primary_coinbase(&self, addr: Address) {
        self.config
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .primary_coinbase = addr;
    }

    pub fn set_extra(&self, extra: Vec<u8>) -> Result<(), String> {
        if extra.len() > spec::MAXIMUM_EXTRA_DATA_SIZE {
            return Err(format!(
                "extra exceeds max length ({} > {})",
                extra.len(),
                spec::MAXIMUM_EXTRA_DATA_SIZE
            ));
        }
        self.config.write().unwrap_or_else(|e| e.into_inner()).extra = extra;
        Ok(())
    }

    pub fn set_gas_limit(&self, gas_ceil: u64) {
        self.config
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .gas_ceil = gas_ceil;
    }

    pub fn set_gas_price(&self, price: U256) {
        self.config
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .gas_price = price;
    }

    pub fn set_lockup_byte(&self, lock: u8) -> Result<(), String> {
        if lock as usize >= spec::LOCK_PERIODS.by_lock_byte.len() {
            return Err(format!("lockup byte {lock} out of range"));
        }
        self.config
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .lockup_byte = lock;
        Ok(())
    }

    pub fn set_miner_preference(&self, pref: f64) -> Result<(), String> {
        if !(0.0..=1.0).contains(&pref) || pref.is_nan() {
            return Err("miner preference must be between 0 and 1".into());
        }
        self.config
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .miner_preference = pref;
        Ok(())
    }

    pub fn set_recommit_interval(&self, ms: u64) {
        self.config
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .recommit_ms = ms.max(100);
    }

    pub fn workshare_threshold(&self) -> u16 {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .workshare_threshold
    }

    pub fn workshare_p2p_threshold(&self) -> u16 {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .workshare_p2p_threshold
    }

    pub fn set_workshare_p2p_threshold(&self, threshold: u16) -> Result<(), String> {
        if threshold > 64 {
            return Err("workshare p2p threshold out of range".into());
        }
        self.config
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .workshare_p2p_threshold = threshold;
        Ok(())
    }

    pub fn subscribe_pending_header(&self) -> broadcast::Receiver<Vec<u8>> {
        self.pending_header_tx.subscribe()
    }

    pub fn subscribe_template_updates(&self) -> broadcast::Receiver<u8> {
        self.template_update_tx.subscribe()
    }

    pub fn subscribe_workshares(&self) -> broadcast::Receiver<Arc<WorkObject>> {
        self.workshare_tx.subscribe()
    }

    /// Return the latest AuxTemplate stored for `pow_id`.
    pub fn best_aux_template(&self, pow_id: u8) -> Option<ProtoAuxTemplate> {
        self.aux_templates
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pow_id)
            .cloned()
    }

    /// Store a template without quorum verification (for local devnets/tests).
    pub fn inject_aux_template_unchecked(&self, template: ProtoAuxTemplate) {
        if self.chain.spec().environment == "local" {
            let _ = self.install_template(template);
        }
    }

    // go-quai worker.AddAuxPowTemplate keeps the newest signature per donor.
    // Compare and replace under one lock so concurrent RPC and gossip arrivals
    // cannot roll back the cache or trigger redundant clean jobs.
    fn install_template(&self, template: ProtoAuxTemplate) -> Result<bool, String> {
        let Some(pow_id @ (POW_KAWPOW | POW_SHA_BTC | POW_SHA_BCH | POW_SCRYPT)) =
            template.chain_id.and_then(|id| u8::try_from(id).ok())
        else {
            return Err("unsupported AuxTemplate chain id".into());
        };
        let mut templates = self
            .aux_templates
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if templates
            .get(&pow_id)
            .is_some_and(|old| old.signature_time >= template.signature_time)
        {
            return Ok(false);
        }
        templates.insert(pow_id, template);
        drop(templates);
        let _ = self.template_update_tx.send(pow_id);
        Ok(true)
    }

    fn accept_aux_template(&self, raw: &[u8], now: u64) -> Result<bool, String> {
        let t = aux_codec::canonical_template(raw)
            .map_err(|e| format!("failed to decode AuxTemplate: {e}"))?;
        let sigs = t.sigs.as_deref().unwrap_or_default();
        if sigs.is_empty() || !self.quorum.verify(aux_codec::template_hash(&t), sigs) {
            return Err("invalid signature on AuxTemplate (embedded)".into());
        }
        let signed_at = u64::from(t.signature_time.unwrap_or(0));
        if signed_at.abs_diff(now) > AUX_TEMPLATE_LIVENESS {
            return Err("AuxTemplate timestamp is outside the relay window".into());
        }
        self.install_template(t)
    }

    /// GossipSub already propagates admitted messages. Do not publish them again.
    pub(crate) fn receive_aux_template(&self, raw: &[u8]) -> Result<(), String> {
        self.accept_aux_template(raw, unix_now()).map(|_| ())
    }

    /// Verify and accept a signed `ProtoAuxTemplate` (`quai_submitAuxTemplate`).
    pub fn submit_aux_template(&self, raw: &[u8]) -> Result<(), String> {
        if !self.accept_aux_template(raw, unix_now())? {
            return Ok(());
        }
        if let Some(hook) = self
            .publish_hook
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            if let Ok(topic_gen) = self.chain.topic_genesis() {
                if let Ok(topic) = quai_network::topic(
                    &topic_gen,
                    &self.location(),
                    quai_network::TopicKind::AuxTemplate,
                ) {
                    hook(topic, raw.to_vec());
                }
            }
        }
        Ok(())
    }

    /// Return current subsidy chain heights from the stored AuxTemplates.
    pub fn subsidy_chain_height(&self) -> Result<Value, String> {
        if self.location() != [0, 0] {
            return Err(
                "cannot call GetSubsidyChainHeight in any other chain than cyprus-1".into(),
            );
        }
        let templates = self.aux_templates.read().unwrap_or_else(|e| e.into_inner());
        let mut map = serde_json::Map::new();
        if let Some(t) = templates.get(&POW_KAWPOW) {
            map.insert(
                "ravencoin".into(),
                Value::String(format!("0x{:x}", t.height.unwrap_or(0))),
            );
        }
        if let Some(t) = templates.get(&POW_SHA_BCH) {
            map.insert(
                "bch".into(),
                Value::String(format!("0x{:x}", t.height.unwrap_or(0))),
            );
        }
        if let Some(t) = templates.get(&POW_SCRYPT) {
            map.insert(
                "ltc".into(),
                Value::String(format!("0x{:x}", t.height.unwrap_or(0))),
            );
        }
        if map.is_empty() {
            return Err("no subsidy chain height found".into());
        }
        Ok(Value::Object(map))
    }

    /// Build a pending `WorkObject` extending the current canonical head for
    /// `pow_id` (`GetPendingHeader`).
    pub fn generate_pending_header(
        &self,
        pow_id: u8,
        coinbase_override: Option<Address>,
        extra_data: &[u8],
        lock_override: Option<u8>,
    ) -> Result<WorkObject, String> {
        self.prepare_pending(pow_id, coinbase_override, extra_data, lock_override)
            .map(|(wo, _)| wo)
    }

    // Both the full and light views expose their sync target. Do not issue
    // work already outside the gossip window at the reported head. This is
    // a scheduling decision only, never an input to consensus validation.
    fn check_work_height(&self, next: u64) -> Result<(), String> {
        let syncing = self.view.syncing();
        let Some(highest) = syncing
            .get("highestBlock")
            .and_then(Value::as_str)
            .and_then(|s| u64::from_str_radix(s.strip_prefix("0x")?, 16).ok())
        else {
            return Ok(());
        };
        if highest > next.saturating_add(MAX_WORKSHARE_DISTANCE) {
            return Err(format!(
                "waiting for sync: work at #{next} is too far behind peer head #{highest}"
            ));
        }
        Ok(())
    }

    /// Keep the exact encoded job in both the RPC index and the issuing
    /// Stratum sessions without re-encoding a block for every worker.
    pub(crate) fn prepare_pending(
        &self,
        pow_id: u8,
        coinbase_override: Option<Address>,
        extra_data: &[u8],
        lock_override: Option<u8>,
    ) -> Result<(WorkObject, Arc<[u8]>), String> {
        let view = self.view.pinned().unwrap_or_else(|| self.view.clone());
        let head_num = view.head();
        let next_num = head_num.checked_add(1).ok_or("block number overflow")?;
        self.check_work_height(next_num)?;
        let parent = view
            .block_by_number(head_num)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("head block #{head_num} not found"))?;

        let cfg = self.config();
        let coinbase = match coinbase_override {
            Some(c) if c != [0u8; 20] => {
                if !validation::internal_address(&c, &self.location()) {
                    return Err("out of scope or invalid coinbase address".into());
                }
                c
            }
            _ => {
                if cfg.primary_coinbase != [0u8; 20] {
                    cfg.primary_coinbase
                } else {
                    let mut fallback = [0u8; 20];
                    fallback[0] = self.chain.spec().address_prefix();
                    fallback[19] = 1;
                    fallback
                }
            }
        };
        let lock = lock_override.unwrap_or(cfg.lockup_byte);
        if lock as usize >= spec::LOCK_PERIODS.by_lock_byte.len() {
            return Err(format!("lockup byte {lock} out of range"));
        }

        let pw = parent.header.wire();
        let pb = parent.object.header().wire();
        let now = unix_now().max(pw.time.unwrap_or(0).saturating_add(1));
        // Pin one signed template for the whole build. Quai time is committed
        // by the seal and must already cover the signature before execution.
        let template = self.mining_template(pow_id, now, next_num, &cfg)?;
        let signed = template
            .as_ref()
            .and_then(|t| t.signature_time)
            .unwrap_or(0);
        let now = now.max(u64::from(signed));
        let fallback_prime =
            share_rules::number(pw.prime_terminus_number.as_deref().unwrap_or_default())
                .unwrap_or(0);
        let fallback_diff = share_rules::uint(pw.difficulty.as_deref().unwrap_or_default())
            .unwrap_or_else(|_| U256::from_u128(self.chain.spec().header.minimum_difficulty))
            .max(U256::ONE);

        // Derive consensus-exact difficulty, prime terminus, share targets, and
        // SHA/Scrypt controllers from the validated parent + grandparent window.
        let mut derived_rules = None;
        if let Ok(parent_rec) = quai_consensus::history::Record::decode(&parent.object.encode()) {
            let mut hist = quai_consensus::history::History::default();
            let _ = hist.insert(parent_rec.clone());
            if head_num > 0 {
                if let Ok(Some(gp)) = view.block_by_number(head_num - 1) {
                    if let Ok(gp_rec) = quai_consensus::history::Record::decode(&gp.object.encode())
                    {
                        let _ = hist.insert(gp_rec);
                    }
                }
            }
            let profile = self.chain.zone_profile();
            if let Ok(rules) = validation::derive_next_header_rules(
                &hist,
                &parent_rec,
                &profile,
                parent.order,
                now,
            ) {
                derived_rules = Some(rules);
            }
        }
        let parent_prime = derived_rules
            .as_ref()
            .map_or(fallback_prime, |r| r.prime_terminus_number);
        let next_diff = derived_rules
            .as_ref()
            .map_or(fallback_diff, |r| r.difficulty)
            .max(U256::ONE);

        // A builder relay can issue work only for the verified body matching
        // the local head. Never fall through to an unexecuted block while
        // waiting for the next upstream refresh.
        if cfg.mode == MinerMode::BuilderRelay {
            let tpl = self
                .builder_template
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .filter(|t| t.parent_hash == parent.hash && t.number == next_num)
                .cloned()
                .ok_or("waiting for a verified builder template for the current head")?;
            let mut proto =
                ProtoWorkObject::decode(tpl.raw.as_slice()).map_err(|e| e.to_string())?;
            let header = proto
                .wo_header
                .as_mut()
                .ok_or("builder template has no header")?;
            if let Some(c) = coinbase_override.filter(|c| *c != [0; 20]) {
                header.primary_coinbase = Some(ProtoAddress { value: c.to_vec() });
            }
            header.time = Some(now);
            set_share_root(header, tpl.work_object.transactions())?;
            let key = self.attach_aux_pow(
                header,
                pow_id,
                now,
                next_num,
                template.as_ref(),
                self.aux_schedule(),
            )?;
            return self.finish_pending((head_num, parent.hash), (pow_id, signed), key, proto);
        }

        if self.chain.spec().environment != "local" && derived_rules.is_none() {
            return Err(
                "cannot derive mining targets from the current parent and its history".into(),
            );
        }
        // Re-evaluate the recent branch on every build. A peer workshare
        // can lose its parent or be included before the next job is sent.
        let uncles = self.pending_inclusions(view.as_ref(), &parent, parent_prime);

        // Select pending Quai/Qi transactions from the pool (respecting gas limit)
        let gas_limit = pb
            .gas_limit
            .unwrap_or(self.chain.spec().genesis.gas_limit)
            .min(cfg.gas_ceil.max(spec::MIN_GAS_LIMIT));
        let mut proto_txs = Vec::new();
        let mut tx_models = Vec::new();
        let mut gas_accum = 0u64;
        if cfg.mode != MinerMode::WorksharesOnly {
            if let Some(content) = view.pool_content(None) {
                for (_addr, txs) in content.pending {
                    for ptx in txs {
                        let g = match ptx.tx.kind() {
                            quai_primitives::transaction::Kind::Quai(q) => q.gas,
                            quai_primitives::transaction::Kind::External(e) => e.gas,
                            quai_primitives::transaction::Kind::Qi(_) => 0,
                        };
                        if gas_accum.saturating_add(g) > gas_limit {
                            continue;
                        }
                        gas_accum += g;
                        let raw_tx = ptx.tx.encode();
                        if let Ok(pt) = quai_primitives::schema::block::ProtoTransaction::decode(
                            raw_tx.as_slice(),
                        ) {
                            proto_txs.push(pt);
                            tx_models.push(ptx.tx);
                        }
                    }
                }
            }
        }
        let mut tx_root = work::transactions_root(&tx_models)?;
        let uncle_root = work::uncles_root(&ProtoWorkObjectHeaders {
            wo_headers: uncles.clone(),
        });
        let mut proto_outbound_etxs = Vec::new();

        // Build body Header extending parent (advancing dominant parent links
        // and prime_terminus_hash whenever parent is genesis or a dominant block).
        let mut next_body_header = pb.clone();
        let dom_order = if head_num == 0 {
            0usize
        } else {
            usize::from(parent.order).min(2)
        };
        if next_body_header.parent_hash.len() == 3 {
            for ctx in dom_order..=2 {
                next_body_header.parent_hash[ctx] = ProtoHash {
                    value: parent.hash.to_vec(),
                };
            }
        }
        if next_body_header.number.len() == 3 {
            if head_num == 0 {
                for ctx in 0..=2 {
                    next_body_header.number[ctx] = trim_u64(1);
                }
            } else {
                for ctx in dom_order..=2 {
                    let prev_n = share_rules::number(&next_body_header.number[ctx]).unwrap_or(0);
                    next_body_header.number[ctx] = trim_u64(prev_n.saturating_add(1));
                }
            }
        }
        if dom_order == 0 {
            next_body_header.prime_terminus_hash = Some(ProtoHash {
                value: parent.hash.to_vec(),
            });
        }
        next_body_header.gas_limit = Some(gas_limit);
        next_body_header.gas_used = Some(0);
        next_body_header.tx_hash = Some(ProtoHash {
            value: tx_root.to_vec(),
        });
        next_body_header.uncle_hash = Some(ProtoHash {
            value: uncle_root.to_vec(),
        });
        next_body_header.outbound_etx_hash = Some(ProtoHash {
            value: crate::rpc_view::EMPTY_ROOT.to_vec(),
        });
        let base_fee = view.calc_base_fee(&parent).unwrap_or([0u8; 32]);
        let bf_trimmed = &base_fee[base_fee.iter().position(|b| *b != 0).unwrap_or(32)..];
        next_body_header.base_fee = Some(bf_trimmed.to_vec());
        next_body_header.extra = Some(if extra_data.is_empty() {
            cfg.extra.clone()
        } else {
            extra_data[..extra_data.len().min(spec::MAXIMUM_EXTRA_DATA_SIZE)].to_vec()
        });
        if let Ok(total_entropy) = view.total_entropy(&parent) {
            if next_body_header.parent_entropy.len() == 3 {
                let trimmed =
                    &total_entropy[total_entropy.iter().position(|b| *b != 0).unwrap_or(32)..];
                next_body_header.parent_entropy[2] = trimmed.to_vec();
            }
        }

        // Compute consensus-exact SHA/Scrypt share triples & targets.
        let (sha_triple, scrypt_triple, sha_share_target, scrypt_share_target, kawpow_diff) =
            match &derived_rules {
                Some(r) if parent_prime >= FORKS.kawpow => (
                    r.sha_triple.clone(),
                    r.scrypt_triple.clone(),
                    trim_be(r.sha_share_target),
                    trim_be(r.scrypt_share_target),
                    trim_be(r.kawpow_difficulty),
                ),
                _ => {
                    let st = Triple::from_header(&parent.header, true).unwrap_or_default();
                    let sct = Triple::from_header(&parent.header, false).unwrap_or_default();
                    let sha_st = pw
                        .sha_share_target
                        .clone()
                        .unwrap_or_else(|| trim_u64(3 * (1u64 << 32)));
                    let scrypt_st = pw
                        .scrypt_share_target
                        .clone()
                        .unwrap_or_else(|| trim_u64(3 * (1u64 << 32)));
                    let kd = pw
                        .kawpow_difficulty
                        .clone()
                        .unwrap_or_else(|| trim_be(next_diff));
                    (st, sct, sha_st, scrypt_st, kd)
                }
            };
        let sha_diff = if sha_triple.difficulty == U256::ZERO {
            U256::from_u64(7_000_000_000_000_000)
        } else {
            sha_triple.difficulty
        };
        let scrypt_diff = if scrypt_triple.difficulty == U256::ZERO {
            U256::from_u64(700_000_000_000)
        } else {
            scrypt_triple.difficulty
        };

        // Work-object header `data` must satisfy `validation::data_policy`:
        // byte 0 is the lockup byte (0..=3), optionally followed by lockup
        // contract / beneficiary addresses.
        let wo_data = if !extra_data.is_empty()
            && usize::from(extra_data[0]) < spec::LOCK_PERIODS.by_lock_byte.len()
        {
            extra_data[..extra_data.len().min(spec::MAXIMUM_EXTRA_DATA_SIZE)].to_vec()
        } else {
            vec![lock]
        };

        let initial_body_hash = work::BodyHeader::decode(&next_body_header.encode_to_vec())
            .map(|bh| bh.hash())
            .unwrap_or_else(|_| {
                quai_primitives::transaction::keccak(&next_body_header.encode_to_vec())
            });
        let mut wo_header = ProtoWorkObjectHeader {
            header_hash: Some(ProtoHash {
                value: initial_body_hash.to_vec(),
            }),
            parent_hash: Some(ProtoHash {
                value: parent.hash.to_vec(),
            }),
            number: Some(trim_u64(next_num)),
            difficulty: Some(trim_be(next_diff)),
            prime_terminus_number: Some(trim_u64(parent_prime)),
            tx_hash: Some(ProtoHash {
                value: tx_root.to_vec(),
            }),
            location: Some(ProtoLocation {
                value: self.location().to_vec(),
            }),
            mix_hash: Some(ProtoHash {
                value: vec![0u8; 32],
            }),
            time: Some(now),
            nonce: Some(0),
            lock: Some(u32::from(lock)),
            primary_coinbase: Some(ProtoAddress {
                value: coinbase.to_vec(),
            }),
            data: wo_data,
            aux_pow: None,
            sha_diff_and_count: Some(ProtoPowShareDiffAndCount {
                difficulty: Some(trim_be(sha_diff)),
                count: Some(trim_be(sha_triple.count)),
                uncled: Some(trim_be(sha_triple.uncled)),
            }),
            scrypt_diff_and_count: Some(ProtoPowShareDiffAndCount {
                difficulty: Some(trim_be(scrypt_diff)),
                count: Some(trim_be(scrypt_triple.count)),
                uncled: Some(trim_be(scrypt_triple.uncled)),
            }),
            sha_share_target: Some(sha_share_target),
            scrypt_share_target: Some(scrypt_share_target),
            kawpow_difficulty: Some(kawpow_diff),
        };

        if tx_models.len() > MAX_TX_IN_WORKSHARE {
            set_share_root(&mut wo_header, &tx_models)?;
        }

        // Full stateful execution: when a `StateBlockBuilder` is wired (stateful
        // `quai-node run --mine`), execute incoming ETXs, matured lockup unlocks,
        // and txpool transactions to stamp 100% consensus-exact state roots.
        if cfg.mode == MinerMode::Full {
            let builder = self
                .state_builder
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(build_fn) = builder {
                let draft_wo = ProtoWorkObject {
                    wo_header: Some(wo_header.clone()),
                    wo_body: Some(ProtoWorkObjectBody {
                        header: Some(next_body_header.clone()),
                        transactions: Some(ProtoTransactions {
                            transactions: vec![],
                        }),
                        uncles: Some(ProtoWorkObjectHeaders {
                            wo_headers: uncles.clone(),
                        }),
                        outbound_etxs: Some(ProtoTransactions {
                            transactions: vec![],
                        }),
                        manifest: None,
                        interlink_hashes: None,
                    }),
                    tx: None,
                };
                let draft_rec = quai_consensus::history::Record::decode(&draft_wo.encode_to_vec())
                    .map_err(|e| format!("decode draft block record: {e}"))?;
                let built = build_fn(&draft_rec, &tx_models)?;
                {
                    {
                        next_body_header.gas_used = Some(built.gas_used);
                        next_body_header.state_used = Some(built.state_used);
                        next_body_header.evm_root = Some(ProtoHash {
                            value: built.evm_root.to_vec(),
                        });
                        next_body_header.etx_set_root = Some(ProtoHash {
                            value: built.etx_root.to_vec(),
                        });
                        next_body_header.utxo_root = Some(ProtoHash {
                            value: built.utxo_root.to_vec(),
                        });
                        next_body_header.quai_state_size = Some(trim_u64(built.account_count));
                        next_body_header.receipt_hash = Some(ProtoHash {
                            value: built.receipt_root.to_vec(),
                        });
                        next_body_header.outbound_etx_hash = Some(ProtoHash {
                            value: built.outbound_root.to_vec(),
                        });
                        next_body_header.avg_tx_fees = Some(trim_be(built.avg_tx_fees));
                        next_body_header.total_fees = Some(trim_be(built.total_fees));
                        tx_root = built.tx_root;
                        next_body_header.tx_hash = Some(ProtoHash {
                            value: tx_root.to_vec(),
                        });
                        if built.transactions.len() > MAX_TX_IN_WORKSHARE {
                            set_share_root(&mut wo_header, &built.transactions)?;
                        } else {
                            wo_header.tx_hash = next_body_header.tx_hash.clone();
                        }
                        let final_body_hash =
                            work::BodyHeader::decode(&next_body_header.encode_to_vec())
                                .map_err(|e| format!("encode executed body header: {e}"))?
                                .hash();
                        wo_header.header_hash = Some(ProtoHash {
                            value: final_body_hash.to_vec(),
                        });
                        proto_txs = built
                            .transactions
                            .iter()
                            .filter_map(|t| {
                                quai_primitives::schema::block::ProtoTransaction::decode(
                                    t.encode().as_slice(),
                                )
                                .ok()
                            })
                            .collect();
                        proto_outbound_etxs = built
                            .outbound
                            .iter()
                            .filter_map(|t| {
                                quai_primitives::schema::block::ProtoTransaction::decode(
                                    t.encode().as_slice(),
                                )
                                .ok()
                            })
                            .collect();
                    }
                }
            }
        }

        // Attach AuxPoW when pow_id is KAWPOW, SHA, or Scrypt.
        let schedule = self.aux_schedule();
        let aux_key_opt = self.attach_aux_pow(
            &mut wo_header,
            pow_id,
            now,
            next_num,
            template.as_ref(),
            schedule,
        )?;

        let proto_wo = ProtoWorkObject {
            wo_header: Some(wo_header),
            wo_body: Some(ProtoWorkObjectBody {
                header: Some(next_body_header),
                transactions: Some(ProtoTransactions {
                    transactions: proto_txs,
                }),
                uncles: Some(ProtoWorkObjectHeaders { wo_headers: uncles }),
                outbound_etxs: Some(ProtoTransactions {
                    transactions: proto_outbound_etxs,
                }),
                manifest: None,
                interlink_hashes: None,
            }),
            tx: None,
        };
        self.finish_pending(
            (head_num, parent.hash),
            (pow_id, signed),
            aux_key_opt,
            proto_wo,
        )
    }

    fn mining_template(
        &self,
        pow_id: u8,
        now: u64,
        next_num: u64,
        cfg: &MinerConfig,
    ) -> Result<Option<ProtoAuxTemplate>, String> {
        if pow_id == POW_PROGPOW {
            return Ok(None);
        }
        if !matches!(pow_id, POW_KAWPOW | POW_SHA_BTC | POW_SHA_BCH | POW_SCRYPT) {
            return Err(format!("unsupported powId {pow_id}"));
        }
        if let Some(t) = self.best_aux_template(pow_id) {
            let signed = u64::from(t.signature_time.unwrap_or_default());
            if signed <= now.saturating_add(AUX_TEMPLATE_LIVENESS)
                && now <= signed.saturating_add(AUX_TEMPLATE_STALE)
            {
                return Ok(Some(t));
            }
        }
        if cfg.allow_unsigned_fallback {
            return Ok(Some(default_fallback_template(
                pow_id, now as u32, next_num,
            )));
        }
        Err(format!(
            "waiting for a fresh signed AuxTemplate for powId {pow_id}"
        ))
    }

    fn attach_aux_pow(
        &self,
        wo_header: &mut ProtoWorkObjectHeader,
        pow_id: u8,
        now: u64,
        next_num: u64,
        template: Option<&ProtoAuxTemplate>,
        schedule: quai_primitives::Schedule,
    ) -> Result<Option<Hash>, String> {
        let Some(tpl) = template else {
            return Ok(None);
        };
        wo_header.aux_pow = None;
        let seal_header = Header::decode_auxiliary(&wo_header.encode_to_vec(), schedule)
            .map_err(|e| format!("encode pending header: {e}"))?;
        let quai_seal = seal_header.seal_hash();
        let aux_pow2 = tpl.aux_pow2.clone().unwrap_or_default();
        let commitment = aux_commitment(pow_id, &aux_pow2, quai_seal)?;
        let sig_time = tpl.signature_time.unwrap_or(now as u32);
        let donor_height = tpl.height.unwrap_or(next_num as u32).max(1);
        let coinbase_out = tpl.coinbase_out.as_deref().unwrap_or_default();
        let coinbase_tx =
            build_coinbase_tx(pow_id, donor_height, coinbase_out, commitment, sig_time);
        let merkle_root = coinbase::merkle_root(&coinbase_tx, &tpl.merkle_branch)
            .map_err(|e| format!("aux merkle root: {e}"))?;
        let mut prev_hash = [0u8; 32];
        if let Some(ph) = tpl.prev_hash.as_deref() {
            let n = ph.len().min(32);
            prev_hash[..n].copy_from_slice(&ph[..n]);
        }
        let donor_header = build_donor_header(
            pow_id,
            tpl.version.unwrap_or(0x2000_0000),
            prev_hash,
            merkle_root,
            now.max(u64::from(sig_time)) as u32,
            tpl.bits.unwrap_or(0x1f00_ffff),
            0,
            donor_height,
            [0u8; 32],
        );
        let proto_aux = ProtoAuxPow {
            chain_id: Some(u32::from(pow_id)),
            header: Some(donor_header),
            signature: tpl.sigs.clone(),
            merkle_branch: tpl.merkle_branch.clone(),
            transaction: Some(coinbase_tx),
            signature_time: Some(u64::from(sig_time)),
            auxpow2: if pow_id == POW_SCRYPT {
                Some(aux_pow2)
            } else {
                None
            },
        };
        wo_header.aux_pow = Some(proto_aux);
        Ok(Some(aux_lookup_key(pow_id, commitment, sig_time)))
    }

    fn finish_pending(
        &self,
        head: (u64, Hash),
        donor: (u8, u32),
        aux_key_opt: Option<Hash>,
        proto: ProtoWorkObject,
    ) -> Result<(WorkObject, Arc<[u8]>), String> {
        let encoded = proto.encode_to_vec();
        let schedule = self.aux_schedule();
        let wo = WorkObject::decode_auxiliary(&encoded, schedule)
            .map_err(|e| format!("decode built work object: {e}"))?;
        let seal_hash = wo
            .auxiliary_work_header(schedule)
            .map_err(|e| format!("pending work header: {e}"))?
            .seal_hash();
        self.check_work_height(head.0.saturating_add(1))?;
        if self.current_head() != Some(head) || self.template_superseded(donor.0, donor.1) {
            return Err("mining parent or donor template changed during build".into());
        }
        let encoded: Arc<[u8]> = encoded.into();
        {
            let mut by_seal = self
                .pending_by_seal
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            by_seal.insert(seal_hash, encoded.clone());
        }
        if let Some(aux_key) = aux_key_opt {
            let mut by_aux = self
                .pending_by_aux_key
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            by_aux.insert(aux_key, encoded.clone());
        }
        if self.pending_header_tx.receiver_count() != 0 {
            let _ = self.pending_header_tx.send(encoded.to_vec());
        }
        Ok((wo, encoded))
    }

    /// Answer `quai_getBlockTemplate`.
    pub fn get_block_template(&self, params: &BlockTemplateParams) -> Result<Value, String> {
        let wo = self.generate_pending_header(params.pow_id, params.coinbase, &[], None)?;
        marshal_aux_pow_template(
            &wo,
            params.pow_id,
            &params.extra_nonce1,
            &params.extra_nonce2,
            params.extra_nonce2_len,
            &params.extra_data,
        )
    }

    /// Verify and submit a mined donor block (`quai_submitShaBlock`,
    /// `quai_submitScryptBlock`, `quai_submitKawpowBlock` & Stratum `mining.submit`).
    pub fn submit_block(&self, raw: &[u8], pow_id: u8) -> Result<SubmitOutcome, String> {
        self.submit_block_with_options(raw, pow_id, false)
    }

    /// Verify and submit a mined donor block, optionally broadcasting D/128
    /// sub-shares onto the workshare gossip topic (`--stratum-subshares`) so
    /// solo miners can propagate local mempool transactions.
    pub fn submit_block_with_options(
        &self,
        raw: &[u8],
        pow_id: u8,
        broadcast_subshares: bool,
    ) -> Result<SubmitOutcome, String> {
        let parsed = parse_submitted_donor_block(raw, pow_id)?;
        let aux_key = aux_lookup_key(
            pow_id,
            parsed.coinbase.commitment,
            parsed.coinbase.signature_time,
        );
        let pending = {
            let by_aux = self
                .pending_by_aux_key
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            by_aux.get(&aux_key).cloned()
        }
        .ok_or_else(|| "no matching pending block found for submitted donor block".to_string())?;
        match self.solve_donor(parsed, pow_id, &pending, None, broadcast_subshares)? {
            DonorResult::Qualified(outcome) => Ok(*outcome),
            _ => Err("submitted block does not meet workshare or subshare target".into()),
        }
    }

    /// Bind the proof to the exact job sent to this session, even if a
    /// different miner has since filled the bounded RPC template cache.
    pub(crate) fn submit_stratum(
        &self,
        raw: &[u8],
        pow_id: u8,
        pending: &[u8],
        target: U256,
        broadcast_subshares: bool,
    ) -> Result<DonorResult, String> {
        let parsed = parse_submitted_donor_block(raw, pow_id)?;
        self.solve_donor(parsed, pow_id, pending, Some(target), broadcast_subshares)
    }

    fn solve_donor(
        &self,
        parsed: super::auxpow::ParsedDonorBlock,
        pow_id: u8,
        pending: &[u8],
        pool_target: Option<U256>,
        broadcast_subshares: bool,
    ) -> Result<DonorResult, String> {
        // Reconstruct WorkObject with the solved AuxPoW donor header & coinbase tx.
        let mut proto_wo = ProtoWorkObject::decode(pending)
            .map_err(|e| format!("decode cached work object: {e}"))?;
        let wo_header = proto_wo
            .wo_header
            .as_mut()
            .ok_or_else(|| "cached work object missing header".to_string())?;
        let existing_aux = wo_header
            .aux_pow
            .as_ref()
            .ok_or_else(|| "cached work object missing auxpow".to_string())?;
        if existing_aux.chain_id != Some(u32::from(pow_id)) {
            return Err("pending donor proof type mismatch".into());
        }
        let original = Auxiliary::decode(&existing_aux.encode_to_vec())
            .map_err(|e| format!("pending auxiliary proof: {e}"))?;
        let template = original.template().map_err(|e| e.to_string())?;
        if template.height != Some(parsed.coinbase.height)
            || parsed.height != parsed.coinbase.height
        {
            return Err("donor height differs from pending template".into());
        }
        if parsed.ntime < parsed.coinbase.signature_time {
            return Err("donor time precedes the template signature".into());
        }
        // A miner may roll nTime in the donor header. The original Quai time
        // is part of the seal already committed in the coinbase.
        let solved_aux = ProtoAuxPow {
            chain_id: Some(u32::from(pow_id)),
            header: Some(parsed.header.clone()),
            signature: existing_aux.signature.clone(),
            merkle_branch: existing_aux.merkle_branch.clone(),
            transaction: Some(parsed.coinbase_tx),
            signature_time: existing_aux.signature_time,
            auxpow2: existing_aux.auxpow2.clone(),
        };
        let schedule = self.aux_schedule();
        let aux = Auxiliary::decode(&solved_aux.encode_to_vec()).map_err(|e| e.to_string())?;
        // The canonical template masks the version bits permitted for SHA rolling.
        if aux_codec::template_hash(&template)
            != aux_codec::template_hash(&aux.template().map_err(|e| e.to_string())?)
        {
            return Err("submitted donor differs from pending template".into());
        }
        wo_header.aux_pow = Some(solved_aux);
        let solved_header = Header::decode_auxiliary(&wo_header.encode_to_vec(), schedule)
            .map_err(|e| format!("solved header: {e}"))?;
        if self.chain.spec().environment == "local" && aux.signature().is_empty() {
            aux.verify_binding(solved_header.seal_hash())
                .map_err(|e| e.to_string())?;
        } else {
            aux.admit(
                solved_header.seal_hash(),
                wo_header.time.unwrap_or_default(),
                &self.quorum,
            )
            .map_err(|e| format!("invalid donor commitment: {e}"))?;
        }

        // Hash once, on the blocking worker, for both the pool and Quai targets.
        let pow_hash = self.compute_aux_pow_hash(pow_id, &parsed.header)?;
        if pool_target.is_some_and(|target| U256::from_be_bytes(pow_hash) > target) {
            return Ok(DonorResult::LowDifficulty);
        }
        let classification =
            share_rules::classify(&solved_header, pow_hash, self.workshare_p2p_threshold())
                .map_err(|e| format!("classify workshare: {e}"))?;

        // Only local pre-activation fixtures may use synthetic share targets.
        let classification = if classification == Classification::Invalid
            && self.chain.spec().environment == "local"
            && matches!(pow_id, POW_SHA_BTC | POW_SHA_BCH | POW_SCRYPT)
        {
            let triple =
                Triple::from_header(&solved_header, pow_id != POW_SCRYPT).unwrap_or_default();
            if triple.difficulty > U256::ZERO
                && quai_primitives::meets_blake3_target(&pow_hash, &triple.difficulty.to_be_bytes())
                    .unwrap_or(false)
            {
                Classification::Valid
            } else {
                Classification::Sub
            }
        } else {
            classification
        };

        if classification == Classification::Invalid {
            return Ok(DonorResult::PoolOnly);
        }

        let solved_wo = WorkObject::decode_auxiliary(&proto_wo.encode_to_vec(), schedule)
            .map_err(|e| format!("encode solved work object: {e}"))?;
        let hash = solved_header
            .block_hash()
            .map_err(|e| format!("solved hash: {e}"))?;
        let number =
            share_rules::number(solved_header.wire().number.as_deref().unwrap_or_default())
                .unwrap_or(0);

        self.record_and_broadcast(
            &solved_wo,
            &solved_header,
            classification,
            true,
            broadcast_subshares,
        );

        let status = match classification {
            Classification::Sub => 0,
            Classification::Valid => 1,
            Classification::Block => 2,
            Classification::Invalid => 0,
        };
        Ok(DonorResult::Qualified(Box::new(SubmitOutcome {
            hash,
            number,
            status,
            classification,
            work_object: solved_wo,
        })))
    }

    /// Compute the donor PoW hash directly (SHA-256d, Scrypt, or KAWPOW).
    pub fn compute_aux_pow_hash(&self, pow_id: u8, donor_header: &[u8]) -> Result<Hash, String> {
        match pow_id {
            POW_SHA_BTC | POW_SHA_BCH => donor::sha256d(donor_header).map_err(|e| e.to_string()),
            POW_SCRYPT => donor::scrypt(donor_header).map_err(|e| e.to_string()),
            POW_KAWPOW => {
                if donor_header.len() != 120 {
                    return Err("KAWPOW donor header must be 120 bytes".into());
                }
                let seal = coinbase::double_sha(&donor_header[..80]);
                let height = u32::from_le_bytes([
                    donor_header[76],
                    donor_header[77],
                    donor_header[78],
                    donor_header[79],
                ]) as u64;
                let nonce = u64::from_le_bytes([
                    donor_header[80],
                    donor_header[81],
                    donor_header[82],
                    donor_header[83],
                    donor_header[84],
                    donor_header[85],
                    donor_header[86],
                    donor_header[87],
                ]);
                let mut mix = [0u8; 32];
                mix.copy_from_slice(&donor_header[88..120]);
                let cache = self
                    .caches
                    .get(Algorithm::Kawpow, height)
                    .map_err(|e| e.to_string())?;
                cache
                    .hash_with_mix(seal, nonce, height, mix)
                    .map_err(|e| format!("KAWPOW verify: {e}"))
            }
            _ => Err(format!("unsupported aux powId {pow_id}")),
        }
    }

    /// Pre-build the KawPoW light verification cache for `donor_height`'s epoch
    /// so the first submitted GPU share verifies immediately without stalling.
    pub fn prewarm_kawpow_cache(&self, donor_height: u64) -> Result<(), String> {
        self.caches
            .get(Algorithm::Kawpow, donor_height)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// The full follower already ran verify_workshare including parent rules.
    /// Never echo accepted peer messages onto the network.
    pub(crate) fn remember_checked_workshare(&self, header: &Header) {
        self.workshares
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record(header, false, Classification::Valid);
    }

    fn record_and_broadcast(
        &self,
        wo: &WorkObject,
        header: &Header,
        class: Classification,
        mined: bool,
        broadcast_subshares: bool,
    ) {
        let mode = self.mode();
        if matches!(class, Classification::Valid | Classification::Block) {
            self.workshares
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record(header, mined, class);
            let _ = self.workshare_tx.send(Arc::new(wo.clone()));
        }
        // In stateless WorksharesOnly mode we have no executed state body, so
        // never broadcast an unexecuted full block onto the network.
        if class == Classification::Block && mode == MinerMode::WorksharesOnly {
            return;
        }
        if class == Classification::Block {
            if mode == MinerMode::BuilderRelay {
                if let Some(submit) = self
                    .builder_submit_hook
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                {
                    submit(&wo.encode());
                }
            }
            if let Some(sink) = self
                .block_sink
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
            {
                sink(wo.encode());
            }
        }
        if let Some(hook) = self
            .publish_hook
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            if let Ok(topic_gen) = self.chain.topic_genesis() {
                if class == Classification::Block {
                    if let Ok(proto_wo) = ProtoWorkObject::decode(wo.encode().as_slice()) {
                        let view = ProtoWorkObjectBlockView {
                            work_object: Some(proto_wo),
                        };
                        if let Ok(topic) = quai_network::topic(
                            &topic_gen,
                            &self.location(),
                            quai_network::TopicKind::Blocks,
                        ) {
                            hook(topic, view.encode_to_vec());
                        }
                    }
                } else if class == Classification::Valid
                    || (class == Classification::Sub && broadcast_subshares)
                {
                    if let Ok(proto_wo) = ProtoWorkObject::decode(wo.encode().as_slice()) {
                        let Some(view) = share_view(proto_wo, class) else {
                            return;
                        };
                        if let Ok(topic) = quai_network::topic(
                            &topic_gen,
                            &self.location(),
                            quai_network::TopicKind::Workshares,
                        ) {
                            hook(topic, view.encode_to_vec());
                        }
                    }
                }
            }
        }
    }

    /// Answer `quai_receiveMinedHeader`.
    pub fn receive_mined_header(&self, raw: &[u8]) -> Result<(), String> {
        let schedule = self.aux_schedule();
        let wo = WorkObject::decode_auxiliary(raw, schedule)
            .map_err(|e| format!("decode mined header: {e}"))?;
        let header = wo
            .auxiliary_work_header(schedule)
            .map_err(|e| format!("work header: {e}"))?;
        let pow_hash = self.verify_work_header_pow(&header)?;
        let class = share_rules::classify(&header, pow_hash, self.workshare_p2p_threshold())
            .map_err(|e| format!("classify mined header: {e}"))?;
        if class == Classification::Invalid {
            return Err("mined header failed proof-of-work target".into());
        }
        let full_wo = self.with_pending_body(&header)?.unwrap_or(wo);
        self.record_and_broadcast(&full_wo, &header, class, true, false);
        Ok(())
    }

    fn with_pending_body(&self, header: &Header) -> Result<Option<WorkObject>, String> {
        let cached = self
            .pending_by_seal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&header.seal_hash())
            .cloned();
        let Some(bytes) = cached else { return Ok(None) };
        let mut full = ProtoWorkObject::decode(bytes.as_ref()).map_err(|e| e.to_string())?;
        // Reattach the cached body without replacing the miner's solution.
        full.wo_header = Some(
            ProtoWorkObjectHeader::decode(header.encode().as_slice()).map_err(|e| e.to_string())?,
        );
        WorkObject::decode_auxiliary(&full.encode_to_vec(), self.aux_schedule()).map(Some)
    }

    /// Answer `quai_receiveRawWorkShare`.
    pub fn receive_raw_workshare(&self, raw: &[u8]) -> Result<Classification, String> {
        let header = Header::decode_auxiliary(raw, self.aux_schedule())
            .map_err(|e| format!("decode workshare header: {e}"))?;
        self.receive_workshare_header(header)
    }

    /// Answer `quai_receiveWorkShare`.
    pub fn receive_workshare_header(&self, header: Header) -> Result<Classification, String> {
        let pow_hash = self.verify_work_header_pow(&header)?;
        let class = share_rules::classify(&header, pow_hash, self.workshare_p2p_threshold())
            .map_err(|e| format!("classify workshare: {e}"))?;
        if class == Classification::Invalid {
            return Err("workshare failed proof-of-work verification".into());
        }
        validation::data_policy(&header, u64::MAX, false).map_err(|e| e.to_string())?;
        if class == Classification::Block {
            // A block has a distinct submission path with the full body.
            return Ok(class);
        }
        if let Some(wo) = self.with_pending_body(&header)? {
            self.record_and_broadcast(&wo, &header, class, false, true);
            return Ok(class);
        }
        // A header-only RPC share can be sent without a block body if its
        // transaction commitment is empty (go-quai Slice.ReceiveWorkShare).
        // Never fabricate a body header or a mismatched transaction list.
        if header.wire().tx_hash.as_ref().map(|h| h.value.as_slice())
            != Some(&work::transactions_root(&[])?[..])
        {
            return Err("missing transactions for submitted workshare".into());
        }
        if class == Classification::Valid {
            let hook = self
                .publish_hook
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(hook) = hook {
                let genesis = self.chain.topic_genesis().map_err(|e| format!("{e:?}"))?;
                let topic = quai_network::topic(
                    &genesis,
                    &self.location(),
                    quai_network::TopicKind::Workshares,
                )
                .map_err(|e| format!("{e:?}"))?;
                let view = ProtoWorkObjectShareView {
                    work_object: Some(ProtoWorkObject {
                        wo_header: Some(
                            ProtoWorkObjectHeader::decode(header.encode().as_slice())
                                .map_err(|e| e.to_string())?,
                        ),
                        wo_body: Some(ProtoWorkObjectBody {
                            transactions: Some(Default::default()),
                            ..Default::default()
                        }),
                        tx: None,
                    }),
                };
                hook(topic, view.encode_to_vec());
            }
        }
        Ok(class)
    }

    /// Answer `workshare_receiveSubWorkshare`.
    pub fn receive_sub_workshare(&self, raw: &[u8]) -> Result<Classification, String> {
        let schedule = self.aux_schedule();
        let wo = WorkObject::decode_auxiliary(raw, schedule)
            .map_err(|e| format!("decode sub-workshare: {e}"))?;
        let header = wo
            .auxiliary_work_header(schedule)
            .map_err(|e| format!("sub-workshare header: {e}"))?;
        let pow_hash = self.verify_work_header_pow(&header)?;
        let class = share_rules::classify(&header, pow_hash, self.workshare_p2p_threshold())
            .map_err(|e| format!("classify sub-workshare: {e}"))?;
        match class {
            Classification::Valid | Classification::Block => {
                self.record_and_broadcast(&wo, &header, class, false, false);
                Ok(class)
            }
            Classification::Sub => {
                // Submit embedded tx (if any) to the node's txpool
                for tx in wo.transactions() {
                    let _ = self.view.submit_transaction(&tx.encode());
                }
                Ok(class)
            }
            Classification::Invalid => Err("sub-workshare failed proof-of-work threshold".into()),
        }
    }

    /// Answer `quai_calcOrder`.
    pub fn calc_order(&self, raw: &[u8]) -> Result<u8, String> {
        let wo = WorkObject::decode_auxiliary(raw, PINNED_SCHEDULE)
            .map_err(|e| format!("decode work object: {e}"))?;
        let header = wo
            .auxiliary_work_header(PINNED_SCHEDULE)
            .map_err(|e| format!("work header: {e}"))?;
        let pow_hash = self.verify_work_header_pow(&header)?;
        let diff = share_rules::uint(header.wire().difficulty.as_deref().unwrap_or_default())
            .map_err(|e| e.to_string())?;
        let b = wo.header().wire();
        let arr = |v: &[Vec<u8>]| -> [U256; 3] {
            [
                v.first()
                    .and_then(|x| share_rules::uint(x).ok())
                    .unwrap_or(U256::ZERO),
                v.get(1)
                    .and_then(|x| share_rules::uint(x).ok())
                    .unwrap_or(U256::ZERO),
                v.get(2)
                    .and_then(|x| share_rules::uint(x).ok())
                    .unwrap_or(U256::ZERO),
            ]
        };
        let input = rules::EntropyInput {
            hash: pow_hash,
            difficulty: diff.max(U256::ONE),
            expansion: b.expansion_number.unwrap_or(0) as u8,
            parent_entropy: arr(&b.parent_entropy),
            parent_delta: arr(&b.parent_delta_entropy),
            parent_uncled_delta: arr(&b.parent_uncled_delta_entropy),
            uncled_entropy: share_rules::uint(b.uncled_entropy.as_deref().unwrap_or_default())
                .unwrap_or(U256::ZERO),
            postfork_share_count: Some(
                wo.uncle_headers(PINNED_SCHEDULE)
                    .map(|u| u.len() as u32)
                    .unwrap_or(0),
            ),
            node_context: 2,
        };
        let entropy = rules::entropy(&input).map_err(|e| e.to_string())?;
        Ok(entropy.order)
    }

    fn verify_work_header_pow(&self, header: &Header) -> Result<Hash, String> {
        if self.chain.spec().environment != "local" {
            return quai_consensus::verifier::Verifier::with_shared_caches(self.caches.clone())
                .precompute_inclusion_work(header, &self.location())
                .map_err(|e| format!("work header proof: {e}"));
        }
        let hw = header.wire();
        if let Some(aux_bytes) = hw.aux_pow.as_deref() {
            let aux = Auxiliary::decode(aux_bytes).map_err(|e| e.to_string())?;
            return self.compute_aux_pow_hash(aux.id(), aux.header());
        }
        let prime = share_rules::number(hw.prime_terminus_number.as_deref().unwrap_or_default())
            .unwrap_or(0);
        let mix: Hash = hw
            .mix_hash
            .as_ref()
            .map(|m| m.value.as_slice())
            .unwrap_or_default()
            .try_into()
            .map_err(|_| "invalid ProgPoW mixHash".to_string())?;
        let cache = self
            .caches
            .get(Algorithm::Progpow, prime)
            .map_err(|e| e.to_string())?;
        cache
            .hash_with_mix(header.seal_hash(), hw.nonce.unwrap_or(0), prime, mix)
            .map_err(|e| format!("ProgPoW verify: {e}"))
    }

    /// Answer `quai_getPendingWorkShares`: grouped by algorithm (`kawpow`, `sha`, `scrypt`).
    pub fn pending_workshares_json(&self) -> Value {
        let ws = self.workshares.lock().unwrap_or_else(|e| e.into_inner());
        let fmt = |list: Vec<&Header>| -> Vec<Value> {
            list.into_iter()
                .map(|h| {
                    let hw = h.wire();
                    let num = share_rules::number(hw.number.as_deref().unwrap_or_default())
                        .unwrap_or(0);
                    json!({
                        "hash": h.block_hash().map(|x| encode_hex(&x)).unwrap_or_default(),
                        "parentHash": hw.parent_hash.as_ref().map(|x| encode_hex(&x.value)).unwrap_or_default(),
                        "number": format!("0x{num:x}"),
                        "difficulty": format!("0x{}", hex_plain(hw.difficulty.as_deref().unwrap_or(&[0]))),
                        "primaryCoinbase": hw.primary_coinbase.as_ref().map(|x| encode_hex(&x.value)).unwrap_or_default(),
                        "time": format!("0x{:x}", hw.time.unwrap_or(0)),
                        "lock": format!("0x{:x}", hw.lock.unwrap_or(0)),
                    })
                })
                .collect()
        };
        json!({
            "kawpow": fmt(ws.kawpow.values_recent(32)),
            "sha": fmt(ws.sha.values_recent(32)),
            "scrypt": fmt(ws.scrypt.values_recent(32)),
        })
    }

    /// Answer `debug_getWorkshareLRUDump`.
    pub fn workshare_lru_dump(&self, limit: usize) -> Value {
        let ws = self.workshares.lock().unwrap_or_else(|e| e.into_inner());
        let received: Vec<Value> = ws
            .received
            .values_recent(limit)
            .into_iter()
            .cloned()
            .collect();
        let mined: Vec<Value> = ws.mined.values_recent(limit).into_iter().cloned().collect();
        json!({
            "receivedCount": received.len(),
            "minedCount": mined.len(),
            "received": received,
            "mined": mined,
        })
    }
}
