//! Command line: global options, the `replay`, `rpc` and `run` commands, and
//! the configuration file (`config.rs`), which command line options override.
use crate::config::Config;
use crate::log::{Level, Log};
use crate::replay::{self, End};
use quai_consensus::pow::DagMode;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const USAGE: &str = "\
Usage: quai-node [GLOBAL OPTIONS] <COMMAND> [OPTIONS]

Commands:
  replay    Check go-quai blocks exported in the QEX1 format with the Rust
            consensus code; with --state, also execute them
  rpc       Serve JSON-RPC from the block store and the latest checkpoint of
            the data directory, or from an export (--export): blocks,
            receipts, logs, state, calls
  run       Sync a zone slice from go-quai peers, validate and store every
            block, follow the peers' head, and serve RPC, mining/Stratum and metrics
  state-pin Print the latest execution checkpoint's manifest pin as JSON
            from a stopped independent genesis replay, without networking
  light     Run a zero-state Helios-style light client (header-only P2P sync,
            MPT proof-verified JSON-RPC via --upstream-rpc) and/or a zero-storage
            mining node (--mine-workshares or --builder-rpc with Stratum v1)
  observe   Apply go-quai's head choice to the live gossip of slice [0 0]
            without validating (proof-of-work and entropy only); count reorgs
  help      Print this help

Global options:
  --config <FILE>       Configuration file (TOML; see below). Command line
                        options override it
  --datadir <DIR>       Data directory (default: $HOME/.quai-node)
  --network <NAME>      Chain environment: colosseum (mainnet, default),
                        garden, orchard, lighthouse, or local
  --slice <R-Z>         Zone slice to run (e.g. 0-0, 1-2; default: 0-0)
  --log-level <LEVEL>   error, warn, info or debug (default: info)

Replay options:
  --export <DIR>        Export directory with manifest.json and segments/ (required)
  --to <HEIGHT>         Stop after this zone height
  --jobs <N>            Proof-of-work threads (default: available cores minus one)
  --progress <SECONDS>  Seconds between progress lines (default: 10)
  --state               Also execute zone blocks from genesis and compare the
                        state, ETX, UTXO and receipt roots. The state lives
                        in <datadir>/replay/<chain>/state/
  --resume              Continue from the latest checkpoint, after checking it
  --checkpoint-every <N>  Zone heights between checkpoints (default: 10000)
  --commit-every <N>    Zone heights between state commits (default: 1000)
  --compact-every <N>   Start a background state copy at the first checkpoint
                        after N heights in a file. Requires --state for replay.
  --store               Keep the accepted blocks in the block store
                        (<checkpoint dir>/blocks.redb) for `rpc`
  --no-report           Do not write <datadir>/replay/last.json
  --pow-dag <MODE>      Where the proof-of-work kernel takes dataset items:
                        light (default) computes each from the epoch cache;
                        full builds the epoch's dataset in memory on all
                        cores (4 GiB for ProgPoW epoch 0), reads it once it
                        is complete and drops it when a newer epoch starts;
                        auto is full only when the free memory holds the
                        dataset and 1 GiB more, else light. Every header is
                        checked in full in each mode

RPC options (rpc, and run):
  --export <DIR>        (rpc only) Serve this export (the one the replay checked)
                        instead of the block store
  --listen <ADDR>       (rpc only) Listen address (default: 127.0.0.1:8547)
  --ipc-path <PATH>     Unix domain socket IPC path (mode 0600, all APIs), or off
  --rpc-http-api <CSV>  Allowed HTTP JSON-RPC namespaces (default: quai,eth,net,web3,txpool)
  --rpc-ws-api <CSV>    Allowed WebSocket JSON-RPC namespaces (default: quai,eth,net,web3,txpool,miner)
  --rpc-cors-domain <CSV>  Allowed HTTP CORS origins (e.g. * or http://localhost:3000)
  --rpc-vhosts <CSV>    Allowed HTTP Host headers (e.g. localhost,127.0.0.1 or *)

Transaction pool options (rpc, and run with state):
  --no-txpool           No transaction pool: quai_sendRawTransaction and
                        txpool_* refuse, the pending nonce is the head's
  --txpool-sharing-clients <URLS>
                        Comma-separated http:// or ws:// endpoints that receive
                        each submitted transaction (go-quai's
                        --txpool.sharing-clients; default: none)
  --txpool-sync-tx-with-return <BOOL>
                        With sharing clients: forward to the first one,
                        return its answer and skip the local pool (go-quai's
                        default true); false: add locally, then forward

Run options:
  --stateless           Every check except execution (no state); follows the
                        head while a replay with state is still behind
  --rpc-listen <ADDR>   RPC address, or off (default: 127.0.0.1:8547)
  --metrics-listen <ADDR>  Prometheus metrics address, or off
                        (default: 127.0.0.1:9101)
  --peer <MULTIADDR>    A peer to dial, with /p2p/<id> (repeatable)
  --no-public           Do not use boot peers and the DHT
  --p2p-relay-service   Enable the libp2p circuit relay v2 server
  --p2p-publish         Allow broadcasting locally mined blocks and workshares
  --margin <N>          Stay N zone blocks below the peers' head (default: 64)
  --max-peers <N>       Peers to fetch from (default: 8)
  --no-gossip           At the peers' head, poll by number instead of
                        following the head through gossip
  --no-store            Keep no block store (about 50 KB per zone block);
                        needs --rpc-listen off. For a long shadow run
  --archive             Persist per-height state versions for historical RPC reads
  --compact             Keep live state, lookbacks and 1,000 recent blocks.
                        Commit every 500, checkpoint every 2,000, and start
                        background compaction after 8,000 heights by default.
  --compact-miner       Low-storage full-block mining preset: keeps only the active
                        live state tries (compacted, 1 checkpoint) and recent canonical
                        blocks (default 256), enables stateful mining & P2P publishing
  --keep-checkpoints <N>  Number of latest checkpoints/state files to retain (default: 2;
                        1 for --compact / --compact-miner)
  --index-address-utxos Index workshares, donors, supply analytics and locked Quai
  --prune-blocks <N>    Retain at most N recent canonical blocks in the block store
  --mine                Enable the pending-header and AuxPoW block template miner
  --mine-workshares     Stateless workshare-only mining (zero chain state required;
                        produces consensus-valid workshares without full blocks)
  --builder-rpc <URL>   Remote stateful builder RPC (http://...) for zero-storage
                        full-block + workshare mining with local consensus checks
  --coinbase <ADDR>     20-byte hex miner reward address
  --miner-extra <STR>   Extra data string embedded in mined headers
  --miner-gaslimit <N>  Target gas limit for mined blocks
  --miner-gasprice <N>  Minimum gas price (wei) for mined transactions
  --miner-lockup-byte <0..3>  Coinbase lockup schedule byte (default: 0)
  --miner-preference <F>  Quai/Qi reward preference in [0.0, 1.0] (default: 0.5)
  --stratum             Enable the native Stratum v1 pool server and dashboard
  --stratum-sha-addr <ADDR|off>     SHA-256d Stratum address (default: 0.0.0.0:3333)
  --stratum-scrypt-addr <ADDR|off>  Scrypt Stratum address (default: 0.0.0.0:3334)
  --stratum-kawpow-addr <ADDR|off>  KAWPOW Stratum address (default: 0.0.0.0:3335)
  --stratum-api-addr <ADDR|off>     Pool dashboard HTTP/WS address (default: 0.0.0.0:3336)
  --stratum-name <STR>  Pool display name in the dashboard API
  --stratum-pool-tag <STR>  Coinbase pool tag embedded in donor templates
  --stratum-no-vardiff  Disable automatic Stratum variable difficulty
  --stratum-proxy-protocol  Expect HAProxy PROXY protocol v1/v2 on Stratum ports
  --stratum-api-ws-origins <CSV>  Allowed WebSocket origins for /api/ws
  --stratum-auth-token <TOKEN>    Require constant-time auth token in mining.authorize
  --stratum-subshares             Broadcast D/128 KawPoW sub-shares to propagate local txs
  --dev-fund <address>   Pre-fund a test account on a fresh, standalone local
                         node only (--network local --no-public, no peers).
                         Repeat for additional local addresses.
  --state-bootstrap <list|PIN>
                        List available peer snapshots and exit, or use a
                        separately verified 0x-prefixed manifest hash with
                        a fresh state directory. Repeat the pin on restart.
                        Trusts history through the checkpoint. Every later
                        block is executed. No automatic peer trust.
  --shadow-bootstrap <HASH|auto>
                        TEST TOOL for the shadow run, not for production.
                        With --stateless and an empty data directory, start
                        at a trusted zone block instead of the genesis: that
                        block and its ancestry are NOT validated by this
                        node. The node fetches the ancestry the checks read
                        (header windows, rollups, prime controller inputs)
                        by hash links back from it, writes a checkpoint there
                        and checks every block after it. auto chooses the
                        block --shadow-bootstrap-depth below the best peer
                        head. The flag also lets run continue from the
                        checkpoints of such a run; without it run refuses
                        them and starts only from the genesis or a checkpoint
                        it validated itself
  --shadow-bootstrap-quorum <N>  Peers that must report the trusted block
                        as canonical (default: 3)
  --shadow-bootstrap-depth <N>  Zone blocks the trusted block stays below
                        the best peer head (default: 1000)
  --jobs, --to, --progress, --checkpoint-every, --commit-every, --compact-every as for replay

Observe options:
  --seconds <N>         Stop after N seconds (default: 1800)

Light options:
  --upstream-rpc <URL>  Untrusted upstream JSON-RPC (http://...) queried for
                        quai_getProof / quai_getCode / receipts and cryptographically
                        verified against locally PoW-validated header roots
  --light-max-headers <N>  Maximum canonical headers kept locally (default: 4096)
  --light-checkpoint <N>   Pin height N with QUAI_LIGHT_CHECKPOINT_HASH (32-byte hex)
  Also accepts --rpc-listen, --metrics-listen, --peer, --no-public, --p2p-publish,
  --ipc-path, --rpc-*, --mine, --mine-workshares, --builder-rpc, --coinbase,
  --miner-*, and --stratum* options.

`run` starts from the latest checkpoint of the data directory (or the
genesis), keeps checkpoints and the block store in
<datadir>/replay/<chain>/{state,headers}/, and polls the peers at their head.
It refuses public peers when the default gateway is an iPhone hotspot
(172.20.10.x) unless ALLOW_METERED=1.

The RPC serves zone blocks to the latest state checkpoint in
<datadir>/replay/<chain>/state/ (the block store of `run` or `replay --store`,
or the export), with go-quai v0.57.0's JSON. The tag latest is the checkpoint
block. It keeps only that state, as a pruned go-quai node would. A block
store without state (headers/) is served to its head, without state.
The same address serves JSON-RPC over WebSocket (ws://ADDR/) with
quai_subscribe (newHeads, logs, newPendingTransactions); filters and
subscriptions follow the head of `run`. Browser origins other than
http://localhost and http://<this host> are refused, as in go-quai.

Checkpoints go to <datadir>/replay/<chain>/{state,headers}/ every
--checkpoint-every heights and when the command stops. A replay without
--resume refuses a directory that already holds state checkpoints.

SIGINT or SIGTERM stops `replay` and `run` after the current height with a
checkpoint (a second signal stops at once).

Configuration file keys: datadir, network, slice, log_level,
rpc.listen, rpc.ipc_path, rpc.http_api, rpc.ws_api, rpc.cors_domain, rpc.vhosts,
metrics.listen, sync.stateless, sync.jobs, sync.margin, sync.max_peers,
sync.public, sync.peers, sync.checkpoint_every, sync.commit_every, sync.compact_every,
sync.archive, sync.index_address_utxos, sync.prune_blocks,
p2p.relay_service, p2p.publish,
txpool.enabled, txpool.sharing_clients, txpool.sync_tx_with_return,
miner.enabled, miner.coinbase, miner.extra, miner.gas_limit, miner.gas_price,
miner.lockup_byte, miner.preference,
stratum.enabled, stratum.sha_addr, stratum.scrypt_addr, stratum.kawpow_addr,
stratum.api_addr, stratum.name, stratum.pool_tag, stratum.no_vardiff,
stratum.proxy_protocol, stratum.api_ws_origins.

Exit status: 0 all checks passed, 1 a check failed, 2 usage or setup error,
130 or 143 stopped by SIGINT or SIGTERM.
";

#[derive(Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    Help,
    StatePin([u8; 2]),
    /// `observe` for this many seconds.
    Observe(u64),
    Run(crate::node::Options),
    Light(crate::light::LightOptions),
    Replay(ReplayArgs),
    Rpc(RpcArgs),
}
#[derive(Debug, PartialEq, Eq)]
pub struct RpcArgs {
    pub export: Option<PathBuf>,
    pub listen: String,
    pub slice: [u8; 2],
    pub txpool: TxpoolOptions,
    pub security: RpcSecurityOptions,
}
/// RPC transport security & Unix IPC options (`rpc` and `run`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RpcSecurityOptions {
    pub ipc_path: Option<PathBuf>,
    pub http_apis: Vec<String>,
    pub ws_apis: Vec<String>,
    pub cors_domains: Vec<String>,
    pub vhosts: Vec<String>,
}
/// Local mining worker options (`run`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinerOptions {
    pub enabled: bool,
    pub workshares_only: bool,
    pub coinbase: Option<quai_primitives::transaction::Address>,
    pub extra: String,
    pub gas_limit: u64,
    pub gas_price: u64,
    pub lockup_byte: u8,
    /// Miner preference in basis points (0..=10_000 => 0.0..=1.0).
    pub preference_bps: u16,
}
impl Default for MinerOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            workshares_only: false,
            coinbase: None,
            extra: "quai-rust".into(),
            gas_limit: quai_primitives::spec::STATE_CEIL,
            gas_price: 1_000_000_000,
            lockup_byte: 0,
            preference_bps: 5_000,
        }
    }
}
impl MinerOptions {
    pub fn to_miner_config(&self, pool_tag: Option<&str>) -> crate::miner::MinerConfig {
        crate::miner::MinerConfig {
            enabled: self.enabled || self.workshares_only,
            mode: if self.workshares_only {
                crate::miner::MinerMode::WorksharesOnly
            } else {
                crate::miner::MinerMode::Full
            },
            primary_coinbase: self.coinbase.unwrap_or([0u8; 20]),
            extra: self.extra.as_bytes().to_vec(),
            gas_ceil: self.gas_limit,
            gas_price: crypto_bigint::U256::from_u64(self.gas_price),
            lockup_byte: self.lockup_byte,
            miner_preference: f64::from(self.preference_bps) / 10_000.0,
            pool_tag: pool_tag.unwrap_or("quai-rust").to_string(),
            ..crate::miner::MinerConfig::default()
        }
    }
}
/// The transaction pool's options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxpoolOptions {
    pub enabled: bool,
    pub sharing_clients: Vec<String>,
    pub sync_tx_with_return: bool,
}
impl Default for TxpoolOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            sharing_clients: vec![],
            sync_tx_with_return: true,
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct ReplayArgs {
    pub export: PathBuf,
    pub to: Option<u64>,
    pub jobs: usize,
    pub progress: u64,
    pub report: bool,
    pub state: bool,
    pub resume: bool,
    pub checkpoint_every: u64,
    pub commit_every: u64,
    pub compact_every: Option<u64>,
    pub store: bool,
    pub pow_dag: DagMode,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    pub datadir: PathBuf,
    pub network: String,
    pub level: Level,
    pub command: Command,
}
fn default_jobs() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().saturating_sub(1))
        .unwrap_or(1)
        .max(1)
}
fn number<T: std::str::FromStr>(flag: &str, value: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("{flag}: not a number: {value:?}"))
}
fn off(v: String) -> Option<String> {
    (v != "off" && !v.is_empty()).then_some(v)
}
fn parse_csv(v: &str) -> Vec<String> {
    v.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
fn parse_slice(flag: &str, v: &str) -> Result<[u8; 2], String> {
    let cleaned = v.trim().trim_start_matches('[').trim_end_matches(']');
    let parts: Vec<&str> = cleaned
        .split(|c: char| c == ',' || c == '-' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() != 2 {
        return Err(format!("{flag}: expected R,Z (e.g. 0,0), got {v:?}"));
    }
    let r: u8 = parts[0]
        .parse()
        .map_err(|_| format!("{flag}: invalid region {:?}", parts[0]))?;
    let z: u8 = parts[1]
        .parse()
        .map_err(|_| format!("{flag}: invalid zone {:?}", parts[1]))?;
    Ok([r, z])
}
fn parse_address(flag: &str, v: &str) -> Result<quai_primitives::transaction::Address, String> {
    let raw =
        quai_primitives::decode_hex(v).map_err(|_| format!("{flag}: not a hex address: {v:?}"))?;
    raw.try_into()
        .map_err(|_| format!("{flag}: expected 20-byte address: {v:?}"))
}
fn parse_preference_bps(flag: &str, v: &str) -> Result<u16, String> {
    let p: f64 = v
        .parse()
        .map_err(|_| format!("{flag}: not a number: {v:?}"))?;
    if !p.is_finite() || !(0.0..=1.0).contains(&p) {
        return Err(format!("{flag}: must be between 0.0 and 1.0, got {v:?}"));
    }
    Ok((p * 10_000.0).round() as u16)
}

/// Flags as given, before the configuration file fills the gaps.
#[derive(Default)]
struct Flags {
    config: Option<PathBuf>,
    datadir: Option<PathBuf>,
    network: Option<String>,
    slice: Option<[u8; 2]>,
    level: Option<Level>,
    command: Option<String>,
    export: Option<PathBuf>,
    to: Option<u64>,
    jobs: Option<usize>,
    progress: Option<u64>,
    report: bool,
    state: bool,
    store: bool,
    resume: bool,
    checkpoint_every: Option<u64>,
    commit_every: Option<u64>,
    compact_every: Option<u64>,
    listen: Option<String>,
    stateless: bool,
    rpc_listen: Option<String>,
    metrics_listen: Option<String>,
    peers: Vec<String>,
    no_public: bool,
    no_gossip: bool,
    no_store: bool,
    seconds: Option<u64>,
    margin: Option<u64>,
    max_peers: Option<usize>,
    pow_dag: Option<DagMode>,
    shadow_bootstrap: Option<Option<quai_primitives::Hash>>,
    state_bootstrap: Option<crate::peer_state::Mode>,
    bootstrap_quorum: Option<usize>,
    bootstrap_depth: Option<u64>,
    no_txpool: bool,
    sharing_clients: Option<Vec<String>>,
    sync_tx_with_return: Option<bool>,
    // Storage & P2P extensions
    archive: bool,
    compact: bool,
    compact_miner: bool,
    keep_checkpoints: Option<usize>,
    index_address_utxos: bool,
    prune_blocks: Option<u64>,
    p2p_relay_service: bool,
    p2p_publish: bool,
    // RPC security & IPC
    ipc_path: Option<PathBuf>,
    rpc_http_api: Option<Vec<String>>,
    rpc_ws_api: Option<Vec<String>>,
    rpc_cors_domain: Option<Vec<String>>,
    rpc_vhosts: Option<Vec<String>>,
    // Miner
    mine: bool,
    mine_workshares: bool,
    builder_rpc: Option<String>,
    coinbase: Option<quai_primitives::transaction::Address>,
    miner_extra: Option<String>,
    miner_gaslimit: Option<u64>,
    miner_gasprice: Option<u64>,
    miner_lockup_byte: Option<u8>,
    miner_preference_bps: Option<u16>,
    // Light client
    upstream_rpc: Option<String>,
    light_max_headers: Option<usize>,
    light_checkpoint: Option<u64>,
    // Stratum
    stratum: bool,
    stratum_sha_addr: Option<String>,
    stratum_scrypt_addr: Option<String>,
    stratum_kawpow_addr: Option<String>,
    stratum_api_addr: Option<String>,
    stratum_name: Option<String>,
    stratum_pool_tag: Option<String>,
    stratum_no_vardiff: bool,
    stratum_proxy_protocol: bool,
    stratum_api_ws_origins: Option<Vec<String>>,
    stratum_auth_token: Option<String>,
    stratum_subshares: bool,
    dev_fund: Vec<quai_primitives::transaction::Address>,
}
const REPLAY_ONLY: &[&str] = &["--state", "--store", "--resume", "--no-report", "--pow-dag"];
const RUN_ONLY: &[&str] = &[
    "--dev-fund",
    "--stateless",
    "--no-gossip",
    "--no-store",
    "--margin",
    "--max-peers",
    "--shadow-bootstrap",
    "--state-bootstrap",
    "--shadow-bootstrap-quorum",
    "--shadow-bootstrap-depth",
    "--archive",
    "--compact",
    "--compact-miner",
    "--keep-checkpoints",
    "--index-address-utxos",
    "--prune-blocks",
    "--p2p-relay-service",
];
const RUN_AND_LIGHT: &[&str] = &[
    "--rpc-listen",
    "--metrics-listen",
    "--peer",
    "--no-public",
    "--p2p-publish",
    "--mine",
    "--mine-workshares",
    "--builder-rpc",
    "--coinbase",
    "--miner-extra",
    "--miner-gaslimit",
    "--miner-gasprice",
    "--miner-lockup-byte",
    "--miner-preference",
    "--stratum",
    "--stratum-sha-addr",
    "--stratum-scrypt-addr",
    "--stratum-kawpow-addr",
    "--stratum-api-addr",
    "--stratum-name",
    "--stratum-pool-tag",
    "--stratum-no-vardiff",
    "--stratum-proxy-protocol",
    "--stratum-api-ws-origins",
    "--stratum-auth-token",
    "--stratum-subshares",
];
const LIGHT_ONLY: &[&str] = &[
    "--upstream-rpc",
    "--light-max-headers",
    "--light-checkpoint",
];
const RPC_AND_RUN: &[&str] = &[
    "--ipc-path",
    "--rpc-http-api",
    "--rpc-ws-api",
    "--rpc-cors-domain",
    "--rpc-vhosts",
];
const SYNC: &[&str] = &[
    "--to",
    "--jobs",
    "--progress",
    "--checkpoint-every",
    "--commit-every",
    "--compact-every",
];

pub fn parse(args: &[String]) -> Result<Args, String> {
    let mut f = Flags {
        report: true,
        ..Default::default()
    };
    let mut seen: Vec<String> = vec![];
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let takes_value = matches!(
            flag.as_str(),
            "--config"
                | "--datadir"
                | "--network"
                | "--log-level"
                | "--export"
                | "--to"
                | "--jobs"
                | "--progress"
                | "--checkpoint-every"
                | "--commit-every"
                | "--compact-every"
                | "--listen"
                | "--rpc-listen"
                | "--metrics-listen"
                | "--peer"
                | "--margin"
                | "--max-peers"
                | "--shadow-bootstrap"
                | "--state-bootstrap"
                | "--dev-fund"
                | "--shadow-bootstrap-quorum"
                | "--shadow-bootstrap-depth"
                | "--seconds"
                | "--pow-dag"
                | "--txpool-sharing-clients"
                | "--txpool-sync-tx-with-return"
                | "--slice"
                | "--keep-checkpoints"
                | "--prune-blocks"
                | "--ipc-path"
                | "--rpc-http-api"
                | "--rpc-ws-api"
                | "--rpc-cors-domain"
                | "--rpc-vhosts"
                | "--builder-rpc"
                | "--upstream-rpc"
                | "--light-max-headers"
                | "--light-checkpoint"
                | "--coinbase"
                | "--miner-extra"
                | "--miner-gaslimit"
                | "--miner-gasprice"
                | "--miner-lockup-byte"
                | "--miner-preference"
                | "--stratum-sha-addr"
                | "--stratum-scrypt-addr"
                | "--stratum-kawpow-addr"
                | "--stratum-api-addr"
                | "--stratum-name"
                | "--stratum-pool-tag"
                | "--stratum-api-ws-origins"
                | "--stratum-auth-token"
        );
        let value = if takes_value {
            match inline {
                Some(v) => Some(v),
                None => {
                    i += 1;
                    Some(
                        args.get(i)
                            .cloned()
                            .ok_or_else(|| format!("{flag} needs a value"))?,
                    )
                }
            }
        } else {
            if inline.is_some() {
                return Err(format!("{flag} takes no value"));
            }
            None
        };
        if flag.starts_with("--") {
            seen.push(flag.clone());
        }
        let v = value.unwrap_or_default();
        match flag.as_str() {
            "--config" => f.config = Some(PathBuf::from(v)),
            "--datadir" => f.datadir = Some(PathBuf::from(v)),
            "--network" => f.network = Some(v),
            "--log-level" => {
                f.level = Some(
                    Level::parse(&v).ok_or_else(|| format!("--log-level: unknown level {v:?}"))?,
                )
            }
            "--export" => f.export = Some(PathBuf::from(v)),
            "--listen" => f.listen = Some(v),
            "--rpc-listen" => f.rpc_listen = Some(v),
            "--metrics-listen" => f.metrics_listen = Some(v),
            "--peer" => f.peers.push(v),
            "--to" => f.to = Some(number("--to", &v)?),
            "--margin" => f.margin = Some(number("--margin", &v)?),
            "--state-bootstrap" => {
                use crate::peer_state::Mode;
                if f.state_bootstrap.is_some() {
                    return Err("only one --state-bootstrap may be specified".into());
                }
                f.state_bootstrap = Some(if v == "list" {
                    Mode::List
                } else {
                    let pin: quai_primitives::Hash = quai_primitives::decode_hex(&v)
                        .ok().and_then(|v| v.try_into().ok()).filter(|h| *h != [0;32])
                        .ok_or("--state-bootstrap requires list or an independently verified 32-byte 0x manifest pin")?;
                    Mode::Pin(pin)
                });
            }
            "--shadow-bootstrap" => {
                f.shadow_bootstrap =
                    Some(if v == "auto" {
                        None
                    } else {
                        let raw = quai_primitives::decode_hex(&v)
                            .map_err(|_| format!("--shadow-bootstrap: not a hash: {v:?}"))?;
                        Some(raw.try_into().map_err(|_| {
                            format!("--shadow-bootstrap: not a 32-byte hash: {v:?}")
                        })?)
                    })
            }
            "--shadow-bootstrap-quorum" => {
                let n: usize = number("--shadow-bootstrap-quorum", &v)?;
                if n == 0 || n > 8 {
                    return Err("--shadow-bootstrap-quorum must be between 1 and 8".into());
                }
                f.bootstrap_quorum = Some(n);
            }
            "--shadow-bootstrap-depth" => {
                f.bootstrap_depth = Some(number("--shadow-bootstrap-depth", &v)?)
            }
            "--max-peers" => {
                let n: usize = number("--max-peers", &v)?;
                if n == 0 || n > 8 {
                    return Err("--max-peers must be between 1 and 8".into());
                }
                f.max_peers = Some(n);
            }
            "--jobs" => {
                let n: usize = number("--jobs", &v)?;
                if n == 0 || n > 256 {
                    return Err("--jobs must be between 1 and 256".into());
                }
                f.jobs = Some(n);
            }
            "--progress" => {
                let n: u64 = number("--progress", &v)?;
                if n == 0 {
                    return Err("--progress must be at least 1".into());
                }
                f.progress = Some(n);
            }
            "--no-report" => f.report = false,
            "--state" => f.state = true,
            "--store" => f.store = true,
            "--resume" => f.resume = true,
            "--stateless" => f.stateless = true,
            "--no-public" => f.no_public = true,
            "--no-gossip" => f.no_gossip = true,
            "--no-store" => f.no_store = true,
            "--seconds" => f.seconds = Some(number("--seconds", &v)?),
            "--pow-dag" => f.pow_dag = Some(v.parse().map_err(|e| format!("--pow-dag: {e}"))?),
            "--no-txpool" => f.no_txpool = true,
            "--txpool-sharing-clients" => {
                f.sharing_clients = Some(
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                )
            }
            "--txpool-sync-tx-with-return" => {
                f.sync_tx_with_return = Some(match v.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(format!("{flag}: true or false, not {v:?}")),
                })
            }
            "--slice" => f.slice = Some(parse_slice("--slice", &v)?),
            "--archive" => f.archive = true,
            "--compact" => f.compact = true,
            "--compact-miner" => f.compact_miner = true,
            "--keep-checkpoints" => {
                let n: usize = number("--keep-checkpoints", &v)?;
                if n == 0 {
                    return Err("--keep-checkpoints must be at least 1".into());
                }
                f.keep_checkpoints = Some(n);
            }
            "--index-address-utxos" => f.index_address_utxos = true,
            "--prune-blocks" => f.prune_blocks = Some(number("--prune-blocks", &v)?),
            "--p2p-relay-service" => f.p2p_relay_service = true,
            "--p2p-publish" => f.p2p_publish = true,
            "--ipc-path" => f.ipc_path = Some(PathBuf::from(v)),
            "--rpc-http-api" => f.rpc_http_api = Some(parse_csv(&v)),
            "--rpc-ws-api" => f.rpc_ws_api = Some(parse_csv(&v)),
            "--rpc-cors-domain" => f.rpc_cors_domain = Some(parse_csv(&v)),
            "--rpc-vhosts" => f.rpc_vhosts = Some(parse_csv(&v)),
            "--mine" => f.mine = true,
            "--mine-workshares" => f.mine_workshares = true,
            "--builder-rpc" => f.builder_rpc = Some(v),
            "--upstream-rpc" => f.upstream_rpc = Some(v),
            "--light-max-headers" => f.light_max_headers = Some(number("--light-max-headers", &v)?),
            "--light-checkpoint" => f.light_checkpoint = Some(number("--light-checkpoint", &v)?),
            "--coinbase" => f.coinbase = Some(parse_address("--coinbase", &v)?),
            "--miner-extra" => f.miner_extra = Some(v),
            "--miner-gaslimit" => f.miner_gaslimit = Some(number("--miner-gaslimit", &v)?),
            "--miner-gasprice" => f.miner_gasprice = Some(number("--miner-gasprice", &v)?),
            "--miner-lockup-byte" => {
                let b: u8 = number("--miner-lockup-byte", &v)?;
                if b > 3 {
                    return Err("--miner-lockup-byte must be between 0 and 3".into());
                }
                f.miner_lockup_byte = Some(b);
            }
            "--miner-preference" => {
                f.miner_preference_bps = Some(parse_preference_bps("--miner-preference", &v)?)
            }
            "--stratum" => f.stratum = true,
            "--stratum-sha-addr" => f.stratum_sha_addr = Some(v),
            "--stratum-scrypt-addr" => f.stratum_scrypt_addr = Some(v),
            "--stratum-kawpow-addr" => f.stratum_kawpow_addr = Some(v),
            "--stratum-api-addr" => f.stratum_api_addr = Some(v),
            "--stratum-name" => f.stratum_name = Some(v),
            "--stratum-pool-tag" => f.stratum_pool_tag = Some(v),
            "--stratum-no-vardiff" => f.stratum_no_vardiff = true,
            "--stratum-proxy-protocol" => f.stratum_proxy_protocol = true,
            "--stratum-api-ws-origins" => f.stratum_api_ws_origins = Some(parse_csv(&v)),
            "--stratum-auth-token" => f.stratum_auth_token = Some(v),
            "--stratum-subshares" => f.stratum_subshares = true,
            "--dev-fund" => f.dev_fund.push(parse_address("--dev-fund", &v)?),
            "--checkpoint-every" | "--commit-every" | "--compact-every" => {
                let n: u64 = number(&flag, &v)?;
                if n == 0 {
                    return Err(format!("{flag} must be at least 1"));
                }
                if flag == "--checkpoint-every" {
                    f.checkpoint_every = Some(n);
                } else if flag == "--compact-every" {
                    f.compact_every = Some(n);
                } else {
                    f.commit_every = Some(n);
                }
            }
            "-h" | "--help" => f.command = Some("help".into()),
            other if other.starts_with('-') => return Err(format!("unknown option {other}")),
            c => {
                if f.command.is_some() {
                    return Err(format!("unexpected argument {c:?}"));
                }
                f.command = Some(c.to_string());
            }
        }
        i += 1;
    }
    let config = match &f.config {
        Some(path) => Config::load(path)?,
        None => Config::default(),
    };
    let datadir = match f.datadir.or(config.path("datadir")?) {
        Some(d) => d,
        None => std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".quai-node"))
            .ok_or("--datadir is required when HOME is not set")?,
    };
    let network = f
        .network
        .or(config.text("network")?)
        .unwrap_or_else(|| "colosseum".into());
    let level = match f.level {
        Some(l) => l,
        None => match config.text("log_level")? {
            Some(v) => Level::parse(&v).ok_or_else(|| format!("log_level: unknown level {v:?}"))?,
            None => Level::Info,
        },
    };
    let command_name = f.command.clone().unwrap_or_else(|| "help".into());
    let belongs = |list: &[&str], to: &[&str]| -> Result<(), String> {
        for flag in &seen {
            if list.contains(&flag.as_str()) && !to.contains(&command_name.as_str()) {
                return Err(format!("{flag} belongs to {}", to.join(" and ")));
            }
        }
        Ok(())
    };
    belongs(&["--export"], &["replay", "rpc"])?;
    belongs(REPLAY_ONLY, &["replay"])?;
    belongs(RUN_ONLY, &["run"])?;
    belongs(RUN_AND_LIGHT, &["run", "light"])?;
    belongs(LIGHT_ONLY, &["light"])?;
    belongs(SYNC, &["replay", "run"])?;
    belongs(&["--listen"], &["rpc"])?;
    belongs(&["--seconds"], &["observe"])?;
    belongs(
        &[
            "--no-txpool",
            "--txpool-sharing-clients",
            "--txpool-sync-tx-with-return",
        ],
        &["rpc", "run"],
    )?;
    belongs(RPC_AND_RUN, &["rpc", "run", "light"])?;
    belongs(&["--slice"], &["rpc", "run", "light", "state-pin"])?;
    let slice = match f.slice {
        Some(s) => s,
        None => match config.text("slice")? {
            Some(s) => parse_slice("slice", &s)?,
            None => [0, 0],
        },
    };
    let rpc_security = RpcSecurityOptions {
        ipc_path: match f.ipc_path.or(config.path("rpc.ipc_path")?) {
            Some(p) if !p.as_os_str().is_empty() && p.as_os_str() != "off" => Some(p),
            _ => None,
        },
        http_apis: match f.rpc_http_api {
            Some(v) => v,
            None => config.list("rpc.http_api")?.unwrap_or_default(),
        },
        ws_apis: match f.rpc_ws_api {
            Some(v) => v,
            None => config.list("rpc.ws_api")?.unwrap_or_default(),
        },
        cors_domains: match f.rpc_cors_domain {
            Some(v) => v,
            None => config.list("rpc.cors_domain")?.unwrap_or_default(),
        },
        vhosts: match f.rpc_vhosts {
            Some(v) => v,
            None => config.list("rpc.vhosts")?.unwrap_or_default(),
        },
    };
    let txpool = TxpoolOptions {
        enabled: !f.no_txpool && config.flag("txpool.enabled")?.unwrap_or(true),
        sharing_clients: match f.sharing_clients.take() {
            Some(c) => c,
            None => config.list("txpool.sharing_clients")?.unwrap_or_default(),
        },
        sync_tx_with_return: match f.sync_tx_with_return {
            Some(b) => b,
            None => config.flag("txpool.sync_tx_with_return")?.unwrap_or(true),
        },
    };
    for url in &txpool.sharing_clients {
        crate::txpool::sharing::Client::new(url)?;
    }
    let command = match command_name.as_str() {
        "help" => Command::Help,
        "state-pin" => Command::StatePin(slice),
        "observe" => Command::Observe(f.seconds.unwrap_or(1800)),
        "replay" if f.compact_every.is_some() && !f.state => {
            return Err("--compact-every requires replay --state".into());
        }
        "replay" => Command::Replay(ReplayArgs {
            export: f.export.take().ok_or("replay needs --export <DIR>")?,
            to: f.to,
            jobs: f.jobs.unwrap_or_else(default_jobs),
            progress: f.progress.unwrap_or(10),
            report: f.report,
            state: f.state,
            resume: f.resume,
            checkpoint_every: f.checkpoint_every.unwrap_or(10_000),
            commit_every: f.commit_every.unwrap_or(1_000),
            compact_every: f.compact_every,
            store: f.store,
            pow_dag: f.pow_dag.unwrap_or(DagMode::Light),
        }),
        "rpc" => Command::Rpc(RpcArgs {
            export: f.export.take(),
            listen: f
                .listen
                .or(config.text("rpc.listen")?.and_then(off))
                .unwrap_or_else(|| "127.0.0.1:8547".into()),
            slice,
            txpool: txpool.clone(),
            security: rpc_security.clone(),
        }),
        "run" => {
            let jobs = match f.jobs {
                Some(j) => j,
                None => config
                    .number("sync.jobs")?
                    .map_or_else(default_jobs, |n| n as usize),
            };
            let miner_coinbase = match f.coinbase {
                Some(c) => Some(c),
                None => match config.text("miner.coinbase")? {
                    Some(s) => Some(parse_address("miner.coinbase", &s)?),
                    None => None,
                },
            };
            let miner_pref_bps = match f.miner_preference_bps {
                Some(p) => p,
                None => match config.text("miner.preference")? {
                    Some(s) => parse_preference_bps("miner.preference", &s)?,
                    None => 5_000,
                },
            };
            let compact_miner =
                f.compact_miner || config.flag("sync.compact_miner")?.unwrap_or(false);
            let compact =
                compact_miner || f.compact || config.flag("sync.compact")?.unwrap_or(false);
            let stateless = f.stateless || config.flag("sync.stateless")?.unwrap_or(false);
            let compact_every = match f.compact_every {
                Some(n) => Some(n),
                None => config
                    .number("sync.compact_every")?
                    .or((compact && !stateless).then_some(8_000)),
            };
            let miner = MinerOptions {
                enabled: f.mine || compact_miner || config.flag("miner.enabled")?.unwrap_or(false),
                workshares_only: f.mine_workshares
                    || config.flag("miner.workshares_only")?.unwrap_or(false),
                coinbase: miner_coinbase,
                extra: f
                    .miner_extra
                    .or(config.text("miner.extra")?)
                    .unwrap_or_else(|| "quai-rust".into()),
                gas_limit: match f.miner_gaslimit {
                    Some(g) => g,
                    None => config
                        .number("miner.gas_limit")?
                        .unwrap_or(quai_primitives::spec::STATE_CEIL),
                },
                gas_price: match f.miner_gasprice {
                    Some(g) => g,
                    None => config.number("miner.gas_price")?.unwrap_or(1_000_000_000),
                },
                lockup_byte: match f.miner_lockup_byte {
                    Some(b) => b,
                    None => config.number("miner.lockup_byte")?.unwrap_or(0).min(3) as u8,
                },
                preference_bps: miner_pref_bps,
            };
            let builder_rpc = f.builder_rpc.or(config.text("miner.builder_rpc")?);
            let default_stratum = crate::stratum::StratumConfig::default();
            let stratum = crate::stratum::StratumConfig {
                enabled: f.stratum || config.flag("stratum.enabled")?.unwrap_or(false),
                sha_addr: match f.stratum_sha_addr.or(config.text("stratum.sha_addr")?) {
                    Some(v) => off(v),
                    None => default_stratum.sha_addr,
                },
                scrypt_addr: match f
                    .stratum_scrypt_addr
                    .or(config.text("stratum.scrypt_addr")?)
                {
                    Some(v) => off(v),
                    None => default_stratum.scrypt_addr,
                },
                kawpow_addr: match f
                    .stratum_kawpow_addr
                    .or(config.text("stratum.kawpow_addr")?)
                {
                    Some(v) => off(v),
                    None => default_stratum.kawpow_addr,
                },
                api_addr: match f.stratum_api_addr.or(config.text("stratum.api_addr")?) {
                    Some(v) => off(v),
                    None => default_stratum.api_addr,
                },
                pool_name: f
                    .stratum_name
                    .or(config.text("stratum.name")?)
                    .unwrap_or(default_stratum.pool_name),
                pool_tag: f
                    .stratum_pool_tag
                    .or(config.text("stratum.pool_tag")?)
                    .unwrap_or(default_stratum.pool_tag),
                vardiff_enabled: !f.stratum_no_vardiff
                    && !config.flag("stratum.no_vardiff")?.unwrap_or(false),
                proxy_protocol: f.stratum_proxy_protocol
                    || config.flag("stratum.proxy_protocol")?.unwrap_or(false),
                ws_origins: match f.stratum_api_ws_origins {
                    Some(v) => v,
                    None => config.list("stratum.api_ws_origins")?.unwrap_or_default(),
                },
                auth_token: f
                    .stratum_auth_token
                    .or(config.text("stratum.auth_token")?)
                    .filter(|t| !t.is_empty()),
                subshares: f.stratum_subshares
                    || config.flag("stratum.subshares")?.unwrap_or(false),
                ..default_stratum
            };
            let o = crate::node::Options {
                dev_fund: f.dev_fund,
                datadir: datadir.clone(),
                network: network.clone(),
                slice,
                stateless,
                compact_every,
                jobs,
                progress: Duration::from_secs(f.progress.unwrap_or(10)),
                rpc_listen: match f.rpc_listen.or(config.text("rpc.listen")?) {
                    Some(v) => off(v),
                    None => Some("127.0.0.1:8547".into()),
                },
                metrics_listen: match f.metrics_listen.or(config.text("metrics.listen")?) {
                    Some(v) => off(v),
                    None => Some("127.0.0.1:9101".into()),
                },
                peers: if f.peers.is_empty() {
                    config.list("sync.peers")?.unwrap_or_default()
                } else {
                    f.peers
                },
                public: !f.no_public && config.flag("sync.public")?.unwrap_or(true),
                margin: match f.margin {
                    Some(m) => m,
                    None => config.number("sync.margin")?.unwrap_or(64),
                },
                max_peers: match f.max_peers {
                    Some(m) => m,
                    None => config.number("sync.max_peers")?.unwrap_or(8).clamp(1, 8) as usize,
                },
                to: f.to,
                checkpoint_every: match f.checkpoint_every {
                    Some(n) => n,
                    None => config
                        .number("sync.checkpoint_every")?
                        .unwrap_or(if compact { 2_000 } else { 10_000 }),
                },
                commit_every: match f.commit_every {
                    Some(n) => n,
                    None => config.number("sync.commit_every")?.unwrap_or(if compact {
                        500
                    } else {
                        1_000
                    }),
                },
                gossip: !f.no_gossip,
                shadow_bootstrap: f.shadow_bootstrap,
                state_bootstrap: f.state_bootstrap,
                bootstrap_quorum: f.bootstrap_quorum.unwrap_or(crate::bootstrap::QUORUM),
                bootstrap_depth: f.bootstrap_depth.unwrap_or(crate::bootstrap::DEPTH),
                store: !f.no_store,
                archive: (f.archive || config.flag("sync.archive")?.unwrap_or(false)) && !compact,
                index_address_utxos: f.index_address_utxos
                    || config.flag("sync.index_address_utxos")?.unwrap_or(false),
                prune_blocks: f.prune_blocks.or(config.number("sync.prune_blocks")?).or(
                    if compact_miner {
                        Some(256)
                    } else if compact {
                        Some(1_000)
                    } else {
                        None
                    },
                ),
                keep_checkpoints: match f.keep_checkpoints {
                    Some(n) => n.max(1),
                    None => match config.number("sync.keep_checkpoints")? {
                        Some(n) => (n as usize).max(1),
                        None => {
                            if compact {
                                1
                            } else {
                                2
                            }
                        }
                    },
                },
                p2p_relay_service: f.p2p_relay_service
                    || config.flag("p2p.relay_service")?.unwrap_or(false),
                p2p_publish: f.p2p_publish
                    || compact_miner
                    || config.flag("p2p.publish")?.unwrap_or(false),
                rpc_security,
                miner,
                builder_rpc,
                stratum,
                txpool: txpool.clone(),
            };
            if !o.store && o.rpc_listen.is_some() {
                return Err(
                    "--no-store needs --rpc-listen off: the RPC serves the block store".into(),
                );
            }
            if o.shadow_bootstrap.is_some() && !o.stateless {
                return Err("--shadow-bootstrap needs --stateless. Use --state-bootstrap for a pinned execution checkpoint".into());
            }
            o.check_local_mode()?;
            o.check_state_bootstrap()?;
            o.check_compaction()?;
            Command::Run(o)
        }
        "light" => {
            let miner_coinbase = match f.coinbase {
                Some(c) => Some(c),
                None => match config.text("miner.coinbase")? {
                    Some(s) => Some(parse_address("miner.coinbase", &s)?),
                    None => None,
                },
            };
            let miner_pref_bps = match f.miner_preference_bps {
                Some(p) => p,
                None => match config.text("miner.preference")? {
                    Some(s) => parse_preference_bps("miner.preference", &s)?,
                    None => 5_000,
                },
            };
            let miner = MinerOptions {
                enabled: f.mine || config.flag("miner.enabled")?.unwrap_or(false),
                workshares_only: f.mine_workshares
                    || config.flag("miner.workshares_only")?.unwrap_or(false),
                coinbase: miner_coinbase,
                extra: f
                    .miner_extra
                    .or(config.text("miner.extra")?)
                    .unwrap_or_else(|| "quai-rust".into()),
                gas_limit: match f.miner_gaslimit {
                    Some(g) => g,
                    None => config
                        .number("miner.gas_limit")?
                        .unwrap_or(quai_primitives::spec::STATE_CEIL),
                },
                gas_price: match f.miner_gasprice {
                    Some(g) => g,
                    None => config.number("miner.gas_price")?.unwrap_or(1_000_000_000),
                },
                lockup_byte: match f.miner_lockup_byte {
                    Some(b) => b,
                    None => config.number("miner.lockup_byte")?.unwrap_or(0).min(3) as u8,
                },
                preference_bps: miner_pref_bps,
            };
            let default_stratum = crate::stratum::StratumConfig::default();
            let stratum = crate::stratum::StratumConfig {
                enabled: f.stratum || config.flag("stratum.enabled")?.unwrap_or(false),
                sha_addr: match f.stratum_sha_addr.or(config.text("stratum.sha_addr")?) {
                    Some(v) => off(v),
                    None => default_stratum.sha_addr,
                },
                scrypt_addr: match f
                    .stratum_scrypt_addr
                    .or(config.text("stratum.scrypt_addr")?)
                {
                    Some(v) => off(v),
                    None => default_stratum.scrypt_addr,
                },
                kawpow_addr: match f
                    .stratum_kawpow_addr
                    .or(config.text("stratum.kawpow_addr")?)
                {
                    Some(v) => off(v),
                    None => default_stratum.kawpow_addr,
                },
                api_addr: match f.stratum_api_addr.or(config.text("stratum.api_addr")?) {
                    Some(v) => off(v),
                    None => default_stratum.api_addr,
                },
                pool_name: f
                    .stratum_name
                    .or(config.text("stratum.name")?)
                    .unwrap_or(default_stratum.pool_name),
                pool_tag: f
                    .stratum_pool_tag
                    .or(config.text("stratum.pool_tag")?)
                    .unwrap_or(default_stratum.pool_tag),
                vardiff_enabled: !f.stratum_no_vardiff
                    && !config.flag("stratum.no_vardiff")?.unwrap_or(false),
                proxy_protocol: f.stratum_proxy_protocol
                    || config.flag("stratum.proxy_protocol")?.unwrap_or(false),
                ws_origins: match f.stratum_api_ws_origins {
                    Some(v) => v,
                    None => config.list("stratum.api_ws_origins")?.unwrap_or_default(),
                },
                auth_token: f
                    .stratum_auth_token
                    .or(config.text("stratum.auth_token")?)
                    .filter(|t| !t.is_empty()),
                subshares: f.stratum_subshares
                    || config.flag("stratum.subshares")?.unwrap_or(false),
                ..default_stratum
            };
            Command::Light(crate::light::LightOptions {
                datadir: datadir.clone(),
                network: network.clone(),
                slice,
                rpc_listen: match f.rpc_listen.or(config.text("rpc.listen")?) {
                    Some(v) => off(v),
                    None => Some("127.0.0.1:8547".into()),
                },
                metrics_listen: match f.metrics_listen.or(config.text("metrics.listen")?) {
                    Some(v) => off(v),
                    None => Some("127.0.0.1:9101".into()),
                },
                upstream_rpc: f.upstream_rpc.or(config.text("light.upstream_rpc")?),
                builder_rpc: f.builder_rpc.or(config.text("miner.builder_rpc")?),
                peers: if f.peers.is_empty() {
                    config.list("sync.peers")?.unwrap_or_default()
                } else {
                    f.peers
                },
                public: !f.no_public && config.flag("sync.public")?.unwrap_or(true),
                p2p_publish: f.p2p_publish || config.flag("p2p.publish")?.unwrap_or(false),
                max_headers: match f.light_max_headers {
                    Some(n) => n,
                    None => config
                        .number("light.max_headers")?
                        .map_or(crate::light::DEFAULT_MAX_HEADERS, |n| n as usize),
                },
                checkpoint_height: f
                    .light_checkpoint
                    .or(config.number("light.checkpoint_height")?),
                rpc_security,
                miner,
                stratum,
            })
        }
        c => return Err(format!("unknown command {c:?}")),
    };
    Ok(Args {
        datadir,
        network,
        level,
        command,
    })
}

type Signals = (tokio::runtime::Runtime, Arc<AtomicBool>, Arc<AtomicI32>);
/// SIGINT or SIGTERM set the stop flag of a replay; the runtime that
/// listens must outlive the run.
fn replay_signals(log: Log) -> Option<Signals> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("quai-node-signal")
        .enable_all()
        .build()
        .ok()?;
    let stop = Arc::new(AtomicBool::new(false));
    let code = crate::node::install_signals(&runtime, stop.clone(), log);
    Some((runtime, stop, code))
}

/// The pool's configuration from the options; the journal of local
/// transactions lives in `<datadir>/txpool/`.
pub fn pool_config(o: &TxpoolOptions, datadir: &std::path::Path) -> crate::txpool::Config {
    crate::txpool::Config {
        sharing_clients: o.sharing_clients.clone(),
        sync_tx_with_return: o.sync_tx_with_return,
        journal: Some(datadir.join("txpool").join("transactions.journal")),
        ..crate::txpool::Config::default()
    }
}
/// The native RPC config of `rpc` and `run`: go-quai's 5 MiB request
/// limit (`maxRequestContentLength`), so that every transaction go-quai
/// takes fits, with per-transport namespace allowlists, CORS, and vhosts.
pub fn rpc_config_with(listen: String, sec: &RpcSecurityOptions) -> quai_rpc::Config {
    let http_apis = if sec.http_apis.is_empty() {
        Some(
            quai_rpc::DEFAULT_HTTP_APIS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        )
    } else {
        Some(sec.http_apis.clone())
    };
    let ws_apis = if sec.ws_apis.is_empty() {
        Some(
            quai_rpc::DEFAULT_WS_APIS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        )
    } else {
        Some(sec.ws_apis.clone())
    };
    quai_rpc::Config {
        mode: "native".into(),
        listen,
        timeout_ms: 30_000,
        max_body_bytes: 5 * 1024 * 1024,
        http_apis,
        ws_apis,
        cors_domains: sec.cors_domains.clone(),
        vhosts: sec.vhosts.clone(),
        ..quai_rpc::Config::default()
    }
}
pub fn rpc_config(listen: String) -> quai_rpc::Config {
    rpc_config_with(listen, &RpcSecurityOptions::default())
}
/// Start a transaction pool over `view` (which must keep state) and answer
/// the pool methods from it.
pub fn start_pool(
    view: &mut crate::rpc_view::ExportView,
    o: &TxpoolOptions,
    datadir: &std::path::Path,
    runtime: &tokio::runtime::Handle,
    stop: Arc<AtomicBool>,
    log: Log,
) -> Result<Option<Arc<crate::txpool::service::Service>>, String> {
    use quai_rpc::view::ChainView;
    if !o.enabled {
        log.info("txpool: off");
        return Ok(None);
    }
    if view.head_utxo_set_size().is_none() {
        log.info("txpool: off (the view has no state)");
        return Ok(None);
    }
    let chain = Arc::new(crate::rpc_view::ViewChain::new(view.share())?);
    let config = pool_config(o, datadir);
    let frequency = Duration::from_nanos(config.reorg_frequency);
    let svc = Arc::new(crate::txpool::service::Service::new(
        config,
        chain,
        crate::txpool::service::monotonic(),
        Some(runtime.clone()),
        Some(log),
    )?);
    svc.start(runtime, view.head_events(), stop, frequency);
    view.set_pool(svc.clone());
    log.info(&format!(
        "txpool: on at zone {}, {} sharing clients{}",
        view.head(),
        o.sharing_clients.len(),
        if o.sharing_clients.is_empty() {
            String::new()
        } else {
            format!(", sync with return {}", o.sync_tx_with_return)
        }
    ));
    Ok(Some(svc))
}
/// `quai-node rpc`: serve `view` (and its transaction pool) until SIGINT.
fn serve_rpc(
    mut view: crate::rpc_view::ExportView,
    r: RpcArgs,
    datadir: &std::path::Path,
    log: Log,
) -> Result<(), String> {
    let config = rpc_config_with(r.listen, &r.security);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.workers)
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    start_pool(
        &mut view,
        &r.txpool,
        datadir,
        runtime.handle(),
        stop.clone(),
        log,
    )?;
    let mode = config.mode.clone();
    let listen = config.listen.clone();
    let ipc_path = r.security.ipc_path.clone();
    let app = quai_rpc::App::native(config, Arc::new(view))?;
    let ipc_stop = stop.clone();
    let result = runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(&listen)
            .await
            .map_err(|e| format!("listen {listen}: {e}"))?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        #[cfg(unix)]
        if let Some(ipc) = ipc_path {
            let ipc_app = app.clone();
            let ipc_log = log;
            tokio::spawn(async move {
                let done = async move {
                    while !ipc_stop.load(Ordering::Relaxed) {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                };
                if let Err(e) = quai_rpc::ipc::serve_ipc(ipc_app, ipc, done).await {
                    ipc_log.error(&format!("ipc: {e}"));
                }
            });
        }
        println!(
            "{}",
            serde_json::json!({"ready":true,"address":address.to_string(),"mode":mode,"version":quai_rpc::VERSION})
        );
        quai_rpc::serve_until(app, listener, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
    });
    stop.store(true, Ordering::Relaxed);
    runtime.shutdown_timeout(Duration::from_secs(2));
    result
}

/// Runs the command line and returns the process exit status.
pub fn main_with(args: &[String]) -> i32 {
    let args = match parse(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("quai-node: {e}\n\n{USAGE}");
            return 2;
        }
    };
    let log = Log::new(args.level);
    match args.command {
        Command::Help => {
            print!("{USAGE}");
            0
        }
        Command::StatePin(slice) => {
            let result = crate::spec::Chain::for_environment_and_location(&args.network, slice)
                .map_err(|e| crate::processor::describe(&e))
                .and_then(|chain| {
                    crate::peer_state::local_pin(&chain, &args.datadir)
                        .map(|offer| (chain, offer))
                        .map_err(|e| e.to_string())
                });
            match result {
                Ok((chain, offer)) => {
                    use quai_primitives::encode_hex;
                    println!(
                        "{}",
                        serde_json::json!({
                            "network": args.network, "slice": slice, "genesis": encode_hex(&chain.genesis_hash()),
                            "height": offer.height, "block": encode_hex(&offer.block), "pin": encode_hex(&offer.pin),
                        })
                    );
                    0
                }
                Err(e) => {
                    log.error(&format!("state-pin: {e}"));
                    2
                }
            }
        }
        Command::Observe(seconds) => match crate::tip::observe(seconds, &log) {
            Ok(code) => code,
            Err(e) => {
                log.error(&format!("observe: {e}"));
                2
            }
        },
        Command::Run(o) => match crate::node::run(&o, &log) {
            Ok(code) => code,
            Err(e) => {
                log.error(&format!("run: {e}"));
                println!("run ERROR: {e}");
                2
            }
        },
        Command::Light(l) => match crate::light::run_light(&l, &log) {
            Ok(code) => code,
            Err(e) => {
                log.error(&format!("light: {e}"));
                println!("light ERROR: {e}");
                2
            }
        },
        Command::Rpc(r) => {
            let opened = match &r.export {
                Some(export) => crate::rpc_view::ExportView::open(export, &args.datadir, &log),
                None => crate::rpc_view::ExportView::open_store(&args.datadir, &args.network, &log),
            };
            let view = match opened {
                Ok(v) => v,
                Err(e) => {
                    log.error(&format!("rpc setup: {e}"));
                    return 2;
                }
            };
            match serve_rpc(view, r, &args.datadir, log) {
                Ok(()) => 0,
                Err(e) => {
                    log.error(&format!("rpc: {e}"));
                    1
                }
            }
        }
        Command::Replay(r) => {
            let opts = replay::Options {
                export: r.export,
                to: r.to,
                jobs: r.jobs,
                progress: Duration::from_secs(r.progress),
                state: r.state,
                datadir: Some(args.datadir.clone()),
                resume: r.resume,
                checkpoint_every: r.checkpoint_every,
                commit_every: r.commit_every,
                compact_every: r.compact_every,
                store: r.store,
                pow_dag: r.pow_dag,
            };
            let signals = replay_signals(log);
            let stop = signals.as_ref().map(|s| s.1.clone());
            let summary = match replay::run_until(&opts, &log, None, stop) {
                Ok(s) => s,
                Err(e) => {
                    log.error(&format!("replay setup: {e}"));
                    println!("replay ERROR: {e}");
                    return 2;
                }
            };
            log.info(&format!(
                "time: read+decode {:.1}s, waiting for proof-of-work {:.1}s, ordered checks {:.1}s",
                summary.timing.read_decode.as_secs_f64(),
                summary.timing.wait_pow.as_secs_f64(),
                summary.timing.ordered_checks.as_secs_f64()
            ));
            if r.report {
                let dir = args.datadir.join("replay");
                let path = dir.join("last.json");
                let written = std::fs::create_dir_all(&dir).and_then(|_| {
                    std::fs::write(
                        &path,
                        serde_json::to_vec_pretty(&summary.to_json()).unwrap_or_default(),
                    )
                });
                match written {
                    Ok(()) => log.info(&format!("report written to {}", path.display())),
                    Err(e) => log.warn(&format!("could not write {}: {e}", path.display())),
                }
            }
            println!("{}", summary.line());
            match summary.end {
                End::Failed => 1,
                End::Stopped => signals
                    .map(|s| s.2.load(Ordering::Relaxed))
                    .filter(|c| *c != 0)
                    .unwrap_or(130),
                _ => 0,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    #[test]
    fn test_funds_require_an_isolated_local_quai_account() {
        let a = "0x0011223344556677889900112233445566778899";
        let b = "0x0044223344556677889900112233445566778899";
        let Command::Run(o) = parse(&args(&[
            "run",
            "--network",
            "local",
            "--no-public",
            "--compact",
            "--dev-fund",
            a,
            "--dev-fund",
            b,
        ]))
        .unwrap()
        .command
        else {
            panic!()
        };
        assert!(o.standalone());
        assert_eq!(o.dev_fund.len(), 2);
        for env in ["colosseum", "garden", "orchard", "lighthouse"] {
            assert!(parse(&args(&[
                "run",
                "--network",
                env,
                "--no-public",
                "--dev-fund",
                a
            ]))
            .is_err());
        }
        for extra in [
            vec!["--peer", "/ip4/127.0.0.1/tcp/7333"],
            vec!["--stateless"],
            vec!["--p2p-publish"],
            vec!["--txpool-sharing-clients", "ws://127.0.0.1:8545"],
            vec!["--state-bootstrap", "list"],
            vec!["--dev-fund", "0x0081223344556677889900112233445566778899"],
            vec!["--dev-fund", "0x0122223344556677889900112233445566778899"],
        ] {
            let mut flags = vec!["run", "--network", "local", "--no-public", "--dev-fund", a];
            flags.extend(extra);
            assert!(parse(&args(&flags)).is_err(), "{flags:?}");
        }
        assert!(parse(&args(&["run", "--network", "local", "--dev-fund", a])).is_err());
    }

    #[test]
    fn compaction_is_independent_of_commit_and_recovery_intervals() {
        let intervals = |argv: &[&str]| {
            let Command::Run(o) = parse(&args(argv)).unwrap().command else {
                panic!("expected run")
            };
            (o.commit_every, o.checkpoint_every, o.compact_every)
        };
        assert_eq!(intervals(&["run", "--compact"]), (500, 2_000, Some(8_000)));
        assert_eq!(
            intervals(&["run", "--compact-miner"]),
            (500, 2_000, Some(8_000))
        );
        assert_eq!(intervals(&["run", "--archive"]).2, None);
        assert_eq!(intervals(&["run", "--compact", "--stateless"]).2, None);
        assert_eq!(
            intervals(&[
                "run",
                "--compact",
                "--compact-every",
                "12345",
                "--checkpoint-every",
                "500"
            ]),
            (500, 500, Some(12345))
        );
        let file = std::env::temp_dir().join(format!("quai-compact-{}.toml", std::process::id()));
        std::fs::write(&file, "[sync]\ncompact = true\ncompact_every = 12121\n").unwrap();
        let config = format!("--config={}", file.display());
        assert_eq!(intervals(&[&config, "run"]).2, Some(12121));
        assert_eq!(
            intervals(&[&config, "run", "--compact-every", "23"]).2,
            Some(23)
        );
        std::fs::remove_file(file).unwrap();
        for argv in [
            vec!["run", "--compact-every", "0"],
            vec!["run", "--archive", "--compact-every", "40"],
            vec!["run", "--stateless", "--compact-every", "40"],
            vec!["replay", "--export", "/x", "--compact-every", "40"],
            vec!["rpc", "--compact-every", "40"],
        ] {
            assert!(parse(&args(&argv)).is_err(), "{argv:?}");
        }
    }
    #[test]
    fn peer_state_requires_an_explicit_manifest_pin_or_discovery() {
        use crate::peer_state::Mode;
        let pin = quai_primitives::encode_hex(&[8; 32]);
        for (value, expected) in [("list", Mode::List), (pin.as_str(), Mode::Pin([8; 32]))] {
            let Command::Run(o) = parse(&args(&["run", "--compact", "--state-bootstrap", value]))
                .unwrap()
                .command
            else {
                panic!("expected run")
            };
            assert_eq!(o.state_bootstrap, Some(expected));
        }
        for flags in [
            vec!["run", "--state-bootstrap", "auto"],
            vec!["run", "--state-bootstrap", "0x1234"],
            vec![
                "run",
                "--state-bootstrap",
                &pin,
                "--state-bootstrap",
                "list",
            ],
            vec!["run", "--stateless", "--state-bootstrap", &pin],
            vec!["run", "--archive", "--state-bootstrap", &pin],
            vec![
                "run",
                "--shadow-bootstrap",
                "auto",
                "--state-bootstrap",
                &pin,
            ],
            vec!["replay", "--state-bootstrap", &pin, "--export", "/unused"],
        ] {
            assert!(parse(&args(&flags)).is_err(), "{flags:?}");
        }
    }
    #[test]
    fn parses_global_and_replay_options_in_any_order() {
        let a = parse(&args(&[
            "--log-level=debug",
            "replay",
            "--export",
            "/x",
            "--to=5",
            "--jobs",
            "3",
            "--datadir",
            "/d",
        ]))
        .unwrap();
        assert_eq!(a.level, Level::Debug);
        assert_eq!(a.datadir, PathBuf::from("/d"));
        assert_eq!(a.network, "colosseum");
        assert_eq!(
            a.command,
            Command::Replay(ReplayArgs {
                export: "/x".into(),
                to: Some(5),
                jobs: 3,
                progress: 10,
                report: true,
                state: false,
                resume: false,
                checkpoint_every: 10_000,
                commit_every: 1_000,
                compact_every: None,
                store: false,
                pow_dag: DagMode::Light,
            })
        );
        for (v, mode) in [
            ("light", DagMode::Light),
            ("full", DagMode::Full),
            ("auto", DagMode::Auto),
        ] {
            match parse(&args(&["replay", "--export", "/x", "--pow-dag", v]))
                .unwrap()
                .command
            {
                Command::Replay(r) => assert_eq!(r.pow_dag, mode),
                other => panic!("{other:?}"),
            }
        }
        assert!(parse(&args(&["replay", "--export", "/x", "--pow-dag", "fast"])).is_err());
        assert!(parse(&args(&["run", "--pow-dag", "full"])).is_err());
        assert_eq!(parse(&args(&[])).unwrap().command, Command::Help);
        assert!(parse(&args(&["replay"])).is_err());
        assert!(parse(&args(&["replay", "--export", "/x", "--jobs", "0"])).is_err());
        assert!(parse(&args(&["replay", "--export", "/x", "--bogus"])).is_err());
        assert!(parse(&args(&["run", "--export", "/x"])).is_err());
        assert_eq!(
            parse(&args(&["--datadir", "/d", "rpc", "--export", "/x"]))
                .unwrap()
                .command,
            Command::Rpc(RpcArgs {
                export: Some("/x".into()),
                listen: "127.0.0.1:8547".into(),
                slice: [0, 0],
                txpool: TxpoolOptions::default(),
                security: RpcSecurityOptions::default(),
            })
        );
        assert_eq!(
            parse(&args(&["rpc", "--export=/x", "--listen", "0.0.0.0:1"]))
                .unwrap()
                .command,
            Command::Rpc(RpcArgs {
                export: Some("/x".into()),
                listen: "0.0.0.0:1".into(),
                slice: [0, 0],
                txpool: TxpoolOptions::default(),
                security: RpcSecurityOptions::default(),
            })
        );
        assert_eq!(
            parse(&args(&["rpc"])).unwrap().command,
            Command::Rpc(RpcArgs {
                export: None,
                listen: "127.0.0.1:8547".into(),
                slice: [0, 0],
                txpool: TxpoolOptions::default(),
                security: RpcSecurityOptions::default(),
            })
        );
        // Pool options: flags, then the file; http:// and ws:// sharing clients are allowed.
        let Command::Rpc(r) = parse(&args(&[
            "rpc",
            "--txpool-sharing-clients",
            "http://127.0.0.1:9,ws://10.0.0.1:8",
            "--txpool-sync-tx-with-return=false",
        ]))
        .unwrap()
        .command
        else {
            panic!("not rpc")
        };
        assert_eq!(
            r.txpool,
            TxpoolOptions {
                enabled: true,
                sharing_clients: vec!["http://127.0.0.1:9".into(), "ws://10.0.0.1:8".into()],
                sync_tx_with_return: false,
            }
        );
        assert!(parse(&args(&["rpc", "--txpool-sharing-clients", "ftp://a:1"])).is_err());
        assert!(parse(&args(&["replay", "--export", "/x", "--no-txpool"])).is_err());
        let Command::Rpc(r) = parse(&args(&["rpc", "--no-txpool"])).unwrap().command else {
            panic!("not rpc")
        };
        assert!(!r.txpool.enabled);
        assert!(parse(&args(&["rpc", "--store"])).is_err());
        assert!(parse(&args(&["rpc", "--export", "/x", "--state"])).is_err());
        assert!(parse(&args(&["replay", "--export", "/x", "--listen", "a"])).is_err());
        assert!(parse(&args(&["replay", "--export", "/x", "--stateless"])).is_err());
        assert!(parse(&args(&["--log-level", "loud", "run"])).is_err());
        assert!(parse(&args(&["sync"])).is_err());
    }
    #[test]
    fn run_options_come_from_flags_then_the_config_file() {
        let dir = std::env::temp_dir().join(format!("quai-node-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("node.toml");
        std::fs::write(
            &file,
            "datadir = \"/cfg\"\nlog_level = \"warn\"\n[rpc]\nlisten = \"off\"\n[sync]\nstateless = true\njobs = 2\nmargin = 100\npeers = [\"/ip4/127.0.0.1/tcp/4002\"]\npublic = false\n",
        )
        .unwrap();
        let config = format!("--config={}", file.display());
        let a = parse(&args(&[&config, "run"])).unwrap();
        assert_eq!(a.datadir, PathBuf::from("/cfg"));
        assert_eq!(a.level, Level::Warn);
        let Command::Run(o) = a.command else {
            panic!("not run")
        };
        assert!(o.stateless);
        assert_eq!((o.jobs, o.margin, o.public), (2, 100, false));
        assert_eq!(o.rpc_listen, None);
        assert_eq!(o.metrics_listen.as_deref(), Some("127.0.0.1:9101"));
        assert_eq!(o.peers, vec!["/ip4/127.0.0.1/tcp/4002".to_string()]);
        // Flags win over the file.
        let a = parse(&args(&[
            &config,
            "--datadir",
            "/flag",
            "run",
            "--jobs",
            "4",
            "--rpc-listen",
            "127.0.0.1:1",
            "--peer",
            "/ip4/10.0.0.1/tcp/1",
            "--metrics-listen",
            "off",
            "--to",
            "9",
        ]))
        .unwrap();
        assert_eq!(a.datadir, PathBuf::from("/flag"));
        let Command::Run(o) = a.command else {
            panic!("not run")
        };
        assert_eq!(o.jobs, 4);
        assert_eq!(o.rpc_listen.as_deref(), Some("127.0.0.1:1"));
        assert_eq!(o.metrics_listen, None);
        assert_eq!(o.peers, vec!["/ip4/10.0.0.1/tcp/1".to_string()]);
        assert_eq!(o.to, Some(9));
        // Defaults without a file.
        let Command::Run(o) = parse(&args(&["run"])).unwrap().command else {
            panic!("not run")
        };
        assert!(!o.stateless && o.public);
        assert_eq!((o.margin, o.max_peers), (64, 8));
        assert_eq!(o.rpc_listen.as_deref(), Some("127.0.0.1:8547"));
        // A bad file is an error.
        std::fs::write(&file, "bogus = 1\n").unwrap();
        assert!(parse(&args(&[&config, "run"])).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
