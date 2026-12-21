# quai-rust

A native Rust full-node client for the [Quai Network](https://qu.ai/), written for consensus, networking, JSON-RPC, mining, and Stratum compatibility with `go-quai` **v0.57.0+** (`33db82f2891b267ba898ca38bd2dd8bf75cbb072`, including the `a60f36fb1` Quai-time AuxPoW liveness rules and `state_repair` fork).

The default build and runtime have **zero Go toolchain or Go runtime dependency**, **zero `unsafe` code**, and **zero `.unwrap()` calls in non-test production source**. Go is used only as an optional offline compatibility oracle for differential vector generation and benchmarks.

---

## Highlights

- **Consensus & Execution Parity**: Full PoEM fork choice, ProgPoW / KAWPOW, SHA-256d and Scrypt AuxPoW with MuSig2 2-of-3 quorum verification & signing, EVM execution, Qi UTXO ledger, ETX hierarchy rollups, and prime controllers. Verified on mainnet (`colosseum`) replay through **zone 7,580,880+** with matching state, ETX, UTXO, and receipt roots.
- **Performance**: On Genesis mainnet replay benchmarks with full proof-of-work verification (`scripts/benchmark_replay.py`), `quai-rust` runs **~7.8x lower CPU** (`26.7 s` vs `207 s` per 1,000 blocks), **~3x lower peak RSS** (`131–173 MiB` vs `419 MiB`), and **~3x fewer bytes written** than `go-quai`.
- **Networks & Multi-Slice Support**: Supports `colosseum` (mainnet), `garden`, `orchard`, `lighthouse`, and `local` environments, with `--slice <R-Z>` multi-slice selection and `ExpandedNodeSet` hierarchy tracking.
- **Public libp2p Networking**: Kademlia DHT (`/quai/kad/1.0.0`), GossipSub with conservative peer/topic scoring and protocol validators, AutoNAT, DCUtR hole punching, relay client + optional circuit relay server (`--p2p-relay-service`), full `handleRequest` peer serving across prime/region/zone views, and optional block/workshare publishing (`--p2p-publish`).
- **Storage & Light Client Modes**:
  - Default pruned state with crash-safe atomic checkpoints, scheduled compact lookback storage (`past.redb` v2, automatically migrating legacy v1 stores and pruning each coinbase lock tier and UTXO trim denomination immediately upon maturity), and batched `redb` compaction.
  - `--compact` keeps the active EVM/UTXO/ETX state, a compacted checkpoint, scheduled lookbacks and the most recent 1,000 canonical blocks for local wallet and dApp RPC. Storage varies with state and block sizes.
  - `--compact-miner`: low-storage standalone full-block mining preset keeping only the active live EVM/UTXO/ETX state tries (aggressively compacted, single checkpoint) and recent canonical blocks (default 256), with lock-free `past.redb` lockup/trim reads.
  - `quai-node light`: Helios-style trustless light client — header-only P2P sync (`WorkObjectHeaderView` + PoW/PoEM verification, bounded recent header window) with cryptographic MPT proof verification (`quai_getProof`, `eth_getProof`, `keccak(code)`, verified `quai_call`, and verified receipts/txs) over an untrusted `--upstream-rpc`.
  - `--archive`: per-height state version persistence for historical RPC queries.
  - `--index-address-utxos`: workshare, donor, supply analytics, and locked-Quai indexes.
  - `--prune-blocks <N>`: bounded block history retention.
- **100% `go-quai` JSON-RPC Parity**: Serves all **175 / 175** `go-quai` zone RPC methods and WebSocket subscriptions (plus 21 standard wallet/admin/utility methods) across HTTP, WebSocket, and Unix Domain Socket IPC (`--ipc-path`, mode `0600`), with per-transport namespace allowlists, CORS, and `Host` vhost enforcement. See [docs/rpc-parity.md](docs/rpc-parity.md).
- **Transaction Pool**: Full Quai + Qi transaction pool matching `go-quai` (363/363 differential oracle steps), local transaction journaling, and `http://` + `ws://` txpool sharing clients.
- **Built-In Mining & Stratum v1 Pool Server**:
  - Three mining modes: stateful full-block execution (`--mine` / `--compact-miner`, executing incoming ETXs, lockups, and txpool txs via `zone_execution::build_block`), stateless workshare-only mining (`--mine-workshares`, zero chain state), and zero-storage full-block template relay (`--builder-rpc <URL>`, independently verifying remote templates against locally validated headers).
  - AuxPoW template & coinbase assembly, `getBlockTemplate` / `submitBlock` (SHA-256d, Scrypt, KAWPOW), workshare pool, and live `pendingHeader` / `blockTemplateUpdates` / `newWorkshares` WebSocket streams.
  - Native async Stratum v1 server (`--stratum`) supporting SHA-256d (with BIP 310 ASICBoost version rolling), Scrypt, and KAWPOW, VarDiff, worker password directives (`d=`, `frequency=`, `skip=`, `lock=`, `parentupdate=`), PROXY protocol v1/v2, duplicate share detection, and an HTTP + WebSocket pool dashboard API.

---

## Crate Architecture

| Crate | Responsibility |
|---|---|
| `quai-primitives` | Chain specs (`colosseum`, `garden`, `orchard`, `lighthouse`, `local`), fork schedule, work headers, transactions, Protobuf/RLP codecs, MPT commitments, secp256k1/Schnorr/MuSig2 cryptography |
| `quai-execution` | Intrinsic gas, EVM interpreter & precompiles, Qi UTXO validation & settlement, ETX queue roots, lockup precompile |
| `quai-consensus` | ProgPoW & KAWPOW verification (light batched & optional full DAG), SHA-256d/Scrypt AuxPoW, difficulty/share controllers, PoEM ordering, prime controllers |
| `quai-network` | Wire framing, GossipSub topics & peer/topic scoring, Kademlia DHT, AutoNAT/DCUtR/relay libp2p host, peer request serving |
| `quai-store` | Versioned `redb` state store, batched compaction, journal, log index |
| `quai-rpc` | Native JSON-RPC server over HTTP, WebSocket, and Unix IPC (`quai_*`, `eth_*`, `txpool_*`, `net_*`, `web3_*`, `miner_*`, `admin_*`, `debug_*`), filters, subscriptions, CORS/vhost/namespace controls |
| `quai-node` | Full node binary (`run`, `replay`, `rpc`, `observe`), block store, fork choice, txpool, mining worker, Stratum v1 server & dashboard, Prometheus metrics |

---

## Quick Start

### Build

Requires Rust (stable toolchain; edition 2021).

```sh
cargo build --release --locked --workspace
```

The main node binary is `target/release/quai-node`.

### Run a Syncing Node (Mainnet / Testnet)

```sh
# Sync Colosseum mainnet slice 0-0 with RPC (127.0.0.1:8547) and metrics (127.0.0.1:9101)
./target/release/quai-node run --datadir ~/.quai-node --network colosseum --slice 0-0

# Sync Orchard testnet with archive state and address/supply indexes
./target/release/quai-node run \
  --datadir ~/.quai-orchard \
  --network orchard \
  --archive \
  --index-address-utxos \
  --ipc-path ~/.quai-orchard/quai.ipc
```

Supported `--network` values: `colosseum` (default), `garden`, `orchard`, `lighthouse`, `local`.

### Compact Full sync

`run --compact` keeps current execution state and a recent block window.
It executes from genesis by default. Use a dedicated data directory for
each network and slice.

```sh
./target/release/quai-node run --network colosseum --slice 0-0 \
  --datadir "$HOME/.quai-compact" --compact
```

The compact profiles schedule three things independently during forward sync.

| Option | Default in zone blocks | Work |
| --- | ---: | --- |
| `--commit-every` | 500 | Write execution changes and lookback history. |
| `--checkpoint-every` | 2,000 | Publish a restart point after flushing the stores. |
| `--compact-every` | 8,000 | At an eligible checkpoint, begin copying live state if the active file is at least this old. |

The corresponding TOML keys are `sync.commit_every`, `sync.checkpoint_every`
and `sync.compact_every`. A stateful replay or ordinary full node can opt
in with `--compact-every N`. Archives retain historical versions.

One background worker copies a fixed version, follows subsequent commits
and verifies the resulting roots before switching files. Execution can
continue on the original store if the copy fails or falls behind. Leave
room for both files, recent history and state growth. On Unix the worker
checks for a 10 GiB reserve beyond the source file size before copying.
Other writes can still consume space. The recent block window can grow
between checkpoints to preserve recovery. A checkpoint can refer to an
older state filename. Stop the node and back up the entire data directory
together.

During the transition to live blocks the node fills missing ancestry and
probes connected peers even when announcements go quiet. The live
checkpoint tracks the base of the reorganization window. A restart
rechecks the recent suffix. Use the RPC block height and timestamp to
judge progress.

### Start from a peer checkpoint

Stateful nodes can serve committed state over their existing peer
connections, including while syncing. Public discovery advertises
provider identities and network addresses. Light and stateless nodes
cannot supply execution state.

**A peer start trusts the history through one exact checkpoint.** A list
of peers agreeing on a block cannot authenticate all Qi outputs and pending
schedules. Verify the manifest pin independently or continue from genesis.

1. On an independently replayed, stopped node, compute the pin for the
   latest checkpoint. The command refuses shadow and peer-started histories.

   ```sh
   ./target/release/quai-node state-pin --network colosseum --slice 0-0 \
     --datadir /path/to/independent-node
   ```

2. Resume the provider. On the receiver, list available offers. Compare
   network, slice, genesis, height, block and pin with the independent record.

   ```sh
   ./target/release/quai-node run --network colosseum --slice 0-0 --compact \
     --state-bootstrap list
   ```

3. Set `PIN` to the independently verified 32-byte manifest hash with its
   `0x` prefix. Start in a fresh directory and supply the same pin on
   every restart. Never pipe a discovery reply directly into this command.

   ```sh
   ./target/release/quai-node run --network colosseum --slice 0-0 --compact \
     --datadir "$HOME/.quai-peer" --state-bootstrap "${PIN:?Set a verified pin}"
   ```

The receiver checks the chain at the pivot before transfer and installation.
It fetches trie nodes, code and history by hash, checks retained proofs,
execution roots, Qi membership and pending schedules, then reopens the
staged database before an atomic install. The receiver rebuilds its own
Qi address index. History before the checkpoint remains unavailable.
Archives require a full history and refuse this mode.

Keep enough free space for staging, local databases and a 10 GiB reserve.
Retry an interrupted download with the same command. The receiver rechecks
cached data and can switch providers. Peers still need to retain all later
blocks. Use an authorized local `admin_nodeInfo.stateBootstrap` query to
inspect progress and the original trust decision. See the
[checkpoint protocol](crates/quai-node/src/peer_state/mod.rs) and
[import checks](crates/quai-node/src/processor/peer.rs).

### Run a compact mining node

`--compact-miner` enables stateful mining and keeps 256 recent canonical blocks by default. `--compact` keeps 1,000 and requires a separate mining option such as `--stratum`. Both use the same execution and share validation rules. Replace the example coinbase with your own address. This example listens on loopback.

```sh
./target/release/quai-node run \
  --datadir ~/.quai-node \
  --network colosseum \
  --compact-miner \
  --coinbase 0x0000000000000000000000000000000000000001 \
  --miner-extra "quai-rust" \
  --stratum \
  --stratum-sha-addr 127.0.0.1:3333 \
  --stratum-scrypt-addr 127.0.0.1:3334 \
  --stratum-kawpow-addr 127.0.0.1:3335 \
  --stratum-api-addr 127.0.0.1:3336
```

Public AuxPoW jobs require a signed template for the requested algorithm. Keep gossip enabled or supply templates via `quai_submitAuxTemplate`. The node waits when the proposed job is more than five heights behind the reported peer head. An authenticated rig can stay connected while it waits. Unsigned test templates are confined to `local`.

### Run a Trustless Light Client & Zero-Storage Mining Node

```sh
# Helios-style trustless light client (header-only P2P sync + MPT proof-verified RPC)
./target/release/quai-node light \
  --datadir ~/.quai-light \
  --network colosseum \
  --upstream-rpc http://127.0.0.1:8547 \
  --rpc-listen 127.0.0.1:8548

# Zero-state workshare-only Stratum mining node (~5 MB disk, no state trie required)
./target/release/quai-node light \
  --datadir ~/.quai-light \
  --network colosseum \
  --mine-workshares \
  --coinbase 0x0000000000000000000000000000000000000001 \
  --stratum

# Zero-storage full-block + workshare Stratum node via verified remote builder relay
./target/release/quai-node light \
  --datadir ~/.quai-light \
  --network colosseum \
  --builder-rpc http://127.0.0.1:8547 \
  --coinbase 0x0000000000000000000000000000000000000001 \
  --stratum
```

Default Stratum ports when `--stratum` is enabled:
- **SHA-256d (BIP 310 ASICBoost)**: `0.0.0.0:3333`
- **Scrypt**: `0.0.0.0:3334`
- **KAWPOW**: `0.0.0.0:3335`
- **Pool Dashboard HTTP / WebSocket API**: `0.0.0.0:3336` (`/health`, `/api/stats`, `/api/miners`, `/api/blocks`, `/api/payments`, `/api/pool/{stats,blocks,shares,workers}`, `/api/miner/{address}/{stats,workers}`, `/api/node/info`, `WS /api/ws`)

Set any `--stratum-*-addr off` to disable an individual listener.

### Diagnose stale or rejected shares

On the machine running the built-in pool, sample the local dashboard during normal mining. Use the same interval and rig settings before and after an upgrade. An external pool can reject submissions before they reach this node.

```sh
python3 scripts/check_stratum_shares.py --seconds 300
```

The command reads aggregate counters on loopback (default port 3336, configurable with `--port`). It starts no miner and prints no addresses, pool names, worker names or credentials. It works with older versions that report only totals. For each algorithm, `stalePct` and `invalidPct` are separate percentages of all submissions in the interval. A null rate means zero submissions. A null breakdown or node status means those details were unavailable. Repeat the sample if the pool restarts.

For a single snapshot on an updated node, use these queries.

```sh
curl -fsS http://127.0.0.1:3336/api/node/info | jq '{blockHeight, peerCount, work}'
curl -fsS http://127.0.0.1:3336/api/pool/stats | jq '{uptime, validShares, staleShares, invalidShares, rejectionReasons, algorithms}'
```

Check `work.withinHeadWindow`, then the algorithm's `templateAvailable` and `signedAt` (Unix seconds). `work.workshareGossip` counts local publish requests queued by libp2p and failures. A pool share may meet only the worker's assigned target. Neither a pool acceptance nor a queued publish guarantees inclusion.

| Stratum code | Counter | What to check |
| --- | --- | --- |
| 21 | `unknownJob` | The ID must belong to this session. The last 16 delivered jobs are retained per worker. |
| 21 | `outsideHeadWindow` | Compare the job's Quai height with the node's current head. Check sync lag and job delivery delay. |
| 22 | `duplicate` | The same reconstructed proof has already been submitted in this session. |
| 23 | `lowDifficulty` | Match the submission to the target issued with that job, including across difficulty changes. |
| 20 | `malformed`, `invalidProof`, `internal` | Check the submitted fields, proof and node log respectively. |

The first two counters contribute to `staleShares`. The others contribute to `invalidShares`. For direct template RPC use `rules: ["sha256d"]`, `rules: ["scrypt"]` or `rules: ["kawpow"]` and the `coinbase` field.

### RPC Transport Security & IPC

By default, HTTP and WebSocket expose only safe public namespaces (`quai`, `eth`, `net`, `web3`, `txpool` on HTTP; plus `miner` read/sub on WS), while Unix IPC (`--ipc-path`) exposes all namespaces (`admin`, `debug`, `miner`, etc.) on a `0600`-permissioned socket.

```sh
./target/release/quai-node rpc \
  --datadir ~/.quai-node \
  --listen 127.0.0.1:8547 \
  --ipc-path ~/.quai-node/quai.ipc \
  --rpc-http-api quai,eth,net,web3,txpool \
  --rpc-cors-domain http://localhost:3000 \
  --rpc-vhosts localhost,127.0.0.1
```

### Replay a QEX1 Export

```sh
./target/release/quai-node replay \
  --datadir ~/.quai-node \
  --export /path/to/qex1-export \
  --state \
  --store \
  --pow-dag light
```

Use `--pow-dag auto` or `--pow-dag full` to build the in-memory PoW dataset when sufficient RAM is available.

### Offline wallet and contract tests

Use chain 1337 in a fresh, disposable directory. The example credits a
test address with 1,000,000 local QUAI in block one. Repeat `--dev-fund`
for more accounts in the same slice. Only a standalone local chain with
public discovery disabled and no peers accepts this flag. Omit it on
restart. Subsequent blocks are driven by pending transactions.

```sh
data=$(mktemp -d)
./target/release/quai-node run --network local --no-public --compact \
  --datadir "$data" --rpc-listen off --metrics-listen off --ipc-path "$data/quai.ipc" \
  --dev-fund 0x0011223344556677889900112233445566778899
```

### Configuration File (`--config`)

CLI flags override file values. The following example covers common `run` options.

```toml
datadir = "/var/lib/quai-node"
network = "colosseum"
slice = "0-0"
log_level = "info"

[rpc]
listen = "127.0.0.1:8547"
ipc_path = "/var/lib/quai-node/quai.ipc"
http_api = ["quai", "eth", "net", "web3", "txpool"]
ws_api = ["quai", "eth", "net", "web3", "txpool", "miner"]
cors_domain = ["http://localhost:3000"]
vhosts = ["localhost", "127.0.0.1"]

[metrics]
listen = "127.0.0.1:9101"

[sync]
stateless = false
jobs = 4
margin = 64
max_peers = 8
public = true
archive = false
index_address_utxos = false
checkpoint_every = 10000
commit_every = 1000
# compact_every = 8000

[p2p]
relay_service = false
publish = false

[txpool]
enabled = true
sharing_clients = ["http://127.0.0.1:9201"]
sync_tx_with_return = true

[miner]
enabled = false
coinbase = "0x0000000000000000000000000000000000000001"
extra = "quai-rust"
lockup_byte = 0
preference = "0.5"

[stratum]
enabled = false
sha_addr = "0.0.0.0:3333"
scrypt_addr = "0.0.0.0:3334"
kawpow_addr = "0.0.0.0:3335"
api_addr = "0.0.0.0:3336"
name = "quai-rust Stratum"
pool_tag = "quai-rust"
no_vardiff = false
proxy_protocol = false
```

Run `./target/release/quai-node help` for the complete CLI reference.

---

## Testing & Verification

```sh
# Compile all targets, including profiling examples, without running them
cargo check --release --locked --workspace --all-targets

# Full workspace test suite
cargo test --release --locked --workspace

# Public/private libp2p transport tests
cargo test --locked -p quai-network --features native-transport

# End-to-end light client (MPT proof + fraud rejection), compact stateful block builder,
# stateless workshare miner, builder relay, Stratum v1, dashboard, IPC, and RPC security tests
cargo test --locked -p quai-node --test light_and_mining --test stratum_mining

# Offline head handoff, compact reorgs, Stratum jobs and recorded mainnet proofs
cargo test --release --locked -p quai-node --lib --test tip --test stratum_mining
python3 scripts/test_stratum_shares.py

# Verify 175/175 go-quai RPC parity table consistency
python3 scripts/render_rpc_parity.py --check

# Verify 0 .unwrap() and 0 unsafe in production source
python3 scripts/count_panics.py crates/*/src
! grep -rn "unsafe" crates/*/src/
```

Workspace crates forbid unsafe code in every target. The fuzz tests and
profiling examples use a separate, unpublished allocator in
`crates/test-support/alloc-metrics`. It is a development dependency only.

### Offline peer transfer checks

The standard release suite uses the checked-in export and loopback peers.
The larger tests require a stopped Colosseum data copy with a checkpoint,
its state file, `past.redb` and `blocks.redb` containing at least 103 later
post-KawPoW blocks. The tests use temporary destination directories.

```sh
QUAI_PEER_STATE_FIXTURE=/absolute/path/to/offline-copy \
  cargo test --release --locked -p quai-node --lib --test peer_state local_colosseum_ \
  -- --ignored --test-threads=1
```

A separate handoff test uses a Colosseum QEX1 export through height 151.

```sh
QUAI_TIP_EXPORT=/absolute/path/to/qex1 \
  cargo test --release --locked -p quai-node --test peer_state tip_handoff -- --ignored
```

### Quais.js SDK Acceptance

Node/npm are used only as offline test tools against recorded vectors and local `quai-node` instances:

```sh
npm ci --prefix sdk --ignore-scripts --no-audit --no-fund
python3 scripts/verify_rust.py --sdk
```

### Offline Go Reference Oracle (Optional)

Differential vector generation and replay benchmarks against a local `go-quai` checkout are strictly opt-in developer tooling and never invoked by default Cargo builds:

```sh
python3 scripts/gen_protocol_vectors.py --go-quai ../go-quai --check
python3 scripts/benchmark_replay.py --help
```

---

## Documentation

- [ROADMAP.md](ROADMAP.md) — development status, mainnet replay milestones, and execution log
- [docs/rpc-parity.md](docs/rpc-parity.md) — complete 175-method `go-quai` JSON-RPC compatibility matrix
- [NETWORK_READINESS.md](NETWORK_READINESS.md) — release gate definitions
- [PERFORMANCE_LEDGER.md](PERFORMANCE_LEDGER.md) — measured performance benchmarks
- [PORTING_MAP.md](PORTING_MAP.md) — Go-to-Rust module coverage map
- [docs/mainnet-export-format.md](docs/mainnet-export-format.md) — QEX1 export format specification

---

## License & Attribution

`quai-rust` is licensed under **GPL-3.0-only** — see [LICENSE](LICENSE).
Upstream protocol and cryptographic attributions are preserved in [crates/quai-primitives/NOTICE.md](crates/quai-primitives/NOTICE.md) and [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
