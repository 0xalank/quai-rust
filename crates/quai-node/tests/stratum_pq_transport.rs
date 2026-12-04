//! End-to-end integration test against the production `quai_node::stratum::StratumServer`:
//!   1. Real authenticated `X25519 + ML-KEM-768 + ML-DSA-44` miner session over `pq_kawpow_addr`
//!      completing `mining.subscribe`, `mining.authorize`, and receiving a live KAWPOW `mining.notify` job.
//!   2. Active MITM / wrong pinned pool `ML-DSA-44` public key rejected fail-closed (`PeerAuthFailed`).
//!   3. Classical plaintext Stratum client connecting to the PQ-only listener rejected fail-closed
//!      without wedging or affecting live PQ miners.
//!   4. Classical plaintext Stratum client connecting to the classical `kawpow_addr` listener
//!      continues working identically alongside the PQ listener.

use quai_consensus::pow::SharedCaches;
use quai_network::pq_transport::{PqChannel, PqTransportError, ServerIdentity};
use quai_node::log::{Level, Log};
use quai_node::miner::{Miner, MinerConfig};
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
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

struct MinimalView {
    chain: Arc<Chain>,
    genesis: Arc<BlockData>,
}

impl MinimalView {
    fn new() -> Arc<Self> {
        let chain = Chain::for_environment("local").expect("local chain");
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
        Arc::new(Self { chain, genesis })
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

impl ChainView for MinimalView {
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
}

#[tokio::test]
async fn production_stratum_authenticated_pq_mitm_and_classical_coexistence() {
    let view = MinimalView::new();
    let caches = Arc::new(SharedCaches::new(2).expect("caches"));
    let coinbase: Address = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x01, 0x02, 0x03, 0x04,
    ];
    let miner = Miner::new(
        view.chain.clone(),
        view.clone(),
        caches,
        MinerConfig {
            enabled: true,
            primary_coinbase: coinbase,
            allow_unsigned_fallback: true,
            ..MinerConfig::default()
        },
    );

    let stop = Arc::new(AtomicBool::new(false));
    let log = Log::new(Level::Error);
    let server = StratumServer::new(
        StratumConfig {
            enabled: true,
            sha_addr: None,
            scrypt_addr: None,
            kawpow_addr: Some("127.0.0.1:0".into()),
            pq_kawpow_addr: Some("127.0.0.1:0".into()),
            pq_identity_seed: Some([0x5A; 32]),
            api_addr: None,
            pool_name: "quai-pq-pool".into(),
            pool_tag: "pqpool".into(),
            ..StratumConfig::default()
        },
        miner,
        stop.clone(),
        log,
    );
    let handle = server.start().await.expect("start production StratumServer");
    let classical_addr = handle.kawpow_addr.expect("classical kawpow addr");
    let pq_addr = handle.pq_kawpow_addr.expect("pq kawpow addr");
    let pool_pk = handle.pq_server_pk.expect("pq pool ML-DSA-44 public key");
    let worker_login = format!("{}.pqrig1", encode_hex(&coinbase));

    // 1. Classical plaintext miner connecting to the PQ-only listener -> rejected fail-closed!
    {
        let mut plain = TcpStream::connect(pq_addr).await.expect("tcp connect pq");
        plain
            .write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"plain/1.0\"]}\n")
            .await
            .expect("write plaintext");
        let mut buf = [0u8; 64];
        match tokio::time::timeout(Duration::from_secs(2), plain.read(&mut buf))
            .await
            .expect("classical client must not hang on PQ port")
        {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                ) => {}
            Ok(n) => panic!(
                "PQ Stratum listener must reject classical plaintext fail-closed, got {} bytes: {:?}",
                n,
                &buf[..n]
            ),
            Err(e) => panic!("unexpected io error on classical plaintext reject: {e}"),
        }
    }

    // 2. Active MITM / wrong pinned pool ML-DSA-44 public key -> PeerAuthFailed before credentials!
    {
        let wrong_pool = ServerIdentity::from_seed([0x99; 32]);
        let sock = TcpStream::connect(pq_addr).await.expect("tcp connect pq mitm");
        let err = PqChannel::connect_authenticated(
            sock,
            b"quai-stratum-v1",
            &wrong_pool.public_key_bytes(),
        )
        .await
        .err()
        .expect("wrong pool key must fail auth");
        assert_eq!(err, PqTransportError::PeerAuthFailed);
    }

    // 3. Authenticated PQ miner -> subscribe -> authorize -> live encrypted KAWPOW mining.notify!
    {
        let t0 = Instant::now();
        let sock = TcpStream::connect(pq_addr).await.expect("tcp connect pq");
        let mut ch = PqChannel::connect_authenticated(sock, b"quai-stratum-v1", &pool_pk)
            .await
            .expect("authenticated PQ Stratum handshake");
        let auth_hs_us = t0.elapsed().as_micros();

        ch.send_frame(
            json!({"id": 1, "method": "mining.subscribe", "params": ["quai-pq-miner/1.0"]})
                .to_string()
                .as_bytes(),
        )
        .await
        .expect("send pq subscribe");
        let sub_raw = ch.recv_frame().await.expect("recv pq subscribe resp");
        let sub: Value = serde_json::from_slice(&sub_raw).expect("parse sub json");
        assert_eq!(sub["id"], 1);
        assert!(sub["error"].is_null());

        ch.send_frame(
            json!({"id": 2, "method": "mining.authorize", "params": [worker_login, "x"]})
                .to_string()
                .as_bytes(),
        )
        .await
        .expect("send pq authorize");

        let mut got_auth_ok = false;
        let mut got_notify = false;
        for _ in 0..8 {
            let raw = tokio::time::timeout(Duration::from_secs(5), ch.recv_frame())
                .await
                .expect("recv timeout")
                .expect("recv frame");
            let msg: Value = serde_json::from_slice(&raw).expect("parse msg json");
            if msg["id"] == 2 && msg["result"] == json!(true) {
                got_auth_ok = true;
            }
            if msg["method"] == "mining.notify" {
                got_notify = true;
            }
            if got_auth_ok && got_notify {
                break;
            }
        }
        assert!(got_auth_ok, "expected encrypted mining.authorize result=true");
        assert!(got_notify, "expected live encrypted KAWPOW mining.notify from StratumServer");
        eprintln!(
            "[PROD-STRATUM-PQ] Authenticated X25519+ML-KEM-768+ML-DSA-44 handshake={auth_hs_us} us | live subscribe+authorize+notify OK"
        );
    }

    // 4. Classical plaintext miner on classical `kawpow_addr` still works unchanged!
    {
        let sock = TcpStream::connect(classical_addr)
            .await
            .expect("tcp connect classical");
        let (r, mut w) = sock.into_split();
        let mut reader = BufReader::new(r);
        w.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"legacy-miner/1.0\"]}\n")
            .await
            .expect("write classical sub");
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .expect("classical read timeout")
            .expect("classical read");
        let resp: Value = serde_json::from_str(&line).expect("parse classical sub");
        assert_eq!(resp["id"], 1);
        assert!(resp["error"].is_null());
    }

    stop.store(true, Ordering::Relaxed);
    handle.stop();
}

async fn rpc_call_http(addr: &str, method: &str) -> Result<Value, String> {
    let mut sock = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": []}).to_string();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    sock.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write {addr}: {e}"))?;
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw)
        .await
        .map_err(|e| format!("read {addr}: {e}"))?;
    let text = String::from_utf8_lossy(&raw);
    let (_, json_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed http response: {text}"))?;
    let parsed: Value =
        serde_json::from_str(json_body.trim()).map_err(|e| format!("parse json ({json_body}): {e}"))?;
    Ok(parsed["result"].clone())
}

fn free_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_node_info(rpc_addr: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(info) = rpc_call_http(rpc_addr, "admin_nodeInfo").await {
            if info["mining"]["stratum"]["pqKawpowAddr"].is_string()
                && info["mining"]["stratum"]["pqServerPubKey"].is_string()
            {
                return info;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for admin_nodeInfo with pqKawpowAddr on {rpc_addr}");
}

async fn verify_pq_miner_session(pq_addr: &str, pool_pk: &[u8; 1312], worker_login: &str) {
    let sock = TcpStream::connect(pq_addr)
        .await
        .expect("tcp connect binary pq stratum");
    let mut ch = PqChannel::connect_authenticated(sock, b"quai-stratum-v1", pool_pk)
        .await
        .expect("authenticated handshake against binary quai-node");
    ch.send_frame(
        json!({"id": 1, "method": "mining.subscribe", "params": ["binary-pq-miner/1.0"]})
            .to_string()
            .as_bytes(),
    )
    .await
    .expect("send sub");
    let sub_raw = ch.recv_frame().await.expect("recv sub");
    let sub: Value = serde_json::from_slice(&sub_raw).expect("parse sub");
    assert_eq!(sub["id"], 1);
    assert!(sub["error"].is_null());

    ch.send_frame(
        json!({"id": 2, "method": "mining.authorize", "params": [worker_login, "x"]})
            .to_string()
            .as_bytes(),
    )
    .await
    .expect("send auth");

    let mut got_auth = false;
    let mut got_notify = false;
    for _ in 0..8 {
        let raw = tokio::time::timeout(Duration::from_secs(5), ch.recv_frame())
            .await
            .expect("binary pq recv timeout")
            .expect("binary pq recv");
        let msg: Value = serde_json::from_slice(&raw).expect("parse msg");
        if msg["id"] == 2 && msg["result"] == json!(true) {
            got_auth = true;
        }
        if msg["method"] == "mining.notify" {
            got_notify = true;
        }
        if got_auth && got_notify {
            break;
        }
    }
    assert!(got_auth, "expected mining.authorize=true from binary quai-node");
    assert!(got_notify, "expected encrypted mining.notify from binary quai-node");
}

#[tokio::test]
async fn binary_operator_config_and_persistent_pin_survives_restart() {
    let bin = env!("CARGO_BIN_EXE_quai-node");
    let tmp = std::env::temp_dir().join(format!(
        "quai-pq-stratum-bin-restart-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let datadir = tmp.join("data");
    std::fs::create_dir_all(&datadir).expect("mkdir datadir");

    // Operator enables PQ Stratum strictly through the shipped TOML configuration file!
    let cfg_path = tmp.join("quai-node.toml");
    let coinbase_hex = "0x0000000000000000000000000000000000000022";
    let cfg_body = format!(
        r#"
network = "local"
datadir = "{}"

[sync]
public = false

[miner]
enabled = true
coinbase = "{coinbase_hex}"

[stratum]
enabled = true
sha_addr = "off"
scrypt_addr = "off"
kawpow_addr = "off"
api_addr = "off"
pq_kawpow_addr = "127.0.0.1:0"
"#,
        datadir.display()
    );
    std::fs::write(&cfg_path, cfg_body).expect("write config file");
    let worker_login = format!("{coinbase_hex}.rig1");

    // --- Boot 1: generate persistent ML-DSA-44 pool identity & verify miner session ---
    let rpc1 = format!("127.0.0.1:{}", free_loopback_port());
    let mut child1 = ChildGuard(
        std::process::Command::new(bin)
            .args([
                "run",
                "--config",
                cfg_path.to_str().expect("cfg path"),
                "--rpc-listen",
                &rpc1,
                "--rpc-http-api",
                "quai,admin",
                "--metrics-listen",
                "off",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn quai-node boot 1"),
    );

    let info1 = wait_node_info(&rpc1).await;
    let pq_addr1 = info1["mining"]["stratum"]["pqKawpowAddr"]
        .as_str()
        .expect("pqKawpowAddr boot 1")
        .to_string();
    let pk_hex1 = info1["mining"]["stratum"]["pqServerPubKey"]
        .as_str()
        .expect("pqServerPubKey boot 1")
        .to_string();

    // Verify persisted identity files on disk match admin_nodeInfo!
    let seed_path = datadir.join("stratum").join("pq_identity.seed");
    let pub_path = datadir.join("stratum").join("pq_identity.pub");
    assert_eq!(std::fs::read(&seed_path).expect("read seed").len(), 32);
    assert_eq!(
        std::fs::read_to_string(&pub_path).expect("read pub").trim(),
        pk_hex1
    );
    let pk_bytes = quai_primitives::decode_hex(&pk_hex1).expect("decode pk hex");
    let pool_pk: [u8; 1312] = pk_bytes.try_into().expect("1312-byte ML-DSA-44 pubkey");

    verify_pq_miner_session(&pq_addr1, &pool_pk, &worker_login).await;

    // Classical plaintext must be rejected fail-closed on the binary's PQ listener too!
    {
        let mut plain = TcpStream::connect(&pq_addr1).await.expect("connect plain");
        plain
            .write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"plain\"]}\n")
            .await
            .expect("write plain");
        let mut buf = [0u8; 32];
        match tokio::time::timeout(Duration::from_secs(2), plain.read(&mut buf))
            .await
            .expect("plain read timeout")
        {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                ) => {}
            other => panic!("expected fail-closed reject on binary PQ port, got {other:?}"),
        }
    }

    // Stop Boot 1 completely!
    let _ = child1.0.kill();
    let _ = child1.0.wait();
    drop(child1);

    // --- Boot 2: restart binary on SAME datadir & config, verify pre-restart pin STILL WORKS! ---
    let rpc2 = format!("127.0.0.1:{}", free_loopback_port());
    let _child2 = ChildGuard(
        std::process::Command::new(bin)
            .args([
                "run",
                "--config",
                cfg_path.to_str().expect("cfg path"),
                "--rpc-listen",
                &rpc2,
                "--rpc-http-api",
                "quai,admin",
                "--metrics-listen",
                "off",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn quai-node boot 2"),
    );

    let info2 = wait_node_info(&rpc2).await;
    let pq_addr2 = info2["mining"]["stratum"]["pqKawpowAddr"]
        .as_str()
        .expect("pqKawpowAddr boot 2")
        .to_string();
    let pk_hex2 = info2["mining"]["stratum"]["pqServerPubKey"]
        .as_str()
        .expect("pqServerPubKey boot 2")
        .to_string();
    assert_eq!(
        pk_hex2, pk_hex1,
        "ML-DSA-44 pool identity must persist unchanged across node restart!"
    );

    // Miner reconnects using the exact pre-restart pinned `pool_pk`!
    verify_pq_miner_session(&pq_addr2, &pool_pk, &worker_login).await;
    eprintln!(
        "[BINARY-STRATUM-PQ-RESTART] Config-enabled PQ Stratum persisted ML-DSA-44 pin across restart ({pq_addr1} -> {pq_addr2}) OK"
    );

    drop(_child2);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pq_identity_seed_hardening_mode_concurrency_and_pub_collision() {
    use quai_node::stratum::{
        load_or_create_pq_identity_seed, pq_identity_parent_dir, pq_identity_pub_path,
        sync_pq_identity_parent_dir,
    };

    // 0. Bare relative filenames normalize parent dir to "." and dir-sync propagates errors.
    assert_eq!(
        pq_identity_parent_dir(std::path::Path::new("bare_pool.seed")),
        std::path::Path::new(".")
    );
    sync_pq_identity_parent_dir(std::path::Path::new("bare_pool.seed"))
        .expect("bare relative filename must sync current directory '.'");
    assert!(
        sync_pq_identity_parent_dir(std::path::Path::new(
            "/nonexistent_quai_pq_sync_dir_9f985a6/pq_identity.seed"
        ))
        .is_err(),
        "directory sync failure must propagate Err, never report success"
    );

    let tmp = std::env::temp_dir().join(format!(
        "quai-pq-seed-hardening-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");
    let log = Log::new(Level::Error);

    // 1. Custom seed filename ending in `.pub` MUST NOT collide with generated pubkey file!
    let custom_seed_path = tmp.join("pool_key.pub");
    let expected_pub_path = pq_identity_pub_path(&custom_seed_path);
    assert_ne!(custom_seed_path, expected_pub_path);
    assert_eq!(expected_pub_path, tmp.join("pool_key.pub.pub"));

    let seed1 = load_or_create_pq_identity_seed(&tmp, Some(&custom_seed_path), &log)
        .expect("create custom .pub seed");
    assert_eq!(
        std::fs::read(&custom_seed_path).expect("read custom seed"),
        seed1.to_vec(),
        "public key write must never overwrite custom .pub seed file"
    );
    let id1 = ServerIdentity::from_seed(seed1);
    assert_eq!(
        std::fs::read_to_string(&expected_pub_path)
            .expect("read distinct pub file")
            .trim(),
        encode_hex(&id1.public_key_bytes())
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&custom_seed_path)
            .expect("stat seed")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "seed file must be owner-only 0600");
    }

    // Reloading must return the exact same seed without clobbering.
    let seed1_reload = load_or_create_pq_identity_seed(&tmp, Some(&custom_seed_path), &log)
        .expect("reload custom seed");
    assert_eq!(seed1_reload, seed1);

    // 2. Concurrent first-time initialization across 8 threads must converge on ONE seed!
    let race_dir = tmp.join("race");
    std::fs::create_dir_all(&race_dir).expect("mkdir race");
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let d = race_dir.clone();
        let b = barrier.clone();
        handles.push(std::thread::spawn(move || {
            let l = Log::new(Level::Error);
            b.wait();
            load_or_create_pq_identity_seed(&d, None, &l).expect("concurrent seed init")
        }));
    }
    let results: Vec<[u8; 32]> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    for s in &results {
        assert_eq!(
            s, &results[0],
            "all concurrent initializers must observe the exact same persisted pool seed"
        );
    }
    let race_seed_path = race_dir.join("stratum").join("pq_identity.seed");
    assert_eq!(
        std::fs::read(&race_seed_path).expect("read raced seed"),
        results[0].to_vec()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&race_seed_path)
            .expect("stat raced seed")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "raced seed file must be owner-only 0600");
    }
    // Verify no leftover `.tmp` files remain in stratum dir!
    for entry in std::fs::read_dir(race_dir.join("stratum")).expect("read stratum dir") {
        let name = entry.expect("dir entry").file_name();
        assert!(
            !name.to_string_lossy().ends_with(".tmp"),
            "leftover temp file found: {:?}",
            name
        );
    }

    // 3. On Unix, if parent directory cannot be opened for fsync (mode 0300: write+exec, no read),
    //    `load_or_create_pq_identity_seed` MUST propagate an error rather than reporting success.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let nosync_dir = tmp.join("nosync_dir");
        std::fs::create_dir_all(&nosync_dir).expect("mkdir nosync_dir");
        std::fs::set_permissions(&nosync_dir, std::fs::Permissions::from_mode(0o300))
            .expect("chmod 0300");
        let nosync_seed = nosync_dir.join("pq_identity.seed");
        let res = load_or_create_pq_identity_seed(&tmp, Some(&nosync_seed), &log);
        // Restore permissions immediately so cleanup always succeeds even on assertion failure.
        let _ = std::fs::set_permissions(&nosync_dir, std::fs::Permissions::from_mode(0o700));
        assert!(
            res.is_err(),
            "parent-dir fsync failure must return Err instead of silently succeeding"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
