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
