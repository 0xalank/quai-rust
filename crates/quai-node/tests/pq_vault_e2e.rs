//! Automated end-to-end integration test for Build 1 (QIP-A):
//! 1. Boots the real `quai-node run --network local` binary over loopback HTTP JSON-RPC.
//! 2. Deploys the compiled `QuantumAlgorithmRegistry` and `SSTORE2` `HybridQuantumVault`
//!    (compiled from `contracts/quantum-vault/` with `solc 0.8.26`, `evm_version = "paris"`).
//! 3. Executes a real Hybrid (`secp256k1` ECDSA + NIST FIPS 204 `ML-DSA-44`) spend
//!    transaction verified LIVE by precompile `0x0100 VERIFY_MLDSA44` inside `quai-execution`.
//! 4. Asserts negative invalid-PQ-sig rejection, receipt status = 1, exact recipient & vault
//!    balance state changes, nonce increment, and prints measured live L1 gas.
use fips204::{
    ml_dsa_44,
    traits::{KeyGen, SerDes, Signer},
};
use k256::ecdsa::SigningKey;
use prost::Message as _;
use quai_node::light::HttpRpcClient;
use quai_primitives::{
    decode_hex, encode_hex,
    transaction::{keccak, AccessTuple, Address, Transaction},
    wire::{tx as w, BytesValue},
    Hash,
};
use serde_json::{json, Value};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct ChildGuard {
    child: Child,
    datadir: std::path::PathBuf,
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.datadir);
    }
}

fn eip55(address: &Address) -> String {
    let lower = encode_hex(address);
    let digest = keccak(&lower.as_bytes()[2..]);
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower[2..].chars().enumerate() {
        let nib = if i % 2 == 0 {
            digest[i / 2] >> 4
        } else {
            digest[i / 2] & 15
        };
        if c.is_ascii_alphabetic() && nib > 7 {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Grind a deterministic secp256k1 key whose Quai address is in Cyprus-1 `[0, 0]` Quai ledger.
fn grind_local_ecdsa_key(label: &[u8]) -> (SigningKey, Address) {
    for ctr in 0u64..100_000 {
        let mut seed = Vec::with_capacity(label.len() + 8);
        seed.extend_from_slice(label);
        seed.extend_from_slice(&ctr.to_be_bytes());
        let sk_bytes = keccak(&seed);
        let Ok(sk) = SigningKey::from_slice(&sk_bytes) else {
            continue;
        };
        let pub_uncompressed = sk.verifying_key().to_encoded_point(false);
        let hash = keccak(&pub_uncompressed.as_bytes()[1..]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&hash[12..]);
        if addr[0] == 0x00 && (addr[1] & 0x80) == 0 {
            return (sk, addr);
        }
    }
    panic!("failed to grind Cyprus-1 Quai address");
}

fn trim_be(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn abi_word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn abi_word_u128(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

fn abi_word_addr(a: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&a);
    w
}

fn abi_bytes_tail(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&abi_word_u64(data.len() as u64));
    out.extend_from_slice(data);
    let rem = data.len() % 32;
    if rem != 0 {
        out.extend_from_slice(&vec![0u8; 32 - rem]);
    }
    out
}

fn selector(sig: &str) -> [u8; 4] {
    let h = keccak(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn sign_quai_tx(
    sk: &SigningKey,
    chain_id: u64,
    nonce: u64,
    gas_price: u128,
    gas: u64,
    to: Option<Address>,
    value: u128,
    data: Vec<u8>,
    access_list: Vec<AccessTuple>,
) -> Vec<u8> {
    let chain_bytes = trim_be(&chain_id.to_be_bytes());
    let price_bytes = trim_be(&gas_price.to_be_bytes());
    let val_bytes = trim_be(&value.to_be_bytes());
    let al_wire = Some(w::AccessList {
        tuples: access_list
            .iter()
            .map(|t| w::AccessTuple {
                address: t.address.to_vec(),
                storage_keys: t
                    .keys
                    .iter()
                    .map(|k| BytesValue { value: k.to_vec() })
                    .collect(),
            })
            .collect(),
    });
    let mut proto = w::Transaction {
        r#type: Some(0),
        to: to.map(|a| a.to_vec()),
        nonce: Some(nonce),
        value: Some(val_bytes),
        gas: Some(gas),
        data: Some(data),
        chain_id: Some(chain_bytes),
        gas_price: Some(price_bytes),
        access_list: al_wire,
        ..Default::default()
    };
    let sig_hash = keccak(&proto.encode_to_vec());
    let (mut sig, mut recid) = sk.sign_prehash_recoverable(&sig_hash).unwrap();
    if let Some(norm) = sig.normalize_s() {
        sig = norm;
        recid = k256::ecdsa::RecoveryId::new(!recid.is_y_odd(), recid.is_x_reduced());
    }
    let sig_bytes = sig.to_bytes();
    let bit = u8::from(recid.is_y_odd());
    proto.v = Some(if bit == 0 { vec![] } else { vec![1] });
    proto.r = Some(trim_be(&sig_bytes[..32]));
    proto.s = Some(trim_be(&sig_bytes[32..]));
    let raw = proto.encode_to_vec();
    // Sanity-check local decode + sender recovery before RPC submission.
    let decoded = Transaction::decode(&raw).expect("signed tx must decode");
    let _ = decoded.sender().expect("signed tx sender must recover");
    raw
}

fn sign_ecdsa_vault_digest(sk: &SigningKey, digest: &Hash) -> (u8, [u8; 32], [u8; 32]) {
    let (mut sig, mut recid) = sk.sign_prehash_recoverable(digest).unwrap();
    if let Some(norm) = sig.normalize_s() {
        sig = norm;
        recid = k256::ecdsa::RecoveryId::new(!recid.is_y_odd(), recid.is_x_reduced());
    }
    let bytes = sig.to_bytes();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&bytes[..32]);
    s.copy_from_slice(&bytes[32..]);
    (27 + u8::from(recid.is_y_odd()), r, s)
}

fn parse_access_list(v: &Value) -> Vec<AccessTuple> {
    let mut out = Vec::new();
    let Some(arr) = v.get("accessList").and_then(Value::as_array) else {
        return out;
    };
    for entry in arr {
        let addr_hex = entry["address"].as_str().unwrap();
        let addr_bytes = decode_hex(addr_hex).unwrap();
        let address: Address = addr_bytes.try_into().unwrap();
        let mut keys = Vec::new();
        if let Some(sks) = entry.get("storageKeys").and_then(Value::as_array) {
            for k in sks {
                let kb = decode_hex(k.as_str().unwrap()).unwrap();
                keys.push(kb.try_into().unwrap());
            }
        }
        out.push(AccessTuple { address, keys });
    }
    out
}

fn parse_hex_u64(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

fn parse_hex_u128(s: &str) -> u128 {
    u128::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

fn wait_for_receipt(rpc: &HttpRpcClient, tx_hash: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(v) = rpc.call("quai_getTransactionReceipt", json!([tx_hash])) {
            if !v.is_null() {
                return v;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for receipt of {tx_hash}");
}

#[test]
fn live_local_node_deploys_and_spends_sstore2_hybrid_quantum_vault_over_rpc() {
    let artifacts: Value = serde_json::from_str(include_str!(
        "../../../fixtures/protocol/quantum_vault_artifacts.json"
    ))
    .unwrap();
    let registry_init = decode_hex(
        artifacts["QuantumAlgorithmRegistry"]["bytecode"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let vault_init = decode_hex(
        artifacts["HybridQuantumVault"]["bytecode"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    // Deterministic Cyprus-1 [0, 0] Quai accounts
    let (deployer_sk, deployer_addr) = grind_local_ecdsa_key(b"quai-pq-e2e-deployer");
    let (owner_sk, owner_addr) = grind_local_ecdsa_key(b"quai-pq-e2e-vault-owner");
    let (_recip_sk, recipient_addr) = grind_local_ecdsa_key(b"quai-pq-e2e-recipient");

    // Deterministic NIST FIPS 204 ML-DSA-44 keypair (1,312 B pk, 2,420 B sig)
    let mldsa_seed = keccak(b"quai-pq-e2e-mldsa44-owner-seed");
    let (mldsa_pk, mldsa_sk) = ml_dsa_44::KG::keygen_from_seed(&mldsa_seed);
    let mldsa_pk_bytes = mldsa_pk.into_bytes();

    // Boot REAL `quai-node run --network local` binary
    let port = free_port();
    let rpc_addr = format!("127.0.0.1:{port}");
    let rpc_url = format!("http://{rpc_addr}");
    let datadir = std::env::temp_dir().join(format!(
        "quai-pq-vault-e2e-{}-{port}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&datadir);

    let bin = env!("CARGO_BIN_EXE_quai-node");
    let child = Command::new(bin)
        .args([
            "run",
            "--network",
            "local",
            "--no-public",
            "--mine",
            "--datadir",
            datadir.to_str().unwrap(),
            "--rpc-listen",
            &rpc_addr,
            "--metrics-listen",
            "off",
            "--dev-fund",
            &encode_hex(&deployer_addr),
        ])
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn quai-node binary");
    let _guard = ChildGuard { child, datadir };

    let rpc = HttpRpcClient::new(&rpc_url).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let last_err = match rpc.call(
            "quai_getBalance",
            json!([eip55(&deployer_addr), "latest"]),
        ) {
            Ok(bal) => {
                if let Some(s) = bal.as_str() {
                    if parse_hex_u128(s) > 0 {
                        break;
                    }
                }
                format!("unexpected balance response: {bal}")
            }
            Err(e) => e,
        };
        assert!(
            Instant::now() < deadline,
            "quai-node local RPC failed to become ready at {rpc_url}: last_err={last_err}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let one_quai: u128 = 1_000_000_000_000_000_000;
    let gas_price: u128 = 1_000_000_000; // 1 gwei

    // =========================================================================
    // TX 1: Deploy QuantumAlgorithmRegistry over live JSON-RPC
    // =========================================================================
    let reg_al_resp = rpc
        .call(
            "quai_createAccessList",
            json!([{
                "from": eip55(&deployer_addr),
                "gas": "0x4c4b40",
                "data": encode_hex(&registry_init),
            }, "latest"]),
        )
        .expect("createAccessList for QuantumAlgorithmRegistry");
    assert!(
        reg_al_resp.get("error").is_none(),
        "registry access list error: {reg_al_resp}"
    );
    let reg_al = parse_access_list(&reg_al_resp);

    let raw_tx1 = sign_quai_tx(
        &deployer_sk,
        1337,
        0,
        gas_price,
        5_000_000,
        None,
        0,
        registry_init,
        reg_al,
    );
    let tx1_hash = rpc
        .call("quai_sendRawTransaction", json!([encode_hex(&raw_tx1)]))
        .expect("sendRawTransaction tx1")
        .as_str()
        .unwrap()
        .to_string();
    let receipt1 = wait_for_receipt(&rpc, &tx1_hash);
    assert_eq!(receipt1["status"], "0x1", "registry deploy failed: {receipt1}");
    let reg_deploy_gas = parse_hex_u64(receipt1["gasUsed"].as_str().unwrap());
    let registry_addr: Address = decode_hex(receipt1["contractAddress"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    // =========================================================================
    // TX 2: Deploy HybridQuantumVault (SSTORE2 ML-DSA-44 + 3d SLH-DSA guardian)
    //       funded with 5 QUAI over live JSON-RPC
    // =========================================================================
    // Choose a deterministic guardian key commitment whose CREATE initcode grinds cleanly
    // into Cyprus-1 [0, 0] within the pre-MaxGrindIncrease 1,000-attempt limit.
    let mut vault_deploy_data = Vec::new();
    for ctr in 0u64..100 {
        let mut seed = b"quai-pq-e2e-slh-guardian-pk-".to_vec();
        seed.extend_from_slice(&ctr.to_be_bytes());
        let candidate_guardian = keccak(&seed);
        let mut candidate = vault_init.clone();
        // constructor(registry, ecOwner, pqAlgId, bytes pqPubKey, mode, hybridMode, slhGuardianPubKey, recoveryDelay)
        candidate.extend_from_slice(&abi_word_addr(registry_addr));
        candidate.extend_from_slice(&abi_word_addr(owner_addr));
        candidate.extend_from_slice(&abi_word_u64(1)); // ALG_MLDSA_44
        candidate.extend_from_slice(&abi_word_u64(8 * 32)); // offset to bytes pqPubKey
        candidate.extend_from_slice(&abi_word_u64(1)); // KeyStorageMode.SSTORE2Code
        candidate.extend_from_slice(&abi_word_u64(1)); // hybridMode = true
        candidate.extend_from_slice(&candidate_guardian);
        candidate.extend_from_slice(&abi_word_u64(3 * 86_400)); // 3 days
        candidate.extend_from_slice(&abi_bytes_tail(&mldsa_pk_bytes));
        if quai_execution::evm::calls::creation_address(
            deployer_addr,
            1,
            &candidate,
            None,
            2,
            [0, 0],
            6_000_000,
        )
        .is_ok()
        {
            vault_deploy_data = candidate;
            break;
        }
    }
    assert!(
        !vault_deploy_data.is_empty(),
        "failed to find Cyprus-1 grindable vault initcode"
    );

    let vault_funding = 5 * one_quai;
    let vault_al_resp = rpc
        .call(
            "quai_createAccessList",
            json!([{
                "from": eip55(&deployer_addr),
                "value": format!("0x{vault_funding:x}"),
                "gas": "0x5b8d80",
                "data": encode_hex(&vault_deploy_data),
            }, "latest"]),
        )
        .expect("createAccessList for HybridQuantumVault");
    assert!(
        vault_al_resp.get("error").is_none(),
        "vault access list error: {vault_al_resp}"
    );
    let vault_al = parse_access_list(&vault_al_resp);

    let raw_tx2 = sign_quai_tx(
        &deployer_sk,
        1337,
        1,
        gas_price,
        6_000_000,
        None,
        vault_funding,
        vault_deploy_data,
        vault_al,
    );
    let tx2_hash = rpc
        .call("quai_sendRawTransaction", json!([encode_hex(&raw_tx2)]))
        .expect("sendRawTransaction tx2")
        .as_str()
        .unwrap()
        .to_string();
    let receipt2 = wait_for_receipt(&rpc, &tx2_hash);
    assert_eq!(receipt2["status"], "0x1", "vault deploy failed: {receipt2}");
    let vault_deploy_gas = parse_hex_u64(receipt2["gasUsed"].as_str().unwrap());
    let vault_addr: Address = decode_hex(receipt2["contractAddress"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    let vault_bal_before = parse_hex_u128(
        rpc.call("quai_getBalance", json!([eip55(&vault_addr), "latest"]))
            .unwrap()
            .as_str()
            .unwrap(),
    );
    assert_eq!(vault_bal_before, vault_funding);

    // =========================================================================
    // TX 3: Real Hybrid (ECDSA + ML-DSA-44) spend of 1 QUAI via executeSSTORE2PK
    //       verified LIVE by precompile 0x0100 VERIFY_MLDSA44!
    // =========================================================================
    let spend_value = one_quai;
    // Query on-chain computeDigest(address,uint256,bytes,uint256)
    let mut cd_call = Vec::new();
    cd_call.extend_from_slice(&selector("computeDigest(address,uint256,bytes,uint256)"));
    cd_call.extend_from_slice(&abi_word_addr(recipient_addr));
    cd_call.extend_from_slice(&abi_word_u128(spend_value));
    cd_call.extend_from_slice(&abi_word_u64(4 * 32)); // offset to bytes ""
    cd_call.extend_from_slice(&abi_word_u64(0)); // nonce = 0
    cd_call.extend_from_slice(&abi_bytes_tail(&[]));

    let digest_hex = rpc
        .call(
            "quai_call",
            json!([{"to": eip55(&vault_addr), "data": encode_hex(&cd_call)}, "latest"]),
        )
        .expect("quai_call computeDigest")
        .as_str()
        .unwrap()
        .to_string();
    let digest: Hash = decode_hex(&digest_hex).unwrap().try_into().unwrap();

    // Sign with BOTH real secp256k1 ECDSA and real FIPS 204 ML-DSA-44!
    let (v, r, s) = sign_ecdsa_vault_digest(&owner_sk, &digest);
    let mldsa_sig = mldsa_sk
        .try_sign_with_seed(&[0u8; 32], &digest, &[])
        .expect("sign ML-DSA-44");

    let build_exec_calldata = |pq_sig: &[u8]| -> Vec<u8> {
        let mut call = Vec::new();
        call.extend_from_slice(&selector(
            "executeSSTORE2PK(address,uint256,bytes,bytes,uint8,bytes32,bytes32)",
        ));
        call.extend_from_slice(&abi_word_addr(recipient_addr));
        call.extend_from_slice(&abi_word_u128(spend_value));
        let data_offset = 7 * 32;
        let data_tail = abi_bytes_tail(&[]);
        let sig_offset = data_offset + data_tail.len();
        call.extend_from_slice(&abi_word_u64(data_offset as u64));
        call.extend_from_slice(&abi_word_u64(sig_offset as u64));
        call.extend_from_slice(&abi_word_u64(u64::from(v)));
        call.extend_from_slice(&r);
        call.extend_from_slice(&s);
        call.extend_from_slice(&data_tail);
        call.extend_from_slice(&abi_bytes_tail(pq_sig));
        call
    };

    // Negative check: 1-bit flip in the 2,420 B ML-DSA-44 signature MUST revert via live 0x0100!
    let mut bad_sig = mldsa_sig;
    bad_sig[0] ^= 0x01;
    let bad_exec_data = build_exec_calldata(&bad_sig);
    let bad_call_res = rpc.call(
        "quai_call",
        json!([{"from": eip55(&deployer_addr), "to": eip55(&vault_addr), "gas": "0x100000", "data": encode_hex(&bad_exec_data)}, "latest"]),
    );
    assert!(
        bad_call_res.is_err(),
        "forged 1-bit-flipped ML-DSA-44 signature MUST fail live 0x0100 verification!"
    );

    // Positive live spend transaction
    let exec_calldata = build_exec_calldata(&mldsa_sig);
    let exec_al_resp = rpc
        .call(
            "quai_createAccessList",
            json!([{
                "from": eip55(&deployer_addr),
                "to": eip55(&vault_addr),
                "gas": "0x100000",
                "data": encode_hex(&exec_calldata),
            }, "latest"]),
        )
        .expect("createAccessList for executeSSTORE2PK");
    assert!(
        exec_al_resp.get("error").is_none(),
        "executeSSTORE2PK access list error: {exec_al_resp}"
    );
    let exec_al = parse_access_list(&exec_al_resp);

    let raw_tx3 = sign_quai_tx(
        &deployer_sk,
        1337,
        2,
        gas_price,
        1_000_000,
        Some(vault_addr),
        0,
        exec_calldata.clone(),
        exec_al,
    );
    let tx3_hash = rpc
        .call("quai_sendRawTransaction", json!([encode_hex(&raw_tx3)]))
        .expect("sendRawTransaction tx3")
        .as_str()
        .unwrap()
        .to_string();
    let receipt3 = wait_for_receipt(&rpc, &tx3_hash);
    assert_eq!(
        receipt3["status"], "0x1",
        "live Hybrid ECDSA+ML-DSA-44 spend failed: {receipt3}"
    );
    let spend_gas_used = parse_hex_u64(receipt3["gasUsed"].as_str().unwrap());

    // Assert exact on-chain state transitions over live JSON-RPC
    let recip_bal_after = parse_hex_u128(
        rpc.call(
            "quai_getBalance",
            json!([eip55(&recipient_addr), "latest"]),
        )
        .unwrap()
        .as_str()
        .unwrap(),
    );
    let vault_bal_after = parse_hex_u128(
        rpc.call("quai_getBalance", json!([eip55(&vault_addr), "latest"]))
            .unwrap()
            .as_str()
            .unwrap(),
    );
    let nonce_hex = rpc
        .call(
            "quai_call",
            json!([{"to": eip55(&vault_addr), "data": encode_hex(&selector("nonce()"))}, "latest"]),
        )
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let nonce_bytes = decode_hex(&nonce_hex).unwrap();
    assert_eq!(nonce_bytes.len(), 32);
    assert_eq!(nonce_bytes[31], 1, "vault nonce must increment to 1");
    assert_eq!(recip_bal_after, spend_value, "recipient must receive 1 QUAI");
    assert_eq!(
        vault_bal_after,
        vault_funding - spend_value,
        "vault balance must decrease by 1 QUAI"
    );

    println!(
        "LIVE_QIP_A_E2E_PASS registry_deploy_gas={reg_deploy_gas} vault_deploy_gas={vault_deploy_gas} hybrid_mldsa44_sstore2_spend_gas={spend_gas_used} calldata_bytes={}",
        exec_calldata.len()
    );
}
