//! Two-client (`quai-rust` <-> `go-quai`) QIP-A activation & reorg parity harness.
//!
//! Exercises the complete QIP-A lifecycle across a private activation boundary
//! (`activation_height = 5`) on Cyprus-1 (`[0, 0]`, `chain_id = 1337`):
//!
//! - **Block 3 (pre-activation, height 3 < 5)**:
//!   Direct call to `0x00..0100` (`VERIFY_MLDSA44`) with a valid 3,764 B input.
//!   Precompile is INACTIVE: treated as an ordinary empty account (empty output,
//!   0 precompile gas).
//! - **Block 4 (pre-activation common ancestor, height 4 < 5)**:
//!   Deploys the hardened append-only immutable `QuantumAlgorithmRegistry`.
//!   State root `evm_root_4` is persisted as the rollback anchor.
//! - **Fork A — Block 5 (activation, height 5 >= 5)**:
//!   1. Exact same 3,764 B call to `0x00..0100`: now ACTIVE, returns `0x00..01`,
//!      charges exact `+12,000` gas over Block 3.
//!   2. Deploys hardened `HybridQuantumVault` in `SSTORE2Code` mode (`ALG_MLDSA_44`,
//!      `hybridMode = true`, 3-day `SLH-DSA-128s` guardian, funded with 5 QUAI).
//! - **Fork A — Block 6 (post-activation spend & negative rejection)**:
//!   1. Real Hybrid (`ECDSA + ML-DSA-44`) 1 QUAI spend via `executeSSTORE2PK` (`status = 1`).
//!   2. Forged 1-bit-flipped `ML-DSA-44` signature (`status = 0`, state reverted).
//! - **Fork A — Block 7 (permanent classical authority retirement & PQ-only spend)**:
//!   1. `retireClassicalAuthority` signed by Hybrid (`ECDSA + ML-DSA-44`) -> permanently
//!      latches `classicalRetired = true`, zeroes `ecOwner`, disables `hybridMode`.
//!   2. PQ-only (`ML-DSA-44` only, zero ECDSA) 1 QUAI spend from the exact same live vault
//!      address (`status = 1`, recipient = 2 QUAI, vault = 3 QUAI, nonce = 3).
//! - **Reorg across activation boundary (`height 7 -> height 4`)**:
//!   Rewinds state to Block 4 (`evm_root_4`, pre-activation) and executes competing Fork B:
//! - **Fork B — Block 5' (competing activation block, `CalldataHashOnly` vault)**:
//!   1. Deploys hardened `HybridQuantumVault` in `CalldataHashOnly` mode (`ALG_MLDSA_44`,
//!      `hybridMode = true`, funded with 4 QUAI).
//!   2. Real Hybrid (`ECDSA + ML-DSA-44`) 1 QUAI spend via `executeCalldataPK` (`status = 1`).
//! - **Fork B — Block 6' (`CalldataPK` permanent classical retirement & PQ-only spend)**:
//!   1. `retireClassicalAuthorityCalldataPK` (`status = 1`).
//!   2. PQ-only (`ML-DSA-44` only, zero ECDSA) 1 QUAI spend via `executeCalldataPK`
//!      (`status = 1`, recipient_b = 2 QUAI, vault_b = 2 QUAI, nonce = 3).
//!
//! Exports deterministic raw protobuf transactions, per-tx receipts (`typed_rlp`),
//! `receipt_root`, and post-block `evm_root` to
//! `fixtures/protocol/qip_a_two_client_reorg.json`, which `go-quai`'s
//! `TestQIPATwoClientActivationAndReorgParity` replays verbatim and asserts
//! bit-for-bit equality at every block.

use fips204::{
    ml_dsa_44, ml_dsa_87,
    traits::{KeyGen, SerDes, Signer},
};
use k256::ecdsa::SigningKey;
use prost::Message as _;
use quai_execution::{
    evm::{
        self,
        access_list::AccessListTracer,
        calls::Environment,
        message::{self, Applied, Message},
        state::{Account, World},
        word::Word,
    },
    settlement::{self, BlockContext},
};
use quai_primitives::{
    decode_hex, encode_hex,
    receipt::{receipts_root, Receipt},
    spec::{ForkSchedule, FORKS},
    transaction::{keccak, AccessTuple, Address, Transaction},
    wire::{tx as w, BytesValue},
    Hash,
};
use serde_json::{json, Value};
use slh_dsa::{Shake128s, SigningKey as SlhSigningKey};
use std::path::PathBuf;

const CHAIN_ID: u64 = 1337;
const LOCATION: [u8; 2] = [0, 0];
const ACTIVATION_HEIGHT: u64 = 5;
const GAS_LIMIT: u64 = 12_000_000;
const BASE_FEE: u128 = 1_000_000_000; // 1 gwei
const GAS_PRICE: u128 = 2_000_000_000; // 2 gwei
const BASE_TIMESTAMP: u64 = 1_740_000_000;
const COINBASE: Address = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const PRECOMPILE_MLDSA44: Address = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00,
];
const PRECOMPILE_MLDSA87: Address = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03,
];
const ONE_QUAI: u128 = 1_000_000_000_000_000_000;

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

fn u128_to_word_bytes(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_u128(v: u128) -> Word {
    evm::word::from_bytes(&u128_to_word_bytes(v))
}

fn abi_word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn abi_word_u128(v: u128) -> [u8; 32] {
    u128_to_word_bytes(v)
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
    nonce: u64,
    gas: u64,
    to: Option<Address>,
    value: u128,
    data: Vec<u8>,
    access_list: Vec<AccessTuple>,
) -> Vec<u8> {
    let chain_bytes = trim_be(&CHAIN_ID.to_be_bytes());
    let price_bytes = trim_be(&GAS_PRICE.to_be_bytes());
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
    let decoded = Transaction::decode(&raw).expect("signed tx decodes");
    let _ = decoded.sender().expect("signed tx sender recovers");
    raw
}

fn sign_ecdsa_digest(sk: &SigningKey, digest: &Hash) -> (u8, [u8; 32], [u8; 32]) {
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

fn block_context(
    height: u64,
    timestamp: u64,
    parent_state_size: u64,
    forks: &ForkSchedule,
) -> BlockContext {
    let pq_active = forks.pq_precompiles_active(height);
    BlockContext {
        vm: evm::Context {
            address: [0; 20],
            caller: [0; 20],
            origin: [0; 20],
            coinbase: COINBASE,
            etx_sender: [0; 20],
            location: LOCATION,
            tx_type: 0,
            value: Word::ZERO,
            gas_price: Word::ZERO,
            block_number: Word::from_u64(height),
            timestamp: Word::from_u64(timestamp),
            difficulty: Word::from_u64(2),
            base_fee: word_u128(BASE_FEE),
            chain_id: Word::from_u64(CHAIN_ID),
            state_size: Word::from_u64(parent_state_size),
            block_gas_limit: GAS_LIMIT,
            address_listed: false,
            warm_slots: Default::default(),
            read_only: false,
            trace: false,
        },
        environment: Environment {
            delete_empty: true,
            pq_precompiles: pq_active,
            prime_number: Some(0),
            ..Default::default()
        },
        gas_remaining: GAS_LIMIT,
        cumulative_gas: 0,
        state_used: 0,
    }
}

/// Compute the exact minimal EIP-2930 access list for a tx against `world`
/// (matching go-quai's `AccessListTracer` + `quai_createAccessList`).
fn compute_access_list(
    world: &World,
    ctx: &BlockContext,
    from: Address,
    to: Option<Address>,
    value: u128,
    gas: u64,
    data: &[u8],
) -> Vec<AccessTuple> {
    let active = message::precompiles_with_pq(LOCATION, ctx.environment.pq_precompiles);
    let mut list: Vec<AccessTuple> = Vec::new();
    for _ in 0..8 {
        let tracer = AccessListTracer::new(&list, from, to.unwrap_or([0u8; 20]), &active);
        let msg = Message {
            from,
            to,
            value: u128_to_word_bytes(value),
            gas,
            data: data.to_vec(),
            access_list: list.clone(),
        };
        let Applied::Done(executed) =
            message::apply(world, &ctx.vm, &ctx.environment, &msg, Some(tracer))
                .expect("access list trace apply")
        else {
            panic!("access list trace unexpectedly rejected");
        };
        let next = executed
            .tracer
            .expect("tracer returned")
            .access_list();
        if next == list {
            return next;
        }
        list = next;
    }
    list
}

fn static_call(
    world: &World,
    ctx: &BlockContext,
    from: Address,
    to: Address,
    data: Vec<u8>,
) -> Vec<u8> {
    let msg = Message {
        from,
        to: Some(to),
        value: [0u8; 32],
        gas: 2_000_000,
        data,
        access_list: vec![],
    };
    let Applied::Done(executed) =
        message::apply(world, &ctx.vm, &ctx.environment, &msg, None).expect("static call")
    else {
        panic!("static call rejected");
    };
    assert!(
        executed.error.is_none() && !executed.reverted,
        "static call failed: {:?}",
        executed.error
    );
    executed.return_data
}

struct TxRecord {
    label: &'static str,
    raw_proto: Vec<u8>,
    tx_hash: Hash,
    status: u64,
    gas_used: u64,
    cumulative_gas: u64,
    receipt_rlp: Vec<u8>,
    contract_address: Option<Address>,
    output: Vec<u8>,
}

struct BlockRecord {
    label: &'static str,
    fork: &'static str,
    height: u64,
    timestamp: u64,
    parent_state_size: u64,
    pq_precompiles_active: bool,
    txs: Vec<TxRecord>,
    receipt_root: Hash,
    evm_root: Hash,
    post_state_size: u64,
}

fn execute_block(
    label: &'static str,
    fork: &'static str,
    height: u64,
    timestamp: u64,
    forks: &ForkSchedule,
    world: &mut World,
    deployer_sk: &SigningKey,
    deployer_addr: Address,
    deployer_nonce: &mut u64,
    specs: Vec<(&'static str, Option<Address>, u128, u64, Vec<u8>)>,
) -> BlockRecord {
    let parent_state_size = world.account_count();
    let mut ctx = block_context(height, timestamp, parent_state_size, forks);
    world.begin_block();

    let mut records = Vec::with_capacity(specs.len());
    let mut receipts: Vec<Receipt> = Vec::with_capacity(specs.len());

    for (tx_label, to, value, gas, data) in specs {
        let al = compute_access_list(world, &ctx, deployer_addr, to, value, gas, &data);
        let raw_proto = sign_quai_tx(deployer_sk, *deployer_nonce, gas, to, value, data, al);
        *deployer_nonce += 1;

        let tx = Transaction::decode(&raw_proto).expect("decode signed tx");
        let applied = settlement::apply_quai(world, &tx, &mut ctx)
            .unwrap_or_else(|e| panic!("tx '{tx_label}' rejected at block {height}: {e:?}"));
        let receipt_rlp = applied.receipt.typed_rlp().expect("typed receipt rlp");
        records.push(TxRecord {
            label: tx_label,
            raw_proto,
            tx_hash: applied.id,
            status: applied.receipt.status,
            gas_used: applied.gas_used,
            cumulative_gas: applied.receipt.cumulative_gas_used,
            receipt_rlp,
            contract_address: applied.contract_address,
            output: applied.output,
        });
        receipts.push(applied.receipt);
    }

    world.finish_block().expect("finish_block");
    let receipt_root = receipts_root(&receipts).expect("receipts_root");
    let evm_root = world.root().expect("world.root");
    let post_state_size = world.account_count();

    BlockRecord {
        label,
        fork,
        height,
        timestamp,
        parent_state_size,
        pq_precompiles_active: forks.pq_precompiles_active(height),
        txs: records,
        receipt_root,
        evm_root,
        post_state_size,
    }
}

fn block_to_json(b: &BlockRecord) -> Value {
    json!({
        "label": b.label,
        "fork": b.fork,
        "height": b.height,
        "timestamp": b.timestamp,
        "parent_state_size": b.parent_state_size,
        "pq_precompiles_active": b.pq_precompiles_active,
        "receipt_root": encode_hex(&b.receipt_root),
        "evm_root": encode_hex(&b.evm_root),
        "post_state_size": b.post_state_size,
        "transactions": b.txs.iter().map(|t| json!({
            "label": t.label,
            "raw_proto_hex": encode_hex(&t.raw_proto),
            "tx_hash": encode_hex(&t.tx_hash),
            "status": t.status,
            "gas_used": t.gas_used,
            "cumulative_gas": t.cumulative_gas,
            "contract_address": t.contract_address.map(|a| encode_hex(&a)),
            "output_hex": encode_hex(&t.output),
            "receipt_rlp_hex": encode_hex(&t.receipt_rlp),
        })).collect::<Vec<_>>(),
    })
}

fn encode_vault_deploy(
    vault_init: &[u8],
    registry_addr: Address,
    owner_addr: Address,
    alg_id: u64,
    mode: u64,
    hybrid_mode: bool,
    slh_guardian_pk: Hash,
    recovery_delay: u64,
    mldsa_pk_bytes: &[u8],
) -> Vec<u8> {
    let mut data = vault_init.to_vec();
    data.extend_from_slice(&abi_word_addr(registry_addr));
    data.extend_from_slice(&abi_word_addr(owner_addr));
    data.extend_from_slice(&abi_word_u64(alg_id));
    data.extend_from_slice(&abi_word_u64(8 * 32));
    data.extend_from_slice(&abi_word_u64(mode));
    data.extend_from_slice(&abi_word_u64(u64::from(hybrid_mode)));
    data.extend_from_slice(&slh_guardian_pk);
    data.extend_from_slice(&abi_word_u64(recovery_delay));
    data.extend_from_slice(&abi_bytes_tail(mldsa_pk_bytes));
    data
}

fn encode_compute_digest_call(recipient: Address, value: u128, nonce: u64) -> Vec<u8> {
    let mut call = Vec::new();
    call.extend_from_slice(&selector("computeDigest(address,uint256,bytes,uint256)"));
    call.extend_from_slice(&abi_word_addr(recipient));
    call.extend_from_slice(&abi_word_u128(value));
    call.extend_from_slice(&abi_word_u64(4 * 32));
    call.extend_from_slice(&abi_word_u64(nonce));
    call.extend_from_slice(&abi_bytes_tail(&[]));
    call
}

fn encode_compute_retire_digest_call(nonce: u64) -> Vec<u8> {
    let mut call = Vec::new();
    call.extend_from_slice(&selector("computeRetireClassicalDigest(uint256)"));
    call.extend_from_slice(&abi_word_u64(nonce));
    call
}

fn encode_execute_sstore2(
    recipient: Address,
    value: u128,
    pq_sig: &[u8],
    v: u8,
    r: [u8; 32],
    s: [u8; 32],
) -> Vec<u8> {
    let empty_tail = abi_bytes_tail(&[]);
    let sig_tail = abi_bytes_tail(pq_sig);
    let data_offset = 7 * 32;
    let sig_offset = data_offset + empty_tail.len();

    let mut call = Vec::new();
    call.extend_from_slice(&selector(
        "executeSSTORE2PK(address,uint256,bytes,bytes,uint8,bytes32,bytes32)",
    ));
    call.extend_from_slice(&abi_word_addr(recipient));
    call.extend_from_slice(&abi_word_u128(value));
    call.extend_from_slice(&abi_word_u64(data_offset as u64));
    call.extend_from_slice(&abi_word_u64(sig_offset as u64));
    call.extend_from_slice(&abi_word_u64(u64::from(v)));
    call.extend_from_slice(&r);
    call.extend_from_slice(&s);
    call.extend_from_slice(&empty_tail);
    call.extend_from_slice(&sig_tail);
    call
}

fn encode_execute_calldata_pk(
    recipient: Address,
    value: u128,
    pq_pk: &[u8],
    pq_sig: &[u8],
    v: u8,
    r: [u8; 32],
    s: [u8; 32],
) -> Vec<u8> {
    let empty_tail = abi_bytes_tail(&[]);
    let pk_tail = abi_bytes_tail(pq_pk);
    let sig_tail = abi_bytes_tail(pq_sig);
    let data_offset = 8 * 32;
    let pk_offset = data_offset + empty_tail.len();
    let sig_offset = pk_offset + pk_tail.len();

    let mut call = Vec::new();
    call.extend_from_slice(&selector(
        "executeCalldataPK(address,uint256,bytes,bytes,bytes,uint8,bytes32,bytes32)",
    ));
    call.extend_from_slice(&abi_word_addr(recipient));
    call.extend_from_slice(&abi_word_u128(value));
    call.extend_from_slice(&abi_word_u64(data_offset as u64));
    call.extend_from_slice(&abi_word_u64(pk_offset as u64));
    call.extend_from_slice(&abi_word_u64(sig_offset as u64));
    call.extend_from_slice(&abi_word_u64(u64::from(v)));
    call.extend_from_slice(&r);
    call.extend_from_slice(&s);
    call.extend_from_slice(&empty_tail);
    call.extend_from_slice(&pk_tail);
    call.extend_from_slice(&sig_tail);
    call
}

fn encode_retire_sstore2(pq_sig: &[u8], v: u8, r: [u8; 32], s: [u8; 32]) -> Vec<u8> {
    let sig_tail = abi_bytes_tail(pq_sig);
    let mut call = Vec::new();
    call.extend_from_slice(&selector("retireClassicalAuthority(bytes,uint8,bytes32,bytes32)"));
    call.extend_from_slice(&abi_word_u64(4 * 32));
    call.extend_from_slice(&abi_word_u64(u64::from(v)));
    call.extend_from_slice(&r);
    call.extend_from_slice(&s);
    call.extend_from_slice(&sig_tail);
    call
}

fn encode_retire_calldata_pk(
    pq_pk: &[u8],
    pq_sig: &[u8],
    v: u8,
    r: [u8; 32],
    s: [u8; 32],
) -> Vec<u8> {
    let pk_tail = abi_bytes_tail(pq_pk);
    let sig_tail = abi_bytes_tail(pq_sig);
    let pk_offset = 5 * 32;
    let sig_offset = pk_offset + pk_tail.len();
    let mut call = Vec::new();
    call.extend_from_slice(&selector(
        "retireClassicalAuthorityCalldataPK(bytes,bytes,uint8,bytes32,bytes32)",
    ));
    call.extend_from_slice(&abi_word_u64(pk_offset as u64));
    call.extend_from_slice(&abi_word_u64(sig_offset as u64));
    call.extend_from_slice(&abi_word_u64(u64::from(v)));
    call.extend_from_slice(&r);
    call.extend_from_slice(&s);
    call.extend_from_slice(&pk_tail);
    call.extend_from_slice(&sig_tail);
    call
}

fn encode_compute_dual_pq_digest_call(recipient: Address, value: u128, nonce: u64) -> Vec<u8> {
    let mut call = Vec::new();
    call.extend_from_slice(&selector("computeDualPQDigest(address,uint256,bytes,uint256)"));
    call.extend_from_slice(&abi_word_addr(recipient));
    call.extend_from_slice(&abi_word_u128(value));
    call.extend_from_slice(&abi_word_u64(4 * 32));
    call.extend_from_slice(&abi_word_u64(nonce));
    call.extend_from_slice(&abi_bytes_tail(&[]));
    call
}

fn encode_compute_dual_pq_policy_digest_call(
    enabled: bool,
    threshold_wei: u128,
    nonce: u64,
) -> Vec<u8> {
    let mut call = Vec::new();
    call.extend_from_slice(&selector("computeDualPqPolicyDigest(bool,uint256,uint256)"));
    call.extend_from_slice(&abi_word_u64(u64::from(enabled)));
    call.extend_from_slice(&abi_word_u128(threshold_wei));
    call.extend_from_slice(&abi_word_u64(nonce));
    call
}

fn encode_configure_dual_pq_policy(
    enabled: bool,
    threshold_wei: u128,
    primary_sig: &[u8],
    slh_sig: &[u8],
    v: u8,
    r: [u8; 32],
    s: [u8; 32],
) -> Vec<u8> {
    let primary_tail = abi_bytes_tail(primary_sig);
    let slh_tail = abi_bytes_tail(slh_sig);
    let primary_offset = 7 * 32;
    let slh_offset = primary_offset + primary_tail.len();
    let mut call = Vec::new();
    call.extend_from_slice(&selector(
        "configureDualPqPolicy(bool,uint256,bytes,bytes,uint8,bytes32,bytes32)",
    ));
    call.extend_from_slice(&abi_word_u64(u64::from(enabled)));
    call.extend_from_slice(&abi_word_u128(threshold_wei));
    call.extend_from_slice(&abi_word_u64(primary_offset as u64));
    call.extend_from_slice(&abi_word_u64(slh_offset as u64));
    call.extend_from_slice(&abi_word_u64(u64::from(v)));
    call.extend_from_slice(&r);
    call.extend_from_slice(&s);
    call.extend_from_slice(&primary_tail);
    call.extend_from_slice(&slh_tail);
    call
}

fn encode_execute_dual_pq_sstore2(
    recipient: Address,
    value: u128,
    primary_sig: &[u8],
    slh_sig: &[u8],
    v: u8,
    r: [u8; 32],
    s: [u8; 32],
) -> Vec<u8> {
    let empty_tail = abi_bytes_tail(&[]);
    let primary_tail = abi_bytes_tail(primary_sig);
    let slh_tail = abi_bytes_tail(slh_sig);
    let data_offset = 8 * 32;
    let primary_offset = data_offset + empty_tail.len();
    let slh_offset = primary_offset + primary_tail.len();
    let mut call = Vec::new();
    call.extend_from_slice(&selector(
        "executeDualPQSSTORE2PK(address,uint256,bytes,bytes,bytes,uint8,bytes32,bytes32)",
    ));
    call.extend_from_slice(&abi_word_addr(recipient));
    call.extend_from_slice(&abi_word_u128(value));
    call.extend_from_slice(&abi_word_u64(data_offset as u64));
    call.extend_from_slice(&abi_word_u64(primary_offset as u64));
    call.extend_from_slice(&abi_word_u64(slh_offset as u64));
    call.extend_from_slice(&abi_word_u64(u64::from(v)));
    call.extend_from_slice(&r);
    call.extend_from_slice(&s);
    call.extend_from_slice(&empty_tail);
    call.extend_from_slice(&primary_tail);
    call.extend_from_slice(&slh_tail);
    call
}

fn deterministic_slhdsa_128s(label: &[u8]) -> (SlhSigningKey<Shake128s>, Hash) {
    let mut s1 = label.to_vec();
    s1.extend_from_slice(b"-sk");
    let mut s2 = label.to_vec();
    s2.extend_from_slice(b"-pk");
    let h1 = keccak(&s1);
    let h2 = keccak(&s2);
    let sk = SlhSigningKey::<Shake128s>::slh_keygen_internal(&h1[..16], &h1[16..32], &h2[..16]);
    let pk_bytes = sk.as_ref().to_bytes();
    let mut pk = [0u8; 32];
    pk.copy_from_slice(pk_bytes.as_slice());
    (sk, pk)
}

fn sign_slhdsa_128s(sk: &SlhSigningKey<Shake128s>, digest: &Hash) -> Vec<u8> {
    let sig = sk
        .try_sign_with_context(digest, &[], None)
        .expect("deterministic SLH-DSA-SHAKE-128s sign");
    sig.to_bytes().as_slice().to_vec()
}

#[test]
fn qip_a_two_client_activation_and_reorg_parity() {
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

    // Private activation schedule: QIP-A activates at height 5 (colosseum remains u64::MAX).
    let forks = ForkSchedule {
        pq_precompiles: ACTIVATION_HEIGHT,
        ..FORKS
    };
    assert!(!FORKS.pq_precompiles_active(ACTIVATION_HEIGHT));
    assert!(!forks.pq_precompiles_active(3));
    assert!(!forks.pq_precompiles_active(4));
    assert!(forks.pq_precompiles_active(5));

    // Deterministic accounts in Cyprus-1 [0, 0] Quai ledger.
    let (deployer_sk, deployer_addr) = grind_local_ecdsa_key(b"qip-a-two-client-deployer");
    let (owner_sk, owner_addr) = grind_local_ecdsa_key(b"qip-a-two-client-owner");
    let (_recip_a_sk, recipient_a) = grind_local_ecdsa_key(b"qip-a-two-client-recipient-a");
    let (_recip_b_sk, recipient_b) = grind_local_ecdsa_key(b"qip-a-two-client-recipient-b");
    let (_recip_slh_sk, recipient_slh) = grind_local_ecdsa_key(b"qip-a-two-client-recipient-slh");
    let (_recip_87_sk, recipient_mldsa87) =
        grind_local_ecdsa_key(b"qip-a-two-client-recipient-mldsa87");

    // Deterministic NIST FIPS 204 ML-DSA-44 keypair (1,312 B pk, 2,420 B sig).
    let mldsa_seed = keccak(b"qip-a-two-client-mldsa44-seed");
    let (mldsa_pk, mldsa_sk) = ml_dsa_44::KG::keygen_from_seed(&mldsa_seed);
    let mldsa_pk_bytes = mldsa_pk.into_bytes();

    // Deterministic NIST FIPS 204 ML-DSA-87 keypair (2,592 B pk, 4,627 B sig, CNSA 2.0 Level 5).
    let mldsa87_seed = keccak(b"qip-20-two-client-mldsa87-seed-v2");
    let (mldsa87_pk, mldsa87_sk) = ml_dsa_87::KG::keygen_from_seed(&mldsa87_seed);
    let mldsa87_pk_bytes = mldsa87_pk.into_bytes();

    // Deterministic NIST FIPS 205 SLH-DSA-SHAKE-128s keypairs (32 B pk, 7,856 B sig):
    // 1. Guardian / dual-PQ co-signer key
    // 2. Primary hash-only treasury spending key (zero lattice dependence)
    let (slh_guardian_sk, slh_guardian_pk) =
        deterministic_slhdsa_128s(b"qip-a-two-client-slh-guardian");
    let (slh_primary_sk, slh_primary_pk) =
        deterministic_slhdsa_128s(b"qip-a-two-client-slh-primary");

    // Direct 3,764 B input for 0x0100 VERIFY_MLDSA44 pre-activation vs activation check.
    let probe_msg = keccak(b"qip-a-activation-boundary-probe");
    let probe_sig = mldsa_sk.try_sign_with_seed(&[0u8; 32], &probe_msg, &[]).unwrap();
    let mut probe_input = Vec::with_capacity(32 + 1312 + 2420);
    probe_input.extend_from_slice(&probe_msg);
    probe_input.extend_from_slice(&mldsa_pk_bytes);
    probe_input.extend_from_slice(&probe_sig);
    assert_eq!(probe_input.len(), 3764);

    // Genesis state: fund deployer with 1,000 QUAI.
    let genesis_balance = 1_000 * ONE_QUAI;
    let mut world = World::default();
    world.begin_block();
    world
        .insert(
            deployer_addr,
            Account {
                balance: word_u128(genesis_balance),
                ..Default::default()
            },
        )
        .unwrap();
    world.finish_block().unwrap();
    let genesis_evm_root = world.root().unwrap();
    let genesis_state_size = world.account_count();
    assert_eq!(genesis_state_size, 1);

    let mut deployer_nonce = 0u64;

    // =========================================================================
    // COMMON PREFIX — BLOCK 3 (pre-activation, height 3 < 5)
    // =========================================================================
    let b3 = execute_block(
        "block_3_pre_activation_probe",
        "common",
        3,
        BASE_TIMESTAMP + 3 * 5,
        &forks,
        &mut world,
        &deployer_sk,
        deployer_addr,
        &mut deployer_nonce,
        vec![(
            "pre_activation_mldsa44_call",
            Some(PRECOMPILE_MLDSA44),
            0,
            500_000,
            probe_input.clone(),
        )],
    );
    assert_eq!(b3.txs[0].status, 1);
    assert!(
        b3.txs[0].output.is_empty(),
        "pre-activation 0x0100 must behave as empty account"
    );

    // =========================================================================
    // COMMON PREFIX — BLOCK 4 (pre-activation common ancestor, height 4 < 5)
    // =========================================================================
    let b4 = execute_block(
        "block_4_pre_activation_registry_deploy",
        "common",
        4,
        BASE_TIMESTAMP + 4 * 5,
        &forks,
        &mut world,
        &deployer_sk,
        deployer_addr,
        &mut deployer_nonce,
        vec![(
            "deploy_immutable_registry",
            None,
            0,
            5_000_000,
            registry_init,
        )],
    );
    assert_eq!(b4.txs[0].status, 1);
    let registry_addr = b4.txs[0]
        .contract_address
        .expect("registry contract address");

    // Save exact pre-activation Block 4 snapshot for reorg across height 5!
    let reorg_anchor_world = world.clone();
    let reorg_anchor_nonce = deployer_nonce;
    let reorg_anchor_root = b4.evm_root;

    // =========================================================================
    // FORK A — BLOCK 5 (activation height = 5): probe active + deploy SSTORE2 vault
    // =========================================================================
    let vault_a_deploy = encode_vault_deploy(
        &vault_init,
        registry_addr,
        owner_addr,
        1, // ALG_MLDSA_44
        1, // KeyStorageMode.SSTORE2Code
        true,
        slh_guardian_pk,
        3 * 86_400,
        &mldsa_pk_bytes,
    );
    let b5a = execute_block(
        "fork_a_block_5_activation_and_sstore2_vault_deploy",
        "fork_a",
        5,
        BASE_TIMESTAMP + 5 * 5,
        &forks,
        &mut world,
        &deployer_sk,
        deployer_addr,
        &mut deployer_nonce,
        vec![
            (
                "post_activation_mldsa44_call",
                Some(PRECOMPILE_MLDSA44),
                0,
                500_000,
                probe_input,
            ),
            (
                "deploy_sstore2_hybrid_vault",
                None,
                5 * ONE_QUAI,
                6_000_000,
                vault_a_deploy,
            ),
        ],
    );
    assert_eq!(b5a.txs[0].status, 1);
    let mut expected_one = [0u8; 32];
    expected_one[31] = 1;
    assert_eq!(
        b5a.txs[0].output, expected_one,
        "post-activation 0x0100 must return 0x00..01"
    );
    let expected_new_acct_gas =
        evm::state_gas::scaled(Word::from_u64(b5a.parent_state_size), Word::ZERO, 25_000);
    assert_eq!(
        b5a.txs[0].gas_used - b3.txs[0].gas_used,
        12_000 + expected_new_acct_gas,
        "exact 12,000 VERIFY_MLDSA44 + CallNewAccountGas(parent_state_size) delta for top-level CALL"
    );
    assert_eq!(b5a.txs[1].status, 1);
    let vault_a = b5a.txs[1]
        .contract_address
        .expect("vault A contract address");

    // =========================================================================
    // FORK A — BLOCK 6: live Hybrid (ECDSA + ML-DSA-44) spend + forged PQ revert
    // =========================================================================
    let ctx6 = block_context(6, BASE_TIMESTAMP + 6 * 5, world.account_count(), &forks);
    let digest6_raw = static_call(
        &world,
        &ctx6,
        deployer_addr,
        vault_a,
        encode_compute_digest_call(recipient_a, ONE_QUAI, 0),
    );
    let digest6: Hash = digest6_raw.try_into().unwrap();
    let (v6, r6, s6) = sign_ecdsa_digest(&owner_sk, &digest6);
    let pq_sig6 = mldsa_sk.try_sign_with_seed(&[0u8; 32], &digest6, &[]).unwrap();
    let valid_spend_a0 = encode_execute_sstore2(recipient_a, ONE_QUAI, &pq_sig6, v6, r6, s6);

    // Forged spend targeting nonce 1 (after tx 6.0 succeeds): valid ECDSA, 1-bit flipped ML-DSA-44.
    let digest6_bad_raw = static_call(
        &world,
        &ctx6,
        deployer_addr,
        vault_a,
        encode_compute_digest_call(recipient_a, ONE_QUAI, 1),
    );
    let digest6_bad: Hash = digest6_bad_raw.try_into().unwrap();
    let (vb, rb, sb) = sign_ecdsa_digest(&owner_sk, &digest6_bad);
    let mut forged_sig = mldsa_sk
        .try_sign_with_seed(&[0u8; 32], &digest6_bad, &[])
        .unwrap();
    forged_sig[42] ^= 0x01;
    let forged_spend_a = encode_execute_sstore2(recipient_a, ONE_QUAI, &forged_sig, vb, rb, sb);

    let b6a = execute_block(
        "fork_a_block_6_hybrid_spend_and_forged_pq_revert",
        "fork_a",
        6,
        BASE_TIMESTAMP + 6 * 5,
        &forks,
        &mut world,
        &deployer_sk,
        deployer_addr,
        &mut deployer_nonce,
        vec![
            (
                "sstore2_hybrid_spend_1_quai",
                Some(vault_a),
                0,
                500_000,
                valid_spend_a0,
            ),
            (
                "sstore2_forged_pq_sig_reverts",
                Some(vault_a),
                0,
                500_000,
                forged_spend_a,
            ),
        ],
    );
    assert_eq!(b6a.txs[0].status, 1, "valid hybrid spend must succeed");
    assert_eq!(b6a.txs[1].status, 0, "forged PQ signature must revert");
    assert_eq!(
        world.account(&recipient_a).unwrap().unwrap().balance,
        word_u128(ONE_QUAI)
    );
    assert_eq!(
        world.account(&vault_a).unwrap().unwrap().balance,
        word_u128(4 * ONE_QUAI)
    );

    // =========================================================================
    // FORK A — BLOCK 7: permanent classical authority retirement + PQ-only spend
    // =========================================================================
    let ctx7 = block_context(7, BASE_TIMESTAMP + 7 * 5, world.account_count(), &forks);
    let retire_digest_a: Hash = static_call(
        &world,
        &ctx7,
        deployer_addr,
        vault_a,
        encode_compute_retire_digest_call(1),
    )
    .try_into()
    .unwrap();
    let (vr, rr, sr) = sign_ecdsa_digest(&owner_sk, &retire_digest_a);
    let pq_sig_retire_a = mldsa_sk
        .try_sign_with_seed(&[0u8; 32], &retire_digest_a, &[])
        .unwrap();
    let retire_a_call = encode_retire_sstore2(&pq_sig_retire_a, vr, rr, sr);

    // PQ-only spend (nonce = 2, zero ECDSA v=0, r=0, s=0) on exact same vault address!
    let pq_only_digest_a: Hash = static_call(
        &world,
        &ctx7,
        deployer_addr,
        vault_a,
        encode_compute_digest_call(recipient_a, ONE_QUAI, 2),
    )
    .try_into()
    .unwrap();
    let pq_sig_only_a = mldsa_sk
        .try_sign_with_seed(&[0u8; 32], &pq_only_digest_a, &[])
        .unwrap();
    let pq_only_spend_a =
        encode_execute_sstore2(recipient_a, ONE_QUAI, &pq_sig_only_a, 0, [0; 32], [0; 32]);

    let b7a = execute_block(
        "fork_a_block_7_retire_classical_and_pq_only_spend",
        "fork_a",
        7,
        BASE_TIMESTAMP + 7 * 5,
        &forks,
        &mut world,
        &deployer_sk,
        deployer_addr,
        &mut deployer_nonce,
        vec![
            (
                "sstore2_retire_classical_authority",
                Some(vault_a),
                0,
                500_000,
                retire_a_call,
            ),
            (
                "sstore2_pq_only_spend_1_quai",
                Some(vault_a),
                0,
                500_000,
                pq_only_spend_a,
            ),
        ],
    );
    assert_eq!(b7a.txs[0].status, 1, "retireClassicalAuthority must succeed");
    assert_eq!(b7a.txs[1].status, 1, "PQ-only spend must succeed after retirement");
    assert_eq!(
        world.account(&recipient_a).unwrap().unwrap().balance,
        word_u128(2 * ONE_QUAI)
    );
    assert_eq!(
        world.account(&vault_a).unwrap().unwrap().balance,
        word_u128(3 * ONE_QUAI)
    );

    // =========================================================================
    // FORK A — BLOCK 8: Dual-PQ (ML-DSA-44 + SLH-DSA-128s) policy, rejection, & spend
    // =========================================================================
    let ctx8 = block_context(8, BASE_TIMESTAMP + 8 * 5, world.account_count(), &forks);
    // 8.0: Enable dual-PQ policy with threshold = 1 QUAI (post-retirement, zero ECDSA,
    //      authorized by BOTH ML-DSA-44 AND real NIST FIPS 205 SLH-DSA-SHAKE-128s).
    let pol_digest_a: Hash = static_call(
        &world,
        &ctx8,
        deployer_addr,
        vault_a,
        encode_compute_dual_pq_policy_digest_call(true, ONE_QUAI, 3),
    )
    .try_into()
    .unwrap();
    let pol_mldsa_sig = mldsa_sk
        .try_sign_with_seed(&[0u8; 32], &pol_digest_a, &[])
        .unwrap();
    let pol_slh_sig = sign_slhdsa_128s(&slh_guardian_sk, &pol_digest_a);
    let configure_dual_a = encode_configure_dual_pq_policy(
        true,
        ONE_QUAI,
        &pol_mldsa_sig,
        &pol_slh_sig,
        0,
        [0; 32],
        [0; 32],
    );

    // 8.1: Attempt single-PQ executeSSTORE2PK of 1 QUAI (>= threshold) -> MUST REVERT (DualPQRequired)
    let single_blocked_digest: Hash = static_call(
        &world,
        &ctx8,
        deployer_addr,
        vault_a,
        encode_compute_digest_call(recipient_a, ONE_QUAI, 4),
    )
    .try_into()
    .unwrap();
    let single_blocked_sig = mldsa_sk
        .try_sign_with_seed(&[0u8; 32], &single_blocked_digest, &[])
        .unwrap();
    let single_blocked_call =
        encode_execute_sstore2(recipient_a, ONE_QUAI, &single_blocked_sig, 0, [0; 32], [0; 32]);

    // 8.2: Dual-PQ spend with valid ML-DSA-44 + 1-bit flipped SLH-DSA-128s -> MUST REVERT
    let dual_digest_a: Hash = static_call(
        &world,
        &ctx8,
        deployer_addr,
        vault_a,
        encode_compute_dual_pq_digest_call(recipient_a, ONE_QUAI, 4),
    )
    .try_into()
    .unwrap();
    let dual_mldsa_sig = mldsa_sk
        .try_sign_with_seed(&[0u8; 32], &dual_digest_a, &[])
        .unwrap();
    let dual_slh_sig = sign_slhdsa_128s(&slh_guardian_sk, &dual_digest_a);
    let mut forged_dual_slh_sig = dual_slh_sig.clone();
    forged_dual_slh_sig[100] ^= 0x01;
    let forged_dual_call = encode_execute_dual_pq_sstore2(
        recipient_a,
        ONE_QUAI,
        &dual_mldsa_sig,
        &forged_dual_slh_sig,
        0,
        [0; 32],
        [0; 32],
    );

    // 8.3: Valid Dual-PQ (ML-DSA-44 + SLH-DSA-SHAKE-128s) 1 QUAI spend -> SUCCEEDS (0x0100 + 0x0102)!
    let valid_dual_call = encode_execute_dual_pq_sstore2(
        recipient_a,
        ONE_QUAI,
        &dual_mldsa_sig,
        &dual_slh_sig,
        0,
        [0; 32],
        [0; 32],
    );

    let b8a = execute_block(
        "fork_a_block_8_dual_pq_policy_and_mldsa_plus_slhdsa_spend",
        "fork_a",
        8,
        BASE_TIMESTAMP + 8 * 5,
        &forks,
        &mut world,
        &deployer_sk,
        deployer_addr,
        &mut deployer_nonce,
        vec![
            (
                "sstore2_configure_dual_pq_policy",
                Some(vault_a),
                0,
                1_000_000,
                configure_dual_a,
            ),
            (
                "sstore2_single_pq_blocked_by_dual_policy",
                Some(vault_a),
                0,
                500_000,
                single_blocked_call,
            ),
            (
                "sstore2_dual_pq_forged_slhdsa_reverts",
                Some(vault_a),
                0,
                1_000_000,
                forged_dual_call,
            ),
            (
                "sstore2_dual_pq_mldsa44_slhdsa128s_spend",
                Some(vault_a),
                0,
                1_000_000,
                valid_dual_call,
            ),
        ],
    );
    assert_eq!(b8a.txs[0].status, 1, "configureDualPqPolicy must succeed");
    assert_eq!(b8a.txs[1].status, 0, "single-PQ spend >= threshold must revert");
    assert_eq!(b8a.txs[2].status, 0, "forged SLH-DSA-128s guardian sig must revert");
    assert_eq!(b8a.txs[3].status, 1, "valid dual-PQ (ML-DSA-44 + SLH-DSA-128s) spend must succeed");
    assert_eq!(
        world.account(&recipient_a).unwrap().unwrap().balance,
        word_u128(3 * ONE_QUAI)
    );
    assert_eq!(
        world.account(&vault_a).unwrap().unwrap().balance,
        word_u128(2 * ONE_QUAI)
    );

    // =========================================================================
    // FORK A — BLOCK 9: CNSA 2.0 Level-5 ML-DSA-87 (0x0103) direct call + SSTORE2 vault lifecycle
    // =========================================================================
    let probe87_msg = keccak(b"qip-20-mldsa87-cnsa20-direct-probe");
    let probe87_sig = mldsa87_sk
        .try_sign_with_seed(&[0u8; 32], &probe87_msg, &[])
        .unwrap();
    let mut probe87_input = Vec::with_capacity(32 + 2592 + 4627);
    probe87_input.extend_from_slice(&probe87_msg);
    probe87_input.extend_from_slice(&mldsa87_pk_bytes);
    probe87_input.extend_from_slice(&probe87_sig);
    assert_eq!(probe87_input.len(), 7251);

    let vault_87_deploy = encode_vault_deploy(
        &vault_init,
        registry_addr,
        owner_addr,
        4, // ALG_MLDSA_87 (0x0103, CNSA 2.0 Level 5)
        1, // KeyStorageMode.SSTORE2Code
        true,
        slh_guardian_pk,
        3 * 86_400,
        &mldsa87_pk_bytes,
    );
    let b9a_deploy = execute_block(
        "fork_a_block_9_mldsa87_cnsa20_probe_and_sstore2_vault_deploy",
        "fork_a",
        9,
        BASE_TIMESTAMP + 9 * 5,
        &forks,
        &mut world,
        &deployer_sk,
        deployer_addr,
        &mut deployer_nonce,
        vec![
            (
                "direct_mldsa87_0x0103_call",
                Some(PRECOMPILE_MLDSA87),
                0,
                500_000,
                probe87_input,
            ),
            (
                "deploy_mldsa87_sstore2_cnsa20_vault",
                None,
                4 * ONE_QUAI,
                10_500_000,
                vault_87_deploy,
            ),
        ],
    );
    assert_eq!(b9a_deploy.txs[0].status, 1);
    assert_eq!(
        b9a_deploy.txs[0].output, expected_one,
        "post-activation 0x0103 VERIFY_MLDSA87 must return 0x00..01"
    );
    assert_eq!(
        b9a_deploy.txs[1].status,
        1,
        "ML-DSA-87 vault deploy failed: gas_used={} output={}",
        b9a_deploy.txs[1].gas_used,
        encode_hex(&b9a_deploy.txs[1].output)
    );
    let vault_mldsa87 = b9a_deploy.txs[1]
        .contract_address
        .expect("vault ML-DSA-87 contract address");

    // Block 10 (Fork A): Hybrid ML-DSA-87 spend, forged 1-bit-flipped ML-DSA-87 revert,
    // permanent classical retirement, and PQ-only ML-DSA-87 spend.
    let ctx10a = block_context(10, BASE_TIMESTAMP + 10 * 5, world.account_count(), &forks);
    let d87_0: Hash = static_call(
        &world,
        &ctx10a,
        deployer_addr,
        vault_mldsa87,
        encode_compute_digest_call(recipient_mldsa87, ONE_QUAI, 0),
    )
    .try_into()
    .unwrap();
    let (v87_0, r87_0, s87_0) = sign_ecdsa_digest(&owner_sk, &d87_0);
    let sig87_0 = mldsa87_sk
        .try_sign_with_seed(&[0u8; 32], &d87_0, &[])
        .unwrap();
    let spend87_hybrid = encode_execute_sstore2(recipient_mldsa87, ONE_QUAI, &sig87_0, v87_0, r87_0, s87_0);

    let d87_bad: Hash = static_call(
        &world,
        &ctx10a,
        deployer_addr,
        vault_mldsa87,
        encode_compute_digest_call(recipient_mldsa87, ONE_QUAI, 1),
    )
    .try_into()
    .unwrap();
    let (v87_b, r87_b, s87_b) = sign_ecdsa_digest(&owner_sk, &d87_bad);
    let mut sig87_forged = mldsa87_sk
        .try_sign_with_seed(&[0u8; 32], &d87_bad, &[])
        .unwrap();
    sig87_forged[128] ^= 0x01;
    let spend87_forged =
        encode_execute_sstore2(recipient_mldsa87, ONE_QUAI, &sig87_forged, v87_b, r87_b, s87_b);

    let d87_ret: Hash = static_call(
        &world,
        &ctx10a,
        deployer_addr,
        vault_mldsa87,
        encode_compute_retire_digest_call(1),
    )
    .try_into()
    .unwrap();
    let (v87_r, r87_r, s87_r) = sign_ecdsa_digest(&owner_sk, &d87_ret);
    let sig87_ret = mldsa87_sk
        .try_sign_with_seed(&[0u8; 32], &d87_ret, &[])
        .unwrap();
    let retire87 = encode_retire_sstore2(&sig87_ret, v87_r, r87_r, s87_r);

    let d87_2: Hash = static_call(
        &world,
        &ctx10a,
        deployer_addr,
        vault_mldsa87,
        encode_compute_digest_call(recipient_mldsa87, ONE_QUAI, 2),
    )
    .try_into()
    .unwrap();
    let sig87_2 = mldsa87_sk
        .try_sign_with_seed(&[0u8; 32], &d87_2, &[])
        .unwrap();
    let spend87_pq_only =
        encode_execute_sstore2(recipient_mldsa87, ONE_QUAI, &sig87_2, 0, [0; 32], [0; 32]);

    let b10a = execute_block(
        "fork_a_block_10_mldsa87_hybrid_forged_retire_and_pq_only",
        "fork_a",
        10,
        BASE_TIMESTAMP + 10 * 5,
        &forks,
        &mut world,
        &deployer_sk,
        deployer_addr,
        &mut deployer_nonce,
        vec![
            (
                "mldsa87_sstore2_hybrid_spend_1_quai",
                Some(vault_mldsa87),
                0,
                600_000,
                spend87_hybrid,
            ),
            (
                "mldsa87_sstore2_forged_sig_reverts",
                Some(vault_mldsa87),
                0,
                600_000,
                spend87_forged,
            ),
            (
                "mldsa87_sstore2_retire_classical",
                Some(vault_mldsa87),
                0,
                600_000,
                retire87,
            ),
            (
                "mldsa87_sstore2_pq_only_spend_1_quai",
                Some(vault_mldsa87),
                0,
                600_000,
                spend87_pq_only,
            ),
        ],
    );
    assert_eq!(b10a.txs[0].status, 1, "ML-DSA-87 hybrid spend must succeed");
    assert_eq!(b10a.txs[1].status, 0, "forged ML-DSA-87 sig must revert");
    assert_eq!(b10a.txs[2].status, 1, "ML-DSA-87 classical retirement must succeed");
    assert_eq!(b10a.txs[3].status, 1, "ML-DSA-87 PQ-only spend must succeed");
    assert_eq!(
        world.account(&recipient_mldsa87).unwrap().unwrap().balance,
        word_u128(2 * ONE_QUAI)
    );
    assert_eq!(
        world.account(&vault_mldsa87).unwrap().unwrap().balance,
        word_u128(2 * ONE_QUAI)
    );

    // =========================================================================
    // REORG BACK ACROSS ACTIVATION BOUNDARY (height 8 -> height 4)
    // =========================================================================
    let mut world_b = reorg_anchor_world;
    let mut nonce_b = reorg_anchor_nonce;
    assert_eq!(world_b.root().unwrap(), reorg_anchor_root);
    assert!(world_b.account(&vault_a).unwrap().is_none());
    assert!(world_b.account(&recipient_a).unwrap().is_none());

    // =========================================================================
    // FORK B — BLOCK 5': CalldataHashOnly vault deploy + Hybrid executeCalldataPK
    // =========================================================================
    let vault_b_deploy = encode_vault_deploy(
        &vault_init,
        registry_addr,
        owner_addr,
        1, // ALG_MLDSA_44
        0, // KeyStorageMode.CalldataHashOnly
        true,
        slh_guardian_pk,
        3 * 86_400,
        &mldsa_pk_bytes,
    );
    let b5b_deploy = execute_block(
        "fork_b_block_5_calldata_pk_vault_deploy",
        "fork_b",
        5,
        BASE_TIMESTAMP + 5 * 5 + 1,
        &forks,
        &mut world_b,
        &deployer_sk,
        deployer_addr,
        &mut nonce_b,
        vec![(
            "deploy_calldata_pk_hybrid_vault",
            None,
            4 * ONE_QUAI,
            6_000_000,
            vault_b_deploy,
        )],
    );
    assert_eq!(b5b_deploy.txs[0].status, 1);
    let vault_b = b5b_deploy.txs[0]
        .contract_address
        .expect("vault B contract address");
    assert_ne!(vault_b, vault_a, "Fork B deploys distinct CalldataPK vault");

    // =========================================================================
    // FORK B — BLOCK 6': Hybrid executeCalldataPK + retireClassicalAuthorityCalldataPK + PQ-only
    // =========================================================================
    let ctx6b = block_context(6, BASE_TIMESTAMP + 6 * 5 + 1, world_b.account_count(), &forks);
    let digest_b0: Hash = static_call(
        &world_b,
        &ctx6b,
        deployer_addr,
        vault_b,
        encode_compute_digest_call(recipient_b, ONE_QUAI, 0),
    )
    .try_into()
    .unwrap();
    let (vb0, rb0, sb0) = sign_ecdsa_digest(&owner_sk, &digest_b0);
    let pq_sig_b0 = mldsa_sk
        .try_sign_with_seed(&[0u8; 32], &digest_b0, &[])
        .unwrap();
    let spend_b0 = encode_execute_calldata_pk(
        recipient_b,
        ONE_QUAI,
        &mldsa_pk_bytes,
        &pq_sig_b0,
        vb0,
        rb0,
        sb0,
    );

    let retire_digest_b: Hash = static_call(
        &world_b,
        &ctx6b,
        deployer_addr,
        vault_b,
        encode_compute_retire_digest_call(1),
    )
    .try_into()
    .unwrap();
    let (vbr, rbr, sbr) = sign_ecdsa_digest(&owner_sk, &retire_digest_b);
    let pq_sig_retire_b = mldsa_sk
        .try_sign_with_seed(&[0u8; 32], &retire_digest_b, &[])
        .unwrap();
    let retire_b = encode_retire_calldata_pk(&mldsa_pk_bytes, &pq_sig_retire_b, vbr, rbr, sbr);

    let digest_b2: Hash = static_call(
        &world_b,
        &ctx6b,
        deployer_addr,
        vault_b,
        encode_compute_digest_call(recipient_b, ONE_QUAI, 2),
    )
    .try_into()
    .unwrap();
    let pq_sig_b2 = mldsa_sk
        .try_sign_with_seed(&[0u8; 32], &digest_b2, &[])
        .unwrap();
    let spend_b2 = encode_execute_calldata_pk(
        recipient_b,
        ONE_QUAI,
        &mldsa_pk_bytes,
        &pq_sig_b2,
        0,
        [0; 32],
        [0; 32],
    );

    let b6b = execute_block(
        "fork_b_block_6_calldata_pk_spend_retire_and_pq_only",
        "fork_b",
        6,
        BASE_TIMESTAMP + 6 * 5 + 1,
        &forks,
        &mut world_b,
        &deployer_sk,
        deployer_addr,
        &mut nonce_b,
        vec![
            (
                "calldata_pk_hybrid_spend_1_quai",
                Some(vault_b),
                0,
                500_000,
                spend_b0,
            ),
            (
                "calldata_pk_retire_classical_authority",
                Some(vault_b),
                0,
                500_000,
                retire_b,
            ),
            (
                "calldata_pk_pq_only_spend_1_quai",
                Some(vault_b),
                0,
                500_000,
                spend_b2,
            ),
        ],
    );
    assert_eq!(b6b.txs[0].status, 1);
    assert_eq!(b6b.txs[1].status, 1);
    assert_eq!(b6b.txs[2].status, 1);
    assert_eq!(
        world_b.account(&recipient_b).unwrap().unwrap().balance,
        word_u128(2 * ONE_QUAI)
    );
    assert_eq!(
        world_b.account(&vault_b).unwrap().unwrap().balance,
        word_u128(2 * ONE_QUAI)
    );
    assert_ne!(b6b.evm_root, b6a.evm_root, "Fork A and Fork B state roots diverge");

    // =========================================================================
    // FORK B — BLOCK 7': Primary SLH-DSA-128s Hash-Only Treasury (zero lattice!)
    // =========================================================================
    let vault_slh_deploy = encode_vault_deploy(
        &vault_init,
        registry_addr,
        owner_addr,
        3, // ALG_SLHDSA_128S (0x0102) as PRIMARY spending key!
        0, // KeyStorageMode.CalldataHashOnly (optimal for 32 B pk)
        true,
        slh_guardian_pk,
        3 * 86_400,
        &slh_primary_pk,
    );
    let b7b_deploy = execute_block(
        "fork_b_block_7_primary_slhdsa128s_treasury_deploy",
        "fork_b",
        7,
        BASE_TIMESTAMP + 7 * 5 + 1,
        &forks,
        &mut world_b,
        &deployer_sk,
        deployer_addr,
        &mut nonce_b,
        vec![(
            "deploy_primary_slhdsa128s_treasury_vault",
            None,
            4 * ONE_QUAI,
            6_000_000,
            vault_slh_deploy,
        )],
    );
    assert_eq!(b7b_deploy.txs[0].status, 1);
    let vault_slh = b7b_deploy.txs[0]
        .contract_address
        .expect("primary SLH-DSA vault contract address");

    // Block 8': Hybrid (ECDSA + SLH-DSA-128s) spend + permanent classical retirement + pure hash-only SLH-DSA-128s spend
    let ctx8b = block_context(8, BASE_TIMESTAMP + 8 * 5 + 1, world_b.account_count(), &forks);
    let slh_d0: Hash = static_call(
        &world_b,
        &ctx8b,
        deployer_addr,
        vault_slh,
        encode_compute_digest_call(recipient_slh, ONE_QUAI, 0),
    )
    .try_into()
    .unwrap();
    let (vs0, rs0, ss0) = sign_ecdsa_digest(&owner_sk, &slh_d0);
    let slh_sig0 = sign_slhdsa_128s(&slh_primary_sk, &slh_d0);
    let slh_hybrid_spend = encode_execute_calldata_pk(
        recipient_slh,
        ONE_QUAI,
        &slh_primary_pk,
        &slh_sig0,
        vs0,
        rs0,
        ss0,
    );

    let slh_ret_d: Hash = static_call(
        &world_b,
        &ctx8b,
        deployer_addr,
        vault_slh,
        encode_compute_retire_digest_call(1),
    )
    .try_into()
    .unwrap();
    let (vsr, rsr, ssr) = sign_ecdsa_digest(&owner_sk, &slh_ret_d);
    let slh_sig_ret = sign_slhdsa_128s(&slh_primary_sk, &slh_ret_d);
    let slh_retire = encode_retire_calldata_pk(&slh_primary_pk, &slh_sig_ret, vsr, rsr, ssr);

    let slh_d2: Hash = static_call(
        &world_b,
        &ctx8b,
        deployer_addr,
        vault_slh,
        encode_compute_digest_call(recipient_slh, ONE_QUAI, 2),
    )
    .try_into()
    .unwrap();
    let slh_sig2 = sign_slhdsa_128s(&slh_primary_sk, &slh_d2);
    let slh_pq_only_spend = encode_execute_calldata_pk(
        recipient_slh,
        ONE_QUAI,
        &slh_primary_pk,
        &slh_sig2,
        0,
        [0; 32],
        [0; 32],
    );

    let b8b = execute_block(
        "fork_b_block_8_primary_slhdsa128s_spend_retire_and_hash_only",
        "fork_b",
        8,
        BASE_TIMESTAMP + 8 * 5 + 1,
        &forks,
        &mut world_b,
        &deployer_sk,
        deployer_addr,
        &mut nonce_b,
        vec![
            (
                "slhdsa128s_primary_hybrid_spend_1_quai",
                Some(vault_slh),
                0,
                1_000_000,
                slh_hybrid_spend,
            ),
            (
                "slhdsa128s_primary_retire_classical",
                Some(vault_slh),
                0,
                1_000_000,
                slh_retire,
            ),
            (
                "slhdsa128s_primary_hash_only_spend_1_quai",
                Some(vault_slh),
                0,
                1_000_000,
                slh_pq_only_spend,
            ),
        ],
    );
    assert_eq!(b8b.txs[0].status, 1, "SLH-DSA-128s primary hybrid spend must succeed");
    assert_eq!(b8b.txs[1].status, 1, "SLH-DSA-128s primary retireClassicalAuthority must succeed");
    assert_eq!(b8b.txs[2].status, 1, "SLH-DSA-128s pure hash-only spend must succeed");
    assert_eq!(
        world_b.account(&recipient_slh).unwrap().unwrap().balance,
        word_u128(2 * ONE_QUAI)
    );
    assert_eq!(
        world_b.account(&vault_slh).unwrap().unwrap().balance,
        word_u128(2 * ONE_QUAI)
    );

    let fixture = json!({
        "description": "Deterministic two-client (quai-rust <-> go-quai) QIP-20 activation, reorg, dual-PQ (ML-DSA-44+SLH-DSA-128s), CNSA 2.0 ML-DSA-87 (0x0103), and primary SLH-DSA-128s hash-only treasury parity fixture",
        "chain_id": CHAIN_ID,
        "location": [LOCATION[0], LOCATION[1]],
        "activation_height": ACTIVATION_HEIGHT,
        "gas_limit": GAS_LIMIT,
        "base_fee": BASE_FEE.to_string(),
        "gas_price": GAS_PRICE.to_string(),
        "coinbase": encode_hex(&COINBASE),
        "genesis": {
            "deployer": encode_hex(&deployer_addr),
            "deployer_balance_wei": genesis_balance.to_string(),
            "evm_root": encode_hex(&genesis_evm_root),
            "state_size": genesis_state_size,
        },
        "addresses": {
            "registry": encode_hex(&registry_addr),
            "vault_a_sstore2": encode_hex(&vault_a),
            "vault_mldsa87_sstore2": encode_hex(&vault_mldsa87),
            "vault_b_calldata_pk": encode_hex(&vault_b),
            "vault_slh_primary": encode_hex(&vault_slh),
            "recipient_a": encode_hex(&recipient_a),
            "recipient_mldsa87": encode_hex(&recipient_mldsa87),
            "recipient_b": encode_hex(&recipient_b),
            "recipient_slh": encode_hex(&recipient_slh),
        },
        "common_prefix": [block_to_json(&b3), block_to_json(&b4)],
        "reorg_anchor_height": 4,
        "reorg_anchor_evm_root": encode_hex(&reorg_anchor_root),
        "reorg_anchor_state_size": b4.post_state_size,
        "fork_a": [
            block_to_json(&b5a),
            block_to_json(&b6a),
            block_to_json(&b7a),
            block_to_json(&b8a),
            block_to_json(&b9a_deploy),
            block_to_json(&b10a),
        ],
        "fork_b": [block_to_json(&b5b_deploy), block_to_json(&b6b), block_to_json(&b7b_deploy), block_to_json(&b8b)],
    });

    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/protocol/qip_a_two_client_reorg.json");
    let serialized = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
    if std::env::var("UPDATE_VECTORS").is_ok() || !fixture_path.exists() {
        std::fs::write(&fixture_path, &serialized).expect("write two-client fixture");
    } else {
        let existing = std::fs::read_to_string(&fixture_path).expect("read existing fixture");
        assert_eq!(
            existing, serialized,
            "two-client parity fixture drifted; rerun with UPDATE_VECTORS=1 to regenerate"
        );
    }

    println!("=== QIP-20 Two-Client Activation & Reorg Summary (quai-rust) ===");
    for b in [&b3, &b4, &b5a, &b6a, &b7a, &b8a, &b9a_deploy, &b10a, &b5b_deploy, &b6b, &b7b_deploy, &b8b] {
        println!(
            "  [{:6}] height={} pq_active={:<5} evm_root={} receipt_root={} state_size={}",
            b.fork,
            b.height,
            b.pq_precompiles_active,
            encode_hex(&b.evm_root),
            encode_hex(&b.receipt_root),
            b.post_state_size
        );
        for t in &b.txs {
            println!(
                "      tx={:<40} status={} gas_used={:<7} cum_gas={}",
                t.label, t.status, t.gas_used, t.cumulative_gas
            );
        }
    }
}
