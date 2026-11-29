//! Build 3C: Stateless single-block EVM + Qi execution test proving deterministic
//! state-root transitions purely from in-memory witnesses (zero disk, zero `redb`,
//! zero C-FFI `secp256k1` when compiled with `--no-default-features` for RISC-V
//! zkVM guest targets).
use fips204::{
    ml_dsa_44,
    traits::{KeyGen, SerDes, Signer},
};
use k256::ecdsa::SigningKey;
use prost::Message as _;
use quai_execution::{
    evm::{
        self,
        calls::Environment,
        state::{Account, World},
        word::Word,
    },
    qi::{self, OutPoint, Utxo},
    qi_settlement,
    settlement::{self, BlockContext},
    utxo::{utxo_hash, UtxoState},
    utxo_merkle::UtxoMerkleAccumulator,
};
use quai_primitives::{
    encode_hex,
    receipt::{receipts_root, Receipt},
    transaction::{keccak, AccessTuple, Address, Transaction},
    wire::{tx as w, BytesValue},
    Hash,
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

fn trim_be(bytes: &[u8]) -> Vec<u8> {
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn grind_cyprus1_key(label: &[u8], qi_ledger: bool) -> (SigningKey, Address) {
    for ctr in 0u64..100_000 {
        let mut pre = Vec::with_capacity(label.len() + 8);
        pre.extend_from_slice(label);
        pre.extend_from_slice(&ctr.to_be_bytes());
        let sk_bytes = keccak(&pre);
        let Ok(sk) = SigningKey::from_slice(&sk_bytes) else {
            continue;
        };
        let pub_uncompressed = sk.verifying_key().to_encoded_point(false);
        let h = keccak(&pub_uncompressed.as_bytes()[1..]);
        let mut addr = [0u8; 20];
        addr.copy_from_slice(&h[12..]);
        let is_qi = (addr[1] & 0x80) != 0;
        if addr[0] == 0x00 && is_qi == qi_ledger {
            // For Qi Schnorr signing ensure even-Y pubkey so BIP-340 x-only matches directly.
            if qi_ledger && sk.verifying_key().to_encoded_point(true).as_bytes()[0] != 0x02 {
                continue;
            }
            return (sk, addr);
        }
    }
    panic!("failed to grind Cyprus-1 key");
}

fn sign_quai_tx(
    sk: &SigningKey,
    chain_id: u64,
    nonce: u64,
    gas_price: u128,
    gas: u64,
    to: Address,
    value: u128,
    data: Vec<u8>,
    access_list: Vec<AccessTuple>,
) -> Transaction {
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
        to: Some(to.to_vec()),
        nonce: Some(nonce),
        value: Some(trim_be(&value.to_be_bytes())),
        gas: Some(gas),
        data: Some(data),
        chain_id: Some(trim_be(&chain_id.to_be_bytes())),
        gas_price: Some(trim_be(&gas_price.to_be_bytes())),
        access_list: al_wire,
        ..Default::default()
    };
    let sig_hash = keccak(&proto.encode_to_vec());
    let (mut sig, mut recid) = sk.sign_prehash_recoverable(&sig_hash).unwrap();
    if let Some(norm) = sig.normalize_s() {
        sig = norm;
        recid = k256::ecdsa::RecoveryId::new(!recid.is_y_odd(), recid.is_x_reduced());
    }
    let bytes = sig.to_bytes();
    let bit = u8::from(recid.is_y_odd());
    proto.v = Some(if bit == 0 { vec![] } else { vec![1] });
    proto.r = Some(trim_be(&bytes[..32]));
    proto.s = Some(trim_be(&bytes[32..]));
    let raw = proto.encode_to_vec();
    Transaction::decode(&raw).expect("signed QuaiTx must decode")
}

fn sign_qi_tx(
    sk: &SigningKey,
    chain_id: u64,
    in_point: OutPoint,
    out_denom: u8,
    out_addr: Address,
) -> Transaction {
    let compressed_pk = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
    let mut proto = w::Transaction {
        r#type: Some(2),
        data: Some(vec![]),
        chain_id: Some(trim_be(&chain_id.to_be_bytes())),
        tx_ins: Some(w::Inputs {
            inputs: vec![w::Input {
                previous: Some(w::OutPoint {
                    hash: Some(BytesValue {
                        value: in_point.hash.to_vec(),
                    }),
                    index: Some(u32::from(in_point.index)),
                }),
                pub_key: Some(compressed_pk),
            }],
        }),
        tx_outs: Some(w::Outputs {
            outputs: vec![w::Output {
                denomination: Some(u32::from(out_denom)),
                address: Some(out_addr.to_vec()),
                lock: Some(vec![]),
            }],
        }),
        signature: Some(vec![0u8; 64]),
        ..Default::default()
    };
    let draft = Transaction::decode(&proto.encode_to_vec()).unwrap();
    let sig_hash = draft.signing_hash();
    let schnorr_sk = k256::schnorr::SigningKey::from_bytes(&sk.to_bytes()).unwrap();
    let sig = schnorr_sk
        .sign_raw(&sig_hash, &keccak(b"zkvm-qi-aux-rand"))
        .unwrap();
    proto.signature = Some(sig.to_bytes().to_vec());
    let tx = Transaction::decode(&proto.encode_to_vec()).expect("signed QiTx must decode");
    assert!(tx.verify_qi_signature().unwrap());
    tx
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StatelessBlockResult {
    pre_evm_root: Hash,
    post_evm_root: Hash,
    post_etx_root: Hash,
    pre_utxo_muhash_root: Hash,
    post_utxo_muhash_root: Hash,
    pre_utxo_merkle_root: Hash,
    post_utxo_merkle_root: Hash,
    receipt_root: Hash,
    stored_slot0: Hash,
    pq_precompile_ok: bool,
    gas_used: u64,
}

fn execute_stateless_block_from_witness(
    sender_addr: Address,
    contract_addr: Address,
    coinbase_addr: Address,
    qi_in_point: OutPoint,
    qi_in_utxo: &Utxo,
    tx_evm_store: &Transaction,
    tx_evm_pq: &Transaction,
    tx_qi_spend: &Transaction,
) -> StatelessBlockResult {
    // 1. Construct pure in-memory pre-block witness (zero redb, zero disk)
    let mut world = World::default();
    let one_quai: u128 = 1_000_000_000_000_000_000;
    world
        .insert(
            sender_addr,
            Account {
                balance: Word::from_u128(100 * one_quai),
                ..Default::default()
            },
        )
        .unwrap();
    // Minimal EVM contract bytecode:
    //   PUSH1 0x00; CALLDATALOAD; PUSH1 0x00; SSTORE;
    //   PUSH1 0x00; SLOAD; PUSH1 0x00; MSTORE; PUSH1 0x20; PUSH1 0x00; RETURN
    let contract_code = vec![
        0x60, 0x00, 0x35, 0x60, 0x00, 0x55, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60,
        0x00, 0xf3,
    ];
    world
        .insert(
            contract_addr,
            Account {
                code: contract_code,
                ..Default::default()
            },
        )
        .unwrap();

    let mut utxos = UtxoState::default();
    utxos.enable_pq_merkle().unwrap();
    utxos.insert(qi_in_point, qi_in_utxo.clone()).unwrap();

    let pre_evm_root = world.root().unwrap();
    let pre_utxo_muhash_root = utxos.root();
    let pre_utxo_merkle_root = utxos.pq_merkle_root().unwrap();

    // Verify stateless UTXO inclusion proof against pre-block Merkle root BEFORE spending
    let pre_proof = utxos.prove_utxo(&qi_in_point).unwrap().unwrap();
    assert!(UtxoMerkleAccumulator::verify_proof(
        &pre_utxo_merkle_root,
        &utxo_hash(qi_in_point, qi_in_utxo),
        &pre_proof,
    ));

    // 2. Execute EVM transactions via settlement::apply_quai (using pure-Rust k256 recovery!)
    world.begin_block();
    let mut block_ctx = BlockContext {
        vm: evm::Context {
            address: [0; 20],
            caller: [0; 20],
            origin: [0; 20],
            coinbase: coinbase_addr,
            etx_sender: [0; 20],
            location: [0, 0],
            tx_type: 0,
            value: Word::ZERO,
            gas_price: Word::ZERO,
            block_number: Word::from_u64(1),
            timestamp: Word::from_u64(1_740_000_000),
            difficulty: Word::from_u64(2),
            base_fee: Word::from_u64(1_000_000_000),
            chain_id: Word::from_u64(1337),
            state_size: Word::from_u64(2),
            block_gas_limit: 12_000_000,
            address_listed: false,
            warm_slots: BTreeSet::new(),
            read_only: false,
            trace: false,
        },
        environment: Environment {
            prime_number: Some(0),
            block_hashes: BTreeMap::new(),
            transaction_hash: None,
            eligible_slices: Some([0xff; 32]),
            delete_empty: true,
            pq_precompiles: true,
        },
        gas_remaining: 12_000_000,
        cumulative_gas: 0,
        state_used: 0,
    };

    let app1 = settlement::apply_quai(&mut world, tx_evm_store, &mut block_ctx).unwrap();
    assert_eq!(app1.receipt.status, 1, "EVM storage tx must succeed");
    assert!(!app1.reverted);

    let app2 = settlement::apply_quai(&mut world, tx_evm_pq, &mut block_ctx).unwrap();
    assert_eq!(app2.receipt.status, 1, "QIP-A 0x0100 precompile tx must succeed");
    assert!(!app2.reverted);
    let pq_precompile_ok = app2.output.len() == 32 && app2.output[31] == 1;

    // 3. Execute Qi UTXO transaction via qi_settlement::apply_qi
    let mut qi_ctx = qi_settlement::Context {
        inputs: qi::Context {
            chain_id: trim_be(&1337u64.to_be_bytes()),
            block_height: 1,
            location: [0, 0],
        },
        prime_number: 0,
        scaling_factor: 0.0,
        base_fee: Word::from_u64(1_000_000_000),
        quai_conversion_reward: Word::from_u128(one_quai),
        qi_reward: Word::from_u64(1_000),
        eligible_slices: [0xff; 32],
        first_qi: true,
        block_gas_limit: 12_000_000,
        gas_remaining: block_ctx.gas_remaining,
        used_gas: block_ctx.cumulative_gas,
        region_etx_remaining: 64,
        prime_etx_remaining: 64,
    };
    let app_qi = qi_settlement::apply_qi(&mut utxos, tx_qi_spend, &mut qi_ctx).unwrap();
    assert_eq!(app_qi.spent, vec![qi_in_point]);
    assert_eq!(app_qi.created.len(), 1);

    // 4. Finalize block and compute deterministic state roots
    world.finish_block().unwrap();
    let post_evm_root = world.root().unwrap();
    let post_etx_root = world.etxs().root().unwrap();
    let post_utxo_muhash_root = utxos.root();
    let post_utxo_merkle_root = utxos.pq_merkle_root().unwrap();

    // Verify new UTXO inclusion proof & spent UTXO removal against post-block Merkle root
    let (created_pt, created_utxo) = &app_qi.created[0];
    let post_proof = utxos.prove_utxo(created_pt).unwrap().unwrap();
    assert!(UtxoMerkleAccumulator::verify_proof(
        &post_utxo_merkle_root,
        &utxo_hash(*created_pt, created_utxo),
        &post_proof,
    ));
    assert!(!UtxoMerkleAccumulator::verify_proof(
        &post_utxo_merkle_root,
        &utxo_hash(qi_in_point, qi_in_utxo),
        &pre_proof,
    ));

    let receipts: Vec<Receipt> = vec![app1.receipt, app2.receipt, app_qi.receipt];
    let receipt_root = receipts_root(&receipts).unwrap();

    let stored_slot0 = world
        .account(&contract_addr)
        .unwrap()
        .unwrap()
        .get([0u8; 32])
        .unwrap();

    StatelessBlockResult {
        pre_evm_root,
        post_evm_root,
        post_etx_root,
        pre_utxo_muhash_root,
        post_utxo_muhash_root,
        pre_utxo_merkle_root,
        post_utxo_merkle_root,
        receipt_root,
        stored_slot0,
        pq_precompile_ok,
        gas_used: qi_ctx.used_gas,
    }
}

#[test]
fn stateless_zkvm_single_block_evm_and_qi_transition_is_deterministic() {
    let (sender_sk, sender_addr) = grind_cyprus1_key(b"zkvm-stateless-sender", false);
    let (_cb_sk, coinbase_addr) = grind_cyprus1_key(b"zkvm-stateless-coinbase", false);
    let (qi_sk, qi_in_addr) = grind_cyprus1_key(b"zkvm-stateless-qi-in", true);
    let (_qi_out_sk, qi_out_addr) = grind_cyprus1_key(b"zkvm-stateless-qi-out", true);

    let mut contract_addr = [0u8; 20];
    contract_addr[0] = 0x00;
    contract_addr[1] = 0x10;
    contract_addr[19] = 0x99;

    // TX 1: EVM contract call writing magic value to slot 0 + transferring 1 QUAI
    let magic_word = keccak(b"quai-stateless-zkvm-guest-2026");
    let tx_evm_store = sign_quai_tx(
        &sender_sk,
        1337,
        0,
        2_000_000_000,
        200_000,
        contract_addr,
        1_000_000_000_000_000_000,
        magic_word.to_vec(),
        vec![AccessTuple {
            address: contract_addr,
            keys: vec![[0u8; 32]],
        }],
    );

    // TX 2: Direct call to QIP-A precompile 0x0100 VERIFY_MLDSA44 inside the stateless guest
    let mldsa_seed = keccak(b"zkvm-stateless-mldsa44-seed");
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&mldsa_seed);
    let msg = keccak(b"zkvm-stateless-mldsa44-msg");
    let sig = sk.try_sign_with_seed(&[0u8; 32], &msg, &[]).unwrap();
    let mut precompile_input = Vec::with_capacity(32 + 1312 + 2420);
    precompile_input.extend_from_slice(&msg);
    precompile_input.extend_from_slice(&pk.into_bytes());
    precompile_input.extend_from_slice(&sig);
    let mut precompile_addr = [0u8; 20];
    precompile_addr[18] = 0x01;
    precompile_addr[19] = 0x00;
    let tx_evm_pq = sign_quai_tx(
        &sender_sk,
        1337,
        1,
        2_000_000_000,
        200_000,
        precompile_addr,
        0,
        precompile_input,
        vec![],
    );

    // TX 3: Real Qi UTXO spend (input denomination 6 = 1,000 Qit -> output denomination 5 = 500 Qit, fee = 500 Qit)
    let qi_in_point = OutPoint {
        hash: keccak(b"zkvm-preblock-qi-utxo"),
        index: 0,
    };
    let qi_in_utxo = Utxo {
        denomination: 6, // 1,000 Qit
        address: qi_in_addr.into(),
        lock: vec![],
    };
    let tx_qi_spend = sign_qi_tx(&qi_sk, 1337, qi_in_point, 5, qi_out_addr);

    let t0 = Instant::now();
    let run1 = execute_stateless_block_from_witness(
        sender_addr,
        contract_addr,
        coinbase_addr,
        qi_in_point,
        &qi_in_utxo,
        &tx_evm_store,
        &tx_evm_pq,
        &tx_qi_spend,
    );
    let exec_us = t0.elapsed().as_secs_f64() * 1e6;

    let run2 = execute_stateless_block_from_witness(
        sender_addr,
        contract_addr,
        coinbase_addr,
        qi_in_point,
        &qi_in_utxo,
        &tx_evm_store,
        &tx_evm_pq,
        &tx_qi_spend,
    );

    // Strict determinism & real state transition assertions
    assert_eq!(run1, run2, "stateless guest execution must be 100% deterministic");
    assert_ne!(run1.post_evm_root, run1.pre_evm_root);
    assert_ne!(run1.post_utxo_muhash_root, run1.pre_utxo_muhash_root);
    assert_ne!(run1.post_utxo_merkle_root, run1.pre_utxo_merkle_root);
    assert_eq!(run1.stored_slot0, magic_word);
    assert!(run1.pq_precompile_ok);

    println!(
        "STATELESS_ZKVM_BLOCK_PASS exec_us={exec_us:.1} gas_used={} evm_root={} utxo_merkle_root={} receipt_root={} store_feature={}",
        run1.gas_used,
        encode_hex(&run1.post_evm_root),
        encode_hex(&run1.post_utxo_merkle_root),
        encode_hex(&run1.receipt_root),
        cfg!(feature = "store"),
    );
}
