//! QIP-20 post-quantum EVM precompile tests & deterministic cross-client test
//! vectors (`0x0100 VERIFY_MLDSA44`, `0x0101 VERIFY_MLDSA65`,
//! `0x0102 VERIFY_SLHDSA128S`, `0x0103 VERIFY_MLDSA87`).
//!
//! Run with `REGEN_PQ_VECTORS=1 cargo test -p quai-execution --test pq_precompiles`
//! to regenerate `fixtures/protocol/pq_precompiles.json`.
use fips204::{
    ml_dsa_44, ml_dsa_65, ml_dsa_87,
    traits::{KeyGen, SerDes, Signer},
};
use quai_execution::evm::{
    calls::{execute_call_with_env, Environment},
    precompile::{
        self, GAS_VERIFY_MLDSA44, GAS_VERIFY_MLDSA65, GAS_VERIFY_MLDSA87, GAS_VERIFY_SLHDSA128S,
        ID_VERIFY_MLDSA44, ID_VERIFY_MLDSA65, ID_VERIFY_MLDSA87, ID_VERIFY_SLHDSA128S,
        MLDSA44_INPUT_LEN, MLDSA65_INPUT_LEN, MLDSA87_INPUT_LEN, SLHDSA128S_INPUT_LEN,
    },
    state::{Account, World},
    word::Word,
    Context, Fault,
};
use quai_primitives::{
    decode_hex, encode_hex,
    spec::{ChainSpec, ForkSchedule, FORKS},
    transaction::{keccak, Address},
};
use serde_json::{json, Value};
use slh_dsa::{Shake128s, SigningKey as SlhSigningKey};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/protocol/pq_precompiles.json")
}

fn word32(val: u8) -> String {
    let mut b = [0u8; 32];
    b[31] = val;
    encode_hex(&b)
}

fn build_vectors() -> Value {
    let mut rows = Vec::<Value>::new();

    // Deterministic message digests (32 bytes each)
    let msg44 = keccak(b"quai-qip-a-vector-mldsa44-v1");
    let msg65 = keccak(b"quai-qip-a-vector-mldsa65-v1");
    let msg_slh = keccak(b"quai-qip-a-vector-slhdsa128s-v1");

    // 1. ML-DSA-44 (0x0100, 12,000 gas)
    {
        let xi = keccak(b"quai-qip-a-seed-mldsa44-01");
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&xi);
        let pk_bytes = pk.into_bytes();
        let sig_bytes = sk
            .try_sign_with_seed(&[0u8; 32], &msg44, &[])
            .expect("deterministic mldsa44 sign");

        let mut valid_in = Vec::with_capacity(MLDSA44_INPUT_LEN);
        valid_in.extend_from_slice(&msg44);
        valid_in.extend_from_slice(&pk_bytes);
        valid_in.extend_from_slice(&sig_bytes);
        assert_eq!(valid_in.len(), MLDSA44_INPUT_LEN);

        let mut bad_sig = valid_in.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;

        let mut bad_msg = valid_in.clone();
        bad_msg[0] ^= 0x80;

        let mut bad_pk = valid_in.clone();
        bad_pk[32] ^= 0x01;

        let short_in = valid_in[..valid_in.len() - 1].to_vec();
        let mut long_in = valid_in.clone();
        long_in.push(0x00);

        push_cases(
            &mut rows,
            "VERIFY_MLDSA44",
            ID_VERIFY_MLDSA44,
            "0x0000000000000000000000000000000000000100",
            GAS_VERIFY_MLDSA44,
            &valid_in,
            &bad_sig,
            &bad_msg,
            &bad_pk,
            &short_in,
            &long_in,
        );
    }

    // 2. ML-DSA-65 (0x0101, 18,000 gas)
    {
        let xi = keccak(b"quai-qip-a-seed-mldsa65-01");
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
        let pk_bytes = pk.into_bytes();
        let sig_bytes = sk
            .try_sign_with_seed(&[0u8; 32], &msg65, &[])
            .expect("deterministic mldsa65 sign");

        let mut valid_in = Vec::with_capacity(MLDSA65_INPUT_LEN);
        valid_in.extend_from_slice(&msg65);
        valid_in.extend_from_slice(&pk_bytes);
        valid_in.extend_from_slice(&sig_bytes);
        assert_eq!(valid_in.len(), MLDSA65_INPUT_LEN);

        let mut bad_sig = valid_in.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;

        let mut bad_msg = valid_in.clone();
        bad_msg[0] ^= 0x80;

        let mut bad_pk = valid_in.clone();
        bad_pk[32] ^= 0x01;

        let short_in = valid_in[..valid_in.len() - 1].to_vec();
        let mut long_in = valid_in.clone();
        long_in.push(0x00);

        push_cases(
            &mut rows,
            "VERIFY_MLDSA65",
            ID_VERIFY_MLDSA65,
            "0x0000000000000000000000000000000000000101",
            GAS_VERIFY_MLDSA65,
            &valid_in,
            &bad_sig,
            &bad_msg,
            &bad_pk,
            &short_in,
            &long_in,
        );
    }

    // 3. SLH-DSA-SHAKE-128s (0x0102, 85,000 gas)
    {
        let h1 = keccak(b"quai-qip-a-seed-slhdsa128s-sk");
        let h2 = keccak(b"quai-qip-a-seed-slhdsa128s-pk");
        let sk = SlhSigningKey::<Shake128s>::slh_keygen_internal(
            &h1[..16],
            &h1[16..32],
            &h2[..16],
        );
        let pk_bytes = sk.as_ref().to_bytes();
        let sig = sk
            .try_sign_with_context(&msg_slh, &[], None)
            .expect("deterministic slh-dsa-128s sign");
        let sig_bytes = sig.to_bytes();

        let mut valid_in = Vec::with_capacity(SLHDSA128S_INPUT_LEN);
        valid_in.extend_from_slice(&msg_slh);
        valid_in.extend_from_slice(pk_bytes.as_slice());
        valid_in.extend_from_slice(sig_bytes.as_slice());
        assert_eq!(valid_in.len(), SLHDSA128S_INPUT_LEN);

        let mut bad_sig = valid_in.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;

        let mut bad_msg = valid_in.clone();
        bad_msg[0] ^= 0x80;

        let mut bad_pk = valid_in.clone();
        bad_pk[32] ^= 0x01;

        let short_in = valid_in[..valid_in.len() - 1].to_vec();
        let mut long_in = valid_in.clone();
        long_in.push(0x00);

        push_cases(
            &mut rows,
            "VERIFY_SLHDSA128S",
            ID_VERIFY_SLHDSA128S,
            "0x0000000000000000000000000000000000000102",
            GAS_VERIFY_SLHDSA128S,
            &valid_in,
            &bad_sig,
            &bad_msg,
            &bad_pk,
            &short_in,
            &long_in,
        );
    }

    // 4. ML-DSA-87 (0x0103, CNSA 2.0 Level 5, 24,000 gas)
    {
        let msg87 = keccak(b"quai-qip-20-vector-mldsa87-v1");
        let xi = keccak(b"quai-qip-20-seed-mldsa87-01");
        let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(&xi);
        let pk_bytes = pk.into_bytes();
        let sig_bytes = sk
            .try_sign_with_seed(&[0u8; 32], &msg87, &[])
            .expect("deterministic mldsa87 sign");

        let mut valid_in = Vec::with_capacity(MLDSA87_INPUT_LEN);
        valid_in.extend_from_slice(&msg87);
        valid_in.extend_from_slice(&pk_bytes);
        valid_in.extend_from_slice(&sig_bytes);
        assert_eq!(valid_in.len(), MLDSA87_INPUT_LEN);

        let mut bad_sig = valid_in.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;

        let mut bad_msg = valid_in.clone();
        bad_msg[0] ^= 0x80;

        let mut bad_pk = valid_in.clone();
        bad_pk[32] ^= 0x01;

        let short_in = valid_in[..valid_in.len() - 1].to_vec();
        let mut long_in = valid_in.clone();
        long_in.push(0x00);

        push_cases(
            &mut rows,
            "VERIFY_MLDSA87",
            ID_VERIFY_MLDSA87,
            "0x0000000000000000000000000000000000000103",
            GAS_VERIFY_MLDSA87,
            &valid_in,
            &bad_sig,
            &bad_msg,
            &bad_pk,
            &short_in,
            &long_in,
        );
    }

    json!({
        "spec": "QIP-20",
        "version": 2,
        "precompiles": [
            { "name": "VERIFY_MLDSA44", "id": ID_VERIFY_MLDSA44, "address": "0x0000000000000000000000000000000000000100", "gas": GAS_VERIFY_MLDSA44, "input_bytes": MLDSA44_INPUT_LEN },
            { "name": "VERIFY_MLDSA65", "id": ID_VERIFY_MLDSA65, "address": "0x0000000000000000000000000000000000000101", "gas": GAS_VERIFY_MLDSA65, "input_bytes": MLDSA65_INPUT_LEN },
            { "name": "VERIFY_SLHDSA128S", "id": ID_VERIFY_SLHDSA128S, "address": "0x0000000000000000000000000000000000000102", "gas": GAS_VERIFY_SLHDSA128S, "input_bytes": SLHDSA128S_INPUT_LEN },
            { "name": "VERIFY_MLDSA87", "id": ID_VERIFY_MLDSA87, "address": "0x0000000000000000000000000000000000000103", "gas": GAS_VERIFY_MLDSA87, "input_bytes": MLDSA87_INPUT_LEN }
        ],
        "vectors": rows
    })
}

#[allow(clippy::too_many_arguments)]
fn push_cases(
    rows: &mut Vec<Value>,
    name: &str,
    id: u16,
    address: &str,
    gas_cost: u64,
    valid_in: &[u8],
    bad_sig: &[u8],
    bad_msg: &[u8],
    bad_pk: &[u8],
    short_in: &[u8],
    long_in: &[u8],
) {
    let prefix = name.to_ascii_lowercase();
    let cases: Vec<(&str, &[u8], u64, bool, Option<String>, u64)> = vec![
        ("valid", valid_in, gas_cost + 500, false, Some(word32(1)), 500),
        ("valid_exact_gas", valid_in, gas_cost, false, Some(word32(1)), 0),
        ("invalid_sig", bad_sig, gas_cost + 500, false, Some(word32(0)), 500),
        ("invalid_msg", bad_msg, gas_cost + 500, false, Some(word32(0)), 500),
        ("invalid_pk", bad_pk, gas_cost + 500, false, Some(word32(0)), 500),
        ("bad_len_short", short_in, gas_cost + 500, false, Some(word32(0)), 500),
        ("bad_len_long", long_in, gas_cost + 500, false, Some(word32(0)), 500),
        ("bad_len_empty", &[], gas_cost + 500, false, Some(word32(0)), 500),
        ("oog", valid_in, gas_cost - 1, true, None, 0),
    ];
    for (label, input, gas, oog, expected_out, expected_left) in cases {
        rows.push(json!({
            "id": format!("{prefix}_{label}"),
            "name": name,
            "precompile_id": id,
            "address": address,
            "required_gas": gas_cost,
            "gas": gas,
            "input": encode_hex(input),
            "out_of_gas": oog,
            "expected_output": expected_out,
            "expected_gas_left": expected_left,
        }));
    }
}

#[test]
fn pq_precompile_vectors_match_fixture() {
    let path = fixture_path();
    let generated = build_vectors();
    if std::env::var("REGEN_PQ_VECTORS").as_deref() == Ok("1") {
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&generated).unwrap() + "\n",
        )
        .unwrap();
    }
    let fixture: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("pq_precompiles.json must exist"))
            .unwrap();
    assert_eq!(
        generated, fixture,
        "deterministic PQ precompile vectors drifted from fixture"
    );

    let vectors = fixture["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 36);
    for v in vectors {
        let id = v["precompile_id"].as_u64().unwrap() as u16;
        let input = decode_hex(v["input"].as_str().unwrap()).unwrap();
        let gas = v["gas"].as_u64().unwrap();
        let req = v["required_gas"].as_u64().unwrap();
        assert_eq!(precompile::required_gas_id(id, &input), req);

        let res = precompile::run_id(id, &input, gas).unwrap();
        if v["out_of_gas"].as_bool().unwrap() {
            assert_eq!(res, Err(Fault::OutOfGas), "vector {}", v["id"]);
        } else {
            let (out, left) = res.unwrap_or_else(|e| panic!("vector {} failed: {e:?}", v["id"]));
            assert_eq!(
                encode_hex(&out),
                v["expected_output"].as_str().unwrap(),
                "vector {} output",
                v["id"]
            );
            assert_eq!(
                left,
                v["expected_gas_left"].as_u64().unwrap(),
                "vector {} gas_left",
                v["id"]
            );
        }
    }
}

#[test]
fn pq_precompiles_are_strictly_fork_gated_and_shard_translated() {
    // 1. Mainnet (colosseum) MUST keep pq_precompiles disabled forever by default.
    let col = ChainSpec::colosseum();
    assert!(!col.forks.pq_precompiles_active(0));
    assert!(!col.forks.pq_precompiles_active(100_000_000));
    assert!(!FORKS.pq_precompiles_active(0));
    assert!(!FORKS.pq_consensus_active(0));

    // 2. Local PQ profile activates from zone 0.
    let local_pq = ChainSpec::local_pq();
    assert!(local_pq.forks.pq_precompiles_active(0));
    assert!(local_pq.forks.pq_consensus_active(0));
    assert!(ForkSchedule::LOCAL_PQ.pq_precompiles_active(0));

    // 3. Direct EVM execution: same call to 0x0100 behaves as empty EOA when
    //    `pq_precompiles = false` (mainnet) and verifies ML-DSA-44 when `true` (local).
    let xi = keccak(b"quai-qip-a-evm-fork-gate-test");
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&xi);
    let msg = keccak(b"fork-gate-digest");
    let sig = sk.try_sign_with_seed(&[0u8; 32], &msg, &[]).unwrap();
    let mut input = Vec::with_capacity(MLDSA44_INPUT_LEN);
    input.extend_from_slice(&msg);
    input.extend_from_slice(&pk.into_bytes());
    input.extend_from_slice(&sig);

    for location in [[0u8, 0u8], [1u8, 2u8]] {
        let prefix = (location[0] << 4) | location[1];
        let mut caller: Address = [0u8; 20];
        caller[0] = prefix;
        caller[19] = 0x42;

        // Zone-prefixed precompile address (<zone>00...0100) AND canonical 0x00...0100
        let mut target_canonical: Address = [0u8; 20];
        target_canonical[18] = 0x01;
        target_canonical[19] = 0x00;

        let mut target_zoned = target_canonical;
        target_zoned[0] = prefix;

        for target in [target_canonical, target_zoned] {
            let mut world = World::default();
            world
                .insert(
                    caller,
                    Account {
                        balance: Word::from_u64(1_000_000_000),
                        ..Default::default()
                    },
                )
                .unwrap();

            let ctx = Context {
                address: target,
                caller,
                origin: caller,
                coinbase: caller,
                etx_sender: [0u8; 20],
                location,
                tx_type: 0,
                value: Word::ZERO,
                gas_price: Word::ZERO,
                block_number: Word::from_u64(1),
                timestamp: Word::from_u64(1000),
                difficulty: Word::from_u64(1),
                base_fee: Word::ZERO,
                chain_id: Word::from_u64(1337),
                state_size: Word::ZERO,
                block_gas_limit: 12_000_000,
                address_listed: false,
                warm_slots: BTreeSet::new(),
                read_only: false,
                trace: false,
            };

            // Mainnet mode (pq_precompiles = false): NOT a precompile!
            if target == target_zoned {
                let mut w_main = world.clone();
                let out_main = execute_call_with_env(
                    &mut w_main,
                    &ctx,
                    &[],
                    &input,
                    100_000,
                    &Environment {
                        pq_precompiles: false,
                        ..Default::default()
                    },
                )
                .unwrap();
                assert!(out_main.error.is_none());
                assert!(
                    out_main.output.is_empty(),
                    "0x0100 must NOT act as precompile when pq_precompiles=false"
                );
                assert_eq!(out_main.gas_remaining, 100_000);
            }

            // Local PQ mode (pq_precompiles = true): MUST invoke 0x0100 across any shard!
            let mut w_pq = world.clone();
            let out_pq = execute_call_with_env(
                &mut w_pq,
                &ctx,
                &[],
                &input,
                100_000,
                &Environment {
                    pq_precompiles: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(out_pq.error, None);
            assert_eq!(out_pq.output.len(), 32);
            assert_eq!(out_pq.output[31], 1);
            assert_eq!(out_pq.gas_remaining, 100_000 - GAS_VERIFY_MLDSA44);
        }
    }
}
