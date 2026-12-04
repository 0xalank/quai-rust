//! Build 2 integration tests & cross-language vector verification for:
//! 1. Zero-hardfork Qi Payment Codes v2 (`bip47_pq`): 1,124 B hybrid
//!    `secp256k1 + ML-KEM-768` handshake, hardened `HKDF-SHA3-256` BIP-39
//!    derivation, exact 9-bit shard + Qi ledger bit `1` address grinding,
//!    and channel-amortized `AES-256-GCM` address manifests.
//! 2. Stateless `ML-DSA-44` `QiTx` per-unique-address witness deduplication
//!    (proving 50 UTXOs from 1 reused Qi mining address = 1 sig = 3,732 B total, ~75 B/input).
use quai_primitives::{
    bip47_pq::{
        derive_qi_key, initiate_channel_deterministic, open_address_manifest, seal_address_manifest,
        verify_qi_address, Bip47Error, NotificationPayload, PaymentCodeV2, ReceiverSecret,
        NOTIFICATION_LEN, PAYMENT_CODE_V2_LEN,
    },
    decode_hex, encode_hex,
    qi_pq::{
        QiPqError, QiPqOutPoint, QiPqOutput, QiPqSigner, QiPqTransaction, UnsignedQiPqInput,
        QI_PQ_WITNESS_ENTRY_BYTES,
    },
    transaction::keccak,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Serialize, Deserialize)]
struct VectorFile {
    spec: String,
    notification_bytes: usize,
    payment_code_bytes: usize,
    handshakes: Vec<HandshakeVector>,
    derived_keys: Vec<DerivedKeyVector>,
    manifest: ManifestVector,
}

#[derive(Serialize, Deserialize)]
struct HandshakeVector {
    name: String,
    receiver_ec_sk: String,
    receiver_kem_seed_64: String,
    payment_code: String,
    eph_ec_sk: String,
    kem_m: String,
    notification_payload: String,
    ec_shared: String,
    kem_shared: String,
    channel_root: String,
    view_tag: String,
}

#[derive(Serialize, Deserialize)]
struct DerivedKeyVector {
    master_seed: String,
    region: u8,
    zone: u8,
    index: u32,
    mldsa44_seed: String,
    mldsa44_pk_keccak: String,
    mldsa44_pk: String,
    qi_address: String,
    grind_nonce: u32,
}

#[derive(Serialize, Deserialize)]
struct ManifestVector {
    channel_root: String,
    batch_seq: u32,
    addresses: Vec<String>,
    ciphertext: String,
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/protocol/bip47_pq_vectors.json")
}

fn build_vectors() -> VectorFile {
    let mut handshakes = Vec::new();
    let cases = [
        ("cyprus1_channel_0", b"quai-bip47-v2-case-0".as_slice()),
        ("paxos3_channel_1", b"quai-bip47-v2-case-1".as_slice()),
        ("hydra2_channel_2", b"quai-bip47-v2-case-2".as_slice()),
    ];
    for (name, label) in cases {
        let s = |tag: &[u8]| -> [u8; 32] {
            let mut v = Vec::new();
            v.extend_from_slice(label);
            v.extend_from_slice(tag);
            keccak(&v)
        };
        let receiver_ec_sk = s(b":rec-ec");
        let mut receiver_kem_seed_64 = [0u8; 64];
        receiver_kem_seed_64[..32].copy_from_slice(&s(b":rec-kem-d"));
        receiver_kem_seed_64[32..].copy_from_slice(&s(b":rec-kem-z"));
        let eph_ec_sk = s(b":eph-ec");
        let kem_m = s(b":kem-m");

        let rec = ReceiverSecret::from_seeds(receiver_ec_sk, receiver_kem_seed_64).unwrap();
        let pc = rec.payment_code();
        let pc_bytes = pc.encode();
        assert_eq!(pc_bytes.len(), PAYMENT_CODE_V2_LEN);
        assert_eq!(PaymentCodeV2::decode(&pc_bytes).unwrap(), pc);

        let hs = initiate_channel_deterministic(&pc, eph_ec_sk, kem_m).unwrap();
        let payload_bytes = hs.payload.encode();
        assert_eq!(payload_bytes.len(), NOTIFICATION_LEN);
        assert_eq!(NOTIFICATION_LEN, 1124);

        let dec = rec
            .receive_channel(&NotificationPayload::decode(&payload_bytes).unwrap())
            .unwrap()
            .expect("receiver view tag + decaps must match");
        assert_eq!(dec, hs.channel_root);

        handshakes.push(HandshakeVector {
            name: name.to_string(),
            receiver_ec_sk: encode_hex(&receiver_ec_sk),
            receiver_kem_seed_64: encode_hex(&receiver_kem_seed_64),
            payment_code: encode_hex(&pc_bytes),
            eph_ec_sk: encode_hex(&eph_ec_sk),
            kem_m: encode_hex(&kem_m),
            notification_payload: encode_hex(&payload_bytes),
            ec_shared: encode_hex(&hs.ec_shared),
            kem_shared: encode_hex(&hs.kem_shared),
            channel_root: encode_hex(&hs.channel_root),
            view_tag: encode_hex(&hs.payload.view_tag),
        });
    }

    let master_seed = keccak(b"test-bip39-mnemonic-seed-quai-qi-pq");
    let shard_specs = [
        (0u8, 0u8, 0u32),
        (0u8, 0u8, 1u32),
        (0u8, 0u8, 42u32),
        (1u8, 2u8, 0u32),
        (2u8, 1u8, 7u32),
    ];
    let mut derived_keys = Vec::new();
    let mut manifest_addrs = Vec::new();
    for (region, zone, index) in shard_specs {
        let dk = derive_qi_key(&master_seed, region, zone, index).unwrap();
        // Verify exact 9-bit shard + Qi ledger bit = 1
        assert_eq!(dk.address[0], (region << 4) | zone);
        assert_eq!(dk.address[1] & 0x80, 0x80);
        assert!(verify_qi_address(
            region,
            zone,
            &dk.pub_key,
            dk.grind_nonce,
            &dk.address
        ));
        manifest_addrs.push(dk.address);
        derived_keys.push(DerivedKeyVector {
            master_seed: encode_hex(&master_seed),
            region,
            zone,
            index,
            mldsa44_seed: encode_hex(&dk.seed),
            mldsa44_pk_keccak: encode_hex(&keccak(&dk.pub_key)),
            mldsa44_pk: encode_hex(&dk.pub_key),
            qi_address: encode_hex(&dk.address),
            grind_nonce: dk.grind_nonce,
        });
    }

    let root_bytes: [u8; 32] = decode_hex(&handshakes[0].channel_root)
        .unwrap()
        .try_into()
        .unwrap();
    let batch_seq = 0u32;
    let ciphertext = seal_address_manifest(&root_bytes, batch_seq, &manifest_addrs).unwrap();
    let opened = open_address_manifest(&root_bytes, batch_seq, &ciphertext).unwrap();
    assert_eq!(opened, manifest_addrs);

    VectorFile {
        spec: "Quai-BIP47-PQ-v2 (secp256k1 + NIST FIPS 203 ML-KEM-768 + HKDF-SHA3-256 + NIST FIPS 204 ML-DSA-44)".into(),
        notification_bytes: NOTIFICATION_LEN,
        payment_code_bytes: PAYMENT_CODE_V2_LEN,
        handshakes,
        derived_keys,
        manifest: ManifestVector {
            channel_root: encode_hex(&root_bytes),
            batch_seq,
            addresses: manifest_addrs.iter().map(|a| encode_hex(a)).collect(),
            ciphertext: encode_hex(&ciphertext),
        },
    }
}

#[test]
fn bip47_pq_vectors_match_and_reject_tampering() {
    let path = fixture_path();
    let generated = build_vectors();
    if std::env::var("UPDATE_VECTORS").as_deref() == Ok("1") || !path.exists() {
        let json = serde_json::to_string_pretty(&generated).unwrap();
        std::fs::write(&path, format!("{json}\n")).unwrap();
    }

    let file: VectorFile =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(file.notification_bytes, 1124);
    assert_eq!(file.payment_code_bytes, 1218);
    assert_eq!(file.handshakes.len(), 3);
    assert_eq!(file.derived_keys.len(), 5);

    for hv in &file.handshakes {
        let rec_ec_sk: [u8; 32] = decode_hex(&hv.receiver_ec_sk).unwrap().try_into().unwrap();
        let rec_kem_seed: [u8; 64] = decode_hex(&hv.receiver_kem_seed_64)
            .unwrap()
            .try_into()
            .unwrap();
        let eph_ec_sk: [u8; 32] = decode_hex(&hv.eph_ec_sk).unwrap().try_into().unwrap();
        let kem_m: [u8; 32] = decode_hex(&hv.kem_m).unwrap().try_into().unwrap();

        let rec = ReceiverSecret::from_seeds(rec_ec_sk, rec_kem_seed).unwrap();
        let pc = rec.payment_code();
        assert_eq!(encode_hex(&pc.encode()), hv.payment_code);

        let hs = initiate_channel_deterministic(&pc, eph_ec_sk, kem_m).unwrap();
        assert_eq!(encode_hex(&hs.payload.encode()), hv.notification_payload);
        assert_eq!(encode_hex(&hs.ec_shared), hv.ec_shared);
        assert_eq!(encode_hex(&hs.kem_shared), hv.kem_shared);
        assert_eq!(encode_hex(&hs.channel_root), hv.channel_root);
        assert_eq!(encode_hex(&hs.payload.view_tag), hv.view_tag);

        let decoded_payload =
            NotificationPayload::decode(&decode_hex(&hv.notification_payload).unwrap()).unwrap();
        assert_eq!(rec.receive_channel(&decoded_payload).unwrap(), Some(hs.channel_root));

        // Flip view tag -> fast O(1) rejection returning Ok(None)
        let mut wrong_vt = decoded_payload.clone();
        wrong_vt.view_tag[0] ^= 0xff;
        assert_eq!(rec.receive_channel(&wrong_vt).unwrap(), None);

        // Flip ML-KEM ciphertext -> implicit-rejection shared secret yields view-tag mismatch -> Ok(None)
        let mut bad_ct = decoded_payload.clone();
        bad_ct.kem_ct[0] ^= 0x01;
        assert_eq!(rec.receive_channel(&bad_ct).unwrap(), None);

        // Bad version -> explicit InvalidVersion error
        let mut bad_ver = hs.payload.encode();
        bad_ver[0] = 0x01;
        assert_eq!(
            NotificationPayload::decode(&bad_ver),
            Err(Bip47Error::InvalidVersion(0x01))
        );
    }

    for dv in &file.derived_keys {
        let seed = decode_hex(&dv.master_seed).unwrap();
        let dk = derive_qi_key(&seed, dv.region, dv.zone, dv.index).unwrap();
        assert_eq!(encode_hex(&dk.seed), dv.mldsa44_seed);
        assert_eq!(encode_hex(&keccak(&dk.pub_key)), dv.mldsa44_pk_keccak);
        assert_eq!(encode_hex(&dk.pub_key), dv.mldsa44_pk);
        assert_eq!(encode_hex(&dk.address), dv.qi_address);
        assert_eq!(dk.grind_nonce, dv.grind_nonce);
    }

    let root: [u8; 32] = decode_hex(&file.manifest.channel_root)
        .unwrap()
        .try_into()
        .unwrap();
    let expected_addrs: Vec<[u8; 20]> = file
        .manifest
        .addresses
        .iter()
        .map(|h| decode_hex(h).unwrap().try_into().unwrap())
        .collect();
    let ct = decode_hex(&file.manifest.ciphertext).unwrap();
    assert_eq!(
        open_address_manifest(&root, file.manifest.batch_seq, &ct).unwrap(),
        expected_addrs
    );
    // Tampered manifest ciphertext or wrong batch_seq must fail authentication
    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0x01;
    assert_eq!(
        open_address_manifest(&root, file.manifest.batch_seq, &bad_ct),
        Err(Bip47Error::ManifestOpenFailed)
    );
    assert_eq!(
        open_address_manifest(&root, file.manifest.batch_seq + 1, &ct),
        Err(Bip47Error::ManifestOpenFailed)
    );
}

#[test]
fn qi_pq_witness_dedup_consolidates_50_reused_coinbase_utxos_into_one_signature() {
    let miner_seed = keccak(b"quai-miner-coinbase-master-seed-cyprus1");
    let miner_key = derive_qi_key(&miner_seed, 0, 0, 0).unwrap();
    let dest_key = derive_qi_key(&miner_seed, 0, 0, 1).unwrap();

    // 50 UTXOs all paid to the SAME reused Qi mining coinbase address
    let inputs: Vec<UnsignedQiPqInput> = (0u16..50)
        .map(|i| UnsignedQiPqInput {
            outpoint: QiPqOutPoint {
                tx_hash: keccak(&format!("coinbase-block-{i}").into_bytes()),
                index: i % 4,
            },
            address: miner_key.address,
        })
        .collect();
    let outputs = vec![QiPqOutput {
        denomination: 8,
        address: dest_key.address,
    }];
    let signer = QiPqSigner {
        address: miner_key.address,
        grind_nonce: miner_key.grind_nonce,
        pub_key: miner_key.pub_key,
        sec_key: miner_key.sec_key,
    };

    let t_sign = Instant::now();
    let tx = QiPqTransaction::build_and_sign(9, 0, 0, &inputs, outputs, &[signer]).unwrap();
    let sign_us = t_sign.elapsed().as_secs_f64() * 1e6;

    let t_verify = Instant::now();
    let report = tx.verify().unwrap();
    let verify_us = t_verify.elapsed().as_secs_f64() * 1e6;

    // Exact Exit Criterion proof: 50 UTXOs -> 1 ML-DSA-44 signature = 3,732 B total (~74.64 B/input)
    assert_eq!(report.input_count, 50);
    assert_eq!(report.unique_witness_count, 1);
    assert_eq!(report.witness_bytes, QI_PQ_WITNESS_ENTRY_BYTES);
    assert_eq!(report.witness_bytes, 3_732);
    assert_eq!(report.naive_witness_bytes, 50 * 3_732);
    let bytes_per_input = report.witness_bytes as f64 / report.input_count as f64;
    assert!(bytes_per_input < 75.0);

    println!(
        "QI_PQ_DEDUP_50_UTXO inputs={} unique_sigs={} witness_bytes={} naive_bytes={} bytes_per_input={:.2} reduction={:.1}x sign_us={:.1} verify_us={:.1}",
        report.input_count,
        report.unique_witness_count,
        report.witness_bytes,
        report.naive_witness_bytes,
        bytes_per_input,
        report.naive_witness_bytes as f64 / report.witness_bytes as f64,
        sign_us,
        verify_us,
    );

    // Negative tests:
    // 1. Forged 1-bit flip in signature rejected
    let mut bad_sig_tx = tx.clone();
    bad_sig_tx.witnesses[0].signature[0] ^= 0x01;
    assert_eq!(
        bad_sig_tx.verify(),
        Err(QiPqError::InvalidSignature { witness_index: 0 })
    );

    // 2. Output tampering invalidates sighash
    let mut tampered_out = tx.clone();
    tampered_out.outputs[0].denomination = 9;
    assert_eq!(
        tampered_out.verify(),
        Err(QiPqError::InvalidSignature { witness_index: 0 })
    );

    // 3. Duplicate witness pubkey rejected (enforces canonical deduplication)
    let mut dup_wit = tx.clone();
    dup_wit.witnesses.push(dup_wit.witnesses[0].clone());
    dup_wit.inputs[49].witness_index = 1;
    assert_eq!(
        dup_wit.verify(),
        Err(QiPqError::DuplicateWitnessPubKey { witness_index: 1 })
    );

    // 4. Unused witness rejected
    let mut unused_wit = tx.clone();
    unused_wit.witnesses.push(QiPqTransaction::build_and_sign(
        9,
        0,
        0,
        &[UnsignedQiPqInput {
            outpoint: QiPqOutPoint {
                tx_hash: [0xaa; 32],
                index: 0,
            },
            address: dest_key.address,
        }],
        vec![QiPqOutput {
            denomination: 1,
            address: miner_key.address,
        }],
        &[QiPqSigner {
            address: dest_key.address,
            grind_nonce: dest_key.grind_nonce,
            pub_key: dest_key.pub_key,
            sec_key: dest_key.sec_key,
        }],
    )
    .unwrap()
    .witnesses
    .remove(0));
    assert_eq!(
        unused_wit.verify(),
        Err(QiPqError::UnusedWitness { witness_index: 1 })
    );

    // 5. Multi-address stealth spend: 20 inputs across 5 distinct stealth addresses -> 5 witnesses
    let stealth_keys: Vec<_> = (0u32..5)
        .map(|i| derive_qi_key(&miner_seed, 0, 0, 100 + i).unwrap())
        .collect();
    let multi_inputs: Vec<UnsignedQiPqInput> = (0usize..20)
        .map(|i| UnsignedQiPqInput {
            outpoint: QiPqOutPoint {
                tx_hash: keccak(&format!("stealth-utxo-{i}").into_bytes()),
                index: 0,
            },
            address: stealth_keys[i % 5].address,
        })
        .collect();
    let multi_signers: Vec<QiPqSigner> = stealth_keys
        .iter()
        .map(|k| QiPqSigner {
            address: k.address,
            grind_nonce: k.grind_nonce,
            pub_key: k.pub_key,
            sec_key: k.sec_key,
        })
        .collect();
    let multi_tx = QiPqTransaction::build_and_sign(
        9,
        0,
        0,
        &multi_inputs,
        vec![QiPqOutput {
            denomination: 7,
            address: dest_key.address,
        }],
        &multi_signers,
    )
    .unwrap();
    let multi_rep = multi_tx.verify().unwrap();
    assert_eq!(multi_rep.input_count, 20);
    assert_eq!(multi_rep.unique_witness_count, 5);
    assert_eq!(multi_rep.witness_bytes, 5 * 3_732);
}
