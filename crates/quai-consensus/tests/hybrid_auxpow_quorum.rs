//! Tests for Build 3A: fork-gated hybrid `MuSig2 + NIST FIPS 204 ML-DSA-65`
//! 2-of-3 AuxPoW quorum signing, verification, and admission.
use quai_consensus::auxiliary::{Auxiliary, HybridQuorum, Quorum};
use quai_primitives::{
    decode_hex,
    pq_quorum::{
        sign_hybrid_quorum_2of3, HybridQuorumMemberSecret, HybridQuorumSignature, PqQuorumError,
        HYBRID_QUORUM_SIG_LEN, QUORUM_PAIRS,
    },
    transaction::keccak,
    Hash,
};
use std::time::Instant;

fn make_test_quorum() -> ([HybridQuorumMemberSecret; 3], HybridQuorum) {
    let secrets = [
        HybridQuorumMemberSecret::from_seeds(
            0,
            keccak(b"quai-pq-quorum-member-0-ec"),
            keccak(b"quai-pq-quorum-member-0-mldsa65"),
        )
        .unwrap(),
        HybridQuorumMemberSecret::from_seeds(
            1,
            keccak(b"quai-pq-quorum-member-1-ec"),
            keccak(b"quai-pq-quorum-member-1-mldsa65"),
        )
        .unwrap(),
        HybridQuorumMemberSecret::from_seeds(
            2,
            keccak(b"quai-pq-quorum-member-2-ec"),
            keccak(b"quai-pq-quorum-member-2-mldsa65"),
        )
        .unwrap(),
    ];
    let pubkeys = [
        secrets[0].public_key(),
        secrets[1].public_key(),
        secrets[2].public_key(),
    ];
    let quorum = HybridQuorum::from_trusted_members(&pubkeys).unwrap();
    (secrets, quorum)
}

#[test]
fn hybrid_musig2_mldsa65_2of3_quorum_all_pairs_and_forgery_resistance() {
    let (secrets, quorum) = make_test_quorum();
    let pubkeys = [
        secrets[0].public_key(),
        secrets[1].public_key(),
        secrets[2].public_key(),
    ];
    let template_hash = keccak(b"quai-auxpow-template-kawpow-height-123456");
    let aux_rand = keccak(b"quai-auxpow-hybrid-quorum-nonce-0");

    let mut sign_us_total = 0.0;
    let mut verify_us_total = 0.0;

    // Every one of the 6 ordered 2-of-3 signer pairs must sign & verify cleanly
    for [a, b] in QUORUM_PAIRS {
        let t0 = Instant::now();
        let sig = sign_hybrid_quorum_2of3(
            template_hash,
            &pubkeys,
            &secrets[a],
            &secrets[b],
            &aux_rand,
        )
        .unwrap();
        sign_us_total += t0.elapsed().as_secs_f64() * 1e6;

        let encoded = sig.encode();
        assert_eq!(encoded.len(), HYBRID_QUORUM_SIG_LEN);
        assert_eq!(encoded.len(), 6_685);
        assert_eq!(HybridQuorumSignature::decode(&encoded).unwrap(), sig);

        // Classical 64-byte MuSig2 component MUST verify directly against legacy Quorum
        assert!(quorum.classical().verify(template_hash, &sig.musig2_sig));
        assert!(quorum
            .classical()
            .verify_pair([a as u8, b as u8], template_hash, &sig.musig2_sig));

        // Full hybrid AND-combiner verification
        let t1 = Instant::now();
        assert!(quorum.verify_hybrid(template_hash, &encoded));
        verify_us_total += t1.elapsed().as_secs_f64() * 1e6;
    }

    println!(
        "HYBRID_AUXPOW_QUORUM_2OF3 sig_bytes={} avg_sign_us={:.1} avg_verify_us={:.1}",
        HYBRID_QUORUM_SIG_LEN,
        sign_us_total / 6.0,
        verify_us_total / 6.0,
    );

    // Negative security checks on pair [0, 2]
    let valid_sig = sign_hybrid_quorum_2of3(
        template_hash,
        &pubkeys,
        &secrets[0],
        &secrets[2],
        &aux_rand,
    )
    .unwrap();
    let valid_wire = valid_sig.encode();

    // 1. Wrong template hash rejected
    let mut wrong_hash = template_hash;
    wrong_hash[0] ^= 0x01;
    assert!(!quorum.verify_hybrid(wrong_hash, &valid_wire));

    // 2. Forged classical MuSig2 (1-bit flip) rejected even with valid ML-DSA-65 sigs
    let mut bad_musig = valid_sig.clone();
    bad_musig.musig2_sig[0] ^= 0x01;
    assert!(!quorum.verify_hybrid(template_hash, &bad_musig.encode()));

    // 3. Forged ML-DSA-65 signer A (simulating Shor break of secp256k1 MuSig2) -> REJECTED!
    let mut bad_pq_a = valid_sig.clone();
    bad_pq_a.mldsa65_sigs[0][0] ^= 0x01;
    assert!(!quorum.verify_hybrid(template_hash, &bad_pq_a.encode()));

    // 4. Forged ML-DSA-65 signer B -> REJECTED!
    let mut bad_pq_b = valid_sig.clone();
    bad_pq_b.mldsa65_sigs[1][100] ^= 0x80;
    assert!(!quorum.verify_hybrid(template_hash, &bad_pq_b.encode()));

    // 5. Cross-pair splice: MuSig2 from [0, 1] spliced into [0, 2] envelope -> REJECTED!
    let sig_01 = sign_hybrid_quorum_2of3(
        template_hash,
        &pubkeys,
        &secrets[0],
        &secrets[1],
        &aux_rand,
    )
    .unwrap();
    let mut spliced = valid_sig.clone();
    spliced.musig2_sig = sig_01.musig2_sig;
    assert!(!quorum.verify_hybrid(template_hash, &spliced.encode()));

    // 6. Duplicate signer [0, 0] and out-of-range [0, 3] rejected at decode
    let mut dup_wire = valid_wire.clone();
    dup_wire[1] = 0;
    dup_wire[2] = 0;
    assert_eq!(
        HybridQuorumSignature::decode(&dup_wire),
        Err(PqQuorumError::InvalidSignerPair([0, 0]))
    );
    let mut oor_wire = valid_wire.clone();
    oor_wire[2] = 3;
    assert_eq!(
        HybridQuorumSignature::decode(&oor_wire),
        Err(PqQuorumError::InvalidSignerPair([0, 3]))
    );
    assert!(!quorum.verify_hybrid(template_hash, &dup_wire));
    assert!(!quorum.verify_hybrid(template_hash, &oor_wire));
}

#[test]
fn fork_gated_auxpow_admission_preserves_mainnet_and_enforces_pq_when_active() {
    // Load a real pinned mainnet AuxPoW fixture from fixtures/protocol/auxiliary.json
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/protocol/auxiliary.json")).unwrap();
    let v = corpus["auxiliaries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["profile"] == "pinned" && v["valid"] == true && v["id"] == "pinned-1-0")
        .unwrap();
    let aux = Auxiliary::decode(&decode_hex(v["aux"].as_str().unwrap()).unwrap()).unwrap();
    let seal: Hash = decode_hex(v["quai_seal"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let quai_time = v["quai_time"].as_u64().unwrap();

    // 1. Mainnet parity check: `pq_consensus_active = false` accepts pinned mainnet AuxPoW
    let pinned = Quorum::pinned();
    let pinned_keys = pinned.keys();
    let pinned_hybrid_members = [
        quai_primitives::pq_quorum::HybridQuorumMemberPubKey {
            ec_pk: pinned_keys[0],
            mldsa65_pk: [0u8; 1952],
        },
        quai_primitives::pq_quorum::HybridQuorumMemberPubKey {
            ec_pk: pinned_keys[1],
            mldsa65_pk: [0u8; 1952],
        },
        quai_primitives::pq_quorum::HybridQuorumMemberPubKey {
            ec_pk: pinned_keys[2],
            mldsa65_pk: [0u8; 1952],
        },
    ];
    let pinned_hybrid = HybridQuorum::from_trusted_members(&pinned_hybrid_members).unwrap();
    let mainnet_adm = aux
        .admit_hybrid(seal, quai_time, &pinned_hybrid, None, false)
        .expect("mainnet pq_consensus_active=false must preserve legacy MuSig2 admission");
    assert!(mainnet_adm.signature_verified());

    // 2. When `pq_consensus_active = true`, missing or classical-only sig is REJECTED
    let (secrets, local_hybrid) = make_test_quorum();
    let pubkeys = [
        secrets[0].public_key(),
        secrets[1].public_key(),
        secrets[2].public_key(),
    ];
    assert!(aux
        .admit_hybrid(seal, quai_time, &local_hybrid, None, true)
        .is_err());
    assert!(aux
        .admit_hybrid(seal, quai_time, &local_hybrid, Some(aux.signature()), true)
        .is_err());

    // 3. Real 2-of-3 hybrid signature over the AuxPoW template hash is ACCEPTED when active!
    let tpl_hash = quai_primitives::auxiliary::template_hash(&aux.template().unwrap());
    let hybrid_sig = sign_hybrid_quorum_2of3(
        tpl_hash,
        &pubkeys,
        &secrets[1],
        &secrets[2],
        &keccak(b"auxpow-pq-fork-rand"),
    )
    .unwrap();
    let pq_adm = aux
        .admit_hybrid(seal, quai_time, &local_hybrid, Some(&hybrid_sig.encode()), true)
        .expect("valid 2-of-3 hybrid MuSig2+ML-DSA-65 quorum sig must pass when fork active");
    assert!(pq_adm.signature_verified());
    assert_eq!(pq_adm.template_hash(), tpl_hash);
}
