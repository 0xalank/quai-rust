//! Unit tests, randomized property tests, `UtxoState` integration tests, and
//! inclusion-proof benchmarks for the post-quantum hash-only Keccak-256
//! `UtxoMerkleAccumulator` (Build 3A).
use quai_execution::{
    qi::{OutPoint, Utxo},
    utxo::{utxo_hash, UtxoState},
    utxo_merkle::{UtxoInclusionProof, UtxoMerkleAccumulator, EMPTY_UTXO_MERKLE_ROOT},
};
use quai_primitives::{transaction::keccak, Hash};
use std::collections::BTreeSet;
use std::time::Instant;

struct XorShift64(u64);
impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn hash(&mut self) -> Hash {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&self.next().to_be_bytes());
        buf[8..].copy_from_slice(&self.next().to_be_bytes());
        keccak(&buf)
    }
}

#[test]
fn utxo_merkle_canonical_order_independence_and_edge_cases() {
    let mut acc = UtxoMerkleAccumulator::new();
    assert!(acc.is_empty());
    assert_eq!(acc.root(), EMPTY_UTXO_MERKLE_ROOT);

    // Edge case: two hashes sharing a long 200-bit prefix (tests deep split without recursion overflow)
    let mut a = [0xaa; 32];
    let mut b = [0xaa; 32];
    b[25] ^= 0x01; // differ only at bit 207
    assert!(acc.add(a));
    assert!(!acc.add(a)); // idempotent duplicate insert
    assert_eq!(acc.len(), 1);
    let single_proof = acc.prove(&a).unwrap();
    assert_eq!(single_proof.siblings.len(), 0);
    assert!(UtxoMerkleAccumulator::verify_proof(&acc.root(), &a, &single_proof));

    assert!(acc.add(b));
    assert_eq!(acc.len(), 2);
    let root_ab = acc.root();
    let pa = acc.prove(&a).unwrap();
    let pb = acc.prove(&b).unwrap();
    assert!(UtxoMerkleAccumulator::verify_proof(&root_ab, &a, &pa));
    assert!(UtxoMerkleAccumulator::verify_proof(&root_ab, &b, &pb));

    // Opposite insertion order MUST produce the exact same root
    let mut rev = UtxoMerkleAccumulator::new();
    rev.add(b);
    rev.add(a);
    assert_eq!(rev.root(), root_ab);

    // Removing b collapses back to identical single-leaf root for a
    assert!(acc.remove(&b));
    assert!(!acc.remove(&b));
    let mut only_a = UtxoMerkleAccumulator::new();
    only_a.add(a);
    assert_eq!(acc.root(), only_a.root());
    // Stale proof for b MUST fail against new root
    assert!(!UtxoMerkleAccumulator::verify_proof(&acc.root(), &b, &pb));

    // Removing a returns to EMPTY_UTXO_MERKLE_ROOT
    assert!(acc.remove(&a));
    assert!(acc.is_empty());
    assert_eq!(acc.root(), EMPTY_UTXO_MERKLE_ROOT);
    a[0] ^= 0x01;
    assert!(!UtxoMerkleAccumulator::verify_proof(&EMPTY_UTXO_MERKLE_ROOT, &a, &single_proof));
}

#[test]
fn utxo_merkle_property_random_insert_remove_and_tamper_rejection() {
    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
    let mut acc = UtxoMerkleAccumulator::new();
    let mut live: BTreeSet<Hash> = BTreeSet::new();
    let mut pool: Vec<Hash> = (0..500).map(|_| rng.hash()).collect();

    for step in 0..1_200usize {
        if live.is_empty() || (rng.next() % 10 < 6) {
            let h = if (rng.next() & 1) == 0 {
                pool[(rng.next() as usize) % pool.len()]
            } else {
                let fresh = rng.hash();
                pool.push(fresh);
                fresh
            };
            let want = live.insert(h);
            assert_eq!(acc.add(h), want, "step {step} add mismatch");
        } else {
            let idx = (rng.next() as usize) % live.len();
            let victim = *live.iter().nth(idx).unwrap();
            assert!(live.remove(&victim));
            assert!(acc.remove(&victim), "step {step} remove mismatch");
        }
        assert_eq!(acc.len() as usize, live.len());

        if step % 100 == 99 {
            // Rebuild from scratch in reverse sorted order -> MUST equal incremental root!
            let mut rebuilt = UtxoMerkleAccumulator::new();
            for &h in live.iter().rev() {
                assert!(rebuilt.add(h));
            }
            assert_eq!(acc.root(), rebuilt.root(), "step {step} order independence failed");

            let root = acc.root();
            let batch: Vec<(Hash, UtxoInclusionProof)> = live
                .iter()
                .take(16)
                .map(|&h| {
                    let proof = acc.prove(&h).expect("live leaf must prove");
                    let wire = proof.encode().unwrap();
                    let decoded = UtxoInclusionProof::decode(&wire).unwrap();
                    assert_eq!(decoded, proof);
                    (h, decoded)
                })
                .collect();
            assert!(UtxoMerkleAccumulator::verify_batch(&root, &batch));

            // Negative tamper checks on first live proof
            if let Some((leaf, proof)) = batch.first() {
                let mut forged_leaf = *leaf;
                forged_leaf[31] ^= 0x01;
                assert!(!proof.verify(&root, &forged_leaf));

                let mut forged_root = root;
                forged_root[0] ^= 0x80;
                assert!(!proof.verify(&forged_root, leaf));

                if !proof.siblings.is_empty() {
                    let mut forged_proof = proof.clone();
                    forged_proof.siblings[0][0] ^= 0x01;
                    assert!(!forged_proof.verify(&root, leaf));

                    let mut truncated = proof.clone();
                    truncated.siblings.pop();
                    assert!(!truncated.verify(&root, leaf));
                }
            }
        }
    }
}

#[test]
fn utxo_state_fork_gated_pq_merkle_preserves_muhash_parity() {
    let mut mainnet = UtxoState::default();
    assert_eq!(mainnet.pq_merkle_root(), None);

    let p1 = OutPoint { hash: [0x11; 32], index: 0 };
    let p2 = OutPoint { hash: [0x22; 32], index: 1 };
    let p3 = OutPoint { hash: [0x33; 32], index: 0 };
    let u1 = Utxo { denomination: 3, address: [0x00; 20].into(), lock: vec![] };
    let u2 = Utxo { denomination: 5, address: [0x01; 20].into(), lock: vec![] };
    let u3 = Utxo { denomination: 7, address: [0x02; 20].into(), lock: vec![] };

    mainnet.insert(p1, u1.clone()).unwrap();
    mainnet.insert(p2, u2.clone()).unwrap();
    let legacy_root = mainnet.root();
    assert_eq!(mainnet.pq_merkle_root(), None);

    // PQ-fork UtxoState tracks BOTH MuHash3072 (exact parity) and hash-only Merkle root
    let mut pq = UtxoState::default();
    pq.enable_pq_merkle().unwrap();
    pq.insert(p1, u1.clone()).unwrap();
    pq.insert(p2, u2.clone()).unwrap();
    assert_eq!(pq.root(), legacy_root);

    let merkle_root_before = pq.pq_merkle_root().unwrap();
    let proof_p1 = pq.prove_utxo(&p1).unwrap().unwrap();
    assert!(proof_p1.verify(&merkle_root_before, &utxo_hash(p1, &u1)));

    // Spend p1 and create p3 via apply_delta
    pq.apply_delta(&[p1], &[(p3, u3.clone())]).unwrap();
    let merkle_root_after = pq.pq_merkle_root().unwrap();
    assert_ne!(merkle_root_after, merkle_root_before);
    assert!(pq.prove_utxo(&p1).unwrap().is_none());
    assert!(!proof_p1.verify(&merkle_root_after, &utxo_hash(p1, &u1)));
    let proof_p3 = pq.prove_utxo(&p3).unwrap().unwrap();
    assert!(proof_p3.verify(&merkle_root_after, &utxo_hash(p3, &u3)));
}

#[test]
fn utxo_merkle_inclusion_proof_benchmarks() {
    let mut rng = XorShift64(0x1234_5678_9abc_def0);
    for &size in &[1_000usize, 10_000usize, 50_000usize] {
        let mut acc = UtxoMerkleAccumulator::new();
        let mut sample = Vec::with_capacity(200);
        let t_build = Instant::now();
        for i in 0..size {
            let h = rng.hash();
            acc.add(h);
            if i % (size / 200).max(1) == 0 && sample.len() < 200 {
                sample.push(h);
            }
        }
        let build_ms = t_build.elapsed().as_secs_f64() * 1e3;
        let root = acc.root();

        let t_prove = Instant::now();
        let proofs: Vec<(Hash, UtxoInclusionProof)> = sample
            .iter()
            .map(|&h| (h, acc.prove(&h).unwrap()))
            .collect();
        let prove_us = t_prove.elapsed().as_secs_f64() * 1e6 / proofs.len() as f64;

        let avg_depth =
            proofs.iter().map(|(_, p)| p.siblings.len()).sum::<usize>() as f64 / proofs.len() as f64;
        let avg_bytes =
            proofs.iter().map(|(_, p)| p.wire_len()).sum::<usize>() as f64 / proofs.len() as f64;

        let t_verify = Instant::now();
        for _ in 0..10 {
            assert!(UtxoMerkleAccumulator::verify_batch(&root, &proofs));
        }
        let verify_us = t_verify.elapsed().as_secs_f64() * 1e6 / (proofs.len() * 10) as f64;

        println!(
            "UTXO_MERKLE_BENCH n={size} build_ms={build_ms:.2} avg_depth={avg_depth:.2} avg_proof_bytes={avg_bytes:.1} prove_us={prove_us:.2} verify_us={verify_us:.2}"
        );
    }
}
