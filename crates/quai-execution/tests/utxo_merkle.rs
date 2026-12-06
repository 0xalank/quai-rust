//! Unit tests, randomized property tests, batched-update & bucket snap-sync tests,
//! `UtxoState` integration tests, and inclusion-proof benchmarks for the post-quantum
//! hash-only flat-bucketed sharded `BLAKE2b-384` `UtxoMerkleAccumulator` (Build 3A).
use quai_execution::{
    qi::{OutPoint, Utxo},
    utxo::{utxo_hash, UtxoState},
    utxo_merkle::{
        bucket_id_of, BucketProof, UtxoInclusionProof, UtxoMerkleAccumulator, BUCKET_BITS,
        EMPTY_UTXO_MERKLE_ROOT,
    },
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
    assert_eq!(acc.active_shards(), 0);
    assert_eq!(acc.root(), EMPTY_UTXO_MERKLE_ROOT);

    // Edge case: two hashes sharing a long 207-bit prefix inside the same bucket
    // (tests deep split without recursion overflow)
    let mut a = [0xaa; 32];
    let mut b = [0xaa; 32];
    b[25] ^= 0x01; // differ only at bit 207
    assert!(acc.add(a));
    assert!(!acc.add(a)); // idempotent duplicate insert
    assert_eq!(acc.len(), 1);
    assert_eq!(acc.active_shards(), 1);
    let single_proof = acc.prove(&a).unwrap();
    assert_eq!(single_proof.siblings.len(), BUCKET_BITS);
    assert!(UtxoMerkleAccumulator::verify_proof(
        &acc.root(),
        &a,
        &single_proof
    ));

    assert!(acc.add(b));
    assert_eq!(acc.len(), 2);
    let root_ab = acc.root();
    let pa = acc.prove(&a).unwrap();
    let pb = acc.prove(&b).unwrap();
    assert_eq!(pa.siblings.len(), 208);
    assert_eq!(pb.siblings.len(), 208);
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

    // Removing a returns to EMPTY_UTXO_MERKLE_ROOT and releases all shards
    assert!(acc.remove(&a));
    assert!(acc.is_empty());
    assert_eq!(acc.active_shards(), 0);
    assert_eq!(acc.root(), EMPTY_UTXO_MERKLE_ROOT);
    a[0] ^= 0x01;
    assert!(!UtxoMerkleAccumulator::verify_proof(
        &EMPTY_UTXO_MERKLE_ROOT,
        &a,
        &single_proof
    ));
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
            // Rebuild from scratch in reverse sorted order via apply_batch -> MUST equal incremental root!
            let mut rebuilt = UtxoMerkleAccumulator::new();
            let rev_vec: Vec<Hash> = live.iter().rev().copied().collect();
            rebuilt.apply_batch(&[], &rev_vec);
            assert_eq!(
                acc.root(),
                rebuilt.root(),
                "step {step} order independence failed"
            );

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

#[test]
fn utxo_merkle_apply_batch_matches_sequential_and_cow_clone_isolates() {
    let mut rng = XorShift64(0xdead_beef_cafe_babe);
    let mut seq = UtxoMerkleAccumulator::new();
    let mut bat = UtxoMerkleAccumulator::new();
    let mut live: Vec<Hash> = Vec::new();

    for round in 0..25usize {
        let mut to_remove = Vec::new();
        let n_rem = (live.len() / 5).min(40);
        for _ in 0..n_rem {
            let idx = (rng.next() as usize) % live.len();
            to_remove.push(live.swap_remove(idx));
        }
        let mut to_add: Vec<Hash> = (0..60).map(|_| rng.hash()).collect();
        // Exercise simultaneous spend + recreate on one hash every 5th round
        if round % 5 == 0 && !to_remove.is_empty() {
            to_add.push(to_remove[0]);
        }

        // Snapshot CoW clone before mutating `bat`
        let fork_before = bat.clone();
        let root_before = fork_before.root();
        let len_before = fork_before.len();

        for &h in &to_remove {
            seq.remove(&h);
        }
        for &h in &to_add {
            if seq.add(h) {
                live.push(h);
            }
        }
        bat.apply_batch(&to_remove, &to_add);

        assert_eq!(bat.len(), seq.len(), "round {round} len mismatch");
        assert_eq!(bat.root(), seq.root(), "round {round} root mismatch");
        // Original CoW fork clone MUST remain completely untouched
        assert_eq!(fork_before.len(), len_before);
        assert_eq!(fork_before.root(), root_before);
    }
}

#[test]
fn utxo_merkle_bucket_snap_sync_and_tamper_rejection() {
    let mut rng = XorShift64(0x55aa_1122_3344_7788);
    let mut acc = UtxoMerkleAccumulator::new();
    let keys: Vec<Hash> = (0..2_500).map(|_| rng.hash()).collect();
    acc.apply_batch(&[], &keys);
    let root = acc.root();

    // Collect every non-empty bucket ID (and also verify an empty bucket proof!)
    let mut nonempty_bids: BTreeSet<u16> = keys.iter().map(bucket_id_of).collect();
    let empty_bid = (0u16..=u16::MAX)
        .find(|bid| !nonempty_bids.contains(bid))
        .expect("must have empty bucket");
    let empty_proof = acc.prove_bucket(empty_bid);
    assert!(UtxoMerkleAccumulator::verify_bucket(&root, &[], &empty_proof));
    // Forging a non-empty bucket as empty MUST fail!
    let first_bid = *nonempty_bids.iter().next().unwrap();
    let first_proof = acc.prove_bucket(first_bid);
    assert!(!UtxoMerkleAccumulator::verify_bucket(&root, &[], &first_proof));

    // Verify all non-empty buckets in reversed order (out-of-order multi-peer snap-sync!)
    let mut verified_buckets: Vec<(u16, Vec<Hash>)> = Vec::with_capacity(nonempty_bids.len());
    for bid in nonempty_bids.iter().rev().copied() {
        let leaves = acc.bucket_leaves(bid).to_vec();
        let proof = acc.prove_bucket(bid);
        let wire = proof.encode();
        let decoded = BucketProof::decode(&wire).unwrap();
        assert_eq!(decoded, proof);
        assert!(UtxoMerkleAccumulator::verify_bucket(&root, &leaves, &decoded));
        verified_buckets.push((bid, leaves));
    }

    // Tamper checks on a bucket proof:
    let (sample_bid, mut sample_leaves) = verified_buckets[0].clone();
    let sample_proof = acc.prove_bucket(sample_bid);
    // 1. Mutated leaf digest
    sample_leaves[0][31] ^= 0x01;
    assert!(!UtxoMerkleAccumulator::verify_bucket(
        &root,
        &sample_leaves,
        &sample_proof
    ));
    // 2. Wrong bucket_id prefix
    sample_leaves[0][31] ^= 0x01;
    let mut wrong_id_proof = sample_proof.clone();
    wrong_id_proof.bucket_id = sample_bid.wrapping_add(1);
    assert!(!UtxoMerkleAccumulator::verify_bucket(
        &root,
        &sample_leaves,
        &wrong_id_proof
    ));
    // 3. Unsorted / duplicate leaves rejected
    if sample_leaves.len() >= 2 {
        sample_leaves.swap(0, 1);
        assert!(!UtxoMerkleAccumulator::verify_bucket(
            &root,
            &sample_leaves,
            &sample_proof
        ));
    }

    // Reconstruct full accumulator from out-of-order verified buckets -> EXACT same root!
    let reconstructed = UtxoMerkleAccumulator::from_verified_buckets(verified_buckets).unwrap();
    assert_eq!(reconstructed.len(), acc.len());
    assert_eq!(reconstructed.root(), root);
    let _ = nonempty_bids.pop_first();
}

#[test]
fn utxo_state_fork_gated_pq_merkle_preserves_muhash_parity() {
    let mut mainnet = UtxoState::default();
    assert_eq!(mainnet.pq_merkle_root(), None);

    let p1 = OutPoint {
        hash: [0x11; 32],
        index: 0,
    };
    let p2 = OutPoint {
        hash: [0x22; 32],
        index: 1,
    };
    let p3 = OutPoint {
        hash: [0x33; 32],
        index: 0,
    };
    let u1 = Utxo {
        denomination: 3,
        address: [0x00; 20].into(),
        lock: vec![],
    };
    let u2 = Utxo {
        denomination: 5,
        address: [0x01; 20].into(),
        lock: vec![],
    };
    let u3 = Utxo {
        denomination: 7,
        address: [0x02; 20].into(),
        lock: vec![],
    };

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

    // Bucket proof check through UtxoState
    let h1 = utxo_hash(p1, &u1);
    let bproof = pq.prove_utxo_bucket(bucket_id_of(&h1)).unwrap();
    assert!(bproof.verify(&merkle_root_before, &[h1]));

    // Spend p1 and create p3 via batched apply_delta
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
        let all_keys: Vec<Hash> = (0..size).map(|_| rng.hash()).collect();
        let sample: Vec<Hash> = all_keys
            .iter()
            .step_by((size / 200).max(1))
            .take(200)
            .copied()
            .collect();

        let mut acc = UtxoMerkleAccumulator::new();
        let t_build = Instant::now();
        acc.apply_batch(&[], &all_keys);
        let build_ms = t_build.elapsed().as_secs_f64() * 1e3;
        let root = acc.root();

        // Benchmark a 1,000-UTXO block batch update (500 spends + 500 creates) on a CoW clone
        let mut block_acc = acc.clone();
        let spends: Vec<Hash> = all_keys.iter().take(500).copied().collect();
        let creates: Vec<Hash> = (0..500).map(|_| rng.hash()).collect();
        let t_blk = Instant::now();
        block_acc.apply_batch(&spends, &creates);
        let block_1k_ms = t_blk.elapsed().as_secs_f64() * 1e3;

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
            "UTXO_MERKLE_BENCH n={size} build_batch_ms={build_ms:.2} block_1k_ms={block_1k_ms:.2} avg_depth={avg_depth:.2} avg_proof_bytes={avg_bytes:.1} prove_us={prove_us:.2} verify_us={verify_us:.2}"
        );
    }
}
