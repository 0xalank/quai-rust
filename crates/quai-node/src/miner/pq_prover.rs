//! Opt-in asynchronous `leanVM` stateless `leanSPHINCS` STARK template prover
//! for `--network local` (`--features leanvm-prover`, disabled by default).
//!
//! Architecture (Zero Post-Nonce Broadcast Delay):
//! 1. When a block template for `parent_hash` begins with `N` stateless
//!    `leanSPHINCS` transaction signatures (100% stateless; NEVER `leanXMSS`),
//!    `AsyncPqTemplateProver::start_template_batch` IMMEDIATELY computes the
//!    raw-PQ witness Merkle root and publishes `PqWitnessMode::RawFallback`
//!    into `Miner` with **0 ms** hashing startup delay.
//! 2. In parallel on a dedicated OS background thread, `lean_vm::aggregate`
//!    seals the batch (e.g. 250 stateless `leanSPHINCS` signatures) into a
//!    compact STARK `AggregateProof`, verifies `proof.verify(&claims)`, computes
//!    the STARK-sealed Merkle root, and atomically hot-swaps it into `Miner`
//!    via `set_pq_template_commitment(..., clean_jobs = false)` — triggering a
//!    non-disruptive Stratum `mining.notify(..., clean_jobs = false)` update!
//! 3. Whenever a PoW nonce hits:
//!    - If the background STARK bundle already finished -> attaches the sealed
//!      STARK proof with **0 ms** post-nonce broadcast delay.
//!    - If the nonce hit early before STARK completion -> ships the valid
//!      raw-PQ fallback bundle with **0 ms** post-nonce broadcast delay and zero
//!      wasted PoW work.
use crate::miner::{Miner, PqTemplateState, PqWitnessMode};
use lean_vm::{
    lean_sphincs::{self, LeanSphincsPublicKey, LeanSphincsSignature, Message},
    AggregateClaims, AggregateProof, OutputClaims,
};
use quai_primitives::{transaction::keccak, Hash};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Once,
};
use std::thread;
use std::time::Instant;

static LEANVM_SETUP_ONCE: Once = Once::new();

/// Default `leanVM` code rate log (`log_inv_rate = 1`: fastest proving in the
/// pinned experimental `leanVM` release, which states 125-bit classical and
/// 62-bit quantum random-oracle soundness).
pub const DEFAULT_LOG_INV_RATE: usize = 1;

/// One stateless `leanSPHINCS` transaction signature queued for block-template STARK sealing.
#[derive(Clone)]
pub struct StatelessPqSig {
    pub pub_key: LeanSphincsPublicKey,
    pub message: Message,
    pub signature: LeanSphincsSignature,
}

/// Completion outcome reported by a background proving job handle.
#[derive(Clone, Debug)]
pub struct SealedBatchReport {
    pub parent_hash: Hash,
    pub sig_count: usize,
    pub proof_bytes: usize,
    pub prove_ms: u64,
    pub verify_ms: u64,
    pub raw_merkle_root: Hash,
    pub stark_merkle_root: Hash,
    pub swapped_into_miner: bool,
}

/// Handle to an in-flight background `leanVM` STARK proving job.
pub struct ProverJobHandle {
    done: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<Result<SealedBatchReport, String>>>,
}

impl ProverJobHandle {
    pub fn is_finished(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    pub fn join(mut self) -> Result<SealedBatchReport, String> {
        match self.join.take() {
            Some(handle) => match handle.join() {
                Ok(res) => res,
                Err(_) => Err("leanVM background prover thread terminated abnormally".into()),
            },
            None => Err("prover job already joined".into()),
        }
    }
}

/// Deterministic commitment root for the raw-PQ fallback witness bundle.
pub fn raw_pq_merkle_root(parent_hash: &Hash, items: &[StatelessPqSig]) -> Hash {
    let mut acc = keccak(b"quai-pq-raw-fallback-v1");
    let mut buf = Vec::with_capacity(64 + 64);
    buf.extend_from_slice(&acc);
    buf.extend_from_slice(parent_hash);
    buf.extend_from_slice(&(items.len() as u64).to_be_bytes());
    acc = keccak(&buf);
    for item in items {
        let mut leaf = Vec::with_capacity(
            32 + lean_sphincs::PUB_KEY_SIZE + lean_sphincs::MESSAGE_LEN + lean_sphincs::SIG_SIZE,
        );
        leaf.extend_from_slice(&acc);
        leaf.extend_from_slice(&item.pub_key.to_bytes());
        leaf.extend_from_slice(&item.message);
        leaf.extend_from_slice(&item.signature.to_bytes());
        acc = keccak(&leaf);
    }
    acc
}

/// Deterministic commitment root for a STARK-sealed `leanVM` witness bundle.
pub fn stark_pq_merkle_root(parent_hash: &Hash, proof_bytes: &[u8]) -> Hash {
    let mut pre = Vec::with_capacity(16 + 32 + proof_bytes.len());
    pre.extend_from_slice(b"quai-pq-stark-v1");
    pre.extend_from_slice(parent_hash);
    pre.extend_from_slice(proof_bytes);
    keccak(&pre)
}

/// Asynchronous background `leanVM` STARK template prover wired to `Miner` on `--network local`.
pub struct AsyncPqTemplateProver {
    miner: Arc<Miner>,
    generation: Arc<AtomicU64>,
}

impl AsyncPqTemplateProver {
    /// Initialize `leanVM` once (`threads = 0` uses all physical cores) and bind to `miner`.
    pub fn new(miner: Arc<Miner>, threads: usize) -> Result<Self, String> {
        if miner.chain().spec().environment != "local" {
            return Err("AsyncPqTemplateProver is restricted to --network local".into());
        }
        LEANVM_SETUP_ONCE.call_once(|| {
            lean_vm::setup(threads);
        });
        Ok(Self {
            miner,
            generation: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Generate a deterministic batch of `count` valid stateless `leanSPHINCS`
    /// signatures across available CPU cores (useful for local benchmarks & integration testing).
    pub fn synthesize_stateless_batch(seed_tag: &[u8], count: usize) -> Vec<StatelessPqSig> {
        let workers = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(count.max(1));
        let chunk_size = count.div_ceil(workers);
        let mut results: Vec<Vec<StatelessPqSig>> = Vec::with_capacity(workers);
        thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for w in 0..workers {
                let start = w * chunk_size;
                let end = (start + chunk_size).min(count);
                if start >= end {
                    continue;
                }
                handles.push(s.spawn(move || {
                    let mut local = Vec::with_capacity(end - start);
                    for i in start..end {
                        let mut sk_pre = Vec::with_capacity(seed_tag.len() + 8);
                        sk_pre.extend_from_slice(seed_tag);
                        sk_pre.extend_from_slice(&(i as u64).to_be_bytes());
                        let sk_hash = keccak(&sk_pre);
                        let mut secret_key = [0u8; lean_sphincs::SECRET_KEY_LEN];
                        for (j, slot) in secret_key.iter_mut().enumerate() {
                            *slot = sk_hash[j % 32];
                        }
                        let pub_key = lean_sphincs::key_gen(&secret_key);
                        let mut msg_pre = Vec::with_capacity(seed_tag.len() + 12);
                        msg_pre.extend_from_slice(b"msg:");
                        msg_pre.extend_from_slice(seed_tag);
                        msg_pre.extend_from_slice(&(i as u64).to_be_bytes());
                        let msg_hash = keccak(&msg_pre);
                        let mut message = [0u8; lean_sphincs::MESSAGE_LEN];
                        for (j, slot) in message.iter_mut().enumerate() {
                            *slot = msg_hash[j % 32];
                        }
                        let signature = lean_sphincs::sign(&secret_key, &message);
                        local.push(StatelessPqSig {
                            pub_key,
                            message,
                            signature,
                        });
                    }
                    local
                }));
            }
            for h in handles {
                if let Ok(part) = h.join() {
                    results.push(part);
                }
            }
        });
        let mut out = Vec::with_capacity(count);
        for part in results {
            out.extend(part);
        }
        out
    }

    /// Immediately install the raw-PQ fallback template (`0 ms` delay) and kick off
    /// background `leanVM` STARK sealing on a dedicated OS thread. When sealing
    /// finishes (and if the generation has not been superseded by a newer block),
    /// atomically hot-swaps the STARK Merkle root into `Miner` with `clean_jobs = false`.
    pub fn start_template_batch(
        &self,
        parent_hash: Hash,
        items: Vec<StatelessPqSig>,
        log_inv_rate: usize,
    ) -> Result<(PqTemplateState, ProverJobHandle), String> {
        if items.is_empty() {
            return Err("cannot start PQ template batch with zero signatures".into());
        }
        let gen_id = self.generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let sig_count = items.len();
        let raw_root = raw_pq_merkle_root(&parent_hash, &items);
        let fallback_state = PqTemplateState {
            parent_hash,
            merkle_root: raw_root,
            mode: PqWitnessMode::RawFallback { sig_count },
            proof_blob: Vec::new(),
        };
        // Step 1: Immediate raw-PQ template so miners start hashing with 0 ms delay.
        if !self
            .miner
            .set_pq_template_commitment(fallback_state.clone(), true)
        {
            return Err("miner refused PQ template commitment (non-local network)".into());
        }

        // Step 2: Background STARK sealing thread -> atomic Merkle root hot-swap (`clean_jobs = false`).
        let miner = Arc::clone(&self.miner);
        let generation = Arc::clone(&self.generation);
        let done = Arc::new(AtomicBool::new(false));
        let done_bg = Arc::clone(&done);
        let handle = thread::Builder::new()
            .name(format!("leanvm-pq-prover-{gen_id}"))
            .spawn(move || {
                let res = seal_and_swap(
                    &miner,
                    &generation,
                    gen_id,
                    parent_hash,
                    raw_root,
                    items,
                    log_inv_rate,
                );
                done_bg.store(true, Ordering::Release);
                res
            })
            .map_err(|e| format!("spawn leanVM prover thread: {e}"))?;

        Ok((
            fallback_state,
            ProverJobHandle {
                done,
                join: Some(handle),
            },
        ))
    }

    /// Attach the currently committed PQ bundle on PoW nonce hit (`0 ms` broadcast delay).
    /// Returns `(committed_state, attach_latency_nanos)`.
    pub fn finalize_on_nonce_hit(&self) -> Result<(PqTemplateState, u128), String> {
        let t0 = Instant::now();
        let state = self
            .miner
            .current_pq_template()
            .ok_or_else(|| "no active PQ template commitment".to_string())?;
        let ns = t0.elapsed().as_nanos();
        Ok((state, ns))
    }

    /// Independently verify a serialized `leanVM` STARK proof against the expected
    /// stateless `leanSPHINCS` `(pub_key, message)` claims.
    pub fn verify_stark_bundle(
        proof_bytes: &[u8],
        items: &[StatelessPqSig],
    ) -> Result<bool, String> {
        let mut lean_sphincs: Vec<_> = items.iter().map(|i| (i.pub_key, i.message)).collect();
        // `AggregateClaims` requires strictly sorted deduplicated claim lists.
        lean_sphincs.sort();
        lean_sphincs.dedup();
        let claims = AggregateClaims {
            lean_xmss: Vec::new(),
            lean_sphincs,
            da_commitment: None,
        };
        let proof = AggregateProof::from_bytes(proof_bytes)
            .ok_or_else(|| "decode leanVM STARK proof failed".to_string())?;
        Ok(proof.verify(&claims))
    }
}

fn seal_and_swap(
    miner: &Arc<Miner>,
    generation: &Arc<AtomicU64>,
    gen_id: u64,
    parent_hash: Hash,
    raw_merkle_root: Hash,
    items: Vec<StatelessPqSig>,
    log_inv_rate: usize,
) -> Result<SealedBatchReport, String> {
    let sig_count = items.len();
    let mut raw_sphincs = Vec::with_capacity(sig_count);
    for (idx, item) in items.into_iter().enumerate() {
        if !lean_sphincs::verify(&item.pub_key, &item.message, &item.signature) {
            return Err(format!("invalid leanSPHINCS signature at index {idx}"));
        }
        raw_sphincs.push((item.pub_key, item.message, item.signature));
    }

    let t_prove = Instant::now();
    let (claims, proof) = lean_vm::aggregate(
        &[],
        Vec::new(),
        raw_sphincs,
        None,
        OutputClaims::All,
        log_inv_rate,
    )
    .map_err(|e| format!("leanVM aggregate failed: {e:?}"))?;
    let prove_ms = t_prove.elapsed().as_millis() as u64;

    let proof_blob = proof.to_bytes();
    let proof_bytes = proof_blob.len();

    let t_verify = Instant::now();
    let decoded = AggregateProof::from_bytes(&proof_blob)
        .ok_or_else(|| "leanVM proof roundtrip decode failed".to_string())?;
    if !decoded.verify(&claims) {
        return Err("leanVM self-verification failed".into());
    }
    let verify_ms = t_verify.elapsed().as_millis() as u64;

    let stark_merkle_root = stark_pq_merkle_root(&parent_hash, &proof_blob);
    let swapped_into_miner = if generation.load(Ordering::Acquire) == gen_id {
        let stark_state = PqTemplateState {
            parent_hash,
            merkle_root: stark_merkle_root,
            mode: PqWitnessMode::StarkSealed {
                sig_count,
                proof_bytes,
                prove_ms,
                verify_ms,
            },
            proof_blob,
        };
        // Non-disruptive hot-swap -> Stratum emits `mining.notify(..., clean_jobs = false)`!
        miner.set_pq_template_commitment(stark_state, false)
    } else {
        false
    };

    Ok(SealedBatchReport {
        parent_hash,
        sig_count,
        proof_bytes,
        prove_ms,
        verify_ms,
        raw_merkle_root,
        stark_merkle_root,
        swapped_into_miner,
    })
}
