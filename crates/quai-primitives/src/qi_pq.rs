//! Stateless post-quantum `QiTx` witness deduplication (`ML-DSA-44`).
//!
//! Qi miners frequently reuse coinbase addresses across dozens or hundreds of
//! block rewards. Signing every UTXO input independently with `ML-DSA-44`
//! (`1,312 B` pk + `2,420 B` sig = `3,732 B`) would balloon a 50-UTXO
//! consolidation to `186,600 B`.
//!
//! Because `ML-DSA-44` is 100% stateless (no OTS/XMSS/SHRINCS state counter),
//! multiple UTXO inputs controlled by the same Qi address safely share a single
//! `(pub_key, signature)` entry in the transaction's deduplicated witness table
//! over the full transaction sighash:
//! - 50 UTXOs from 1 reused Qi coinbase address -> **1 witness = 3,732 B total (~74.64 B/input)**.
//! - `U` unique addresses across `N` inputs -> **`U` witnesses = `U * 3,732 B` total**.
use crate::{
    bip47_pq::{verify_qi_address, MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA44_SK_LEN},
    transaction::{keccak, Address},
    Hash,
};
use fips204::{
    ml_dsa_44,
    traits::{SerDes, Signer, Verifier},
};
use std::collections::{BTreeMap, BTreeSet};

/// Domain separator for stateless PQ QiTx sighashes.
pub const QI_PQ_SIGHASH_DOMAIN: &[u8] = b"quai-qi-pq-tx-v1";
/// Wire size of a single deduplicated `ML-DSA-44` witness entry (`1,312 + 2,420 = 3,732 B`).
pub const QI_PQ_WITNESS_ENTRY_BYTES: usize = MLDSA44_PK_LEN + MLDSA44_SIG_LEN;

/// UTXO outpoint referenced by a PQ Qi input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QiPqOutPoint {
    pub tx_hash: Hash,
    pub index: u16,
}

/// A single PQ Qi UTXO input referencing an entry in `QiPqTransaction::witnesses`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QiPqInput {
    pub outpoint: QiPqOutPoint,
    pub address: Address,
    pub grind_nonce: u32,
    pub witness_index: u16,
}

/// A single PQ Qi UTXO output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QiPqOutput {
    pub denomination: u8,
    pub address: Address,
}

/// Deduplicated stateless `ML-DSA-44` witness entry (`3,732 B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QiPqWitnessEntry {
    pub pub_key: [u8; MLDSA44_PK_LEN],
    pub signature: [u8; MLDSA44_SIG_LEN],
}

impl QiPqWitnessEntry {
    pub const fn wire_len() -> usize {
        QI_PQ_WITNESS_ENTRY_BYTES
    }
}

/// Stateless post-quantum `QiTx` with per-unique-address witness deduplication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QiPqTransaction {
    pub chain_id: u64,
    pub region: u8,
    pub zone: u8,
    pub inputs: Vec<QiPqInput>,
    pub outputs: Vec<QiPqOutput>,
    pub witnesses: Vec<QiPqWitnessEntry>,
}

/// Verification summary for a deduplicated PQ `QiTx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QiPqVerifyReport {
    pub input_count: usize,
    pub unique_witness_count: usize,
    pub witness_bytes: usize,
    pub naive_witness_bytes: usize,
}

/// Errors returned while constructing or verifying a deduplicated PQ `QiTx`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QiPqError {
    EmptyInputs,
    EmptyOutputs,
    InvalidShard { region: u8, zone: u8 },
    TooManyWitnesses,
    DuplicateOutPoint(QiPqOutPoint),
    WitnessIndexOutOfBounds { input: usize, witness_index: u16 },
    DuplicateWitnessPubKey { witness_index: usize },
    UnusedWitness { witness_index: usize },
    AddressKeyMismatch { input: usize },
    InvalidPubKey { witness_index: usize },
    InvalidSecretKey { witness_index: usize },
    SigningFailed { witness_index: usize },
    InvalidSignature { witness_index: usize },
    MissingSignerForAddress(Address),
}

impl std::fmt::Display for QiPqError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyInputs => write!(f, "QiPqTransaction has no inputs"),
            Self::EmptyOutputs => write!(f, "QiPqTransaction has no outputs"),
            Self::InvalidShard { region, zone } => {
                write!(f, "invalid Quai shard ({region}, {zone})")
            }
            Self::TooManyWitnesses => write!(f, "witness table exceeds u16::MAX"),
            Self::DuplicateOutPoint(op) => {
                write!(f, "duplicate spent outpoint index {}", op.index)
            }
            Self::WitnessIndexOutOfBounds {
                input,
                witness_index,
            } => write!(
                f,
                "input {input} references out-of-bounds witness {witness_index}"
            ),
            Self::DuplicateWitnessPubKey { witness_index } => {
                write!(f, "non-canonical duplicate witness pubkey at {witness_index}")
            }
            Self::UnusedWitness { witness_index } => {
                write!(f, "unused witness entry at {witness_index}")
            }
            Self::AddressKeyMismatch { input } => {
                write!(f, "input {input} address does not match witness pubkey + nonce")
            }
            Self::InvalidPubKey { witness_index } => {
                write!(f, "malformed ML-DSA-44 pubkey at witness {witness_index}")
            }
            Self::InvalidSecretKey { witness_index } => {
                write!(f, "malformed ML-DSA-44 secret key at witness {witness_index}")
            }
            Self::SigningFailed { witness_index } => {
                write!(f, "ML-DSA-44 signing failed at witness {witness_index}")
            }
            Self::InvalidSignature { witness_index } => {
                write!(f, "ML-DSA-44 signature verification failed at witness {witness_index}")
            }
            Self::MissingSignerForAddress(_) => {
                write!(f, "missing ML-DSA-44 signer for input Qi address")
            }
        }
    }
}

impl std::error::Error for QiPqError {}

/// Signer credentials registered for a Qi address during deduplicated transaction signing.
#[derive(Clone)]
pub struct QiPqSigner {
    pub address: Address,
    pub grind_nonce: u32,
    pub pub_key: [u8; MLDSA44_PK_LEN],
    pub sec_key: [u8; MLDSA44_SK_LEN],
}

/// Unsigned input specification supplied to `QiPqTransaction::build_and_sign`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsignedQiPqInput {
    pub outpoint: QiPqOutPoint,
    pub address: Address,
}

impl QiPqTransaction {
    /// Compute the deterministic sighash committed to by every deduplicated witness.
    ///
    /// Commits to `(chain_id, region, zone, inputs(outpoint, address, grind_nonce), outputs)`.
    pub fn sighash(&self) -> Hash {
        let mut buf = Vec::with_capacity(
            QI_PQ_SIGHASH_DOMAIN.len()
                + 8
                + 2
                + 4
                + self.inputs.len() * (32 + 2 + 20 + 4)
                + 4
                + self.outputs.len() * (1 + 20),
        );
        buf.extend_from_slice(QI_PQ_SIGHASH_DOMAIN);
        buf.extend_from_slice(&self.chain_id.to_be_bytes());
        buf.push(self.region);
        buf.push(self.zone);
        buf.extend_from_slice(&(self.inputs.len() as u32).to_be_bytes());
        for inp in &self.inputs {
            buf.extend_from_slice(&inp.outpoint.tx_hash);
            buf.extend_from_slice(&inp.outpoint.index.to_be_bytes());
            buf.extend_from_slice(&inp.address);
            buf.extend_from_slice(&inp.grind_nonce.to_be_bytes());
        }
        buf.extend_from_slice(&(self.outputs.len() as u32).to_be_bytes());
        for out in &self.outputs {
            buf.push(out.denomination);
            buf.extend_from_slice(&out.address);
        }
        keccak(&buf)
    }

    /// Total serialized witness payload size in bytes (`witnesses.len() * 3,732`).
    pub fn witness_bytes(&self) -> usize {
        self.witnesses.len() * QI_PQ_WITNESS_ENTRY_BYTES
    }

    /// Naive (non-deduplicated) witness size (`inputs.len() * 3,732`).
    pub fn naive_witness_bytes(&self) -> usize {
        self.inputs.len() * QI_PQ_WITNESS_ENTRY_BYTES
    }

    /// Build and deterministically sign a deduplicated PQ `QiTx`.
    ///
    /// Inputs sharing the same Qi address map to the same `witness_index`, so
    /// consolidating 50 UTXOs from 1 reused mining address produces 1 `ML-DSA-44`
    /// witness (`3,732 B` total).
    pub fn build_and_sign(
        chain_id: u64,
        region: u8,
        zone: u8,
        unsigned_inputs: &[UnsignedQiPqInput],
        outputs: Vec<QiPqOutput>,
        signers: &[QiPqSigner],
    ) -> Result<Self, QiPqError> {
        if unsigned_inputs.is_empty() {
            return Err(QiPqError::EmptyInputs);
        }
        if outputs.is_empty() {
            return Err(QiPqError::EmptyOutputs);
        }
        if region > 0x0f || zone > 0x0f {
            return Err(QiPqError::InvalidShard { region, zone });
        }

        let signer_map: BTreeMap<Address, &QiPqSigner> =
            signers.iter().map(|s| (s.address, s)).collect();

        let mut seen_outpoints = BTreeSet::new();
        let mut pk_to_witness: BTreeMap<[u8; MLDSA44_PK_LEN], u16> = BTreeMap::new();
        let mut unique_signers: Vec<&QiPqSigner> = Vec::new();
        let mut inputs = Vec::with_capacity(unsigned_inputs.len());

        for (i, uin) in unsigned_inputs.iter().enumerate() {
            if !seen_outpoints.insert(uin.outpoint) {
                return Err(QiPqError::DuplicateOutPoint(uin.outpoint));
            }
            let signer = signer_map
                .get(&uin.address)
                .copied()
                .ok_or(QiPqError::MissingSignerForAddress(uin.address))?;
            if !verify_qi_address(region, zone, &signer.pub_key, signer.grind_nonce, &uin.address) {
                return Err(QiPqError::AddressKeyMismatch { input: i });
            }
            let witness_index = match pk_to_witness.get(&signer.pub_key) {
                Some(&idx) => idx,
                None => {
                    let idx_usize = unique_signers.len();
                    let idx = u16::try_from(idx_usize).map_err(|_| QiPqError::TooManyWitnesses)?;
                    pk_to_witness.insert(signer.pub_key, idx);
                    unique_signers.push(signer);
                    idx
                }
            };
            inputs.push(QiPqInput {
                outpoint: uin.outpoint,
                address: uin.address,
                grind_nonce: signer.grind_nonce,
                witness_index,
            });
        }

        let mut tx = Self {
            chain_id,
            region,
            zone,
            inputs,
            outputs,
            witnesses: Vec::with_capacity(unique_signers.len()),
        };
        let sighash = tx.sighash();

        for (widx, signer) in unique_signers.iter().enumerate() {
            let sk = ml_dsa_44::PrivateKey::try_from_bytes(signer.sec_key)
                .map_err(|_| QiPqError::InvalidSecretKey { witness_index: widx })?;
            let sig = sk
                .try_sign_with_seed(&[0u8; 32], &sighash, &[])
                .map_err(|_| QiPqError::SigningFailed { witness_index: widx })?;
            tx.witnesses.push(QiPqWitnessEntry {
                pub_key: signer.pub_key,
                signature: sig,
            });
        }

        Ok(tx)
    }

    /// Verify all inputs, canonical witness deduplication, address bindings, and
    /// stateless `ML-DSA-44` signatures.
    pub fn verify(&self) -> Result<QiPqVerifyReport, QiPqError> {
        if self.inputs.is_empty() {
            return Err(QiPqError::EmptyInputs);
        }
        if self.outputs.is_empty() {
            return Err(QiPqError::EmptyOutputs);
        }
        if self.region > 0x0f || self.zone > 0x0f {
            return Err(QiPqError::InvalidShard {
                region: self.region,
                zone: self.zone,
            });
        }

        let mut seen_outpoints = BTreeSet::new();
        let mut used_witnesses = vec![false; self.witnesses.len()];
        for (i, inp) in self.inputs.iter().enumerate() {
            if !seen_outpoints.insert(inp.outpoint) {
                return Err(QiPqError::DuplicateOutPoint(inp.outpoint));
            }
            let widx = usize::from(inp.witness_index);
            let witness = self.witnesses.get(widx).ok_or(
                QiPqError::WitnessIndexOutOfBounds {
                    input: i,
                    witness_index: inp.witness_index,
                },
            )?;
            if !verify_qi_address(
                self.region,
                self.zone,
                &witness.pub_key,
                inp.grind_nonce,
                &inp.address,
            ) {
                return Err(QiPqError::AddressKeyMismatch { input: i });
            }
            used_witnesses[widx] = true;
        }

        let mut seen_pks: BTreeSet<[u8; MLDSA44_PK_LEN]> = BTreeSet::new();
        let sighash = self.sighash();
        for (widx, witness) in self.witnesses.iter().enumerate() {
            if !used_witnesses[widx] {
                return Err(QiPqError::UnusedWitness { witness_index: widx });
            }
            if !seen_pks.insert(witness.pub_key) {
                return Err(QiPqError::DuplicateWitnessPubKey { witness_index: widx });
            }
            let pk = ml_dsa_44::PublicKey::try_from_bytes(witness.pub_key)
                .map_err(|_| QiPqError::InvalidPubKey { witness_index: widx })?;
            if !pk.verify(&sighash, &witness.signature, &[]) {
                return Err(QiPqError::InvalidSignature { witness_index: widx });
            }
        }

        Ok(QiPqVerifyReport {
            input_count: self.inputs.len(),
            unique_witness_count: self.witnesses.len(),
            witness_bytes: self.witness_bytes(),
            naive_witness_bytes: self.naive_witness_bytes(),
        })
    }
}
