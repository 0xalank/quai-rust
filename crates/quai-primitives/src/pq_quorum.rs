//! Fork-gated Hybrid `MuSig2 + NIST FIPS 204 ML-DSA-65` 2-of-3 AuxPoW quorum
//! signing and verification primitives.
//!
//! Protects Quai's merged-mining AuxPoW template quorum against quantum
//! discrete-log attacks on `secp256k1` while preserving classical BIP-327/BIP-340
//! MuSig2 security (hybrid AND-combiner: an attacker must break BOTH `secp256k1`
//! AND `ML-DSA-65` across 2-of-3 distinct trusted signers).
//!
//! Wire format (`6,685 bytes`):
//! `version (1 B = 0x01) || signer_a (1 B) || signer_b (1 B) || musig2_sig (64 B) || mldsa65_sig_a (3,309 B) || mldsa65_sig_b (3,309 B)`
use crate::Hash;
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use k256::{
    elliptic_curve::{
        bigint::U256,
        ops::Reduce,
        sec1::ToEncodedPoint,
        PrimeField,
    },
    ProjectivePoint, PublicKey, Scalar, SecretKey,
};
use sha2::{Digest, Sha256};

/// Hybrid 2-of-3 AuxPoW quorum envelope version byte.
pub const HYBRID_QUORUM_VERSION: u8 = 0x01;
/// BIP-340 / MuSig2 Schnorr signature length in bytes.
pub const MUSIG2_SIG_LEN: usize = 64;
/// NIST FIPS 204 `ML-DSA-65` public key length in bytes.
pub const MLDSA65_PK_LEN: usize = 1952;
/// NIST FIPS 204 `ML-DSA-65` secret key length in bytes.
pub const MLDSA65_SK_LEN: usize = 4032;
/// NIST FIPS 204 `ML-DSA-65` signature length in bytes.
pub const MLDSA65_SIG_LEN: usize = 3309;
/// Total wire size of a hybrid 2-of-3 quorum signature (`1 + 2 + 64 + 2 * 3309 = 6,685 B`).
pub const HYBRID_QUORUM_SIG_LEN: usize = 1 + 2 + MUSIG2_SIG_LEN + 2 * MLDSA65_SIG_LEN;
/// Domain prefix for `ML-DSA-65` AuxPoW template quorum signing.
pub const HYBRID_QUORUM_DOMAIN: &[u8] = b"quai-auxpow-quorum-mldsa65-v1";

/// Ordered 2-of-3 quorum pairs matching `quai-consensus/src/auxiliary/quorum.rs`.
pub const QUORUM_PAIRS: [[usize; 2]; 6] = [[0, 1], [1, 0], [0, 2], [2, 0], [1, 2], [2, 1]];

/// Errors returned while constructing, signing, or decoding hybrid quorum proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqQuorumError {
    InvalidVersion(u8),
    InvalidLength { expected: usize, actual: usize },
    InvalidSignerPair([u8; 2]),
    InvalidSecp256k1Key,
    InvalidMlDsa65Key,
    AggregateKeyAtInfinity,
    SigningFailed,
}

impl std::fmt::Display for PqQuorumError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidVersion(v) => write!(f, "unsupported hybrid quorum version 0x{v:02x}"),
            Self::InvalidLength { expected, actual } => {
                write!(f, "invalid hybrid quorum signature length: expected {expected}, got {actual}")
            }
            Self::InvalidSignerPair(p) => {
                write!(f, "invalid 2-of-3 quorum signer pair [{}, {}]", p[0], p[1])
            }
            Self::InvalidSecp256k1Key => write!(f, "invalid secp256k1 quorum key"),
            Self::InvalidMlDsa65Key => write!(f, "invalid ML-DSA-65 quorum key"),
            Self::AggregateKeyAtInfinity => write!(f, "MuSig2 aggregate key is at infinity"),
            Self::SigningFailed => write!(f, "hybrid quorum signing failed"),
        }
    }
}

impl std::error::Error for PqQuorumError {}

/// Trusted public keys for one member of a 2-of-3 hybrid AuxPoW quorum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridQuorumMemberPubKey {
    pub ec_pk: [u8; 33],
    pub mldsa65_pk: [u8; MLDSA65_PK_LEN],
}

/// Secret material for one member of a 2-of-3 hybrid AuxPoW quorum (for signing/testing).
#[derive(Clone)]
pub struct HybridQuorumMemberSecret {
    pub index: u8,
    pub ec_sk: [u8; 32],
    pub ec_pk: [u8; 33],
    pub mldsa65_sk: [u8; MLDSA65_SK_LEN],
    pub mldsa65_pk: [u8; MLDSA65_PK_LEN],
}

impl HybridQuorumMemberSecret {
    /// Deterministically derive a quorum member's classical + PQ keypair from two 32-byte seeds.
    pub fn from_seeds(
        index: u8,
        ec_sk: [u8; 32],
        mldsa65_seed: [u8; 32],
    ) -> Result<Self, PqQuorumError> {
        if index >= 3 {
            return Err(PqQuorumError::InvalidSignerPair([index, index]));
        }
        let sk = SecretKey::from_slice(&ec_sk).map_err(|_| PqQuorumError::InvalidSecp256k1Key)?;
        let ec_pk: [u8; 33] = sk
            .public_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .map_err(|_| PqQuorumError::InvalidSecp256k1Key)?;
        let (pk, dsa_sk) = ml_dsa_65::KG::keygen_from_seed(&mldsa65_seed);
        Ok(Self {
            index,
            ec_sk,
            ec_pk,
            mldsa65_sk: dsa_sk.into_bytes(),
            mldsa65_pk: pk.into_bytes(),
        })
    }

    pub fn public_key(&self) -> HybridQuorumMemberPubKey {
        HybridQuorumMemberPubKey {
            ec_pk: self.ec_pk,
            mldsa65_pk: self.mldsa65_pk,
        }
    }
}

/// Encoded 2-of-3 hybrid (`MuSig2 + 2x ML-DSA-65`) AuxPoW quorum signature (`6,685 B`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridQuorumSignature {
    pub signer_indices: [u8; 2],
    pub musig2_sig: [u8; MUSIG2_SIG_LEN],
    pub mldsa65_sigs: [[u8; MLDSA65_SIG_LEN]; 2],
}

impl HybridQuorumSignature {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_QUORUM_SIG_LEN);
        out.push(HYBRID_QUORUM_VERSION);
        out.push(self.signer_indices[0]);
        out.push(self.signer_indices[1]);
        out.extend_from_slice(&self.musig2_sig);
        out.extend_from_slice(&self.mldsa65_sigs[0]);
        out.extend_from_slice(&self.mldsa65_sigs[1]);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PqQuorumError> {
        if bytes.len() != HYBRID_QUORUM_SIG_LEN {
            return Err(PqQuorumError::InvalidLength {
                expected: HYBRID_QUORUM_SIG_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0] != HYBRID_QUORUM_VERSION {
            return Err(PqQuorumError::InvalidVersion(bytes[0]));
        }
        let pair = [bytes[1], bytes[2]];
        if pair[0] >= 3 || pair[1] >= 3 || pair[0] == pair[1] {
            return Err(PqQuorumError::InvalidSignerPair(pair));
        }
        let mut musig2_sig = [0u8; MUSIG2_SIG_LEN];
        musig2_sig.copy_from_slice(&bytes[3..3 + MUSIG2_SIG_LEN]);
        let sig0_start = 3 + MUSIG2_SIG_LEN;
        let sig1_start = sig0_start + MLDSA65_SIG_LEN;
        let mut sig0 = [0u8; MLDSA65_SIG_LEN];
        let mut sig1 = [0u8; MLDSA65_SIG_LEN];
        sig0.copy_from_slice(&bytes[sig0_start..sig1_start]);
        sig1.copy_from_slice(&bytes[sig1_start..]);
        Ok(Self {
            signer_indices: pair,
            musig2_sig,
            mldsa65_sigs: [sig0, sig1],
        })
    }
}

fn tagged_sha256(tag: &[u8], message: &[u8]) -> Hash {
    let t = Sha256::digest(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(message);
    h.finalize().into()
}

/// Compute the BIP-327 / go-quai MuSig2 key aggregation coefficients `(c_a, c_b)`
/// and aggregate compressed public key for ordered pair `[pk_a, pk_b]`.
pub fn musig2_key_agg_pair(
    pk_a: [u8; 33],
    pk_b: [u8; 33],
) -> Result<(Scalar, Scalar, [u8; 33]), PqQuorumError> {
    let pa = PublicKey::from_sec1_bytes(&pk_a).map_err(|_| PqQuorumError::InvalidSecp256k1Key)?;
    let pb = PublicKey::from_sec1_bytes(&pk_b).map_err(|_| PqQuorumError::InvalidSecp256k1Key)?;
    let encoded = [pk_a, pk_b];
    let fingerprint = tagged_sha256(b"KeyAgg list", &encoded.concat());
    let second = encoded.iter().find(|k| **k != encoded[0]);

    let coeff = |idx: usize| -> Scalar {
        if second == Some(&encoded[idx]) {
            Scalar::ONE
        } else {
            let mut msg = fingerprint.to_vec();
            msg.extend_from_slice(&encoded[idx]);
            <Scalar as Reduce<U256>>::reduce_bytes(
                &tagged_sha256(b"KeyAgg coefficient", &msg).into(),
            )
        }
    };
    let ca = coeff(0);
    let cb = coeff(1);
    let sum = ProjectivePoint::from(*pa.as_affine()) * ca
        + ProjectivePoint::from(*pb.as_affine()) * cb;
    let agg_pk =
        PublicKey::from_affine(sum.to_affine()).map_err(|_| PqQuorumError::AggregateKeyAtInfinity)?;
    let agg_bytes: [u8; 33] = agg_pk
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .map_err(|_| PqQuorumError::InvalidSecp256k1Key)?;
    Ok((ca, cb, agg_bytes))
}

/// Domain-separated message signed by each `ML-DSA-65` quorum member.
pub fn mldsa65_quorum_message(template_hash: &Hash, pair: [u8; 2], signer_index: u8) -> Vec<u8> {
    let mut msg = Vec::with_capacity(HYBRID_QUORUM_DOMAIN.len() + 3 + 32);
    msg.extend_from_slice(HYBRID_QUORUM_DOMAIN);
    msg.push(pair[0]);
    msg.push(pair[1]);
    msg.push(signer_index);
    msg.extend_from_slice(template_hash);
    msg
}

/// Produce a real 2-of-3 hybrid (`MuSig2 + 2x ML-DSA-65`) AuxPoW quorum signature.
///
/// The classical 64-byte `musig2_sig` is a real BIP-340 Schnorr signature under
/// the BIP-327 MuSig2 aggregate key for `[signer_a.index, signer_b.index]`, matching
/// `quai-consensus::auxiliary::Quorum::verify` bit-for-bit, paired with two independent
/// NIST FIPS 204 `ML-DSA-65` signatures over the domain-separated template hash.
pub fn sign_hybrid_quorum_2of3(
    template_hash: Hash,
    members: &[HybridQuorumMemberPubKey; 3],
    signer_a: &HybridQuorumMemberSecret,
    signer_b: &HybridQuorumMemberSecret,
    aux_rand: &[u8; 32],
) -> Result<HybridQuorumSignature, PqQuorumError> {
    let a = usize::from(signer_a.index);
    let b = usize::from(signer_b.index);
    if a >= 3 || b >= 3 || a == b {
        return Err(PqQuorumError::InvalidSignerPair([
            signer_a.index,
            signer_b.index,
        ]));
    }
    if members[a].ec_pk != signer_a.ec_pk
        || members[b].ec_pk != signer_b.ec_pk
        || members[a].mldsa65_pk != signer_a.mldsa65_pk
        || members[b].mldsa65_pk != signer_b.mldsa65_pk
    {
        return Err(PqQuorumError::InvalidSecp256k1Key);
    }

    let (ca, cb, agg_pk) = musig2_key_agg_pair(members[a].ec_pk, members[b].ec_pk)?;
    let sk_a =
        SecretKey::from_slice(&signer_a.ec_sk).map_err(|_| PqQuorumError::InvalidSecp256k1Key)?;
    let sk_b =
        SecretKey::from_slice(&signer_b.ec_sk).map_err(|_| PqQuorumError::InvalidSecp256k1Key)?;
    let mut d_agg = Scalar::from(*sk_a.to_nonzero_scalar()) * ca
        + Scalar::from(*sk_b.to_nonzero_scalar()) * cb;
    if agg_pk[0] == 0x03 {
        // BIP-340 requires even-Y aggregate public key -> negate aggregate secret scalar.
        d_agg = -d_agg;
    }
    if bool::from(d_agg.is_zero()) {
        return Err(PqQuorumError::AggregateKeyAtInfinity);
    }
    let agg_bytes: [u8; 32] = d_agg.to_repr().into();
    let schnorr_sk = k256::schnorr::SigningKey::from_bytes(&agg_bytes)
        .map_err(|_| PqQuorumError::SigningFailed)?;
    let musig2_sig_obj = schnorr_sk
        .sign_raw(&template_hash, aux_rand)
        .map_err(|_| PqQuorumError::SigningFailed)?;
    let mut musig2_sig = [0u8; MUSIG2_SIG_LEN];
    musig2_sig.copy_from_slice(&musig2_sig_obj.to_bytes());

    let pair = [signer_a.index, signer_b.index];
    let dsa_sk_a = ml_dsa_65::PrivateKey::try_from_bytes(signer_a.mldsa65_sk)
        .map_err(|_| PqQuorumError::InvalidMlDsa65Key)?;
    let dsa_sk_b = ml_dsa_65::PrivateKey::try_from_bytes(signer_b.mldsa65_sk)
        .map_err(|_| PqQuorumError::InvalidMlDsa65Key)?;
    let msg_a = mldsa65_quorum_message(&template_hash, pair, signer_a.index);
    let msg_b = mldsa65_quorum_message(&template_hash, pair, signer_b.index);
    let sig_a = dsa_sk_a
        .try_sign_with_seed(aux_rand, &msg_a, &[])
        .map_err(|_| PqQuorumError::SigningFailed)?;
    let sig_b = dsa_sk_b
        .try_sign_with_seed(aux_rand, &msg_b, &[])
        .map_err(|_| PqQuorumError::SigningFailed)?;

    Ok(HybridQuorumSignature {
        signer_indices: pair,
        musig2_sig,
        mldsa65_sigs: [sig_a, sig_b],
    })
}

/// Verify a standalone `ML-DSA-65` quorum member signature.
pub fn verify_mldsa65_member_sig(
    pk_bytes: &[u8; MLDSA65_PK_LEN],
    template_hash: &Hash,
    pair: [u8; 2],
    signer_index: u8,
    sig_bytes: &[u8; MLDSA65_SIG_LEN],
) -> bool {
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes) else {
        return false;
    };
    let msg = mldsa65_quorum_message(template_hash, pair, signer_index);
    pk.verify(&msg, sig_bytes, &[])
}
