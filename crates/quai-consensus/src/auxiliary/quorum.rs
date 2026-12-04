use crate::Error;
use k256::{
    elliptic_curve::{bigint::U256, ops::Reduce, sec1::ToEncodedPoint},
    ProjectivePoint, PublicKey, Scalar,
};
use quai_primitives::Hash;
use sha2::{Digest, Sha256};
/// params.MuSig2PublicKeys, from the chain spec.
pub const PINNED_KEYS: [&str; 3] = quai_primitives::spec::MUSIG2_PUBLIC_KEYS;
pub const PAIRS: [[usize; 2]; 6] = [[0, 1], [1, 0], [0, 2], [2, 0], [1, 2], [2, 1]];
fn tagged(tag: &[u8], message: &[u8]) -> Hash {
    let t = Sha256::digest(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(message);
    h.finalize().into()
}
/// Trusted chain-configuration keys. No key material is read from an incoming proof.
#[derive(Clone)]
pub struct Quorum {
    keys: [[u8; 33]; 3],
    aggregate: [[u8; 33]; 6],
    verifiers: Option<[k256::schnorr::VerifyingKey; 6]>,
}
/// The compiled-in quorum keys (params.MuSig2PublicKeys).
fn pinned_keys() -> Result<[[u8; 33]; 3], Error> {
    let mut out = [[0u8; 33]; 3];
    for (key, hex) in out.iter_mut().zip(PINNED_KEYS) {
        *key = quai_primitives::decode_hex(&format!("0x{hex}"))
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::Invalid("pinned quorum key"))?;
    }
    Ok(out)
}
impl Quorum {
    /// The quorum of a chain spec (params.MuSig2PublicKeys for go-quai).
    pub fn for_spec(spec: &quai_primitives::spec::ChainSpec) -> Result<Self, Error> {
        Self::from_trusted_keys(spec.quorum_keys)
    }
    /// Compile-time pinned MuSig2 quorum keys (fails closed if ever malformed).
    pub fn pinned() -> Self {
        pinned_keys()
            .and_then(Self::from_trusted_keys)
            .unwrap_or(Self {
                keys: [[0u8; 33]; 3],
                aggregate: [[0u8; 33]; 6],
                verifiers: None,
            })
    }
    pub fn from_trusted_keys(keys: [[u8; 33]; 3]) -> Result<Self, Error> {
        let parsed = keys
            .iter()
            .map(|k| PublicKey::from_sec1_bytes(k).map_err(|_| Error::Invalid("quorum public key")))
            .collect::<Result<Vec<_>, _>>()?;
        let mut aggregate = Vec::new();
        let mut verifiers = Vec::new();
        for [a, b] in PAIRS {
            let encoded = [keys[a], keys[b]];
            let fingerprint = tagged(b"KeyAgg list", &encoded.concat());
            let second = encoded.iter().find(|k| **k != encoded[0]);
            let mut sum = ProjectivePoint::IDENTITY;
            for (index, key) in [a, b].iter().enumerate() {
                let coefficient = if second == Some(&encoded[index]) {
                    Scalar::ONE
                } else {
                    let mut message = fingerprint.to_vec();
                    message.extend(encoded[index]);
                    <Scalar as Reduce<U256>>::reduce_bytes(
                        &tagged(b"KeyAgg coefficient", &message).into(),
                    )
                };
                sum += ProjectivePoint::from(*parsed[*key].as_affine()) * coefficient;
            }
            let p = PublicKey::from_affine(sum.to_affine())
                .map_err(|_| Error::Invalid("quorum aggregate at infinity"))?;
            let p: [u8; 33] = p
                .to_encoded_point(true)
                .as_bytes()
                .try_into()
                .map_err(|_| Error::Invalid("quorum aggregate encoding"))?;
            verifiers.push(
                k256::schnorr::VerifyingKey::from_bytes(&p[1..])
                    .map_err(|_| Error::Invalid("quorum x-only key"))?,
            );
            aggregate.push(p);
        }
        Ok(Self {
            keys,
            aggregate: aggregate
                .try_into()
                .map_err(|_| Error::Invalid("quorum aggregate count"))?,
            verifiers: Some(
                verifiers
                    .try_into()
                    .map_err(|_| Error::Invalid("quorum verifier count"))?,
            ),
        })
    }
    pub fn keys(&self) -> &[[u8; 33]; 3] {
        &self.keys
    }
    pub fn aggregate_keys(&self) -> &[[u8; 33]; 6] {
        &self.aggregate
    }
    pub fn verify(&self, message: Hash, signature: &[u8]) -> bool {
        let Some(verifiers) = self.verifiers.as_ref() else {
            return false;
        };
        if signature.len() != 64 {
            return false;
        }
        let Ok(signature) = k256::schnorr::Signature::try_from(signature) else {
            return false;
        };
        verifiers
            .iter()
            .any(|k| k.verify_raw(&message, &signature).is_ok())
    }
    /// Verify a 64-byte MuSig2 signature specifically against the aggregate key
    /// of the ordered quorum signer pair `[a, b]`.
    pub fn verify_pair(&self, pair: [u8; 2], message: Hash, signature: &[u8]) -> bool {
        let Some(verifiers) = self.verifiers.as_ref() else {
            return false;
        };
        if signature.len() != 64 {
            return false;
        }
        let Ok(signature) = k256::schnorr::Signature::try_from(signature) else {
            return false;
        };
        let target = [usize::from(pair[0]), usize::from(pair[1])];
        let Some(pos) = PAIRS.iter().position(|p| *p == target) else {
            return false;
        };
        verifiers[pos].verify_raw(&message, &signature).is_ok()
    }
}

/// Fork-gated hybrid 2-of-3 AuxPoW quorum requiring BOTH classical `MuSig2`
/// AND two distinct NIST FIPS 204 `ML-DSA-65` member signatures over the
/// AuxPoW template hash. Mainnet `colosseum` continues using `Quorum` untouched.
#[derive(Clone)]
pub struct HybridQuorum {
    classical: Quorum,
    mldsa65_keys: [[u8; quai_primitives::pq_quorum::MLDSA65_PK_LEN]; 3],
}

impl HybridQuorum {
    pub fn from_trusted_members(
        members: &[quai_primitives::pq_quorum::HybridQuorumMemberPubKey; 3],
    ) -> Result<Self, Error> {
        let ec_keys = [members[0].ec_pk, members[1].ec_pk, members[2].ec_pk];
        let classical = Quorum::from_trusted_keys(ec_keys)?;
        let mldsa65_keys = [
            members[0].mldsa65_pk,
            members[1].mldsa65_pk,
            members[2].mldsa65_pk,
        ];
        Ok(Self {
            classical,
            mldsa65_keys,
        })
    }

    pub fn classical(&self) -> &Quorum {
        &self.classical
    }

    pub fn mldsa65_keys(&self) -> &[[u8; quai_primitives::pq_quorum::MLDSA65_PK_LEN]; 3] {
        &self.mldsa65_keys
    }

    /// Strict hybrid AND-combiner verification:
    /// 1. Decodes the 6,685-byte hybrid quorum envelope (version `0x01`, distinct pair `[a, b]`).
    /// 2. Verifies the 64-byte `MuSig2` signature against the EXACT aggregate key for `[a, b]`.
    /// 3. Verifies BOTH `ML-DSA-65` signatures against trusted member keys `a` and `b`.
    pub fn verify_hybrid(&self, template_hash: Hash, hybrid_sig: &[u8]) -> bool {
        let Ok(sig) = quai_primitives::pq_quorum::HybridQuorumSignature::decode(hybrid_sig) else {
            return false;
        };
        let pair = sig.signer_indices;
        if !self.classical.verify_pair(pair, template_hash, &sig.musig2_sig) {
            return false;
        }
        let a = usize::from(pair[0]);
        let b = usize::from(pair[1]);
        quai_primitives::pq_quorum::verify_mldsa65_member_sig(
            &self.mldsa65_keys[a],
            &template_hash,
            pair,
            pair[0],
            &sig.mldsa65_sigs[0],
        ) && quai_primitives::pq_quorum::verify_mldsa65_member_sig(
            &self.mldsa65_keys[b],
            &template_hash,
            pair,
            pair[1],
            &sig.mldsa65_sigs[1],
        )
    }
}
