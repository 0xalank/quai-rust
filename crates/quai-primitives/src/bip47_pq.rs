//! Zero-hardfork Qi Payment Codes v2 (`BIP-47 v2`):
//! - Channel-amortized hybrid `secp256k1 + NIST FIPS 203 ML-KEM-768` handshake
//!   (1,124-byte notification payload: `version(1) || eph_ec_pk(33) || kem_ct(1088) || view_tag(2)`).
//! - Hardened `HKDF-SHA3-256` derivation from BIP-39 seeds to stateless NIST FIPS 204
//!   `ML-DSA-44` signing keys (coin type `994' = 0x800003e2`).
//! - Exact Quai 9-bit shard + Qi ledger bit `1` address grinding
//!   (`addr[0] == (region << 4) | zone && (addr[1] & 0x80) == 0x80`).
//! - Authenticated `AES-256-GCM` stealth address manifest sealing under the channel root,
//!   amortizing the 1,124 B PQ handshake across hundreds or thousands of Qi payments.
//!
//! 100% stateless cryptography (no WOTS+/XMSS/SHRINCS) so heavy Qi mining coinbase
//! address reuse remains safe.
use crate::{
    transaction::{keccak, Address},
    Hash,
};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use fips203::{
    ml_kem_768,
    traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes},
};
use fips204::{
    ml_dsa_44,
    traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes},
};
use hkdf::Hkdf;
use k256::{
    ecdh::diffie_hellman,
    elliptic_curve::sec1::ToEncodedPoint,
    PublicKey, SecretKey,
};
use sha3::Sha3_256;

/// BIP-47 v2 hybrid PQ notification version byte.
pub const NOTIFICATION_VERSION: u8 = 0x02;
/// Compressed `secp256k1` public key length in bytes.
pub const SECP256K1_PK_LEN: usize = 33;
/// NIST FIPS 203 `ML-KEM-768` encapsulation key length in bytes.
pub const MLKEM768_EK_LEN: usize = 1184;
/// NIST FIPS 203 `ML-KEM-768` ciphertext length in bytes.
pub const MLKEM768_CT_LEN: usize = 1088;
/// NIST FIPS 203 `ML-KEM-768` shared secret length in bytes.
pub const MLKEM768_SS_LEN: usize = 32;
/// View-tag length in bytes for fast receiver notification filtering.
pub const VIEW_TAG_LEN: usize = 2;
/// Exact BIP-47 v2 notification payload length: `1 + 33 + 1088 + 2 = 1,124 B`.
pub const NOTIFICATION_LEN: usize = 1 + SECP256K1_PK_LEN + MLKEM768_CT_LEN + VIEW_TAG_LEN;
/// Encoded BIP-47 v2 payment code length: `1 + 33 + 1184 = 1,218 B`.
pub const PAYMENT_CODE_V2_LEN: usize = 1 + SECP256K1_PK_LEN + MLKEM768_EK_LEN;
/// NIST FIPS 204 `ML-DSA-44` public key length in bytes.
pub const MLDSA44_PK_LEN: usize = 1312;
/// NIST FIPS 204 `ML-DSA-44` secret key length in bytes.
pub const MLDSA44_SK_LEN: usize = 2560;
/// NIST FIPS 204 `ML-DSA-44` signature length in bytes.
pub const MLDSA44_SIG_LEN: usize = 2420;
/// Hardened SLIP-44 coin type for Quai/Qi (`994' = 0x800003e2`).
pub const QUAI_COIN_TYPE_HARDENED: u32 = 0x8000_03e2;

pub const CHANNEL_SALT: &[u8] = b"quai-qi-bip47-v2";
pub const CHANNEL_INFO: &[u8] = b"channel-root";
pub const VIEW_TAG_DOMAIN: &[u8] = b"view-tag";
pub const MLDSA44_DERIVE_SALT: &[u8] = b"quai-qi-mldsa44-v1";
pub const MANIFEST_NONCE_DOMAIN: &[u8] = b"quai-qi-bip47-v2-manifest-nonce";
pub const MANIFEST_AAD_PREFIX: &[u8] = b"quai-qi-bip47-v2-manifest";

/// Maximum address grind iterations before aborting (expected ~512 iterations for 9 bits).
pub const MAX_GRIND_NONCES: u32 = 1_000_000;

/// Errors returned by BIP-47 v2 hybrid key exchange, derivation, and manifest sealing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bip47Error {
    InvalidVersion(u8),
    InvalidLength { expected: usize, actual: usize },
    InvalidSecp256k1Key,
    InvalidMlKemKey,
    InvalidMlKemCiphertext,
    MlKemDecapsFailed,
    HkdfExpandFailed,
    InvalidShard { region: u8, zone: u8 },
    AddressGrindExhausted,
    ManifestSealFailed,
    ManifestOpenFailed,
    ManifestMalformed,
}

impl std::fmt::Display for Bip47Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidVersion(v) => write!(f, "unsupported BIP-47 v2 version 0x{v:02x}"),
            Self::InvalidLength { expected, actual } => {
                write!(f, "invalid BIP-47 v2 length: expected {expected}, got {actual}")
            }
            Self::InvalidSecp256k1Key => write!(f, "invalid secp256k1 key"),
            Self::InvalidMlKemKey => write!(f, "invalid ML-KEM-768 encapsulation key"),
            Self::InvalidMlKemCiphertext => write!(f, "invalid ML-KEM-768 ciphertext"),
            Self::MlKemDecapsFailed => write!(f, "ML-KEM-768 decapsulation failed"),
            Self::HkdfExpandFailed => write!(f, "HKDF-SHA3-256 expansion failed"),
            Self::InvalidShard { region, zone } => {
                write!(f, "invalid Quai shard ({region}, {zone})")
            }
            Self::AddressGrindExhausted => {
                write!(f, "Qi address shard+ledger grind exhausted limit")
            }
            Self::ManifestSealFailed => write!(f, "AES-256-GCM manifest encryption failed"),
            Self::ManifestOpenFailed => write!(f, "AES-256-GCM manifest authentication failed"),
            Self::ManifestMalformed => write!(f, "decrypted Qi address manifest length invalid"),
        }
    }
}

impl std::error::Error for Bip47Error {}

/// Public BIP-47 v2 receiver payment code (`secp256k1` compressed PK + `ML-KEM-768` EK).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentCodeV2 {
    pub ec_pk: [u8; SECP256K1_PK_LEN],
    pub kem_ek: [u8; MLKEM768_EK_LEN],
}

impl PaymentCodeV2 {
    pub fn encode(&self) -> [u8; PAYMENT_CODE_V2_LEN] {
        let mut out = [0u8; PAYMENT_CODE_V2_LEN];
        out[0] = NOTIFICATION_VERSION;
        out[1..1 + SECP256K1_PK_LEN].copy_from_slice(&self.ec_pk);
        out[1 + SECP256K1_PK_LEN..].copy_from_slice(&self.kem_ek);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Bip47Error> {
        if bytes.len() != PAYMENT_CODE_V2_LEN {
            return Err(Bip47Error::InvalidLength {
                expected: PAYMENT_CODE_V2_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0] != NOTIFICATION_VERSION {
            return Err(Bip47Error::InvalidVersion(bytes[0]));
        }
        let mut ec_pk = [0u8; SECP256K1_PK_LEN];
        ec_pk.copy_from_slice(&bytes[1..1 + SECP256K1_PK_LEN]);
        let _ = PublicKey::from_sec1_bytes(&ec_pk).map_err(|_| Bip47Error::InvalidSecp256k1Key)?;
        let mut kem_ek = [0u8; MLKEM768_EK_LEN];
        kem_ek.copy_from_slice(&bytes[1 + SECP256K1_PK_LEN..]);
        let _ = ml_kem_768::EncapsKey::try_from_bytes(kem_ek)
            .map_err(|_| Bip47Error::InvalidMlKemKey)?;
        Ok(Self { ec_pk, kem_ek })
    }
}

/// Receiver long-term BIP-47 v2 hybrid secret material (`secp256k1` + `ML-KEM-768`).
#[derive(Clone)]
pub struct ReceiverSecret {
    ec_sk: [u8; 32],
    ec_pk: [u8; SECP256K1_PK_LEN],
    kem_ek: [u8; MLKEM768_EK_LEN],
    kem_dk: ml_kem_768::DecapsKey,
}

impl ReceiverSecret {
    /// Construct deterministically from a 32-byte `secp256k1` secret key and
    /// FIPS 203 `ML-KEM-768` 64-byte seed (`d || z`, matching Go `crypto/mlkem.NewDecapsulationKey768`
    /// and `@noble/post-quantum` `ml_kem768.keygen(seed64)`).
    pub fn from_seeds(
        ec_sk: [u8; 32],
        kem_seed_64: [u8; 64],
    ) -> Result<Self, Bip47Error> {
        let sk = SecretKey::from_slice(&ec_sk).map_err(|_| Bip47Error::InvalidSecp256k1Key)?;
        let pk_point = sk.public_key().to_encoded_point(true);
        let ec_pk: [u8; SECP256K1_PK_LEN] = pk_point
            .as_bytes()
            .try_into()
            .map_err(|_| Bip47Error::InvalidSecp256k1Key)?;
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&kem_seed_64[..32]);
        z.copy_from_slice(&kem_seed_64[32..]);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
        Ok(Self {
            ec_sk,
            ec_pk,
            kem_ek: ek.into_bytes(),
            kem_dk: dk,
        })
    }

    pub fn payment_code(&self) -> PaymentCodeV2 {
        PaymentCodeV2 {
            ec_pk: self.ec_pk,
            kem_ek: self.kem_ek,
        }
    }

    /// Decapsulate an incoming 1,124-byte notification payload. Returns `Ok(None)`
    /// if the 2-byte view tag does not match (fast receiver-side filtering), or
    /// `Ok(Some(channel_root))` on a valid match.
    pub fn receive_channel(
        &self,
        payload: &NotificationPayload,
    ) -> Result<Option<[u8; 32]>, Bip47Error> {
        if payload.version != NOTIFICATION_VERSION {
            return Err(Bip47Error::InvalidVersion(payload.version));
        }
        let sk =
            SecretKey::from_slice(&self.ec_sk).map_err(|_| Bip47Error::InvalidSecp256k1Key)?;
        let eph_pk = PublicKey::from_sec1_bytes(&payload.eph_ec_pk)
            .map_err(|_| Bip47Error::InvalidSecp256k1Key)?;
        let shared_point = diffie_hellman(sk.to_nonzero_scalar(), eph_pk.as_affine());
        let mut ec_shared = [0u8; 32];
        ec_shared.copy_from_slice(shared_point.raw_secret_bytes().as_slice());

        let ct = ml_kem_768::CipherText::try_from_bytes(payload.kem_ct)
            .map_err(|_| Bip47Error::InvalidMlKemCiphertext)?;
        let kem_ss = self
            .kem_dk
            .try_decaps(&ct)
            .map_err(|_| Bip47Error::MlKemDecapsFailed)?;
        let kem_shared = kem_ss.into_bytes();

        let channel_root = derive_channel_root(&ec_shared, &kem_shared)?;
        let expected_tag = compute_view_tag(&channel_root);
        let diff = (expected_tag[0] ^ payload.view_tag[0]) | (expected_tag[1] ^ payload.view_tag[1]);
        if diff != 0 {
            return Ok(None);
        }
        Ok(Some(channel_root))
    }
}

/// 1,124-byte BIP-47 v2 notification payload carried in a zero-hardfork channel setup message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationPayload {
    pub version: u8,
    pub eph_ec_pk: [u8; SECP256K1_PK_LEN],
    pub kem_ct: [u8; MLKEM768_CT_LEN],
    pub view_tag: [u8; VIEW_TAG_LEN],
}

impl NotificationPayload {
    pub fn encode(&self) -> [u8; NOTIFICATION_LEN] {
        let mut out = [0u8; NOTIFICATION_LEN];
        out[0] = self.version;
        out[1..1 + SECP256K1_PK_LEN].copy_from_slice(&self.eph_ec_pk);
        out[1 + SECP256K1_PK_LEN..1 + SECP256K1_PK_LEN + MLKEM768_CT_LEN]
            .copy_from_slice(&self.kem_ct);
        out[1 + SECP256K1_PK_LEN + MLKEM768_CT_LEN..].copy_from_slice(&self.view_tag);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Bip47Error> {
        if bytes.len() != NOTIFICATION_LEN {
            return Err(Bip47Error::InvalidLength {
                expected: NOTIFICATION_LEN,
                actual: bytes.len(),
            });
        }
        let version = bytes[0];
        if version != NOTIFICATION_VERSION {
            return Err(Bip47Error::InvalidVersion(version));
        }
        let mut eph_ec_pk = [0u8; SECP256K1_PK_LEN];
        eph_ec_pk.copy_from_slice(&bytes[1..1 + SECP256K1_PK_LEN]);
        let mut kem_ct = [0u8; MLKEM768_CT_LEN];
        kem_ct.copy_from_slice(&bytes[1 + SECP256K1_PK_LEN..1 + SECP256K1_PK_LEN + MLKEM768_CT_LEN]);
        let mut view_tag = [0u8; VIEW_TAG_LEN];
        view_tag.copy_from_slice(&bytes[1 + SECP256K1_PK_LEN + MLKEM768_CT_LEN..]);
        Ok(Self {
            version,
            eph_ec_pk,
            kem_ct,
            view_tag,
        })
    }
}

/// Output of sender-side BIP-47 v2 hybrid channel establishment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelHandshake {
    pub payload: NotificationPayload,
    pub ec_shared: [u8; 32],
    pub kem_shared: [u8; MLKEM768_SS_LEN],
    pub channel_root: [u8; 32],
}

/// Derive the 32-byte hybrid channel root via `HKDF-SHA3-256(ec_shared || kem_shared)`.
pub fn derive_channel_root(
    ec_shared: &[u8; 32],
    kem_shared: &[u8; MLKEM768_SS_LEN],
) -> Result<[u8; 32], Bip47Error> {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(ec_shared);
    ikm[32..].copy_from_slice(kem_shared);
    let hk = Hkdf::<Sha3_256>::new(Some(CHANNEL_SALT), &ikm);
    let mut root = [0u8; 32];
    hk.expand(CHANNEL_INFO, &mut root)
        .map_err(|_| Bip47Error::HkdfExpandFailed)?;
    Ok(root)
}

/// Compute the 2-byte notification view tag: `keccak256(channel_root || "view-tag")[0..2]`.
pub fn compute_view_tag(channel_root: &[u8; 32]) -> [u8; VIEW_TAG_LEN] {
    let mut buf = [0u8; 32 + 8];
    buf[..32].copy_from_slice(channel_root);
    buf[32..].copy_from_slice(VIEW_TAG_DOMAIN);
    let digest = keccak(&buf);
    [digest[0], digest[1]]
}

/// Sender-side deterministic hybrid channel handshake (`secp256k1` ECDH + FIPS 203 `ML-KEM-768`).
///
/// `eph_ec_sk` is the 32-byte ephemeral `secp256k1` secret key and `kem_m` is the
/// 32-byte FIPS 203 `ML-KEM.Encaps_internal` randomness seed.
pub fn initiate_channel_deterministic(
    receiver_code: &PaymentCodeV2,
    eph_ec_sk: [u8; 32],
    kem_m: [u8; 32],
) -> Result<ChannelHandshake, Bip47Error> {
    let eph_sk = SecretKey::from_slice(&eph_ec_sk).map_err(|_| Bip47Error::InvalidSecp256k1Key)?;
    let eph_pk_point = eph_sk.public_key().to_encoded_point(true);
    let eph_ec_pk: [u8; SECP256K1_PK_LEN] = eph_pk_point
        .as_bytes()
        .try_into()
        .map_err(|_| Bip47Error::InvalidSecp256k1Key)?;

    let rec_pk = PublicKey::from_sec1_bytes(&receiver_code.ec_pk)
        .map_err(|_| Bip47Error::InvalidSecp256k1Key)?;
    let shared_point = diffie_hellman(eph_sk.to_nonzero_scalar(), rec_pk.as_affine());
    let mut ec_shared = [0u8; 32];
    ec_shared.copy_from_slice(shared_point.raw_secret_bytes().as_slice());

    let ek = ml_kem_768::EncapsKey::try_from_bytes(receiver_code.kem_ek)
        .map_err(|_| Bip47Error::InvalidMlKemKey)?;
    let (kem_ss, kem_ct_obj) = ek.encaps_from_seed(&kem_m);
    let kem_shared = kem_ss.into_bytes();
    let kem_ct = kem_ct_obj.into_bytes();

    let channel_root = derive_channel_root(&ec_shared, &kem_shared)?;
    let view_tag = compute_view_tag(&channel_root);

    Ok(ChannelHandshake {
        payload: NotificationPayload {
            version: NOTIFICATION_VERSION,
            eph_ec_pk,
            kem_ct,
            view_tag,
        },
        ec_shared,
        kem_shared,
        channel_root,
    })
}

/// Hardened BIP-39 / `HKDF-SHA3-256` derivation of a 32-byte `ML-DSA-44` seed `xi`
/// for Quai/Qi SLIP-44 coin type `994'` (`0x800003e2`).
pub fn derive_mldsa44_seed(master_seed: &[u8], index: u32) -> Result<[u8; 32], Bip47Error> {
    let mut info = [0u8; 8];
    info[..4].copy_from_slice(&QUAI_COIN_TYPE_HARDENED.to_be_bytes());
    info[4..].copy_from_slice(&index.to_be_bytes());
    let hk = Hkdf::<Sha3_256>::new(Some(MLDSA44_DERIVE_SALT), master_seed);
    let mut xi = [0u8; 32];
    hk.expand(&info, &mut xi)
        .map_err(|_| Bip47Error::HkdfExpandFailed)?;
    Ok(xi)
}

/// Derived stateless NIST FIPS 204 `ML-DSA-44` Qi account keypair + shard-routed address.
#[derive(Clone)]
pub struct DerivedQiKey {
    pub index: u32,
    pub seed: [u8; 32],
    pub pub_key: [u8; MLDSA44_PK_LEN],
    pub sec_key: [u8; MLDSA44_SK_LEN],
    pub address: Address,
    pub grind_nonce: u32,
}

/// Derive a hardened stateless `ML-DSA-44` Qi keypair and grind its exact 9-bit
/// shard + Qi ledger bit (`1`) address from `master_seed`.
pub fn derive_qi_key(
    master_seed: &[u8],
    region: u8,
    zone: u8,
    index: u32,
) -> Result<DerivedQiKey, Bip47Error> {
    let seed = derive_mldsa44_seed(master_seed, index)?;
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed);
    let pub_key = pk.into_bytes();
    let sec_key = sk.into_bytes();
    let (address, grind_nonce) = derive_qi_address(region, zone, &pub_key)?;
    Ok(DerivedQiKey {
        index,
        seed,
        pub_key,
        sec_key,
        address,
        grind_nonce,
    })
}

/// Grind a 20-byte Qi address preserving Quai's exact 9-bit shard routing byte
/// (`(region << 4) | zone`) and Qi ledger bit (`addr[1] & 0x80 == 0x80`).
///
/// Uses `keccak256(pq_pub_key || nonce_u32_be)[12..32]` so verification is O(1)
/// (a single Keccak-256 hash given `(pq_pub_key, grind_nonce)`).
pub fn derive_qi_address(
    region: u8,
    zone: u8,
    pq_pub_key: &[u8],
) -> Result<(Address, u32), Bip47Error> {
    if region > 0x0f || zone > 0x0f {
        return Err(Bip47Error::InvalidShard { region, zone });
    }
    let prefix = (region << 4) | (zone & 0x0f);
    let mut preimage = Vec::with_capacity(pq_pub_key.len() + 4);
    preimage.extend_from_slice(pq_pub_key);
    preimage.extend_from_slice(&[0u8; 4]);
    let nonce_offset = pq_pub_key.len();

    for nonce in 0..MAX_GRIND_NONCES {
        preimage[nonce_offset..].copy_from_slice(&nonce.to_be_bytes());
        let h: Hash = keccak(&preimage);
        if h[12] == prefix && (h[13] & 0x80) == 0x80 {
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&h[12..32]);
            return Ok((addr, nonce));
        }
    }
    Err(Bip47Error::AddressGrindExhausted)
}

/// Verify in O(1) that `expected` is the exact shard+Qi address derived from
/// `(region, zone, pq_pub_key, grind_nonce)`.
pub fn verify_qi_address(
    region: u8,
    zone: u8,
    pq_pub_key: &[u8],
    grind_nonce: u32,
    expected: &Address,
) -> bool {
    if region > 0x0f || zone > 0x0f {
        return false;
    }
    let prefix = (region << 4) | (zone & 0x0f);
    if expected[0] != prefix || (expected[1] & 0x80) != 0x80 {
        return false;
    }
    let mut preimage = Vec::with_capacity(pq_pub_key.len() + 4);
    preimage.extend_from_slice(pq_pub_key);
    preimage.extend_from_slice(&grind_nonce.to_be_bytes());
    let h = keccak(&preimage);
    &h[12..32] == expected
}

fn manifest_nonce_and_aad(batch_seq: u32) -> ([u8; 12], Vec<u8>) {
    let seq = batch_seq.to_be_bytes();
    let mut nonce_pre = Vec::with_capacity(MANIFEST_NONCE_DOMAIN.len() + 4);
    nonce_pre.extend_from_slice(MANIFEST_NONCE_DOMAIN);
    nonce_pre.extend_from_slice(&seq);
    let h = keccak(&nonce_pre);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&h[..12]);

    let mut aad = Vec::with_capacity(MANIFEST_AAD_PREFIX.len() + 4);
    aad.extend_from_slice(MANIFEST_AAD_PREFIX);
    aad.extend_from_slice(&seq);
    (nonce, aad)
}

/// Encrypt a batch of pre-derived Qi stealth addresses under `channel_root` using
/// `AES-256-GCM`, amortizing the one-time 1,124 B PQ handshake over arbitrarily many payments.
pub fn seal_address_manifest(
    channel_root: &[u8; 32],
    batch_seq: u32,
    addresses: &[Address],
) -> Result<Vec<u8>, Bip47Error> {
    let cipher = Aes256Gcm::new_from_slice(channel_root)
        .map_err(|_| Bip47Error::ManifestSealFailed)?;
    let (nonce_bytes, aad) = manifest_nonce_and_aad(batch_seq);
    let mut plaintext = Vec::with_capacity(addresses.len() * 20);
    for addr in addresses {
        plaintext.extend_from_slice(addr);
    }
    cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Bip47Error::ManifestSealFailed)
}

/// Decrypt and authenticate a batch of Qi stealth addresses under `channel_root`.
pub fn open_address_manifest(
    channel_root: &[u8; 32],
    batch_seq: u32,
    ciphertext: &[u8],
) -> Result<Vec<Address>, Bip47Error> {
    let cipher = Aes256Gcm::new_from_slice(channel_root)
        .map_err(|_| Bip47Error::ManifestOpenFailed)?;
    let (nonce_bytes, aad) = manifest_nonce_and_aad(batch_seq);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| Bip47Error::ManifestOpenFailed)?;
    if plaintext.len() % 20 != 0 {
        return Err(Bip47Error::ManifestMalformed);
    }
    let mut out = Vec::with_capacity(plaintext.len() / 20);
    for chunk in plaintext.chunks_exact(20) {
        let mut addr = [0u8; 20];
        addr.copy_from_slice(chunk);
        out.push(addr);
    }
    Ok(out)
}
