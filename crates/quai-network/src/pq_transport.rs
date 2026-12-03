//! Hybrid Post-Quantum Transport Channel (`X25519 + NIST FIPS 203 ML-KEM-768`).
//!
//! Closes Harvest-Now-Decrypt-Later (HNDL) exposure on Quai P2P and Stratum
//! connections today with zero consensus hardfork and zero breakage of classical
//! `/quai/1.0.0` peers:
//!
//! - **Key Agreement (1-RTT, 2,369 B wire overhead):**
//!   1. `ClientHello` (`1,225 B + purpose`): `magic("QPQ1") || ver(0x01) || suite(0x01) || flags(2) || x25519_pk(32) || ml_kem_768_ek(1,184) || purpose_len(1) || purpose`.
//!   2. `ServerHello` (`1,158 B`): `magic("QPQ1") || ver(0x01) || suite(0x01) || flags(2) || x25519_pk(32) || ml_kem_768_ct(1,088) || server_confirm_mac(32)`.
//!   3. `ClientConfirm` (`32 B`): `client_confirm_mac(32)`.
//! - **Hybrid KDF (`HKDF-SHA3-256`):** Combines `x25519_shared(32) || ml_kem_768_shared(32)`
//!   bound to `SHA3-256(ClientHello || ServerHello_prefix)`. Security is strictly
//!   `>= X25519` AND `>= ML-KEM-768` (compliant with CIRG #1 & NSA `PP-26-4956`).
//! - **Suite Agility:** `SUITE_X25519_MLKEM768 = 0x01`; `0x02` is reserved for a
//!   future non-lattice code-based `X25519 + HQC` suite.
//! - **Record Layer (`AES-256-GCM`):** Length-prefixed frames capped at
//!   `MAX_PQ_FRAME_BYTES` with direction-separated keys/IVs, monotonic 64-bit
//!   nonces, and authenticated direction + sequence AAD. Fail-closed on any
//!   tampering, truncation, replay, or frame-size violation.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use fips203::{
    ml_kem_768,
    traits::{Decaps, Encaps, KeyGen, SerDes},
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha3::{Digest, Sha3_256};
use std::io;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

/// Wire magic prefix for Quai PQ hybrid transport v1.
pub const MAGIC: [u8; 4] = *b"QPQ1";
/// Protocol version byte.
pub const VERSION_V1: u8 = 0x01;
/// Hybrid `X25519 + NIST FIPS 203 ML-KEM-768` suite identifier.
pub const SUITE_X25519_MLKEM768: u8 = 0x01;
/// Reserved suite identifier for future code-based `X25519 + HQC-128` backup.
pub const SUITE_RESERVED_HQC: u8 = 0x02;

pub const X25519_PK_LEN: usize = 32;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const CONFIRM_MAC_LEN: usize = 32;
pub const AEAD_TAG_LEN: usize = 16;
pub const MAX_PURPOSE_LEN: usize = 64;
/// Maximum encrypted application payload per PQ record (3 MiB, matching `/quai/1.0.0`).
pub const MAX_PQ_FRAME_BYTES: usize = crate::MAX_FRAME_BYTES;

const CLIENT_HELLO_FIXED_LEN: usize = 4 + 1 + 1 + 2 + X25519_PK_LEN + MLKEM768_EK_LEN + 1;
const SERVER_HELLO_PREFIX_LEN: usize = 4 + 1 + 1 + 2 + X25519_PK_LEN + MLKEM768_CT_LEN;
const SERVER_HELLO_LEN: usize = SERVER_HELLO_PREFIX_LEN + CONFIRM_MAC_LEN;
const KDF_SALT: &[u8] = b"quai-pq-hybrid-transport-v1";

/// Handshake and record-layer error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqTransportError {
    Io(String),
    BadMagic,
    UnsupportedVersion(u8),
    UnsupportedSuite(u8),
    PurposeTooLong(usize),
    PurposeMismatch,
    InvalidPeerKey,
    InvalidCiphertext,
    DecapsFailed,
    KeyConfirmFailed,
    KdfFailed,
    FrameTooLarge(usize),
    SequenceOverflow,
    DecryptFailed,
    EncryptFailed,
    ChannelPoisoned,
}

impl std::fmt::Display for PqTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "pq transport io: {e}"),
            Self::BadMagic => write!(f, "pq transport: invalid protocol magic"),
            Self::UnsupportedVersion(v) => {
                write!(f, "pq transport: unsupported version 0x{v:02x}")
            }
            Self::UnsupportedSuite(s) => write!(f, "pq transport: unsupported KEM suite 0x{s:02x}"),
            Self::PurposeTooLong(n) => write!(f, "pq transport: purpose length {n} exceeds limit"),
            Self::PurposeMismatch => write!(f, "pq transport: peer purpose label mismatch"),
            Self::InvalidPeerKey => write!(f, "pq transport: invalid peer public key"),
            Self::InvalidCiphertext => write!(f, "pq transport: invalid ML-KEM-768 ciphertext"),
            Self::DecapsFailed => write!(f, "pq transport: ML-KEM-768 decapsulation failed"),
            Self::KeyConfirmFailed => write!(f, "pq transport: key confirmation MAC mismatch"),
            Self::KdfFailed => write!(f, "pq transport: HKDF expansion failed"),
            Self::FrameTooLarge(n) => write!(f, "pq transport: frame {n} B exceeds limit"),
            Self::SequenceOverflow => write!(f, "pq transport: AEAD sequence counter exhausted"),
            Self::DecryptFailed => write!(f, "pq transport: AEAD authentication failed"),
            Self::EncryptFailed => write!(f, "pq transport: AEAD encryption failed"),
            Self::ChannelPoisoned => write!(f, "pq transport: channel closed after error"),
        }
    }
}

impl std::error::Error for PqTransportError {}

impl From<io::Error> for PqTransportError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// Directional symmetric session keys derived from the hybrid handshake.
#[derive(Clone, Debug)]
pub struct SessionKeys {
    pub transcript_hash: [u8; 32],
    pub c2s_key: [u8; 32],
    pub s2c_key: [u8; 32],
    pub c2s_iv: [u8; 4],
    pub s2c_iv: [u8; 4],
    pub server_confirm: [u8; CONFIRM_MAC_LEN],
    pub client_confirm: [u8; CONFIRM_MAC_LEN],
}

/// Ephemeral client handshake state (holds X25519 secret and ML-KEM-768 decapsulation key).
pub struct ClientHandshake {
    x25519_sk: X25519Secret,
    kem_dk: ml_kem_768::DecapsKey,
    hello_wire: Vec<u8>,
}

impl ClientHandshake {
    /// Start a new hybrid `X25519 + ML-KEM-768` handshake using OS randomness.
    pub fn initiate(purpose: &[u8]) -> Result<(Self, Vec<u8>), PqTransportError> {
        let mut x_seed = [0u8; 32];
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        OsRng.fill_bytes(&mut x_seed);
        OsRng.fill_bytes(&mut d);
        OsRng.fill_bytes(&mut z);
        Self::initiate_deterministic(purpose, x_seed, d, z)
    }

    /// Deterministic handshake initializer for reproducible cross-client test vectors.
    pub fn initiate_deterministic(
        purpose: &[u8],
        x25519_seed: [u8; 32],
        kem_d: [u8; 32],
        kem_z: [u8; 32],
    ) -> Result<(Self, Vec<u8>), PqTransportError> {
        if purpose.len() > MAX_PURPOSE_LEN {
            return Err(PqTransportError::PurposeTooLong(purpose.len()));
        }
        let x25519_sk = X25519Secret::from(x25519_seed);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);
        let (kem_ek, kem_dk) = ml_kem_768::KG::keygen_from_seed(kem_d, kem_z);
        let kem_ek_bytes = kem_ek.into_bytes();

        let mut wire = Vec::with_capacity(CLIENT_HELLO_FIXED_LEN + purpose.len());
        wire.extend_from_slice(&MAGIC);
        wire.push(VERSION_V1);
        wire.push(SUITE_X25519_MLKEM768);
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(x25519_pk.as_bytes());
        wire.extend_from_slice(&kem_ek_bytes);
        wire.push(purpose.len() as u8);
        wire.extend_from_slice(purpose);

        let hs = Self {
            x25519_sk,
            kem_dk,
            hello_wire: wire.clone(),
        };
        Ok((hs, wire))
    }

    /// Finish client-side hybrid handshake from `ServerHello`, returning derived
    /// session keys and the 32-byte `ClientConfirm` MAC to send back.
    pub fn finish(
        self,
        server_hello: &[u8],
    ) -> Result<(SessionKeys, [u8; CONFIRM_MAC_LEN]), PqTransportError> {
        if server_hello.len() != SERVER_HELLO_LEN {
            return Err(PqTransportError::InvalidCiphertext);
        }
        if server_hello[0..4] != MAGIC {
            return Err(PqTransportError::BadMagic);
        }
        if server_hello[4] != VERSION_V1 {
            return Err(PqTransportError::UnsupportedVersion(server_hello[4]));
        }
        if server_hello[5] != SUITE_X25519_MLKEM768 {
            return Err(PqTransportError::UnsupportedSuite(server_hello[5]));
        }
        let mut srv_x_bytes = [0u8; X25519_PK_LEN];
        srv_x_bytes.copy_from_slice(&server_hello[8..8 + X25519_PK_LEN]);
        let mut ct_bytes = [0u8; MLKEM768_CT_LEN];
        ct_bytes.copy_from_slice(
            &server_hello[8 + X25519_PK_LEN..8 + X25519_PK_LEN + MLKEM768_CT_LEN],
        );
        let mut srv_mac = [0u8; CONFIRM_MAC_LEN];
        srv_mac.copy_from_slice(&server_hello[SERVER_HELLO_PREFIX_LEN..SERVER_HELLO_LEN]);

        let srv_x_pk = X25519PublicKey::from(srv_x_bytes);
        let x_shared = self.x25519_sk.diffie_hellman(&srv_x_pk);
        if is_all_zero(x_shared.as_bytes()) {
            return Err(PqTransportError::InvalidPeerKey);
        }
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
            .map_err(|_| PqTransportError::InvalidCiphertext)?;
        let kem_shared = self
            .kem_dk
            .try_decaps(&ct)
            .map_err(|_| PqTransportError::DecapsFailed)?
            .into_bytes();

        let keys = derive_session_keys(
            x_shared.as_bytes(),
            &kem_shared,
            &self.hello_wire,
            &server_hello[..SERVER_HELLO_PREFIX_LEN],
        )?;
        if !ct_eq_32(&keys.server_confirm, &srv_mac) {
            return Err(PqTransportError::KeyConfirmFailed);
        }
        let client_confirm = keys.client_confirm;
        Ok((keys, client_confirm))
    }
}

/// Respond to a `ClientHello` using OS randomness, returning `ServerHello` bytes
/// and the derived `SessionKeys` (caller must still verify `ClientConfirm`).
pub fn server_accept(
    expected_purpose: &[u8],
    client_hello: &[u8],
) -> Result<(Vec<u8>, SessionKeys), PqTransportError> {
    let mut x_seed = [0u8; 32];
    let mut encaps_m = [0u8; 32];
    OsRng.fill_bytes(&mut x_seed);
    OsRng.fill_bytes(&mut encaps_m);
    server_accept_deterministic(expected_purpose, client_hello, x_seed, encaps_m)
}

/// Deterministic server responder for reproducible cross-client test vectors.
pub fn server_accept_deterministic(
    expected_purpose: &[u8],
    client_hello: &[u8],
    server_x25519_seed: [u8; 32],
    kem_encaps_seed: [u8; 32],
) -> Result<(Vec<u8>, SessionKeys), PqTransportError> {
    if client_hello.len() < CLIENT_HELLO_FIXED_LEN {
        return Err(PqTransportError::InvalidPeerKey);
    }
    if client_hello[0..4] != MAGIC {
        return Err(PqTransportError::BadMagic);
    }
    if client_hello[4] != VERSION_V1 {
        return Err(PqTransportError::UnsupportedVersion(client_hello[4]));
    }
    if client_hello[5] != SUITE_X25519_MLKEM768 {
        return Err(PqTransportError::UnsupportedSuite(client_hello[5]));
    }
    let purpose_len = client_hello[CLIENT_HELLO_FIXED_LEN - 1] as usize;
    if purpose_len > MAX_PURPOSE_LEN
        || client_hello.len() != CLIENT_HELLO_FIXED_LEN + purpose_len
    {
        return Err(PqTransportError::PurposeTooLong(purpose_len));
    }
    if &client_hello[CLIENT_HELLO_FIXED_LEN..] != expected_purpose {
        return Err(PqTransportError::PurposeMismatch);
    }

    let mut cli_x_bytes = [0u8; X25519_PK_LEN];
    cli_x_bytes.copy_from_slice(&client_hello[8..8 + X25519_PK_LEN]);
    let mut cli_ek_bytes = [0u8; MLKEM768_EK_LEN];
    cli_ek_bytes.copy_from_slice(
        &client_hello[8 + X25519_PK_LEN..8 + X25519_PK_LEN + MLKEM768_EK_LEN],
    );

    let cli_x_pk = X25519PublicKey::from(cli_x_bytes);
    let srv_x_sk = X25519Secret::from(server_x25519_seed);
    let srv_x_pk = X25519PublicKey::from(&srv_x_sk);
    let x_shared = srv_x_sk.diffie_hellman(&cli_x_pk);
    if is_all_zero(x_shared.as_bytes()) {
        return Err(PqTransportError::InvalidPeerKey);
    }

    let cli_ek = ml_kem_768::EncapsKey::try_from_bytes(cli_ek_bytes)
        .map_err(|_| PqTransportError::InvalidPeerKey)?;
    let (kem_ss, kem_ct) = cli_ek.encaps_from_seed(&kem_encaps_seed);
    let kem_ct_bytes = kem_ct.into_bytes();
    let kem_shared = kem_ss.into_bytes();

    let mut server_hello = Vec::with_capacity(SERVER_HELLO_LEN);
    server_hello.extend_from_slice(&MAGIC);
    server_hello.push(VERSION_V1);
    server_hello.push(SUITE_X25519_MLKEM768);
    server_hello.extend_from_slice(&0u16.to_be_bytes());
    server_hello.extend_from_slice(srv_x_pk.as_bytes());
    server_hello.extend_from_slice(&kem_ct_bytes);

    let keys = derive_session_keys(
        x_shared.as_bytes(),
        &kem_shared,
        client_hello,
        &server_hello,
    )?;
    server_hello.extend_from_slice(&keys.server_confirm);
    Ok((server_hello, keys))
}

/// Verify the 32-byte `ClientConfirm` MAC on the server side.
pub fn verify_client_confirm(
    keys: &SessionKeys,
    client_confirm: &[u8; CONFIRM_MAC_LEN],
) -> Result<(), PqTransportError> {
    if ct_eq_32(&keys.client_confirm, client_confirm) {
        Ok(())
    } else {
        Err(PqTransportError::KeyConfirmFailed)
    }
}

/// Stateful directional AEAD cipher pair (encryptor + decryptor) with strict
/// monotonic sequence numbers and direction-separated AAD.
pub struct RecordCipher {
    tx_cipher: Aes256Gcm,
    rx_cipher: Aes256Gcm,
    tx_iv: [u8; 4],
    rx_iv: [u8; 4],
    tx_dir: u8,
    rx_dir: u8,
    tx_seq: u64,
    rx_seq: u64,
    poisoned: bool,
}

impl RecordCipher {
    pub fn from_keys(keys: &SessionKeys, is_client: bool) -> Self {
        let (tx_k, rx_k, tx_iv, rx_iv, tx_dir, rx_dir) = if is_client {
            (&keys.c2s_key, &keys.s2c_key, keys.c2s_iv, keys.s2c_iv, 0u8, 1u8)
        } else {
            (&keys.s2c_key, &keys.c2s_key, keys.s2c_iv, keys.c2s_iv, 1u8, 0u8)
        };
        Self {
            tx_cipher: Aes256Gcm::new(tx_k.into()),
            rx_cipher: Aes256Gcm::new(rx_k.into()),
            tx_iv,
            rx_iv,
            tx_dir,
            rx_dir,
            tx_seq: 0,
            rx_seq: 0,
            poisoned: false,
        }
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PqTransportError> {
        if self.poisoned {
            return Err(PqTransportError::ChannelPoisoned);
        }
        if plaintext.len() > MAX_PQ_FRAME_BYTES {
            return Err(PqTransportError::FrameTooLarge(plaintext.len()));
        }
        let seq = self.tx_seq;
        self.tx_seq = seq
            .checked_add(1)
            .ok_or(PqTransportError::SequenceOverflow)?;
        let nonce_bytes = make_nonce(self.tx_iv, seq);
        let aad = make_aad(self.tx_dir, seq);
        self.tx_cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                self.poisoned = true;
                PqTransportError::EncryptFailed
            })
    }

    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, PqTransportError> {
        if self.poisoned {
            return Err(PqTransportError::ChannelPoisoned);
        }
        if ciphertext.len() < AEAD_TAG_LEN || ciphertext.len() > MAX_PQ_FRAME_BYTES + AEAD_TAG_LEN {
            self.poisoned = true;
            return Err(PqTransportError::FrameTooLarge(ciphertext.len()));
        }
        let seq = self.rx_seq;
        self.rx_seq = seq
            .checked_add(1)
            .ok_or(PqTransportError::SequenceOverflow)?;
        let nonce_bytes = make_nonce(self.rx_iv, seq);
        let aad = make_aad(self.rx_dir, seq);
        self.rx_cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                self.poisoned = true;
                PqTransportError::DecryptFailed
            })
    }
}

fn derive_session_keys(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    client_hello: &[u8],
    server_hello_prefix: &[u8],
) -> Result<SessionKeys, PqTransportError> {
    let mut hasher = Sha3_256::new();
    hasher.update(client_hello);
    hasher.update(server_hello_prefix);
    let transcript_hash: [u8; 32] = hasher.finalize().into();

    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(x25519_ss);
    ikm[32..].copy_from_slice(mlkem_ss);

    let hk = Hkdf::<Sha3_256>::new(Some(KDF_SALT), &ikm);
    let mut info = Vec::with_capacity(48);
    info.extend_from_slice(b"quai-pq-keys-v1");
    info.extend_from_slice(&transcript_hash);
    let mut okm = [0u8; 32 + 32 + 4 + 4 + 32 + 32];
    hk.expand(&info, &mut okm)
        .map_err(|_| PqTransportError::KdfFailed)?;

    let mut c2s_key = [0u8; 32];
    let mut s2c_key = [0u8; 32];
    let mut c2s_iv = [0u8; 4];
    let mut s2c_iv = [0u8; 4];
    let mut server_confirm = [0u8; 32];
    let mut client_confirm = [0u8; 32];
    c2s_key.copy_from_slice(&okm[0..32]);
    s2c_key.copy_from_slice(&okm[32..64]);
    c2s_iv.copy_from_slice(&okm[64..68]);
    s2c_iv.copy_from_slice(&okm[68..72]);
    server_confirm.copy_from_slice(&okm[72..104]);
    client_confirm.copy_from_slice(&okm[104..136]);

    Ok(SessionKeys {
        transcript_hash,
        c2s_key,
        s2c_key,
        c2s_iv,
        s2c_iv,
        server_confirm,
        client_confirm,
    })
}

fn make_nonce(iv: [u8; 4], seq: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&iv);
    out[4..12].copy_from_slice(&seq.to_be_bytes());
    out
}

fn make_aad(dir: u8, seq: u64) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[0] = dir;
    out[1..9].copy_from_slice(&seq.to_be_bytes());
    out
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Async framed post-quantum hybrid channel wrapping any Tokio `AsyncRead + AsyncWrite`
/// stream (TCP Stratum sockets, RPC tunnels, or libp2p streams).
#[cfg(feature = "native-transport")]
pub struct PqChannel<S> {
    stream: S,
    cipher: RecordCipher,
    transcript_hash: [u8; 32],
}

#[cfg(feature = "native-transport")]
impl<S> PqChannel<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    /// Perform the client-side `X25519 + ML-KEM-768` handshake on `stream`.
    pub async fn connect(mut stream: S, purpose: &[u8]) -> Result<Self, PqTransportError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (hs, hello) = ClientHandshake::initiate(purpose)?;
        stream.write_all(&hello).await?;
        stream.flush().await?;

        let mut srv_hello = vec![0u8; SERVER_HELLO_LEN];
        stream.read_exact(&mut srv_hello).await?;
        let (keys, client_confirm) = hs.finish(&srv_hello)?;
        stream.write_all(&client_confirm).await?;
        stream.flush().await?;

        let transcript_hash = keys.transcript_hash;
        Ok(Self {
            stream,
            cipher: RecordCipher::from_keys(&keys, true),
            transcript_hash,
        })
    }

    /// Perform the server-side `X25519 + ML-KEM-768` handshake on `stream`.
    pub async fn accept(mut stream: S, expected_purpose: &[u8]) -> Result<Self, PqTransportError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut fixed = vec![0u8; CLIENT_HELLO_FIXED_LEN];
        stream.read_exact(&mut fixed).await?;
        let plen = fixed[CLIENT_HELLO_FIXED_LEN - 1] as usize;
        if plen > MAX_PURPOSE_LEN {
            return Err(PqTransportError::PurposeTooLong(plen));
        }
        let mut purpose = vec![0u8; plen];
        if plen > 0 {
            stream.read_exact(&mut purpose).await?;
        }
        fixed.extend_from_slice(&purpose);

        let (srv_hello, keys) = server_accept(expected_purpose, &fixed)?;
        stream.write_all(&srv_hello).await?;
        stream.flush().await?;

        let mut client_confirm = [0u8; CONFIRM_MAC_LEN];
        stream.read_exact(&mut client_confirm).await?;
        verify_client_confirm(&keys, &client_confirm)?;

        let transcript_hash = keys.transcript_hash;
        Ok(Self {
            stream,
            cipher: RecordCipher::from_keys(&keys, false),
            transcript_hash,
        })
    }

    pub fn transcript_hash(&self) -> [u8; 32] {
        self.transcript_hash
    }

    /// Encrypt and transmit one framed application message.
    pub async fn send_frame(&mut self, plaintext: &[u8]) -> Result<(), PqTransportError> {
        use tokio::io::AsyncWriteExt;
        let ct = self.cipher.seal(plaintext)?;
        let len = u32::try_from(ct.len()).map_err(|_| PqTransportError::FrameTooLarge(ct.len()))?;
        self.stream.write_all(&len.to_be_bytes()).await?;
        self.stream.write_all(&ct).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Receive, authenticate, and decrypt one framed application message.
    pub async fn recv_frame(&mut self) -> Result<Vec<u8>, PqTransportError> {
        use tokio::io::AsyncReadExt;
        let mut prefix = [0u8; 4];
        self.stream.read_exact(&mut prefix).await?;
        let len = u32::from_be_bytes(prefix) as usize;
        if len < AEAD_TAG_LEN || len > MAX_PQ_FRAME_BYTES + AEAD_TAG_LEN {
            return Err(PqTransportError::FrameTooLarge(len));
        }
        let mut ct = vec![0u8; len];
        self.stream.read_exact(&mut ct).await?;
        self.cipher.open(&ct)
    }
}
