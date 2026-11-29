/**
 * Reference TypeScript implementation of Quai Qi Payment Codes v2 (`BIP-47 v2`):
 * - Channel-amortized hybrid `secp256k1 + NIST FIPS 203 ML-KEM-768` handshake (1,124 B payload).
 * - Hardened `HKDF-SHA3-256` BIP-39 derivation for stateless `ML-DSA-44` keys (coin type `994'`).
 * - Exact Quai 9-bit shard + Qi ledger bit `1` address grinding & O(1) verification.
 * - Authenticated `AES-256-GCM` stealth address manifest sealing under `channel_root`.
 *
 * Byte-for-byte identical to `crates/quai-primitives/src/bip47_pq.rs` and Go reference oracle.
 */
import { createCipheriv, createDecipheriv } from 'node:crypto';
import { secp256k1 } from '@noble/curves/secp256k1';
import { hkdf } from '@noble/hashes/hkdf';
import { keccak_256, sha3_256 } from '@noble/hashes/sha3';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa';

export const NOTIFICATION_VERSION = 0x02;
export const SECP256K1_PK_LEN = 33;
export const MLKEM768_EK_LEN = 1184;
export const MLKEM768_CT_LEN = 1088;
export const MLKEM768_SS_LEN = 32;
export const VIEW_TAG_LEN = 2;
export const NOTIFICATION_LEN = 1 + SECP256K1_PK_LEN + MLKEM768_CT_LEN + VIEW_TAG_LEN; // 1,124 B
export const PAYMENT_CODE_V2_LEN = 1 + SECP256K1_PK_LEN + MLKEM768_EK_LEN; // 1,218 B
export const QUAI_COIN_TYPE_HARDENED = 0x800003e2;

const enc = new TextEncoder();
export const CHANNEL_SALT = enc.encode('quai-qi-bip47-v2');
export const CHANNEL_INFO = enc.encode('channel-root');
export const VIEW_TAG_DOMAIN = enc.encode('view-tag');
export const MLDSA44_DERIVE_SALT = enc.encode('quai-qi-mldsa44-v1');
export const MANIFEST_NONCE_DOMAIN = enc.encode('quai-qi-bip47-v2-manifest-nonce');
export const MANIFEST_AAD_PREFIX = enc.encode('quai-qi-bip47-v2-manifest');
export const MAX_GRIND_NONCES = 1_000_000;

export interface PaymentCodeV2 {
  ecPk: Uint8Array;
  kemEk: Uint8Array;
}

export interface ReceiverSecret {
  ecSk: Uint8Array;
  ecPk: Uint8Array;
  kemEk: Uint8Array;
  kemDk: Uint8Array;
}

export interface NotificationPayload {
  version: number;
  ephEcPk: Uint8Array;
  kemCt: Uint8Array;
  viewTag: Uint8Array;
}

export interface ChannelHandshake {
  payload: NotificationPayload;
  ecShared: Uint8Array;
  kemShared: Uint8Array;
  channelRoot: Uint8Array;
}

export interface DerivedQiKey {
  index: number;
  seed: Uint8Array;
  pubKey: Uint8Array;
  secKey: Uint8Array;
  address: Uint8Array;
  grindNonce: number;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function u32be(v: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, v >>> 0, false);
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error('odd hex length');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '0x';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function encodePaymentCodeV2(pc: PaymentCodeV2): Uint8Array {
  if (pc.ecPk.length !== SECP256K1_PK_LEN || pc.kemEk.length !== MLKEM768_EK_LEN) {
    throw new Error('invalid PaymentCodeV2 field lengths');
  }
  return concatBytes(new Uint8Array([NOTIFICATION_VERSION]), pc.ecPk, pc.kemEk);
}

export function decodePaymentCodeV2(bytes: Uint8Array): PaymentCodeV2 {
  if (bytes.length !== PAYMENT_CODE_V2_LEN) {
    throw new Error(`expected ${PAYMENT_CODE_V2_LEN} bytes, got ${bytes.length}`);
  }
  if (bytes[0] !== NOTIFICATION_VERSION) {
    throw new Error(`unsupported BIP-47 v2 version 0x${bytes[0].toString(16)}`);
  }
  return {
    ecPk: bytes.slice(1, 1 + SECP256K1_PK_LEN),
    kemEk: bytes.slice(1 + SECP256K1_PK_LEN),
  };
}

export function encodeNotificationPayload(p: NotificationPayload): Uint8Array {
  if (
    p.ephEcPk.length !== SECP256K1_PK_LEN ||
    p.kemCt.length !== MLKEM768_CT_LEN ||
    p.viewTag.length !== VIEW_TAG_LEN
  ) {
    throw new Error('invalid NotificationPayload field lengths');
  }
  return concatBytes(new Uint8Array([p.version]), p.ephEcPk, p.kemCt, p.viewTag);
}

export function decodeNotificationPayload(bytes: Uint8Array): NotificationPayload {
  if (bytes.length !== NOTIFICATION_LEN) {
    throw new Error(`expected ${NOTIFICATION_LEN} bytes, got ${bytes.length}`);
  }
  if (bytes[0] !== NOTIFICATION_VERSION) {
    throw new Error(`unsupported BIP-47 v2 version 0x${bytes[0].toString(16)}`);
  }
  return {
    version: bytes[0],
    ephEcPk: bytes.slice(1, 1 + SECP256K1_PK_LEN),
    kemCt: bytes.slice(1 + SECP256K1_PK_LEN, 1 + SECP256K1_PK_LEN + MLKEM768_CT_LEN),
    viewTag: bytes.slice(1 + SECP256K1_PK_LEN + MLKEM768_CT_LEN),
  };
}

export function receiverFromSeeds(ecSk: Uint8Array, kemSeed64: Uint8Array): ReceiverSecret {
  if (ecSk.length !== 32 || kemSeed64.length !== 64) {
    throw new Error('expected 32-byte ecSk and 64-byte kemSeed64');
  }
  const ecPk = secp256k1.getPublicKey(ecSk, true);
  const { publicKey: kemEk, secretKey: kemDk } = ml_kem768.keygen(kemSeed64);
  return { ecSk: ecSk.slice(), ecPk, kemEk, kemDk };
}

export function deriveChannelRoot(ecShared: Uint8Array, kemShared: Uint8Array): Uint8Array {
  const ikm = concatBytes(ecShared, kemShared);
  return hkdf(sha3_256, ikm, CHANNEL_SALT, CHANNEL_INFO, 32);
}

export function computeViewTag(channelRoot: Uint8Array): Uint8Array {
  return keccak_256(concatBytes(channelRoot, VIEW_TAG_DOMAIN)).slice(0, VIEW_TAG_LEN);
}

export function initiateChannelDeterministic(
  receiver: PaymentCodeV2,
  ephEcSk: Uint8Array,
  kemM: Uint8Array,
): ChannelHandshake {
  const ephEcPk = secp256k1.getPublicKey(ephEcSk, true);
  // Raw 32-byte ECDH X-coordinate (matches Rust k256::ecdh and Go decred/secp256k1)
  const ecShared = secp256k1.getSharedSecret(ephEcSk, receiver.ecPk, true).slice(1, 33);
  const { cipherText: kemCt, sharedSecret: kemShared } = ml_kem768.encapsulate(
    receiver.kemEk,
    kemM,
  );
  const channelRoot = deriveChannelRoot(ecShared, kemShared);
  const viewTag = computeViewTag(channelRoot);
  return {
    payload: {
      version: NOTIFICATION_VERSION,
      ephEcPk,
      kemCt,
      viewTag,
    },
    ecShared,
    kemShared,
    channelRoot,
  };
}

export function receiveChannel(
  receiver: ReceiverSecret,
  payload: NotificationPayload,
): Uint8Array | null {
  if (payload.version !== NOTIFICATION_VERSION) {
    throw new Error(`unsupported BIP-47 v2 version 0x${payload.version.toString(16)}`);
  }
  const ecShared = secp256k1.getSharedSecret(receiver.ecSk, payload.ephEcPk, true).slice(1, 33);
  const kemShared = ml_kem768.decapsulate(payload.kemCt, receiver.kemDk);
  const channelRoot = deriveChannelRoot(ecShared, kemShared);
  const expectedTag = computeViewTag(channelRoot);
  const diff = (expectedTag[0] ^ payload.viewTag[0]) | (expectedTag[1] ^ payload.viewTag[1]);
  if (diff !== 0) {
    return null;
  }
  return channelRoot;
}

export function deriveMldsa44Seed(masterSeed: Uint8Array, index: number): Uint8Array {
  const info = concatBytes(u32be(QUAI_COIN_TYPE_HARDENED), u32be(index));
  return hkdf(sha3_256, masterSeed, MLDSA44_DERIVE_SALT, info, 32);
}

export function deriveQiAddress(
  region: number,
  zone: number,
  pqPubKey: Uint8Array,
): { address: Uint8Array; grindNonce: number } {
  if (region < 0 || region > 15 || zone < 0 || zone > 15) {
    throw new Error(`invalid shard (${region}, ${zone})`);
  }
  const prefix = ((region & 0x0f) << 4) | (zone & 0x0f);
  const buf = new Uint8Array(pqPubKey.length + 4);
  buf.set(pqPubKey, 0);
  const dv = new DataView(buf.buffer);
  for (let nonce = 0; nonce < MAX_GRIND_NONCES; nonce++) {
    dv.setUint32(pqPubKey.length, nonce, false);
    const h = keccak_256(buf);
    if (h[12] === prefix && (h[13] & 0x80) === 0x80) {
      return { address: h.slice(12, 32), grindNonce: nonce };
    }
  }
  throw new Error('Qi address grind exhausted limit');
}

export function verifyQiAddress(
  region: number,
  zone: number,
  pqPubKey: Uint8Array,
  grindNonce: number,
  expected: Uint8Array,
): boolean {
  if (expected.length !== 20 || region < 0 || region > 15 || zone < 0 || zone > 15) {
    return false;
  }
  const prefix = ((region & 0x0f) << 4) | (zone & 0x0f);
  if (expected[0] !== prefix || (expected[1] & 0x80) !== 0x80) {
    return false;
  }
  const h = keccak_256(concatBytes(pqPubKey, u32be(grindNonce)));
  for (let i = 0; i < 20; i++) {
    if (h[12 + i] !== expected[i]) return false;
  }
  return true;
}

export function deriveQiKey(
  masterSeed: Uint8Array,
  region: number,
  zone: number,
  index: number,
): DerivedQiKey {
  const seed = deriveMldsa44Seed(masterSeed, index);
  const { publicKey: pubKey, secretKey: secKey } = ml_dsa44.keygen(seed);
  const { address, grindNonce } = deriveQiAddress(region, zone, pubKey);
  return { index, seed, pubKey, secKey, address, grindNonce };
}

function manifestNonceAndAad(batchSeq: number): { nonce: Uint8Array; aad: Uint8Array } {
  const seq = u32be(batchSeq);
  const nonce = keccak_256(concatBytes(MANIFEST_NONCE_DOMAIN, seq)).slice(0, 12);
  const aad = concatBytes(MANIFEST_AAD_PREFIX, seq);
  return { nonce, aad };
}

export function sealAddressManifest(
  channelRoot: Uint8Array,
  batchSeq: number,
  addresses: Uint8Array[],
): Uint8Array {
  const { nonce, aad } = manifestNonceAndAad(batchSeq);
  const plaintext = concatBytes(...addresses);
  const cipher = createCipheriv('aes-256-gcm', channelRoot, nonce);
  cipher.setAAD(aad);
  const encPart = cipher.update(plaintext);
  const finalPart = cipher.final();
  const tag = cipher.getAuthTag();
  return concatBytes(encPart, finalPart, tag);
}

export function openAddressManifest(
  channelRoot: Uint8Array,
  batchSeq: number,
  ciphertext: Uint8Array,
): Uint8Array[] {
  if (ciphertext.length < 16) {
    throw new Error('ciphertext too short');
  }
  const { nonce, aad } = manifestNonceAndAad(batchSeq);
  const body = ciphertext.slice(0, ciphertext.length - 16);
  const tag = ciphertext.slice(ciphertext.length - 16);
  const decipher = createDecipheriv('aes-256-gcm', channelRoot, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const decPart = decipher.update(body);
  const finalPart = decipher.final();
  const plain = concatBytes(decPart, finalPart);
  if (plain.length % 20 !== 0) {
    throw new Error('malformed address manifest length');
  }
  const out: Uint8Array[] = [];
  for (let i = 0; i < plain.length; i += 20) {
    out.push(plain.slice(i, i + 20));
  }
  return out;
}
