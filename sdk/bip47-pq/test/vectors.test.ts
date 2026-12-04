import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { keccak_256 } from '@noble/hashes/sha3';
import {
  NOTIFICATION_LEN,
  PAYMENT_CODE_V2_LEN,
  bytesToHex,
  decodeNotificationPayload,
  decodePaymentCodeV2,
  deriveQiKey,
  encodeNotificationPayload,
  encodePaymentCodeV2,
  hexToBytes,
  initiateChannelDeterministic,
  openAddressManifest,
  receiveChannel,
  receiverFromSeeds,
  sealAddressManifest,
  verifyQiAddress,
} from '../src/index.js';

interface HandshakeVector {
  name: string;
  receiver_ec_sk: string;
  receiver_kem_seed_64: string;
  payment_code: string;
  eph_ec_sk: string;
  kem_m: string;
  notification_payload: string;
  ec_shared: string;
  kem_shared: string;
  channel_root: string;
  view_tag: string;
}

interface DerivedKeyVector {
  master_seed: string;
  region: number;
  zone: number;
  index: number;
  mldsa44_seed: string;
  mldsa44_pk_keccak: string;
  mldsa44_pk: string;
  qi_address: string;
  grind_nonce: number;
}

interface VectorFile {
  notification_bytes: number;
  payment_code_bytes: number;
  handshakes: HandshakeVector[];
  derived_keys: DerivedKeyVector[];
  manifest: {
    channel_root: string;
    batch_seq: number;
    addresses: string[];
    ciphertext: string;
  };
}

const here = dirname(fileURLToPath(import.meta.url));
const vectorPath = resolve(here, '../../../fixtures/protocol/bip47_pq_vectors.json');
const vectors: VectorFile = JSON.parse(readFileSync(vectorPath, 'utf8'));

test('BIP-47 v2 TypeScript matches Rust & Go shared vectors byte-for-byte', () => {
  assert.equal(vectors.notification_bytes, NOTIFICATION_LEN);
  assert.equal(vectors.payment_code_bytes, PAYMENT_CODE_V2_LEN);
  assert.equal(NOTIFICATION_LEN, 1124);

  for (const hv of vectors.handshakes) {
    const rec = receiverFromSeeds(
      hexToBytes(hv.receiver_ec_sk),
      hexToBytes(hv.receiver_kem_seed_64),
    );
    const pcBytes = encodePaymentCodeV2({ ecPk: rec.ecPk, kemEk: rec.kemEk });
    assert.equal(bytesToHex(pcBytes), hv.payment_code, `${hv.name} payment_code mismatch`);
    const decodedPc = decodePaymentCodeV2(pcBytes);

    const hs = initiateChannelDeterministic(
      decodedPc,
      hexToBytes(hv.eph_ec_sk),
      hexToBytes(hv.kem_m),
    );
    assert.equal(bytesToHex(hs.ecShared), hv.ec_shared, `${hv.name} ec_shared mismatch`);
    assert.equal(bytesToHex(hs.kemShared), hv.kem_shared, `${hv.name} kem_shared mismatch`);
    assert.equal(bytesToHex(hs.channelRoot), hv.channel_root, `${hv.name} channel_root mismatch`);
    assert.equal(bytesToHex(hs.payload.viewTag), hv.view_tag, `${hv.name} view_tag mismatch`);

    const payloadBytes = encodeNotificationPayload(hs.payload);
    assert.equal(payloadBytes.length, 1124);
    assert.equal(
      bytesToHex(payloadBytes),
      hv.notification_payload,
      `${hv.name} notification_payload mismatch`,
    );

    const decRoot = receiveChannel(rec, decodeNotificationPayload(payloadBytes));
    assert.ok(decRoot !== null, `${hv.name} receiver must match view tag`);
    assert.equal(bytesToHex(decRoot), hv.channel_root);

    // Tampered view tag -> null
    const badTag = decodeNotificationPayload(payloadBytes);
    badTag.viewTag[0] ^= 0xff;
    assert.equal(receiveChannel(rec, badTag), null);
  }
});

test('Hardened HKDF-SHA3 ML-DSA-44 derivation & 9-bit shard Qi grinding match vectors', () => {
  for (const dv of vectors.derived_keys) {
    const dk = deriveQiKey(hexToBytes(dv.master_seed), dv.region, dv.zone, dv.index);
    assert.equal(bytesToHex(dk.seed), dv.mldsa44_seed);
    assert.equal(bytesToHex(keccak_256(dk.pubKey)), dv.mldsa44_pk_keccak);
    assert.equal(bytesToHex(dk.pubKey), dv.mldsa44_pk);
    assert.equal(bytesToHex(dk.address), dv.qi_address);
    assert.equal(dk.grindNonce, dv.grind_nonce);
    assert.equal(dk.address[0], (dv.region << 4) | dv.zone);
    assert.equal(dk.address[1] & 0x80, 0x80);
    assert.equal(verifyQiAddress(dv.region, dv.zone, dk.pubKey, dk.grindNonce, dk.address), true);
  }
});

test('AES-256-GCM channel-amortized Qi address manifest matches Rust & Go vectors', () => {
  const root = hexToBytes(vectors.manifest.channel_root);
  const addrs = vectors.manifest.addresses.map(hexToBytes);
  const ct = sealAddressManifest(root, vectors.manifest.batch_seq, addrs);
  assert.equal(bytesToHex(ct), vectors.manifest.ciphertext);
  const opened = openAddressManifest(root, vectors.manifest.batch_seq, ct);
  assert.deepEqual(
    opened.map(bytesToHex),
    vectors.manifest.addresses,
  );
  // Tampered ciphertext must throw
  const bad = ct.slice();
  bad[0] ^= 1;
  assert.throws(() => openAddressManifest(root, vectors.manifest.batch_seq, bad));
});
