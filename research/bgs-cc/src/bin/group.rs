//! Alternate Qi output policy, offline only. All keys and salts are fixtures.
//! Unlike the address-deduplication prototype, different commitments can name
//! one signing key. Every group still authorizes the whole transaction.
#![forbid(unsafe_code)]
#[path = "../bottom.rs"]
mod bottom;
#[path = "../hash.rs"]
mod hash;
#[path = "../profile.rs"]
mod profile;
#[path = "../wrapper.rs"]
mod wrapper;

use fips204::{
    ml_dsa_44 as ml,
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use hash::Digest32;
use profile::{Encoder, PROFILES};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, hint::black_box, time::Instant};
use wrapper::{Fixture, sample};

enum Secret {
    Ml(Box<ml::PrivateKey>),
    Bgs(Fixture),
}
struct Key {
    pk: Vec<u8>,
    secret: Secret,
}
enum Scheme {
    Ml,
    Bgs(Encoder),
}
impl Scheme {
    fn id(&self) -> u8 {
        match self {
            Self::Ml => 0,
            Self::Bgs(e) => e.p.suite,
        }
    }
    fn name(&self) -> &str {
        match self {
            Self::Ml => "ML-DSA-44",
            Self::Bgs(e) => e.p.name,
        }
    }
    fn lengths(&self) -> (usize, usize) {
        match self {
            Self::Ml => (ml::PK_LEN, ml::SIG_LEN),
            Self::Bgs(e) => (32, e.p.size()),
        }
    }
    fn key(&self, id: u32) -> Key {
        match self {
            Self::Ml => {
                let (pk, sk) = ml::KG::keygen_from_seed(&sample(b"group-ml", id));
                Key {
                    pk: pk.into_bytes().to_vec(),
                    secret: Secret::Ml(Box::new(sk)),
                }
            }
            Self::Bgs(e) => {
                let mut k = Fixture::generate(e.p, id + 200);
                k.prune(e.p, e.p.top().saturating_sub(10));
                Key {
                    pk: k.pk.to_vec(),
                    secret: Secret::Bgs(k),
                }
            }
        }
    }
    fn sign(&self, key: &Key, msg: &Digest32) -> Vec<u8> {
        match (self, &key.secret) {
            (Self::Ml, Secret::Ml(sk)) => {
                sk.try_sign_with_seed(&[0; 32], msg, &[]).unwrap().to_vec()
            }
            (Self::Bgs(e), Secret::Bgs(k)) => k.sign(e, msg).unwrap(),
            _ => unreachable!(),
        }
    }
    fn verify(&self, pk: &[u8], msg: &Digest32, sig: &[u8]) -> bool {
        // Lengths have already been checked by authorize.
        match self {
            Self::Ml => ml::PublicKey::try_from_bytes(pk.try_into().unwrap())
                .is_ok_and(|vk| vk.verify(msg, sig.try_into().unwrap(), &[])),
            Self::Bgs(e) => wrapper::verify(e, pk.try_into().unwrap(), msg, sig),
        }
    }
}

#[derive(Clone, Copy)]
struct Network {
    chain: u64,
    region: u8,
    zone: u8,
}
impl Network {
    fn domain(self, scheme: &Scheme, purpose: &[u8]) -> Sha256 {
        Sha256::new()
            .chain_update(b"quai-research/qi/lock-v1/")
            .chain_update(purpose)
            .chain_update(self.chain.to_be_bytes())
            .chain_update([self.region, self.zone, scheme.id()])
    }
    fn commitment(self, s: &Scheme, key_hash: Digest32, salt: Digest32) -> Digest32 {
        self.domain(s, b"receive")
            .chain_update(key_hash)
            .chain_update(salt)
            .finalize()
            .into()
    }
    // The 20-byte routing hint never replaces the 32-byte UTXO commitment.
    fn route(self, lock: Digest32) -> [u8; 20] {
        let mut a: [u8; 20] = lock[12..].try_into().unwrap();
        a[0] = (self.region << 4) | self.zone;
        a[1] |= 0x80;
        a
    }
}

// Fixed local fixture. Real validation must resolve each input from the UTXO set.
#[derive(Clone, Copy)]
struct Coin {
    txid: Digest32,
    index: u16,
    denom: u8,
    lock: Digest32,
}
#[derive(Clone)]
struct Spend {
    net: Network,
    inputs: Vec<Coin>,
    outputs: Vec<(u8, Digest32)>,
}

impl Spend {
    fn digest(&self, s: &Scheme, bindings: &[u8]) -> Digest32 {
        let mut h = self.net.domain(s, b"spend");
        h.update((self.inputs.len() as u32).to_be_bytes());
        for c in &self.inputs {
            h.update(c.txid);
            h.update(c.index.to_be_bytes());
            h.update([c.denom]);
            h.update(c.lock);
        }
        h.update((self.outputs.len() as u32).to_be_bytes());
        for (denom, lock) in &self.outputs {
            h.update([*denom]);
            h.update(lock);
        }
        h.update(bindings);
        h.finalize().into()
    }

    fn authorize(&self, s: &Scheme, witness: &[u8]) -> bool {
        // Suite and first-appearance ordered table. Exactly one opening per input.
        let n = self.inputs.len();
        if n == 0 || n > u16::MAX as usize || witness.len() < 3 || witness[0] != s.id() {
            return false;
        }
        let k = u16::from_be_bytes([witness[1], witness[2]]) as usize;
        let (pk_len, sig_len) = s.lengths();
        let stride = pk_len + sig_len;
        let header = 3 + 34 * n;
        if k == 0 || k > n || witness.len() != header + k * stride {
            return false;
        }
        let (bindings, records) = witness.split_at(header);
        let hashes: Vec<Digest32> = records
            .chunks_exact(stride)
            .map(|rec| Sha256::digest(&rec[..pk_len]).into())
            .collect();
        if hashes.iter().collect::<BTreeSet<_>>().len() != k {
            return false;
        }
        let mut next = 0usize;
        let mut outpoints = BTreeSet::new();
        for (c, b) in self.inputs.iter().zip(bindings[3..].chunks_exact(34)) {
            if !outpoints.insert((c.txid, c.index)) {
                return false;
            }
            let id = u16::from_be_bytes([b[0], b[1]]) as usize;
            if id >= k || id > next {
                return false;
            }
            if id == next {
                next += 1;
            }
            let salt = b[2..].try_into().unwrap();
            if self.net.commitment(s, hashes[id], salt) != c.lock {
                return false;
            }
        }
        if next != k {
            return false;
        }
        let msg = self.digest(s, bindings);
        records
            .chunks_exact(stride)
            .all(|r| s.verify(&r[..pk_len], &msg, &r[pk_len..]))
    }
}

fn create(s: &Scheme, keys: &[Key]) -> (Spend, Vec<u8>) {
    let net = Network {
        chain: 9001,
        region: 1,
        zone: 2,
    };
    let mut bindings = vec![s.id()];
    bindings.extend_from_slice(&(keys.len() as u16).to_be_bytes());
    let mut inputs = vec![];
    let mut routes = BTreeSet::new();
    for i in 0..50u32 {
        let j = i as usize % keys.len();
        let salt = sample(b"fixture-only/opening", i);
        let lock = net.commitment(s, Sha256::digest(&keys[j].pk).into(), salt);
        assert!(routes.insert(net.route(lock)));
        inputs.push(Coin {
            txid: sample(b"funding", i),
            index: 0,
            denom: 0,
            lock,
        });
        bindings.extend_from_slice(&(j as u16).to_be_bytes());
        bindings.extend_from_slice(&salt);
    }
    let tx = Spend {
        net,
        inputs,
        outputs: vec![(2, sample(b"payee commitment", 0))],
    };
    (tx, bindings)
}

fn sign(tx: &Spend, s: &Scheme, keys: &[Key], bindings: &[u8]) -> Vec<u8> {
    let msg = tx.digest(s, bindings);
    let mut witness = bindings.to_vec();
    for k in keys {
        witness.extend_from_slice(&k.pk);
        witness.extend_from_slice(&s.sign(k, &msg));
    }
    witness
}

fn negatives(tx: &Spend, s: &Scheme, w: &[u8]) {
    let mut bad = tx.clone();
    bad.net.chain += 1;
    assert!(!bad.authorize(s, w));
    let mut bad = tx.clone();
    bad.net.zone ^= 1;
    assert!(!bad.authorize(s, w));
    let mut bad = tx.clone();
    bad.inputs[0].lock[0] ^= 1;
    assert!(!bad.authorize(s, w));
    let mut bad = tx.clone();
    bad.inputs[0] = bad.inputs[1];
    assert!(!bad.authorize(s, w));
    let mut bad = tx.clone();
    bad.inputs[0].txid[0] ^= 1;
    assert!(!bad.authorize(s, w));
    let mut bad = tx.clone();
    bad.outputs[0].1[0] ^= 1;
    assert!(!bad.authorize(s, w));
    for pos in [0, 2, 4, 5, 3 + 34 * tx.inputs.len(), w.len() - 1] {
        let mut v = w.to_vec();
        v[pos] ^= 1;
        assert!(!tx.authorize(s, &v));
    }
    assert!(!tx.authorize(s, &w[..w.len() - 1]));
    let mut v = w.to_vec();
    v.push(0);
    assert!(!tx.authorize(s, &v));
}

fn run(s: Scheme, max: usize) {
    let t = Instant::now();
    let keys = (0..max).map(|i| s.key(i as u32)).collect::<Vec<_>>();
    let keygen = t.elapsed().as_nanos();
    for n in [1, 5, 50].into_iter().filter(|&n| n <= max) {
        let (tx, bindings) = create(&s, &keys[..n]);
        let t = Instant::now();
        let w = sign(&tx, &s, &keys[..n], &bindings);
        let sign = t.elapsed().as_nanos();
        assert!(tx.authorize(&s, &w));
        negatives(&tx, &s, &w);
        for i in 0..31 {
            let t = Instant::now();
            let ok = tx.authorize(&s, black_box(&w));
            let verify = t.elapsed().as_nanos();
            assert!(ok);
            println!(
                "{},50,{n},{},{max},{keygen},{sign},{i},{verify}",
                s.name(),
                w.len()
            );
        }
    }
}

fn main() {
    println!(
        "profile,distinct_locks,keys,witness_B,keys_generated,setup_ns,sign_ns,iteration,verify_ns"
    );
    run(Scheme::Ml, 50);
    for (idx, n) in [(5, 50), (6, 50), (8, 1), (4, 1)] {
        run(Scheme::Bgs(Encoder::new(PROFILES[idx])), n);
    }
}

#[test]
fn binding_and_negative_cases() {
    for s in [Scheme::Ml, Scheme::Bgs(Encoder::new(PROFILES[6]))] {
        let keys = [s.key(0), s.key(1)];
        let (tx, b) = create(&s, &keys);
        let w = sign(&tx, &s, &keys, &b);
        assert!(tx.authorize(&s, &w));
        negatives(&tx, &s, &w);
        let mut swapped = w.clone();
        swapped[b.len()..].rotate_left((w.len() - b.len()) / 2);
        assert!(!tx.authorize(&s, &swapped));
        let mut dup = w.clone();
        let half = (w.len() - b.len()) / 2;
        dup.copy_within(b.len()..b.len() + half, b.len() + half);
        assert!(!tx.authorize(&s, &dup));
    }
}
