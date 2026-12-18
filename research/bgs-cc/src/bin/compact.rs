//! Offline single-tree BGS-CC with constant-sum Winternitz encoding.
//! Only public fixtures. The test IDs have no meaning in a chain registry.
#![forbid(unsafe_code)]
#[path = "../bottom.rs"]
mod bottom;
#[path = "../hash.rs"]
mod hash;
#[path = "../profile.rs"]
mod profile;
#[path = "../wrapper.rs"]
mod wrapper;

use hash::{Addr, Context, Digest32, Node, ZERO};
use num_bigint::BigUint;
use profile::{Encoder, PROFILES, Profile};
use serde_json::json;
use std::{fs::File, hint::black_box, io::Write, path::Path, time::Instant};
use wrapper::{Fixture, sample};

// Published BGS-CC bottom parameters in Blockstream's q20 and q24 CSVs.
// w is the number of possible chain positions. The sum below counts
// remaining steps (the verifier's work), not steps already taken.
#[derive(Clone, Copy)]
struct Case {
    p: Profile,
    log_q: u8,
    row: usize,
    chains: usize,
    sum: usize,
}
const CASES: &[Case] = &[
    Case {
        log_q: 20,
        row: 28203,
        chains: 21,
        sum: 709,
        p: Profile {
            name: "compact18",
            suite: 20,
            heights: &[18],
            w: 128,
            k: 1,
            r: 6,
            b: 2,
            u: 1,
            c: &[4, 4, 4, 4, 5, 4, 4, 4],
            e: 13,
            delta: 4240,
        },
    },
    Case {
        log_q: 20,
        row: 28189,
        chains: 22,
        sum: 605,
        p: Profile {
            name: "compact18-v",
            suite: 21,
            heights: &[18],
            w: 96,
            k: 1,
            r: 5,
            b: 1,
            u: 4,
            c: &[3, 4, 4, 4, 4, 5, 4, 4, 4],
            e: 11,
            delta: 1312,
        },
    },
    Case {
        log_q: 20,
        row: 31133,
        chains: 21,
        sum: 709,
        p: Profile {
            name: "compact19",
            suite: 22,
            heights: &[19],
            w: 128,
            k: 1,
            r: 6,
            b: 0,
            u: 4,
            c: &[3, 4, 4, 4, 5, 4, 4, 4],
            e: 13,
            delta: 26624,
        },
    },
    Case {
        log_q: 24,
        row: 18775,
        chains: 21,
        sum: 709,
        p: Profile {
            name: "compact19-q24",
            suite: 23,
            heights: &[19],
            w: 128,
            k: 1,
            r: 5,
            b: 4,
            u: 3,
            c: &[3, 4, 4, 4, 4, 5, 4, 4, 4],
            e: 11,
            delta: 290,
        },
    },
];

impl Case {
    fn bytes(self) -> usize {
        20 + 16 * (self.p.bottom_words() + self.chains + self.p.h())
    }
    fn smoke(self) -> Self {
        Self {
            p: Profile {
                suite: 128 + self.p.suite,
                heights: &[4],
                r: 3,
                b: 1,
                u: 2,
                delta: u32::MAX,
                c: &[3, 4, 3, 3],
                e: 6,
                ..self.p
            },
            ..self
        }
    }
}

// Enumerative encoding as in constant-sum WOTS. A rank is the entire
// 128-bit bottom public key. No truncation or input-dependent retry.
// Every proper suffix count fits u128 for these fixed parameters.
struct Code {
    case: Case,
    counts: Vec<Vec<u128>>,
}
impl Code {
    fn new(case: Case) -> Self {
        let mut counts = vec![vec![0u128; case.sum + 1]; case.chains];
        counts[0][0] = 1;
        for n in 1..case.chains {
            let mut count = 0u128;
            for s in 0..=case.sum {
                if s >= case.p.w {
                    count -= counts[n - 1][s - case.p.w];
                }
                count = count
                    .checked_add(counts[n - 1][s])
                    .expect("suffix count overflow");
                counts[n][s] = count;
            }
        }
        let total: BigUint = (0..case.p.w)
            .map(|i| BigUint::from(counts[case.chains - 1][case.sum - i]))
            .sum();
        assert!(total > BigUint::from(u128::MAX));
        Self { case, counts }
    }
    fn remaining(&self, msg: Node) -> Vec<usize> {
        let mut rank = u128::from_be_bytes(msg);
        let mut sum = self.case.sum;
        let mut result = Vec::with_capacity(self.case.chains);
        for suffix in self.counts.iter().rev() {
            for v in 0..self.case.p.w.min(sum + 1) {
                let ways = suffix[sum - v];
                if rank < ways {
                    sum -= v;
                    result.push(v);
                    break;
                }
                rank -= ways;
            }
        }
        assert_eq!((sum, rank, result.len()), (0, 0, self.case.chains));
        result
    }
}

struct Suite {
    case: Case,
    enc: Encoder,
    code: Code,
}
impl Suite {
    fn new(case: Case) -> Self {
        assert_eq!((case.p.heights.len(), case.p.k), (1, 1));
        Self {
            case,
            enc: Encoder::new(case.p),
            code: Code::new(case),
        }
    }
    fn verify(&self, pk: &Digest32, msg: &Digest32, sig: &[u8]) -> bool {
        if sig.len() != self.case.bytes() {
            return false;
        }
        let p = self.case.p;
        let ctx = Context::new(p.suite, pk[..16].try_into().unwrap());
        let root: Node = pk[16..].try_into().unwrap();
        let repr = ctx.message(sig[..16].try_into().unwrap(), root, msg);
        let ctr = u32::from_be_bytes(sig[16..20].try_into().unwrap());
        let Some(sel) = self.enc.decode(&mut ctx.encoding(repr), ctr) else {
            return false;
        };
        let (words, tail) = sig[20..].as_chunks::<16>();
        if !tail.is_empty() {
            return false;
        }
        let (b, rest) = words.split_at(p.bottom_words());
        let (wots, auth) = rest.split_at(self.case.chains);
        let value = sel.recover(&self.enc, &ctx, b);
        let pos = sel.index as usize;
        let a = Addr {
            pos,
            ..Addr::default()
        };
        let mut endpoints = [ZERO; 22];
        for (owner, remaining) in self.code.remaining(value).into_iter().enumerate() {
            endpoints[owner] = ctx.chain(
                10,
                Addr { owner, ..a },
                wots[owner],
                p.w - 1 - remaining,
                p.w - 1,
            );
        }
        let leaf = ctx.compress_wots(a, &endpoints[..self.case.chains]);
        bottom::recover(&ctx, 12, Addr::default(), pos, leaf, auth) == root
    }
}

struct Key {
    pk: Digest32,
    sk: Node,
    prf: Node,
    nodes: Vec<Node>,
}

impl Key {
    fn generate(case: Case, id: u32) -> Self {
        let p = case.p;
        let seed = |tag: &[u8]| -> Node {
            sample(&[tag, &[p.suite]].concat(), id)[..16]
                .try_into()
                .unwrap()
        };
        let public = seed(b"pk");
        let sk = seed(b"sk");
        let ctx = Context::new(p.suite, public);
        let n = 1 << p.h();
        let mut nodes = vec![ZERO; 2 * n];
        let mut endpoints = [ZERO; 22];
        for pos in 0..n {
            let a = Addr {
                pos,
                ..Addr::default()
            };
            for (owner, end) in endpoints[..case.chains].iter_mut().enumerate() {
                let addr = Addr { owner, ..a };
                *end = ctx.chain(10, addr, ctx.one(9, addr, 0, sk), 0, p.w - 1);
            }
            nodes[n + pos] = ctx.compress_wots(a, &endpoints[..case.chains]);
        }
        for depth in 1..=p.h() {
            let width = n >> depth;
            for pos in 0..width {
                let j = width + pos;
                nodes[j] = ctx.pair(
                    12,
                    Addr {
                        depth,
                        pos,
                        ..Addr::default()
                    },
                    nodes[2 * j],
                    nodes[2 * j + 1],
                );
            }
        }
        let mut pk = [0; 32];
        pk[..16].copy_from_slice(&public);
        pk[16..].copy_from_slice(&nodes[1]);
        Self {
            pk,
            sk,
            prf: seed(b"prf"),
            nodes,
        }
    }

    fn sign(&self, s: &Suite, msg: &Digest32) -> Vec<u8> {
        let p = s.case.p;
        let ctx = Context::new(p.suite, self.pk[..16].try_into().unwrap());
        let nonce = ctx.nonce(self.prf, msg);
        let mut h = ctx.encoding(ctx.message(nonce, self.pk[16..].try_into().unwrap(), msg));
        let (ctr, sel) = (0..=u32::MAX)
            .find_map(|ctr| s.enc.decode(&mut h, ctr).map(|sel| (ctr, sel)))
            .expect("counter exhausted");
        let mut bottom = vec![ZERO; p.bottom_words()];
        let value = sel.regenerate(&s.enc, &ctx, self.sk, &mut bottom);
        let mut sig = Vec::with_capacity(s.case.bytes());
        sig.extend_from_slice(&nonce);
        sig.extend_from_slice(&ctr.to_be_bytes());
        sig.extend_from_slice(bottom.as_flattened());
        let pos = sel.index as usize;
        for (owner, remaining) in s.code.remaining(value).into_iter().enumerate() {
            let a = Addr {
                pos,
                owner,
                ..Addr::default()
            };
            let src = ctx.one(9, a, 0, self.sk);
            sig.extend_from_slice(&ctx.chain(10, a, src, 0, p.w - 1 - remaining));
        }
        let mut j = (1 << p.h()) + pos;
        while j > 1 {
            sig.extend_from_slice(&self.nodes[j ^ 1]);
            j >>= 1;
        }
        assert_eq!(sig.len(), s.case.bytes());
        sig
    }
}

fn vector(case: Case, pk: Digest32, msg: Digest32, sig: &[u8]) -> String {
    let p = case.p;
    json!({"name":p.name,"suite":p.suite,"h":p.h(),"heights":p.heights,"w":p.w,"k":p.k,
       "l":p.l(),"r":p.r,"b":p.b,"u":p.u,"c":p.c,"e":p.e,"delta":p.delta,
       "chains":case.chains,"sum":case.sum,"log_q":case.log_q,"row":case.row,
       "pk":hex::encode(pk),"msg":hex::encode(msg),"sig":hex::encode(sig)})
    .to_string()
}

fn smoke() {
    for &case in CASES {
        let case = case.smoke();
        let suite = Suite::new(case);
        let key = Key::generate(case, 0);
        let msg = sample(b"smoke", 0);
        let sig = key.sign(&suite, &msg);
        assert!(suite.verify(&key.pk, &msg, &sig));
        assert_eq!(sig, Key::generate(case, 0).sign(&suite, &msg));
        println!("{}", vector(case, key.pk, msg, &sig));
    }
}

struct Log {
    times: File,
    vectors: File,
}
impl Log {
    fn row(&mut self, name: &str, op: &str, i: usize, size: usize, cache: usize, ns: u128) {
        writeln!(self.times, "{name},{op},{i},{size},{cache},{ns}").unwrap();
    }
    fn measure(
        &mut self,
        name: &str,
        pk: Digest32,
        cache: usize,
        sign: impl Fn(&Digest32) -> Vec<u8>,
        verify: impl Fn(&Digest32, &[u8]) -> bool,
        case: Option<Case>,
    ) {
        let n = if case.is_some_and(|c| c.log_q == 24) {
            11
        } else {
            31
        };
        let mut sigs = Vec::new();
        for i in 0..n {
            let msg = sample(b"transaction", i as u32);
            let t = Instant::now();
            let sig = sign(black_box(&msg));
            let ns = t.elapsed().as_nanos();
            self.row(name, "sign", i, sig.len(), cache, ns);
            assert!(verify(&msg, &sig));
            let mut bad = msg;
            bad[0] ^= 1;
            assert!(!verify(&bad, &sig));
            assert!(!verify(&msg, &sig[1..]));
            let mut changed = sig.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert!(!verify(&msg, &changed));
            if let Some(p) = case {
                writeln!(self.vectors, "{}", vector(p, pk, msg, &sig)).unwrap();
            }
            sigs.push((msg, sig));
        }
        for i in 0..1000 {
            let (msg, sig) = &sigs[i % n];
            let t = Instant::now();
            let valid = verify(black_box(msg), black_box(sig));
            let ns = t.elapsed().as_nanos();
            assert!(valid);
            self.row(name, "verify", i, sig.len(), cache, ns);
        }
        eprintln!("{name} completed {n} signatures");
    }
}
fn bench(folder: &Path) {
    let mut log = Log {
        times: File::create_new(folder.join("compact.csv")).unwrap(),
        vectors: File::create_new(folder.join("compact.jsonl")).unwrap(),
    };
    writeln!(
        log.times,
        "profile,operation,iteration,signature_bytes,cache_bytes,ns"
    )
    .unwrap();
    let p = PROFILES[3];
    let enc = Encoder::new(p);
    let t = Instant::now();
    let mut base = Fixture::generate(p, 0);
    let ns = t.elapsed().as_nanos();
    log.row(p.name, "keygen", 0, p.size(), base.cache.len() * 16, ns);
    base.prune(p, 0);
    log.measure(
        p.name,
        base.pk,
        base.cache.len() * 16,
        |m| base.sign(&enc, m).unwrap(),
        |m, sig| wrapper::verify(&enc, black_box(&base.pk), m, sig),
        None,
    );
    drop(base);
    for &case in CASES {
        let suite = Suite::new(case);
        let t = Instant::now();
        let key = Key::generate(case, 0);
        let ns = t.elapsed().as_nanos();
        let cache = key.nodes.len() * 16;
        let name = case.p.name;
        log.row(name, "keygen", 0, case.bytes(), cache, ns);
        eprintln!("{name} key generation {:.2} s", ns as f64 / 1e9);
        log.measure(
            name,
            key.pk,
            cache,
            |m| key.sign(&suite, m),
            |m, sig| suite.verify(black_box(&key.pk), m, sig),
            Some(case),
        );
    }
}
fn main() {
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [cmd] if cmd == "smoke" => smoke(),
        [cmd, out] if cmd == "bench" => bench(Path::new(out)),
        _ => panic!("use smoke or bench OUTPUT_DIR"),
    }
}

#[test]
fn rank_roundtrip() {
    for &case in CASES {
        let code = Code::new(case);
        for rank in [0, 1, u128::MAX - 1, u128::MAX].into_iter().chain(
            (0..500).map(|i| u128::from_be_bytes(sample(b"rank", i)[..16].try_into().unwrap())),
        ) {
            let values = code.remaining(rank.to_be_bytes());
            assert_eq!(values.iter().sum::<usize>(), case.sum);
            let mut back = 0u128;
            let mut sum = case.sum;
            for (suffix, digit) in code.counts.iter().rev().zip(values) {
                assert!(digit < case.p.w);
                for x in 0..digit {
                    back += suffix[sum - x];
                }
                sum -= digit;
            }
            assert_eq!(rank, back);
        }
    }
}
#[test]
fn lengths() {
    for (&case, bytes) in CASES.iter().zip([1460, 1460, 1492, 1492]) {
        assert_eq!(case.bytes(), bytes);
    }
}
#[test]
fn cache_rebuild() {
    smoke()
}

#[cfg(test)]
#[path = "../compact_ledger.rs"]
mod ledger;
