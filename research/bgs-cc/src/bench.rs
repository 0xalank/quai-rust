//! Sequential wall-clock measurements. Exclude file IO, negative tests and
//! fixture generation from individual sign/verify times. No RPC or wallet input.
use super::{Encoder, Fixture, PROFILES, Profile, check, record, sample, verify};
use fips204::{
    ml_dsa_44, ml_dsa_65,
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use std::{fs::File, hint::black_box, io::Write, path::Path, time::Instant};

fn timed<T>(f: impl FnOnce() -> T) -> (T, u128) {
    let t = Instant::now();
    let result = black_box(f());
    (result, t.elapsed().as_nanos())
}

struct Run {
    raw: File,
    vectors: File,
}
impl Run {
    fn new(folder: &Path) -> Self {
        let mut raw = File::create_new(folder.join("raw.csv")).unwrap();
        writeln!(
            raw,
            "profile,operation,cut,cache_bytes,iteration,keys,pk_bytes,sig_bytes,attempts,ns"
        )
        .unwrap();
        Self {
            raw,
            vectors: File::create_new(folder.join("vectors.jsonl")).unwrap(),
        }
    }

    fn profile(&mut self, p: Profile) {
        let name = p.name;
        let enc = Encoder::new(p);
        let (mut key, setup) = timed(|| Fixture::generate(p, 0));
        let size = p.size();
        writeln!(
            self.raw,
            "{name},keygen,0,{},0,1,32,{size},0,{setup}",
            key.cache.len() * 16
        )
        .unwrap();
        eprintln!("{name} keygen {:.3} s", setup as f64 / 1e9);
        let mut saved = vec![];
        let cut = p.top().saturating_sub(10);
        let mut cuts = vec![0, cut, p.top()];
        cuts.dedup();
        for level in cuts {
            key.prune(p, level);
            let cache = key.cache.len() * 16;
            let n = match (p.suite, level == 0, cache == 0) {
                (1, _, true) | (4 | 5, _, true) => 1,
                (1, true, _) => 5,
                (1, false, _) => 1,
                (_, true, _) => 31,
                (4 | 5, false, false) => 21,
                (_, false, true) if p.top() <= 11 => 21,
                _ => 5,
            };
            for i in 0..n {
                let msg = sample(b"transaction", i);
                let (sig, ns) =
                    timed(|| key.sign(&enc, black_box(&msg)).expect("counter exhausted"));
                let trials = u32::from_be_bytes(sig[16..20].try_into().unwrap()) as u64 + 1;
                check(&enc, &key.pk, &msg, &sig);
                writeln!(
                    self.raw,
                    "{name},sign,{level},{cache},{i},1,32,{size},{trials},{ns}"
                )
                .unwrap();
                if level == 0 {
                    writeln!(self.vectors, "{}", record(p, &key.pk, &msg, &sig)).unwrap();
                    saved.push((msg, sig));
                } else {
                    assert_eq!(sig, saved[i as usize].1, "cache changed bytes");
                }
            }
            eprintln!("{name} signed {n}, cache {cache} B");
        }
        for i in 0..155 {
            let (msg, sig) = &saved[i % saved.len()];
            let (ok, ns) =
                timed(|| verify(&enc, black_box(&key.pk), black_box(msg), black_box(sig)));
            assert!(ok);
            writeln!(self.raw, "{name},verify,0,0,{i},1,32,{size},0,{ns}").unwrap();
        }
    }

    // One synthetic transaction digest per case. A repeated address contributes
    // one witness. Distinct addresses are backed by independently seeded keys.
    fn qi(&mut self, p: Profile) {
        let name = p.name;
        let size = p.size();
        let enc = Encoder::new(p);
        let (keys, setup) = timed(|| {
            (1..=50)
                .map(|id| Fixture::generate(p, id))
                .collect::<Vec<_>>()
        });
        let cache = keys[0].cache.len() * 16;
        writeln!(
            self.raw,
            "{name},qi_setup,0,{},0,50,32,{size},0,{setup}",
            cache * 50
        )
        .unwrap();
        for n in [1, 5, 50] {
            let keys = &keys[..n];
            let msg = sample(b"qi-50-inputs", n as u32);
            let (sigs, sign) = timed(|| {
                keys.iter()
                    .map(|key| key.sign(&enc, black_box(&msg)).unwrap())
                    .collect::<Vec<_>>()
            });
            writeln!(
                self.raw,
                "{name},qi_sign,0,{},0,{n},32,{size},0,{sign}",
                n * cache
            )
            .unwrap();
            for i in 0..31 {
                let (valid, ns) = timed(|| {
                    keys.iter()
                        .zip(&sigs)
                        .all(|(key, sig)| verify(&enc, black_box(&key.pk), &msg, black_box(sig)))
                });
                assert!(valid);
                writeln!(self.raw, "{name},qi_verify,0,0,{i},{n},32,{size},0,{ns}").unwrap();
            }
            for (key, sig) in keys.iter().zip(&sigs) {
                check(&enc, &key.pk, &msg, sig);
                writeln!(self.vectors, "{}", record(p, &key.pk, &msg, sig)).unwrap();
            }
            if n > 1 {
                assert!(!verify(&enc, &keys[0].pk, &msg, &sigs[1]));
            }
            eprintln!("{name} Qi {n} keys signed in {:.3} s", sign as f64 / 1e9);
        }
    }
}

macro_rules! ml {
    ($run:expr,$m:ident,$name:literal) => {{
        let (keys, setup) = timed(|| {
            (1..=50)
                .map(|id| {
                    let (pk, sk) = $m::KG::keygen_from_seed(&sample(b"ml", id));
                    (pk.into_bytes(), sk)
                })
                .collect::<Vec<_>>()
        });
        let name = $name;
        let pb = keys[0].0.len();
        let sb = $m::SIG_LEN;
        writeln!($run.raw, "{name},qi_setup,0,0,0,50,{pb},{sb},0,{setup}").unwrap();
        for i in 0..155 {
            let msg = sample(b"transaction", i);
            let (pk, sk) = &keys[0];
            let (mut sig, sign) = timed(|| {
                sk.try_sign_with_seed(&[0; 32], black_box(&msg), &[])
                    .unwrap()
            });
            let (ok, ns) = timed(|| {
                $m::PublicKey::try_from_bytes(black_box(*pk))
                    .unwrap()
                    .verify(&msg, black_box(&sig), &[])
            });
            assert!(ok);
            sig[sb / 2] ^= 1;
            assert!(
                !$m::PublicKey::try_from_bytes(*pk)
                    .unwrap()
                    .verify(&msg, &sig, &[])
            );
            writeln!($run.raw, "{name},sign,0,0,{i},1,{pb},{sb},0,{sign}").unwrap();
            writeln!($run.raw, "{name},verify,0,0,{i},1,{pb},{sb},0,{ns}").unwrap();
        }
        for n in [1, 5, 50] {
            let keys = &keys[..n];
            let msg = sample(b"qi-50-inputs", n as u32);
            let (sigs, sign) = timed(|| {
                keys.iter()
                    .map(|(_, sk)| {
                        sk.try_sign_with_seed(&[0; 32], black_box(&msg), &[])
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            });
            writeln!($run.raw, "{name},qi_sign,0,0,0,{n},{pb},{sb},0,{sign}").unwrap();
            for i in 0..31 {
                let (valid, ns) = timed(|| {
                    keys.iter().zip(&sigs).all(|((pk, _), sig)| {
                        $m::PublicKey::try_from_bytes(black_box(*pk))
                            .unwrap()
                            .verify(&msg, black_box(sig), &[])
                    })
                });
                assert!(valid);
                writeln!($run.raw, "{name},qi_verify,0,0,{i},{n},{pb},{sb},0,{ns}").unwrap();
            }
        }
    }};
}

pub fn run(folder: &Path) {
    let mut run = Run::new(folder);
    for &p in PROFILES {
        run.profile(p);
    }
    ml!(run, ml_dsa_44, "ML-DSA-44");
    ml!(run, ml_dsa_65, "ML-DSA-65");
    for i in [5, 6, 7, 8] {
        run.qi(PROFILES[i]);
    }
}
