//! Offline experiments only. All inputs are public deterministic test data.
#![forbid(unsafe_code)]
mod bench;
mod bottom;
mod hash;
mod profile;
mod wrapper;

use hash::Digest32;
use profile::{Encoder, PROFILES, Profile};
use serde_json::json;
use wrapper::{Fixture, sample, verify};

fn record(p: Profile, pk: &Digest32, msg: &Digest32, sig: &[u8]) -> String {
    json!({"name":p.name,"suite":p.suite,"h":p.h(),"heights":p.heights,"w":p.w,"k":p.k,
           "l":p.l(),"r":p.r,"b":p.b,"u":p.u,"c":p.c,"e":p.e,"delta":p.delta,
           "pk":hex::encode(pk),"msg":hex::encode(msg),"sig":hex::encode(sig)})
    .to_string()
}

fn check(enc: &Encoder, pk: &Digest32, msg: &Digest32, sig: &[u8]) {
    assert!(verify(enc, pk, msg, sig));
    let mut incorrect = *msg;
    incorrect[0] ^= 1;
    assert!(!verify(enc, pk, &incorrect, sig));
    assert!(!verify(enc, pk, msg, &sig[1..]));
    for pos in [0, 19, 20, sig.len() - 1] {
        let mut bad = sig.to_vec();
        bad[pos] ^= 1;
        assert!(!verify(enc, pk, msg, &bad));
    }
}

fn smoke() {
    for (id, &source) in PROFILES.iter().enumerate() {
        let p = Profile {
            name: "test-only",
            suite: 128 + id as u8,
            heights: &[2, 4],
            r: 3,
            delta: u32::MAX,
            b: 1,
            u: 2,
            c: &[3, 4, 3, 3],
            e: 6,
            ..source
        };
        let enc = Encoder::new(p);
        let mut key = Fixture::generate(p, 0);
        let msg = sample(b"smoke", 0);
        let sig = key.sign(&enc, &msg).unwrap();
        check(&enc, &key.pk, &msg, &sig);
        for cut in 1..=p.top() {
            key.prune(p, cut);
            assert_eq!(sig, key.sign(&enc, &msg).unwrap());
        }
        println!("{}", record(p, &key.pk, &msg, &sig));
    }
    for i in [2, 6] {
        let p = PROFILES[i];
        let enc = Encoder::new(p);
        let key = Fixture::generate(p, 1);
        let msg = sample(b"smoke", 1);
        let sig = key.sign(&enc, &msg).unwrap();
        check(&enc, &key.pk, &msg, &sig);
        println!("{}", record(p, &key.pk, &msg, &sig));
    }
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [cmd] if cmd == "smoke" => smoke(),
        [cmd, folder] if cmd == "bench" => bench::run(std::path::Path::new(folder)),
        _ => panic!("use smoke or bench OUTPUT_DIR"),
    }
}

#[test]
fn sizes() {
    assert_eq!(
        PROFILES[..3].iter().map(|p| p.size()).collect::<Vec<_>>(),
        [2228, 5956, 15412]
    );
    for (i, p) in PROFILES.iter().enumerate() {
        assert!(
            PROFILES[..i]
                .iter()
                .all(|q| q.suite != p.suite && q.name != p.name)
        );
    }
}

#[test]
fn roundtrip_and_cache() {
    smoke()
}

#[test]
fn constant_sum() {
    for &p in PROFILES {
        let enc = Encoder::new(p);
        let mut last = vec![];
        for rank in 0..enc.n {
            let digits = enc.unrank(rank);
            assert_eq!(digits.iter().sum::<usize>(), p.e);
            assert!(digits > last && digits.iter().zip(p.c).all(|(x, c)| x <= c));
            last = digits;
        }
    }
}
