//! Follow-up on four minima returned by screen.py. No wallet inputs.
#![forbid(unsafe_code)]
#[path = "../bottom.rs"]
mod bottom;
#[path = "../hash.rs"]
mod hash;
#[path = "../profile.rs"]
mod profile;
#[path = "../wrapper.rs"]
mod wrapper;

use profile::{Encoder, PROFILES, Profile};
use serde_json::json;
use std::{hint::black_box, time::Instant};
use wrapper::{Fixture, sample, verify};

// Each suite gets its own domain. Ordering matches the four screen limits.
const SELECTED: &[Profile] = &[
    // q24_sets.csv line 18957, with a single w=16 tree
    Profile {
        name: "repeated-key",
        suite: 11,
        heights: &[19],
        w: 16,
        ..PROFILES[8]
    },
    // Lines 31278, 22339 and 18907
    Profile {
        name: "frequent-fresh",
        suite: 12,
        heights: &[8, 8, 7],
        w: 16,
        k: 1,
        r: 10,
        b: 0,
        u: 1,
        c: &[3, 4, 4, 4, 4, 5],
        e: 10,
        delta: 151552,
    },
    Profile {
        name: "balanced-fresh",
        suite: 13,
        heights: &[10, 10],
        w: 16,
        k: 1,
        r: 10,
        b: 2,
        u: 4,
        c: &[3, 4, 4, 4, 4, 5],
        e: 10,
        delta: 51200,
    },
    Profile {
        name: "size-first",
        suite: 14,
        heights: &[9, 10],
        w: 256,
        k: 1,
        r: 8,
        b: 3,
        u: 0,
        c: &[3, 4, 4, 4, 4, 4, 5],
        e: 11,
        delta: 5152,
    },
];

fn collect(p: Profile, n: u32) {
    let enc = Encoder::new(p);
    let t = Instant::now();
    let mut key = Fixture::generate(p, 0);
    let setup = t.elapsed().as_nanos();
    key.prune(p, p.top().saturating_sub(10));
    for i in 0..n {
        let msg = sample(b"transaction", i);
        let t = Instant::now();
        let sig = key.sign(&enc, black_box(&msg)).unwrap();
        let sign = t.elapsed().as_nanos();
        let checks: Vec<_> = (0..5)
            .map(|_| {
                let t = Instant::now();
                let pass = verify(&enc, black_box(&key.pk), &msg, black_box(&sig));
                let ns = t.elapsed().as_nanos();
                assert!(pass);
                ns
            })
            .collect();
        let mut changed = msg;
        changed[0] ^= 1;
        assert!(!verify(&enc, &key.pk, &changed, &sig));
        println!(
            "{}",
            json!({
                "name":p.name,"suite":p.suite,"h":p.h(),"heights":p.heights,"w":p.w,"k":p.k,
                "l":p.l(),"r":p.r,"b":p.b,"u":p.u,"c":p.c,"e":p.e,"delta":p.delta,
                "pk":hex::encode(key.pk),"msg":hex::encode(msg),"sig":hex::encode(sig),
                "iteration":i,"setup_ns":setup,"cache_B":key.cache.len()*16,"sign_ns":sign,"verify_ns":checks
            })
        );
    }
}

fn main() {
    for &p in SELECTED {
        match std::env::args().nth(1).as_deref() {
            Some("smoke") => collect(
                Profile {
                    suite: p.suite + 128,
                    heights: &[2, 3],
                    delta: u32::MAX,
                    ..p
                },
                1,
            ),
            Some("bench") => collect(p, 31),
            _ => panic!("use smoke or bench"),
        }
    }
}

#[test]
fn selected_sizes_and_ids() {
    for (&p, expected) in SELECTED.iter().zip([1860, 3044, 2516, 1844]) {
        assert_eq!(p.size(), expected);
        assert!(!PROFILES.iter().any(|q| q.suite == p.suite));
    }
}
