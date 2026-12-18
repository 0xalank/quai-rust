//! Restore and ledger-format check. No secret input or transaction submission.
use super::*;
use serde_json::Value;

fn digest(field: &Value) -> Digest32 {
    hex::decode(field.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
#[ignore = "run with sh ledger_check.sh after the benchmark"]
fn seed_only_rebuild() {
    let path = std::env::var("COMPACT_RUN").unwrap();
    let out = Path::new(&path);
    let fixtures: Vec<Value> =
        serde_json::from_reader(File::open(out.join("ledger-input.json")).unwrap()).unwrap();
    let reference = std::fs::read_to_string(out.join("compact.jsonl")).unwrap();
    let mut results = Vec::new();
    assert_eq!(fixtures.len(), 2);
    for (fixture, case) in fixtures.iter().zip([CASES[2], CASES[0]]) {
        assert_eq!(fixture["name"], case.p.name);
        let suite = Suite::new(case);
        // Generate the entire public tree again before reading pk or signature.
        let key = Key::generate(case, 0);
        let prev = reference
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|r| r["name"] == case.p.name)
            .unwrap();
        assert_eq!(key.pk, digest(&prev["pk"]));
        let msg = digest(&fixture["digest"]);
        let sig = key.sign(&suite, &msg);
        assert!(suite.verify(&key.pk, &msg, &sig));
        for other in fixture["other"].as_array().unwrap() {
            assert!(!suite.verify(&key.pk, &digest(other), &sig));
        }
        // Signing a different digest before replaying the old input must not
        // alter any signing state or the bytes in the original vector.
        let old = key.sign(&suite, &digest(&prev["msg"]));
        assert_eq!(hex::encode(old), prev["sig"]);
        results.push(vector(case, key.pk, msg, &sig));
        eprintln!(
            "{} reproduced key and old signature, checked new ledger digest and {} changes",
            case.p.name,
            fixture["other"].as_array().unwrap().len()
        );
    }
    std::fs::write(out.join("ledger.jsonl"), results.join("\n") + "\n").unwrap();
}
