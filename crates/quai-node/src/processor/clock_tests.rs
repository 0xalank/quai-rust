//! The first four Colosseum blocks exercise zone, prime and region time checks.
//! Each timestamp comes from the unmodified Go export in qex1-0-8.
use super::*;
use crate::{
    log::Level,
    qex::{ExportReader, Manifest},
    replay::ExportSource,
};
use std::sync::OnceLock;

const ZONE: u64 = 1_738_707_316; // height 1
const PRIME: u64 = 1_738_708_336; // height 2, all three contexts
const REGION: u64 = 1_738_708_470; // height 3, region and zone
const FOURTH: u64 = 1_738_708_672;

struct Fixture {
    data: PathBuf,
    state: bool,
}

impl Fixture {
    fn new(state: bool) -> Self {
        let data = std::env::temp_dir().join(format!("quai-clock-{:032x}", rand::random::<u128>()));
        std::fs::create_dir(&data).unwrap();
        Self { data, state }
    }

    fn run(&self, to: u64, times: &[u64]) -> Summary {
        static CACHES: OnceLock<Arc<SharedCaches>> = OnceLock::new();
        let caches = CACHES.get_or_init(|| Arc::new(SharedCaches::new(2).unwrap()));
        let export = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mainnet/qex1-0-8");
        let manifest = Manifest::load(&export).unwrap();
        let chain = Chain::for_environment(&manifest.environment).unwrap();
        let settings = Settings {
            jobs: 2,
            progress: Duration::from_secs(3600),
            state: self.state,
            datadir: Some(self.data.clone()),
            resume: true,
            checkpoint_every: 3,
            commit_every: 1,
            store: true,
            shadow: false,
            archive: false,
            index_address_utxos: false,
            prune_blocks: None,
            keep_checkpoints: 1,
        };
        let mut p = Processor::open(chain, settings, Some(caches.clone()), Instant::now()).unwrap();
        let reader = ExportReader::starting_at(&export, manifest, p.start(), Some(to));
        let log = Log::new(Level::Warn);
        let mut samples = times.iter().copied();
        p.run_with_clock(&mut ExportSource::new(reader), &log, || {
            samples.next().expect("extra clock read")
        })
        .unwrap();
        let summary = p.finish(&log).unwrap();
        assert_eq!(samples.len(), 0, "{}", summary.line());
        summary
    }

    fn checkpoint(&self) -> Checkpoint {
        let chain = Chain::for_environment("colosseum").unwrap();
        let dir = checkpoint_dir(&self.data, &chain, self.state);
        let list = checkpoint::list(&dir).unwrap();
        checkpoint::read(&list[0].1).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.data);
    }
}

#[test]
fn catch_up_samples_once_per_ordered_height_across_a_long_pause() {
    for state in [false, true] {
        let f = Fixture::new(state);
        // The first three timestamps are exactly 15 seconds ahead. A clock
        // cached at the first block would already reject the prime at #2.
        let s = f.run(4, &[ZONE - 15, PRIME - 15, REGION - 15, REGION + 7 * 3600]);
        assert_eq!(s.failure, None);
        assert_eq!(s.highest_passed, Some(4));
        assert_eq!(s.state_blocks, state.then_some(4));
        assert_eq!(f.checkpoint().height, 4);
    }
}

#[test]
fn future_region_preserves_parent_then_resumes_at_the_boundary() {
    for state in [false, true] {
        let f = Fixture::new(state);
        // A backwards clock correction on wake must also take effect.
        let s = f.run(4, &[ZONE, PRIME + 7 * 3600, REGION - 16]);
        assert_eq!(s.end, End::Failed);
        let bad = s.failure.unwrap();
        assert_eq!(bad.zone_height, Some(3));
        assert_eq!(bad.check, "region rules: future block");
        assert_eq!(s.highest_passed, Some(2));
        assert_eq!(s.state_blocks, state.then_some(2));
        assert_eq!(s.checkpoint, Some(2));
        assert_eq!(f.checkpoint().height, 2);

        let resumed = f.run(4, &[REGION - 15, FOURTH - 15]);
        assert_eq!(resumed.resumed_from, Some(2));
        assert_eq!(resumed.failure, None);
        assert_eq!(resumed.highest_passed, Some(4));
        let reference = Fixture::new(state);
        assert_eq!(reference.run(4, &[FOURTH; 4]).failure, None);
        let (a, b) = (f.checkpoint(), reference.checkpoint());
        assert_eq!(a.heads, b.heads);
        assert_eq!(a.counters, b.counters);
        let roots = |c: Checkpoint| c.state.map(|s| (s.evm, s.etx, s.utxo, s.digest));
        assert_eq!(roots(a), roots(b));
    }
}
