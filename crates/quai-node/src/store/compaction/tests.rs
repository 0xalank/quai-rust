use super::*;
use crate::{
    log::Level,
    spec::Chain,
    state,
    store::{self, PastDb},
};
use quai_execution::evm::state::Account;

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("quai-compact-{:032x}", rand::random::<u128>()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn replay(&self) -> StateReplay {
        let chain = Chain::for_environment("local").unwrap();
        let genesis = chain.genesis_hash();
        let profile = store::profile("local", &genesis);
        let db = StateStore::create_genesis(&self.0, profile, genesis).unwrap();
        let past = PastDb::open(&self.0.join("past.redb")).unwrap();
        let mut st =
            StateReplay::create(state::profile_for(&chain).unwrap(), genesis, db, past).unwrap();
        change(&mut st, 1);
        st.commit_state(1, [1; 32]).unwrap();
        st
    }
    fn count_staged(&self) -> usize {
        fs::read_dir(&self.0)
            .unwrap()
            .flatten()
            .filter(|item| item.file_name().to_string_lossy().starts_with(PREFIX))
            .count()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn change(st: &mut StateReplay, n: u8) {
    let mut account = Account::default();
    account.nonce = n as u64;
    account.storage.insert([9; 32], [n; 32]);
    st.state.world.insert([3; 20], account).unwrap();
    st.state
        .world
        .etxs_mut()
        .set_auxiliary(vec![5; 32], vec![n])
        .unwrap();
}
fn worker(st: &StateReplay) -> Job {
    // The fixture only needs a few pages. Also run on CI volumes below 10 GiB.
    Job::start(st, |_, _| Ok(())).unwrap()
}
fn wait_until_ready(job: &Job, through: u64) {
    let started = Instant::now();
    while !job.ready(through) {
        assert!(started.elapsed() < Duration::from_secs(10));
        std::thread::yield_now();
    }
}
fn delta(st: &mut StateReplay, n: u8) -> Delta {
    change(st, n);
    Delta::commit(st, n.into(), [n; 32]).unwrap().unwrap()
}

#[test]
fn worker_follows_durable_versions_and_hands_off_only_at_a_commit() {
    let dir = Dir::new();
    let mut st = dir.replay();
    let old = st.store.db.clone();
    let first = st.store.version;
    let job = worker(&st);
    for n in 2..=12 {
        let d = delta(&mut st, n);
        assert_eq!(d.storage.len(), 1);
        job.send.as_ref().unwrap().send(d).unwrap();
    }
    wait_until_ready(&job, 12);
    assert_eq!(st.store.file_height, 0);
    let point = st.version_point();
    let mut schedule = Schedule {
        every: Some(1),
        job: Some(job),
        failures: 0,
    };
    change(&mut st, 13);
    schedule
        .commit(&mut st, 13, [13; 32], &Log::new(Level::Warn))
        .unwrap();
    assert_eq!(schedule.failures, 0);
    assert!(schedule.job.is_none());
    assert_eq!((st.store.file_height, st.committed_height), (13, 13));
    assert_eq!(dir.count_staged(), 0);
    // Both recovery paths remain usable until checkpoint publication.
    assert!(state_path(&dir.0, 0).is_file());
    assert!(state_path(&dir.0, 13).is_file());
    assert_eq!(old.head().unwrap(), Some(point.0));
    assert!(old.snapshot(Some(first)).is_ok());
    assert!(st.store.restore_version(point.0, &point.1).is_ok());
    let view = st.store.snapshot(st.store.version).unwrap();
    state_store::verify_complete(view, &st.store.commitment).unwrap();
    let restored = st.store.restore().unwrap();
    assert_eq!(restored.world.account(&[3; 20]).unwrap().unwrap().nonce, 13);
    assert_eq!(
        restored.world.etxs().auxiliary_value(&[5; 32]).unwrap(),
        Some(vec![13])
    );
}

#[test]
fn stale_mismatched_or_failed_copies_cannot_replace_the_writer() {
    let dir = Dir::new();
    let mut st = dir.replay();
    let original = st.store.db.clone();
    let mut stale = worker(&st).complete().unwrap();
    drop(delta(&mut st, 2));
    assert!(stale.install(&mut st, 3, [3; 32]).is_err());
    drop(stale);
    for (i, which) in ["parent", "version"].into_iter().enumerate() {
        let job = worker(&st);
        let mut d = delta(&mut st, 3 + i as u8);
        if i == 0 {
            d.parent = [0; 32]
        } else {
            d.expected = [0; 32]
        }
        job.send.as_ref().unwrap().send(d).unwrap();
        let e = job.complete().err().unwrap();
        assert!(e.to_string().contains(which), "{e}");
    }
    for point in [
        "background-copied",
        "background-before-rename",
        "background-renamed",
        "background-committed",
    ] {
        let height = if point == "background-copied" { 4 } else { 5 };
        store::inject_fault(&dir.0, point, height);
        let result = worker(&st)
            .complete()
            .and_then(|mut c| c.install(&mut st, 5, [5; 32]));
        let e = result.unwrap_err();
        assert!(e.to_string().contains(point), "{e}");
        assert!(Arc::ptr_eq(&original, &st.store.db));
        assert_eq!(st.store.file_height, 0);
        assert_eq!(st.committed_height, 4);
        assert_eq!(dir.count_staged(), 0);
        assert!(!state_path(&dir.0, 5).exists());
        assert!(st.store.restore().is_ok());
    }
    let target = state_path(&dir.0, 5);
    fs::write(&target, b"existing").unwrap();
    assert!(worker(&st)
        .complete()
        .unwrap()
        .install(&mut st, 5, [5; 32])
        .is_err());
    assert_eq!(fs::read(&target).unwrap(), b"existing");
    assert!(Arc::ptr_eq(&original, &st.store.db));
}

#[test]
fn first_write_failure_retries_the_same_overlay_on_the_original() {
    let dir = Dir::new();
    let mut st = dir.replay();
    let original = st.store.db.clone();
    let job = worker(&st);
    wait_until_ready(&job, 1);
    let mut schedule = Schedule {
        every: Some(1),
        job: Some(job),
        failures: 0,
    };
    change(&mut st, 2);
    store::inject_fault(&dir.0, "background-committed", 2);
    schedule
        .commit(&mut st, 2, [2; 32], &Log::new(Level::Error))
        .unwrap();
    assert_eq!(schedule.failures, 1);
    assert!(Arc::ptr_eq(&original, &st.store.db));
    assert_eq!(st.committed_height, 2);
    assert!(!state_path(&dir.0, 2).exists());
    let reference = Dir::new();
    let mut serial = reference.replay();
    drop(delta(&mut serial, 2));
    assert_eq!(st.store.version, serial.store.version);
    assert_eq!(st.store.commitment.digest, serial.store.commitment.digest);
    state_store::verify_complete(
        st.store.snapshot(st.store.version).unwrap(),
        st.commitment(),
    )
    .unwrap();
}

#[test]
fn abrupt_worker_exit_keeps_the_last_published_file_readable() {
    // Actually exit, without unwinding or running the staging guard. Use
    // only a newly created, uniquely named child directory.
    const CHILD: &str = "QUAI_COMPACTION_CHILD";
    let path = |id: u128| std::env::temp_dir().join(format!("quai-compact-child-{id:032x}"));
    if let Ok(id) = std::env::var(CHILD) {
        let child = path(id.parse().unwrap());
        fs::create_dir(&child).unwrap();
        let dir = Dir(child);
        let mut st = dir.replay();
        change(&mut st, 2);
        worker(&st)
            .complete()
            .unwrap()
            .install(&mut st, 2, [2; 32])
            .unwrap();
        panic!("missed crash point");
    }
    let reference = Dir::new();
    let expected = reference.replay();
    for point in [
        "background-copied@1",
        "background-before-rename@2",
        "background-renamed@2",
        "background-committed@2",
    ] {
        let id = rand::random::<u128>();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","store::compaction::tests::abrupt_worker_exit_keeps_the_last_published_file_readable"])
            .env(CHILD,id.to_string()).env("QUAI_NODE_TEST_FAULT",point)
            .status().unwrap();
        assert_eq!(status.code(), Some(75), "{point}");
        let dir = Dir(path(id));
        let resumed = StateStore::open(
            &dir.0,
            expected.store.profile,
            0,
            expected.store.version,
            expected.store.commitment.clone(),
        )
        .unwrap();
        assert_eq!(resumed.db.head().unwrap(), Some(expected.store.version));
        state_store::verify_complete(
            resumed.snapshot(resumed.version).unwrap(),
            &resumed.commitment,
        )
        .unwrap();
        recover(&dir.0).unwrap();
        assert_eq!(dir.count_staged(), 0);
        assert_eq!(
            resumed
                .restore()
                .unwrap()
                .world
                .account(&[3; 20])
                .unwrap()
                .unwrap()
                .nonce,
            1
        );
    }
}

#[test]
fn cancellation_and_disk_pressure_preserve_the_original() {
    let dir = Dir::new();
    let st = dir.replay();
    assert!(Job::start(&st, |_, _| Err(io::Error::from(io::ErrorKind::StorageFull))).is_err());
    assert_eq!(dir.count_staged(), 0);
    drop(worker(&st));
    assert_eq!(dir.count_staged(), 0);
    let interrupted = dir.0.join(format!("{PREFIX}{:032x}{SUFFIX}", 12));
    fs::write(&interrupted, b"interrupted").unwrap();
    let other = dir.0.join(".state-copy-incoming.partial");
    fs::write(&other, b"unknown").unwrap();
    recover(&dir.0).unwrap();
    assert!(!interrupted.exists());
    assert!(other.exists());
    assert!(st.store.restore().is_ok());
}

#[test]
fn saturated_worker_queue_does_not_block_a_valid_commit() {
    let dir = Dir::new();
    let mut st = dir.replay();
    let (sender, _blocked) = mpsc::sync_channel(0);
    let slow = Job {
        send: Some(sender),
        ready: Arc::new(AtomicU64::new(0)),
        cancel: Arc::new(AtomicBool::new(false)),
        worker: None,
    };
    let mut schedule = Schedule {
        every: Some(1),
        job: Some(slow),
        failures: 0,
    };
    change(&mut st, 2);
    schedule
        .commit(&mut st, 2, [2; 32], &Log::new(Level::Error))
        .unwrap();
    assert!(schedule.job.is_none());
    assert_eq!(schedule.failures, 1);
    assert_eq!(st.committed_height, 2);
    assert_eq!(st.store.file_height, 0);
    assert_eq!(
        st.store
            .restore()
            .unwrap()
            .world
            .account(&[3; 20])
            .unwrap()
            .unwrap()
            .nonce,
        2
    );
}
