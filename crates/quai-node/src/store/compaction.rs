//! Single-writer handoff for forward replay. Recovery always uses the last
//! published checkpoint. A staging file is never an input to recovery.
use super::{bad, fault, state_path, sync_dir, CopyStats, StateDatabase, StateStore};
use crate::{log::Log, state::StateReplay};
use quai_execution::state_store;
use quai_primitives::Hash;
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender},
        Arc,
    },
    thread::{Builder, JoinHandle},
    time::{Duration, Instant},
};

// Jobs queue durable version IDs and embedded storage roots only. The
// entire queue has at most 16 MiB of hashes besides the version IDs. No
// execution overlays or redb read transactions wait in the queue.
const QUEUE: usize = 64;
const ROOTS_PER_STEP: usize = 8_192;
const PREFIX: &str = ".state-copy-";
const SUFFIX: &str = ".partial";

#[cfg(test)]
mod tests;

struct Staging(PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.0);
        }
    }
}

/// Only after opening the exclusive state writer. Do not sweep arbitrary
/// temporary files, such as in-flight peer transfers.
pub(crate) fn recover(dir: &Path) -> io::Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let filename = item.file_name();
        let Some(name) = filename.to_str() else {
            continue;
        };
        if name
            .strip_prefix(PREFIX)
            .and_then(|s| s.strip_suffix(SUFFIX))
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            && item.file_type()?.is_file()
        {
            fs::remove_file(item.path())?;
        }
    }
    Ok(())
}

fn reserve(dir: &Path, needed: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        let fs = rustix::fs::statvfs(dir)?;
        if fs.f_bavail.saturating_mul(fs.f_frsize) < (10u64 << 30).saturating_add(needed) {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "state copy would cross the 10 GiB disk reserve",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (dir, needed);
    Ok(())
}

fn source_bytes(store: &StateStore) -> io::Result<u64> {
    Ok(fs::metadata(state_path(&store.dir, store.file_height))?.len())
}

struct Delta {
    parent: Hash,
    height: u64,
    expected: Hash,
    storage: Vec<Hash>,
}
impl Delta {
    /// This budget restricts only optional compaction. Finish the live
    /// commit even if the copy cannot keep up with it.
    fn commit(st: &mut StateReplay, height: u64, block: Hash) -> io::Result<Option<Self>> {
        let parent = st.store.version;
        let mut storage = Vec::new();
        let mut overflow = false;
        st.commit_recording(height, block, &mut |root| {
            if storage.len() < ROOTS_PER_STEP {
                storage.push(root);
            } else {
                overflow = true;
            }
        })?;
        Ok((!overflow).then_some(Self {
            parent,
            height,
            expected: st.store.version,
            storage,
        }))
    }
}
struct Candidate {
    file: Staging,
    start: u64,
    through: u64,
    version: Hash,
    stats: CopyStats,
    busy: Duration,
}
struct Job {
    send: Option<SyncSender<Delta>>,
    ready: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<Candidate>>>,
}

impl Job {
    fn start(st: &StateReplay, check_space: fn(&Path, u64) -> io::Result<()>) -> io::Result<Self> {
        let store = &st.store;
        let dir = store.dir.clone();
        check_space(&dir, source_bytes(store)?)?;
        let source = store.db.clone();
        let start = st.committed_height;
        let profile = store.profile;
        let version = store.version;
        let (send, recv) = mpsc::sync_channel::<Delta>(QUEUE);
        let ready = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let progress = ready.clone();
        let stop = cancel.clone();
        let worker = Builder::new().name("state-copy".into()).spawn(move || {
            let path = dir.join(format!("{PREFIX}{:032x}{SUFFIX}", rand::random::<u128>()));
            if path.try_exists()? {
                return Err(bad("staging file exists"));
            }
            let file = Staging(path);
            let mut checked = Instant::now();
            let mut poll = || {
                if stop.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "state copy cancelled",
                    ));
                }
                if checked.elapsed() >= Duration::from_millis(250) {
                    check_space(&dir, 8 << 20)?;
                    checked = Instant::now();
                }
                Ok(())
            };
            let begin = Instant::now();
            let mut stats = state_store::compact_with_poll(&source, version, &file.0, &mut poll)?;
            poll()?;
            fault(&dir, "background-copied", start)?;
            let db = StateDatabase::open(&file.0, profile)?;
            if db.head()? != Some(version) {
                return Err(bad("background copy selected a different seed"));
            }
            let mut version = version;
            let mut through = start;
            let mut busy = begin.elapsed();
            progress.store(through, Ordering::Release);
            // Copy only newly reachable nodes of each successful commit.
            // Check the exact version (including parent, block, jumps,
            // metadata and all ten execution roots) before advancing.
            while let Ok(delta) = recv.recv() {
                let begin = Instant::now();
                poll()?;
                if through >= delta.height || version != delta.parent {
                    return Err(bad("background state parent mismatch"));
                }
                let step =
                    db.advance_copy(&source, version, delta.expected, &delta.storage, &mut poll)?;
                stats.nodes += step.nodes;
                stats.bytes += step.bytes;
                stats.versions += step.versions;
                version = delta.expected;
                through = delta.height;
                busy += begin.elapsed();
                progress.store(through, Ordering::Release);
            }
            poll()?;
            drop(db);
            Ok(Candidate {
                file,
                start,
                through,
                version,
                stats,
                busy,
            })
        })?;
        Ok(Self {
            send: Some(send),
            ready,
            cancel,
            worker: Some(worker),
        })
    }

    fn ready(&self, height: u64) -> bool {
        self.ready.load(Ordering::Acquire) == height
            || self.worker.as_ref().is_some_and(|w| w.is_finished())
    }

    fn complete(mut self) -> io::Result<Candidate> {
        self.send.take();
        self.worker
            .take()
            .ok_or_else(|| bad("no copy worker"))?
            .join()
            .map_err(|_| bad("state copy worker panicked"))?
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        self.send.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Candidate {
    /// Prove the copied version matches the last durable commit, then make
    /// the next commit in the new file. The previous checkpoint keeps its
    /// original database until a newer checkpoint has been durably renamed.
    fn install(&mut self, st: &mut StateReplay, next: u64, block: Hash) -> io::Result<()> {
        let store = &st.store;
        if self.through != st.committed_height
            || self.version != store.version
            || next <= self.through
            || next <= store.file_height
        {
            return Err(bad("stale compaction result"));
        }
        let target = state_path(&store.dir, next);
        let old = store.snapshot(self.version)?;
        // A crash between rename and checkpoint can leave this exact higher
        // file behind. Leave it for normal pruning once a newer point exists.
        match fs::symlink_metadata(&target) {
            Ok(_) => return Err(bad("state copy destination already exists")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fault(&store.dir, "background-before-rename", next)?;
        fs::rename(&self.file.0, &target)?;
        self.file.0 = target;
        sync_dir(&store.dir)?;
        fault(&store.dir, "background-renamed", next)?;
        let db = Arc::new(StateDatabase::open(&self.file.0, store.profile)?);
        if db.head()? != Some(self.version) {
            return Err(bad("compacted head changed before installation"));
        }
        let copy = db.snapshot(Some(self.version))?;
        if old.version() != copy.version() || old.metadata()? != copy.metadata()? {
            return Err(bad("compacted version, metadata or roots changed"));
        }
        // Check the root-set digest, counters and lazy readers against the
        // writer's commitment before changing any live database handle.
        state_store::restore_sparse(Arc::new(std::sync::Mutex::new(copy)), &store.commitment)?;
        drop(old);
        let mut replacement = StateStore {
            dir: store.dir.clone(),
            profile: store.profile,
            db,
            file_height: next,
            version: store.version,
            commitment: store.commitment.clone(),
        };
        replacement.commit(next, block, &st.base, &st.state)?;
        fault(&store.dir, "background-committed", next)?;
        st.adopt_compacted(replacement, next)?;
        self.file.0.clear();
        Ok(())
    }
}

/// Forward sync only. Archive versions and tip reorgs use their own rules.
#[derive(Default)]
pub(crate) struct Schedule {
    every: Option<u64>,
    job: Option<Job>,
    failures: u8,
}

impl Schedule {
    pub(crate) fn configure(&mut self, every: u64) {
        self.every = Some(every);
    }
    pub(crate) fn cancel(&mut self) {
        self.job.take();
    }
    pub(crate) fn inline(&self, st: &StateReplay) -> bool {
        // Retain the synchronous path for ordinary replay. A failed worker
        // may use it as a last resort, but never bypass the disk reserve.
        self.every.is_none()
            || (self.job.is_none()
                && self.failures >= 2
                && source_bytes(&st.store)
                    .and_then(|bytes| reserve(&st.store.dir, bytes))
                    .is_ok())
    }
    pub(crate) fn inline_completed(&mut self) {
        self.failures = 0;
    }
    fn failed(&mut self, log: &Log, error: impl std::fmt::Display) {
        self.job.take();
        self.failures = self.failures.saturating_add(1);
        log.warn(&format!(
            "background state copy discarded, continuing on the original: {error}"
        ));
    }
    pub(crate) fn schedule(&mut self, st: &StateReplay, log: &Log) {
        let Some(every) = self.every else { return };
        if self.job.is_some() || st.committed_height.saturating_sub(st.store.file_height) < every {
            return;
        }
        match Job::start(st, reserve) {
            Ok(job) => {
                self.job = Some(job);
                log.info(&format!(
                    "background state copy started at {}",
                    st.committed_height
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::StorageFull => log.warn(&e.to_string()),
            Err(e) => self.failed(log, e),
        }
    }
    pub(crate) fn commit(
        &mut self,
        st: &mut StateReplay,
        height: u64,
        block: Hash,
        log: &Log,
    ) -> io::Result<()> {
        if height == st.committed_height {
            return Ok(());
        }
        if self
            .job
            .as_ref()
            .is_some_and(|job| job.ready(st.committed_height))
        {
            let begin = Instant::now();
            if let Some(job) = self.job.take() {
                match job.complete().and_then(|mut c| {
                    c.install(st, height, block)?;
                    Ok(c)
                }) {
                    Ok(c) => {
                        self.failures = 0;
                        log.info(&format!("background state copy at {} through {} installed at {} ({} nodes, {} KiB, {:.3}s worker, {:.3}s handoff including commit)",
                            c.start, c.through, height, c.stats.nodes, c.stats.bytes / 1024,
                            c.busy.as_secs_f64(), begin.elapsed().as_secs_f64()));
                        return Ok(());
                    }
                    Err(e) => self.failed(log, e),
                }
            }
        }
        if let Some(tx) = self.job.as_ref().and_then(|j| j.send.as_ref()) {
            let Some(delta) = Delta::commit(st, height, block)? else {
                self.failed(log, "too many changed storage roots for one copy step");
                return Ok(());
            };
            match tx.try_send(delta) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(_)) => self.failed(log, "version queue full"),
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    let e = self
                        .job
                        .take()
                        .and_then(|j| j.complete().err())
                        .unwrap_or_else(|| bad("state copy exited early"));
                    self.failed(log, e);
                }
            }
        } else {
            st.commit_state(height, block)?;
        }
        Ok(())
    }
}
