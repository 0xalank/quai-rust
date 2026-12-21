use super::{
    bad, commitment,
    manifest::{ChunkWriter, Manifest, CHUNK, MAX_CHECKPOINT},
};
use crate::{
    checkpoint,
    serve::TrieNodeReader,
    store::{PastReader, StateStore},
};
use quai_execution::state_store::{TreeRoots, TREES};
use quai_network::public::checkpoints::{Offer, Status};
use quai_primitives::{transaction::keccak, Hash};
use quai_store::state_db::BlobReader;
use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

/// No background snapshot copy during ordinary replay. At most one worker
/// prepares an offer on demand. Allow overlap across checkpoint rotation.
const MIN_REFRESH: Duration = Duration::from_secs(15 * 60);
const KEEP_IDLE: Duration = Duration::from_secs(2 * 60 * 60);

#[derive(Clone)]
struct Source {
    path: PathBuf,
    height: u64,
    version: Hash,
    slice: [u8; 2],
    roots: TreeRoots,
    nodes: BlobReader,
    past: crate::store::PendingSource,
}

struct Package {
    created: Instant,
    last_used: Mutex<Instant>,
    offer: Offer,
    manifest: Vec<u8>,
    index: HashMap<Hash, (u64, usize)>,
    history: Mutex<Scratch>,
    nodes: BlobReader,
}

struct Scratch {
    file: File,
    path: PathBuf,
}

impl Scratch {
    fn new(dir: &Path) -> io::Result<Self> {
        let path = dir.join(format!(".peer-{:032x}.tmp", rand::random::<u128>()));
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        // The OS reclaims the scratch file even on a crash.
        #[cfg(unix)]
        fs::remove_file(&path)?;
        Ok(Self { file, path })
    }
}

#[cfg(not(unix))]
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Write for Scratch {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        super::check_space(
            self.path.parent().ok_or_else(|| bad("history directory"))?,
            data.len() as u64,
        )?;
        self.file.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Both the offline operator and the serving node use the exact same
/// encoding. Hash locally even when no peer is connected or listening.
fn build_manifest<W: Write>(
    mut cp: checkpoint::Checkpoint,
    slice: [u8; 2],
    roots: TreeRoots,
    output: W,
    pending: impl FnOnce(&mut ChunkWriter<W>) -> io::Result<()>,
) -> io::Result<Manifest> {
    if cp.height == 0 || cp.trusted.is_some() || cp.prime.is_none() {
        return Err(bad("unavailable checkpoint"));
    }
    let zone = cp.windows[2].last().ok_or_else(|| bad("missing pivot"))?;
    let record = quai_consensus::history::Record::decode(&zone.0).map_err(bad)?;
    if record.id() != cp.block
        || record.number(2).map_err(bad)? != cp.height
        || record
            .header()
            .wire()
            .location
            .as_ref()
            .map(|l| l.value.as_slice())
            != Some(&slice)
    {
        return Err(bad("checkpoint pivot or slice mismatch"));
    }
    drop(record);
    super::manifest::at_pivot(&mut cp)?;
    let state = cp
        .state
        .as_mut()
        .ok_or_else(|| bad("missing checkpoint state"))?;
    roots.check(&commitment(state))?;
    // File ids, the local execution counters and local trust metadata are
    // not portable. Every receiver stamps its own mandatory origin marker.
    state.file_height = None;
    state.version = [0; 32];
    cp.counters = Default::default();
    cp.peer_anchor = None;
    let mut writer = ChunkWriter::new(output);
    let encoded = cp.encode();
    let checkpoint_bytes = encoded.len() as u64;
    if checkpoint_bytes > MAX_CHECKPOINT {
        return Err(bad("checkpoint exceeds peer transfer limit"));
    }
    writer.write_all(&encoded)?;
    drop(encoded);
    let (genesis, height, block) = (cp.genesis, cp.height, cp.block);
    drop(cp);
    pending(&mut writer)?;
    let (bytes, chunks) = writer.finish()?;
    Ok(Manifest {
        genesis,
        slice,
        height,
        block,
        roots,
        checkpoint_bytes,
        bytes,
        chunks,
    })
}

/// Derive a pin from a stopped genesis-replay node. A pinned node is a
/// useful provider, but must not present its data as independent evidence.
pub fn local_pin(chain: &crate::spec::Chain, datadir: &Path) -> io::Result<Offer> {
    use crate::{processor::checkpoint_dir, store};
    let dir = checkpoint_dir(datadir, chain, true);
    let (height, path) = checkpoint::list(&dir)?
        .into_iter()
        .next()
        .ok_or_else(|| bad("no state checkpoint in data directory"))?;
    let cp = checkpoint::read(&path)?;
    if cp.height != height
        || cp.genesis != chain.genesis_hash()
        || cp.environment != chain.spec().environment
        || cp.trusted.is_some()
        || cp.peer_anchor.is_some()
    {
        return Err(bad(
            "state-pin requires a matching independent genesis replay",
        ));
    }
    let s = cp
        .state
        .as_ref()
        .ok_or_else(|| bad("no execution state in checkpoint"))?;
    let profile = store::profile(&cp.environment, &cp.genesis);
    let state_path = store::state_path(&dir, s.file_height.unwrap_or(height));
    let version = quai_store::state_db::StateDatabase::read_version(
        &state_path,
        profile,
        s.version,
        &store::metadata(height, &cp.block, &commitment(s)),
    )?;
    // The local index key also binds the parent version and therefore
    // the local commit cadence. Only the chain block enters the manifest.
    if version
        .parent
        .map(|parent| store::version_key(cp.block, parent))
        != Some(version.block)
        || version
            .roots
            .keys()
            .any(|key| !TREES.contains(&key.as_slice()))
    {
        return Err(bad("state version differs from checkpoint"));
    }
    let roots = TreeRoots(TREES.map(|name| {
        version
            .roots
            .get(name)
            .copied()
            .unwrap_or_else(quai_primitives::mpt::empty_root)
    }));
    let manifest = build_manifest(cp, chain.location(), roots, io::sink(), |out| {
        PastReader::export_pending_offline(&dir.join("past.redb"), height, out)
    })?;
    Ok(manifest.offer(keccak(&manifest.encode())))
}

impl Source {
    fn build(self) -> io::Result<Package> {
        let cp = checkpoint::read(&self.path)?;
        if cp.height != self.height || cp.state.as_ref().map(|s| s.version) != Some(self.version) {
            return Err(bad("checkpoint changed during export"));
        }
        let mut scratch = Scratch::new(self.path.parent().ok_or_else(|| bad("checkpoint path"))?)?;
        let manifest = build_manifest(cp, self.slice, self.roots, &mut scratch, |out| {
            self.past.export_pending(self.height, out)
        })?;
        let index = manifest
            .chunks
            .iter()
            .enumerate()
            .map(|(i, hash)| (*hash, (i as u64 * CHUNK as u64, manifest.chunk_len(i))))
            .collect();
        let raw = manifest.encode();
        let offer = manifest.offer(keccak(&raw));
        Ok(Package {
            created: Instant::now(),
            last_used: Mutex::new(Instant::now()),
            offer,
            manifest: raw,
            index,
            history: Mutex::new(scratch),
            nodes: self.nodes,
        })
    }
}

impl Package {
    fn used(&self) {
        if let Ok(mut last) = self.last_used.lock() {
            *last = Instant::now();
        }
    }
    fn idle(&self) -> Duration {
        self.last_used.lock().map_or(Duration::MAX, |t| t.elapsed())
    }
    fn payload(&self, hash: &Hash) -> Option<Vec<u8>> {
        if *hash == self.offer.pin {
            self.used();
            return Some(self.manifest.clone());
        }
        let &(offset, length) = self.index.get(hash)?;
        self.used();
        let mut data = vec![0; length];
        {
            let mut scratch = self.history.lock().ok()?;
            scratch.file.seek(SeekFrom::Start(offset)).ok()?;
            scratch.file.read_exact(&mut data).ok()?;
        }
        (keccak(&data) == *hash).then_some(data)
    }
}

#[derive(Default)]
struct Offers {
    source: Option<Source>,
    packages: VecDeque<Arc<Package>>,
    building: Option<std::thread::JoinHandle<()>>,
    failed: Option<(Instant, String)>,
}

#[derive(Default)]
struct Shared {
    live: RwLock<Option<BlobReader>>,
    offers: Mutex<Offers>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        // The worker holds only a weak reference while exporting, but its
        // source owns database readers. Finish the export before exiting so
        // redb can close cleanly even if a peer just asked for our offer.
        let cache = self.offers.get_mut().unwrap_or_else(|e| e.into_inner());
        if let Some(worker) = cache.building.take() {
            if worker.thread().id() != std::thread::current().id() {
                let _ = worker.join();
            }
        }
    }
}

/// Shared by a running processor and its public peer service. Only durable
/// state is visible. Uncommitted overlays and partial imports are never served.
#[derive(Default, Clone)]
pub struct StateService(Arc<Shared>);

impl StateService {
    pub(crate) fn refresh(&self, store: &StateStore) {
        if let Ok(mut current) = self.0.live.write() {
            *current = store.snapshot(store.version).ok().map(|s| s.blob_reader());
        }
    }

    pub(crate) fn publish(
        &self,
        store: &StateStore,
        past: PastReader,
        path: PathBuf,
        version: Hash,
        height: u64,
        slice: [u8; 2],
    ) {
        if height == 0 {
            return;
        }
        if let Ok(snapshot) = store.snapshot(version) {
            let source = Source {
                path,
                version,
                height,
                slice,
                past: past.pending_source(),
                roots: TreeRoots::read(&snapshot),
                nodes: snapshot.blob_reader(),
            };
            if let Ok(mut offers) = self.0.offers.lock() {
                offers.source = Some(source);
                offers.packages.retain(|p| p.idle() < KEEP_IDLE);
            }
        }
    }

    /// Query without starting a package build (for polling admin_nodeInfo).
    pub fn available_height(&self) -> Option<u64> {
        Some(self.0.offers.lock().ok()?.source.as_ref()?.height)
    }

    pub fn current(&self) -> Option<Offer> {
        Some(self.0.offers.lock().ok()?.packages.front()?.offer)
    }

    pub fn last_error(&self) -> Option<String> {
        self.0
            .offers
            .lock()
            .ok()?
            .failed
            .as_ref()
            .map(|(_, e)| e.clone())
    }

    /// Prepare a new offer only on explicit demand. A remote peer cannot
    /// select a filesystem path, version, tree, or arbitrary export height.
    pub fn offer(&self, pin: Option<Hash>) -> Status {
        let Ok(mut cache) = self.0.offers.lock() else {
            return Status::Unavailable;
        };
        let Some(source) = cache.source.clone() else {
            return Status::Unavailable;
        };
        if let Some(pin) = pin {
            if let Some(p) = cache.packages.iter().find(|p| p.offer.pin == pin) {
                p.used();
                return Status::Ready(p.offer);
            }
        }
        if let Some(latest) = cache.packages.front() {
            if latest.offer.height == source.height || latest.created.elapsed() < MIN_REFRESH {
                return if pin.is_none() {
                    Status::Ready(latest.offer)
                } else {
                    Status::Unavailable
                };
            }
        }
        if cache.building.as_ref().is_some_and(|t| !t.is_finished()) {
            return Status::Preparing;
        }
        if cache
            .failed
            .as_ref()
            .is_some_and(|(time, _)| time.elapsed() < Duration::from_secs(30))
        {
            return Status::Unavailable;
        }
        let shared = Arc::downgrade(&self.0);
        let result = std::thread::Builder::new()
            .name("quai-state-offer".into())
            .spawn(move || {
                let result = source.build();
                let Some(shared) = shared.upgrade() else {
                    return;
                };
                let Ok(mut cache) = shared.offers.lock() else {
                    return;
                };
                match result {
                    Ok(package) => {
                        cache.failed = None;
                        // Never accumulate one old state database per checkpoint.
                        // Keep the more recently used of the previous two so a
                        // long-running transfer can survive another rotation.
                        if cache.packages.len() >= 2 {
                            let unused = cache
                                .packages
                                .iter()
                                .enumerate()
                                .max_by_key(|(_, p)| p.idle())
                                .map(|(i, _)| i)
                                .unwrap_or(0);
                            cache.packages.remove(unused);
                        }
                        cache.packages.push_front(Arc::new(package));
                    }
                    Err(e) => cache.failed = Some((Instant::now(), e.to_string())),
                }
            });
        match result {
            Ok(worker) => cache.building = Some(worker),
            Err(e) => {
                cache.failed = Some((Instant::now(), e.to_string()));
                return Status::Unavailable;
            }
        }
        Status::Preparing
    }
}

impl TrieNodeReader for StateService {
    fn has_checkpoint(&self) -> bool {
        self.available_height().is_some()
    }
    fn checkpoint(&self, pin: Option<Hash>) -> Status {
        self.offer(pin)
    }

    fn trie_node(&self, hash: &Hash) -> Option<Vec<u8>> {
        let packages = self.0.offers.lock().ok()?.packages.clone();
        for p in &packages {
            if let Some(bytes) = p.payload(hash) {
                return Some(bytes);
            }
        }
        let live = self.0.live.read().ok()?.clone();
        if let Some(bytes) = live.and_then(|r| r.get(hash).ok().flatten()) {
            return Some(bytes);
        }
        packages.iter().find_map(|p| {
            let data = p.nodes.get(hash).ok().flatten()?;
            p.used();
            Some(data)
        })
    }
}
