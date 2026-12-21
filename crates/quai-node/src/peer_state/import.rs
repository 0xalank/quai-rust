use super::{
    bad, check_space, commitment,
    manifest::{ChunkWriter, Manifest, CHUNK},
};
use crate::{
    checkpoint::{self, Checkpoint, PeerAnchor},
    log::Log,
    processor::{checkpoint_dir, verify_peer_window},
    spec::Chain,
    store::{self, PastDb},
    trie_sync::{NodeKind, SyncStats, TrieFetcher, TrieSink, TrieSyncer},
};
use quai_consensus::pow::SharedCaches;
use quai_execution::state_store::{self, TREES};
use quai_primitives::{encode_hex, transaction::keccak, Hash};
use quai_store::state_db::StateDatabase;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

fn running(stop: &AtomicBool) -> io::Result<()> {
    if stop.load(Ordering::Relaxed) {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "peer state download stopped",
        ))
    } else {
        Ok(())
    }
}

struct Staging<'a> {
    db: &'a StateDatabase,
    dir: &'a Path,
    stop: &'a AtomicBool,
    log: &'a Log,
    last: Instant,
    nodes: u64,
    bytes: u64,
    pending: BTreeMap<Hash, Vec<u8>>,
    pending_bytes: u64,
    // Negative cache for fresh imports. One bit per 24-bit hash prefix,
    // so a collision only causes an extra disk read. Resumed imports
    // always consult their existing store and rehash the result.
    written: Option<Vec<u8>>,
}

impl<'a> Staging<'a> {
    fn new(
        db: &'a StateDatabase,
        dir: &'a Path,
        stop: &'a AtomicBool,
        log: &'a Log,
        fresh: bool,
    ) -> Self {
        Self {
            db,
            dir,
            stop,
            log,
            last: Instant::now(),
            nodes: 0,
            bytes: 0,
            pending: BTreeMap::new(),
            pending_bytes: 0,
            written: fresh.then(|| vec![0; 1 << 21]),
        }
    }

    fn prefix(hash: &Hash) -> (usize, u8) {
        let n = u32::from_be_bytes([0, hash[0], hash[1], hash[2]]) as usize;
        (n >> 3, 1 << (n & 7))
    }

    // A network reply is only a few KiB. Applying each separately rewrites
    // random B-tree pages over and over as the on-disk trie grows. Coalesce
    // a bounded batch in key order, and make progress durable on every flush.
    fn flush(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        check_space(self.dir, self.pending_bytes)?;
        let entries = std::mem::take(&mut self.pending)
            .into_iter()
            .collect::<Vec<_>>();
        self.db.stage_nodes(&entries)?;
        if let Some(written) = &mut self.written {
            for (hash, _) in &entries {
                let (slot, bit) = Self::prefix(hash);
                written[slot] |= bit;
            }
        }
        self.nodes += entries.len() as u64;
        self.bytes += std::mem::take(&mut self.pending_bytes);
        if self.last.elapsed() >= Duration::from_secs(10) {
            self.log.info(&format!(
                "peer state: {} new verified blobs, {} MiB",
                self.nodes,
                self.bytes >> 20
            ));
            self.last = Instant::now();
        }
        Ok(())
    }
}

impl TrieSink for Staging<'_> {
    fn contains(&self, hash: &Hash) -> io::Result<bool> {
        Ok(self.cached(hash)?.is_some())
    }
    fn cached(&self, hash: &Hash) -> io::Result<Option<Vec<u8>>> {
        running(self.stop)?;
        if let Some(blob) = self.pending.get(hash) {
            return Ok(Some(blob.clone()));
        }
        if let Some(written) = &self.written {
            let (slot, bit) = Self::prefix(hash);
            if written[slot] & bit == 0 {
                return Ok(None);
            }
        }
        self.db.staged_node(hash)
    }
    fn put_batch(&mut self, entries: &[(Hash, Vec<u8>)]) -> io::Result<()> {
        running(self.stop)?;
        for (hash, blob) in entries {
            self.pending.entry(*hash).or_insert_with(|| {
                self.pending_bytes += blob.len() as u64;
                blob.clone()
            });
        }
        if self.pending.len() >= 32_768
            || self.pending_bytes >= 8 << 20
            || self.last.elapsed() >= Duration::from_secs(10)
        {
            self.flush()?;
        }
        Ok(())
    }
}

async fn fetch(fetcher: &dyn TrieFetcher, hash: Hash, stop: &AtomicBool) -> io::Result<Vec<u8>> {
    let mut last = bad("peer did not supply the requested state blob");
    for _ in 0..4 {
        running(stop)?;
        match fetcher.fetch_single(hash).await {
            Ok(Some(raw)) if !raw.is_empty() && keccak(&raw) == hash => return Ok(raw),
            Ok(Some(_)) => last = bad("peer state blob hash mismatch"),
            Ok(None) => (),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn private_file(metadata: &fs::Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(bad("invalid bootstrap cache file"));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(metadata) != 1 {
        return Err(bad("linked bootstrap cache file"));
    }
    Ok(())
}

fn staging_file(path: &Path) -> io::Result<File> {
    match path.symlink_metadata() {
        Ok(m) => private_file(&m)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut options = File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    let file = options
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    private_file(&file.metadata()?)?;
    Ok(file)
}

/// A resumed cache may contain the interrupted transfer's files only.
/// In particular, never bring a different checkpoint or a block store
/// along with the state directory when it becomes visible to the node.
fn check_candidate(dir: &Path, height: u64) -> io::Result<()> {
    let cp = checkpoint::path(dir, height);
    let allowed = [
        dir.join("past.redb"),
        store::state_path(dir, height),
        cp.with_extension("qrc.tmp"),
        cp,
    ];
    if !dir.symlink_metadata()?.is_dir() {
        return Err(bad("invalid candidate directory"));
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if !allowed.contains(&path) {
            return Err(bad("unexpected file in bootstrap state directory"));
        }
        private_file(&path.symlink_metadata()?)?;
    }
    Ok(())
}

async fn history(
    fetcher: &dyn TrieFetcher,
    manifest: &Manifest,
    stage: &Path,
    stop: &AtomicBool,
) -> io::Result<File> {
    let mut file = staging_file(&stage.join("history.part"))?;
    let previous = file.metadata()?.len();
    let mut buf = vec![0; CHUNK];
    for (i, &hash) in manifest.chunks.iter().enumerate() {
        running(stop)?;
        let n = manifest.chunk_len(i);
        let pos = i as u64 * CHUNK as u64;
        if pos + n as u64 <= previous {
            file.seek(SeekFrom::Start(pos))?;
            file.read_exact(&mut buf[..n])?;
            if keccak(&buf[..n]) == hash {
                continue;
            }
        }
        check_space(stage, n as u64)?;
        let data = fetch(fetcher, hash, stop).await?;
        if data.len() != n {
            return Err(bad("peer history chunk width"));
        }
        file.seek(SeekFrom::Start(pos))?;
        file.write_all(&data)?;
    }
    file.set_len(manifest.bytes)?;
    file.sync_all()?;
    file.rewind()?;
    Ok(file)
}

fn empty_destination(dir: &Path) -> io::Result<()> {
    match dir.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(meta) if meta.is_dir() && fs::read_dir(dir)?.next().is_none() => Ok(()),
        Ok(_) => Err(bad("state bootstrap requires a fresh state directory")),
        Err(e) => Err(e),
    }
}

fn checked_dir(dir: &Path) -> io::Result<()> {
    if !dir.try_exists()? {
        fs::create_dir(dir)?;
    }
    if !dir.symlink_metadata()?.is_dir() {
        return Err(bad("invalid bootstrap directory"));
    }
    Ok(())
}

/// Discovery hint only. A prior attempt may already have the full history,
/// so seek any compatible peers for the trie, even if their checkpoint has
/// since rotated. Installation still revalidates every byte and the pivot.
pub(crate) fn cached_history(datadir: &Path, chain: &Chain, pin: Hash) -> Option<u64> {
    let dir = checkpoint_dir(datadir, chain, true);
    let stage = dir.parent()?.join(format!(".peer-{}", encode_hex(&pin)));
    if !stage.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let descriptor = stage.join("manifest");
    let meta = descriptor.symlink_metadata().ok()?;
    private_file(&meta).ok()?;
    if meta.len() > (2 * CHUNK) as u64 {
        return None;
    }
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    let mut raw = Vec::new();
    options
        .open(descriptor)
        .ok()?
        .take((2 * CHUNK + 1) as u64)
        .read_to_end(&mut raw)
        .ok()?;
    let manifest = Manifest::parse(&raw, pin, chain.genesis_hash(), chain.location()).ok()?;
    let history = stage.join("history.part").symlink_metadata().ok()?;
    private_file(&history).ok()?;
    (history.len() == manifest.bytes).then_some(manifest.height)
}

fn download_roots(roots: &state_store::TreeRoots) -> Vec<(Hash, NodeKind)> {
    TREES
        .iter()
        .zip(roots.0)
        .map(|(&name, hash)| {
            (
                hash,
                match name {
                    b"accounts" => NodeKind::AccountTrie,
                    b"etx" => NodeKind::EtxTrie,
                    _ => NodeKind::AuxiliaryTrie,
                },
            )
        })
        .collect()
}

/// Install one operator-authenticated checkpoint. Downloaded databases are
/// never accepted. Assemble the local store in a sibling directory, then
/// atomically promote it only after all state and history checks succeed.
pub async fn install(
    chain: Arc<Chain>,
    datadir: &Path,
    pin: Hash,
    fetcher: &dyn super::CheckpointSource,
    caches: Arc<SharedCaches>,
    stop: &AtomicBool,
    log: &Log,
) -> io::Result<SyncStats> {
    running(stop)?;
    let dir = checkpoint_dir(datadir, &chain, true);
    empty_destination(&dir)?;
    let parent = dir.parent().ok_or_else(|| bad("bootstrap parent"))?;
    fs::create_dir_all(parent)?;
    check_space(parent, 0)?;
    let stage = parent.join(format!(".peer-{}", encode_hex(&pin)));
    checked_dir(&stage)?;
    let lock = staging_file(&stage.join("lock"))?;
    lock.try_lock()
        .map_err(|_| io::Error::other("state bootstrap already in progress"))?;
    let candidate = stage.join("state");
    checked_dir(&candidate)?;
    let genesis = chain.genesis_hash();
    let mut descriptor = staging_file(&stage.join("manifest"))?;
    let mut raw = Vec::new();
    (&mut descriptor)
        .take((2 * CHUNK + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.is_empty() || keccak(&raw) != pin {
        raw = fetch(fetcher, pin, stop).await?;
        descriptor.rewind()?;
        descriptor.write_all(&raw)?;
        descriptor.set_len(raw.len() as u64)?;
        descriptor.sync_all()?;
    }
    drop(descriptor);
    let manifest = Manifest::parse(&raw, pin, genesis, chain.location())?;
    let height = manifest.height;
    check_candidate(&candidate, height)?;
    fetcher.check_block(height, manifest.block).await?;
    log.info(&format!(
        "peer state: zone {height}, checking {} history chunks",
        manifest.chunks.len()
    ));
    let mut input = BufReader::new(history(fetcher, &manifest, &stage, stop).await?);
    let mut bytes = vec![0; manifest.checkpoint_bytes as usize];
    input.read_exact(&mut bytes)?;
    let mut cp = Checkpoint::decode(&bytes)?;
    super::manifest::at_pivot(&mut cp)?;
    if (cp.height, cp.block) != (height, manifest.block) || cp.encode() != bytes {
        return Err(bad("noncanonical or mismatched portable checkpoint"));
    }
    let state = cp
        .state
        .as_ref()
        .ok_or_else(|| bad("missing peer execution state"))?;
    let expected = commitment(state);
    manifest.roots.check(&expected)?;
    log.info("peer state: checking retained headers, proof of work and controllers");
    verify_peer_window(chain.clone(), &cp, caches, stop).map_err(bad)?;
    running(stop)?;
    let past_path = candidate.join("past.redb");
    let mut past = PastDb::open(&past_path)?;
    if past.range()?.is_none() {
        check_space(&candidate, manifest.bytes - manifest.checkpoint_bytes)?;
        past.import_pending(height, &mut input)?;
    }
    drop(input);
    // Also validate a prior interrupted import. Re-exporting verifies the
    // canonical pending interval, independent of the on-disk layout.
    let mut writer = ChunkWriter::new(io::sink());
    writer.write_all(&bytes)?;
    drop(bytes);
    past.reader().export_pending(height, &mut writer)?;
    let (size, chunks) = writer.finish()?;
    if past.range()? != Some((1, height)) || size != manifest.bytes || chunks != manifest.chunks {
        return Err(bad("installed pending history does not match the pin"));
    }
    drop(past);
    let profile = store::profile(&chain.spec().environment, &genesis);
    let state_file = store::state_path(&candidate, height);
    let fresh = !state_file.try_exists()?;
    let db = StateDatabase::open_for_import(&state_file, profile)?;
    let meta = store::metadata(height, &manifest.block, &expected);
    let mut stats = SyncStats::default();
    let version = if let Some(id) = db.head()? {
        id
    } else {
        let roots = download_roots(&manifest.roots);
        let mut staging = Staging::new(&db, &candidate, stop, log, fresh);
        let downloaded = TrieSyncer::default()
            .sync_roots(fetcher, &mut staging, &roots)
            .await;
        // Preserve partial work even if the peer disconnected or we stopped.
        staging.flush()?;
        stats = downloaded?;
        running(stop)?;
        db.commit_prepared(None, None, manifest.block, true, |w| {
            manifest.roots.attach(w)?;
            Ok(meta.clone())
        })?
        .version
        .id
    };
    let snapshot = db.snapshot(Some(version))?;
    if snapshot.metadata()? != meta
        || snapshot.version().block != manifest.block
        || snapshot.version().parent.is_some()
        || state_store::TreeRoots::read(&snapshot) != manifest.roots
    {
        return Err(bad("checkpoint state version or metadata mismatch"));
    }
    log.info("peer state: verifying all account, storage, code, ETX, lockup and Qi records");
    let last = std::cell::Cell::new(Instant::now());
    state_store::verify_complete_with_progress(snapshot, &expected, |n| {
        running(stop)?;
        if last.get().elapsed() >= Duration::from_secs(10) {
            log.info(&format!("peer state: {n} execution records checked"));
            last.set(Instant::now());
        }
        Ok(())
    })?;
    drop(db);
    running(stop)?;
    cp.state
        .as_mut()
        .ok_or_else(|| bad("peer state section"))?
        .version = version;
    cp.peer_anchor = Some(PeerAnchor {
        pin,
        block: cp.block,
        height,
    });
    checkpoint::write(&candidate, &cp)?;
    // Reopen with the normal disk and sparse-state readers before promotion.
    let store = store::StateStore::open_checkpoint(&candidate, profile, &cp, None)?;
    store.restore()?;
    drop(store);
    fetcher.check_block(height, manifest.block).await?;
    check_space(&candidate, 0)?;
    check_candidate(&candidate, height)?;
    empty_destination(&dir)?;
    running(stop)?;
    fs::rename(&candidate, &dir)?;
    store::sync_dir(parent)?;
    // Only the successful transfer's cache is disposable.
    for name in ["history.part", "manifest"] {
        let _ = fs::remove_file(stage.join(name));
    }
    drop(lock);
    let _ = fs::remove_file(stage.join("lock"));
    let _ = fs::remove_dir(stage);
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Reader(quai_store::state_db::BlobReader);
    #[async_trait::async_trait]
    impl TrieFetcher for Reader {
        async fn fetch_single(&self, hash: Hash) -> io::Result<Option<Vec<u8>>> {
            self.0.get(&hash)
        }
        async fn fetch_batch(&self, hashes: Vec<Hash>) -> io::Result<Vec<(Hash, Vec<u8>)>> {
            let mut items = vec![];
            for hash in hashes {
                if let Some(data) = self.0.get(&hash)? {
                    items.push((hash, data));
                }
            }
            Ok(items)
        }
    }

    #[tokio::test]
    async fn all_ten_trees_survive_a_transfer_and_next_state_change() {
        use quai_execution::{
            evm::{
                state::{Account, World},
                word::Word,
            },
            lockup::{Key, Lockup},
            qi::{OutPoint, Utxo},
            utxo::UtxoState,
        };
        use quai_primitives::transaction::{External, Transaction};
        let dir =
            std::env::temp_dir().join(format!("quai-all-state-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir).unwrap();
        let src = StateDatabase::open(&dir.join("source.redb"), [7; 32]).unwrap();
        let dest = StateDatabase::open(&dir.join("target.redb"), [7; 32]).unwrap();
        let mut world = World::default();
        let mut address = [0; 20];
        address[19] = 16;
        let code = vec![0x60, 0x01, 0x00];
        let account = Account {
            nonce: 3,
            balance: Word::from_u64(99),
            code: code.clone(),
            storage_size: Word::from_u64(2),
            storage: [([1; 32], [2; 32]), ([4; 32], [9; 32])].into(),
            ..Account::default()
        };
        world.insert(address, account).unwrap();
        let key = Key {
            owner: address,
            beneficiary: address,
            lock: 2,
            epoch: 4,
        };
        let lockup = Lockup {
            balance: Word::from_u64(7),
            unlock_height: 8000,
            elements: 2,
            delegate: [0; 20],
        };
        world.set_lockup(key, Some(lockup.clone())).unwrap();
        let mut qi = UtxoState::default();
        qi.add_auxiliary_hash(lockup.commitment(key));
        let point = OutPoint {
            hash: [1; 32],
            index: 2,
        };
        let mut receiver = address;
        receiver[1] = 128;
        let value = Utxo {
            denomination: 5,
            address: receiver.into(),
            lock: vec![1],
        };
        qi.insert(point, value.clone()).unwrap();
        qi.create_raw(
            point,
            Utxo {
                denomination: 6,
                ..value
            },
        )
        .unwrap();
        assert_ne!(qi.raw_len(), qi.consensus_size());
        for index in 1..=3 {
            let tx = Transaction::external(External {
                originating_hash: [index; 32],
                index: 0,
                gas: 21000,
                to: address,
                value: vec![1],
                data: vec![],
                access_list: vec![],
                sender: address,
                etx_type: 0,
            })
            .unwrap();
            world.etxs_mut().push(&[tx]).unwrap();
        }
        world.etxs_mut().pop().unwrap();
        let mut aux = vec![255; 32];
        aux[..4].fill(0);
        aux[31] = 250;
        world
            .etxs_mut()
            .set_auxiliary(aux.clone(), vec![1, 2])
            .unwrap();
        let mut expected = None;
        let tip = src
            .commit_prepared(None, None, [1; 32], true, |w| {
                expected = Some(state_store::apply_delta(
                    w,
                    &World::default(),
                    &UtxoState::default(),
                    &world,
                    &qi,
                )?);
                Ok(vec![8])
            })
            .unwrap()
            .version
            .id;
        let expected = expected.unwrap();
        let view = src.snapshot(Some(tip)).unwrap();
        let roots = state_store::TreeRoots::read(&view);
        assert!(roots
            .0
            .iter()
            .all(|h| *h != quai_primitives::mpt::empty_root()));
        roots.check(&expected).unwrap();
        let reader = Reader(view.blob_reader());
        let log = Log::new(crate::log::Level::Warn);
        let stop = AtomicBool::new(false);
        let mut sink = Staging::new(&dest, &dir, &stop, &log, true);
        let stats = TrieSyncer::default()
            .with_batch_size(3)
            .sync_roots(&reader, &mut sink, &download_roots(&roots))
            .await
            .unwrap();
        assert_eq!(sink.cached(&keccak(&code)).unwrap().as_ref(), Some(&code));
        sink.flush().unwrap();
        let mut collision = keccak(&code);
        collision[3] ^= 1;
        assert!(sink.cached(&collision).unwrap().is_none());
        assert_eq!(sink.cached(&keccak(&code)).unwrap().as_ref(), Some(&code));
        let mut resumed = Staging::new(&dest, &dir, &stop, &log, false);
        let cached = TrieSyncer::default()
            .sync_roots(&reader, &mut resumed, &download_roots(&roots))
            .await
            .unwrap();
        assert_eq!(cached.batches_requested, 0);
        assert!(stats.account_nodes > 0 && stats.storage_nodes > 0 && stats.etx_nodes > 0);
        assert!(stats.auxiliary_nodes >= 8 && stats.code_blobs == 1);
        assert_eq!(
            dest.staged_node(&keccak(&code)).unwrap(),
            Some(code.clone())
        );
        assert!(dest.head().unwrap().is_none());
        let imported = dest
            .commit_prepared(None, None, [1; 32], true, |w| {
                roots.attach(w)?;
                Ok(vec![8])
            })
            .unwrap()
            .version
            .id;
        state_store::verify_complete(dest.snapshot(Some(imported)).unwrap(), &expected).unwrap();
        let interrupted = state_store::verify_complete_with_progress(
            dest.snapshot(Some(imported)).unwrap(),
            &expected,
            |n| {
                if n != 0 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(interrupted.kind(), io::ErrorKind::Interrupted);
        let mut bad = expected.clone();
        bad.roots.utxo[0] ^= 1;
        assert!(
            state_store::verify_complete(dest.snapshot(Some(imported)).unwrap(), &bad).is_err()
        );
        // Keep all header roots unchanged, and even recompute a matching
        // root-set digest for each malformed auxiliary record. A sparse
        // open accepts these, so prove that the exhaustive scan catches
        // each one before the staging directory can be promoted.
        let mut point_key = point.hash.to_vec();
        point_key.extend(point.index.to_be_bytes());
        for (i, (name, k)) in [
            ("account-data", address.to_vec()),
            ("storage-keys", vec![1; 32]),
            ("code", keccak(&code).to_vec()),
            ("etx-data", 1u64.to_be_bytes().to_vec()),
            ("etx-aux", aux),
            ("lockups", key.raw().to_vec()),
            ("utxos", point_key),
        ]
        .into_iter()
        .enumerate()
        {
            let changed = dest
                .commit(
                    Some(imported),
                    Some(imported),
                    [3 + i as u8; 32],
                    b"bad",
                    false,
                    |w| {
                        assert!(w.get(name.as_bytes(), &k)?.is_some(), "{name}");
                        w.put(name.as_bytes(), &k, &[0xff])
                    },
                )
                .unwrap()
                .version;
            let snapshot = dest.snapshot(Some(changed.id)).unwrap();
            let mut altered = expected.clone();
            altered.digest = state_store::snapshot_digest(&snapshot).unwrap();
            state_store::TreeRoots::read(&snapshot)
                .check(&altered)
                .unwrap();
            state_store::restore_sparse(
                std::sync::Arc::new(std::sync::Mutex::new(
                    dest.snapshot(Some(changed.id)).unwrap(),
                )),
                &altered,
            )
            .unwrap();
            assert!(
                state_store::verify_complete(snapshot, &altered).is_err(),
                "{name}"
            );
        }
        assert_eq!(dest.head().unwrap(), Some(imported));
        let step = |db: &StateDatabase, parent| {
            let (before, outputs) = state_store::restore_sparse(
                std::sync::Arc::new(std::sync::Mutex::new(db.snapshot(Some(parent)).unwrap())),
                &expected,
            )
            .unwrap();
            let mut after = before.clone();
            let mut remaining = outputs.clone();
            let mut changed = (*after.account(&address).unwrap().unwrap()).clone();
            changed.put([1; 32], [8; 32]).unwrap();
            after.insert(address, changed).unwrap();
            after.etxs_mut().pop().unwrap();
            after.set_lockup(key, None).unwrap();
            remaining.remove_auxiliary_hash(lockup.commitment(key));
            remaining.remove(&point).unwrap();
            let mut result = None;
            db.commit_prepared(Some(parent), Some(parent), [2; 32], true, |w| {
                result = Some(state_store::apply_delta(
                    w, &before, &outputs, &after, &remaining,
                )?);
                Ok(vec![9])
            })
            .unwrap();
            result.unwrap()
        };
        let a = step(&src, tip);
        let b = step(&dest, imported);
        assert_eq!(a.roots, b.roots);
        assert_eq!(a.digest, b.digest);
        drop((view, reader, src, dest));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_resumed_directory_cannot_smuggle_another_store_or_link() {
        let stage =
            std::env::temp_dir().join(format!("quai-import-{:032x}", rand::random::<u128>()));
        fs::create_dir(&stage).unwrap();
        let candidate = stage.join("state");
        checked_dir(&candidate).unwrap();
        empty_destination(&candidate).unwrap();
        let cp = checkpoint::path(&candidate, 9);
        let data = stage.join("other");
        fs::write(&data, b"do not change").unwrap();
        fs::write(&cp, b"interrupted").unwrap();
        assert!(empty_destination(&candidate).is_err());
        check_candidate(&candidate, 9).unwrap();
        assert!(check_candidate(&candidate, 8).is_err());
        fs::write(candidate.join("blocks.redb"), b"unrelated").unwrap();
        assert!(check_candidate(&candidate, 9).is_err());
        fs::remove_file(candidate.join("blocks.redb")).unwrap();
        #[cfg(unix)]
        {
            let path = candidate.join("past.redb");
            std::os::unix::fs::symlink(&data, &path).unwrap();
            assert!(check_candidate(&candidate, 9).is_err());
            assert!(staging_file(&path).is_err());
            fs::remove_file(&path).unwrap();
            fs::hard_link(&data, &path).unwrap();
            assert!(check_candidate(&candidate, 9).is_err());
            assert!(staging_file(&path).is_err());
        }
        assert_eq!(fs::read(data).unwrap(), b"do not change");
        fs::remove_dir_all(stage).unwrap();
    }
}
