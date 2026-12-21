//! Exhaustive validation for a newly assembled, independently pinned checkpoint.
//! Normal local checkpoint opens remain sparse. The header binds EVM, ETX and
//! MuHash. The authenticated tree set also binds raw Qi membership, preimages,
//! auxiliary records and counters that cannot be inferred from those roots.
use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeRoots(pub [Hash; TREES.len()]);

impl TreeRoots {
    pub fn read(view: &Snapshot) -> Self {
        Self(TREES.map(|name| view.root(name)))
    }

    pub fn check(&self, expected: &Commitment) -> io::Result<()> {
        let digest = digest_roots(|i, _| self.0[i]);
        need(
            digest == expected.digest
                && self.0[0] == expected.roots.evm
                && self.0[4] == expected.roots.etx
                && self.0.iter().all(|h| *h != [0; 32]),
            "checkpoint execution tree commitments",
        )
    }

    pub fn attach(&self, w: &mut Workspace<'_, '_>) -> io::Result<()> {
        for (name, hash) in TREES.into_iter().zip(self.0) {
            w.attach_root(name, hash)?;
        }
        Ok(())
    }
}

/// Verify every leaf before admitting a peer snapshot. A sparse restore alone
/// only touches metadata and the paths needed by the next block. Stream the
/// remaining records without the memory limits of a full in-memory export.
pub fn verify_complete(snapshot: Snapshot, expected: &Commitment) -> io::Result<()> {
    verify_complete_with_progress(snapshot, expected, |_| Ok(()))
}

/// Report progress in validated records, allowing the caller to stop a
/// long scan without selecting any partly verified state.
pub fn verify_complete_with_progress(
    snapshot: Snapshot,
    expected: &Commitment,
    report: impl Fn(u64) -> io::Result<()>,
) -> io::Result<()> {
    report(0)?;
    let records = std::cell::Cell::new(0u64);
    let checked = || -> io::Result<()> {
        let n = records.get().saturating_add(1);
        records.set(n);
        if n.is_multiple_of(4096) {
            report(n)?;
        }
        Ok(())
    };
    let pinned = Arc::new(Mutex::new(snapshot));
    let (world, qi) = restore_sparse(pinned.clone(), expected)?;
    let accounts = account_reader::Reader::new(pinned.clone(), expected.digest);
    let view = pinned.lock().map_err(bad)?;
    TreeRoots::read(&view).check(expected)?;
    let scan = |name: &[u8],
                count: Option<u64>,
                f: &mut dyn FnMut(Hash, &[u8]) -> io::Result<()>|
     -> io::Result<u64> {
        let bound = usize::try_from(count.unwrap_or(u64::MAX)).unwrap_or(usize::MAX);
        let n = view
            .scan(name, bound, usize::MAX, &mut |k, v| {
                f(k, v)?;
                checked()
            })?
            .entries as u64;
        need(
            count.is_none_or(|expected| n == expected),
            "checkpoint tree count",
        )?;
        Ok(n)
    };
    scan(b"state-meta", Some(1), &mut |_, raw| {
        need(
            raw == metadata(&world, &qi),
            "execution metadata round trip",
        )
    })?;
    scan(b"accounts", Some(expected.roots.accounts), &mut |_, _| {
        Ok(())
    })?;
    scan(
        b"account-data",
        Some(expected.roots.accounts),
        &mut |hash, raw| {
            let address = crate::slice::array(preimage(hash, raw, 20)?)?;
            // decode verifies the consensus account RLP, code hash, and storage root.
            let account = accounts.decode(&view, address, raw)?;
            let slots = account.storage_len();
            let root = account.storage_root().map_err(bad)?;
            let stats = view.scan_at(
                root,
                slots.try_into().map_err(bad)?,
                usize::MAX,
                &mut |key, value| {
                    let preimage = view
                        .get_hashed(b"storage-keys", key)?
                        .ok_or_else(|| bad("missing storage preimage"))?;
                    need(
                        preimage.len() == 32 && keccak(&preimage) == key,
                        "storage preimage",
                    )?;
                    decode_slot(value)?;
                    checked()
                },
            )?;
            need(stats.entries as u64 == slots, "account slot count")
        },
    )?;
    // Both indexes retain historical entries. Validate those too.
    scan(b"storage-keys", None, &mut |k, v| {
        need(v.len() == 32 && keccak(v) == k, "invalid storage key")
    })?;
    scan(b"code", None, &mut |k, v| {
        need(
            v.len() <= 32768 && keccak(&keccak(v)) == k,
            "invalid code index",
        )
    })?;
    let oldest = world.etxs().oldest();
    let newest = world.etxs().newest();
    let queued = newest
        .checked_sub(oldest)
        .ok_or_else(|| bad("ETX interval"))?;
    scan(b"etx-data", Some(queued), &mut |key, raw| {
        let index = u64::from_be_bytes(crate::slice::array(preimage(key, raw, 8)?)?);
        need((oldest..newest).contains(&index), "ETX slot outside queue")?;
        let tx = Transaction::decode(&raw[8..]).map_err(bad)?;
        need(
            matches!(tx.kind(), quai_primitives::transaction::Kind::External(_))
                && tx.encode() == raw[8..]
                && view.get(b"etx", &magnitude(index))? == Some(tx.rlp_envelope()),
            "ETX envelope binding",
        )
    })?;
    let auxiliary = scan(b"etx-aux", None, &mut |hash, raw| {
        let key = preimage(hash, raw, 32)?;
        need(
            key != index_key(false)
                && key != index_key(true)
                && (33..=32 + 65536).contains(&raw.len())
                && view.get(b"etx", key)?.as_deref() == Some(&raw[32..]),
            "ETX auxiliary binding",
        )
    })?;
    let etxs = queued
        .checked_add(auxiliary)
        .and_then(|v| v.checked_add(u64::from(oldest != 0) + u64::from(newest != 0)))
        .ok_or_else(|| bad("ETX count"))?;
    scan(b"etx", Some(etxs), &mut |_, _| Ok(()))?;
    scan(b"lockups", None, &mut |key, raw| {
        aux_reader::lockup(aux_reader::key(key, raw)?, raw)?;
        Ok(())
    })?;
    // Legacy overwrites and auxiliary lockup hashes mean raw membership is
    // not a reconstruction of MuHash. The header binds the accumulator (checked
    // by restore_sparse), the independent pin binds each raw key and value.
    visit_utxos(&view, qi.raw_len(), |_, _| checked())?;
    report(records.get())
}

/// Stream all raw membership for a checkpoint, including legacy overwrites.
/// Used both for import verification and building the wallet's address index.
pub fn visit_utxos(
    view: &Snapshot,
    raw_count: u64,
    mut visit: impl FnMut(OutPoint, Utxo) -> io::Result<()>,
) -> io::Result<()> {
    let stats = view.scan(
        b"utxos",
        raw_count.try_into().map_err(bad)?,
        usize::MAX,
        &mut |key, raw| {
            let p = preimage(key, raw, 34)?;
            let point = OutPoint {
                hash: crate::slice::array(&p[..32])?,
                index: u16::from_be_bytes(crate::slice::array(&p[32..])?),
            };
            let value = utxo_reader::decode(point, raw).map_err(bad)?;
            need(utxo_record(&point, &value)? == raw, "noncanonical raw UTXO")?;
            visit(point, value)
        },
    )?;
    need(stats.entries as u64 == raw_count, "raw UTXO count")
}
