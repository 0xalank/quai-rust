//! Portable pending history. Stream in (table, tier, maturity) order and
//! exclude both past maturities and sources newer than the advertised pivot.
use super::*;
use std::io::{Read, Write};

const MAGIC: &[u8; 8] = b"QPAST002";
const UNLOCK: u8 = 1;
const TRIM: u8 = 2;
// redb values are smaller than 64 MiB. This bounds decoder allocations
// independently of the total (potentially multi-gigabyte) stream length.
const ROW_BYTES: usize = 64 << 20;

fn check_row(tag: u8, key: &[u8; 9], value: &[u8], pivot: u64) -> io::Result<()> {
    let tier = key[0] as usize;
    let depth = match tag {
        UNLOCK => LOCK_PERIODS.get(tier),
        TRIM => TRIM_DEPTHS.get(tier),
        _ => None,
    }
    .ok_or_else(|| bad("pending history bucket"))?;
    let target = u64::from_be_bytes(key[1..].try_into().map_err(bad)?);
    if target <= pivot || target <= *depth || target - depth > pivot {
        return Err(bad("history outside pending window"));
    }
    if tag == UNLOCK {
        let entries = decode_unlocks(value)?;
        if entries.is_empty()
            || entries.iter().any(|e| {
                e.lock.unwrap_or(0) != key[0] || e.to[1] & 128 != 0 || e.value.first() == Some(&0)
            })
            || encode_unlocks(&entries) != value
        {
            return Err(bad("noncanonical pending unlock"));
        }
    } else if decode_outpoints(value)?.is_empty() {
        return Err(bad("empty trim schedule"));
    }
    Ok(())
}

/// Advertising a checkpoint must not keep the mutable lookback database
/// locked after its owning node shuts down. Hold a reader only while building.
#[derive(Clone)]
pub(crate) struct PendingSource(std::sync::Weak<Database>);
impl PendingSource {
    pub(crate) fn export_pending(&self, pivot: u64, out: &mut impl Write) -> io::Result<()> {
        let db = self
            .0
            .upgrade()
            .ok_or_else(|| bad("checkpoint source closed"))?;
        PastReader { db }.export_pending(pivot, out)
    }
}

impl PastReader {
    pub(crate) fn pending_source(&self) -> PendingSource {
        PendingSource(Arc::downgrade(&self.db))
    }
    pub(crate) fn export_pending(&self, pivot: u64, out: &mut impl Write) -> io::Result<()> {
        Self::write_pending(self.db.begin_read().map_err(bad)?, pivot, out)
    }

    pub(crate) fn export_pending_offline(
        path: &Path,
        pivot: u64,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if !path.symlink_metadata()?.is_file() {
            return Err(bad("pending history file type"));
        }
        let db = redb::ReadOnlyDatabase::open(path).map_err(bad)?;
        Self::write_pending(db.begin_read().map_err(bad)?, pivot, out)
    }

    fn write_pending(
        read: redb::ReadTransaction,
        pivot: u64,
        out: &mut impl Write,
    ) -> io::Result<()> {
        let first = pivot
            .checked_add(1)
            .ok_or_else(|| bad("history height overflow"))?;
        // Read bounds and rows in the same transaction even during pruning.
        let meta = read.open_table(META_V2).map_err(bad)?;
        let bound =
            |k: &str| -> io::Result<u64> { Ok(meta.get(k).map_err(bad)?.map_or(0, |v| v.value())) };
        if bound("schema")? != PAST_SCHEMA_V2
            || pivot == 0
            || bound("min_height")? != 1
            || bound("max_height")? < pivot
            || bound("pruned_unlock_below")? > first
            || bound("pruned_trim_below")? > first
        {
            return Err(bad("pending history unavailable at pivot"));
        }
        out.write_all(MAGIC)?;
        out.write_all(&pivot.to_be_bytes())?;
        for (tag, def, depths) in [
            (UNLOCK, UNLOCKS_V2, LOCK_PERIODS.as_slice()),
            (TRIM, TRIMS_V2, TRIM_DEPTHS.as_slice()),
        ] {
            let table = read.open_table(def).map_err(bad)?;
            for (bucket, depth) in depths.iter().enumerate() {
                let start = scheduled_key(bucket as u8, first);
                let end = scheduled_key(
                    bucket as u8,
                    pivot
                        .checked_add(*depth)
                        .ok_or_else(|| bad("maturity overflow"))?,
                );
                for entry in table
                    .range(start.as_slice()..=end.as_slice())
                    .map_err(bad)?
                {
                    let (k, v) = entry.map_err(bad)?;
                    let key: &[u8; 9] = k.value().try_into().map_err(bad)?;
                    let val = v.value();
                    check_row(tag, key, val, pivot)?;
                    out.write_all(&[tag])?;
                    out.write_all(key)?;
                    out.write_all(&u32::try_from(val.len()).map_err(bad)?.to_be_bytes())?;
                    out.write_all(val)?;
                }
            }
        }
        out.write_all(&[0])
    }
}

fn take<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

impl PastDb {
    pub(crate) fn import_pending(&mut self, pivot: u64, input: &mut impl Read) -> io::Result<()> {
        if self.bounds.max_height != 0
            || !self.pending.is_empty()
            || pivot == 0
            || take::<8>(input)? != *MAGIC
            || u64::from_be_bytes(take(input)?) != pivot
        {
            return Err(bad("pending history destination or header"));
        }
        let first = pivot
            .checked_add(1)
            .ok_or_else(|| bad("history height overflow"))?;
        let mut write = self.db.begin_write().map_err(bad)?;
        write.set_durability(Durability::Immediate).map_err(bad)?;
        {
            let mut unlocks = write.open_table(UNLOCKS_V2).map_err(bad)?;
            let mut trims = write.open_table(TRIMS_V2).map_err(bad)?;
            if !unlocks.is_empty().map_err(bad)? || !trims.is_empty().map_err(bad)? {
                return Err(bad("pending history destination is not empty"));
            }
            let mut last = (0, [0; 9]);
            loop {
                let [tag] = take(input)?;
                if tag == 0 {
                    break;
                }
                let key = take::<9>(input)?;
                let len = u32::from_be_bytes(take(input)?) as usize;
                if len > ROW_BYTES || (tag, key) <= last {
                    return Err(bad("pending history length or order"));
                }
                let mut row = vec![0; len];
                input.read_exact(&mut row)?;
                check_row(tag, &key, &row, pivot)?;
                let table = if tag == UNLOCK {
                    &mut unlocks
                } else {
                    &mut trims
                };
                table.insert(key.as_slice(), row.as_slice()).map_err(bad)?;
                last = (tag, key);
            }
            if input.read(&mut [0])? != 0 {
                return Err(bad("trailing history data"));
            }
            let mut meta = write.open_table(META_V2).map_err(bad)?;
            for (name, value) in [
                ("min_height", 1),
                ("max_height", pivot),
                ("pruned_unlock_below", first),
                ("pruned_trim_below", first),
            ] {
                meta.insert(name, value).map_err(bad)?;
            }
        }
        write.commit().map_err(bad)?;
        self.bounds = read_bounds(&self.db)?;
        Ok(())
    }
}
