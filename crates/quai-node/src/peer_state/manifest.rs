use super::bad;
use quai_execution::state_store::{TreeRoots, TREES};
use quai_network::public::checkpoints::Offer;
use quai_primitives::{transaction::keccak, Hash};
use std::io::{self, Read, Write};

/// Tip checkpoints also carry local caches populated while executing
/// provisional descendants. The portable history ends at its declared
/// heads. Do not make a transfer depend on the descendants, their forks
/// or how many times the provider re-executed a block after compaction.
pub(super) fn at_pivot(cp: &mut crate::checkpoint::Checkpoint) -> io::Result<()> {
    use quai_consensus::history::Record;
    use std::collections::{HashMap, HashSet};
    fn through<T>(rows: &mut Vec<T>, last: Hash, key: impl Fn(&T) -> Hash) -> io::Result<()> {
        let end = rows
            .iter()
            .position(|row| key(row) == last)
            .ok_or_else(|| bad("missing pivot history record"))?;
        rows.truncate(end + 1);
        let mut seen = HashSet::new();
        rows.retain(|row| seen.insert(key(row)));
        Ok(())
    }
    let (prime, prime_number) = cp.heads[0].ok_or_else(|| bad("missing prime head"))?;
    let (region, _) = cp.heads[1].ok_or_else(|| bad("missing region head"))?;
    through(&mut cp.orders, cp.block, |row| row.0)?;
    let state = cp
        .state
        .as_mut()
        .ok_or_else(|| bad("missing execution state"))?;
    through(&mut state.confirmations, cp.block, |row| row.0)?;
    let controllers = cp
        .prime
        .as_mut()
        .ok_or_else(|| bad("missing prime state"))?;
    through(&mut controllers.rollups, region, |row| row.0)?;

    // Recover zone views of the most recent canonical prime blocks if
    // newer tip candidates evicted them from the provider's small cache.
    let mut wanted = cp.windows[0]
        .iter()
        .rev()
        .take(crate::window::PRIME_VIEWS)
        .map(|(raw, _)| Record::decode(raw).map(|r| r.id()).map_err(bad))
        .collect::<io::Result<Vec<_>>>()?;
    if prime_number < crate::window::PRIME_VIEWS as u64 {
        wanted.push(cp.genesis);
    }
    if wanted.first() != Some(&prime) {
        return Err(bad("prime view head mismatch"));
    }
    let mut views = HashMap::new();
    for raw in std::mem::take(&mut cp.prime_views) {
        let id = Record::decode(&raw).map_err(bad)?.id();
        if wanted.contains(&id) {
            views.insert(id, raw);
        }
    }
    if views.len() != wanted.len() {
        for (raw, _) in cp.windows[2].iter().rev() {
            let id = Record::decode(raw).map_err(bad)?.id();
            if wanted.contains(&id) {
                views.entry(id).or_insert_with(|| raw.clone());
                if views.len() == wanted.len() {
                    break;
                }
            }
        }
    }
    if prime != cp.genesis && !views.contains_key(&prime) {
        return Err(bad("missing prime terminus zone view"));
    }
    cp.prime_views = wanted
        .iter()
        .rev()
        .filter_map(|id| views.remove(id))
        .collect();
    Ok(())
}

const MAGIC: &[u8; 12] = b"QUAI-STATE-1";
pub(super) const CHUNK: usize = 512 << 10;
// Transport bounds. These affect only optional peer imports, never execution.
const MAX_CHUNKS: usize = 32_000;
pub(super) const MAX_CHECKPOINT: u64 = 512 << 20;

pub(super) struct Manifest {
    pub genesis: Hash,
    pub slice: [u8; 2],
    pub height: u64,
    pub block: Hash,
    pub roots: TreeRoots,
    pub checkpoint_bytes: u64,
    pub bytes: u64,
    pub chunks: Vec<Hash>,
}

impl Manifest {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend(self.genesis);
        bytes.extend(self.slice);
        bytes.extend(self.height.to_be_bytes());
        bytes.extend(self.block);
        for root in self.roots.0 {
            bytes.extend(root);
        }
        bytes.extend(self.checkpoint_bytes.to_be_bytes());
        bytes.extend(self.bytes.to_be_bytes());
        for hash in &self.chunks {
            bytes.extend(hash);
        }
        bytes
    }

    pub fn parse(mut raw: &[u8], pin: Hash, genesis: Hash, slice: [u8; 2]) -> io::Result<Self> {
        fn take<const N: usize>(input: &mut &[u8]) -> io::Result<[u8; N]> {
            let mut out = [0; N];
            input.read_exact(&mut out)?;
            Ok(out)
        }
        if raw.len() > 2 * CHUNK || pin == [0; 32] || keccak(raw) != pin {
            return Err(bad("peer state manifest hash/size"));
        }
        if &take::<12>(&mut raw)? != MAGIC
            || take::<32>(&mut raw)? != genesis
            || take::<2>(&mut raw)? != slice
        {
            return Err(bad("peer state network or slice"));
        }
        let height = u64::from_be_bytes(take(&mut raw)?);
        let block = take(&mut raw)?;
        let mut roots = TreeRoots([[0; 32]; TREES.len()]);
        for root in &mut roots.0 {
            *root = take(&mut raw)?;
        }
        let checkpoint_bytes = u64::from_be_bytes(take(&mut raw)?);
        let bytes = u64::from_be_bytes(take(&mut raw)?);
        let count = bytes.div_ceil(CHUNK as u64);
        if height == 0
            || height == u64::MAX
            || block == [0; 32]
            || !(1..=MAX_CHECKPOINT).contains(&checkpoint_bytes)
            || checkpoint_bytes >= bytes
            || count > MAX_CHUNKS as u64
            || raw.len() != count as usize * 32
        {
            return Err(bad("peer state manifest shape"));
        }
        // The exact length above excludes any partial digest.
        let chunks = raw.as_chunks::<32>().0.to_vec();
        Ok(Self {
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

    pub fn offer(&self, pin: Hash) -> Offer {
        Offer {
            height: self.height,
            block: self.block,
            pin,
        }
    }

    pub fn chunk_len(&self, i: usize) -> usize {
        (self.bytes - i as u64 * CHUNK as u64).min(CHUNK as u64) as usize
    }
}

/// Hash each fixed-sized chunk as it is written. Only one chunk lives in
/// memory, regardless of the number of scheduled redemptions.
pub(super) struct ChunkWriter<W> {
    writer: W,
    buf: Vec<u8>,
    hashes: Vec<Hash>,
    total: u64,
}

impl<W: Write> ChunkWriter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            buf: Vec::with_capacity(CHUNK),
            hashes: vec![],
            total: 0,
        }
    }

    fn emit(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if self.hashes.len() >= MAX_CHUNKS {
            return Err(bad("peer history exceeds snapshot transfer limit"));
        }
        self.writer.write_all(&self.buf)?;
        self.hashes.push(keccak(&self.buf));
        self.total += self.buf.len() as u64;
        self.buf.clear();
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<(u64, Vec<Hash>)> {
        self.emit()?;
        self.writer.flush()?;
        Ok((self.total, self.hashes))
    }
}

impl<W: Write> Write for ChunkWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let len = data.len();
        while !data.is_empty() {
            let (take, rest) = data.split_at(data.len().min(CHUNK - self.buf.len()));
            self.buf.extend(take);
            if self.buf.len() == CHUNK {
                self.emit()?;
            }
            data = rest;
        }
        Ok(len)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_chunks_and_manifest_have_one_canonical_encoding() {
        let data = [vec![7; CHUNK - 1], vec![9; CHUNK + 28]].concat();
        let mut output = Vec::new();
        let mut writer = ChunkWriter::new(&mut output);
        for part in data.chunks(131_991) {
            writer.write_all(part).unwrap();
        }
        let (bytes, chunks) = writer.finish().unwrap();
        assert_eq!(output, data);
        assert_eq!(bytes, data.len() as u64);
        assert_eq!(chunks, data.chunks(CHUNK).map(keccak).collect::<Vec<_>>());
        let mut m = Manifest {
            genesis: [3; 32],
            slice: [1, 2],
            height: 5,
            block: [6; 32],
            roots: TreeRoots([[9; 32]; TREES.len()]),
            checkpoint_bytes: 19,
            bytes,
            chunks,
        };
        let raw = m.encode();
        let pin = keccak(&raw);
        let decoded = Manifest::parse(&raw, pin, m.genesis, m.slice).unwrap();
        assert_eq!(decoded.encode(), raw);
        assert_eq!(decoded.chunk_len(2), 27);
        assert!(Manifest::parse(&raw, pin, m.genesis, [1, 3]).is_err());
        assert!(Manifest::parse(&raw, pin, [0; 32], m.slice).is_err());
        assert!(Manifest::parse(&raw, [1; 32], m.genesis, m.slice).is_err());
        let reject = |b: &[u8]| assert!(Manifest::parse(b, keccak(b), [3; 32], [1, 2]).is_err());
        reject(&raw[..raw.len() - 1]);
        reject(&[raw.as_slice(), &[0; 32]].concat());
        m.checkpoint_bytes = bytes;
        reject(&m.encode());
        m.checkpoint_bytes = 19;
        m.bytes = u64::MAX;
        reject(&m.encode());
        m.bytes = bytes;
        m.height = 0;
        reject(&m.encode());
    }
}
