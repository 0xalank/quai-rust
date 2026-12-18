//! Branch-dependent part of workshare selection. Admission alone cannot
//! decide whether a later block has included a share or orphaned its parent.
use super::*;
use quai_rpc::view::BlockData;
use std::collections::HashSet;

struct Window {
    prime: u64,
    parents: HashMap<Hash, u64>,
    used: HashSet<Hash>,
    proofs: HashSet<Hash>,
}

impl Window {
    fn load(view: &dyn ChainView, parent: &BlockData, prime: u64) -> Option<Self> {
        let mut window = Self {
            prime,
            parents: HashMap::new(),
            used: HashSet::new(),
            proofs: HashSet::new(),
        };
        window.add_block(parent)?;
        let previous_hash = |h: &Header| -> Option<Hash> {
            h.wire()
                .parent_hash
                .as_ref()?
                .value
                .as_slice()
                .try_into()
                .ok()
        };
        let mut previous = previous_hash(&parent.header);
        for offset in 1..share_rules::inclusion_depth(prime) {
            let Some(height) = parent.number.checked_sub(offset as u64) else {
                break;
            };
            let block = view.block_by_number(height).ok()??;
            if previous? != block.hash {
                return None;
            }
            window.add_block(&block)?;
            previous = previous_hash(&block.header);
        }
        Some(window)
    }

    fn add_block(&mut self, block: &BlockData) -> Option<()> {
        self.parents.insert(block.hash, block.number);
        self.used.insert(block.hash);
        if self.prime >= FORKS.polaris {
            self.proofs.insert(block.header.pow_identity().ok()?);
        }
        for h in &block.uncles {
            self.used.insert(h.block_hash().ok()?);
            if self.prime >= FORKS.polaris {
                self.proofs.insert(h.pow_identity().ok()?);
            }
        }
        Some(())
    }

    fn take(&mut self, h: &Header) -> Option<ProtoWorkObjectHeader> {
        let parent: Hash = h
            .wire()
            .parent_hash
            .as_ref()?
            .value
            .as_slice()
            .try_into()
            .ok()?;
        let number = share_rules::number(h.wire().number.as_deref()?).ok()?;
        if self.parents.get(&parent)?.checked_add(1)? != number {
            return None;
        }
        validation::data_policy(h, self.prime, true).ok()?;
        if !self.used.insert(h.block_hash().ok()?) {
            return None;
        }
        if self.prime >= FORKS.polaris && !self.proofs.insert(h.pow_identity().ok()?) {
            return None;
        }
        ProtoWorkObjectHeader::decode(h.encode().as_slice()).ok()
    }
}

impl Miner {
    pub(super) fn pending_inclusions(
        &self,
        view: &dyn ChainView,
        parent: &BlockData,
        prime: u64,
    ) -> Vec<ProtoWorkObjectHeader> {
        let mut selected = Vec::new();
        {
            let ws = self.workshares.lock().unwrap_or_else(|e| e.into_inner());
            if ws.kawpow.map.is_empty() && ws.sha.map.is_empty() && ws.scrypt.map.is_empty() {
                return selected;
            }
        }
        // Never hold the workshare queue lock across store reads. If the
        // branch is incomplete, build without optional inclusions.
        let Some(mut window) = Window::load(view, parent, prime) else {
            return selected;
        };
        let (total, sha, scrypt) = share_rules::count_limits(prime);
        let ws = self.workshares.lock().unwrap_or_else(|e| e.into_inner());
        for (cache, limit) in [(&ws.kawpow, total), (&ws.sha, sha), (&ws.scrypt, scrypt)] {
            let remaining = total.saturating_sub(selected.len()).min(limit);
            selected.extend(
                cache
                    .order
                    .iter()
                    .rev()
                    .filter_map(|k| window.take(cache.get(k)?))
                    .take(remaining),
            );
        }
        selected
    }
}
