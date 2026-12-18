//! Continue a missing-parent walk across gossip ticks. A 64-block bulk
//! margin routinely needs more than one 32-fetch tick. Retain at most one
//! walk, still bounded by the normal depth limit, and service new gossip
//! between ticks. The caller re-offers every block through fork choice.
use super::{Block, Log, MAX_ANCESTORS, MAX_ANCESTORS_PER_TICK};

#[derive(Default)]
pub(super) struct Ancestors {
    paused: Vec<Block>,
    remaining: usize,
}

impl Ancestors {
    pub(super) fn pending(&self) -> bool {
        !self.paused.is_empty()
    }

    /// The oldest missing ancestor is at the top of this stack. Resume
    /// before starting a competing walk, so new arrivals cannot starve it.
    pub(super) fn begin_tick(&mut self) -> Vec<Block> {
        self.remaining = MAX_ANCESTORS_PER_TICK;
        std::mem::take(&mut self.paused)
    }

    /// Reserve one network fetch. No unbounded queue of incomplete forks.
    pub(super) fn reserve(&mut self, chain: &mut Vec<Block>, log: &Log) -> bool {
        if chain.len() >= MAX_ANCESTORS {
            log.warn("tip: ancestor depth limit reached");
            return false;
        }
        if self.remaining == 0 {
            if self.paused.is_empty() {
                self.paused = std::mem::take(chain);
            }
            return false;
        }
        self.remaining -= 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::Level;

    const LOG: Log = Log { level: Level::Warn };

    fn block(number: u64) -> Block {
        Block {
            ctx: 2,
            hash: [number as u8; 32],
            parent: [number.wrapping_sub(1) as u8; 32],
            number,
            numbers: [0, 0, number],
            dom_parents: [[0; 32]; 2],
            location: vec![0, 0],
            raw: Vec::new(),
        }
    }

    #[test]
    fn a_large_gap_preserves_the_walk_and_bounds_each_tick() {
        let mut work = Ancestors::default();
        let mut counts = Vec::new();
        let mut fetched = Vec::new();
        let mut stack = work.begin_tick();
        stack.push(block(104));
        while let Some(top) = stack.last() {
            let parent = top.number - 1;
            if parent == 0 {
                break;
            }
            if !work.reserve(&mut stack, &LOG) {
                assert!(stack.is_empty());
                assert!(work.pending());
                // Another branch cannot replace the paused walk.
                let mut other = vec![block(201)];
                assert!(!work.reserve(&mut other, &LOG));
                counts.push(fetched.len());
                stack = work.begin_tick();
                continue;
            }
            fetched.push(parent);
            stack.push(block(parent));
        }
        assert_eq!(counts, [32, 64, 96]);
        assert_eq!(fetched, (1..104).rev().collect::<Vec<_>>());
        for number in 1..=104 {
            assert_eq!(stack.pop().unwrap().number, number);
        }
        assert!(!work.pending());
    }

    #[test]
    fn depth_limit_applies_across_ticks() {
        let mut work = Ancestors::default();
        let mut chain = work.begin_tick();
        chain.push(block(MAX_ANCESTORS as u64));
        for i in (1..MAX_ANCESTORS as u64).rev() {
            if !work.reserve(&mut chain, &LOG) {
                chain = work.begin_tick();
                assert!(work.reserve(&mut chain, &LOG));
            }
            chain.push(block(i));
        }
        assert_eq!(chain.len(), MAX_ANCESTORS);
        assert!(!work.reserve(&mut chain, &LOG));
        assert!(!work.pending());
    }
}
