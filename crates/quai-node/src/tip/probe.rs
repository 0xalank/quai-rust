//! Poll for blocks missed by gossip. Walk one tick's worth of parents from
//! a peer's reported head, even without a new gossip announcement.
use super::{Duration, Instant, MAX_ANCESTORS_PER_TICK};

const INTERVAL: Duration = Duration::from_secs(20);

pub(super) struct Probe {
    last: Instant,
    from: Option<u64>,
    pending: bool,
    missed: bool,
}

impl Probe {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            last: now,
            from: None,
            pending: false,
            missed: false,
        }
    }

    pub(super) fn start(&mut self, now: Instant, head: u64, peer: u64) -> Option<u64> {
        // One request at a time. Skip the idle/backoff timer at handoff
        // and after making progress towards a known higher head.
        let behind = peer > head && self.from.is_none_or(|h| h < head);
        if self.pending || (!behind && now.duration_since(self.last) < INTERVAL) {
            return None;
        }
        // A peer estimate can be old or unavailable. After a miss try the
        // nearest height, rather than repeatedly requesting a missing tip.
        let step = if self.missed {
            1
        } else {
            peer.saturating_sub(head)
                .clamp(1, MAX_ANCESTORS_PER_TICK as u64)
        };
        let target = head.checked_add(step)?;
        self.last = now;
        self.from = Some(head);
        self.pending = true;
        Some(target)
    }

    pub(super) fn finished(&mut self, found: bool) {
        self.pending = false;
        self.missed = !found;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closes_the_handoff_margin_without_waiting_between_batches() {
        let now = Instant::now();
        let mut probe = Probe::new(now);
        assert_eq!(probe.start(now, 100, 164), Some(132));
        assert_eq!(probe.start(now + INTERVAL, 100, 164), None);
        probe.finished(true);
        assert_eq!(probe.start(now, 100, 164), None);
        assert_eq!(probe.start(now, 132, 164), Some(164));
        probe.finished(true);
        assert_eq!(probe.start(now, 164, 164), None);
        assert_eq!(probe.start(now + INTERVAL, 164, 164), Some(165));
    }

    #[test]
    fn unknown_and_unreachable_peer_heads_cannot_force_a_poll_loop() {
        let now = Instant::now();
        let mut probe = Probe::new(now);
        assert_eq!(probe.start(now, 100, 0), None);
        assert_eq!(probe.start(now, 100, 133), Some(132));
        probe.finished(false);
        assert_eq!(probe.start(now, 100, 133), None);
        assert_eq!(probe.start(now + INTERVAL, 100, 133), Some(101));
        probe.finished(true);
        assert_eq!(probe.start(now + INTERVAL, 101, 101), None);
        assert_eq!(probe.start(now + 2 * INTERVAL, u64::MAX, 0), None);
    }
}
