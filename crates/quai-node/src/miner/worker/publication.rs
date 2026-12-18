//! Count local gossip dispatch separately from pool acceptance. Neither
//! outcome proves receipt by a peer or inclusion by a block producer.
use super::*;
use crate::log::Log;
use quai_network::{public::PublicNode, TopicKind};

#[derive(Default)]
pub(super) struct Counters {
    queued: AtomicU64,
    failed: AtomicU64,
}

impl Miner {
    pub(crate) fn attach_publisher(
        &self,
        p2p: Arc<PublicNode>,
        runtime: tokio::runtime::Handle,
        log: Log,
    ) {
        let counts = self.publication.clone();
        self.set_publish_hook(Arc::new(move |topic, payload| {
            let p2p = p2p.clone();
            let counts = counts.clone();
            runtime.spawn(async move {
                let share = topic.rsplit('/').next() == Some(TopicKind::Workshares.suffix());
                let result = p2p.publish(topic, payload).await;
                match result {
                    Ok(()) if share => {
                        counts.queued.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) if share => {
                        let failures = counts
                            .failed
                            .fetch_add(1, Ordering::Relaxed)
                            .saturating_add(1);
                        if failures.is_power_of_two() {
                            log.warn(&format!(
                                "miner: workshare gossip failed ({failures} total): {e}"
                            ));
                        }
                    }
                    Err(e) => log.warn(&format!("miner: gossip publish failed: {e}")),
                    Ok(()) => {}
                }
            });
        }));
    }

    pub(crate) fn work_status(&self) -> Value {
        let now = unix_now();
        let cfg = self.config();
        let height = self.view.head().saturating_add(1);
        let donor = |id| {
            let signed = self.best_aux_template(id).and_then(|t| t.signature_time);
            json!({
                "signedAt": signed,
                "templateAvailable": self.mining_template(id, now, height, &cfg).is_ok(),
            })
        };
        json!({
            "withinHeadWindow": self.check_work_height(height).is_ok(),
            "sha256": donor(POW_SHA_BCH),
            "scrypt": donor(POW_SCRYPT),
            "kawpow": donor(POW_KAWPOW),
            "workshareGossip": {
                "queued": self.publication.queued.load(Ordering::Relaxed),
                "failed": self.publication.failed.load(Ordering::Relaxed),
            },
        })
    }
}
