//! Peer-assisted state bootstrap. Discovery is untrusted. A user-supplied
//! manifest hash authenticates the complete execution and history snapshot,
//! including the parts a Quai header alone cannot authenticate.
mod import;
mod manifest;
mod network;
mod service;
pub(crate) use import::cached_history;
pub use import::install;
pub use network::{discover, PeerPool, Search};
pub use service::{local_pin, StateService};

use crate::checkpoint::StateSection;
use quai_execution::{state_image::Roots, state_store::Commitment};
use std::io;

/// The pin is the trust anchor. An independent current-chain lookup also
/// prevents adopting a snapshot that was orphaned during a long transfer.
#[async_trait::async_trait]
pub trait CheckpointSource: crate::trie_sync::TrieFetcher {
    async fn check_block(&self, height: u64, block: quai_primitives::Hash) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    List,
    Pin(quai_primitives::Hash),
}

/// Keep the compact node's disk reserve intact during optional transfers.
pub(crate) fn check_space(dir: &std::path::Path, needed: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        let fs = rustix::fs::statvfs(dir)?;
        let available = fs.f_bavail.saturating_mul(fs.f_frsize);
        if available < (10u64 << 30).saturating_add(needed) {
            return Err(io::Error::other(
                "peer state paused to preserve 10 GiB free disk space",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (dir, needed);
    Ok(())
}

fn bad(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn commitment(s: &StateSection) -> Commitment {
    Commitment {
        roots: Roots {
            evm: s.evm,
            etx: s.etx,
            utxo: s.utxo,
            accounts: s.accounts,
            utxo_count: s.utxo_count,
        },
        digest: s.digest,
    }
}
