//! Optional discovery protocol. An offer identifies an immutable manifest.
//! All bulk data uses the normal, hash-checked GetTrieNode(s) protocol.
//! One fixed-size request per stream, behind the ordinary peer/stream limits.
use super::{err, lock, serve::Store, Command, PublicNode, IO_TIMEOUT};
use futures::{AsyncReadExt, AsyncWriteExt};
use libp2p::{PeerId, StreamProtocol};
use quai_primitives::Hash;
use std::{io, sync::Arc, time::Instant};

pub(super) const PROTOCOL: &str = "/quai/state-checkpoints/1.0.0";

/// Kademlia provider records use a fixed multihash for the capability.
/// Never put a checkpoint, local path, account, or operator pin in the DHT.
pub(super) fn provider_key(genesis: Hash, slice: [u8; 2]) -> libp2p::kad::RecordKey {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(PROTOCOL.as_bytes())
        .chain_update(genesis)
        .chain_update(slice)
        .finalize();
    let mut key = [0; 34];
    key[..2].copy_from_slice(&[0x12, 0x20]);
    key[2..].copy_from_slice(&digest);
    libp2p::kad::RecordKey::new(&key)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    pub height: u64,
    pub block: Hash,
    pub pin: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Unavailable,
    Preparing,
    Ready(Offer),
}

impl PublicNode {
    /// Find compatible providers for this genesis and zone. Provider
    /// records only lead to ordinary, genesis-checked peer connections.
    pub async fn find_checkpoint_peers(&self) -> io::Result<()> {
        self.command(Command::CheckpointProviders).await
    }

    /// Ask a connected, genesis-checked peer for a pin it holds (None for
    /// its current offer). The answer is a discovery hint only.
    pub async fn checkpoint_from(&self, peer: PeerId, pin: Option<Hash>) -> io::Result<Status> {
        if !self.verified_peers().contains(&peer) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if !lock(&self.shared.book).outbound_request(peer, Instant::now()) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let _permit = self.slots.clone().try_acquire_owned().map_err(err)?;
        tokio::time::timeout(IO_TIMEOUT, async {
            let mut control = self.control.lock().await.clone();
            let mut stream = control
                .open_stream(peer, StreamProtocol::new(PROTOCOL))
                .await
                .map_err(err)?;
            stream.write_all(&self.config.genesis).await?;
            stream.write_all(&self.config.slice).await?;
            stream.write_all(&pin.unwrap_or_default()).await?;
            stream.flush().await?;
            let mut tag = [0];
            stream.read_exact(&mut tag).await?;
            match tag[0] {
                0 => Ok(Status::Unavailable),
                1 => Ok(Status::Preparing),
                2 => {
                    let mut height = [0; 8];
                    let mut block = [0; 32];
                    let mut id = [0; 32];
                    stream.read_exact(&mut height).await?;
                    stream.read_exact(&mut block).await?;
                    stream.read_exact(&mut id).await?;
                    let height = u64::from_be_bytes(height);
                    if height == 0
                        || block == [0; 32]
                        || id == [0; 32]
                        || pin.is_some_and(|p| p != id)
                    {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    Ok(Status::Ready(Offer {
                        height,
                        block,
                        pin: id,
                    }))
                }
                _ => Err(io::ErrorKind::InvalidData.into()),
            }
        })
        .await
        .map_err(err)?
    }
}

pub(super) async fn serve(
    mut stream: libp2p::Stream,
    store: Arc<dyn Store>,
    genesis: Hash,
    slice: [u8; 2],
) -> io::Result<()> {
    tokio::time::timeout(IO_TIMEOUT, async {
        let mut hello = [0; 34];
        let mut pin = [0; 32];
        stream.read_exact(&mut hello).await?;
        stream.read_exact(&mut pin).await?;
        if hello[..32] != genesis || hello[32..] != slice {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let pin = (pin != [0; 32]).then_some(pin);
        let status = tokio::task::spawn_blocking(move || store.checkpoint(pin))
            .await
            .map_err(err)?;
        match status {
            Status::Unavailable => stream.write_all(&[0]).await?,
            Status::Preparing => stream.write_all(&[1]).await?,
            Status::Ready(offer) => {
                stream.write_all(&[2]).await?;
                stream.write_all(&offer.height.to_be_bytes()).await?;
                stream.write_all(&offer.block).await?;
                stream.write_all(&offer.pin).await?;
            }
        }
        stream.close().await
    })
    .await
    .map_err(err)?
}
