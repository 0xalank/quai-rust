//! No public networking or credentials. Default tests use the fixed QEX1
//! fixture. The opt-in large test reads only a local copy of chain data.
#![cfg(test)]

use quai_consensus::pow::SharedCaches;
use quai_network::public::checkpoints::{Offer, Status};
use quai_node::{
    checkpoint::{self, Checkpoint},
    log::{Level, Log},
    peer_state::{self, Search, StateService},
    processor::{checkpoint_dir, Processor, Settings},
    qex::{ExportReader, Manifest},
    replay::ExportSource,
    serve::TrieNodeReader,
    spec::Chain,
    trie_sync::TrieFetcher,
};
use quai_primitives::{transaction::keccak, Hash};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};

const LOG: Log = Log { level: Level::Info };

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("quai-peer-state-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn export() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mainnet/qex1-0-8")
}

fn chain() -> Arc<Chain> {
    Chain::for_environment("colosseum").unwrap()
}

fn caches() -> Arc<SharedCaches> {
    static C: OnceLock<Arc<SharedCaches>> = OnceLock::new();
    C.get_or_init(|| Arc::new(SharedCaches::new(2).unwrap()))
        .clone()
}

fn settings(dir: &Path) -> Settings {
    Settings {
        jobs: 2,
        progress: Duration::from_secs(3600),
        state: true,
        datadir: Some(dir.to_owned()),
        resume: true,
        checkpoint_every: 4,
        commit_every: 2,
        store: true,
        shadow: false,
        archive: false,
        index_address_utxos: true,
        prune_blocks: Some(1000),
        keep_checkpoints: 1,
    }
}

fn open(dir: &Path, pin: Option<Hash>) -> Processor {
    Processor::open_with_pin(chain(), settings(dir), Some(caches()), Instant::now(), pin).unwrap()
}

fn replay(processor: &mut Processor, to: u64) {
    replay_from(processor, &export(), to)
}

fn replay_from(processor: &mut Processor, path: &Path, to: u64) {
    let reader = ExportReader::starting_at(
        path,
        Manifest::load(path).unwrap(),
        processor.start(),
        Some(to),
    );
    processor.run(&mut ExportSource::new(reader), &LOG).unwrap();
    let summary = processor.summary();
    assert!(summary.failure.is_none(), "{:?}", summary.failure);
    assert_eq!(summary.highest_passed, Some(to));
}

fn latest(dir: &Path) -> Checkpoint {
    let state = checkpoint_dir(dir, &chain(), true);
    checkpoint::read(&checkpoint::list(&state).unwrap()[0].1).unwrap()
}

fn compare(a: &Checkpoint, b: &Checkpoint) {
    let mut a = a.clone();
    let mut b = b.clone();
    for cp in [&mut a, &mut b] {
        cp.state.as_mut().unwrap().version = [0; 32];
        cp.state.as_mut().unwrap().file_height = None;
        cp.counters = Default::default();
        cp.peer_anchor = None;
    }
    assert_eq!(
        keccak(&a.encode()),
        keccak(&b.encode()),
        "replayed execution, consensus or append history differed"
    );
}

fn offer(service: &StateService) -> Offer {
    let start = Instant::now();
    loop {
        match service.offer(None) {
            Status::Ready(o) => return o,
            Status::Preparing if start.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            s => panic!("unexpected offer {s:?}, {:?}", service.last_error()),
        }
    }
}

struct TestPeer {
    source: StateService,
    requests: AtomicUsize,
    fail_after: usize,
    orphan: AtomicBool,
    checks: AtomicUsize,
}
impl TestPeer {
    fn new(source: StateService) -> Self {
        Self {
            source,
            requests: AtomicUsize::new(0),
            fail_after: usize::MAX,
            orphan: AtomicBool::new(false),
            checks: AtomicUsize::new(0),
        }
    }
}
#[async_trait::async_trait]
impl peer_state::CheckpointSource for TestPeer {
    async fn check_block(&self, height: u64, block: Hash) -> io::Result<()> {
        let pivot = self.source.current().unwrap();
        assert_eq!((height, block), (pivot.height, pivot.block));
        if self.checks.fetch_add(1, Ordering::Relaxed) != 0 && self.orphan.load(Ordering::Relaxed) {
            return Err(io::Error::other("orphaned pivot"));
        }
        Ok(())
    }
}
#[async_trait::async_trait]
impl TrieFetcher for TestPeer {
    async fn fetch_single(&self, hash: Hash) -> io::Result<Option<Vec<u8>>> {
        if self.requests.fetch_add(1, Ordering::SeqCst) >= self.fail_after {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        Ok(self.source.trie_node(&hash))
    }
    async fn fetch_batch(&self, hashes: Vec<Hash>) -> io::Result<Vec<(Hash, Vec<u8>)>> {
        let mut result = Vec::new();
        for h in hashes {
            if let Some(raw) = self.fetch_single(h).await? {
                result.push((h, raw));
            }
        }
        Ok(result)
    }
}

#[tokio::test]
async fn portable_state_survives_interrupt_rotation_resume_and_another_hop() {
    let src = Temp::new();
    let dest = Temp::new();
    let other = Temp::new();
    let stop = AtomicBool::new(false);
    let mut origin = open(&src.0, None);
    // The pivot shares its file with earlier commits. The offline pin and
    // package must survive a subsequent inline compaction on restart.
    origin.set_compaction_interval(16).unwrap();
    let service = origin.enable_state_service().unwrap();
    assert_eq!(service.offer(None), Status::Unavailable);
    replay(&mut origin, 4);
    let checkpoint = latest(&src.0);
    assert_eq!(checkpoint.state.as_ref().unwrap().file_height, Some(0));
    let pivot = offer(&service);
    assert_eq!((pivot.height, pivot.block), (4, checkpoint.block));
    assert_eq!(keccak(&service.trie_node(&pivot.pin).unwrap()), pivot.pin);
    let mut interrupted = TestPeer::new(service.clone());
    interrupted.fail_after = 2;
    let path = checkpoint_dir(&dest.0, &chain(), true);
    assert!(peer_state::install(
        chain(),
        &dest.0,
        pivot.pin,
        &interrupted,
        caches(),
        &stop,
        &LOG
    )
    .await
    .is_err());
    assert!(!path.exists());
    origin.finish(&LOG).unwrap();
    drop(interrupted);
    drop(service);
    let offline = std::process::Command::new(env!("CARGO_BIN_EXE_quai-node"))
        .args([
            "state-pin",
            "--network",
            "colosseum",
            "--slice",
            "0-0",
            "--datadir",
        ])
        .arg(&src.0)
        .output()
        .unwrap();
    assert!(
        offline.status.success(),
        "{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    let independent: serde_json::Value = serde_json::from_slice(&offline.stdout).unwrap();
    assert_eq!(independent["height"], 4);
    assert_eq!(independent["pin"], quai_primitives::encode_hex(&pivot.pin));
    // Open the durable checkpoint in another processor. Packages contain
    // no file ids, peer identities or per-process counters.
    let mut again = open(&src.0, None);
    let service = again.enable_state_service().unwrap();
    assert_eq!(offer(&service), pivot);
    replay(&mut again, 8);
    assert_eq!(latest(&src.0).height, 8);
    assert_eq!(service.offer(Some(pivot.pin)), Status::Ready(pivot));
    let peer = TestPeer::new(service);
    let stats = peer_state::install(chain(), &dest.0, pivot.pin, &peer, caches(), &stop, &LOG)
        .await
        .unwrap();
    assert!(stats.total_bytes > 0);
    compare(&checkpoint, &latest(&dest.0));
    assert!(peer_state::local_pin(&chain(), &dest.0)
        .unwrap_err()
        .to_string()
        .contains("independent"));
    assert!(
        peer_state::install(chain(), &dest.0, pivot.pin, &peer, caches(), &stop, &LOG)
            .await
            .is_err()
    );
    assert!(Processor::open(chain(), settings(&dest.0), Some(caches()), Instant::now()).is_err());
    assert!(quai_node::rpc_view::ExportView::open(&export(), &dest.0, &LOG).is_err());
    assert!(Processor::open_with_pin(
        chain(),
        settings(&dest.0),
        Some(caches()),
        Instant::now(),
        Some([4; 32])
    )
    .is_err());
    let mut joined = open(&dest.0, Some(pivot.pin));
    assert_eq!(joined.start(), 4);
    let relay = joined.enable_state_service().unwrap();
    assert_eq!(offer(&relay), pivot);
    drop(peer);
    again.finish(&LOG).unwrap();
    let third = TestPeer::new(relay);
    third.orphan.store(true, Ordering::Relaxed);
    let err = peer_state::install(chain(), &other.0, pivot.pin, &third, caches(), &stop, &LOG)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("orphaned pivot"));
    assert!(!checkpoint_dir(&other.0, &chain(), true).exists());
    let requests = third.requests.load(Ordering::Relaxed);
    third.orphan.store(false, Ordering::Relaxed);
    peer_state::install(chain(), &other.0, pivot.pin, &third, caches(), &stop, &LOG)
        .await
        .unwrap();
    assert_eq!(third.requests.load(Ordering::Relaxed), requests);
    compare(&checkpoint, &latest(&other.0));
    replay(&mut joined, 8);
    let summary = joined.finish(&LOG).unwrap();
    assert_eq!(summary.state_blocks, Some(4));
    assert!(quai_node::rpc_view::ExportView::open_store(&dest.0, "colosseum", &LOG).is_err());
    compare(&latest(&src.0), &latest(&dest.0));
    assert!(Processor::open(chain(), settings(&dest.0), Some(caches()), Instant::now()).is_err());
    let resumed = open(&dest.0, Some(pivot.pin));
    assert_eq!(resumed.start(), 8);
    assert_eq!(resumed.peer_anchor().unwrap().height, 4);
}

use libp2p::{identity, Multiaddr};
use quai_network::public::{serve::Store, Config, DialPolicy, Event, PublicNode};
use quai_node::serve::StoreServer;
use quai_primitives::schema::quaiprotocol::{
    quai_request_message as rq, quai_response_message as rs, QuaiRequestMessage,
};

async fn local_peer() -> (Arc<PublicNode>, Multiaddr) {
    listen_peer(
        identity::Keypair::generate_ed25519(),
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
    )
    .await
}

async fn listen_peer(key: identity::Keypair, addr: Multiaddr) -> (Arc<PublicNode>, Multiaddr) {
    let mut c = Config::read_only(DialPolicy::Loopback);
    c.listen = vec![addr];
    c.serve = true;
    c.genesis_check = true;
    c.genesis = chain().genesis_hash();
    let node = Arc::new(PublicNode::launch(c, key).unwrap());
    node.serve_from(Arc::new(StoreServer::genesis_only(
        chain().genesis_hash(),
        chain().location(),
    )));
    let address = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Event::ListenAddr(addr) = node.next().await.unwrap() {
                break addr.with_p2p(node.id).unwrap();
            }
        }
    })
    .await
    .unwrap();
    (node, address)
}

// Each provider holds a complete independent database. Simulate a gap on
// one peer to ensure the downloader really combines replies.
struct Provider {
    state: StateService,
    served: AtomicUsize,
    omitted: AtomicUsize,
    partial: bool,
    advertise: AtomicBool,
}
impl TrieNodeReader for Provider {
    fn checkpoint(&self, pin: Option<Hash>) -> Status {
        if self.advertise.load(Ordering::Relaxed) {
            self.state.offer(pin)
        } else {
            Status::Unavailable
        }
    }
    fn trie_node(&self, hash: &Hash) -> Option<Vec<u8>> {
        if self.partial && hash[0] & 1 != 0 {
            self.omitted.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let raw = self.state.trie_node(hash)?;
        self.served.fetch_add(1, Ordering::Relaxed);
        Some(raw)
    }
}

fn register(node: &PublicNode, p: &mut Processor, partial: bool) -> Arc<Provider> {
    let (reader, store) = provider_store(p, partial);
    node.serve_from(Arc::new(store));
    reader
}

fn provider_store(p: &mut Processor, partial: bool) -> (Arc<Provider>, StoreServer) {
    let reader = Arc::new(Provider {
        state: p.enable_state_service().unwrap(),
        served: AtomicUsize::new(0),
        omitted: AtomicUsize::new(0),
        partial,
        advertise: AtomicBool::new(true),
    });
    let (view, _) = p.live_view().unwrap();
    let store = StoreServer::new(view, chain().genesis_hash(), chain().location())
        .with_trie_reader(reader.clone());
    (reader, store)
}

/// Lose exactly one response to the first post-transfer head probe.
/// The receiver must reopen the stream and repeat all its head checks.
struct LoseProbe {
    store: StoreServer,
    lost: AtomicBool,
}
impl Store for LoseProbe {
    fn checkpoint(&self, pin: Option<Hash>) -> Status {
        self.store.checkpoint(pin)
    }
    fn answer(&self, request: &QuaiRequestMessage) -> Option<rs::Response> {
        if matches!(&request.request, Some(rq::Request::BlockHash(_)))
            && matches!(&request.data, Some(rq::Data::Number(n)) if n.len() >= 2)
            && !self.lost.swap(true, Ordering::Relaxed)
        {
            return None;
        }
        self.store.answer(request)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn independent_compact_and_archive_peers_bootstrap_over_libp2p() {
    let compact_dir = Temp::new();
    let archive_dir = Temp::new();
    let dest = Temp::new();
    let (a, addr_a) = local_peer().await;
    let (b, addr_b) = local_peer().await;
    let (client, _) = local_peer().await;
    let mut compact = open(&compact_dir.0, None);
    let mut cfg = settings(&archive_dir.0);
    cfg.archive = true;
    cfg.commit_every = 1;
    cfg.prune_blocks = None;
    let mut archive =
        Processor::open(chain(), cfg.clone(), Some(caches()), Instant::now()).unwrap();
    let provider_a = register(&a, &mut compact, true);
    let provider_b = register(&b, &mut archive, false);
    replay(&mut compact, 4);
    replay(&mut archive, 4);
    // Discovery settles shortly after the first valid offer. Start the
    // two-provider assertion with both snapshots and handshakes ready so
    // scheduling a cold export cannot consume that collection window.
    assert_eq!(offer(&provider_a.state), offer(&provider_b.state));
    let stop = Arc::new(AtomicBool::new(false));
    client.dial(addr_a).await.unwrap();
    client.dial(addr_b).await.unwrap();
    until(|| {
        let verified = client.verified_peers();
        [a.as_ref(), b.as_ref()]
            .iter()
            .all(|peer| verified.contains(&peer.id) && peer.verified_peers().contains(&client.id))
    })
    .await;
    let offers = peer_state::discover(&client, Search::Latest, 2, Duration::from_secs(15), &stop)
        .await
        .unwrap();
    assert_eq!(offers.len(), 2, "peer offers: {offers:?}");
    let pivot = offers[0].1;
    assert_eq!(pivot, offers[1].1);
    assert_ne!(offers[0].0, offers[1].0);
    assert_eq!(
        client
            .checkpoint_from(a.id, Some([0x42; 32]))
            .await
            .unwrap(),
        Status::Unavailable
    );
    let accounts = latest(&compact_dir.0).state.unwrap().evm;
    assert!(client
        .get_trie_node(&[0], accounts)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        keccak(
            &client
                .get_trie_node(&[0, 0], accounts)
                .await
                .unwrap()
                .unwrap()
        ),
        accounts
    );
    let fetcher = peer_state::PeerPool::new(client.clone(), [0, 0], vec![a.id, b.id], stop.clone());
    assert_eq!(fetcher.parallel_batches(), 2);
    let stats = peer_state::install(chain(), &dest.0, pivot.pin, &fetcher, caches(), &stop, &LOG)
        .await
        .unwrap();
    assert!(stats.account_nodes > 0 && stats.batches_requested > 2);
    let served_a = provider_a.served.load(Ordering::Relaxed);
    let served_b = provider_b.served.load(Ordering::Relaxed);
    let omitted = provider_a.omitted.load(Ordering::Relaxed);
    eprintln!("independent providers: compact={served_a}, archive={served_b}, gaps={omitted}, verified={stats:?}");
    assert!(served_a > 0 && served_b > 0 && omitted > 0);
    compare(&latest(&archive_dir.0), &latest(&dest.0));
    assert_eq!(open(&dest.0, Some(pivot.pin)).start(), 4);
    // Interrupt another receiver immediately after its history arrives.
    // Both original providers go away. A different peer that advertises
    // only height 8 can still supply content for the pinned version at 4.
    let resume_dir = Temp::new();
    let raw_dir = Temp::new();
    for dir in [&resume_dir.0, &raw_dir.0] {
        let mut interrupted = TestPeer::new(provider_b.state.clone());
        interrupted.fail_after = 2;
        assert!(
            peer_state::install(chain(), dir, pivot.pin, &interrupted, caches(), &stop, &LOG)
                .await
                .is_err()
        );
        assert!(!checkpoint_dir(dir, &chain(), true).exists());
    }
    drop((fetcher, client, provider_a, provider_b, a, b));
    compact.finish(&LOG).unwrap();
    archive.finish(&LOG).unwrap();
    let mut newer = Processor::open(chain(), cfg, Some(caches()), Instant::now()).unwrap();
    replay(&mut newer, 8);
    let (replacement, address) = local_peer().await;
    let provider = register(&replacement, &mut newer, false);
    assert_eq!(offer(&provider.state).height, 8);
    assert_eq!(provider.state.offer(Some(pivot.pin)), Status::Unavailable);
    assert!(provider.state.trie_node(&pivot.pin).is_none());
    run_receiver(&address, pivot.pin, 4, &resume_dir.0, 240).await;
    assert_clean_shutdown(&resume_dir.0);
    assert!(provider.served.load(Ordering::Relaxed) > 0);
    compare(&latest(&dest.0), &latest(&resume_dir.0));
    assert_eq!(open(&resume_dir.0, Some(pivot.pin)).start(), 4);
    // Once the pinned history is cached, a server of blocks and raw trie
    // data alone can finish the transfer without advertising any package.
    provider.advertise.store(false, Ordering::Relaxed);
    let before = provider.served.load(Ordering::Relaxed);
    run_receiver(&address, pivot.pin, 4, &raw_dir.0, 240).await;
    assert_clean_shutdown(&raw_dir.0);
    assert!(provider.served.load(Ordering::Relaxed) > before);
    compare(&latest(&dest.0), &latest(&raw_dir.0));
    assert_eq!(latest(&raw_dir.0).peer_anchor.unwrap().pin, pivot.pin);
    newer.finish(&LOG).unwrap();
}

async fn until(f: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
}

fn single_source(client: &Arc<PublicNode>, peers: Vec<Multiaddr>) -> quai_node::peers::PeerSource {
    use quai_node::peers::{Options, PeerSource};
    let genesis = chain().genesis_hash();
    PeerSource::start(
        &tokio::runtime::Handle::current(),
        client.clone(),
        Options {
            start: 0,
            heads: [(genesis, 0); 3],
            genesis,
            to: None,
            margin: 0,
            max_peers: 1,
            inflight: 1,
            peers,
            public: false,
            handoff: false,
        },
        LOG,
    )
    .unwrap()
}

/// A quiet gossip feed must not leave the follower waiting at the end of
/// bulk sync. The connected peer has the tail, including partial batches.
async fn quiet_handoff(path: &Path, start: u64, target: u64) {
    let (src, dest) = (Temp::new(), Temp::new());
    let make = |dir: &Path| {
        let mut s = settings(dir);
        s.checkpoint_every = 1_000;
        s.commit_every = 1_000;
        Processor::open(chain(), s, Some(caches()), Instant::now()).unwrap()
    };
    let (mut origin, mut consumer) = (make(&src.0), make(&dest.0));
    replay_from(&mut origin, path, target);
    replay_from(&mut consumer, path, start);
    follow_tail(&mut origin, &mut consumer, None).await;
}

async fn follow_tail(origin: &mut Processor, consumer: &mut Processor, block: Option<Vec<u8>>) {
    use quai_node::{divergence::Detector, metrics::Metrics, peers, tip};
    use quai_rpc::view::ChainView;
    let start = consumer.zone_head().unwrap().1;
    let expected = origin.zone_head().unwrap();
    let target = expected.1;
    let (provider, addr) = local_peer().await;
    register(&provider, origin, false);
    let (client, _) = local_peer().await;
    client.dial(addr).await.unwrap();
    until(|| client.verified_peers().contains(&provider.id)).await;

    let metrics = Arc::new(Metrics::new(start));
    metrics.set_peers(Arc::new(peers::Status::default()));
    let (send, gossip) = std::sync::mpsc::sync_channel(1);
    let announced = block.is_some();
    if let Some(raw) = block {
        send.send(tip::Gossip::Block(raw)).unwrap();
    } else {
        metrics.note_peer_head(target);
    }
    consumer.set_metrics(metrics.clone());
    let (view, _live) = consumer.live_view().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + Duration::from_secs(30);
    let done = stop.clone();
    let monitor = metrics.clone();
    let watch = tokio::spawn(async move {
        while monitor.head.load(Ordering::Relaxed) < target && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        done.store(true, Ordering::Relaxed);
    });
    let stats = tokio::task::block_in_place(|| {
        tip::follow(
            consumer,
            &tokio::runtime::Handle::current(),
            client,
            gossip,
            &stop,
            &LOG,
            &mut Detector::new(None, None, LOG),
            Some(metrics.clone()),
            Arc::new(tip::GossipStats::default()),
            &tip::CatchUp {
                genesis: chain().genesis_hash(),
                margin: 64,
                max_peers: 1,
            },
        )
        .unwrap()
    });
    watch.await.unwrap();
    let served = provider.stats().await.unwrap().served;
    eprintln!(
        "Handoff {start} through {}, announced {announced}, requests {}, replies {}, limited {}",
        metrics.head.load(Ordering::Relaxed),
        served.0,
        served.1,
        served.2
    );
    if announced {
        assert_eq!(stats.fetched, target - start - 1);
    } else {
        assert_eq!(
            served.2, 0,
            "tail requests exceeded the provider's allowance"
        );
    }
    assert_eq!(metrics.head.load(Ordering::Relaxed), target);
    assert_eq!(view.head(), target);
    assert_eq!(consumer.tip().unwrap().head(), expected);
    assert_eq!(origin.heads(), consumer.heads());
    assert_eq!(stats.accepted, target - start);
    assert_eq!(stats.rejected, 0);
    assert_eq!(stats.reorgs, 0);
    assert!(consumer.summary().failure.is_none());
    eprintln!("Handoff {start} to {target} matched all three heads and RPC");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn tip_handoff_finishes_a_partial_batch_without_gossip() {
    quiet_handoff(&export(), 4, 8).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn tip_handoff_from_genesis_uses_all_three_contexts() {
    quiet_handoff(&export(), 0, 8).await;
}

#[test]
fn tip_handoff_publishes_the_base_before_the_next_announcement() {
    use quai_rpc::view::ChainView;
    let dir = Temp::new();
    let mut consumer = open(&dir.0, None);
    let (view, _live) = consumer.live_view().unwrap();
    replay(&mut consumer, 3);
    consumer.enable_tip().unwrap();
    assert_eq!(view.head(), 3);
    assert_eq!(
        consumer.tip().unwrap().base(),
        consumer.zone_head().unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a local Colosseum export through height 151"]
async fn tip_handoff_crosses_the_bulk_margin_without_gossip() {
    let path = PathBuf::from(std::env::var_os("QUAI_TIP_EXPORT").unwrap());
    quiet_handoff(&path, 48, 151).await;
}

/// Opening a second stream against the same exhausted provider is not a
/// replacement for admitting another connected peer when a slot opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn connected_reserve_takes_over_after_the_active_source_disconnects() {
    let (initial, reserve) = (Temp::new(), Temp::new());
    let (mut a, mut b) = (open(&initial.0, None), open(&reserve.0, None));
    replay(&mut a, 4);
    replay(&mut b, 8);
    let (first, addr_a) = local_peer().await;
    let (second, addr_b) = local_peer().await;
    let (client, _) = local_peer().await;
    register(&first, &mut a, false);
    register(&second, &mut b, false);
    client.dial(addr_a).await.unwrap();
    until(|| client.verified_peers().contains(&first.id)).await;
    let source = single_source(&client, vec![]);
    let status = source.status();
    until(|| status.head.load(Ordering::Relaxed) == 4).await;
    client.dial(addr_b).await.unwrap();
    until(|| client.verified_peers().contains(&second.id)).await;
    // Let the source poller observe the reserve while its only slot is full.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(status.head.load(Ordering::Relaxed), 4);
    assert_eq!(status.peers.load(Ordering::Relaxed), 1);
    let lost = first.id;
    drop(first);
    until(|| !client.is_connected(&lost)).await;
    until(|| status.head.load(Ordering::Relaxed) == 8).await;
    assert_eq!(status.peers.load(Ordering::Relaxed), 1);
    drop((source, client, second));
    a.finish(&LOG).unwrap();
    b.finish(&LOG).unwrap();
}

/// A private receiver gets no DHT discoveries. It must reconnect to its
/// configured address after the only provider restarts at a newer height.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn configured_peer_is_reprobed_after_restarting_with_the_same_identity() {
    let key = identity::Keypair::generate_ed25519();
    let (first, mut addr) = listen_peer(key.clone(), "/ip4/127.0.0.1/tcp/0".parse().unwrap()).await;
    let id = first.id;
    let (client, _) = local_peer().await;
    let (initial, later) = (Temp::new(), Temp::new());
    let (mut a, mut b) = (open(&initial.0, None), open(&later.0, None));
    replay(&mut a, 4);
    replay(&mut b, 8);
    register(&first, &mut a, false);
    let source = single_source(&client, vec![addr.clone()]);
    let status = source.status();
    until(|| status.head.load(Ordering::Relaxed) == 4).await;
    drop(first);
    until(|| !client.is_connected(&id) && status.peers.load(Ordering::Relaxed) == 0).await;
    addr.pop().unwrap();
    let (again, _) = listen_peer(key, addr).await;
    register(&again, &mut b, false);
    until(|| status.head.load(Ordering::Relaxed) == 8).await;
    assert!(client.verified_peers().contains(&id));
    assert_eq!(status.peers.load(Ordering::Relaxed), 1);
    drop((source, client, again));
    a.finish(&LOG).unwrap();
    b.finish(&LOG).unwrap();
}

struct Receiver(std::process::Child);

impl Drop for Receiver {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

impl Receiver {
    async fn finish(mut self, timeout: u64) {
        let deadline = Instant::now() + Duration::from_secs(timeout);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "receiver exited with {status}");
                break;
            }
            assert!(Instant::now() < deadline, "receiver timed out");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn start_receiver(address: &Multiaddr, pin: Hash, end: u64, dest: &Path) -> Receiver {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_quai-node"))
        .env_remove("QUAI_PEER_STATE_FIXTURE")
        .env_remove("QUAI_PEER_STATE_TAIL")
        .args([
            "run",
            "--network",
            "colosseum",
            "--no-public",
            "--peer",
            &address.to_string(),
            "--max-peers",
            "1",
            "--no-gossip",
            "--margin",
            "0",
            "--compact",
            "--rpc-listen",
            "off",
            "--ipc-path",
            "off",
            "--metrics-listen",
            "off",
            "--jobs",
            "2",
            "--to",
            &end.to_string(),
            "--state-bootstrap",
            &quai_primitives::encode_hex(&pin),
            "--datadir",
        ])
        .arg(dest)
        .stdin(std::process::Stdio::null())
        .spawn()
        .unwrap();
    Receiver(child)
}

async fn run_receiver(address: &Multiaddr, pin: Hash, end: u64, dest: &Path, timeout: u64) {
    start_receiver(address, pin, end, dest)
        .finish(timeout)
        .await;
}

/// The CLI process connects out to the only listening peer. After it joins
/// it must answer back on the same connection, with no public RPC, inbound
/// listener, explicit serving switch or specially registered peer identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn newly_joined_cli_serves_another_receiver_while_catching_up() {
    let (original, joining, last) = (Temp::new(), Temp::new(), Temp::new());
    let mut p = open(&original.0, None);
    replay(&mut p, 4);
    p.finish(&LOG).unwrap();
    let pivot = peer_state::local_pin(&chain(), &original.0).unwrap();
    let mut p = open(&original.0, None);
    let (node, addr) = local_peer().await;
    let (provider, store) = provider_store(&mut p, false);
    let flaky = Arc::new(LoseProbe {
        store,
        lost: AtomicBool::new(false),
    });
    node.serve_from(flaky.clone());
    let cli = start_receiver(&addr, pivot.pin, 8, &joining.0);
    let stop = Arc::new(AtomicBool::new(false));
    let offers = peer_state::discover(
        &node,
        Search::Exact(pivot.pin),
        1,
        Duration::from_secs(240),
        &stop,
    )
    .await
    .unwrap();
    assert_eq!(offers.len(), 1, "the new CLI did not offer its checkpoint");
    let (provider_id, relayed) = offers[0];
    assert_ne!(provider_id, node.id);
    assert_eq!(relayed, pivot);
    let served = provider.served.load(Ordering::Relaxed);
    assert!(served > 0);
    let pool = peer_state::PeerPool::new(
        node.clone(),
        chain().location(),
        vec![provider_id],
        stop.clone(),
    );
    let stats = peer_state::install(chain(), &last.0, pivot.pin, &pool, caches(), &stop, &LOG)
        .await
        .unwrap();
    assert!(stats.total_bytes > 0);
    assert_eq!(served, provider.served.load(Ordering::Relaxed));
    compare(&latest(&original.0), &latest(&last.0));
    assert_eq!(latest(&last.0).peer_anchor.unwrap().pin, pivot.pin);
    // Only now make the next blocks available to the CLI.
    replay(&mut p, 8);
    cli.finish(240).await;
    assert!(flaky.lost.load(Ordering::Relaxed));
    compare(&latest(&original.0), &latest(&joining.0));
    assert_clean_shutdown(&joining.0);
    assert_eq!(open(&joining.0, Some(pivot.pin)).start(), 8);
    p.finish(&LOG).unwrap();
}

/// Optional larger regression with a local Compact Full fixture. Only the
/// four named public-chain files are copied. All database recovery, rollback,
/// index construction and transfer happen under temporary directories.
/// No wallet, node key or remote network is used.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires QUAI_PEER_STATE_FIXTURE pointing at an offline Colosseum data copy with a retained tail"]
async fn local_colosseum_checkpoint_and_retained_tail() {
    colosseum_fixture(Delivery::Library).await;
}

/// The reference reads retained records from disk. The new process has no
/// fixture, no copy of the tail and no public network. It must find the
/// checkpoint, fetch the state and obtain every subsequent block by P2P.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires QUAI_PEER_STATE_FIXTURE with retained Colosseum blocks"]
async fn local_colosseum_cli_from_compact_peer() {
    colosseum_fixture(Delivery::Cli).await;
}

/// Only the final block is announced. Its ancestors span several fetch
/// budgets. No additional gossip is sent to restart a dropped walk.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a retained Colosseum checkpoint with 103 post-KawPoW blocks"]
async fn local_colosseum_single_announcement_reaches_head() {
    colosseum_fixture(Delivery::Gossip).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires a retained Colosseum checkpoint with 103 post-KawPoW blocks"]
async fn local_colosseum_quiet_handoff_reaches_head() {
    colosseum_fixture(Delivery::Quiet).await;
}

enum Delivery {
    Library,
    Cli,
    Gossip,
    Quiet,
}

async fn colosseum_fixture(delivery: Delivery) {
    let cli = matches!(delivery, Delivery::Cli);
    let follow = matches!(delivery, Delivery::Gossip | Delivery::Quiet);
    use quai_node::{
        blockstore::{self, BlockStore},
        processor::{BlockSource, Next, SourceError},
        qex::{Context, Height, RawRecord},
        store,
    };
    #[derive(Clone)]
    struct Tail(std::collections::VecDeque<Height>);
    impl BlockSource for Tail {
        fn next(&mut self) -> Result<Next, SourceError> {
            Ok(self
                .0
                .pop_front()
                .map_or(Next::End, |h| Next::Height(Box::new(h))))
        }
        fn target(&self) -> Option<u64> {
            self.0.back().map(|h| h.zone_height)
        }
        fn receipts(&self) -> bool {
            false
        }
    }
    let fixture = PathBuf::from(std::env::var_os("QUAI_PEER_STATE_FIXTURE").unwrap());
    let cp = latest(&fixture);
    let file = cp.state.as_ref().unwrap().file_height.unwrap_or(cp.height);
    assert!(cp.peer_anchor.is_none() && cp.trusted.is_none() && cp.height > 0);
    assert_eq!(cp.genesis, chain().genesis_hash());
    let src = Temp::new();
    let dest = Temp::new();
    let input = checkpoint_dir(&fixture, &chain(), true);
    let dir = checkpoint_dir(&src.0, &chain(), true);
    let local = checkpoint_dir(&dest.0, &chain(), true);
    if follow {
        fs::create_dir_all(&local).unwrap();
    }
    fs::create_dir_all(&dir).unwrap();
    for path in [
        checkpoint::path(&input, cp.height),
        store::state_path(&input, file),
        input.join("past.redb"),
        blockstore::path(&input),
    ] {
        assert!(path.symlink_metadata().unwrap().is_file());
        fs::copy(&path, dir.join(path.file_name().unwrap())).unwrap();
        if follow {
            fs::copy(&path, local.join(path.file_name().unwrap())).unwrap();
        }
    }
    let mut tail = Tail(Default::default());
    let end;
    {
        let blocks = BlockStore::open(&blockstore::path(&dir), true).unwrap();
        let reader = blocks.reader().unwrap();
        let head = reader.head().unwrap().0;
        let count = std::env::var("QUAI_PEER_STATE_TAIL")
            .ok()
            .map(|n| n.parse::<u64>().unwrap())
            .unwrap_or(128);
        end = head.min(cp.height + if follow { 103 } else { count });
        eprintln!(
            "fixture block store {:?}..{head}, checkpoint {}, test through {end}",
            reader.base(),
            cp.height
        );
        assert!(
            end > cp.height,
            "capture a fixture with blocks after the checkpoint"
        );
        for n in cp.height..=end {
            let hash = reader.hash_at(n).unwrap().unwrap();
            let zone = reader.block(&hash).unwrap().unwrap();
            let mut records = [None, None, None];
            for c in zone.order..2 {
                let block = reader.dominant(c, &hash).unwrap().unwrap();
                let number = quai_consensus::history::Record::decode(&block)
                    .unwrap()
                    .number(c as usize)
                    .unwrap();
                records[c as usize] = Some(RawRecord {
                    context: Context::from_u8(c).unwrap(),
                    number,
                    hash,
                    block,
                    receipts: vec![],
                });
            }
            records[2] = Some(RawRecord {
                context: Context::Zone,
                number: n,
                hash,
                block: zone.block,
                receipts: vec![],
            });
            tail.0.push_back(Height {
                zone_height: n,
                records,
            });
        }
    }
    if follow {
        assert_eq!(end - cp.height, 103);
        let mut cfg = settings(&src.0);
        cfg.checkpoint_every = 2_000;
        cfg.commit_every = 500;
        let mut origin =
            Processor::open(chain(), cfg.clone(), Some(caches()), Instant::now()).unwrap();
        cfg.datadir = Some(dest.0.clone());
        let mut consumer = Processor::open(chain(), cfg, Some(caches()), Instant::now()).unwrap();
        let mut pivot = Tail([tail.0.front().unwrap().clone()].into());
        consumer.run(&mut pivot, &LOG).unwrap();
        assert_eq!(consumer.zone_head(), Some((cp.block, cp.height)));
        let announced = matches!(delivery, Delivery::Gossip)
            .then(|| tail.0.back().unwrap().zone().block.clone());
        origin.run(&mut tail, &LOG).unwrap();
        assert_eq!(origin.summary().highest_passed, Some(end));
        follow_tail(&mut origin, &mut consumer, announced).await;
        let summary = consumer.finish(&LOG).unwrap();
        assert_eq!(summary.checkpoint, Some(cp.height));
        assert_eq!(latest(&dest.0).block, cp.block);
        return;
    }
    // The original writer may have committed a later version to the same
    // database before it saved its next checkpoint. Capture that result
    // before either test processor opens and rolls back to the pivot.
    // Only the reference process can see this extra independent record.
    let profile = store::profile(&cp.environment, &cp.genesis);
    let captured = {
        let db = quai_store::state_db::StateDatabase::open(&store::state_path(&dir, file), profile)
            .unwrap();
        let snapshot = db.snapshot(None).unwrap();
        let meta = snapshot.metadata().unwrap();
        let fields = meta.strip_prefix(b"quai-node-replay-version-1\n").unwrap();
        assert_eq!(fields.len(), 8 + 32 + 32);
        let height = u64::from_be_bytes(fields[..8].try_into().unwrap());
        if height == end {
            let block = tail.0.back().unwrap().zone().hash;
            let digest = quai_execution::state_store::snapshot_digest(&snapshot).unwrap();
            assert_eq!(fields[8..40], block);
            assert_eq!(fields[40..], digest);
            let roots = quai_execution::state_store::TreeRoots::read(&snapshot);
            eprintln!(
                "original pre-replay state at {end}, digest {}",
                quai_primitives::encode_hex(&digest)
            );
            Some((meta, block, digest, roots))
        } else {
            None
        }
    };
    let processor = |path: &Path, pin| {
        let mut cfg = settings(path);
        cfg.checkpoint_every = 2000;
        cfg.commit_every = 1000;
        if cli && path == src.0 {
            // Retain exactly the advertised base and the requested tail.
            // The source already pruned the prefix before the base.
            cfg.prune_blocks = Some(end - cp.height);
        }
        Processor::open_with_pin(chain(), cfg, Some(caches()), Instant::now(), pin).unwrap()
    };
    let mut origin = processor(&src.0, None);
    assert_eq!(origin.start(), cp.height);
    let service = origin.enable_state_service().unwrap();
    let expected = offer(&service);
    assert_eq!((expected.block, expected.height), (cp.block, cp.height));
    drop((service, origin));
    // A fresh open of the now cleanly closed, fully local fixture can
    // independently derive the same content hash without using discovery.
    assert_eq!(peer_state::local_pin(&chain(), &src.0).unwrap(), expected);
    let mut origin = processor(&src.0, None);
    let (server, addr) = local_peer().await;
    let provider = register(&server, &mut origin, false);
    if cli {
        assert_eq!(offer(&provider.state), expected);
        eprintln!("reference executing through {end} before CLI import");
        origin.run(&mut tail, &LOG).unwrap();
        let summary = origin.finish(&LOG).unwrap();
        assert!(summary.failure.is_none(), "{:?}", summary.failure);
        assert_eq!(summary.highest_passed, Some(end));
        assert_eq!(summary.run_heights, end - cp.height);
        assert_eq!(
            provider.state.offer(Some(expected.pin)),
            Status::Ready(expected)
        );
        eprintln!(
            "fresh CLI receiver fetching checkpoint {} and tail through {end}",
            cp.height
        );
        run_receiver(&addr, expected.pin, end, &dest.0, 7200).await;
        assert!(provider.served.load(Ordering::Relaxed) > 0);
        drop((server, provider));
        assert_clean_shutdown(&dest.0);
        let result = latest(&dest.0);
        assert_eq!(result.height, end);
        assert_eq!(result.counters.state_blocks, end - cp.height);
        assert_eq!(result.peer_anchor.unwrap().pin, expected.pin);
    } else {
        let (client, _) = local_peer().await;
        client.dial(addr).await.unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let offers = peer_state::discover(
            &client,
            Search::Exact(expected.pin),
            1,
            Duration::from_secs(120),
            &stop,
        )
        .await
        .unwrap();
        assert_eq!(offers, vec![(server.id, expected)]);
        let source = peer_state::PeerPool::new(
            client.clone(),
            chain().location(),
            vec![server.id],
            stop.clone(),
        );
        let stats = peer_state::install(
            chain(),
            &dest.0,
            expected.pin,
            &source,
            caches(),
            &stop,
            &LOG,
        )
        .await
        .unwrap();
        eprintln!(
            "real checkpoint {}, anchor {}, verified {stats:?}",
            cp.height,
            quai_primitives::encode_hex(&expected.pin)
        );
        assert!(stats.total_bytes > 0 && stats.account_nodes > 0 && stats.auxiliary_nodes > 0);
        compare(&cp, &latest(&dest.0));
        drop((source, client, server, provider));
        eprintln!("building wallet indices from verified Qi membership");
        let mut joined = processor(&dest.0, Some(expected.pin));
        for (role, p) in [("reference", &mut origin), ("receiver", &mut joined)] {
            eprintln!("{role} executing through {end}");
            p.run(&mut tail.clone(), &LOG).unwrap();
            assert!(p.summary().failure.is_none(), "{:?}", p.summary().failure);
            assert_eq!(p.summary().highest_passed, Some(end));
            assert_eq!(p.summary().run_heights, end - cp.height);
        }
        assert_eq!(origin.heads(), joined.heads());
        assert!(origin.finish(&LOG).unwrap().failure.is_none());
        let summary = joined.finish(&LOG).unwrap();
        assert!(summary.failure.is_none());
        assert_eq!(summary.state_blocks, Some(end - cp.height));
    }
    let result = latest(&dest.0);
    compare(&latest(&src.0), &result);
    let commitment = result.state.unwrap();
    if let Some((meta, block, digest, roots)) = captured {
        assert_eq!(result.block, block);
        assert_eq!(commitment.digest, digest);
        let path = store::state_path(
            &checkpoint_dir(&dest.0, &chain(), true),
            commitment.file_height.unwrap_or(end),
        );
        let version = quai_store::state_db::StateDatabase::read_version(
            &path,
            profile,
            commitment.version,
            &meta,
        )
        .unwrap();
        for (name, expected) in quai_execution::state_store::TREES.into_iter().zip(roots.0) {
            let actual = version
                .roots
                .get(name)
                .copied()
                .unwrap_or_else(quai_primitives::mpt::empty_root);
            assert_eq!(
                actual,
                expected,
                "original execution tree {}",
                String::from_utf8_lossy(name)
            );
        }
        eprintln!("matched original committed block, metadata and all ten pre-replay execution roots at {end}");
    }
    eprintln!("matched reference at {end}, {} new blocks, state digest {}, accounts {}, Qi consensus count {}",
        end-cp.height,quai_primitives::encode_hex(&commitment.digest),commitment.accounts,commitment.utxo_count);
    let reference_index = wallet_index(&src.0, false);
    let rebuilt_index = wallet_index(&dest.0, true);
    eprintln!(
        "Qi index sizes (outputs, address entries), reference {:?}, receiver {:?}",
        (reference_index.0, reference_index.1),
        (rebuilt_index.0, rebuilt_index.1)
    );
    assert!(rebuilt_index.0 > 0);
    assert_eq!(rebuilt_index.0, rebuilt_index.1);
    assert_eq!(
        reference_index, rebuilt_index,
        "Qi index differs from independent replay"
    );
    assert_eq!(processor(&dest.0, Some(expected.pin)).start(), end);
}

/// A writable open can silently repair a dirty file. Verify the process
/// released the final reader of each database before any such open.
fn assert_clean_shutdown(dir: &Path) {
    let cp = latest(dir);
    let state = cp.state.unwrap();
    let dir = checkpoint_dir(dir, &chain(), true);
    for file in [
        quai_node::blockstore::path(&dir),
        dir.join("past.redb"),
        quai_node::store::state_path(&dir, state.file_height.unwrap_or(cp.height)),
    ] {
        redb::ReadOnlyDatabase::open(&file)
            .unwrap_or_else(|e| panic!("unclean CLI shutdown for {}: {e}", file.display()));
    }
}

/// Check both directions of the address index, including every entry before
/// the pivot, without logging wallet addresses or loading all rows into RAM.
fn wallet_index(datadir: &Path, check_membership: bool) -> (u64, u64, Hash, Hash) {
    use quai_node::store;
    use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
    use sha2::{Digest, Sha256};
    let dir = checkpoint_dir(datadir, &chain(), true);
    let path = quai_node::blockstore::path(&dir);
    let db = redb::ReadOnlyDatabase::open(&path)
        .unwrap_or_else(|e| panic!("reading Qi index from {}: {e}", path.display()));
    let read = db.begin_read().unwrap();
    let index = read
        .open_table(TableDefinition::<&[u8], ()>::new("blocks.address.v1"))
        .unwrap();
    let outs = read
        .open_table(TableDefinition::<&[u8], &[u8]>::new("blocks.outpoint.v1"))
        .unwrap();
    if check_membership {
        // Check the two tables against raw leaves independently of the
        // production visitor and index builder. Neither consensus size nor
        // two matching indexes prove that the live outpoints are correct.
        let cp = latest(datadir);
        let state = cp.state.unwrap();
        let profile = store::profile(&cp.environment, &cp.genesis);
        let path = store::state_path(&dir, state.file_height.unwrap_or(cp.height));
        assert!(path.is_file());
        let db = quai_store::state_db::StateDatabase::open_for_import(&path, profile).unwrap();
        let view = db.snapshot(Some(state.version)).unwrap();
        let scan = view
            .scan(b"utxos", usize::MAX, usize::MAX, &mut |key, raw| {
                let (point, body) = raw.split_at(34);
                assert_eq!(key, keccak(point));
                let output = quai_execution::qi::decode_utxo_body(body).unwrap();
                let address = output.address.first20();
                assert!(outs
                    .get(point)
                    .unwrap()
                    .is_some_and(|v| v.value() == address));
                let mut both = [0; 54];
                both[..20].copy_from_slice(&address);
                both[20..].copy_from_slice(point);
                assert!(index.get(both.as_slice()).unwrap().is_some());
                Ok(())
            })
            .unwrap();
        assert_eq!(scan.entries as u64, outs.len().unwrap());
        assert_eq!(scan.entries as u64, index.len().unwrap());
        eprintln!(
            "checked both index directions for {} live Qi outputs",
            scan.entries
        );
    }
    let mut a = Sha256::new();
    let mut b = Sha256::new();
    for item in index.iter().unwrap() {
        let (k, _) = item.unwrap();
        assert_eq!(k.value().len(), 54);
        a.update(k.value());
    }
    for item in outs.iter().unwrap() {
        let (k, v) = item.unwrap();
        assert_eq!((k.value().len(), v.value().len()), (34, 20));
        b.update(k.value());
        b.update(v.value());
    }
    (
        outs.len().unwrap(),
        index.len().unwrap(),
        a.finalize().into(),
        b.finalize().into(),
    )
}
