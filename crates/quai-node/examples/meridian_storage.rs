//! Local-only sample of archive and full file sizes. No peers, wallet or RPC.
use quai_consensus::pow::SharedCaches;
use quai_node::log::{Level, Log};
use quai_node::processor::{Processor, Settings};
use quai_node::qex::{ExportReader, Manifest};
use quai_node::replay;
use quai_node::spec::Chain;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn main() {
    let source = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("local Colosseum QEX1 export"),
    );
    let caches = Arc::new(SharedCaches::new(2).unwrap());
    let chain = Chain::for_environment("colosseum").unwrap();
    let log = Log::new(Level::Warn);
    let temp = std::env::temp_dir().join(format!("meridian-sizing-{}", std::process::id()));
    std::fs::create_dir(&temp).unwrap();
    for archive in [false, true] {
        let data = temp.join(if archive { "archive" } else { "full" });
        let mut p = Processor::open(
            chain.clone(),
            Settings {
                jobs: 4,
                progress: Duration::from_secs(3600),
                state: true,
                datadir: Some(data.clone()),
                resume: false,
                checkpoint_every: 10_000,
                commit_every: 256,
                store: true,
                shadow: false,
                archive,
                index_address_utxos: false,
                prune_blocks: None,
                keep_checkpoints: 2,
            },
            Some(caches.clone()),
            Instant::now(),
        )
        .unwrap();
        let (view, _live) = p.live_view().unwrap();
        let reader = ExportReader::starting_at(
            &source,
            Manifest::load(&source).unwrap(),
            p.start(),
            Some(4096),
        );
        p.run(&mut replay::ExportSource::new(reader), &log).unwrap();
        let summary = p.finish(&log).unwrap();
        assert_eq!(summary.failure, None, "{}", summary.line());
        assert_eq!(summary.checkpoint, Some(4096));
        drop((view, _live));
        let disk = quai_node::store::datadir_disk_usage(&data, "colosseum", &chain.genesis_hash());
        println!("archive={archive}, heights 0-4096, {disk:?}");
    }
    std::fs::remove_dir_all(&temp).unwrap();
}
