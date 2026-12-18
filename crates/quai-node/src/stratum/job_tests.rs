use super::*;
use crate::light::{LightHeaderStore, LightView};
use crate::log::Level;
use crate::miner::MinerConfig;
use crate::spec::Chain;
use quai_consensus::pow::SharedCaches;

fn server() -> Arc<StratumServer> {
    server_with_caches(Arc::new(SharedCaches::new(2).unwrap()))
}

fn server_with_caches(caches: Arc<SharedCaches>) -> Arc<StratumServer> {
    let chain = Chain::for_environment("local").unwrap();
    let store = LightHeaderStore::in_memory(chain.clone(), 128).unwrap();
    let view = LightView::new(store, caches.clone(), None);
    let miner = Miner::new(
        chain,
        view,
        caches,
        MinerConfig {
            enabled: true,
            ..Default::default()
        },
    );
    StratumServer::new(
        StratumConfig::default(),
        miner,
        Arc::new(AtomicBool::new(false)),
        Log::new(Level::Error),
    )
}

fn job(server: &StratumServer, algo: Algo) -> StratumJob {
    let (pending, bytes) = server
        .miner
        .prepare_pending(algo.pow_id(), None, &[], None)
        .unwrap();
    StratumServer::build_stratum_job(&pending, bytes, algo, server.miner.aux_schedule()).unwrap()
}

#[test]
fn difficulty_one_targets_and_fractional_difficulties() {
    // KawpowDiff1 from go-quai v0.57.0 stratum/kawpow.go.
    for (algo, reference) in [
        (
            Algo::Kawpow,
            "00000000ff000000000000000000000000000000000000000000000000000000",
        ),
        (
            Algo::Sha256,
            "00000000ffff0000000000000000000000000000000000000000000000000000",
        ),
        (
            Algo::Scrypt,
            "0000ffff00000000000000000000000000000000000000000000000000000000",
        ),
    ] {
        let one = algo.diff_to_target(1.0);
        assert_eq!(target_to_hex(one), reference);
        assert_eq!(algo.diff_to_target(0.5), one.shl_vartime(1));
        assert_eq!(algo.diff_to_target(2.0), one.shr_vartime(1));
        assert_eq!(algo.diff_to_target(f64::MIN_POSITIVE), U256::MAX);
        assert_eq!(algo.diff_to_target(f64::MAX), U256::ZERO);
        assert_eq!(algo.diff_to_target(f64::NAN), U256::ZERO);
    }
    assert!(Algo::Sha256.diff_to_target(1e-9) < U256::MAX);
}

#[test]
fn difficulty_and_notify_queue_together_and_prior_jobs_keep_their_target() {
    let server = server();
    let (tx, mut rx) = mpsc::channel(1);
    let mut s = Session::new(1, Algo::Sha256, String::new(), true, tx);
    let work = job(&server, s.algo);
    s.vardiff = work.network_difficulty * 10.0;
    server.dispatch_job(&mut s, &work);
    let previous = s.last_job().unwrap().clone();
    assert_eq!(previous.share_target, work.network_target);
    assert_eq!(s.last_sent_diff, work.network_difficulty);
    s.miner_difficulty = Some(1.0);
    server.dispatch_job(&mut s, &work);
    assert_eq!(s.jobs.len(), 1);
    assert_eq!(s.last_sent_diff, work.network_difficulty);
    let batch = rx.try_recv().unwrap();
    assert_eq!(batch.lines().count(), 2);
    server.dispatch_job(&mut s, &work);
    assert_eq!(s.jobs.len(), 2);
    assert_eq!(s.jobs[&previous.id].share_target, work.network_target);
    assert_eq!(
        s.last_job().unwrap().share_target,
        s.algo.diff_to_target(1.0)
    );
    assert_eq!(rx.try_recv().unwrap().lines().count(), 2);
    server.dispatch_job(&mut s, &work);
    assert!(rx.try_recv().is_err());
    assert_eq!(s.jobs.len(), 2);
}

#[test]
fn retarget_uses_difficulty_at_issue_across_a_change() {
    let (tx, _rx) = mpsc::channel(1);
    let mut s = Session::new(1, Algo::Sha256, String::new(), true, tx);
    let start = Instant::now();
    let current = s.vardiff;
    // Every interval is 30 s, but six of the nine completed intervals
    // returned shares for an older job at a quarter of the difficulty.
    for i in 0..10 {
        let diff = if (1..=6).contains(&i) {
            current / 4.0
        } else {
            current
        };
        let changed = s.maybe_adjust_vardiff(start + Duration::from_secs(30 * i), diff);
        assert_eq!(changed, i == 9);
    }
    assert_eq!(s.vardiff, current / 2.0);
}

#[tokio::test]
async fn a_worker_waiting_for_its_first_job_does_not_time_out_during_sync() {
    let server = server();
    let (tx, mut rx) = mpsc::channel(1);
    let mut s = Session::new(1, Algo::Sha256, String::new(), true, tx);
    s.authorized = true;
    s.last_share_time = Instant::now() - LIVENESS_TIMEOUT;
    let close = s.disconnect.clone();
    let session = Arc::new(Mutex::new(s));
    server.sessions.lock().unwrap().insert(1, session.clone());
    server.check_stale_and_vardiff().await;
    assert!(rx.try_recv().unwrap().contains("mining.notify"));
    {
        let mut s = session.lock().unwrap();
        assert!(!s.waiting_for_work);
        assert!(s.last_share_time.elapsed() < LIVENESS_TIMEOUT);
        s.last_share_time = Instant::now() - LIVENESS_TIMEOUT;
    }
    server.check_stale_and_vardiff().await;
    tokio::time::timeout(Duration::from_secs(1), close.notified())
        .await
        .unwrap();
}

#[test]
fn submitted_proof_is_bound_to_issued_work_and_its_difficulty() {
    let server = server();
    for algo in [Algo::Sha256, Algo::Scrypt] {
        let work = job(&server, algo);
        let params = json!([
            "test",
            "1",
            "12345678",
            format!("{:08x}", work.ntime + 1),
            "00000001"
        ]);
        let mut raw =
            StratumServer::rebuild_sha_scrypt(&work, &[0; 4], false, 0, params.as_array().unwrap())
                .unwrap();
        let submit = |bytes: &[u8], target| {
            server
                .miner
                .submit_stratum(bytes, algo.pow_id(), &work.pending, target, false)
        };
        assert!(matches!(
            submit(&raw, U256::ZERO),
            Ok(DonorResult::LowDifficulty)
        ));
        assert!(matches!(
            submit(&raw, U256::MAX),
            Ok(DonorResult::Qualified(_))
        ));
        raw[4] ^= 1;
        assert!(submit(&raw, U256::MAX).is_err(), "donor parent change");
        raw[4] ^= 1;
        raw[36] ^= 1;
        assert!(submit(&raw, U256::MAX).is_err(), "donor Merkle root change");
    }
}

#[test]
fn kawpow_submit_checks_the_mix_and_inclusive_pool_target() {
    let caches = Arc::new(SharedCaches::new(2).unwrap());
    let server = server_with_caches(caches.clone());
    let work = job(&server, Algo::Kawpow);
    let height = u64::from(work.donor_height);
    let nonce = 0x0123_4567_89ab_cdef;
    let (mut mix, hash) = caches
        .get(quai_consensus::pow::Algorithm::Kawpow, height)
        .unwrap()
        .compute(work.kawpow_seal, nonce, height)
        .unwrap();
    mix.reverse();
    let params = json!([
        "test",
        "1",
        format!("{nonce:016x}"),
        work.kawpow_seal_rev_hex,
        hex_plain(&mix)
    ]);
    let mut raw = StratumServer::rebuild_kawpow(&work, params.as_array().unwrap()).unwrap();
    let submit = |bytes: &[u8], target| {
        server
            .miner
            .submit_stratum(bytes, POW_KAWPOW, &work.pending, target, false)
    };
    let target = U256::from_be_bytes(hash);
    assert!(matches!(
        submit(&raw, target),
        Ok(DonorResult::PoolOnly | DonorResult::Qualified(_))
    ));
    assert!(matches!(
        submit(&raw, target.wrapping_sub(&U256::ONE)),
        Ok(DonorResult::LowDifficulty)
    ));
    raw[88] ^= 1;
    assert!(matches!(submit(&raw, U256::MAX), Err(ref e) if e.contains("mix hash")));
}
