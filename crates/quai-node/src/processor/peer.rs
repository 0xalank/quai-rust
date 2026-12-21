//! Verify portable history using the same consensus routines as live blocks.
use super::*;

/// Check the portable checkpoint before downloading its state. The pin covers
/// the missing prefix. Recompute binding and PoW for every retained header,
/// verify contiguous context links, then reuse the local window, controller
/// and header-root checks. No peer-provided proof memo is accepted.
pub(crate) fn verify_peer_window(
    chain: Arc<Chain>,
    cp: &Checkpoint,
    caches: Arc<SharedCaches>,
    stop: &AtomicBool,
) -> Result<(), String> {
    if cp.environment != chain.spec().environment
        || cp.genesis != chain.genesis_hash()
        || cp.trusted.is_some()
        || cp.peer_anchor.is_some()
        || cp.prime.is_none()
        || cp.height == 0
        || cp.counters != checkpoint::Counters::default()
        || cp.prime_views.len() > crate::window::PRIME_VIEWS
        || cp.orders.len() > state::KEEP
        || cp.orders.iter().any(|(_, order)| *order > 2)
    {
        return Err("invalid peer checkpoint profile, history or origin".into());
    }
    let state = cp.state.as_ref().ok_or("peer checkpoint has no state")?;
    if state.file_height.is_some() || state.version != [0; 32] {
        return Err("peer checkpoint contains a local file or version".into());
    }
    let prime = cp.prime.as_ref().ok_or("missing peer prime controller")?;
    if state.confirmations.len() > state::KEEP + 1 || prime.rollups.len() > state::KEEP {
        return Err("invalid peer checkpoint history length".into());
    }
    let mut checker = Checker::new(chain, caches, false, None);
    checker.restore(cp, Vec::new())?;
    let mut verify = |raw: &[u8]| -> Result<Record, String> {
        if stop.load(Ordering::Relaxed) {
            return Err("peer checkpoint verification stopped".into());
        }
        let record = Record::decode(raw).map_err(|e| describe(&e))?;
        if record.id() != cp.genesis {
            record.verify_binding().map_err(|e| describe(&e))?;
            checker
                .verifier
                .verify_header_proof(record.header())
                .map_err(|e| format!("peer checkpoint proof: {}", describe(&e)))?;
        }
        Ok(record)
    };
    for (context, window) in cp.windows.iter().enumerate() {
        if window.len() > crate::window::KEEP[context] {
            return Err("oversized peer checkpoint window".into());
        }
        let mut previous = None;
        for (raw, _) in window {
            let r = verify(raw)?;
            let height = r.number(context).map_err(|e| describe(&e))?;
            let parent = r.parent(context).map_err(|e| describe(&e))?;
            if height == 0
                || r.id() == cp.genesis
                || (height == 1 && parent != cp.genesis)
                || previous.is_some_and(|p| p != (parent, height - 1))
            {
                return Err("disconnected peer checkpoint window".into());
            }
            previous = Some((r.id(), height));
        }
    }
    for raw in &cp.prime_views {
        verify(raw)?;
    }
    verify_peer_context(&mut checker, cp, stop)
        .map_err(|e| format!("peer checkpoint context: {}", describe(&e)))?;
    if checker.head_roots()? != (state.evm, state.etx, state.utxo, state.accounts) {
        return Err("peer state roots differ from checkpoint header".into());
    }
    verify_etxs(&checker, cp).map_err(|e| format!("peer checkpoint ETXs: {}", describe(&e)))?;
    Ok(())
}

/// The pin supplies the first retained parent. Recompute order, manifest
/// links and zone cumulative work wherever the needed ancestry is present.
/// At the pivot require all coincident contexts and the full append checks.
fn verify_peer_context(
    checker: &mut Checker,
    cp: &Checkpoint,
    stop: &AtomicBool,
) -> Result<(), Error> {
    use quai_consensus::validation;
    let zone_profile = checker.chain.zone_profile();
    for (ctx, rows) in cp.windows.iter().enumerate() {
        for (i, (bytes, _)) in rows.iter().enumerate() {
            if stop.load(Ordering::Relaxed) {
                return Err(Error::Unavailable("peer verification stopped"));
            }
            let r = Record::decode(bytes)?;
            let place =
                placement::verify_placement(&mut checker.verifier, &r, &checker.profiles[ctx])?;
            if place.order as usize > ctx
                || (ctx == 2 && checker.orders.get(&r.id()) != Some(&place.order))
            {
                return Err(Error::Invalid("checkpoint block order"));
            }
            if i == 0 && r.number(ctx)? > 1 {
                continue;
            }
            placement::check_append_commitments(&checker.indexes[ctx], &r, ctx)?;
            if ctx != 2 {
                continue;
            }
            let parent = checker.histories[2].get(&r.parent(2)?)?;
            // Before the workshare fork a parent's work can depend on
            // ancestors older than the first saved record in this window.
            if parent.prime() < quai_primitives::spec::FORKS.kawpow
                && i <= share_rules::inclusion_depth(parent.prime())
                && r.number(2)? > i as u64 + 1
                && !parent.uncles()?.is_empty()
            {
                continue;
            }
            let metrics = validation::native_parent_metrics(
                &mut checker.verifier,
                &checker.histories[2],
                &parent,
                &zone_profile,
            )?;
            let b = r.object().header().wire();
            let carry = |n| if metrics.order < 2 { Uint::ZERO } else { n };
            if share_rules::uint(&b.parent_entropy[2])? != metrics.total
                || share_rules::uint(&b.parent_delta_entropy[2])? != carry(metrics.delta)
                || share_rules::uint(&b.parent_uncled_delta_entropy[2])?
                    != carry(metrics.uncled_delta)
            {
                return Err(Error::Invalid("checkpoint parent work"));
            }
        }
    }
    let order = *checker
        .orders
        .get(&cp.block)
        .ok_or(Error::Unavailable("checkpoint order"))? as usize;
    let mut claim = [0; 32];
    // Sample after the retained proofs, once for the pivot's coincident headers.
    let now = unix_now();
    for c in order..3 {
        let record = checker.histories[c].get(&cp.block)?;
        if checker.heads[c] != Some((cp.block, record.number(c)?)) {
            return Err(Error::Invalid("checkpoint coincident head"));
        }
        let prepared = placement::prepare_append_components(
            &mut checker.verifier,
            &checker.histories[c],
            &checker.indexes[c],
            &record,
            &checker.profiles[c],
            now,
            c > order,
            claim,
        )?;
        if prepared.next != *checker.indexes[c].get(&cp.block)? {
            return Err(Error::Invalid("checkpoint append snapshot"));
        }
        claim = prepared.previous_dominant;
    }
    let zone = checker.histories[2].get(&cp.block)?;
    let expected =
        confirmation::expected_uncled_entropy(&mut checker.verifier, &checker.histories[2], &zone)?;
    if share_rules::uint(
        zone.object()
            .header()
            .wire()
            .uncled_entropy
            .as_deref()
            .unwrap_or_default(),
    )? != expected
    {
        return Err(Error::Invalid("checkpoint workshare entropy"));
    }
    Ok(())
}

fn check_etxs(bytes: &[u8], txs: &[Transaction]) -> Result<(), Error> {
    if txs.iter().any(|tx| !matches!(tx.kind(), Kind::External(_)))
        || store::encode_tx_list(txs) != bytes
    {
        return Err(Error::Invalid("noncanonical external transactions"));
    }
    Ok(())
}

/// A zone block consumes what its parent confirmed. Check that the inbound
/// list for the first new block really follows from the retained manifests,
/// rather than waiting for a state-root failure on the first execution.
fn verify_etxs(checker: &Checker, cp: &Checkpoint) -> Result<(), Error> {
    use confirmation::Known;
    let mut known = block::MemoryKnown {
        orders: checker.orders.clone(),
        region_rollups: checker.rollups.clone(),
        ..Default::default()
    };
    let state = cp
        .state
        .as_ref()
        .ok_or(Error::Unavailable("checkpoint state"))?;
    for (id, bytes, rollup) in &state.confirmations {
        let txs =
            store::decode_tx_list(bytes).map_err(|_| Error::Invalid("confirmation encoding"))?;
        check_etxs(bytes, &txs)?;
        if rollup.is_some()
            || (*id == cp.genesis && !txs.is_empty())
            || (known.orders.get(id) == Some(&2) && !txs.is_empty())
            || known.confirmed.insert(*id, Arc::new(txs)).is_some()
        {
            return Err(Error::Invalid("checkpoint confirmations"));
        }
    }
    let prime = cp
        .prime
        .as_ref()
        .ok_or(Error::Unavailable("prime section"))?;
    let mut seen = std::collections::HashSet::new();
    for (id, bytes) in &prime.rollups {
        let txs = known.region_rollup(id)?;
        if !seen.insert(*id) || (*id == cp.genesis && !txs.is_empty()) {
            return Err(Error::Invalid("checkpoint region rollups"));
        }
        check_etxs(bytes, &txs)?;
    }
    // Only region-coincident headers commit the rollup in go-quai.
    for (bytes, _) in &cp.windows[1] {
        let region = Record::decode(bytes)?;
        let rollup = known.region_rollup(&region.id())?;
        let root = work::transactions_root(&rollup).map_err(|_| Error::Invalid("rollup root"))?;
        if region
            .object()
            .header()
            .wire()
            .etx_rollup_hash
            .as_ref()
            .map(|h| h.value.as_slice())
            != Some(root.as_slice())
        {
            return Err(Error::Invalid("region rollup commitment"));
        }
    }
    let dominant = prime_outputs(checker, &known, prime)?;
    let order = known.order(&cp.block)?;
    let zone = checker.histories[2].get(&cp.block)?;
    let region = (order <= 1)
        .then(|| checker.histories[1].get(&cp.block))
        .transpose()?;
    let accumulated = if let Some(region) = &region {
        let zone_list = confirmation::accumulated(&checker.histories, &checker.indexes, &zone)?;
        let region_list = confirmation::sub_rollup(&checker.histories, &known, region, 1)?;
        if zone_list != region_list
            || confirmation::cross_prime(&zone_list, checker.chain.location()[0])?
                != *known.region_rollup(&cp.block)?
        {
            return Err(Error::Invalid("pivot region and zone rollup"));
        }
        zone_list
    } else {
        vec![]
    };
    let confirmed = confirmation::confirm(
        &checker.histories,
        &known,
        [None, region.as_deref(), Some(&zone)],
        order,
        &accumulated,
        checker.chain.location(),
        dominant.as_deref(),
    )?;
    if *known.confirmed(&cp.block)? != confirmed {
        return Err(Error::Invalid("pivot confirmed transactions"));
    }
    Ok(())
}

/// Recalculate the current prime inbound list and the controller step that
/// supplies the region. The earlier rate/window history remains pin-bound.
fn prime_outputs(
    checker: &Checker,
    known: &block::MemoryKnown,
    prime: &checkpoint::PrimeSection,
) -> Result<Option<Vec<Transaction>>, Error> {
    use quai_consensus::controllers::WINDOW;
    use quai_primitives::spec::FORKS;
    let controller = checker
        .controller
        .as_ref()
        .ok_or(Error::Unavailable("prime controller"))?;
    let (id, number) = controller.head();
    if prime.rates.len() as u64 != number.saturating_add(1).min(prime_controller::RATES as u64) {
        return Err(Error::Invalid("incomplete prime rate history"));
    }
    let empty = choice_window::Window::empty_at(id, number);
    if number == 0 {
        if prime.inbound.is_some()
            || prime.parent_window.is_some()
            || prime.head_window != empty.encode()
        {
            return Err(Error::Invalid("genesis controller history"));
        }
        return Ok(None);
    }
    let record = checker.histories[0].get(&id)?;
    let parent = checker.histories[0].get(&record.parent(0)?)?;
    let prior = controller
        .parent_window()
        .ok_or(Error::Unavailable("parent choice window"))?;
    if prior.block() != parent.id()
        || prime.parent_window.as_deref() != Some(prior.encode().as_slice())
    {
        return Err(Error::Invalid("parent choice window"));
    }
    let inbound = confirmation::prime_inbound(&checker.histories, known, &record)?;
    check_etxs(
        prime
            .inbound
            .as_deref()
            .ok_or(Error::Unavailable("prime inbound list"))?,
        &inbound,
    )?;
    if number <= FORKS.controller_kick_in {
        if prime.head_window != empty.encode() {
            return Err(Error::Invalid("early prime choice window"));
        }
        return Ok(Some(inbound));
    }
    let old = (number > WINDOW)
        .then(|| controller.rate_at(number - WINDOW))
        .transpose()?;
    let prepared = quai_consensus::prime_forward::prepare_component(
        &record,
        &parent,
        Some(&inbound),
        prior,
        old,
        Some(prime_controller::stored_rate(record.parent(2)?)),
    )?;
    if prime.head_window != prepared.window().encode() {
        return Err(Error::Invalid("prime choice window"));
    }
    Ok(Some(prepared.output().to_vec()))
}

/// A large checkpoint exercises non-empty post-activation controller and
/// cross-chain history absent from the small checked-in QEX fixture. Reads a
/// copy of a checkpoint only, never opens a live database.
#[cfg(test)]
#[test]
#[ignore = "set QUAI_PEER_STATE_FIXTURE to an offline Colosseum checkpoint copy"]
fn local_colosseum_controller_rejects_altered_history() {
    let dir = PathBuf::from(std::env::var_os("QUAI_PEER_STATE_FIXTURE").unwrap());
    let chain = Chain::for_environment("colosseum").unwrap();
    let state = checkpoint_dir(&dir, &chain, true);
    let mut cp = checkpoint::read(&checkpoint::list(&state).unwrap()[0].1).unwrap();
    assert_eq!(cp.genesis, chain.genesis_hash());
    let mut checker = Checker::new(chain, Arc::new(SharedCaches::new(2).unwrap()), false, None);
    checker.restore(&cp, vec![]).unwrap();
    let p = cp.prime.as_ref().unwrap();
    eprintln!(
        "zone {} prime {} rollups {} confirmations {}",
        cp.height,
        p.number,
        p.rollups.len(),
        cp.state.as_ref().unwrap().confirmations.len()
    );
    assert!(p.number > quai_primitives::spec::FORKS.controller_kick_in);
    verify_etxs(&checker, &cp).unwrap();
    let confirmations = &mut cp.state.as_mut().unwrap().confirmations;
    let original = confirmations.pop().unwrap();
    assert_eq!(original.0, cp.block);
    assert!(verify_etxs(&checker, &cp).is_err());
    cp.state.as_mut().unwrap().confirmations.push(original);
    let rollup = cp.prime.as_mut().unwrap().rollups.last_mut().unwrap();
    rollup.1.push(0);
    assert!(verify_etxs(&checker, &cp).is_err());
    cp.prime
        .as_mut()
        .unwrap()
        .rollups
        .last_mut()
        .unwrap()
        .1
        .pop();
    cp.prime.as_mut().unwrap().head_window.push(0);
    assert!(verify_etxs(&checker, &cp).is_err());
    cp.prime.as_mut().unwrap().head_window.pop();
    cp.prime.as_mut().unwrap().inbound = None;
    assert!(verify_etxs(&checker, &cp).is_err());
}
