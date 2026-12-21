//! Standalone chain 1337 for offline wallet and contract testing.
//! No peer input. Network sync never calls this block producer.
use super::*;

impl Processor {
    /// Strictly `--network local` standalone devnet bootstrap: installs genesis
    /// into the block store and, if `dev_fund` is non-empty, seals local block #1
    /// crediting each requested local Quai address with 1,000,000 QUAI.
    /// Refused on every non-local network (`colosseum`, `garden`, `orchard`, `lighthouse`).
    pub(crate) fn bootstrap_local_devnet(
        &mut self,
        dev_fund: &[quai_primitives::transaction::Address],
        log: &Log,
    ) -> Result<(), String> {
        if self.checker.chain.spec().environment != "local" {
            return Err("bootstrap_local_devnet is restricted to --network local".into());
        }
        if self.checker.heads[2].is_some() {
            if !dev_fund.is_empty() {
                return Err(
                    "--dev-fund requires a fresh local directory. Omit it to resume.".into(),
                );
            }
            return Ok(());
        }
        if self.checker.state.is_none() || self.store.is_none() {
            return Err("standalone local chains require state and block storage".into());
        }
        let gen = self.checker.chain.genesis();
        let slot = decode(Height {
            zone_height: 0,
            records: CONTEXTS.map(|context| {
                Some(crate::qex::RawRecord {
                    context,
                    number: 0,
                    hash: gen.id(),
                    block: gen.bytes().to_vec(),
                    receipts: Vec::new(),
                })
            }),
        });
        let genesis = genesis_block(&slot, false, true);
        self.checker
            .genesis(slot)
            .map_err(|e| format!("local genesis {}: {}", e.check, e.actual))?;
        if let Some(store) = self.store.as_mut() {
            store
                .stage(genesis)
                .map_err(io_err("local genesis store"))?;
            store.flush(true).map_err(io_err("local genesis flush"))?;
        }
        self.summary.highest_passed = Some(0);
        self.publish()?;

        if !dev_fund.is_empty() {
            let mut coinbase = [0u8; 20];
            coinbase[0] = self.checker.chain.spec().address_prefix();
            coinbase[19] = 1;
            self.seal_local_block_inner(&[], coinbase, dev_fund, log)?;
        }
        Ok(())
    }

    /// Execute local transactions with the normal VM and project the resulting
    /// block before publishing its receipts. No network receives these blocks.
    pub(crate) fn seal_local_block(
        &mut self,
        candidate_txs: &[Transaction],
        coinbase: quai_primitives::transaction::Address,
        log: &Log,
    ) -> Result<Option<(Hash, u64, usize)>, String> {
        self.seal_local_block_inner(candidate_txs, coinbase, &[], log)
    }

    fn seal_local_block_inner(
        &mut self,
        candidate_txs: &[Transaction],
        coinbase: quai_primitives::transaction::Address,
        prefund_addrs: &[quai_primitives::transaction::Address],
        log: &Log,
    ) -> Result<Option<(Hash, u64, usize)>, String> {
        use crypto_bigint::Encoding as _;
        use prost::Message as _;
        use quai_execution::evm::word::Word;
        use quai_primitives::schema::{
            block::{
                ProtoTransactions, ProtoWorkObject, ProtoWorkObjectBody, ProtoWorkObjectHeader,
                ProtoWorkObjectHeaders,
            },
            common::{ProtoAddress, ProtoHash, ProtoLocation},
        };
        if self.checker.chain.spec().environment != "local" {
            return Err("seal_local_block is restricted to --network local".into());
        }
        let Some((parent_hash, parent_num)) = self.checker.heads[2] else {
            return Err("local devnet not bootstrapped".into());
        };
        let parent = self.checker.histories[2]
            .get(&parent_hash)
            .map_err(|e| format!("local parent record: {}", describe(&e)))?;
        let next_num = parent_num.checked_add(1).ok_or("local height exhausted")?;
        if !prefund_addrs.is_empty() && (parent_num != 0 || !candidate_txs.is_empty()) {
            return Err("test funding is reserved for local block one".into());
        }
        let now = unix_now().max(parent.header().wire().time.unwrap_or(0).saturating_add(1));
        let pw = parent.header().wire();
        let pb = parent.object().header().wire();
        let trim_u64 = |v: u64| -> Vec<u8> {
            let b = v.to_be_bytes();
            b[b.iter().position(|x| *x != 0).unwrap_or(8)..].to_vec()
        };
        let trim_u256 = |v: Uint| -> Vec<u8> {
            let b = v.to_be_bytes();
            b[b.iter().position(|x| *x != 0).unwrap_or(32)..].to_vec()
        };
        let prime_hash = self.checker.heads[0]
            .map(|h| h.0)
            .unwrap_or_else(|| self.checker.chain.genesis_hash());
        // Stamp genuine cumulative PoEM zone entropy (`parent_entropy[2] + intrinsic(parent_pow)`)
        // so `--network local` blocks carry authentic PoEM weights matching `go-quai/core/poem.go`.
        let parent_total_entropy = if parent_num == 0 {
            Uint::ZERO
        } else {
            let parent_pow = uncles::pow_hash(&self.checker.caches, parent.header())
                .map_err(|e| format!("local parent pow: {}", describe(&e)))?;
            let parent_s = quai_consensus::rules::intrinsic(parent_pow)
                .map_err(|e| format!("local parent intrinsic: {}", describe(&e)))?;
            let parent_prev = pb
                .parent_entropy
                .get(2)
                .map(|b| quai_consensus::share_rules::uint(b))
                .transpose()
                .map_err(|e| format!("local parent entropy: {}", describe(&e)))?
                .unwrap_or(Uint::ZERO);
            parent_prev.wrapping_add(&parent_s)
        };
        let mut next_body = pb.clone();
        if next_body.parent_hash.len() == 3 {
            next_body.parent_hash[2] = ProtoHash {
                value: parent_hash.to_vec(),
            };
        }
        if next_body.number.len() == 3 {
            next_body.number[2] = trim_u64(next_num);
        }
        if next_body.parent_entropy.len() == 3 {
            next_body.parent_entropy[2] = trim_u256(parent_total_entropy);
        }
        if next_body.parent_delta_entropy.len() == 3 {
            next_body.parent_delta_entropy[2] = trim_u256(parent_total_entropy);
        }
        next_body.prime_terminus_hash = Some(ProtoHash {
            value: prime_hash.to_vec(),
        });
        let gas_limit = pb.gas_limit.unwrap_or(12_000_000).max(12_000_000);
        next_body.gas_limit = Some(gas_limit);
        next_body.gas_used = Some(0);
        next_body.base_fee = Some(pb.base_fee.clone().unwrap_or_default());
        next_body.extra = Some(b"quai-rust-local".to_vec());

        let initial_body_hash = work::BodyHeader::decode(&next_body.encode_to_vec())
            .map_err(|e| format!("local draft body: {e}"))?
            .hash();
        let mut wo_header = ProtoWorkObjectHeader {
            header_hash: Some(ProtoHash {
                value: initial_body_hash.to_vec(),
            }),
            parent_hash: Some(ProtoHash {
                value: parent_hash.to_vec(),
            }),
            number: Some(trim_u64(next_num)),
            difficulty: pw.difficulty.clone().or_else(|| Some(trim_u64(2))),
            prime_terminus_number: pw.prime_terminus_number.clone().or_else(|| Some(vec![])),
            tx_hash: Some(ProtoHash {
                value: crate::rpc_view::EMPTY_ROOT.to_vec(),
            }),
            location: Some(ProtoLocation {
                value: self.checker.chain.location().to_vec(),
            }),
            mix_hash: Some(ProtoHash {
                value: vec![0u8; 32],
            }),
            time: Some(now),
            nonce: Some(0),
            lock: Some(0),
            primary_coinbase: Some(ProtoAddress {
                value: coinbase.to_vec(),
            }),
            data: vec![0],
            aux_pow: None,
            sha_diff_and_count: None,
            scrypt_diff_and_count: None,
            sha_share_target: None,
            scrypt_share_target: None,
            kawpow_difficulty: None,
        };
        let draft_wo = ProtoWorkObject {
            wo_header: Some(wo_header.clone()),
            wo_body: Some(ProtoWorkObjectBody {
                header: Some(next_body.clone()),
                transactions: Some(ProtoTransactions {
                    transactions: vec![],
                }),
                uncles: Some(ProtoWorkObjectHeaders { wo_headers: vec![] }),
                outbound_etxs: Some(ProtoTransactions {
                    transactions: vec![],
                }),
                manifest: None,
                interlink_hashes: None,
            }),
            tx: None,
        };
        let draft_rec = Record::decode(&draft_wo.encode_to_vec())
            .map_err(|e| format!("local draft decode: {}", describe(&e)))?;

        let caches = self.checker.caches.clone();
        let location = self.checker.chain.location();
        let (final_rec, receipts_bytes, tx_hashes, tx_count) = {
            let st = self
                .checker
                .state
                .as_mut()
                .ok_or("local devnet sealer requires state")?;
            let built = quai_consensus::zone_execution::build_block(
                &st.state,
                &self.checker.histories[2],
                &st.past,
                &draft_rec,
                &st.profile,
                &[],
                candidate_txs,
                |hdr| {
                    uncles::pow_hash(&caches, hdr)
                        .map_err(|_| quai_consensus::Error::Invalid("local uncle pow"))
                },
            )
            .map_err(|e| format!("local build_block: {}", describe(&e)))?;

            if !candidate_txs.is_empty() && built.transactions.is_empty() {
                return Ok(None);
            }

            let mut evm_root = built.evm_root;
            let mut account_count = built.account_count;

            // If this is the local devnet prefund block (#1), apply the funded
            // balances on top of the executed genesis transition before stamping
            // the final header roots.
            if !prefund_addrs.is_empty() {
                st.state.world.begin_block();
                let mut lockup_addr = [0u8; 20];
                lockup_addr[0] = location[0] << 4 | location[1];
                lockup_addr[19] = 10;
                let mut lock_acc = st
                    .state
                    .world
                    .account(&lockup_addr)
                    .map_err(|e| format!("lockup acct: {e:?}"))?
                    .map(|v| (*v).clone())
                    .unwrap_or_default();
                lock_acc.nonce = 1;
                st.state
                    .world
                    .insert(lockup_addr, lock_acc)
                    .map_err(|e| format!("insert lockup acct: {e:?}"))?;
                let dev_balance = Word::from_u128(1_000_000u128 * 1_000_000_000_000_000_000u128);
                for &addr in prefund_addrs {
                    let mut acct = st
                        .state
                        .world
                        .account(&addr)
                        .map_err(|e| format!("prefund acct: {e:?}"))?
                        .map(|v| (*v).clone())
                        .unwrap_or_default();
                    acct.balance = dev_balance;
                    st.state
                        .world
                        .insert(addr, acct)
                        .map_err(|e| format!("insert prefund acct: {e:?}"))?;
                }
                st.state
                    .world
                    .finish_block()
                    .map_err(|e| format!("prefund finish_block: {e:?}"))?;
                evm_root = st
                    .state
                    .world
                    .root()
                    .map_err(|e| format!("prefund evm root: {e:?}"))?;
                account_count = st.state.world.account_count();
            }

            next_body.gas_used = Some(built.gas_used);
            next_body.state_used = Some(built.state_used);
            next_body.evm_root = Some(ProtoHash {
                value: evm_root.to_vec(),
            });
            next_body.etx_set_root = Some(ProtoHash {
                value: built.etx_root.to_vec(),
            });
            next_body.utxo_root = Some(ProtoHash {
                value: built.utxo_root.to_vec(),
            });
            next_body.quai_state_size = Some(trim_u64(account_count));
            next_body.tx_hash = Some(ProtoHash {
                value: built.tx_root.to_vec(),
            });
            next_body.receipt_hash = Some(ProtoHash {
                value: built.receipt_root.to_vec(),
            });
            next_body.outbound_etx_hash = Some(ProtoHash {
                value: built.outbound_root.to_vec(),
            });
            next_body.avg_tx_fees = Some(trim_u256(built.avg_tx_fees));
            next_body.total_fees = Some(trim_u256(built.total_fees));

            let final_body_hash = work::BodyHeader::decode(&next_body.encode_to_vec())
                .map_err(|e| format!("local final body: {e}"))?
                .hash();
            wo_header.header_hash = Some(ProtoHash {
                value: final_body_hash.to_vec(),
            });
            wo_header.tx_hash = Some(ProtoHash {
                value: built.tx_root.to_vec(),
            });
            // Use a local ProgPoW seal with a conservative target so
            // `uncles::pow_hash` and `rules::intrinsic` pass with real PoW
            // and non-zero reward entropy without any assume-valid bypass.
            let pre_seal_hdr = quai_primitives::Header::decode(
                &wo_header.encode_to_vec(),
                quai_consensus::verifier::PINNED_SCHEDULE,
            )
            .map_err(|e| format!("local pre-seal header: {e}"))?;
            let prime_term_num = quai_consensus::share_rules::number(
                wo_header
                    .prime_terminus_number
                    .as_deref()
                    .unwrap_or_default(),
            )
            .map_err(|e| format!("local prime terminus: {}", describe(&e)))?;
            let progpow_cache = caches
                .get(quai_consensus::pow::Algorithm::Progpow, prime_term_num)
                .map_err(|e| format!("local progpow cache: {}", describe(&e)))?;
            let seal = pre_seal_hdr.seal_hash();
            let mut found_seal = None;
            for nonce in 0u64..1024 {
                let (mix, pow) = progpow_cache
                    .compute(seal, nonce, prime_term_num)
                    .map_err(|e| format!("local progpow seal: {}", describe(&e)))?;
                if pow[0] < 0x40 {
                    found_seal = Some((nonce, mix));
                    break;
                }
            }
            let (found_nonce, actual_mix) =
                found_seal.ok_or_else(|| "local progpow nonce search exhausted".to_string())?;
            wo_header.nonce = Some(found_nonce);
            wo_header.mix_hash = Some(ProtoHash {
                value: actual_mix.to_vec(),
            });

            let wire_txs = |txs: &[Transaction]| {
                txs.iter()
                    .map(|tx| {
                        quai_primitives::schema::block::ProtoTransaction::decode(
                            tx.encode().as_slice(),
                        )
                        .map_err(|e| format!("local transaction encoding: {e}"))
                    })
                    .collect::<Result<Vec<_>, _>>()
            };
            let proto_txs = wire_txs(&built.transactions)?;
            let proto_out = wire_txs(&built.outbound)?;
            let final_wo = ProtoWorkObject {
                wo_header: Some(wo_header),
                wo_body: Some(ProtoWorkObjectBody {
                    header: Some(next_body),
                    transactions: Some(ProtoTransactions {
                        transactions: proto_txs,
                    }),
                    uncles: Some(ProtoWorkObjectHeaders { wo_headers: vec![] }),
                    outbound_etxs: Some(ProtoTransactions {
                        transactions: proto_out,
                    }),
                    manifest: None,
                    interlink_hashes: None,
                }),
                tx: None,
            };
            let final_rec = Record::decode(&final_wo.encode_to_vec())
                .map_err(|e| format!("local final block decode: {}", describe(&e)))?;
            let tx_hashes: Vec<Hash> = final_rec
                .object()
                .transactions()
                .iter()
                .map(|t| t.id(Some(location)))
                .collect::<Result<_, _>>()?;
            let tx_count = tx_hashes.len();
            let receipts_bytes = if prefund_addrs.is_empty() {
                let executed = quai_consensus::zone_execution::project(
                    &mut st.state,
                    &self.checker.histories[2],
                    &st.past,
                    &final_rec,
                    &st.profile,
                    &[],
                    |hdr| {
                        uncles::pow_hash(&caches, hdr)
                            .map_err(|_| quai_consensus::Error::Invalid("local project pow"))
                    },
                )
                .map_err(|e| format!("local project verification: {}", describe(&e)))?;
                storage_receipts(&final_rec, &tx_hashes, &executed, location)
            } else {
                vec![]
            };
            st.executed += 1;
            st.commit_state(next_num, final_rec.id())
                .map_err(io_err("local state commit"))?;
            (final_rec, receipts_bytes, tx_hashes, tx_count)
        };

        let hash = final_rec.id();
        self.checker.window.insert(
            2,
            Arc::new(final_rec.clone()),
            Arc::new(
                placement::bootstrap_candidate(
                    self.checker.chain.genesis(),
                    &self.checker.profiles[2],
                )
                .map_err(|e| format!("local snapshot: {}", describe(&e)))?,
            ),
        );
        self.checker.heads[2] = Some((hash, next_num));
        self.checker.remember_order(hash, 2);
        if let Some(store) = self.store.as_mut() {
            store
                .stage(Accepted {
                    number: next_num,
                    hash,
                    parent: parent_hash,
                    order: 2,
                    block: final_rec.bytes().to_vec(),
                    dominant: vec![],
                    workshare_hashes: vec![],
                    donor_hashes: vec![],
                    supply: None,
                    locked_deltas: vec![],
                    receipts: Some(receipts_bytes),
                    tx_hashes,
                    uncle_kinds: vec![],
                    parent_entropy: None,
                    utxos: self.checker.state.as_ref().map(|_| UtxoChanges::default()),
                })
                .map_err(io_err("local block store"))?;
            store.flush(true).map_err(io_err("local block flush"))?;
        }
        self.summary.heights = next_num.saturating_add(1);
        self.summary.highest_passed = Some(next_num);
        self.publish()?;
        if self.dir.is_some()
            && self.settings.checkpoint_every != 0
            && next_num.is_multiple_of(self.settings.checkpoint_every)
        {
            self.write_checkpoint(log)?;
        }
        log.info(&format!(
            "local devnet: sealed block #{next_num} {} ({tx_count} txs)",
            hex(&hash)
        ));
        Ok(Some((hash, next_num, tx_count)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quai_execution::evm::word::Word;

    #[test]
    fn local_funding_survives_restart_and_cannot_be_reapplied() {
        struct DataDir(PathBuf);
        impl Drop for DataDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = DataDir(
            std::env::temp_dir().join(format!("quai-local-{:032x}", rand::random::<u128>())),
        );
        std::fs::create_dir(&dir.0).unwrap();
        let log = Log::new(crate::log::Level::Info);
        let open = |name: &str| {
            let chain = Chain::for_environment(name).unwrap();
            let settings = Settings {
                jobs: 1,
                progress: Duration::from_secs(3600),
                state: true,
                datadir: Some(dir.0.clone()),
                resume: true,
                checkpoint_every: 2_000,
                commit_every: 500,
                store: true,
                shadow: false,
                archive: false,
                index_address_utxos: false,
                prune_blocks: Some(1_000),
                keep_checkpoints: 1,
            };
            Processor::open(chain, settings, None, Instant::now()).unwrap()
        };
        let mut wallet = [0x11; 20];
        wallet[0] = 0;
        let mut public = open("colosseum");
        assert!(public.bootstrap_local_devnet(&[wallet], &log).is_err());
        assert!(public.zone_head().is_none());
        drop(public);
        let mut first = open("local");
        first.bootstrap_local_devnet(&[wallet], &log).unwrap();
        let head = first.zone_head().unwrap();
        assert_eq!(head.1, 1);
        first.finish(&log).unwrap();
        let mut resumed = open("local");
        resumed.bootstrap_local_devnet(&[], &log).unwrap();
        assert!(resumed.bootstrap_local_devnet(&[wallet], &log).is_err());
        assert_eq!(resumed.zone_head(), Some(head));
        let account = resumed
            .checker
            .state
            .as_ref()
            .unwrap()
            .state
            .world
            .account(&wallet)
            .unwrap()
            .unwrap();
        assert_eq!(account.balance, Word::from_u128(10u128.pow(24)));
        resumed.finish(&log).unwrap();
    }
}
