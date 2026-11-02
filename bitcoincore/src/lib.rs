mod config;
mod rpc;
#[cfg(test)]
mod test_support;

pub use config::{
    default_cookie_candidates, network_datadir_subdir, network_for_rpc_port, read_cookie_file,
    BitcoinCoreConfig, RpcAuth,
};
pub use rpc::BitcoinCoreRpc;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Address, Amount, OutPoint, Txid};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use stealth_model::descriptor::{is_multipath, is_ranged};
use stealth_model::error::AnalysisError;
use stealth_model::gateway::{
    BlockchainGateway, DecodedTransaction, DescriptorType, LeftOut, ResolvedDescriptor,
    TxFetchResults, TxInputRef, TxOutput, Utxo, UtxoSetResults, WalletHistory, WalletTxCategory,
    WalletTxEntry,
};
use stealth_model::progress::{ScanPhase, ScanProgress};
use stealth_model::scan::HistoryLimit;
use stealth_model::types::btc_to_amount;

use rpc::{
    descriptor_info_error, fetch_error, history_unavailable, import_call_error, utxo_set_answers,
    JsonRpcBatchEnvelope, JsonRpcError, RpcError, RESCAN_BLOCKS_MISSING, RPC_BATCH_SIZE,
    RPC_METHOD_NOT_FOUND, RPC_MISC_ERROR,
};

impl BitcoinCoreRpc {
    fn decode_transactions(&self, txids: &[Txid]) -> Result<TxFetchResults, AnalysisError> {
        let mut out = Vec::with_capacity(txids.len());
        for chunk in txids.chunks(RPC_BATCH_SIZE) {
            let params: Vec<Vec<Value>> = chunk
                .iter()
                .map(|txid| vec![json!(txid.to_string()), json!(true)])
                .collect();
            let results = self.call_batch::<RawTransaction>("getrawtransaction", &params)?;
            out.extend(Self::convert_fetched(
                chunk.iter().copied().zip(results).collect(),
            )?);
        }
        Ok(out)
    }

    fn convert_fetched(
        fetched: Vec<(Txid, JsonRpcBatchEnvelope<RawTransaction>)>,
    ) -> Result<TxFetchResults, AnalysisError> {
        // Only not-found stays per tx; callers skip ancestors a node without txindex lacks.
        fetched
            .into_iter()
            .map(|(txid, envelope)| match (envelope.result, envelope.error) {
                (_, Some(error)) => {
                    match fetch_error(txid, RpcError::Node("getrawtransaction".into(), error)) {
                        not_found @ AnalysisError::TransactionNotFound(_) => {
                            Ok((txid, Err(not_found)))
                        }
                        other => Err(other),
                    }
                }
                (Some(raw), None) => Ok((txid, Ok(Self::convert_raw_transaction(raw)?))),
                (None, None) => Err(AnalysisError::EnvironmentUnavailable(format!(
                    "getrawtransaction {txid} returned no result"
                ))),
            })
            .collect()
    }

    fn load_history_for_wallet(&self, wallet_name: &str) -> Result<WalletHistory, AnalysisError> {
        let (mut wallet_txs, mut left_out) = self.list_transactions(wallet_name)?;
        let (mut utxos, conflicted_utxos) = self.list_unspent(wallet_name)?;
        left_out.conflicted.extend(conflicted_utxos);
        let confirmed: HashSet<Txid> = wallet_txs
            .iter()
            .filter(|entry| entry.confirmations > 0)
            .map(|entry| entry.txid)
            .chain(utxos.iter().filter(|u| u.confirmations > 0).map(|u| u.txid))
            .collect();
        let mut txids = wallet_txs
            .iter()
            .map(|entry| entry.txid)
            .collect::<HashSet<_>>();
        txids.extend(utxos.iter().map(|utxo| utxo.txid));

        // Level-order, batched, bounded by max_ancestor_depth (depth 0 is
        // the wallet's own transactions; those must resolve, ancestors the
        // node cannot find are skipped).
        let mut transactions = HashMap::new();
        let mut frontier: Vec<Txid> = txids.into_iter().collect();
        let mut depth = 0u32;
        loop {
            frontier.retain(|txid| !transactions.contains_key(txid));
            if frontier.is_empty() {
                break;
            }
            let mut next = HashSet::new();
            let mut fetched_txs = self.decode_transactions(&frontier)?;
            if depth == 0 {
                fetched_txs = self.refetch_missing(fetched_txs, &confirmed)?;
            }
            for (txid, fetched) in fetched_txs {
                let tx = match fetched {
                    Ok(tx) => tx,
                    // Replaced, double-spent, expired, evicted, never broadcast, or a child of one.
                    Err(AnalysisError::TransactionNotFound(_))
                        if depth == 0 && !confirmed.contains(&txid) =>
                    {
                        left_out.unavailable.insert(txid);
                        continue;
                    }
                    Err(error) if depth == 0 => return Err(error),
                    Err(_) => continue,
                };
                if depth < self.max_ancestor_depth {
                    for input in tx.vin.iter().filter(|input| !input.coinbase) {
                        next.insert(input.previous_txid);
                    }
                }
                transactions.insert(txid, tx);
            }
            if depth >= self.max_ancestor_depth {
                break;
            }
            frontier = next.into_iter().collect();
            depth += 1;
        }
        wallet_txs.retain(|entry| !left_out.unavailable.contains(&entry.txid));
        utxos.retain(|utxo| !left_out.unavailable.contains(&utxo.txid));

        Ok(WalletHistory {
            wallet_txs,
            utxos,
            transactions,
            internal_addresses: HashSet::new(),
            derived_addresses: HashSet::new(),
            ranged_addresses: HashSet::new(),
            left_out,
        })
    }

    /// The wallet's entries, except those left out of the history, and why those were.
    fn list_transactions(
        &self,
        wallet_name: &str,
    ) -> Result<(Vec<WalletTxEntry>, LeftOut), AnalysisError> {
        // A block landing mid-pagination shifts the skip windows; refetch once.
        let tip = self.block_count()?;
        let mut entries = self.fetch_transaction_pages(wallet_name)?;
        if self.block_count()? != tip {
            entries = self.fetch_transaction_pages(wallet_name)?;
        }
        Self::convert_list_transactions(entries)
    }

    fn convert_list_transactions(
        entries: Vec<ListTransactionEntry>,
    ) -> Result<(Vec<WalletTxEntry>, LeftOut), AnalysisError> {
        let mut kept = Vec::new();
        let mut left_out = LeftOut::default();
        for entry in entries {
            let txid = || parse_txid("listtransactions", &entry.txid);
            // Core serves neither a tx a mempool one conflicts with nor an abandoned tx
            // outside the wallet. replaced_by_txid stays after a replacement is gone,
            // so only mempoolconflicts says the conflict is live.
            let unconfirmed = depth(entry.confirmations) == 0;
            let conflicts = &entry.mempoolconflicts;
            let conflicts_with = entry
                .replaced_by_txid
                .as_ref()
                .filter(|by| conflicts.contains(by))
                .or(conflicts.first())
                .map(String::as_str);
            if is_conflicted(entry.confirmations) {
                left_out.conflicted.insert(txid()?);
            } else if unconfirmed && entry.category.as_deref() == Some("orphan") {
                // Core marks it abandoned too; it is a coinbase from a stale block.
                left_out.orphaned.insert(txid()?);
            } else if unconfirmed && entry.abandoned == Some(true) {
                left_out.abandoned.insert(txid()?);
            } else if let (true, Some(by)) = (unconfirmed, conflicts_with) {
                left_out
                    .mempool_conflicted
                    .insert(txid()?, parse_txid("listtransactions", by)?);
            } else {
                kept.push(Self::convert_list_transaction_entry(entry)?);
            }
        }
        Ok((kept, left_out))
    }

    fn convert_list_transaction_entry(
        entry: ListTransactionEntry,
    ) -> Result<WalletTxEntry, AnalysisError> {
        let category = match entry.category.as_deref() {
            Some("send") => WalletTxCategory::Send,
            Some("receive") => WalletTxCategory::Receive,
            _ => WalletTxCategory::Unknown,
        };
        // A send's address is the counterparty's; every other entry's is ours.
        let address = match (entry.address.as_deref(), category) {
            (None, _) => None,
            (Some(s), WalletTxCategory::Send) => s.parse().ok(),
            (Some(s), _) => Some(parse_address("listtransactions", s, || {
                format!("entry of tx {}", entry.txid)
            })?),
        };
        // Core reports sends as negative; the entry carries the magnitude.
        let btc = match category {
            WalletTxCategory::Send => entry.amount.abs(),
            _ => entry.amount,
        };
        Ok(WalletTxEntry {
            txid: parse_txid("listtransactions", &entry.txid)?,
            address,
            category,
            amount: node_amount("listtransactions", btc, || {
                format!("entry of tx {}", entry.txid)
            })?,
            confirmations: depth(entry.confirmations),
            blockheight: entry.blockheight.unwrap_or_default(),
        })
    }

    fn fetch_transaction_pages(
        &self,
        wallet_name: &str,
    ) -> Result<Vec<ListTransactionEntry>, AnalysisError> {
        // A page size of 0 would never terminate the loop.
        let page_size = self.tx_page_size.max(1);
        let mut pages = Vec::new();
        let mut skip = 0usize;
        loop {
            let page = self.call::<Vec<ListTransactionEntry>>(
                Some(wallet_name),
                "listtransactions",
                vec![json!("*"), json!(page_size), json!(skip), json!(true)],
            )?;
            let page_len = page.len();
            pages.push(page);
            if page_len < page_size {
                break;
            }
            skip += page_len;
        }
        // skip walks newest-to-oldest; reverse to keep global oldest-first order.
        pages.reverse();
        Ok(pages.into_iter().flatten().collect())
    }

    /// Unconfirmed wallet txs the node did not have are asked for once more,
    /// after checking its mempool has loaded: until then every unconfirmed tx
    /// reads as not found, and loading may finish during the first fetch.
    fn refetch_missing(
        &self,
        fetched: TxFetchResults,
        confirmed: &HashSet<Txid>,
    ) -> Result<TxFetchResults, AnalysisError> {
        let missing: Vec<Txid> = fetched
            .iter()
            .filter(|(txid, result)| {
                matches!(result, Err(AnalysisError::TransactionNotFound(_)))
                    && !confirmed.contains(txid)
            })
            .map(|(txid, _)| *txid)
            .collect();
        if missing.is_empty() {
            return Ok(fetched);
        }
        if self.mempool_loaded()? == Some(false) {
            return Err(AnalysisError::EnvironmentUnavailable(
                "the node is still loading its mempool; scan again once it has finished".into(),
            ));
        }
        let mut again: HashMap<Txid, _> = self.decode_transactions(&missing)?.into_iter().collect();
        Ok(fetched
            .into_iter()
            .map(|(txid, result)| match again.remove(&txid) {
                Some(retried) => (txid, retried),
                None => (txid, result),
            })
            .collect())
    }

    /// Whether the node has finished loading its mempool from disk; `None`
    /// when it will not tell (no such RPC, or not allowed).
    fn mempool_loaded(&self) -> Result<Option<bool>, AnalysisError> {
        match self.call_rpc::<Value>(None, "getmempoolinfo", Vec::new()) {
            Ok(info) => Ok(Some(info["loaded"] != json!(false))),
            Err(RpcError::Node(
                _,
                JsonRpcError {
                    code: Some(RPC_METHOD_NOT_FOUND),
                    ..
                },
            ))
            | Err(RpcError::Other(AnalysisError::RpcForbidden { .. })) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn block_count(&self) -> Result<u64, AnalysisError> {
        self.call::<u64>(None, "getblockcount", Vec::new())
    }

    fn list_unspent(
        &self,
        wallet_name: &str,
    ) -> Result<(Vec<Utxo>, BTreeSet<Txid>), AnalysisError> {
        let utxos = self.call::<Vec<ListUnspentEntry>>(
            Some(wallet_name),
            "listunspent",
            vec![json!(0), json!(9_999_999)],
        )?;
        Self::convert_list_unspent(utxos)
    }

    fn convert_list_unspent(
        utxos: Vec<ListUnspentEntry>,
    ) -> Result<(Vec<Utxo>, BTreeSet<Txid>), AnalysisError> {
        let mut kept = Vec::new();
        let mut conflicted = BTreeSet::new();
        for utxo in utxos {
            if is_conflicted(utxo.confirmations) {
                conflicted.insert(parse_txid("listunspent", &utxo.txid)?);
            } else {
                kept.push(Self::convert_list_unspent_entry(utxo)?);
            }
        }
        Ok((kept, conflicted))
    }

    fn convert_list_unspent_entry(utxo: ListUnspentEntry) -> Result<Utxo, AnalysisError> {
        let place = || format!("output {}:{}", utxo.txid, utxo.vout);
        let address = utxo
            .address
            .as_deref()
            .map(|s| parse_address("listunspent", s, place))
            .transpose()?;
        Ok(Utxo {
            txid: parse_txid("listunspent", &utxo.txid)?,
            vout: utxo.vout,
            script_type: address
                .as_ref()
                .map(DescriptorType::infer_from_address)
                .unwrap_or(DescriptorType::Unknown),
            address,
            amount: node_amount("listunspent", utxo.amount, place)?,
            confirmations: depth(utxo.confirmations),
        })
    }

    /// A failed import is unserved history only when Core says the rescan
    /// hit blocks it does not have (pruned, or an assumeutxo background sync
    /// still running); corruption or any other import error fails the scan.
    fn check_imports(results: &[ImportResult]) -> Result<(), AnalysisError> {
        if results.iter().all(|result| result.success) {
            return Ok(());
        }
        let failures: Vec<&ImportError> = results
            .iter()
            .filter(|result| !result.success)
            .filter_map(|result| result.error.as_ref())
            .collect();
        let messages = failures
            .iter()
            .map(|error| error.message.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let all_unservable = !failures.is_empty()
            && failures.iter().all(|error| {
                error.code == Some(RPC_MISC_ERROR)
                    && error.message.starts_with("Rescan failed")
                    && RESCAN_BLOCKS_MISSING
                        .iter()
                        .any(|cause| error.message.contains(cause))
            });
        if all_unservable {
            return Err(AnalysisError::HistoryUnavailable(format!(
                "importdescriptors: {messages}"
            )));
        }
        Err(AnalysisError::EnvironmentUnavailable(format!(
            "importdescriptors: {messages}"
        )))
    }

    fn decode_transaction(&self, txid: Txid) -> Result<DecodedTransaction, AnalysisError> {
        let tx = self
            .call_rpc::<RawTransaction>(
                None,
                "getrawtransaction",
                vec![json!(txid.to_string()), json!(true)],
            )
            .map_err(|error| fetch_error(txid, error))?;
        Self::convert_raw_transaction(tx)
    }

    fn convert_raw_transaction(tx: RawTransaction) -> Result<DecodedTransaction, AnalysisError> {
        Ok(DecodedTransaction {
            txid: parse_txid("getrawtransaction", &tx.txid)?,
            vin: tx
                .vin
                .into_iter()
                .map(|input| {
                    Ok(TxInputRef {
                        previous_txid: match &input.txid {
                            Some(s) => parse_txid("getrawtransaction", s)?,
                            // Bitcoin protocol: coinbase inputs reference all-zeros.
                            None => <Txid as bitcoin::hashes::Hash>::all_zeros(),
                        },
                        previous_vout: input.vout.unwrap_or_default(),
                        sequence: input.sequence.unwrap_or(0xffff_ffff),
                        coinbase: input.coinbase.is_some(),
                    })
                })
                .collect::<Result<Vec<_>, AnalysisError>>()?,
            vout: tx
                .vout
                .into_iter()
                .map(|output| {
                    // Outputs include counterparties'; ownership comes from the wallet calls.
                    let address: Option<Address<NetworkUnchecked>> = output
                        .script_pub_key
                        .address
                        .or_else(|| {
                            output
                                .script_pub_key
                                .addresses
                                .and_then(|mut items| items.pop())
                        })
                        .and_then(|s| s.parse().ok());
                    Ok(TxOutput {
                        n: output.n,
                        script_type: address
                            .as_ref()
                            .map(DescriptorType::infer_from_address)
                            .or_else(|| {
                                output
                                    .script_pub_key
                                    .script_type
                                    .as_deref()
                                    .map(descriptor_type_from_script_pub_key)
                            })
                            .unwrap_or(DescriptorType::Unknown),
                        address,
                        value: node_amount("getrawtransaction", output.value, || {
                            format!("output {}:{}", tx.txid, output.n)
                        })?,
                    })
                })
                .collect::<Result<Vec<_>, AnalysisError>>()?,
            version: tx.version.unwrap_or(2),
            locktime: tx.locktime.unwrap_or_default(),
            vsize: tx.vsize.unwrap_or_default(),
            // Counted on the active chain, so never negative; if it were, read it as unconfirmed.
            confirmations: depth(tx.confirmations),
        })
    }

    fn create_watch_only_wallet(&self, wallet_name: &str) -> Result<(), AnalysisError> {
        let _ = self
            .call_rpc::<Value>(
                None,
                "createwallet",
                vec![
                    json!(wallet_name),
                    json!(true),
                    json!(true),
                    json!(""),
                    json!(false),
                    json!(true),
                ],
            )
            .map_err(history_unavailable)?;
        Ok(())
    }

    fn unload_wallet(&self, wallet_name: &str) {
        let _ = self.call::<Value>(None, "unloadwallet", vec![json!(wallet_name)]);
    }

    fn list_wallets(&self) -> Result<Vec<String>, AnalysisError> {
        self.call::<Vec<String>>(None, "listwallets", Vec::new())
    }

    fn list_wallet_dir(&self) -> Result<Vec<String>, AnalysisError> {
        let response = self.call::<ListWalletDirResponse>(None, "listwalletdir", Vec::new())?;
        Ok(response.wallets.into_iter().map(|w| w.name).collect())
    }

    // Loading a wallet whose best block is behind the tip makes Core
    // rescan only the missing blocks (the cheap catch-up we want).
    fn load_wallet(&self, wallet_name: &str) -> Result<(), AnalysisError> {
        let _ = self.call::<Value>(None, "loadwallet", vec![json!(wallet_name)])?;
        Ok(())
    }

    // A per-cache-name lock so in-process scans sharing a persistent cache
    // wallet serialise their create/import/read instead of racing.
    fn cache_lock(&self, wallet_name: &str) -> Arc<Mutex<()>> {
        let mut locks = self
            .cache_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(locks.entry(wallet_name.to_owned()).or_default())
    }

    // Reuse the cache wallet if it is already loaded or merely on disk,
    // otherwise create it. `Created` means the caller still owes an import.
    // Loading an on-disk wallet triggers Core's synchronous catch-up
    // rescan, so we forward its progress and keep it cancellable.
    fn ensure_cache_wallet(
        &self,
        wallet_name: &str,
        sink: &Option<ScanProgress>,
    ) -> Result<CacheState, AnalysisError> {
        if self.list_wallets()?.iter().any(|name| name == wallet_name) {
            return Ok(CacheState::Reused);
        }
        if self
            .list_wallet_dir()?
            .iter()
            .any(|name| name == wallet_name)
        {
            let _poller = sink.as_ref().and_then(|sink| {
                sink.set_phase(ScanPhase::Rescanning);
                RescanPoller::start(self, wallet_name, sink.clone())
            });
            self.load_wallet(wallet_name)?;
            return Ok(CacheState::Reused);
        }
        self.create_watch_only_wallet(wallet_name)?;
        Ok(CacheState::Created)
    }

    // The build is the import plus a marker set last, so a cancelled or
    // crashed import never leaves a wallet that passes for finished.
    fn build_cache(
        &self,
        wallet_name: &str,
        descriptors: &[ResolvedDescriptor],
        sink: &Option<ScanProgress>,
    ) -> Result<(), AnalysisError> {
        self.import_descriptors(wallet_name, descriptors, sink)?;
        if sink.as_ref().is_some_and(ScanProgress::cancel_requested) {
            return Err(AnalysisError::EnvironmentUnavailable(
                "scan cancelled before the cache wallet was complete".into(),
            ));
        }
        let marker = self.marker_address(descriptors)?;
        self.call::<Value>(
            Some(wallet_name),
            "setlabel",
            vec![json!(marker), json!(CACHE_COMPLETE_LABEL)],
        )?;
        Ok(())
    }

    /// A reused cache wallet is trusted only when it holds every descriptor
    /// and the marker the build sets last.
    pub fn cache_is_complete(
        &self,
        wallet_name: &str,
        descriptors: &[ResolvedDescriptor],
    ) -> Result<bool, AnalysisError> {
        let present: HashSet<String> = self
            .list_wallet_descriptors(wallet_name)?
            .into_iter()
            .map(|d| without_checksum(&d.desc))
            .collect();
        if descriptors
            .iter()
            .any(|d| !present.contains(&without_checksum(&d.desc)))
        {
            return Ok(false);
        }
        let marker = self.marker_address(descriptors)?;
        let info: Value = self.call(Some(wallet_name), "getaddressinfo", vec![json!(marker)])?;
        Ok(info["labels"]
            .as_array()
            .is_some_and(|labels| labels.iter().any(|l| l == CACHE_COMPLETE_LABEL)))
    }

    // The first address of the lowest descriptor: stable for a given cache name.
    fn marker_address(&self, descriptors: &[ResolvedDescriptor]) -> Result<String, AnalysisError> {
        let first = descriptors
            .iter()
            .min_by(|a, b| a.desc.cmp(&b.desc))
            .ok_or(AnalysisError::EmptyDescriptor)?;
        let mut params = vec![json!(first.desc)];
        if first.desc.contains('*') {
            params.push(json!([0, 0]));
        }
        let addresses: Vec<String> = self.call(None, "deriveaddresses", params)?;
        addresses.into_iter().next().ok_or_else(|| {
            AnalysisError::EnvironmentUnavailable("descriptor derives no address".into())
        })
    }

    // Import the descriptors into an already-created wallet, forwarding
    // Core's synchronous rescan progress to the sink when present.
    fn import_descriptors(
        &self,
        wallet_name: &str,
        descriptors: &[ResolvedDescriptor],
        sink: &Option<ScanProgress>,
    ) -> Result<(), AnalysisError> {
        if let Some(sink) = sink {
            sink.set_wallet_name(wallet_name);
        }

        let imports = descriptors
            .iter()
            .map(|descriptor| {
                let is_ranged = descriptor.desc.contains('*');
                // Always rescan from genesis; blockfilterindex keeps a full
                // scan to minutes.
                let mut entry = json!({
                    "desc": descriptor.desc,
                    "timestamp": 0,
                    "internal": descriptor.internal,
                    "active": is_ranged && descriptor.active,
                });
                if is_ranged {
                    entry["range"] = json!([0, descriptor.range_end]);
                }
                entry
            })
            .collect::<Vec<_>>();

        let import_results = {
            let _poller = sink.as_ref().and_then(|sink| {
                sink.set_phase(ScanPhase::Rescanning);
                RescanPoller::start(self, wallet_name, sink.clone())
            });
            self.call_rpc::<Vec<ImportResult>>(
                Some(wallet_name),
                "importdescriptors",
                vec![json!(imports)],
            )
            .map_err(import_call_error)?
        };
        if let Some(sink) = sink {
            sink.set_phase(ScanPhase::LoadingHistory);
        }
        Self::check_imports(&import_results)
    }

    // Read wallet history and seed the ownership address sets from every
    // descriptor so `is_ours()` recognises the wallet's own addresses.
    fn finish_descriptor_scan(
        &self,
        wallet_name: &str,
        descriptors: &[ResolvedDescriptor],
    ) -> Result<WalletHistory, AnalysisError> {
        let mut history = self.load_history_for_wallet(wallet_name)?;

        let mut internal_addresses = HashSet::new();
        let mut derived_addresses = HashSet::new();
        let mut ranged_addresses = HashSet::new();
        for desc in descriptors {
            let addrs = self.derive_addresses(desc)?;
            if desc.internal {
                internal_addresses.extend(addrs.iter().cloned());
            }
            if is_ranged(&desc.desc) {
                ranged_addresses.extend(addrs.iter().cloned());
            }
            derived_addresses.extend(addrs);
        }
        history.internal_addresses = internal_addresses;
        history.derived_addresses = derived_addresses;
        history.ranged_addresses = ranged_addresses;

        Ok(history)
    }

    // A large history fetched grows Core's memory past what unloadwallet returns.
    fn check_history_size(
        &self,
        wallet_name: &str,
        limit: &HistoryLimit,
    ) -> Result<(), AnalysisError> {
        if limit.max_txs.is_none() {
            return Ok(());
        }
        let info = match self.call_rpc::<Value>(Some(wallet_name), "getwalletinfo", Vec::new()) {
            Ok(info) => info,
            // A user the node will not tell the count goes on unchecked.
            Err(RpcError::Node(
                _,
                JsonRpcError {
                    code: Some(RPC_METHOD_NOT_FOUND),
                    ..
                },
            ))
            | Err(RpcError::Other(AnalysisError::RpcForbidden { .. })) => {
                if !self.count_refused.swap(true, Ordering::Relaxed) {
                    (self.warn)(
                        "the node refused getwalletinfo, so the history limit is not checked; \
                         allow getwalletinfo for this RPC user to have it checked",
                    );
                }
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        let tx_count = info["txcount"].as_u64().ok_or_else(|| {
            AnalysisError::EnvironmentUnavailable("getwalletinfo: no txcount in the reply".into())
        })?;
        limit.check(tx_count)
    }

    // unloadwallet fails while a rescan is running, so the guard aborts first.
    fn abort_rescan(&self, wallet_name: &str) {
        let _ = self.call::<Value>(Some(wallet_name), "abortrescan", Vec::new());
    }

    // Take-on-use keeps the per-thread map self-cleaning.
    fn take_progress_sink(&self) -> Option<ScanProgress> {
        self.progress_sinks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&thread::current().id())
    }
}

/// Background thread that polls `getwalletinfo` on the temporary scan
/// wallet while `importdescriptors` blocks on Core's synchronous rescan,
/// forwarding `scanning.progress` into the sink. It also honours a
/// cancellation request on the sink by issuing `abortrescan` once.
/// Dropping the poller stops the thread.
struct RescanPoller {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RescanPoller {
    const POLL_INTERVAL: Duration = Duration::from_millis(250);
    const POLLS_PER_FETCH: u32 = 4;

    fn start(rpc: &BitcoinCoreRpc, wallet_name: &str, sink: ScanProgress) -> Option<Self> {
        let (user, password) = rpc.credentials().ok()?;
        let client = rpc.client.clone();
        let url = rpc.rpc_url(Some(wallet_name));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_signal = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut abort_sent = false;
            let mut ticks = 0u32;
            while !stop_signal.load(Ordering::Relaxed) {
                // Core answers -18 until a loading wallet is registered, so a
                // failed abort is tried again on the next tick.
                if sink.cancel_requested() && !abort_sent {
                    abort_sent = rpc_call_raw(&client, &url, &user, &password, "abortrescan")
                        .is_some_and(|reply| reply["error"].is_null());
                }
                // ~1s between getwalletinfo fetches, in short sleeps so a
                // finished import releases this thread quickly.
                if ticks.is_multiple_of(Self::POLLS_PER_FETCH) {
                    if let Some(progress) = fetch_scanning_progress(&client, &url, &user, &password)
                    {
                        sink.set_rescan_progress(progress);
                    }
                }
                ticks = ticks.wrapping_add(1);
                thread::sleep(Self::POLL_INTERVAL);
            }
        });

        Some(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for RescanPoller {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn rpc_call_raw(
    client: &Client,
    url: &str,
    user: &str,
    password: &str,
    method: &str,
) -> Option<Value> {
    let response = client
        .post(url)
        .basic_auth(user, Some(password))
        .json(&json!({
            "jsonrpc": "1.0",
            "id": "stealth-progress",
            "method": method,
            "params": [],
        }))
        .send()
        .ok()?;
    response.json::<Value>().ok()
}

// `getwalletinfo.scanning` is `false` when idle or
// `{ "duration": .., "progress": .. }` during a rescan.
fn fetch_scanning_progress(client: &Client, url: &str, user: &str, password: &str) -> Option<f32> {
    let envelope = rpc_call_raw(client, url, user, password, "getwalletinfo")?;
    envelope["result"]["scanning"]["progress"]
        .as_f64()
        .map(|progress| progress as f32)
}

impl BlockchainGateway for BitcoinCoreRpc {
    fn normalize_descriptor(&self, descriptor: &str) -> Result<Vec<String>, AnalysisError> {
        // Core keeps the hardened marker it was given; one spelling keeps
        // the cache name and the stored descriptors comparable.
        let canonical = descriptor.replace('\'', "h");
        let response = self
            .call_rpc::<DescriptorInfo>(None, "getdescriptorinfo", vec![json!(canonical)])
            .map_err(|error| descriptor_info_error(descriptor, error))?;
        match response.multipath_expansion {
            Some(paths) if !paths.is_empty() => Ok(paths),
            // `descriptor` alone would be the first path, a partial scan.
            _ if is_multipath(&canonical) => Err(AnalysisError::DescriptorNormalization {
                descriptor: descriptor.to_string(),
                message: "this node does not expand multipath descriptors (Bitcoin Core 29.0 \
                          or later does); pass each path as its own descriptor"
                    .into(),
            }),
            _ => Ok(vec![response.descriptor]),
        }
    }

    fn derive_addresses(
        &self,
        descriptor: &ResolvedDescriptor,
    ) -> Result<Vec<Address<NetworkUnchecked>>, AnalysisError> {
        // Core rejects a range argument for un-ranged descriptors.
        let mut params = vec![json!(descriptor.desc)];
        if descriptor.desc.contains('*') {
            params.push(json!([0, descriptor.range_end]));
        }
        let strings: Vec<String> = self.call(None, "deriveaddresses", params)?;
        strings
            .into_iter()
            .map(|s| {
                s.parse::<Address<NetworkUnchecked>>().map_err(|e| {
                    AnalysisError::EnvironmentUnavailable(format!(
                        "deriveaddresses: invalid address '{s}': {e}"
                    ))
                })
            })
            .collect()
    }

    fn scan_descriptors(
        &self,
        descriptors: &[ResolvedDescriptor],
        persist: bool,
        limit: &HistoryLimit,
    ) -> Result<WalletHistory, AnalysisError> {
        let sink = self.take_progress_sink();

        if persist {
            let wallet_name = cache_wallet_name(descriptors);

            // Serialise scans that share this cache wallet: the guard is
            // held across ensure + import + read so a second scan sees a
            // fully imported, up-to-date wallet rather than a half-built one.
            let cache_lock = self.cache_lock(&wallet_name);
            let _cache_guard = cache_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());

            // Set the wallet name before any load so a concurrent cancel
            // (DELETE) can find the wallet to abort its catch-up rescan.
            if let Some(sink) = &sink {
                sink.set_wallet_name(&wallet_name);
            }

            // A reused wallet that finished its build was caught up to the
            // tip on load. One left by a failed or cancelled build (Core has
            // no RPC to delete it) is built again, from genesis.
            let complete = match self.ensure_cache_wallet(&wallet_name, &sink)? {
                CacheState::Reused => self.cache_is_complete(&wallet_name, descriptors)?,
                CacheState::Created => false,
            };
            if !complete {
                // The guard unloads a wallet whose build fails; a finished
                // build disarms it so the cache survives.
                let mut guard = WalletGuard {
                    rpc: self,
                    name: &wallet_name,
                    disarmed: false,
                };
                self.build_cache(&wallet_name, descriptors, &sink)?;
                guard.disarmed = true;
            }
            if let Some(sink) = &sink {
                sink.set_phase(ScanPhase::LoadingHistory);
            }
            if let Err(error) = self.check_history_size(&wallet_name, limit) {
                // The cache stays on disk, complete, for the next scan to load.
                self.unload_wallet(&wallet_name);
                return Err(error);
            }
            self.finish_descriptor_scan(&wallet_name, descriptors)
        } else {
            let wallet_name = scan_wallet_name(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|error| AnalysisError::EnvironmentUnavailable(error.to_string()))?
                    .as_millis(),
            );
            self.create_watch_only_wallet(&wallet_name)?;

            // RAII guard: ensure the temporary wallet is always unloaded,
            // even if the body below returns an early error via `?`.
            let _guard = WalletGuard {
                rpc: self,
                name: &wallet_name,
                disarmed: false,
            };

            self.import_descriptors(&wallet_name, descriptors, &sink)?;
            self.check_history_size(&wallet_name, limit)?;
            self.finish_descriptor_scan(&wallet_name, descriptors)
        }
    }

    fn list_wallet_descriptors(
        &self,
        wallet_name: &str,
    ) -> Result<Vec<ResolvedDescriptor>, AnalysisError> {
        let response =
            self.call::<ListDescriptorsResponse>(Some(wallet_name), "listdescriptors", Vec::new())?;
        Ok(response
            .descriptors
            .into_iter()
            .map(|descriptor| ResolvedDescriptor {
                desc: descriptor.desc,
                internal: descriptor.internal.unwrap_or(false),
                active: descriptor.active.unwrap_or(true),
                range_end: descriptor
                    .range
                    .map(|range| match range {
                        DescriptorRange::Single(value) => value,
                        DescriptorRange::Pair([_, end]) => end,
                    })
                    .unwrap_or(999),
            })
            .collect())
    }

    fn scan_wallet(&self, wallet_name: &str) -> Result<WalletHistory, AnalysisError> {
        let mut history = self.load_history_for_wallet(wallet_name)?;

        // Derive ALL addresses from every descriptor (both external and
        // internal chains) so that `is_ours()` in TxGraph recognises
        // every derived address.
        let descriptors = self.list_wallet_descriptors(wallet_name)?;
        let mut internal_addresses = HashSet::new();
        let mut derived_addresses = HashSet::new();
        let mut ranged_addresses = HashSet::new();
        for desc in &descriptors {
            let addrs = self.derive_addresses(desc)?;
            if desc.internal {
                internal_addresses.extend(addrs.iter().cloned());
            }
            if is_ranged(&desc.desc) {
                ranged_addresses.extend(addrs.iter().cloned());
            }
            derived_addresses.extend(addrs);
        }
        history.internal_addresses = internal_addresses;
        history.derived_addresses = derived_addresses;
        history.ranged_addresses = ranged_addresses;

        Ok(history)
    }

    fn known_wallet_txids(&self, wallet_names: &[String]) -> Result<HashSet<Txid>, AnalysisError> {
        let mut txids = HashSet::new();
        for wallet_name in wallet_names {
            txids.extend(
                self.list_transactions(wallet_name)?
                    .0
                    .into_iter()
                    .map(|entry| entry.txid),
            );
        }
        Ok(txids)
    }

    fn get_transaction(&self, txid: Txid) -> Result<DecodedTransaction, AnalysisError> {
        self.decode_transaction(txid)
    }

    fn txindex_synced(&self) -> Result<bool, AnalysisError> {
        match self.call_rpc::<Value>(None, "getindexinfo", vec![json!("txindex")]) {
            Ok(info) => Ok(info["txindex"]["synced"] == json!(true)),
            // A node that will not tell (no such RPC, or not allowed) counts as no txindex,
            // so a whitelisted read-only user on a node without one still gets the caveat.
            Err(RpcError::Node(
                _,
                JsonRpcError {
                    code: Some(RPC_METHOD_NOT_FOUND),
                    ..
                },
            ))
            | Err(RpcError::Other(AnalysisError::RpcForbidden { .. })) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn get_transactions(&self, txids: &[Txid]) -> Result<TxFetchResults, AnalysisError> {
        self.decode_transactions(txids)
    }

    fn outputs_in_utxo_set(&self, outpoints: &[OutPoint]) -> Result<UtxoSetResults, AnalysisError> {
        if outpoints.is_empty() {
            return Ok(Vec::new());
        }
        Ok(utxo_set_answers(outpoints, |params| {
            self.call_batch_nullable::<Value>("gettxout", params)
        }))
    }

    fn set_progress_sink(&self, sink: ScanProgress) {
        self.progress_sinks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(thread::current().id(), sink);
    }

    fn cancel_rescan(&self, wallet_name: &str) {
        self.abort_rescan(wallet_name);
    }
}

/// Whether a cache wallet was reused or freshly created (and thus still
/// needs its descriptors imported).
enum CacheState {
    Reused,
    Created,
}

/// RAII guard that calls `unloadwallet` when dropped, ensuring cleanup
/// even when an early `?` return skips the normal unload path. Setting
/// `disarmed` keeps a persistent cache wallet alive on success.
struct WalletGuard<'a> {
    rpc: &'a BitcoinCoreRpc,
    name: &'a str,
    disarmed: bool,
}

impl Drop for WalletGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.rpc.abort_rescan(self.name);
        self.rpc.unload_wallet(self.name);
    }
}

/// Label the cache build sets on its marker address once the import finished.
const CACHE_COMPLETE_LABEL: &str = "stealth-cache-complete";

fn without_checksum(desc: &str) -> String {
    desc.split('#')
        .next()
        .unwrap_or_default()
        .replace('\'', "h")
}

// Deterministic name for the persistent cache wallet: a stable digest of
// the normalized descriptors (sorted, deduped) so the same wallet always
// maps to the same name. A changed descriptor yields a different name,
// orphaning the old cache wallet on the node (accepted for now).
pub fn cache_wallet_name(descriptors: &[ResolvedDescriptor]) -> String {
    let mut canonical: Vec<String> = descriptors
        .iter()
        .map(|d| format!("{}|{}|{}", d.desc, d.internal, d.range_end))
        .collect();
    canonical.sort_unstable();
    canonical.dedup();
    let digest = sha256::Hash::hash(canonical.join("\n").as_bytes());
    format!("_stealth_cache_{}", &digest.to_string()[..16])
}

// The pid disambiguates CLI and API scans hitting the same node.
fn scan_wallet_name(timestamp_millis: u128) -> String {
    static SCAN_WALLET_COUNTER: AtomicU64 = AtomicU64::new(0);
    let sequence = SCAN_WALLET_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("_stealth_scan_{timestamp_millis}_{pid}_{sequence}")
}

fn parse_address(
    method: &str,
    s: &str,
    place: impl Fn() -> String,
) -> Result<Address<NetworkUnchecked>, AnalysisError> {
    s.parse().map_err(|e| {
        AnalysisError::EnvironmentUnavailable(format!(
            "{method}: invalid wallet address '{s}' in {}: {e}",
            place()
        ))
    })
}

fn node_amount(
    method: &str,
    btc: f64,
    place: impl Fn() -> String,
) -> Result<Amount, AnalysisError> {
    // btc_to_amount's error only restates the value; the place is what helps.
    btc_to_amount(btc).map_err(|_| {
        AnalysisError::EnvironmentUnavailable(format!(
            "{method}: invalid amount {btc} BTC in {}",
            place()
        ))
    })
}

fn parse_txid(method: &str, s: &str) -> Result<Txid, AnalysisError> {
    s.parse::<Txid>().map_err(|e| {
        AnalysisError::EnvironmentUnavailable(format!("{method}: invalid txid '{s}': {e}"))
    })
}

/// Core reports a conflicted wallet tx, one that conflicts with another
/// transaction or depends on one that does, at negative depth.
fn is_conflicted(confirmations: Option<i64>) -> bool {
    confirmations.is_some_and(|count| count < 0)
}

/// The depth of a kept tx; an absent count is unconfirmed.
fn depth(confirmations: Option<i64>) -> u32 {
    confirmations.map_or(0, |count| u32::try_from(count.max(0)).unwrap_or(u32::MAX))
}

fn descriptor_type_from_script_pub_key(script_type: &str) -> DescriptorType {
    match script_type {
        "witness_v0_keyhash" => DescriptorType::P2wpkh,
        "witness_v1_taproot" => DescriptorType::P2tr,
        "scripthash" => DescriptorType::P2sh,
        "pubkeyhash" => DescriptorType::P2pkh,
        _ => DescriptorType::Unknown,
    }
}

#[derive(Debug, Deserialize)]
struct DescriptorInfo {
    descriptor: String,
    #[serde(default)]
    multipath_expansion: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct ImportResult {
    success: bool,
    #[serde(default)]
    error: Option<ImportError>,
}

#[derive(Debug, Deserialize)]
struct ImportError {
    code: Option<i64>,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct ListWalletDirResponse {
    wallets: Vec<WalletDirEntry>,
}

#[derive(Debug, Deserialize)]
struct WalletDirEntry {
    name: String,
}

#[derive(Debug, Deserialize)]
struct ListDescriptorsResponse {
    descriptors: Vec<DescriptorRecord>,
}

#[derive(Debug, Deserialize)]
struct DescriptorRecord {
    desc: String,
    internal: Option<bool>,
    active: Option<bool>,
    range: Option<DescriptorRange>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum DescriptorRange {
    Single(u32),
    Pair([u32; 2]),
}

#[derive(Debug, Deserialize)]
struct ListTransactionEntry {
    txid: String,
    address: Option<String>,
    category: Option<String>,
    amount: f64,
    confirmations: Option<i64>,
    blockheight: Option<u32>,
    abandoned: Option<bool>,
    replaced_by_txid: Option<String>,
    #[serde(default)]
    mempoolconflicts: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ListUnspentEntry {
    txid: String,
    vout: u32,
    address: Option<String>,
    amount: f64,
    confirmations: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RawTransaction {
    txid: String,
    vin: Vec<RawVin>,
    vout: Vec<RawVout>,
    version: Option<i32>,
    locktime: Option<u32>,
    vsize: Option<u32>,
    confirmations: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RawVin {
    txid: Option<String>,
    vout: Option<u32>,
    coinbase: Option<String>,
    sequence: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct RawVout {
    value: f64,
    n: u32,
    #[serde(rename = "scriptPubKey")]
    script_pub_key: RawScriptPubKey,
}

#[derive(Debug, Deserialize)]
struct RawScriptPubKey {
    address: Option<String>,
    addresses: Option<Vec<String>>,
    #[serde(rename = "type")]
    script_type: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{
        cache_wallet_name, scan_wallet_name, BitcoinCoreRpc, JsonRpcBatchEnvelope,
        ListTransactionEntry, ListUnspentEntry, RawTransaction,
    };
    use crate::test_support::{answering_node, fake_node, serve_node, ADDR, TXID};
    use bitcoin::{Amount, Txid};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use stealth_model::error::AnalysisError;
    use stealth_model::error::HistoryOf;
    use stealth_model::gateway::{ResolvedDescriptor, WalletTxCategory};
    use stealth_model::scan::HistoryLimit;

    #[test]
    fn scan_wallet_names_differ_for_same_timestamp() {
        let first = scan_wallet_name(1_700_000_000_000);
        let second = scan_wallet_name(1_700_000_000_000);
        let pid = std::process::id();
        assert!(
            first.starts_with(&format!("_stealth_scan_1700000000000_{pid}_")),
            "name must embed the process id to avoid cross-process collisions, got: {first}"
        );
        assert_ne!(
            first, second,
            "concurrent scans in the same millisecond must not collide"
        );
    }

    fn resolved(desc: &str) -> ResolvedDescriptor {
        ResolvedDescriptor {
            desc: desc.to_owned(),
            internal: false,
            active: true,
            range_end: 999,
        }
    }

    #[test]
    fn cache_wallet_name_is_deterministic_and_order_independent() {
        let a = resolved("wpkh(a)#aa");
        let b = resolved("wpkh(b)#bb");
        let one = cache_wallet_name(&[a.clone(), b.clone()]);
        let two = cache_wallet_name(&[b, a]);
        assert_eq!(one, two, "name must not depend on descriptor order");
        assert!(one.starts_with("_stealth_cache_"), "got: {one}");
    }

    #[test]
    fn cache_wallet_name_changes_with_descriptors() {
        let one = cache_wallet_name(&[resolved("wpkh(a)#aa")]);
        let two = cache_wallet_name(&[resolved("wpkh(b)#bb")]);
        assert_ne!(one, two, "distinct descriptors must map to distinct names");
    }

    fn tx_entry(category: &str, address: &str, amount: f64) -> ListTransactionEntry {
        serde_json::from_value(json!({
            "txid": TXID, "address": address, "category": category, "amount": amount,
        }))
        .unwrap()
    }

    fn unspent_entry(address: &str, amount: f64) -> ListUnspentEntry {
        serde_json::from_value(json!({
            "txid": TXID, "vout": 0, "address": address, "amount": amount,
        }))
        .unwrap()
    }

    fn raw_tx(address: &str, value: f64) -> RawTransaction {
        serde_json::from_value(json!({
            "txid": TXID,
            "vin": [],
            "vout": [{ "value": value, "n": 0, "scriptPubKey": { "address": address } }],
        }))
        .unwrap()
    }

    // A page as Core prints it after a fee bump whose replacement was mined.
    const ORIGINAL: &str = "515ef5fdbfaebe7e5819b68a302739e92d7485517893b8fd3f7706e5496b2ccb";
    const REPLACEMENT: &str = "a179853216e3e6c3bee813fb7f16c5cf4b81a85e974ebd8a99f45ebd13add7ab";
    const IN_MEMPOOL: &str = "f5561a23e573423aeb6d9200aaf74db3ac73c83fae52f5261520d28506dadcd9";

    #[test]
    fn a_conflicted_listtransactions_entry_is_left_out_and_named() {
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([
            {
                "address": ADDR, "amount": 0.01, "category": "receive", "confirmations": 2,
                "blockheight": 111, "txid": TXID, "vout": 0, "walletconflicts": [],
            },
            {
                "address": ADDR, "amount": -0.001, "bip125-replaceable": "yes",
                "category": "send", "confirmations": -1, "fee": -0.0000141,
                "replaced_by_txid": REPLACEMENT, "trusted": false, "txid": ORIGINAL,
                "vout": 0, "walletconflicts": [REPLACEMENT],
            },
            {
                "address": ADDR, "amount": -0.001, "category": "send", "confirmations": 1,
                "blockheight": 112, "fee": -0.0000282, "txid": REPLACEMENT, "vout": 0,
                "walletconflicts": [ORIGINAL],
            },
            {
                "address": ADDR, "amount": 0.002, "category": "receive", "confirmations": 0,
                "trusted": false, "txid": IN_MEMPOOL, "vout": 0, "walletconflicts": [],
            },
        ]))
        .expect("a negative confirmation count must parse");
        let (kept, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        assert_eq!(
            left_out.conflicted.into_iter().collect::<Vec<_>>(),
            vec![ORIGINAL.parse::<Txid>().unwrap()]
        );
        let kept: Vec<_> = kept
            .iter()
            .map(|e| (e.txid.to_string(), e.confirmations, e.blockheight))
            .collect();
        assert_eq!(
            kept,
            vec![
                (TXID.to_owned(), 2, 111),
                (REPLACEMENT.to_owned(), 1, 112),
                (IN_MEMPOOL.to_owned(), 0, 0),
            ]
        );
    }

    #[test]
    fn replaced_and_abandoned_unconfirmed_entries_are_left_out_and_named() {
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([
            {
                "address": ADDR, "amount": -0.001, "bip125-replaceable": "yes",
                "category": "send", "confirmations": 0, "abandoned": false,
                "replaced_by_txid": REPLACEMENT, "trusted": false, "txid": ORIGINAL,
                "vout": 0, "walletconflicts": [REPLACEMENT], "mempoolconflicts": [REPLACEMENT],
            },
            {
                "address": ADDR, "amount": -0.001, "category": "send", "confirmations": 0,
                "abandoned": false, "replaces_txid": ORIGINAL, "trusted": true,
                "txid": REPLACEMENT, "vout": 0, "walletconflicts": [ORIGINAL],
            },
            {
                "address": ADDR, "amount": -0.001, "category": "send", "confirmations": 0,
                "abandoned": true, "trusted": false, "txid": IN_MEMPOOL, "vout": 0,
                "walletconflicts": [],
            },
            {
                "address": ADDR, "amount": 0.01, "category": "receive", "confirmations": 0,
                "abandoned": false, "trusted": false, "txid": TXID, "vout": 0,
                "walletconflicts": [],
            },
        ]))
        .unwrap();
        let (kept, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        let txid = |s: &str| s.parse::<Txid>().unwrap();
        assert_eq!(
            left_out.mempool_conflicted.into_iter().collect::<Vec<_>>(),
            vec![(txid(ORIGINAL), txid(REPLACEMENT))]
        );
        assert_eq!(
            left_out.abandoned.into_iter().collect::<Vec<_>>(),
            vec![txid(IN_MEMPOOL)]
        );
        assert!(left_out.conflicted.is_empty());
        let kept: Vec<_> = kept.iter().map(|e| e.txid).collect();
        assert_eq!(kept, vec![txid(REPLACEMENT), txid(TXID)]);
    }

    fn unconfirmed_send(
        txid: &str,
        replaced_by: Option<&str>,
        mempool_conflicts: &[&str],
        abandoned: bool,
    ) -> Value {
        json!({
            "address": ADDR, "amount": -0.001, "category": "send", "confirmations": 0,
            "abandoned": abandoned, "replaced_by_txid": replaced_by,
            "mempoolconflicts": mempool_conflicts, "txid": txid, "vout": 0,
        })
    }

    #[test]
    fn a_coinbase_from_a_block_no_longer_in_the_chain_counts_as_orphaned_not_abandoned() {
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([{
            "address": ADDR, "amount": 50.0, "category": "orphan", "confirmations": 0,
            "abandoned": true, "generated": true, "mempoolconflicts": [],
            "blockhash": TXID, "blockheight": 111, "txid": ORIGINAL, "vout": 0,
            "walletconflicts": [],
        }]))
        .unwrap();
        let (kept, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        assert!(kept.is_empty());
        assert!(left_out.abandoned.is_empty());
        assert_eq!(
            left_out.orphaned.into_iter().collect::<Vec<_>>(),
            vec![ORIGINAL.parse::<Txid>().unwrap()]
        );
    }

    #[test]
    fn an_abandoned_entry_with_a_replacement_counts_as_abandoned() {
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([unconfirmed_send(
            ORIGINAL,
            Some(REPLACEMENT),
            &[REPLACEMENT],
            true
        )]))
        .unwrap();
        let (kept, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        assert!(kept.is_empty());
        assert!(left_out.mempool_conflicted.is_empty());
        assert_eq!(
            left_out.abandoned.into_iter().collect::<Vec<_>>(),
            vec![ORIGINAL.parse::<Txid>().unwrap()]
        );
    }

    #[test]
    fn a_tx_bumped_twice_names_the_tx_in_the_mempool() {
        // Both earlier versions conflict with the last one, the only one in the mempool.
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([
            unconfirmed_send(ORIGINAL, Some(REPLACEMENT), &[IN_MEMPOOL], false),
            unconfirmed_send(REPLACEMENT, Some(IN_MEMPOOL), &[IN_MEMPOOL], false),
            unconfirmed_send(IN_MEMPOOL, None, &[], false),
        ]))
        .unwrap();
        let (kept, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        let txid = |s: &str| s.parse::<Txid>().unwrap();
        assert_eq!(
            kept.iter().map(|e| e.txid).collect::<Vec<_>>(),
            [txid(IN_MEMPOOL)]
        );
        let mut conflicts: Vec<_> = left_out.mempool_conflicted.into_iter().collect();
        conflicts.sort();
        let mut expected = vec![
            (txid(ORIGINAL), txid(IN_MEMPOOL)),
            (txid(REPLACEMENT), txid(IN_MEMPOOL)),
        ];
        expected.sort();
        assert_eq!(conflicts, expected);
    }

    #[test]
    fn a_replaced_by_txid_without_a_mempool_conflict_is_kept() {
        // Core keeps replaced_by_txid on the original for good; back in the mempool, it is live.
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([unconfirmed_send(
            ORIGINAL,
            Some(REPLACEMENT),
            &[],
            false
        )]))
        .unwrap();
        let (kept, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        assert_eq!(left_out, Default::default());
        assert_eq!(kept.len(), 1);
    }

    #[test]
    fn of_two_txs_naming_each_other_only_the_one_out_of_the_mempool_is_left_out() {
        // The replacement was evicted and the original rebroadcast.
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([
            unconfirmed_send(ORIGINAL, Some(REPLACEMENT), &[], false),
            unconfirmed_send(REPLACEMENT, None, &[ORIGINAL], false),
        ]))
        .unwrap();
        let (kept, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        let txid = |s: &str| s.parse::<Txid>().unwrap();
        assert_eq!(
            kept.iter().map(|e| e.txid).collect::<Vec<_>>(),
            [txid(ORIGINAL)]
        );
        assert_eq!(
            left_out.mempool_conflicted.into_iter().collect::<Vec<_>>(),
            vec![(txid(REPLACEMENT), txid(ORIGINAL))]
        );
    }

    #[test]
    fn of_several_mempool_conflicts_the_wallets_own_replacement_is_named() {
        // IN_MEMPOOL ("f5...") lists first; the bump the wallet made comes second.
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([unconfirmed_send(
            ORIGINAL,
            Some(REPLACEMENT),
            &[IN_MEMPOOL, REPLACEMENT],
            false
        )]))
        .unwrap();
        let (_, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        let txid = |s: &str| s.parse::<Txid>().unwrap();
        assert_eq!(
            left_out.mempool_conflicted.into_iter().collect::<Vec<_>>(),
            vec![(txid(ORIGINAL), txid(REPLACEMENT))]
        );
    }

    #[test]
    fn the_replacement_named_is_one_in_the_mempool_conflicts() {
        // A stale replaced_by_txid names a tx no longer in the mempool.
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([unconfirmed_send(
            ORIGINAL,
            Some(REPLACEMENT),
            &[IN_MEMPOOL],
            false
        )]))
        .unwrap();
        let (_, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        let txid = |s: &str| s.parse::<Txid>().unwrap();
        assert_eq!(
            left_out.mempool_conflicted.into_iter().collect::<Vec<_>>(),
            vec![(txid(ORIGINAL), txid(IN_MEMPOOL))]
        );
    }

    #[test]
    fn a_receive_a_mempool_tx_conflicts_with_is_left_out_and_names_it() {
        // The receiver of a bumped payment: no replaced_by_txid, only the sender has it.
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([
            {
                "address": ADDR, "amount": 0.001, "category": "receive", "confirmations": 0,
                "abandoned": false, "mempoolconflicts": [REPLACEMENT], "trusted": false,
                "txid": ORIGINAL, "vout": 0, "walletconflicts": [REPLACEMENT],
            },
            {
                "address": ADDR, "amount": 0.001, "category": "receive", "confirmations": 0,
                "mempoolconflicts": [], "trusted": false, "txid": REPLACEMENT, "vout": 0,
                "walletconflicts": [ORIGINAL],
            },
        ]))
        .unwrap();
        let (kept, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        let txid = |s: &str| s.parse::<Txid>().unwrap();
        assert_eq!(
            left_out.mempool_conflicted.into_iter().collect::<Vec<_>>(),
            vec![(txid(ORIGINAL), txid(REPLACEMENT))]
        );
        assert_eq!(
            kept.iter().map(|e| e.txid).collect::<Vec<_>>(),
            [txid(REPLACEMENT)]
        );
    }

    #[test]
    fn a_confirmed_entry_with_mempool_conflicts_is_kept() {
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([{
            "address": ADDR, "amount": 0.001, "category": "receive", "confirmations": 2,
            "blockheight": 110, "mempoolconflicts": [REPLACEMENT], "txid": ORIGINAL, "vout": 0,
        }]))
        .unwrap();
        let (kept, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        assert_eq!(left_out, Default::default());
        assert_eq!(kept.len(), 1);
    }

    #[test]
    fn a_confirmed_entry_is_kept_whatever_its_flags() {
        // Mined after all: the replacement lost, and a mined tx is no longer abandoned.
        let page: Vec<ListTransactionEntry> = serde_json::from_value(json!([{
            "address": ADDR, "amount": -0.001, "category": "send", "confirmations": 3,
            "blockheight": 110, "abandoned": true, "replaced_by_txid": REPLACEMENT,
            "txid": ORIGINAL, "vout": 0,
        }]))
        .unwrap();
        let (kept, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
        assert_eq!(left_out, Default::default());
        assert_eq!(kept.len(), 1);
    }

    #[test]
    fn a_conflicted_listunspent_entry_is_left_out_and_named() {
        let utxos: Vec<ListUnspentEntry> = serde_json::from_value(json!([
            {
                "txid": ORIGINAL, "vout": 1, "address": ADDR, "amount": 0.0089859,
                "confirmations": -1, "spendable": true, "solvable": true, "safe": false,
            },
            {
                "txid": TXID, "vout": 0, "address": ADDR, "amount": 0.01,
                "confirmations": 2, "spendable": true, "solvable": true, "safe": true,
            },
        ]))
        .expect("a negative confirmation count must parse");
        let (kept, conflicted) = BitcoinCoreRpc::convert_list_unspent(utxos).unwrap();
        assert_eq!(
            conflicted.into_iter().collect::<Vec<_>>(),
            vec![ORIGINAL.parse::<Txid>().unwrap()]
        );
        let kept: Vec<_> = kept
            .iter()
            .map(|u| (u.txid.to_string(), u.confirmations))
            .collect();
        assert_eq!(kept, vec![(TXID.to_owned(), 2)]);
    }

    #[test]
    fn the_wallet_history_names_a_conflicted_tx_only_listunspent_shows() {
        let rpc = answering_node(vec![
            ("getblockcount", json!(112)),
            ("listtransactions", json!([])),
            (
                "listunspent",
                json!([{
                    "txid": ORIGINAL, "vout": 1, "address": ADDR, "amount": 0.0089859,
                    "confirmations": -1, "spendable": true, "solvable": true, "safe": false,
                }]),
            ),
        ]);
        let history = rpc.load_history_for_wallet("alice").unwrap();
        assert!(history.utxos.is_empty());
        assert_eq!(
            history.left_out.conflicted.into_iter().collect::<Vec<_>>(),
            vec![ORIGINAL.parse::<Txid>().unwrap()]
        );
    }

    /// A wallet listing one entry at `confirmations`, whose tx getrawtransaction
    /// answers with `error`.
    fn node_failing_to_serve(confirmations: i64, error: Value) -> BitcoinCoreRpc {
        node_failing_to_serve_with(confirmations, error, json!([]))
    }

    /// Like [`node_failing_to_serve`], with `unspent` as the listunspent answer.
    fn node_failing_to_serve_with(
        confirmations: i64,
        error: Value,
        unspent: Value,
    ) -> BitcoinCoreRpc {
        serve_node(move |method| {
            let result = match method {
                "getblockcount" => json!(112),
                "getmempoolinfo" => json!({ "loaded": true, "size": 0 }),
                "listunspent" => unspent.clone(),
                "listtransactions" => json!([{
                    "address": ADDR, "amount": 0.001, "category": "receive",
                    "confirmations": confirmations, "abandoned": false, "mempoolconflicts": [],
                    "txid": ORIGINAL, "vout": 0,
                }]),
                "getrawtransaction" => {
                    let batch = json!([{ "id": 0, "result": null, "error": error }]);
                    return ("200 OK", batch.to_string());
                }
                other => panic!("unexpected call {other}"),
            };
            (
                "200 OK",
                json!({ "result": result, "error": null }).to_string(),
            )
        })
    }

    fn not_found() -> Value {
        json!({ "code": -5, "message": "No such mempool or blockchain transaction." })
    }

    #[test]
    fn an_unconfirmed_wallet_tx_the_node_no_longer_has_is_left_out_and_named() {
        let history = node_failing_to_serve(0, not_found())
            .load_history_for_wallet("bob")
            .expect("an unconfirmed tx the node lacks must not fail the scan");
        assert!(history.wallet_txs.is_empty());
        assert_eq!(
            history.left_out.unavailable.into_iter().collect::<Vec<_>>(),
            vec![ORIGINAL.parse::<Txid>().unwrap()]
        );
    }

    #[test]
    fn the_outputs_of_an_unavailable_tx_leave_the_utxo_set_too() {
        // listunspent still listed it, then it expired before the fetch.
        let unspent = json!([{
            "txid": ORIGINAL, "vout": 0, "address": ADDR, "amount": 0.001,
            "confirmations": 0, "spendable": true, "solvable": true, "safe": false,
        }]);
        let history = node_failing_to_serve_with(0, not_found(), unspent)
            .load_history_for_wallet("bob")
            .expect("scan");
        assert!(history.utxos.is_empty());
        assert_eq!(history.left_out.unavailable.len(), 1);
    }

    #[test]
    fn a_node_still_loading_its_mempool_fails_the_scan_instead_of_listing_txs_as_gone() {
        let rpc = serve_node(|method| {
            let result = match method {
                "getblockcount" => json!(112),
                "getmempoolinfo" => json!({ "loaded": false, "size": 0 }),
                "listunspent" => json!([]),
                "listtransactions" => json!([{
                    "address": ADDR, "amount": 0.001, "category": "receive",
                    "confirmations": 0, "mempoolconflicts": [], "txid": ORIGINAL, "vout": 0,
                }]),
                "getrawtransaction" => {
                    let batch = json!([{ "id": 0, "result": null, "error": not_found() }]);
                    return ("200 OK", batch.to_string());
                }
                other => panic!("unexpected call {other}"),
            };
            (
                "200 OK",
                json!({ "result": result, "error": null }).to_string(),
            )
        });
        let error = rpc
            .load_history_for_wallet("bob")
            .expect_err("a mempool still loading cannot tell what is gone");
        assert!(
            error
                .to_string()
                .contains("the node is still loading its mempool; scan again once it has finished"),
            "{error}"
        );
    }

    /// A wallet listing one unconfirmed entry the node lacks on the first
    /// fetch; `serves_later` makes the next fetch find it. `mempool_info`
    /// is the getmempoolinfo reply as (status, body).
    fn node_refetching(mempool_info: (&'static str, String), serves_later: bool) -> BitcoinCoreRpc {
        let fetches = Arc::new(AtomicU64::new(0));
        serve_node(move |method| {
            let result = match method {
                "getblockcount" => json!(112),
                "getmempoolinfo" => return mempool_info.clone(),
                "listunspent" => json!([]),
                "listtransactions" => json!([{
                    "address": ADDR, "amount": 0.001, "category": "receive",
                    "confirmations": 0, "mempoolconflicts": [], "txid": ORIGINAL, "vout": 0,
                }]),
                "getrawtransaction" => {
                    let first = fetches.fetch_add(1, Ordering::SeqCst) == 0;
                    let answer = if serves_later && !first {
                        json!({ "id": 0, "error": null, "result": {
                            "txid": ORIGINAL, "vin": [],
                            "vout": [{ "value": 0.001, "n": 0, "scriptPubKey": { "address": ADDR } }],
                        }})
                    } else {
                        json!({ "id": 0, "result": null, "error": not_found() })
                    };
                    return ("200 OK", json!([answer]).to_string());
                }
                other => panic!("unexpected call {other}"),
            };
            (
                "200 OK",
                json!({ "result": result, "error": null }).to_string(),
            )
        })
    }

    fn loaded() -> (&'static str, String) {
        let reply = json!({ "result": { "loaded": true, "size": 1 }, "error": null });
        ("200 OK", reply.to_string())
    }

    #[test]
    fn a_tx_the_mempool_served_once_it_finished_loading_is_kept() {
        let history = node_refetching(loaded(), true)
            .load_history_for_wallet("bob")
            .expect("scan");
        assert!(
            history.left_out.unavailable.is_empty(),
            "{:?}",
            history.left_out
        );
        assert_eq!(history.wallet_txs.len(), 1);
        assert!(history
            .transactions
            .contains_key(&ORIGINAL.parse::<Txid>().unwrap()));
    }

    #[test]
    fn any_other_getmempoolinfo_error_fails_the_scan() {
        let warming_up = json!({
            "result": null, "error": { "code": -28, "message": "Loading block index..." },
        });
        let error = node_refetching(("500 Internal Server Error", warming_up.to_string()), true)
            .load_history_for_wallet("bob")
            .expect_err("a node that cannot answer is not a node that will not tell");
        assert!(error.to_string().contains("Loading block index"), "{error}");
    }

    #[test]
    fn a_node_that_will_not_tell_about_its_mempool_still_gets_the_refetch() {
        let method_not_found = json!({
            "result": null, "error": { "code": -32601, "message": "Method not found" },
        });
        for (mempool_info, what) in [
            (("403 Forbidden", String::new()), "forbidden"),
            (("200 OK", method_not_found.to_string()), "method not found"),
        ] {
            let served = node_refetching(mempool_info.clone(), true)
                .load_history_for_wallet("bob")
                .unwrap_or_else(|error| panic!("{what}: {error}"));
            assert!(served.left_out.unavailable.is_empty(), "{what}");
            let missing = node_refetching(mempool_info, false)
                .load_history_for_wallet("bob")
                .unwrap_or_else(|error| panic!("{what}: {error}"));
            assert_eq!(missing.left_out.unavailable.len(), 1, "{what}");
            assert!(missing.wallet_txs.is_empty(), "{what}");
        }
    }

    #[test]
    fn an_ancestor_the_node_cannot_find_is_skipped_without_a_second_fetch() {
        let fetches = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&fetches);
        let rpc = serve_node(move |method| {
            let result = match method {
                "getblockcount" => json!(112),
                "getmempoolinfo" => panic!("only a missing wallet tx asks about the mempool"),
                "listunspent" => json!([]),
                "listtransactions" => json!([{
                    "address": ADDR, "amount": 0.001, "category": "receive",
                    "confirmations": 3, "blockheight": 110, "txid": ORIGINAL, "vout": 0,
                }]),
                "getrawtransaction" => {
                    // The wallet tx, then its parent, which the node lacks.
                    let answer = if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                        json!({ "id": 0, "error": null, "result": {
                            "txid": ORIGINAL, "confirmations": 3,
                            "vin": [{ "txid": TXID, "vout": 0 }],
                            "vout": [{ "value": 0.001, "n": 0, "scriptPubKey": { "address": ADDR } }],
                        }})
                    } else {
                        json!({ "id": 0, "result": null, "error": not_found() })
                    };
                    return ("200 OK", json!([answer]).to_string());
                }
                other => panic!("unexpected call {other}"),
            };
            (
                "200 OK",
                json!({ "result": result, "error": null }).to_string(),
            )
        });
        let history = rpc.load_history_for_wallet("bob").expect("scan");
        assert_eq!(history.wallet_txs.len(), 1);
        assert_eq!(history.left_out, Default::default());
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            2,
            "no second fetch of the parent"
        );
    }

    #[test]
    fn a_confirmed_output_the_node_cannot_find_still_fails_the_scan() {
        // Only listunspent says the tx is confirmed.
        let rpc = serve_node(|method| {
            let result = match method {
                "getblockcount" => json!(112),
                "getmempoolinfo" => json!({ "loaded": true, "size": 0 }),
                "listtransactions" => json!([]),
                "listunspent" => json!([{
                    "txid": ORIGINAL, "vout": 0, "address": ADDR, "amount": 0.001,
                    "confirmations": 3, "spendable": true, "solvable": true, "safe": true,
                }]),
                "getrawtransaction" => {
                    let batch = json!([{ "id": 0, "result": null, "error": not_found() }]);
                    return ("200 OK", batch.to_string());
                }
                other => panic!("unexpected call {other}"),
            };
            (
                "200 OK",
                json!({ "result": result, "error": null }).to_string(),
            )
        });
        let error = rpc
            .load_history_for_wallet("bob")
            .expect_err("a confirmed output the node cannot find is a real failure");
        assert!(
            matches!(error, AnalysisError::TransactionNotFound(_)),
            "{error:?}"
        );
    }

    #[test]
    fn a_confirmed_wallet_tx_the_node_cannot_find_still_fails_the_scan() {
        let error = node_failing_to_serve(3, not_found())
            .load_history_for_wallet("bob")
            .expect_err("a confirmed tx the node cannot find is a real failure");
        assert!(
            matches!(error, AnalysisError::TransactionNotFound(_)),
            "{error:?}"
        );
    }

    #[test]
    fn any_other_error_on_an_unconfirmed_wallet_tx_still_fails_the_scan() {
        let error = node_failing_to_serve(0, json!({ "code": -1, "message": "boom" }))
            .load_history_for_wallet("bob")
            .expect_err("only not found leaves a tx out");
        assert!(
            matches!(error, AnalysisError::EnvironmentUnavailable(_)),
            "{error:?}"
        );
    }

    #[test]
    fn a_negative_getrawtransaction_depth_parses_as_unconfirmed() {
        let raw = |confirmations: i64| -> RawTransaction {
            serde_json::from_value(json!({
                "txid": ORIGINAL, "hash": ORIGINAL, "version": 2, "size": 222,
                "vsize": 141, "weight": 561, "locktime": 0,
                "vin": [{ "txid": TXID, "vout": 0, "sequence": 4294967293_u32 }],
                "vout": [{
                    "value": 0.001, "n": 0,
                    "scriptPubKey": { "address": ADDR, "type": "witness_v0_keyhash" },
                }],
                "confirmations": confirmations,
            }))
            .expect("a negative confirmation count must parse")
        };
        for (reported, read) in [(-1, 0), (0, 0), (7, 7)] {
            let tx = BitcoinCoreRpc::convert_raw_transaction(raw(reported)).unwrap();
            assert_eq!(tx.confirmations, read, "{reported}");
        }
    }

    #[test]
    fn send_amounts_reported_negative_become_their_absolute_value() {
        let entry =
            BitcoinCoreRpc::convert_list_transaction_entry(tx_entry("send", ADDR, -0.5)).unwrap();
        assert_eq!(entry.category, WalletTxCategory::Send);
        assert_eq!(entry.amount, Amount::from_sat(50_000_000));
    }

    #[test]
    fn negative_amount_outside_a_send_is_an_error() {
        for category in ["receive", "generate", "immature", "orphan"] {
            let result =
                BitcoinCoreRpc::convert_list_transaction_entry(tx_entry(category, ADDR, -1.0));
            assert_names_call_and_txid(result, "listtransactions");
        }
    }

    #[test]
    fn wallet_amount_beyond_supply_is_an_error() {
        let result = BitcoinCoreRpc::convert_list_transaction_entry(tx_entry("send", ADDR, -1e300));
        assert!(result.is_err());
    }

    #[test]
    fn negative_utxo_amount_is_an_error() {
        let result = BitcoinCoreRpc::convert_list_unspent_entry(unspent_entry(ADDR, -1.0));
        assert!(result.is_err());
    }

    #[test]
    fn negative_output_value_is_an_error() {
        let result = BitcoinCoreRpc::convert_raw_transaction(raw_tx(ADDR, -1.0));
        assert!(result.is_err());
    }

    #[test]
    fn unparseable_own_receive_address_is_an_error() {
        let result =
            BitcoinCoreRpc::convert_list_transaction_entry(tx_entry("receive", "bogus", 1.0));
        assert!(result.is_err());
    }

    #[test]
    fn unparseable_own_coinbase_address_is_an_error() {
        for category in ["generate", "immature", "orphan"] {
            let result =
                BitcoinCoreRpc::convert_list_transaction_entry(tx_entry(category, "bogus", 1.0));
            assert!(result.is_err(), "{category}");
        }
    }

    #[test]
    fn unparseable_counterparty_send_address_is_tolerated() {
        let entry = BitcoinCoreRpc::convert_list_transaction_entry(tx_entry("send", "bogus", -1.0))
            .unwrap();
        assert_eq!(entry.address, None);
        assert_eq!(entry.amount, Amount::from_sat(100_000_000));
    }

    #[test]
    fn unparseable_own_utxo_address_is_an_error() {
        let result = BitcoinCoreRpc::convert_list_unspent_entry(unspent_entry("bogus", 1.0));
        assert!(result.is_err());
    }

    #[test]
    fn unparseable_output_address_is_tolerated() {
        let tx = BitcoinCoreRpc::convert_raw_transaction(raw_tx("bogus", 1.0)).unwrap();
        assert_eq!(tx.vout[0].address, None);
        assert_eq!(tx.vout[0].value, Amount::from_sat(100_000_000));
    }

    fn assert_names_call_and_txid(result: Result<impl std::fmt::Debug, AnalysisError>, call: &str) {
        let message = result.unwrap_err().to_string();
        let body = message
            .strip_prefix("environment unavailable: ")
            .unwrap_or(&message);
        assert!(body.starts_with(&format!("{call}: ")), "{message}");
        assert!(message.contains(TXID), "{message}");
    }

    #[test]
    fn invalid_wallet_data_errors_name_the_call_and_the_txid() {
        assert_names_call_and_txid(
            BitcoinCoreRpc::convert_list_transaction_entry(tx_entry("send", ADDR, -1e300)),
            "listtransactions",
        );
        assert_names_call_and_txid(
            BitcoinCoreRpc::convert_list_transaction_entry(tx_entry("receive", "bogus", 1.0)),
            "listtransactions",
        );
        assert_names_call_and_txid(
            BitcoinCoreRpc::convert_list_unspent_entry(unspent_entry(ADDR, -1.0)),
            "listunspent",
        );
        assert_names_call_and_txid(
            BitcoinCoreRpc::convert_list_unspent_entry(unspent_entry("bogus", 1.0)),
            "listunspent",
        );
        assert_names_call_and_txid(
            BitcoinCoreRpc::convert_raw_transaction(raw_tx(ADDR, -1.0)),
            "getrawtransaction",
        );
    }

    fn envelope(reply: serde_json::Value) -> JsonRpcBatchEnvelope<RawTransaction> {
        serde_json::from_value(reply).unwrap()
    }

    fn fetch(
        reply: serde_json::Value,
    ) -> Result<stealth_model::gateway::TxFetchResults, AnalysisError> {
        let txid: Txid = TXID.parse().unwrap();
        BitcoinCoreRpc::convert_fetched(vec![(txid, envelope(reply))])
    }

    #[test]
    fn a_transaction_the_node_cannot_find_stays_per_transaction() {
        let results = fetch(json!({
            "id": 0, "result": null,
            "error": { "code": -5, "message": "No such mempool or blockchain transaction" },
        }))
        .unwrap();
        assert!(matches!(
            results[0].1,
            Err(AnalysisError::TransactionNotFound(_))
        ));
    }

    #[test]
    fn a_fetched_transaction_converts() {
        let raw = json!({
            "txid": TXID, "vin": [],
            "vout": [{ "value": 1.0, "n": 0, "scriptPubKey": { "address": ADDR } }],
        });
        let results = fetch(json!({ "id": 0, "result": raw, "error": null })).unwrap();
        assert!(results[0].1.is_ok());
    }

    #[test]
    fn other_rpc_errors_fail_the_fetch() {
        let result = fetch(json!({
            "id": 0, "result": null,
            "error": { "code": -28, "message": "Loading block index..." },
        }));
        assert!(matches!(
            result,
            Err(AnalysisError::EnvironmentUnavailable(_))
        ));
    }

    #[test]
    fn an_rpc_error_without_a_code_fails_the_fetch() {
        let result = fetch(json!({
            "id": 0, "result": null, "error": { "message": "proxy says no" },
        }));
        assert!(matches!(
            result,
            Err(AnalysisError::EnvironmentUnavailable(_))
        ));
    }

    #[test]
    fn a_null_result_fails_the_fetch() {
        let result = fetch(json!({ "id": 0, "result": null, "error": null }));
        assert!(matches!(
            result,
            Err(AnalysisError::EnvironmentUnavailable(_))
        ));
    }

    #[test]
    fn fetched_transaction_with_invalid_data_fails_the_fetch() {
        let result = fetch(json!({
            "id": 0, "error": null,
            "result": {
                "txid": TXID, "vin": [],
                "vout": [{ "value": -1.0, "n": 0, "scriptPubKey": { "address": ADDR } }],
            },
        }));
        assert!(result.is_err());
    }

    // Core's importdescriptors rescan failure (wallet/rpc/backup.cpp, v29+):
    // a common head plus one suffix naming the cause.
    const RESCAN_HEAD: &str = "Rescan failed for descriptor with timestamp 0. There was an \
        error reading a block from time 1700000000, which is after or within 7200 seconds of \
        key creation, and could contain transactions pertaining to the desc. As a result, \
        transactions and coins using this desc may not appear in the wallet.";
    const PRUNED: &str = " This error could be caused by pruning or data corruption (see \
        bitcoind log for details) and could be dealt with by downloading and rescanning the \
        relevant blocks (see -reindex option and rescanblockchain RPC).";
    const ASSUMEUTXO: &str = " This error is likely caused by an in-progress assumeutxo \
        background sync. Check logs or getchainstates RPC for assumeutxo background sync \
        progress and try again later.";
    const CORRUPTION: &str = " This error could potentially caused by data corruption. If the \
        issue persists you may want to reindex (see -reindex option).";

    fn import(code: i64, message: &str) -> super::ImportResult {
        serde_json::from_value(json!({
            "success": false,
            "error": { "code": code, "message": message },
        }))
        .unwrap()
    }

    fn rescan_failure(suffix: &str) -> super::ImportResult {
        import(-1, &format!("{RESCAN_HEAD}{suffix}"))
    }

    #[test]
    fn a_rescan_over_pruned_or_unsynced_blocks_is_history_unavailable() {
        for suffix in [PRUNED, ASSUMEUTXO] {
            match BitcoinCoreRpc::check_imports(&[rescan_failure(suffix)]) {
                Err(AnalysisError::HistoryUnavailable(message)) => assert!(
                    message.starts_with("importdescriptors: Rescan failed"),
                    "{message}"
                ),
                other => panic!("{suffix}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_rescan_failure_from_corruption_fails_the_scan() {
        match BitcoinCoreRpc::check_imports(&[rescan_failure(CORRUPTION)]) {
            Err(AnalysisError::EnvironmentUnavailable(message)) => {
                assert!(message.starts_with("importdescriptors: "), "{message}");
                assert!(
                    message.contains("potentially caused by data corruption"),
                    "{message}"
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn other_import_errors_fail_the_scan_with_their_message() {
        for code in [-4, -5, -8] {
            let result = BitcoinCoreRpc::check_imports(&[
                rescan_failure(PRUNED),
                import(code, "bad descriptor"),
            ]);
            match result {
                Err(AnalysisError::EnvironmentUnavailable(message)) => {
                    assert!(message.starts_with("importdescriptors: "), "{message}");
                    assert!(message.contains("bad descriptor"), "{message}");
                }
                other => panic!("{code}: {other:?}"),
            }
        }
    }

    #[test]
    fn successful_imports_pass() {
        let ok: super::ImportResult = serde_json::from_value(json!({ "success": true })).unwrap();
        assert!(BitcoinCoreRpc::check_imports(&[ok]).is_ok());
    }

    #[test]
    fn a_wallet_error_on_importdescriptors_fails_the_scan_with_cores_message() {
        use stealth_model::gateway::{BlockchainGateway, ResolvedDescriptor};
        let rpc = fake_node(
            "importdescriptors",
            json!({ "code": -4, "message": "Wallet is currently rescanning" }),
        );
        let error = rpc
            .scan_descriptors(
                &[ResolvedDescriptor {
                    desc: format!("addr({ADDR})"),
                    internal: false,
                    active: false,
                    range_end: 0,
                }],
                false,
                &HistoryLimit::default(),
            )
            .expect_err("the import call failed");
        match error {
            AnalysisError::EnvironmentUnavailable(message) => {
                assert_eq!(message, "importdescriptors: Wallet is currently rescanning")
            }
            other => panic!("{other:?}"),
        }
    }

    /// A node whose scan wallet holds `txcount` transactions, recording the
    /// methods called on it.
    fn node_holding(txcount: u64) -> (BitcoinCoreRpc, Arc<Mutex<Vec<String>>>) {
        let info = json!({ "result": { "txcount": txcount, "scanning": false }, "error": null });
        node_answering_getwalletinfo(("200 OK", info.to_string()))
    }

    /// Like [`node_holding`], with `info` as the getwalletinfo reply.
    fn node_answering_getwalletinfo(
        info: (&'static str, String),
    ) -> (BitcoinCoreRpc, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&calls);
        let rpc = serve_node(move |method| {
            seen.lock().unwrap().push(method.to_owned());
            let result = match method {
                "createwallet" => json!({ "name": "scan" }),
                "importdescriptors" => json!([{ "success": true }]),
                "getwalletinfo" => return info.clone(),
                "listwallets" => json!([]),
                "listwalletdir" => json!({ "wallets": [] }),
                "deriveaddresses" => json!([ADDR]),
                "getblockcount" => json!(112),
                "listtransactions" | "listunspent" => json!([]),
                "getrawtransaction" => return ("200 OK", "[]".to_owned()),
                _ => Value::Null,
            };
            (
                "200 OK",
                json!({ "result": result, "error": null }).to_string(),
            )
        });
        (rpc, calls)
    }

    fn scan_one_address(
        rpc: &BitcoinCoreRpc,
        persist: bool,
        limit: &HistoryLimit,
    ) -> Result<stealth_model::gateway::WalletHistory, AnalysisError> {
        use stealth_model::gateway::BlockchainGateway;
        rpc.scan_descriptors(
            &[ResolvedDescriptor {
                desc: format!("addr({ADDR})"),
                internal: false,
                active: false,
                range_end: 0,
            }],
            persist,
            limit,
        )
    }

    const HISTORY_CALLS: [&str; 3] = ["listtransactions", "listunspent", "getrawtransaction"];

    fn fetched_history(calls: &Arc<Mutex<Vec<String>>>) -> bool {
        calls
            .lock()
            .unwrap()
            .iter()
            .any(|method| HISTORY_CALLS.contains(&method.as_str()))
    }

    #[test]
    fn a_history_above_the_limit_stops_the_scan_before_any_of_it_is_fetched() {
        let (rpc, calls) = node_holding(5_001);
        let error = scan_one_address(&rpc, false, &HistoryLimit::default())
            .expect_err("the history is above the limit");
        assert_eq!(
            error,
            AnalysisError::HistoryTooLarge {
                of: HistoryOf::Wallet,
                tx_count: 5_001,
                limit: 5_000
            }
        );
        assert!(!fetched_history(&calls), "{:?}", calls.lock().unwrap());
        let calls = calls.lock().unwrap();
        let counted = calls.iter().position(|m| m == "getwalletinfo");
        let unloaded = calls.iter().rposition(|m| m == "unloadwallet");
        assert!(
            matches!((counted, unloaded), (Some(c), Some(u)) if c < u),
            "the scan wallet must be unloaded after the count: {calls:?}"
        );
    }

    #[test]
    fn a_history_at_the_limit_is_loaded() {
        let (rpc, calls) = node_holding(5_000);
        scan_one_address(&rpc, false, &HistoryLimit::default()).expect("at the limit");
        assert!(fetched_history(&calls), "{:?}", calls.lock().unwrap());
    }

    #[test]
    fn a_lifted_limit_loads_any_history_without_counting_it() {
        let (rpc, calls) = node_holding(50_000);
        scan_one_address(&rpc, false, &HistoryLimit::unlimited()).expect("no limit");
        assert!(fetched_history(&calls));
        assert!(!calls.lock().unwrap().iter().any(|m| m == "getwalletinfo"));
    }

    #[test]
    fn a_raised_limit_loads_a_history_up_to_it() {
        let (rpc, calls) = node_holding(50_000);
        scan_one_address(&rpc, false, &HistoryLimit::at_most(50_000)).expect("raised");
        assert!(fetched_history(&calls));
    }

    #[test]
    fn a_history_above_the_limit_is_loaded_when_the_answer_is_to_go_on() {
        let (rpc, calls) = node_holding(5_001);
        let limit = HistoryLimit {
            ask: Some(Arc::new(|_, _, _| true)),
            ..HistoryLimit::default()
        };
        scan_one_address(&rpc, false, &limit).expect("told to go on");
        assert!(fetched_history(&calls));
    }

    #[test]
    fn a_cache_wallet_above_the_limit_is_unloaded_before_any_history_is_fetched() {
        let (rpc, calls) = node_holding(5_001);
        let error = scan_one_address(&rpc, true, &HistoryLimit::default())
            .expect_err("the history is above the limit");
        assert!(matches!(error, AnalysisError::HistoryTooLarge { .. }));
        assert!(!fetched_history(&calls), "{:?}", calls.lock().unwrap());
        let calls = calls.lock().unwrap();
        assert_eq!(
            calls.last().map(String::as_str),
            Some("unloadwallet"),
            "{calls:?}"
        );
    }

    #[test]
    fn a_cache_wallet_above_the_limit_is_kept_and_loaded_when_the_answer_is_to_go_on() {
        let (rpc, calls) = node_holding(5_001);
        let limit = HistoryLimit {
            ask: Some(Arc::new(|_, _, _| true)),
            ..HistoryLimit::default()
        };
        scan_one_address(&rpc, true, &limit).expect("told to go on");
        assert!(fetched_history(&calls));
        let calls = calls.lock().unwrap();
        assert!(!calls.iter().any(|m| m == "unloadwallet"), "{calls:?}");
    }

    #[test]
    fn a_count_the_node_refuses_to_give_lets_the_scan_go_on_unchecked() {
        let forbidden = ("403 Forbidden", String::new());
        let not_found = (
            "500 Internal Server Error",
            json!({ "result": null, "error": { "code": -32601, "message": "Method not found" } })
                .to_string(),
        );
        for refusal in [forbidden, not_found] {
            for persist in [false, true] {
                let (rpc, calls) = node_answering_getwalletinfo(refusal.clone());
                scan_one_address(&rpc, persist, &HistoryLimit::default())
                    .unwrap_or_else(|e| panic!("{refusal:?} persist={persist}: {e}"));
                assert!(fetched_history(&calls), "{refusal:?}");
            }
        }
    }

    #[test]
    fn a_cache_wallet_whose_count_fails_is_unloaded_before_any_history_is_fetched() {
        let (rpc, calls) = node_answering_getwalletinfo((
            "500 Internal Server Error",
            json!({ "result": null, "error": { "code": -18, "message": "Requested wallet does not exist" } })
                .to_string(),
        ));
        assert!(scan_one_address(&rpc, true, &HistoryLimit::default()).is_err());
        assert!(!fetched_history(&calls));
        let calls = calls.lock().unwrap();
        assert_eq!(
            calls.last().map(String::as_str),
            Some("unloadwallet"),
            "{calls:?}"
        );
    }

    #[test]
    fn a_refused_count_is_warned_about_once_per_gateway() {
        let (rpc, _) = node_answering_getwalletinfo(("403 Forbidden", String::new()));
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&warnings);
        let rpc =
            rpc.with_warning_sink(move |warning| seen.lock().unwrap().push(warning.to_owned()));
        for _ in 0..3 {
            scan_one_address(&rpc, false, &HistoryLimit::default()).expect("goes on");
        }
        let warnings = warnings.lock().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("getwalletinfo"), "{warnings:?}");
    }

    #[test]
    fn a_count_reply_without_an_integer_txcount_fails_the_scan_and_unloads_the_wallet() {
        for info in [
            json!({ "scanning": false }),
            json!({ "txcount": "many" }),
            json!({ "txcount": 1.5 }),
        ] {
            for persist in [false, true] {
                let reply = json!({ "result": info, "error": null }).to_string();
                let (rpc, calls) = node_answering_getwalletinfo(("200 OK", reply));
                let error = scan_one_address(&rpc, persist, &HistoryLimit::at_most(0))
                    .expect_err("no count to check");
                assert!(
                    matches!(error, AnalysisError::EnvironmentUnavailable(ref m) if m.contains("txcount")),
                    "{info} persist={persist}: {error:?}"
                );
                assert!(!fetched_history(&calls), "{info}");
                let calls = calls.lock().unwrap();
                assert_eq!(
                    calls.last().map(String::as_str),
                    Some("unloadwallet"),
                    "{calls:?}"
                );
            }
        }
    }

    #[test]
    fn any_other_getwalletinfo_failure_still_fails_the_scan() {
        let (rpc, calls) = node_answering_getwalletinfo((
            "500 Internal Server Error",
            json!({ "result": null, "error": { "code": -18, "message": "Requested wallet does not exist" } })
                .to_string(),
        ));
        assert!(scan_one_address(&rpc, false, &HistoryLimit::default()).is_err());
        assert!(!fetched_history(&calls));
    }

    #[test]
    fn a_node_error_from_getdescriptorinfo_is_not_blamed_on_the_descriptor() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = fake_node(
            "getdescriptorinfo",
            json!({ "code": -28, "message": "Loading block index..." }),
        );
        let error = rpc
            .normalize_descriptor(&format!("addr({ADDR})"))
            .expect_err("the node is warming up");
        assert_eq!(
            error,
            AnalysisError::EnvironmentUnavailable(
                "getdescriptorinfo: Loading block index...".into()
            )
        );
    }

    #[test]
    fn a_descriptor_core_cannot_parse_is_a_descriptor_error() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = fake_node(
            "getdescriptorinfo",
            json!({ "code": -5, "message": "Address is not valid" }),
        );
        let error = rpc
            .normalize_descriptor("addr(bogus)")
            .expect_err("Core rejected it");
        assert!(
            matches!(error, AnalysisError::DescriptorNormalization { .. }),
            "{error:?}"
        );
    }

    const MULTIPATH: &str = "wpkh(tpubD6NzVbkrYhZ4X/<0;1>/*)";
    const RECEIVE: &str = "wpkh(tpubD6NzVbkrYhZ4X/0/*)#aaaaaaaa";
    const CHANGE: &str = "wpkh(tpubD6NzVbkrYhZ4X/1/*)#bbbbbbbb";

    #[test]
    fn a_multipath_descriptor_normalizes_to_every_path_core_expands() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = answering_node(vec![(
            "getdescriptorinfo",
            json!({ "descriptor": RECEIVE, "multipath_expansion": [RECEIVE, CHANGE] }),
        )]);
        assert_eq!(
            rpc.normalize_descriptor(MULTIPATH).expect("normalize"),
            vec![RECEIVE.to_owned(), CHANGE.to_owned()]
        );
    }

    #[test]
    fn a_single_path_descriptor_normalizes_to_core_s_descriptor() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = answering_node(vec![(
            "getdescriptorinfo",
            json!({ "descriptor": RECEIVE }),
        )]);
        assert_eq!(
            rpc.normalize_descriptor("wpkh(tpubD6NzVbkrYhZ4X/0/*)")
                .expect("normalize"),
            vec![RECEIVE.to_owned()]
        );
    }

    #[test]
    fn a_multipath_descriptor_without_core_s_expansion_fails_instead_of_scanning_one_path() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = answering_node(vec![(
            "getdescriptorinfo",
            json!({ "descriptor": RECEIVE }),
        )]);
        let error = rpc
            .normalize_descriptor(MULTIPATH)
            .expect_err("only the first path would be scanned");
        let AnalysisError::DescriptorNormalization {
            descriptor,
            message,
        } = error
        else {
            panic!("{error:?}");
        };
        assert_eq!(descriptor, MULTIPATH);
        assert!(message.contains("multipath"), "{message}");
        assert!(message.contains("29.0"), "{message}");
    }

    #[test]
    fn a_multipath_descriptor_with_an_empty_expansion_fails_instead_of_scanning_nothing() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = answering_node(vec![(
            "getdescriptorinfo",
            json!({ "descriptor": RECEIVE, "multipath_expansion": [] }),
        )]);
        let error = rpc
            .normalize_descriptor(MULTIPATH)
            .expect_err("no path would be scanned");
        assert!(
            matches!(
                &error,
                AnalysisError::DescriptorNormalization { message, .. } if message.contains("multipath")
            ),
            "{error:?}"
        );
    }

    #[test]
    fn an_index_state_the_node_will_not_give_counts_as_no_txindex() {
        use stealth_model::gateway::BlockchainGateway;
        for error in [
            json!({ "code": -32601, "message": "Method not found" }),
            serde_json::Value::Null,
        ] {
            let rpc = fake_node("getindexinfo", error.clone());
            assert_eq!(rpc.txindex_synced(), Ok(false), "{error}");
        }
    }

    #[test]
    fn any_other_index_probe_failure_fails() {
        use stealth_model::gateway::BlockchainGateway;
        let rpc = fake_node(
            "getindexinfo",
            json!({ "code": -28, "message": "Loading block index..." }),
        );
        assert!(rpc.txindex_synced().is_err());
    }

    #[test]
    fn a_transaction_not_found_names_getrawtransaction() {
        let results = fetch(json!({
            "id": 0, "result": null,
            "error": { "code": -5, "message": "No such mempool or blockchain transaction" },
        }))
        .unwrap();
        let message = results[0].1.as_ref().unwrap_err().to_string();
        assert!(
            message.contains(&format!("getrawtransaction {TXID}")),
            "{message}"
        );
    }

    #[test]
    fn an_invalid_txid_names_the_call() {
        let bad = "zz";
        let lt: ListTransactionEntry = serde_json::from_value(json!({
            "txid": bad, "address": ADDR, "category": "receive", "amount": 1.0,
        }))
        .unwrap();
        let lu: ListUnspentEntry = serde_json::from_value(json!({
            "txid": bad, "vout": 0, "address": ADDR, "amount": 1.0,
        }))
        .unwrap();
        let tx: RawTransaction =
            serde_json::from_value(json!({ "txid": bad, "vin": [], "vout": [] })).unwrap();
        let vin: RawTransaction = serde_json::from_value(json!({
            "txid": TXID, "vin": [{ "txid": bad, "vout": 0 }], "vout": [],
        }))
        .unwrap();
        let cases = [
            (
                BitcoinCoreRpc::convert_list_transaction_entry(lt).map(|_| ()),
                "listtransactions",
            ),
            (
                BitcoinCoreRpc::convert_list_unspent_entry(lu).map(|_| ()),
                "listunspent",
            ),
            (
                BitcoinCoreRpc::convert_raw_transaction(tx).map(|_| ()),
                "getrawtransaction",
            ),
            (
                BitcoinCoreRpc::convert_raw_transaction(vin).map(|_| ()),
                "getrawtransaction",
            ),
        ];
        for (result, method) in cases {
            let message = result.unwrap_err().to_string();
            assert!(
                message.contains(&format!("{method}: invalid txid 'zz'")),
                "{message}"
            );
        }
    }

    #[test]
    fn an_invalid_derived_address_names_deriveaddresses() {
        use stealth_model::gateway::{BlockchainGateway, ResolvedDescriptor};
        let rpc = fake_node(
            "deriveaddresses",
            json!(r#"{"result": ["bogus"], "error": null}"#),
        );
        let message = rpc
            .derive_addresses(&ResolvedDescriptor {
                desc: format!("addr({ADDR})"),
                internal: false,
                active: false,
                range_end: 0,
            })
            .expect_err("bogus address")
            .to_string();
        assert!(
            message.contains("deriveaddresses: invalid address 'bogus'"),
            "{message}"
        );
    }

    #[test]
    fn only_a_misc_error_that_is_a_rescan_failure_counts() {
        // The pruning wording under another code, and a -1 that is not a rescan failure.
        for result in [
            import(-4, &format!("{RESCAN_HEAD}{PRUNED}")),
            import(-1, &format!("Some other failure.{PRUNED}")),
        ] {
            assert!(
                matches!(
                    BitcoinCoreRpc::check_imports(&[result]),
                    Err(AnalysisError::EnvironmentUnavailable(_))
                ),
                "must fail the scan"
            );
        }
    }
}
