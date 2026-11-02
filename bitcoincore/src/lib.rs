mod config;
mod decode;
mod history;
mod rpc;
#[cfg(test)]
mod test_support;

pub use config::{
    default_cookie_candidates, network_datadir_subdir, network_for_rpc_port, read_cookie_file,
    BitcoinCoreConfig, RpcAuth,
};
pub use rpc::BitcoinCoreRpc;

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Address, OutPoint, Txid};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use stealth_model::descriptor::{is_multipath, is_ranged};
use stealth_model::error::AnalysisError;
use stealth_model::gateway::{
    BlockchainGateway, DecodedTransaction, ResolvedDescriptor, TxFetchResults, UtxoSetResults,
    WalletHistory,
};
use stealth_model::progress::{ScanPhase, ScanProgress};
use stealth_model::scan::HistoryLimit;

use rpc::{
    descriptor_info_error, history_unavailable, import_call_error, utxo_set_answers, JsonRpcError,
    RpcError, RESCAN_BLOCKS_MISSING, RPC_METHOD_NOT_FOUND, RPC_MISC_ERROR,
};

impl BitcoinCoreRpc {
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

#[cfg(test)]
mod tests {
    use super::{cache_wallet_name, scan_wallet_name, BitcoinCoreRpc};
    use crate::test_support::{answering_node, fake_node, ADDR};
    use serde_json::json;
    use stealth_model::error::AnalysisError;
    use stealth_model::gateway::ResolvedDescriptor;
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
