//! Scan wallets: create, import, cache, unload and abort, and the rescan progress poller.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin::hashes::{sha256, Hash};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use stealth_model::error::{AnalysisError, HistoryUnavailableReason, InputRef};
use stealth_model::gateway::{BlockchainGateway, ResolvedDescriptor};
use stealth_model::progress::{ScanPhase, ScanProgress};

use crate::rpc::{
    import_call_error, needs_private_keys, wallet_call_error, BitcoinCoreRpc,
    RESCAN_BLOCKS_MISSING, RPC_MISC_ERROR,
};
use crate::scrub::{refused_by, without_inputs};

impl BitcoinCoreRpc {
    /// A failed import is unserved history only when Core says the rescan
    /// hit blocks it does not have (pruned, or an assumeutxo background sync
    /// still running); corruption or any other import error fails the scan.
    /// Core's messages quote the descriptors, so their text is taken out.
    fn check_imports(
        results: &[ImportResult],
        descriptors: &[ResolvedDescriptor],
    ) -> Result<(), AnalysisError> {
        if results.iter().all(|result| result.success) {
            return Ok(());
        }
        let failures: Vec<&ImportError> = results
            .iter()
            .filter(|result| !result.success)
            .filter_map(|result| result.error.as_ref())
            .collect();
        let inputs: Vec<String> = descriptors.iter().map(|d| d.desc.clone()).collect();
        // Core gives the same failure once per descriptor; each is said once.
        let messages = failures
            .iter()
            .map(|error| {
                without_inputs(&error.message, &inputs)
                    .unwrap_or_else(|| refused_by("importdescriptors").to_owned())
            })
            .fold(Vec::<String>::new(), |said, message| {
                if said.contains(&message) {
                    said
                } else {
                    [said, vec![message]].concat()
                }
            })
            .join("; ");
        // A hardened step after a public key is the descriptor's fault; results come in
        // the order of the descriptors imported, which names it.
        if let Some((index, refused)) = results.iter().enumerate().find_map(|(index, result)| {
            result
                .error
                .as_ref()
                .filter(|error| !result.success && needs_private_keys(&error.message))
                .map(|error| (index, error))
        }) {
            return Err(AnalysisError::invalid_input(
                InputRef::Resolved(index),
                without_inputs(&refused.message, &inputs)
                    .unwrap_or_else(|| refused_by("importdescriptors").to_owned()),
            ));
        }
        let all_unservable = !failures.is_empty()
            && failures.iter().all(|error| {
                error.code == Some(RPC_MISC_ERROR)
                    && error.message.starts_with("Rescan failed")
                    && RESCAN_BLOCKS_MISSING
                        .iter()
                        .any(|cause| error.message.contains(cause))
            });
        if all_unservable {
            // Core names one cause per failure; any assumeutxo one means the sync is not done.
            let reason = if failures
                .iter()
                .any(|error| error.message.contains(RESCAN_BLOCKS_MISSING[1]))
            {
                HistoryUnavailableReason::AssumeUtxo
            } else {
                HistoryUnavailableReason::Pruned
            };
            return Err(AnalysisError::history_unavailable(
                reason,
                format!("importdescriptors: {messages}"),
            ));
        }
        // Core's code of the first failure; the message keeps every one.
        Err(match failures.iter().find_map(|error| error.code) {
            Some(code) => AnalysisError::rpc("importdescriptors", String::new(), code, messages),
            None => AnalysisError::unexpected_reply(format!("importdescriptors: {messages}")),
        })
    }

    pub(crate) fn create_watch_only_wallet(&self, wallet_name: &str) -> Result<(), AnalysisError> {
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
            .map_err(wallet_call_error)?;
        Ok(())
    }

    pub(crate) fn unload_wallet(&self, wallet_name: &str) {
        let _ = self.call::<Value>(None, "unloadwallet", vec![json!(wallet_name)]);
    }

    fn list_wallets(&self) -> Result<Vec<String>, AnalysisError> {
        self.call_rpc::<Vec<String>>(None, "listwallets", Vec::new())
            .map_err(wallet_call_error)
    }

    fn list_wallet_dir(&self) -> Result<Vec<String>, AnalysisError> {
        let response = self
            .call_rpc::<ListWalletDirResponse>(None, "listwalletdir", Vec::new())
            .map_err(wallet_call_error)?;
        Ok(response.wallets.into_iter().map(|w| w.name).collect())
    }

    // Loading a wallet whose best block is behind the tip makes Core
    // rescan only the missing blocks (the cheap catch-up we want).
    fn load_wallet(&self, wallet_name: &str) -> Result<(), AnalysisError> {
        let _ = self
            .call_rpc::<Value>(None, "loadwallet", vec![json!(wallet_name)])
            .map_err(wallet_call_error)?;
        Ok(())
    }

    // A per-cache-name lock so in-process scans sharing a persistent cache
    // wallet serialise their create/import/read instead of racing.
    pub(crate) fn cache_lock(&self, wallet_name: &str) -> Arc<Mutex<()>> {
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
    pub(crate) fn ensure_cache_wallet(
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
    pub(crate) fn build_cache(
        &self,
        wallet_name: &str,
        descriptors: &[ResolvedDescriptor],
        sink: &Option<ScanProgress>,
    ) -> Result<(), AnalysisError> {
        self.import_descriptors(wallet_name, descriptors, sink)?;
        if sink.as_ref().is_some_and(ScanProgress::cancel_requested) {
            return Err(AnalysisError::cancelled(false));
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
            .ok_or(AnalysisError::empty_descriptor(InputRef::Unplaced))?;
        let mut params = vec![json!(first.desc)];
        if first.desc.contains('*') {
            params.push(json!([0, 0]));
        }
        let addresses: Vec<String> = self.call(None, "deriveaddresses", params)?;
        let first = addresses.into_iter().next().ok_or_else(|| {
            AnalysisError::unexpected_reply("deriveaddresses: the descriptor derives no address")
        })?;
        // Sent on to setlabel and getaddressinfo, so it must be an address, not whatever a
        // server that is not Core echoed back.
        first
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .map(|_| first.clone())
            .map_err(|_| AnalysisError::unexpected_reply(crate::gateway::NOT_AN_ADDRESS))
    }

    // Import the descriptors into an already-created wallet, forwarding
    // Core's synchronous rescan progress to the sink when present.
    pub(crate) fn import_descriptors(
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
        Self::check_imports(&import_results, descriptors)
    }

    // unloadwallet fails while a rescan is running, so the guard aborts first.
    pub(crate) fn abort_rescan(&self, wallet_name: &str) {
        let _ = self.call::<Value>(Some(wallet_name), "abortrescan", Vec::new());
    }

    // Take-on-use keeps the per-thread map self-cleaning.
    pub(crate) fn take_progress_sink(&self) -> Option<ScanProgress> {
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

/// Whether a cache wallet was reused or freshly created (and thus still
/// needs its descriptors imported).
pub(crate) enum CacheState {
    Reused,
    Created,
}

/// RAII guard that calls `unloadwallet` when dropped, ensuring cleanup
/// even when an early `?` return skips the normal unload path. Setting
/// `disarmed` keeps a persistent cache wallet alive on success.
pub(crate) struct WalletGuard<'a> {
    pub(crate) rpc: &'a BitcoinCoreRpc,
    pub(crate) name: &'a str,
    pub(crate) disarmed: bool,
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

pub(crate) fn without_checksum(desc: &str) -> String {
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
pub(crate) fn scan_wallet_name(timestamp_millis: u128) -> String {
    static SCAN_WALLET_COUNTER: AtomicU64 = AtomicU64::new(0);
    let sequence = SCAN_WALLET_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("_stealth_scan_{timestamp_millis}_{pid}_{sequence}")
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

#[cfg(test)]
mod tests {
    use super::{cache_wallet_name, scan_wallet_name, BitcoinCoreRpc};
    use crate::test_support::{fake_node, ADDR};
    use serde_json::json;
    use stealth_model::error::{AnalysisError, HistoryUnavailableReason, InputRef};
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
        for (suffix, why) in [
            (
                PRUNED,
                stealth_model::error::HistoryUnavailableReason::Pruned,
            ),
            (
                ASSUMEUTXO,
                stealth_model::error::HistoryUnavailableReason::AssumeUtxo,
            ),
        ] {
            match BitcoinCoreRpc::check_imports(&[rescan_failure(suffix)], &[]) {
                Err(AnalysisError::HistoryUnavailable {
                    reason, message, ..
                }) => {
                    assert_eq!(reason, why, "{suffix}");
                    assert!(
                        message.starts_with("importdescriptors: Rescan failed"),
                        "{message}"
                    );
                }
                other => panic!("{suffix}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_rescan_failure_from_corruption_fails_the_scan() {
        match BitcoinCoreRpc::check_imports(&[rescan_failure(CORRUPTION)], &[]) {
            Err(AnalysisError::Rpc {
                method,
                code: -1,
                message,
                ..
            }) => {
                assert_eq!(method, "importdescriptors");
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
            let result = BitcoinCoreRpc::check_imports(
                &[rescan_failure(PRUNED), import(code, "bad descriptor")],
                &[],
            );
            // The first failure's code is the rescan's -1; the message keeps both.
            match result {
                Err(AnalysisError::Rpc {
                    method,
                    code: -1,
                    message,
                    ..
                }) => {
                    assert_eq!(method, "importdescriptors");
                    assert!(message.contains("bad descriptor"), "{message}");
                }
                other => panic!("{code}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_import_error_that_quotes_the_descriptor_leaves_no_key_in_the_error() {
        use crate::test_support::PUBLISHED_KEYS;
        for key in PUBLISHED_KEYS {
            let chars: Vec<char> = key.chars().collect();
            let groups: Vec<String> = chars.chunks(3).map(|g| g.iter().collect()).collect();
            for typed in [key.to_owned(), groups.join(" "), groups.join("-")] {
                let desc = format!("wpkh({typed}/0/*)");
                let refused = import(-5, &format!("Invalid descriptor {desc}, key {typed}"));
                let descriptor = ResolvedDescriptor {
                    desc,
                    internal: false,
                    active: false,
                    range_end: 0,
                };
                let error =
                    BitcoinCoreRpc::check_imports(&[refused], &[descriptor]).expect_err("refused");
                for text in [error.to_string(), format!("{error:?}")] {
                    for source in [key, typed.as_str()] {
                        let chars: Vec<char> = source.chars().collect();
                        for window in chars.windows(4) {
                            let window: String = window.iter().collect();
                            assert!(!text.contains(&window), "{window:?} in {text}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn one_rescan_failure_for_every_descriptor_is_said_once() {
        // Core repeats its long message once per descriptor whose rescan failed.
        let failures = [rescan_failure(PRUNED), rescan_failure(PRUNED)];
        let error = BitcoinCoreRpc::check_imports(&failures, &[]).expect_err("pruned");
        let message = error.to_string();
        assert_eq!(message.matches("Rescan failed").count(), 1, "{message}");
    }

    #[test]
    fn a_hardened_step_after_a_public_key_is_invalid_input_named_by_its_import() {
        // Core takes such a descriptor in getdescriptorinfo and refuses it on import.
        let ok: super::ImportResult = serde_json::from_value(json!({ "success": true })).unwrap();
        let refused = import(
            -4,
            "Cannot expand descriptor. Probably because of hardened derivations without \
             private keys provided",
        );
        assert!(
            matches!(
                BitcoinCoreRpc::check_imports(&[ok, refused], &[]),
                Err(AnalysisError::InvalidInput {
                    input: InputRef::Resolved(1),
                    ref reason, .. }) if reason.contains("hardened")
            ),
            "must be the second input's fault"
        );
    }

    fn cache_scan(rpc: &BitcoinCoreRpc) -> AnalysisError {
        use stealth_model::gateway::BlockchainGateway;
        rpc.scan_descriptors(
            &[ResolvedDescriptor {
                desc: format!("addr({ADDR})"),
                internal: false,
                active: false,
                range_end: 0,
            }],
            true,
            &HistoryLimit::default(),
        )
        .expect_err("the cache wallet cannot be had")
    }

    #[test]
    fn a_node_without_wallet_support_is_unserved_history_on_the_cache_path_too() {
        let rpc = fake_node(
            "listwallets",
            json!({ "code": -32601, "message": "Method not found" }),
        );
        let error = cache_scan(&rpc);
        assert!(
            matches!(
                &error,
                AnalysisError::HistoryUnavailable {
                    reason: HistoryUnavailableReason::NoWalletSupport,
                    message, .. } if message.starts_with("listwallets: ")
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_cache_wallet_a_pruned_node_cannot_load_is_unserved_history() {
        use crate::test_support::serve_node;
        let rpc = serve_node(|method| {
            let result = match method {
                "listwallets" => json!([]),
                "listwalletdir" => json!({ "wallets": [{ "name": super::cache_wallet_name(&[
                    ResolvedDescriptor {
                        desc: format!("addr({ADDR})"),
                        internal: false,
                        active: false,
                        range_end: 0,
                    },
                ]) }] }),
                "loadwallet" => {
                    // Core's text (wallet/wallet.cpp), behind loadwallet's own prefix.
                    let error = json!({
                        "code": -4,
                        "message": "Wallet loading failed. Prune: last wallet synchronisation \
                                    goes beyond pruned data. You need to -reindex (download the \
                                    whole blockchain again in case of a pruned node)",
                    });
                    let reply = json!({ "result": null, "error": error });
                    return ("500 Internal Server Error", reply.to_string());
                }
                other => panic!("unexpected call {other}"),
            };
            (
                "200 OK",
                json!({ "result": result, "error": null }).to_string(),
            )
        });
        let error = cache_scan(&rpc);
        assert!(
            matches!(
                &error,
                AnalysisError::HistoryUnavailable {
                    reason: HistoryUnavailableReason::Pruned,
                    message, .. } if message.starts_with("loadwallet: ")
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_hardened_step_refusal_that_quotes_the_descriptor_keeps_no_trace_of_it() {
        use crate::test_support::PUBLISHED_KEYS;
        let key = PUBLISHED_KEYS[1];
        let desc = format!("wpkh({key}/0h/*)");
        let refused = import(
            -4,
            &format!("Cannot expand descriptor. Probably because of hardened derivations without private keys provided: {desc}"),
        );
        let descriptor = ResolvedDescriptor {
            desc,
            internal: false,
            active: false,
            range_end: 0,
        };
        let error = BitcoinCoreRpc::check_imports(&[refused], &[descriptor]).expect_err("refused");
        assert!(
            matches!(error, AnalysisError::InvalidInput { .. }),
            "{error:?}"
        );
        let chars: Vec<char> = key.chars().collect();
        for text in [error.to_string(), format!("{error:?}")] {
            for window in chars.windows(4) {
                let window: String = window.iter().collect();
                assert!(!text.contains(&window), "{window:?} in {text}");
            }
        }
    }

    #[test]
    fn successful_imports_pass() {
        let ok: super::ImportResult = serde_json::from_value(json!({ "success": true })).unwrap();
        assert!(BitcoinCoreRpc::check_imports(&[ok], &[]).is_ok());
    }

    #[test]
    fn a_wallet_still_rescanning_on_importdescriptors_is_a_busy_node() {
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
        assert_eq!(
            error,
            AnalysisError::node_busy(
                "importdescriptors: Wallet is currently rescanning",
                Some(-4)
            )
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
                    BitcoinCoreRpc::check_imports(&[result], &[]),
                    Err(AnalysisError::Rpc { .. })
                ),
                "must fail the scan"
            );
        }
    }

    #[test]
    fn a_marker_that_is_not_an_address_is_never_quoted_or_sent_on() {
        use crate::test_support::PUBLISHED_KEYS;
        let key = PUBLISHED_KEYS[0];
        let desc = format!("wpkh({key}/0/*)");
        let rpc = crate::test_support::answering_node(vec![("deriveaddresses", json!([desc]))]);
        let descriptor = ResolvedDescriptor {
            desc: desc.clone(),
            internal: false,
            active: false,
            range_end: 0,
        };
        let error = rpc
            .marker_address(&[descriptor])
            .expect_err("not an address");
        assert!(
            matches!(error, AnalysisError::UnexpectedReply { .. }),
            "{error:?}"
        );
        let shown = format!("{error} {error:?}");
        let chars: Vec<char> = key.chars().collect();
        for window in chars.windows(4) {
            let window: String = window.iter().collect();
            assert!(!shown.contains(&window), "{window:?} in {shown}");
        }
    }

    #[test]
    fn a_descriptor_that_derives_no_marker_address_is_an_unexpected_reply() {
        let rpc = crate::test_support::answering_node(vec![("deriveaddresses", json!([]))]);
        let descriptor = ResolvedDescriptor {
            desc: format!("addr({ADDR})"),
            internal: false,
            active: false,
            range_end: 0,
        };
        let error = rpc
            .marker_address(&[descriptor])
            .expect_err("no address to mark");
        assert!(
            matches!(error, AnalysisError::UnexpectedReply { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn an_import_error_without_a_code_is_a_reply_that_cannot_be_read() {
        let failure: super::ImportResult = serde_json::from_value(json!({
            "success": false,
            "error": { "message": "no code here" },
        }))
        .unwrap();
        assert_eq!(
            BitcoinCoreRpc::check_imports(&[failure], &[]),
            Err(AnalysisError::unexpected_reply(
                "importdescriptors: no code here"
            ))
        );
    }

    #[test]
    fn a_scan_cancelled_during_the_import_stops_before_marking_the_cache_complete() {
        use std::sync::{Arc, Mutex};
        use stealth_model::progress::ScanProgress;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&calls);
        let rpc = crate::test_support::serve_node(move |method| {
            seen.lock().unwrap().push(method.to_owned());
            let result = match method {
                "importdescriptors" => json!([{ "success": true }]),
                "abortrescan" => json!(true),
                "getwalletinfo" => json!({ "scanning": false }),
                other => panic!("unexpected call {other}"),
            };
            (
                "200 OK",
                json!({ "result": result, "error": null }).to_string(),
            )
        });
        let sink = ScanProgress::new();
        sink.request_cancel();
        let descriptor = ResolvedDescriptor {
            desc: format!("addr({ADDR})"),
            internal: false,
            active: false,
            range_end: 0,
        };
        let error = rpc
            .build_cache("w", &[descriptor], &Some(sink))
            .expect_err("a cancelled scan must not finish the cache");
        assert_eq!(error, AnalysisError::cancelled(false));
        assert!(
            !calls.lock().unwrap().iter().any(|m| m == "setlabel"),
            "the marker was set on a cancelled build"
        );
    }
}
