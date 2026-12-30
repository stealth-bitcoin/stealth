//! The BlockchainGateway implementation over Bitcoin Core's RPC.

use std::collections::HashSet;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, OutPoint, Txid};
use serde::Deserialize;
use serde_json::{json, Value};
use stealth_model::descriptor::{is_multipath, is_ranged};
use stealth_model::error::{AnalysisError, InputRef};
use stealth_model::gateway::{
    BlockchainGateway, DecodedTransaction, ResolvedDescriptor, TxFetchResults, UtxoSetResults,
    WalletHistory,
};
use stealth_model::progress::{ScanPhase, ScanProgress};
use stealth_model::scan::HistoryLimit;

use crate::rpc::{
    derive_error, descriptor_info_error, utxo_set_answers, BitcoinCoreRpc, JsonRpcError, RpcError,
    RPC_METHOD_NOT_FOUND,
};
use crate::wallet::{cache_wallet_name, scan_wallet_name, CacheState, WalletGuard};

/// deriveaddresses answered with a value that is not an address; the value is never quoted.
pub(crate) const NOT_AN_ADDRESS: &str =
    "deriveaddresses: the node answered with a value that is not an address";

impl BlockchainGateway for BitcoinCoreRpc {
    fn normalize_descriptor(&self, descriptor: &str) -> Result<Vec<String>, AnalysisError> {
        let canonical = hardened_as_h(descriptor);
        let response = self
            .call_rpc::<DescriptorInfo>(None, "getdescriptorinfo", vec![json!(canonical)])
            .map_err(descriptor_info_error)?;
        match response.multipath_expansion {
            Some(paths) if !paths.is_empty() => Ok(paths),
            // `descriptor` alone would be the first path, a partial scan.
            _ if is_multipath(&canonical) => Err(AnalysisError::invalid_input(
                InputRef::Unplaced,
                "this node does not expand multipath descriptors (Bitcoin Core 29.0 \
                         or later does); pass each path as its own descriptor",
            )),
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
        let strings: Vec<String> = self
            .call_rpc(None, "deriveaddresses", params)
            .map_err(derive_error)?;
        // The reply to a call that carried the descriptor may be the descriptor itself, from
        // a server that is not Core: neither it nor the parser's reading of it is quoted.
        strings
            .into_iter()
            .map(|s| {
                s.parse::<Address<NetworkUnchecked>>()
                    .map_err(|_| AnalysisError::unexpected_reply(NOT_AN_ADDRESS))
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
            self.finish_descriptor_scan(&wallet_name, descriptors, limit.max_own_transfers)
        } else {
            let wallet_name = scan_wallet_name(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|error| AnalysisError::internal(format!("system clock: {error}")))?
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
            self.finish_descriptor_scan(&wallet_name, descriptors, limit.max_own_transfers)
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
        // An empty set: no walk past the ancestor depth.
        let mut history = self.load_history_for_wallet(wallet_name, &HashSet::new(), Some(0))?;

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

    fn pruned(&self) -> Result<bool, AnalysisError> {
        match self.call_rpc::<Value>(None, "getblockchaininfo", vec![]) {
            Ok(info) => Ok(info["pruned"] == json!(true)),
            // A node that will not tell counts as not pruned, as for the txindex.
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

#[derive(Debug, Deserialize)]
struct DescriptorInfo {
    descriptor: String,
    #[serde(default)]
    multipath_expansion: Option<Vec<String>>,
}

/// `descriptor` as it goes to `getdescriptorinfo`. Core keeps the hardened
/// marker it was given; one spelling keeps the cache name and the stored
/// descriptors comparable. Exported only with the `fuzzing` feature, which is
/// unstable and outside semver: not part of the crate's API.
#[doc(hidden)]
pub fn hardened_as_h(descriptor: &str) -> String {
    descriptor.replace('\'', "h")
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListDescriptorsResponse {
    pub(crate) descriptors: Vec<DescriptorRecord>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DescriptorRecord {
    pub(crate) desc: String,
    internal: Option<bool>,
    active: Option<bool>,
    range: Option<DescriptorRange>,
    /// The index after the highest one the wallet has seen used, as Core 25.0 and later name it.
    pub(crate) next_index: Option<u32>,
    /// The same, under the name Core has given it since 22.0.
    pub(crate) next: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum DescriptorRange {
    Single(u32),
    Pair([u32; 2]),
}

#[cfg(test)]
mod tests {
    use crate::test_support::{answering_node, fake_node, ADDR};
    use serde_json::json;
    use stealth_model::error::{AnalysisError, InputRef};

    #[test]
    fn a_descriptor_the_node_cannot_derive_without_private_keys_is_invalid_input() {
        use stealth_model::gateway::{BlockchainGateway, ResolvedDescriptor};
        let rpc = fake_node(
            "deriveaddresses",
            json!({ "code": -5, "message": "Cannot derive script without private keys" }),
        );
        let error = rpc
            .derive_addresses(&ResolvedDescriptor {
                desc: format!("addr({ADDR})"),
                internal: false,
                active: false,
                range_end: 0,
            })
            .expect_err("a hardened step after a public key");
        assert!(
            matches!(
                &error,
                AnalysisError::InvalidInput {
                    input: InputRef::Unplaced,
                    ..
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn an_address_the_node_derives_that_cannot_be_read_is_an_unexpected_reply() {
        use stealth_model::gateway::{BlockchainGateway, ResolvedDescriptor};
        let rpc = answering_node(vec![("deriveaddresses", json!(["not-an-address"]))]);
        let error = rpc
            .derive_addresses(&ResolvedDescriptor {
                desc: format!("addr({ADDR})"),
                internal: false,
                active: false,
                range_end: 0,
            })
            .expect_err("not an address");
        assert!(
            matches!(&error, AnalysisError::UnexpectedReply { message: m, .. } if m.starts_with("deriveaddresses: ")),
            "{error:?}"
        );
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
            AnalysisError::node_busy("getdescriptorinfo: Loading block index...", Some(-28))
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
            matches!(error, AnalysisError::InvalidInput { .. }),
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
        let AnalysisError::InvalidInput {
            input: InputRef::Unplaced,
            reason: message,
            ..
        } = error
        else {
            panic!("{error:?}");
        };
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
                AnalysisError::InvalidInput { reason, .. } if reason.contains("multipath")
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
    fn a_node_says_whether_it_is_pruned_and_one_that_will_not_tell_counts_as_not() {
        use stealth_model::gateway::BlockchainGateway;
        for (pruned, says) in [(json!(true), true), (json!(false), false)] {
            let rpc = answering_node(vec![("getblockchaininfo", json!({ "pruned": pruned }))]);
            assert_eq!(rpc.pruned(), Ok(says));
        }
        let rpc = fake_node(
            "getblockchaininfo",
            json!({ "code": -32601, "message": "Method not found" }),
        );
        assert_eq!(rpc.pruned(), Ok(false));
    }

    #[test]
    fn a_descriptor_without_an_address_is_invalid_input() {
        use stealth_model::gateway::{BlockchainGateway, ResolvedDescriptor};
        // Core's answer to deriveaddresses for pk(KEY) or raw(51) (rpc/output_script.cpp).
        let rpc = fake_node(
            "deriveaddresses",
            json!({ "code": -5, "message": "Descriptor does not have a corresponding address" }),
        );
        let error = rpc
            .derive_addresses(&ResolvedDescriptor {
                desc: "raw(51)#8lvh9jxk".into(),
                internal: false,
                active: false,
                range_end: 0,
            })
            .expect_err("no address");
        assert!(
            matches!(
                &error,
                AnalysisError::InvalidInput {
                    input: InputRef::Unplaced,
                    reason,
                    ..
                } if reason == "Descriptor does not have a corresponding address"
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_derived_value_that_is_not_an_address_is_never_quoted() {
        // A server that is not Core may answer with what it was sent: the descriptor,
        // whose key may be typed in groups.
        use crate::test_support::{serve_node, PUBLISHED_KEYS};
        use stealth_model::gateway::{BlockchainGateway, ResolvedDescriptor};
        let key = PUBLISHED_KEYS[1];
        let chars: Vec<char> = key.chars().collect();
        let typed = chars
            .chunks(3)
            .map(|g| g.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join(" ");
        let desc = format!("wpkh({typed}/0/*)");
        let echo = desc.clone();
        let rpc = serve_node(move |_| {
            (
                "200 OK",
                json!({ "result": [echo.clone()], "error": null }).to_string(),
            )
        });
        let error = rpc
            .derive_addresses(&ResolvedDescriptor {
                desc,
                internal: false,
                active: false,
                range_end: 0,
            })
            .expect_err("not an address");
        // The whole message is the fixed sentence: no value, no parser's reading of it.
        assert_eq!(
            error,
            AnalysisError::unexpected_reply(super::NOT_AN_ADDRESS)
        );
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(
                text.starts_with("deriveaddresses: ") || text.contains("deriveaddresses: "),
                "{text}"
            );
            for window in chars.windows(4) {
                let window: String = window.iter().collect();
                assert!(!text.contains(&window), "{window:?} in {text}");
            }
            assert!(!text.contains("wpkh("), "{text}");
        }
    }
}
