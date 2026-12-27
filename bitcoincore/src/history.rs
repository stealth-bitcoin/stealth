//! Wallet history: paged listtransactions, listunspent, their ancestors and the size check.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::Ordering;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Txid};
use serde::Deserialize;
use serde_json::{json, Value};
use stealth_model::descriptor::is_ranged;
use stealth_model::error::{AnalysisError, HistoryUnavailableReason};
use stealth_model::gateway::{
    BlockchainGateway, DescriptorType, LeftOut, ResolvedDescriptor, TxFetchResults, Utxo,
    WalletHistory, WalletTxCategory, WalletTxEntry,
};
use stealth_model::scan::HistoryLimit;

use crate::decode::{depth, node_amount, parse_address, parse_txid};
use crate::gateway::ListDescriptorsResponse;
use crate::rpc::{BitcoinCoreRpc, JsonRpcError, RpcError, RPC_METHOD_NOT_FOUND};
use crate::wallet::without_checksum;

impl BitcoinCoreRpc {
    /// The wallet's history. `own` are its addresses: past `max_ancestor_depth` the walk goes
    /// on through the transactions that pay one, as a chain of transfers that pays only change
    /// addresses is not listed, fetching at most `max_own_transfers` more (`None`: no cap).
    pub(crate) fn load_history_for_wallet(
        &self,
        wallet_name: &str,
        own: &HashSet<Address<NetworkUnchecked>>,
        max_own_transfers: Option<u64>,
    ) -> Result<WalletHistory, AnalysisError> {
        let (mut wallet_txs, mut left_out) = self.list_transactions(wallet_name)?;
        let (mut utxos, conflicted_utxos) = self.list_unspent(wallet_name)?;
        left_out.conflicted.extend(conflicted_utxos);
        let confirmed: HashSet<Txid> = wallet_txs
            .iter()
            .filter(|entry| entry.confirmations > 0)
            .map(|entry| entry.txid)
            .chain(utxos.iter().filter(|u| u.confirmations > 0).map(|u| u.txid))
            .collect();

        // Level-order, batched, every ancestor up to max_ancestor_depth, then only the
        // parents of transactions paying `own`, at most max_own_transfers of them (depth 0
        // is the wallet's own transactions; those must resolve, ancestors the node cannot
        // find are skipped).
        let mut transactions = HashMap::new();
        // The listing's order, then the coins' by txid: listunspent reordered on restart (regtest).
        let coins: BTreeSet<Txid> = utxos.iter().map(|utxo| utxo.txid).collect();
        let mut frontier = once_each(wallet_txs.iter().map(|entry| entry.txid).chain(coins));
        let mut depth = 0u32;
        let mut own_fetched = 0usize;
        let mut cut = false;
        loop {
            frontier.retain(|txid| !transactions.contains_key(txid));
            if depth > self.max_ancestor_depth {
                // The cap counts every transaction fetched past the depth, failed fetches too.
                let room = max_own_transfers
                    .map_or(usize::MAX, |cap| usize::try_from(cap).unwrap_or(usize::MAX))
                    .saturating_sub(own_fetched);
                cut |= frontier.len() > room;
                frontier.sort_unstable();
                frontier.truncate(room);
                own_fetched += frontier.len();
            }
            if frontier.is_empty() {
                break;
            }
            let mut next = Vec::new();
            let mut fetched_txs = self.decode_transactions(&frontier)?;
            if depth == 0 {
                fetched_txs = self.refetch_missing(fetched_txs, &confirmed)?;
            }
            for (txid, fetched) in fetched_txs {
                let tx = match fetched {
                    Ok(tx) => tx,
                    // Replaced, double-spent, expired, evicted, never broadcast, or a child of one.
                    Err(AnalysisError::TransactionNotFound { .. })
                        if depth == 0 && !confirmed.contains(&txid) =>
                    {
                        left_out.unavailable.insert(txid);
                        continue;
                    }
                    Err(error) if depth == 0 => return Err(self.listed_but_missing(error)?),
                    Err(_) => continue,
                };
                let pays_wallet = || {
                    tx.vout
                        .iter()
                        .any(|o| o.address.as_ref().is_some_and(|a| own.contains(a)))
                };
                if depth < self.max_ancestor_depth || (depth > 0 && pays_wallet()) {
                    next.extend(
                        tx.vin
                            .iter()
                            .filter(|input| !input.coinbase)
                            .map(|input| input.previous_txid),
                    );
                }
                transactions.insert(txid, tx);
            }
            frontier = once_each(next);
            depth += 1;
        }
        // A lifted cap never cuts.
        match (cut, max_own_transfers) {
            (true, Some(0)) => (self.warn)(
                "the walk through the wallet's own transfers is off, so the history may lack \
                 spends made before the transfers the node does not list; set \
                 --max-own-transfers (max_own_transfers in the API) above 0 to follow them",
            ),
            (true, Some(cap)) => (self.warn)(&format!(
                "the walk through the wallet's own transfers stopped at its cap of {cap} \
                 transactions, so the history may lack spends made before them; raise \
                 --max-own-transfers (max_own_transfers in the API) to follow more"
            )),
            _ => {}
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
            used_past_derived_range: false,
        })
    }

    /// The wallet's entries, except those left out of the history, and why those were.
    pub(crate) fn list_transactions(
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
                // Else the first as the report prints them, whatever order Core lists them in.
                .or(conflicts.iter().min())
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

    pub(crate) fn convert_list_transaction_entry(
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

    /// A confirmed transaction the wallet lists that the node then cannot return:
    /// without a synced txindex the node cannot look it up at all, which is Core's
    /// default and no fault of the node's; with one, its wallet and its indexes
    /// disagree. Not the user's either way, as no txid they typed is involved.
    fn listed_but_missing(&self, error: AnalysisError) -> Result<AnalysisError, AnalysisError> {
        match error {
            AnalysisError::TransactionNotFound { txid, message, .. } => {
                Ok(if self.txindex_synced()? {
                    AnalysisError::wallet_transaction_missing(txid, message)
                } else if self.pruned()? {
                    AnalysisError::history_unavailable(
                        HistoryUnavailableReason::Pruned,
                        format!(
                            "transaction {txid} of the wallet is confirmed, and the node is \
                             pruned: a pruned node cannot run the -txindex it needs to look it up"
                        ),
                    )
                } else {
                    AnalysisError::history_unavailable(
                        HistoryUnavailableReason::NoTxindex,
                        format!(
                            "transaction {txid} of the wallet is confirmed, and the node needs a \
                             synced -txindex to look it up"
                        ),
                    )
                })
            }
            other => Ok(other),
        }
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
                matches!(result, Err(AnalysisError::TransactionNotFound { .. }))
                    && !confirmed.contains(txid)
            })
            .map(|(txid, _)| *txid)
            .collect();
        if missing.is_empty() {
            return Ok(fetched);
        }
        if self.mempool_loaded()? == Some(false) {
            return Err(AnalysisError::node_busy(
                "the node is still loading its mempool; scan again once it has finished",
                None,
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

    pub(crate) fn convert_list_unspent_entry(
        utxo: ListUnspentEntry,
    ) -> Result<Utxo, AnalysisError> {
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

    // Read wallet history and seed the ownership address sets from every
    // descriptor so `is_ours()` recognises the wallet's own addresses.
    pub(crate) fn finish_descriptor_scan(
        &self,
        wallet_name: &str,
        descriptors: &[ResolvedDescriptor],
        max_own_transfers: Option<u64>,
    ) -> Result<WalletHistory, AnalysisError> {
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
        let history =
            self.load_history_for_wallet(wallet_name, &derived_addresses, max_own_transfers)?;
        let used_past_derived_range = self.used_past_derived_range(wallet_name, descriptors)?;
        Ok(WalletHistory {
            internal_addresses,
            derived_addresses,
            ranged_addresses,
            used_past_derived_range,
            ..history
        })
    }

    // Core's wallet moves a ranged descriptor's next index past every index it sees paid; a
    // next index past the range the scan derives means the wallet used addresses the scan does
    // not count as the user's. Core notices use past the range only up to its keypool
    // lookahead (1000 by default) beyond the highest index it saw paid, so a jump larger than
    // that is not seen. A ranged descriptor the scan did not import, or a node that does not
    // say, counts as used.
    fn used_past_derived_range(
        &self,
        wallet_name: &str,
        descriptors: &[ResolvedDescriptor],
    ) -> Result<bool, AnalysisError> {
        if !descriptors.iter().any(|d| is_ranged(&d.desc)) {
            return Ok(false);
        }
        let listed = match self.call_rpc::<ListDescriptorsResponse>(
            Some(wallet_name),
            "listdescriptors",
            Vec::new(),
        ) {
            Ok(listed) => listed,
            Err(RpcError::Node(
                _,
                JsonRpcError {
                    code: Some(RPC_METHOD_NOT_FOUND),
                    ..
                },
            ))
            | Err(RpcError::Other(AnalysisError::RpcForbidden { .. })) => {
                if !self.descriptors_refused.swap(true, Ordering::Relaxed) {
                    (self.warn)(
                        "the node refused listdescriptors, so a descriptor scan cannot tell \
                         whether the wallet used addresses past the range it derives and gives \
                         its counts of coins spent as floors; allow listdescriptors for this \
                         RPC user to have them exact",
                    );
                }
                return Ok(true);
            }
            Err(error) => return Err(error.into()),
        };
        let range_ends: HashMap<String, u32> = descriptors
            .iter()
            .map(|d| (without_checksum(&d.desc), d.range_end))
            .collect();
        Ok(listed
            .descriptors
            .iter()
            .filter(|record| is_ranged(&record.desc))
            .any(|record| {
                let end = range_ends.get(&without_checksum(&record.desc));
                match (end, record.next_index.or(record.next)) {
                    (Some(end), Some(next)) => next > end.saturating_add(1),
                    _ => true,
                }
            }))
    }

    // A large history fetched grows Core's memory past what unloadwallet returns.
    pub(crate) fn check_history_size(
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
            AnalysisError::unexpected_reply("getwalletinfo: no txcount in the reply")
        })?;
        limit.check(tx_count)
    }
}

/// `txids` once each, in the order first named, so a node failing on several is named alike.
fn once_each(txids: impl IntoIterator<Item = Txid>) -> Vec<Txid> {
    let mut seen = HashSet::new();
    txids
        .into_iter()
        .filter(|txid| seen.insert(*txid))
        .collect()
}

/// Core reports a conflicted wallet tx, one that conflicts with another
/// transaction or depends on one that does, at negative depth.
fn is_conflicted(confirmations: Option<i64>) -> bool {
    confirmations.is_some_and(|count| count < 0)
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListTransactionEntry {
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
pub(crate) struct ListUnspentEntry {
    txid: String,
    vout: u32,
    address: Option<String>,
    amount: f64,
    confirmations: Option<i64>,
}

#[cfg(test)]
mod tests {
    use super::{BitcoinCoreRpc, ListTransactionEntry, ListUnspentEntry};
    use crate::test_support::{
        answering_node, assert_names_call_and_txid, serve_node, serve_requests, tx_entry,
        unspent_entry, ADDR, IN_MEMPOOL, ORIGINAL, REPLACEMENT, TXID,
    };
    use bitcoin::{Amount, Txid};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use stealth_model::error::HistoryOf;
    use stealth_model::error::{AnalysisError, HistoryUnavailableReason};
    use stealth_model::gateway::{ResolvedDescriptor, WalletTxCategory};
    use stealth_model::scan::HistoryLimit;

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
    fn of_several_live_conflicts_without_a_replacement_the_lowest_is_named() {
        // Core lists the conflicts in an order of its own; the report names one. `printed` is
        // first as printed and last in a txid's byte order, which runs the other way.
        let printed = format!("a1{}ff", "11".repeat(30));
        let other = format!("f5{}00", "22".repeat(30));
        let (printed, other) = (printed.as_str(), other.as_str());
        for conflicts in [[printed, other], [other, printed]] {
            let page: Vec<ListTransactionEntry> =
                serde_json::from_value(json!([unconfirmed_send(
                    ORIGINAL, None, &conflicts, false
                )]))
                .unwrap();
            let (_, left_out) = BitcoinCoreRpc::convert_list_transactions(page).unwrap();
            let txid = |s: &str| s.parse::<Txid>().unwrap();
            assert_eq!(
                left_out.mempool_conflicted.into_iter().collect::<Vec<_>>(),
                vec![(txid(ORIGINAL), txid(printed))]
            );
        }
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
        let history = rpc
            .load_history_for_wallet("alice", &Default::default(), Some(0))
            .unwrap();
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

    /// What getindexinfo answers for a node with a synced txindex, and without one.
    fn txindex(synced: bool) -> Value {
        if synced {
            json!({ "txindex": { "synced": true, "best_block_height": 112 } })
        } else {
            json!({})
        }
    }

    /// A node whose wallet lists one tx at `confirmations` that getrawtransaction
    /// does not find, with or without a synced txindex.
    fn node_missing_a_listed_tx(confirmations: i64, synced: bool) -> BitcoinCoreRpc {
        node_missing_a_listed_tx_probed(confirmations, Ok(txindex(synced)), false)
    }

    /// Like [`node_missing_a_listed_tx`], getindexinfo answering `index`, a JSON-RPC
    /// error when `Err`.
    fn node_missing_a_listed_tx_probed(
        confirmations: i64,
        index: Result<Value, Value>,
        pruned: bool,
    ) -> BitcoinCoreRpc {
        serve_node(move |method| {
            let result = match (method, &index) {
                ("getindexinfo", Ok(answer)) => answer.clone(),
                ("getindexinfo", Err(error)) => {
                    let reply = json!({ "result": null, "error": error });
                    return ("500 Internal Server Error", reply.to_string());
                }
                _ => Value::Null,
            };
            let result = match method {
                "getindexinfo" => result,
                "getblockchaininfo" => json!({ "pruned": pruned }),
                "getblockcount" => json!(112),
                "getmempoolinfo" => json!({ "loaded": true, "size": 0 }),
                "listunspent" => json!([]),
                "listtransactions" => json!([{
                    "address": ADDR, "amount": 0.001, "category": "receive",
                    "confirmations": confirmations, "abandoned": false, "mempoolconflicts": [],
                    "txid": ORIGINAL, "vout": 0,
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
        })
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

    /// The error of a scan whose wallet lists `listed` and holds coins of `coins`, in those
    /// orders, on a node failing on every transaction.
    fn scan_failing_on_all(
        listed: &'static [&'static str],
        coins: &'static [&'static str],
    ) -> String {
        let rpc = serve_node(move |method| {
            let result = match method {
                "getblockcount" => json!(112),
                "listunspent" => json!(coins
                    .iter()
                    .map(|txid| json!({
                        "txid": txid, "vout": 0, "address": ADDR, "amount": 0.001,
                        "confirmations": 3,
                    }))
                    .collect::<Vec<_>>()),
                "listtransactions" => json!(listed
                    .iter()
                    .map(|txid| json!({
                        "address": ADDR, "amount": 0.001, "category": "receive",
                        "confirmations": 3, "txid": txid, "vout": 0,
                    }))
                    .collect::<Vec<_>>()),
                "getrawtransaction" => {
                    let error = json!({ "code": -1, "message": "boom" });
                    let asked: std::collections::HashSet<_> = listed.iter().chain(coins).collect();
                    let batch: Vec<Value> = (0..asked.len())
                        .map(|id| json!({ "id": id, "result": null, "error": error }))
                        .collect();
                    return ("200 OK", json!(batch).to_string());
                }
                other => panic!("unexpected call {other}"),
            };
            (
                "200 OK",
                json!({ "result": result, "error": null }).to_string(),
            )
        });
        rpc.load_history_for_wallet("bob", &Default::default(), Some(0))
            .expect_err("no tx served")
            .to_string()
    }

    #[test]
    fn a_node_failing_every_wallet_tx_is_named_for_the_first_the_wallet_lists() {
        let lowest = [REPLACEMENT, ORIGINAL, IN_MEMPOOL]
            .into_iter()
            .min_by_key(|txid| txid.parse::<Txid>().unwrap())
            .unwrap();
        // The listing's order holds; the coins' may change across a node restart, so a coin
        // whose tx the wallet does not list is asked for in txid order.
        for (listed, coins, named) in [
            (
                &[REPLACEMENT, ORIGINAL, IN_MEMPOOL][..],
                &[][..],
                REPLACEMENT,
            ),
            (&[][..], &[IN_MEMPOOL, ORIGINAL, REPLACEMENT][..], lowest),
            (
                &[IN_MEMPOOL][..],
                &[REPLACEMENT, ORIGINAL, IN_MEMPOOL][..],
                IN_MEMPOOL,
            ),
        ] {
            // Each scan builds its own sets, which a fetch order taken from them would follow.
            for _ in 0..16 {
                let message = scan_failing_on_all(listed, coins);
                // The failing tx is named, and no other: the wording around it is the error's.
                let named_only = [REPLACEMENT, ORIGINAL, IN_MEMPOOL]
                    .into_iter()
                    .all(|txid| message.contains(txid) == (txid == named));
                assert!(named_only && message.contains("boom"), "{message}");
            }
        }
    }

    fn not_found() -> Value {
        json!({ "code": -5, "message": "No such mempool or blockchain transaction." })
    }

    #[test]
    fn an_unconfirmed_wallet_tx_the_node_no_longer_has_is_left_out_and_named() {
        let history = node_failing_to_serve(0, not_found())
            .load_history_for_wallet("bob", &Default::default(), Some(0))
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
            .load_history_for_wallet("bob", &Default::default(), Some(0))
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
            .load_history_for_wallet("bob", &Default::default(), Some(0))
            .expect_err("a mempool still loading cannot tell what is gone");
        assert!(
            matches!(
                &error,
                AnalysisError::NodeBusy { message, rpc_code: None, .. }
                    if message.contains("the node is still loading its mempool; scan again once it has finished")
            ),
            "{error:?}"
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
            .load_history_for_wallet("bob", &Default::default(), Some(0))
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
            .load_history_for_wallet("bob", &Default::default(), Some(0))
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
                .load_history_for_wallet("bob", &Default::default(), Some(0))
                .unwrap_or_else(|error| panic!("{what}: {error}"));
            assert!(served.left_out.unavailable.is_empty(), "{what}");
            let missing = node_refetching(mempool_info, false)
                .load_history_for_wallet("bob", &Default::default(), Some(0))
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
        let history = rpc
            .load_history_for_wallet("bob", &Default::default(), Some(0))
            .expect("scan");
        assert_eq!(history.wallet_txs.len(), 1);
        assert_eq!(history.left_out, Default::default());
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            2,
            "no second fetch of the parent"
        );
    }

    fn txid_of(n: u32) -> Txid {
        format!("{n:064x}").parse().unwrap()
    }

    /// A wallet listing only `listed`, on a node that holds `txs`: each a txid, the txids
    /// its inputs spend and whether it pays [`ADDR`]. The node lacks any other txid.
    fn chain_node(listed: Txid, txs: Vec<(Txid, Vec<Txid>, bool)>) -> BitcoinCoreRpc {
        chain_node_asked(listed, txs, Arc::default())
    }

    /// Like [`chain_node`], recording in `asked` the txids of each getrawtransaction batch.
    fn chain_node_asked(
        listed: Txid,
        txs: Vec<(Txid, Vec<Txid>, bool)>,
        asked: Arc<Mutex<Vec<Vec<Txid>>>>,
    ) -> BitcoinCoreRpc {
        let txs: std::collections::HashMap<String, Value> = txs
            .into_iter()
            .map(|(txid, inputs, pays)| {
                // An all-zero txid stands for a coinbase input.
                let vin: Vec<Value> = inputs
                    .iter()
                    .map(|input| match *input == txid_of(0) {
                        true => json!({ "coinbase": "00" }),
                        false => json!({ "txid": input.to_string(), "vout": 0 }),
                    })
                    .collect();
                let to = if pays {
                    json!({ "address": ADDR })
                } else {
                    json!({})
                };
                let raw = json!({
                    "txid": txid.to_string(), "confirmations": 3, "vin": vin,
                    "vout": [{ "value": 0.001, "n": 0, "scriptPubKey": to }],
                });
                (txid.to_string(), raw)
            })
            .collect();
        serve_requests(move |request| {
            let Some(calls) = request.as_array() else {
                let result = match request["method"].as_str().unwrap_or_default() {
                    "getblockcount" => json!(112),
                    "listunspent" => json!([]),
                    "listtransactions" => json!([{
                        "address": ADDR, "amount": 0.001, "category": "receive",
                        "confirmations": 3, "blockheight": 110,
                        "txid": listed.to_string(), "vout": 0,
                    }]),
                    other => panic!("unexpected call {other}"),
                };
                return (
                    "200 OK",
                    json!({ "result": result, "error": null }).to_string(),
                );
            };
            asked.lock().unwrap().push(
                calls
                    .iter()
                    .map(|call| call["params"][0].as_str().unwrap().parse().unwrap())
                    .collect(),
            );
            let answers: Vec<Value> = calls
                .iter()
                .map(|call| match txs.get(call["params"][0].as_str().unwrap()) {
                    Some(raw) => json!({ "id": call["id"], "error": null, "result": raw }),
                    None => json!({ "id": call["id"], "result": null, "error": not_found() }),
                })
                .collect();
            ("200 OK", Value::Array(answers).to_string())
        })
    }

    #[test]
    fn each_level_of_parents_is_asked_for_in_the_order_it_is_spent() {
        let t = txid_of;
        // The listed 1 spends 13, 11 and 12, in that order; 13 spends 23, 11 spends 21 and 23,
        // 12 spends 22. The shared 23 is asked for once, where its first spender put it.
        let txs = vec![
            (t(1), vec![t(13), t(11), t(12)], true),
            (t(13), vec![t(23)], false),
            (t(11), vec![t(21), t(23)], false),
            (t(12), vec![t(22)], false),
        ];
        // Each scan builds its own sets, which a fetch order taken from them would follow.
        for _ in 0..16 {
            let asked = Arc::default();
            chain_node_asked(t(1), txs.clone(), Arc::clone(&asked))
                .load_history_for_wallet("alice", &Default::default(), Some(0))
                .expect("scan");
            let asked = asked.lock().unwrap().clone();
            assert_eq!(asked[1], [13, 11, 12].map(t));
            assert_eq!(asked[2], [23, 21, 22].map(t));
        }
    }

    #[test]
    fn a_coinbase_input_names_no_parent_to_ask_for() {
        let t = txid_of;
        // The listed 1 spends 11, a mining reward.
        let txs = vec![(t(1), vec![t(11)], true), (t(11), vec![t(0)], false)];
        let asked = Arc::default();
        chain_node_asked(t(1), txs, Arc::clone(&asked))
            .load_history_for_wallet("alice", &Default::default(), Some(0))
            .expect("scan");
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked, [vec![t(1)], vec![t(11)]]);
    }

    fn own() -> std::collections::HashSet<bitcoin::Address<bitcoin::address::NetworkUnchecked>> {
        std::collections::HashSet::from([ADDR.parse().unwrap()])
    }

    /// The txids of the history `rpc` loads with the walk capped at `cap` (`None` lifts it),
    /// sorted, and the warnings it gave.
    fn walk(rpc: BitcoinCoreRpc, cap: Option<u64>) -> (Vec<Txid>, Vec<String>) {
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&warnings);
        let rpc =
            rpc.with_warning_sink(move |warning| seen.lock().unwrap().push(warning.to_owned()));
        let history = rpc
            .load_history_for_wallet("alice", &own(), cap)
            .expect("scan");
        let mut txids: Vec<Txid> = history.transactions.into_keys().collect();
        txids.sort_unstable();
        let warnings = warnings.lock().unwrap().clone();
        (txids, warnings)
    }

    /// The listed transaction 1, then 2, 3 and 4, each the parent of the one before and
    /// each paying the wallet; 4 spends a coin the node lacks.
    fn own_chain() -> BitcoinCoreRpc {
        let t = txid_of;
        chain_node(
            t(1),
            vec![
                (t(1), vec![t(2)], true),
                (t(2), vec![t(3)], true),
                (t(3), vec![t(4)], true),
                (t(4), vec![t(5)], true),
            ],
        )
    }

    #[test]
    fn the_walk_past_the_ancestor_depth_follows_the_wallets_own_transfers() {
        let (txids, warnings) = walk(own_chain().with_max_ancestor_depth(1), Some(1000));
        assert_eq!(txids, (1..=4).map(txid_of).collect::<Vec<_>>());
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    fn cut_at(cap: u64) -> String {
        format!(
            "the walk through the wallet's own transfers stopped at its cap of {cap} \
             transactions, so the history may lack spends made before them; raise \
             --max-own-transfers (max_own_transfers in the API) to follow more"
        )
    }

    const WALK_OFF: &str = "the walk through the wallet's own transfers is off, so the \
        history may lack spends made before the transfers the node does not list; set \
        --max-own-transfers (max_own_transfers in the API) above 0 to follow them";

    #[test]
    fn the_cap_counts_every_transaction_fetched_past_the_ancestor_depth() {
        // Past depth 1 the walk fetches 3, 4 and the missing 5.
        let cases: [(Option<u64>, u32, Option<String>); 5] = [
            (Some(0), 2, Some(WALK_OFF.to_owned())),
            (Some(2), 4, Some(cut_at(2))),
            (Some(3), 4, None),
            (Some(1000), 4, None),
            (None, 4, None),
        ];
        for (cap, last, warning) in cases {
            let (txids, warnings) = walk(own_chain().with_max_ancestor_depth(1), cap);
            assert_eq!(
                txids,
                (1..=last).map(txid_of).collect::<Vec<_>>(),
                "cap {cap:?}"
            );
            assert_eq!(warnings, Vec::from_iter(warning), "cap {cap:?}");
        }
    }

    #[test]
    fn the_cap_keeps_the_lowest_txids_of_a_level_and_warns() {
        // 2 pays the wallet and spends 3 and 4, which pay it too.
        let t = txid_of;
        let node = || {
            chain_node(
                t(1),
                vec![
                    (t(1), vec![t(2)], true),
                    (t(2), vec![t(4), t(3)], true),
                    (t(3), vec![], true),
                    (t(4), vec![], true),
                ],
            )
            .with_max_ancestor_depth(1)
        };
        // A level comes out of a hash set, in a new order on every load: an unsorted level
        // keeps the lower txid 12 times running once in 4096.
        for _ in 0..12 {
            let (txids, warnings) = walk(node(), Some(1));
            assert_eq!(txids, vec![t(1), t(2), t(3)]);
            // The cut is at depth 2; the empty level after it must not clear it.
            assert_eq!(warnings, vec![cut_at(1)]);
        }
    }

    #[test]
    fn an_ancestor_depth_of_0_fetches_no_parent_even_of_a_transaction_paying_the_wallet() {
        let (txids, warnings) = walk(own_chain().with_max_ancestor_depth(0), Some(1000));
        assert_eq!(txids, vec![txid_of(1)]);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn a_confirmed_output_the_node_cannot_find_still_fails_the_scan() {
        // Only listunspent says the tx is confirmed.
        let rpc = serve_node(|method| {
            let result = match method {
                "getblockcount" => json!(112),
                "getindexinfo" => txindex(true),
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
            .load_history_for_wallet("bob", &Default::default(), Some(0))
            .expect_err("a confirmed output the node cannot find is a real failure");
        assert!(
            matches!(error, AnalysisError::WalletTransactionMissing { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn a_confirmed_wallet_tx_a_synced_txindex_cannot_find_is_a_lost_wallet_tx() {
        let error = node_missing_a_listed_tx(3, true)
            .load_history_for_wallet("bob", &Default::default(), Some(0))
            .expect_err("the node's wallet and indexes disagree");
        assert!(
            matches!(
                &error,
                AnalysisError::WalletTransactionMissing { txid, .. } if txid.to_string() == ORIGINAL
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_failed_txindex_probe_fails_the_scan_with_its_error() {
        let error = node_missing_a_listed_tx_probed(
            3,
            Err(json!({ "code": -1, "message": "boom" })),
            false,
        )
        .load_history_for_wallet("bob", &Default::default(), Some(0))
        .expect_err("the probe failed");
        assert!(
            matches!(&error, AnalysisError::Rpc { method, code: -1, .. } if method == "getindexinfo"),
            "{error:?}"
        );
    }

    #[test]
    fn a_confirmed_wallet_tx_without_txindex_is_history_the_node_cannot_serve() {
        // Core's default: getrawtransaction finds a confirmed tx only through a txindex.
        let error = node_missing_a_listed_tx(3, false)
            .load_history_for_wallet("bob", &Default::default(), Some(0))
            .expect_err("no txindex to look the tx up");
        assert!(
            matches!(
                &error,
                AnalysisError::HistoryUnavailable {
                    reason: HistoryUnavailableReason::NoTxindex,
                    message, .. } if message.contains(ORIGINAL) && message.contains("-txindex")
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_confirmed_wallet_tx_on_a_pruned_node_is_history_a_pruned_node_cannot_serve() {
        // A pruned node cannot run -txindex, so asking for one would not help.
        let error = node_missing_a_listed_tx_probed(3, Ok(txindex(false)), true)
            .load_history_for_wallet("bob", &Default::default(), Some(0))
            .expect_err("no txindex on a pruned node");
        assert!(
            matches!(
                &error,
                AnalysisError::HistoryUnavailable {
                    reason: HistoryUnavailableReason::Pruned,
                    message, .. } if message.contains(ORIGINAL) && message.contains("pruned")
            ),
            "{error:?}"
        );
    }

    #[test]
    fn any_other_error_on_an_unconfirmed_wallet_tx_still_fails_the_scan() {
        let error = node_failing_to_serve(0, json!({ "code": -1, "message": "boom" }))
            .load_history_for_wallet("bob", &Default::default(), Some(0))
            .expect_err("only not found leaves a tx out");
        assert!(
            matches!(error, AnalysisError::Rpc { code: -1, .. }),
            "{error:?}"
        );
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
            AnalysisError::history_too_large(HistoryOf::Wallet, 5_001, 5_000)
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
                    matches!(error, AnalysisError::UnexpectedReply { message: ref m, .. } if m.contains("txcount")),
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

    /// A ranged change descriptor, without its checksum.
    const RANGED: &str = "wpkh(tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/1/*)";

    /// The receive descriptor of the same key, without its checksum.
    const RANGED_RECEIVE: &str = "wpkh(tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/0/*)";

    /// What a scan of `descs`, each derived up to index 1, returns on a node that answers
    /// listdescriptors with `listing`, and the methods it was called with and the warnings
    /// it gave, over two scans.
    fn scan_listing(
        descs: &[&str],
        listing: (&'static str, String),
    ) -> (WalletHistoryResult, Vec<String>, Vec<String>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&calls);
        let rpc = serve_node(move |method| {
            seen.lock().unwrap().push(method.to_owned());
            let result = match method {
                "createwallet" => json!({ "name": "scan" }),
                "importdescriptors" => json!([{ "success": true }]),
                "listdescriptors" => return listing.clone(),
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
        let warnings = Arc::new(Mutex::new(Vec::new()));
        let said = Arc::clone(&warnings);
        let rpc = rpc.with_warning_sink(move |warning| said.lock().unwrap().push(warning.into()));
        let scan = || {
            use stealth_model::gateway::BlockchainGateway;
            let descriptors: Vec<ResolvedDescriptor> = descs
                .iter()
                .map(|desc| ResolvedDescriptor {
                    desc: format!("{desc}#00000000"),
                    internal: true,
                    active: true,
                    range_end: 1,
                })
                .collect();
            rpc.scan_descriptors(&descriptors, false, &HistoryLimit::unlimited())
        };
        let history = scan().and(scan());
        let calls = calls.lock().unwrap().clone();
        let warnings = warnings.lock().unwrap().clone();
        (history, calls, warnings)
    }

    type WalletHistoryResult = Result<stealth_model::gateway::WalletHistory, AnalysisError>;

    #[test]
    fn a_wallet_index_used_past_the_derived_range_is_reported() {
        let ranged = |desc: &str, next: Value| {
            let mut record = json!({
                "desc": format!("{desc}#qqqqqqqq"),
                "internal": true, "active": true, "range": [0, 1001],
            });
            if let (Some(map), Some(fields)) = (record.as_object_mut(), next.as_object()) {
                map.extend(fields.clone());
            }
            record
        };
        let record = |next: Value| ranged(RANGED, next);
        let addr = json!({ "desc": format!("addr({ADDR})#qqqqqqqq"), "timestamp": 0 });
        let reply = |descriptors: Value| {
            let result = json!({ "wallet_name": "scan", "descriptors": descriptors });
            let reply = json!({ "result": result, "error": null });
            ("200 OK", reply.to_string())
        };
        // (listed descriptors, whether the wallet used an address past index 1)
        let cases = [
            (
                json!([record(json!({ "next": 2, "next_index": 2 }))]),
                false,
            ),
            (json!([record(json!({ "next": 3, "next_index": 3 }))]), true),
            (json!([record(json!({ "next_index": 3 }))]), true),
            (json!([record(json!({ "next": 3 }))]), true),
            (json!([record(json!({ "next_index": 2 }))]), false),
            (json!([record(json!({ "next": 2 }))]), false),
            // A node that gives both names reads the newer one.
            (
                json!([record(json!({ "next": 3, "next_index": 2 }))]),
                false,
            ),
            (json!([record(json!({ "next": 0 })), addr]), false),
            // A node that does not say how far the wallet has used its addresses.
            (json!([record(json!({}))]), true),
        ];
        for (listed, used) in cases {
            let (history, _, warnings) = scan_listing(&[RANGED], reply(listed.clone()));
            let history = history.expect("scan");
            assert_eq!(history.used_past_derived_range, used, "{listed}");
            assert!(warnings.is_empty(), "{warnings:?}");
        }
        // Of two ranged descriptors, one used past the range is enough.
        let listed = json!([
            record(json!({ "next_index": 2 })),
            ranged(
                RANGED_RECEIVE,
                json!({ "internal": false, "next_index": 3 })
            ),
        ]);
        let (history, _, _) = scan_listing(&[RANGED, RANGED_RECEIVE], reply(listed));
        assert!(history.expect("scan").used_past_derived_range);
        // Core lists a key origin pasted with apostrophes in its h spelling: the same descriptor.
        let origin = |hardened: &str| {
            RANGED.replacen(
                "wpkh(",
                &format!("wpkh([d34db33f/84{hardened}/1{hardened}/0{hardened}]"),
                1,
            )
        };
        let listed = json!([ranged(&origin("h"), json!({ "next_index": 2 }))]);
        let (history, _, _) = scan_listing(&[&origin("'")], reply(listed));
        assert!(!history.expect("scan").used_past_derived_range);
        // A ranged descriptor the scan did not import may hold the wallet's coins.
        let listed = json!([
            record(json!({ "next_index": 2 })),
            ranged(
                RANGED_RECEIVE,
                json!({ "internal": false, "next_index": 0 })
            ),
        ]);
        let (history, _, _) = scan_listing(&[RANGED], reply(listed));
        assert!(history.expect("scan").used_past_derived_range);
        // A scan of no ranged descriptor derives every address it counts: no call.
        let (history, calls, _) = scan_listing(&[&format!("addr({ADDR})")], reply(json!([])));
        assert!(!history.expect("scan").used_past_derived_range);
        assert!(!calls.iter().any(|m| m == "listdescriptors"), "{calls:?}");
        // A node that refuses the call: the counts are floors, said once per gateway.
        let not_found = json!({
            "result": null,
            "error": { "code": -32601, "message": "Method not found" },
        });
        for refusal in [
            ("403 Forbidden", String::new()),
            ("500 Internal Server Error", not_found.to_string()),
        ] {
            let (history, _, warnings) = scan_listing(&[RANGED], refusal);
            assert!(history.expect("scan").used_past_derived_range);
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(warnings[0].contains("listdescriptors"), "{warnings:?}");
        }
        // Any other failure fails the scan.
        let (history, _, _) = scan_listing(&[RANGED], ("200 OK", "{\"result\": 5}".to_owned()));
        assert!(history.is_err(), "{history:?}");
    }
}
