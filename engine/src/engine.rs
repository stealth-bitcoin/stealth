//! Canonical analysis pipeline.
//!
//! [`AnalysisEngine`] is the primary entry point for running a privacy
//! scan.  It accepts a [`BlockchainGateway`] for data access and routes
//! every scan request through the shared gateway abstraction, ensuring a
//! single execution path for HTTP, CLI, and library consumers.

use std::collections::{BTreeSet, HashMap, HashSet};

use bitcoin::{Amount, OutPoint, Txid};

use crate::descriptor::{expand_input, is_ranged, normalize_descriptors};
use crate::error::{AnalysisError, HistoryOf, HistoryUnavailableReason, InputRef};
use crate::gateway::{
    BlockchainGateway, DecodedTransaction, DescriptorType, ResolvedDescriptor, Utxo, WalletHistory,
    WalletTxCategory, WalletTxEntry,
};
use crate::graph::TxGraph;
use crate::types::Report;

pub use stealth_model::progress::{ScanPhase, ScanProgress};
pub use stealth_model::scan::{
    AskToGoOn, EngineSettings, HistoryLimit, ScanTarget, UtxoInput, DEFAULT_MAX_OWN_TRANSFERS,
    DEFAULT_MAX_WALLET_TXS,
};

type AddressSet = HashSet<bitcoin::Address<bitcoin::address::NetworkUnchecked>>;

// ── Engine ──────────────────────────────────────────────────────────────────

/// Runs a privacy analysis through a [`BlockchainGateway`].
///
/// Construct one per request (or per CLI invocation) and call
/// [`analyze`](Self::analyze).
pub struct AnalysisEngine<'a, G: BlockchainGateway + ?Sized> {
    gateway: &'a G,
    settings: EngineSettings,
}

impl<G: BlockchainGateway + ?Sized> std::fmt::Debug for AnalysisEngine<'_, G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnalysisEngine")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl<'a, G: BlockchainGateway + ?Sized> AnalysisEngine<'a, G> {
    pub fn new(gateway: &'a G, settings: EngineSettings) -> Self {
        Self { gateway, settings }
    }

    /// Run a full privacy scan for the given target.
    pub fn analyze(&self, target: ScanTarget) -> Result<Report, AnalysisError> {
        self.settings.config.thresholds.validate()?;
        if let Some(sink) = &self.settings.progress {
            self.gateway.set_progress_sink(sink.clone());
        }
        match target {
            ScanTarget::Descriptor(d) => self.analyze_descriptors(vec![d]),
            ScanTarget::Descriptors(ds) => self.analyze_descriptors(ds),
            ScanTarget::Utxos(utxos) => self.analyze_utxos(utxos),
        }
    }

    fn mark_phase(&self, phase: ScanPhase) {
        if let Some(sink) = &self.settings.progress {
            sink.set_phase(phase);
        }
    }

    // ── descriptor path ─────────────────────────────────────────────────

    fn analyze_descriptors(&self, raw_descriptors: Vec<String>) -> Result<Report, AnalysisError> {
        let (expanded, resolved, origins) = resolve_inputs(
            &raw_descriptors,
            self.settings.config.derivation_range_end,
            self.gateway,
            InputRef::Descriptor,
        )?;
        let history = self
            .gateway
            .scan_descriptors(
                &resolved,
                self.settings.persist_scan_wallet,
                &self.settings.history_limit,
            )
            .map_err(|error| {
                let placed = error.at_resolved(|index| {
                    origins
                        .get(index)
                        .map_or(InputRef::Unplaced, |&origin| InputRef::Descriptor(origin))
                });
                // With one descriptor given, any one the gateway could not place is that one.
                match raw_descriptors.as_slice() {
                    [_] => placed.at_input(InputRef::Descriptor(1)),
                    _ => placed,
                }
            })?;
        self.mark_phase(ScanPhase::Analyzing);
        let mut graph = TxGraph::from_wallet_history(history);
        // Without a ranged descriptor the scan knows only the scripts it was given.
        graph.partial_scan = !expanded.iter().any(|d| is_ranged(d));
        // The scan wallet watches every address the scan counts as the user's.
        graph.own_history_complete = true;
        self.ask_dust_status(&mut graph, false);
        Ok(graph.detect_all(
            &self.settings.config.thresholds,
            self.settings.known_risky_txids.as_ref(),
            self.settings.known_exchange_txids.as_ref(),
        ))
    }

    // ── UTXO path ───────────────────────────────────────────────────────

    fn analyze_utxos(&self, utxos: Vec<UtxoInput>) -> Result<Report, AnalysisError> {
        self.mark_phase(ScanPhase::LoadingHistory);
        let mut history = self.resolve_utxo_history(&utxos)?;
        let (addresses_without_history, listed) = self.merge_address_history(&mut history)?;
        self.mark_phase(ScanPhase::Analyzing);
        let mut graph = TxGraph::from_wallet_history(history);
        graph.partial_scan = !self
            .settings
            .ownership_descriptors
            .iter()
            .flat_map(|raw| expand_input(raw).unwrap_or_default())
            .any(|d| is_ranged(&d));
        graph
            .chain_unspent
            .extend(listed.into_iter().map(|op| ((op.txid, op.vout), true)));
        self.ask_dust_status(&mut graph, true);
        let mut report = graph.detect_all(
            &self.settings.config.thresholds,
            self.settings.known_risky_txids.as_ref(),
            self.settings.known_exchange_txids.as_ref(),
        );
        report.stats.addresses_without_history = addresses_without_history;
        Ok(report)
    }

    /// Own dust whose spend the history does not settle (and, for a UTXO
    /// scan, the pasted dust) is looked up on the node, unless an answer is
    /// already in. Absent from the confirmed UTXO set means spent only when
    /// the node has the creating tx confirmed; otherwise there is no entry.
    fn ask_dust_status(&self, graph: &mut TxGraph, include_listed: bool) {
        let thresholds = &self.settings.config.thresholds;
        let mut outpoints = graph.dust_needing_chain_status(thresholds);
        if include_listed {
            outpoints.extend(graph.listed_dust(thresholds));
        }
        outpoints.retain(|op| !graph.chain_unspent.contains_key(&(op.txid, op.vout)));
        if outpoints.is_empty() {
            return;
        }
        // The creating txs are checked first, so a block arriving before
        // gettxout cannot make "absent while unconfirmed" read as spent.
        let creating: Vec<Txid> = outpoints
            .iter()
            .map(|op| op.txid)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let confirmed: HashSet<Txid> = self
            .gateway
            .get_transactions(&creating)
            .map(|fetched| {
                fetched
                    .into_iter()
                    .filter(|(_, tx)| tx.as_ref().is_ok_and(|tx| tx.confirmations > 0))
                    .map(|(txid, _)| txid)
                    .collect()
            })
            .unwrap_or_default();
        let Ok(answers) = self.gateway.outputs_in_utxo_set(&outpoints) else {
            return;
        };
        for (op, answer) in answers {
            match answer {
                Ok(true) => {
                    graph.chain_unspent.insert((op.txid, op.vout), true);
                }
                Ok(false) if confirmed.contains(&op.txid) => {
                    graph.chain_unspent.insert((op.txid, op.vout), false);
                }
                _ => {}
            }
        }
    }

    /// A pasted output names its address; the chain knows the rest of that
    /// address's history, fetched the way a single-address scan fetches it.
    /// One scan covers every address, so the node serves all of them or
    /// none; the return value is how many it could not serve, in which case
    /// the pasted outputs stay as their only history, and the outputs the
    /// node listed as unspent at those addresses. Any other error, such as
    /// invalid data in the history it did serve, fails the scan.
    fn merge_address_history(
        &self,
        history: &mut WalletHistory,
    ) -> Result<(usize, HashSet<OutPoint>), AnalysisError> {
        let addresses: BTreeSet<String> = history
            .utxos
            .iter()
            .filter_map(|u| u.address.as_ref())
            .map(|a| a.assume_checked_ref().to_string())
            .collect();
        if addresses.is_empty() {
            return Ok((0, HashSet::new()));
        }
        let raw: Vec<String> = addresses.iter().map(|a| format!("addr({a})")).collect();
        let fetched = normalize_descriptors(
            &raw,
            self.settings.config.derivation_range_end,
            self.gateway,
        )
        .map_err(|error| error.at_input(InputRef::PastedAddresses))
        .and_then(|resolved| {
            let limit = HistoryLimit {
                of: HistoryOf::PastedAddresses,
                ..self.settings.history_limit.clone()
            };
            self.gateway.scan_descriptors(&resolved, false, &limit)
        });
        match fetched {
            Ok(full) => Ok((0, merge_chain_history(history, full))),
            // A node without a synced txindex cannot look up the address's older txs, and a
            // user whose rpcwhitelist leaves out a call this load needs cannot have the
            // history served either; a tx the node lists and cannot return fails the scan.
            Err(AnalysisError::HistoryUnavailable { .. } | AnalysisError::RpcForbidden { .. }) => {
                Ok((addresses.len(), HashSet::new()))
            }
            Err(error) => Err(error),
        }
    }

    /// Build a [`WalletHistory`] from raw UTXO inputs by fetching the
    /// referenced transactions (and their parents) through the gateway.
    fn resolve_utxo_history(&self, utxos: &[UtxoInput]) -> Result<WalletHistory, AnalysisError> {
        let mut wallet_txs = Vec::new();
        let mut utxo_entries = Vec::new();
        let mut transactions: HashMap<Txid, DecodedTransaction> = HashMap::new();
        let mut fetch_queue: Vec<Txid> = Vec::new();

        for utxo in utxos {
            // Fetch the UTXO's parent transaction.
            if let std::collections::hash_map::Entry::Vacant(e) = transactions.entry(utxo.txid) {
                let tx = self
                    .gateway
                    .get_transaction(utxo.txid)
                    .or_else(|error| Err(self.pasted_output_missing(error, utxo)?))?;
                fetch_queue.extend(
                    tx.vin
                        .iter()
                        .filter(|i| !i.coinbase)
                        .map(|i| i.previous_txid),
                );
                e.insert(tx);
            }

            let tx = &transactions[&utxo.txid];
            let confirmations = tx.confirmations;

            let address = utxo.address.clone().or_else(|| {
                tx.vout
                    .iter()
                    .find(|o| o.n == utxo.vout)
                    .and_then(|o| o.address.clone())
            });

            let value = utxo.value.unwrap_or_else(|| {
                tx.vout
                    .iter()
                    .find(|o| o.n == utxo.vout)
                    .map(|o| o.value)
                    .unwrap_or(Amount::ZERO)
            });

            if address.is_some() {
                wallet_txs.push(WalletTxEntry {
                    txid: utxo.txid,
                    address: address.clone(),
                    category: WalletTxCategory::Receive,
                    amount: value,
                    confirmations,
                    blockheight: 0,
                });
            }

            utxo_entries.push(Utxo {
                txid: utxo.txid,
                vout: utxo.vout,
                address,
                amount: value,
                confirmations,
                script_type: DescriptorType::Unknown,
            });
        }

        // Fetch ancestor transactions for input resolution, bounded by
        // max_ancestor_depth to prevent unbounded graph traversal.
        // A depth of 0 means we only keep the UTXO's own transaction.
        // Level-order so the gateway can batch each frontier; ancestors the
        // node cannot find are skipped, any other error fails the scan.
        // Each level in the order the txs before it spend it.
        let max_depth = self.settings.config.max_ancestor_depth;
        let mut frontier: Vec<Txid> = once_each(fetch_queue)
            .into_iter()
            .filter(|txid| !transactions.contains_key(txid))
            .collect();
        let mut depth = 1;
        while depth <= max_depth && !frontier.is_empty() {
            let mut next = Vec::new();
            for (txid, fetched) in self.gateway.get_transactions(&frontier)? {
                if let Ok(tx) = fetched {
                    next.extend(
                        tx.vin
                            .iter()
                            .filter(|i| !i.coinbase)
                            .map(|i| i.previous_txid),
                    );
                    transactions.insert(txid, tx);
                }
            }
            frontier = once_each(next)
                .into_iter()
                .filter(|txid| !transactions.contains_key(txid))
                .collect();
            depth += 1;
        }

        let (internal_addresses, derived_addresses, ranged_addresses) =
            self.derive_ownership_addresses()?;

        Ok(WalletHistory {
            wallet_txs,
            utxos: utxo_entries,
            transactions,
            internal_addresses,
            derived_addresses,
            ranged_addresses,
            left_out: Default::default(),
            used_past_derived_range: false,
        })
    }

    /// A pasted output's lookup failed: name the output, and tell a txid the node does
    /// not know from one a node without a synced txindex cannot look up at all.
    fn pasted_output_missing(
        &self,
        error: AnalysisError,
        utxo: &UtxoInput,
    ) -> Result<AnalysisError, AnalysisError> {
        match name_pasted_output(error, utxo) {
            AnalysisError::TransactionNotFound { txid, vout, .. }
                if !self.gateway.txindex_synced()? =>
            {
                let place = vout.map_or_else(|| txid.to_string(), |vout| format!("{txid}:{vout}"));
                if self.gateway.pruned()? {
                    return Ok(AnalysisError::history_unavailable(
                        HistoryUnavailableReason::Pruned,
                        format!(
                            "pasted output {place}: the node is pruned, and a pruned node cannot \
                             run the -txindex it needs to look up a confirmed transaction, so it \
                             cannot tell one from a txid it does not know"
                        ),
                    ));
                }
                Ok(AnalysisError::history_unavailable(
                    HistoryUnavailableReason::NoTxindex,
                    format!(
                        "pasted output {place}: without a synced -txindex the node cannot \
                         look up a confirmed transaction, so it cannot tell one from a txid it \
                         does not know"
                    ),
                ))
            }
            other => Ok(other),
        }
    }

    /// Derive the addresses of `ownership_descriptors` so `is_ours()` can
    /// recognise the user's own inputs in UTXO scans.
    /// The third set holds the addresses derived from ranged descriptors.
    fn derive_ownership_addresses(
        &self,
    ) -> Result<(AddressSet, AddressSet, AddressSet), AnalysisError> {
        let mut internal = HashSet::new();
        let mut derived = HashSet::new();
        let mut ranged = HashSet::new();
        if self.settings.ownership_descriptors.is_empty() {
            return Ok((internal, derived, ranged));
        }

        let (_, resolved, origins) = resolve_inputs(
            &self.settings.ownership_descriptors,
            self.settings.config.derivation_range_end,
            self.gateway,
            InputRef::OwnDescriptor,
        )?;
        for (descriptor, origin) in resolved.iter().zip(origins) {
            let addrs = self
                .gateway
                .derive_addresses(descriptor)
                .map_err(|error| error.at_input(InputRef::OwnDescriptor(origin)))?;
            if descriptor.internal {
                internal.extend(addrs.iter().cloned());
            }
            if is_ranged(&descriptor.desc) {
                ranged.extend(addrs.iter().cloned());
            }
            derived.extend(addrs);
        }
        Ok((internal, derived, ranged))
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

/// Name the pasted output a node error came from, so the user knows which one
/// to check or remove: a missing transaction takes its vout, any other node
/// failure the output as its context.
fn name_pasted_output(error: AnalysisError, utxo: &UtxoInput) -> AnalysisError {
    match error {
        AnalysisError::TransactionNotFound { txid, message, .. } if txid == utxo.txid => {
            AnalysisError::transaction_not_found(txid, Some(utxo.vout), message)
        }
        other => other.in_context(&format!("pasted output {}:{}", utxo.txid, utxo.vout)),
    }
}

/// The expanded inputs, the descriptors they resolve to, and the position (from
/// 1) of the input each descriptor came from.
type Resolved = (Vec<String>, Vec<ResolvedDescriptor>, Vec<usize>);

/// Expand and normalize each of `raw`, in order; an input refused is named by
/// its position, as `input` numbers it from 1.
fn resolve_inputs<G: BlockchainGateway + ?Sized>(
    raw: &[String],
    derivation_range_end: u32,
    gateway: &G,
    input: fn(usize) -> InputRef,
) -> Result<Resolved, AnalysisError> {
    raw.iter().enumerate().try_fold(
        (Vec::new(), Vec::new(), Vec::new()),
        |(expanded, resolved, origins): Resolved, (i, one)| {
            let place = |error: AnalysisError| error.at_input(input(i + 1));
            let mine = expand_input(one).map_err(place)?;
            let normalized =
                normalize_descriptors(&mine, derivation_range_end, gateway).map_err(place)?;
            let fresh: Vec<ResolvedDescriptor> = normalized
                .into_iter()
                .filter(|descriptor| !resolved.contains(descriptor))
                .collect();
            let from = vec![i + 1; fresh.len()];
            Ok((
                [expanded, mine].concat(),
                [resolved, fresh].concat(),
                [origins, from].concat(),
            ))
        },
    )
}

/// The node's entries replace the ones built from the pasted outputs for the
/// transactions it returned; an output the node did not return keeps its entry.
/// Returns the outputs the node listed as unspent.
pub(crate) fn merge_chain_history(
    history: &mut WalletHistory,
    full: WalletHistory,
) -> HashSet<OutPoint> {
    let listed = full
        .utxos
        .iter()
        .map(|u| OutPoint::new(u.txid, u.vout))
        .collect();
    let fetched: HashSet<Txid> = full.wallet_txs.iter().map(|e| e.txid).collect();
    history.wallet_txs.retain(|e| !fetched.contains(&e.txid));
    history.wallet_txs.extend(full.wallet_txs);
    history.transactions.extend(full.transactions);
    history.internal_addresses.extend(full.internal_addresses);
    history.derived_addresses.extend(full.derived_addresses);
    history.ranged_addresses.extend(full.ranged_addresses);
    history.left_out.extend(full.left_out);
    listed
}

#[cfg(test)]
mod tests;
