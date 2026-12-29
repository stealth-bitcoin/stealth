//! Input-ownership and input/output linkage detectors.

use std::collections::HashSet;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, Txid};
use serde_json::json;

use crate::config::DetectorThresholds;
use crate::graph::TxGraph;
use crate::types::*;

impl TxGraph {
    // ── 2. Common Input Ownership Heuristic (CIOH) ─────────────────────────

    pub(super) fn detect_cioh(&self, findings: &mut Vec<Finding>) {
        let txids = self.ordered_txids();
        for txid in &txids {
            let tx = match self.fetch_tx(txid) {
                Some(t) => t,
                None => continue,
            };
            // A CoinJoin round's inputs belong to different people.
            if tx.vin.len() < 2 || self.coinjoin_shaped(txid) {
                continue;
            }

            let input_addrs = self.get_input_addresses(txid);
            if input_addrs.len() < 2 {
                continue;
            }

            let our_inputs: Vec<_> = input_addrs
                .iter()
                .filter(|ia| self.is_ours(&ia.address))
                .collect();
            // Coins from a single address link nothing that address does not already.
            let our_addresses: HashSet<_> = our_inputs.iter().map(|ia| &ia.address).collect();
            if our_addresses.len() < 2 {
                continue;
            }

            // Count every input, including ones whose prevout address cannot be resolved.
            let total_inputs = tx.vin.iter().filter(|i| !i.coinbase).count();
            let n_ours = our_inputs.len();
            let n_our_addresses = our_addresses.len();
            let ownership_pct = (n_ours as f64 / total_inputs as f64 * 100.0).round() as u32;

            let severity = if n_ours == total_inputs {
                Severity::Critical
            } else {
                Severity::High
            };

            findings.push(Finding {
                vulnerability_type: VulnerabilityType::Cioh,
                severity,
                description: format!(
                    "TX {} merges {} of your addresses: {} of its {} inputs are yours ({}% ownership)",
                    txid, n_our_addresses, n_ours, total_inputs, ownership_pct
                ),
                details: Some(json!({
                    "txid": txid,
                    "total_inputs": total_inputs,
                    "our_inputs": n_ours,
                    "our_addresses": n_our_addresses,
                    "ownership_pct": ownership_pct,
                })),
                correction: Some(
                    "Use coin control to avoid spending coins from different addresses \
                     in the same transaction. \
                     If you are paying someone, prefer a Payjoin (BIP-78) payment: \
                     it merges inputs without revealing common ownership. \
                     If consolidation is unavoidable, do it privately via a CoinJoin round."
                        .into(),
                ),
            });
        }
    }

    // ── 8. Cluster Merge ───────────────────────────────────────────────────

    pub(super) fn detect_cluster_merge(&self, findings: &mut Vec<Finding>) {
        let txids = self.ordered_txids();
        for txid in &txids {
            let input_addrs = self.get_input_addresses(txid);
            if input_addrs.len() < 2 || self.coinjoin_shaped(txid) {
                continue;
            }
            let our_in: Vec<_> = input_addrs
                .iter()
                .filter(|ia| self.is_ours(&ia.address))
                .collect();
            if our_in.len() < 2 {
                continue;
            }

            let mut origins: Vec<Origin> = Vec::new();
            for ia in &our_in {
                let parent_tx = match self.fetch_tx(&ia.funding_txid) {
                    Some(t) => t,
                    None => continue,
                };
                // Coinbase and unresolved inputs are missing from the payers, so they fail the count.
                let payers = self.get_input_addresses(&ia.funding_txid);
                origins.push(Origin {
                    funding_txid: ia.funding_txid,
                    funding_vout: ia.funding_vout,
                    address: ia.address.clone(),
                    own_funding: payers.len() == parent_tx.vin.len()
                        && payers.iter().all(|p| self.is_ours(&p.address)),
                    own_coinbase: self.own_coinbase(&ia.funding_txid),
                });
            }

            let mut chain: Vec<usize> = (0..origins.len()).collect();
            for i in 0..origins.len() {
                for j in (i + 1)..origins.len() {
                    let linked = origins[i].same_chain(&origins[j]);
                    if linked && chain[i] != chain[j] {
                        let (from, to) = (chain[j], chain[i]);
                        for c in chain.iter_mut().filter(|c| **c == from) {
                            *c = to;
                        }
                    }
                }
            }
            let mut labels: Vec<usize> = Vec::new();
            for c in &chain {
                if !labels.contains(c) {
                    labels.push(*c);
                }
            }
            let chains = labels.len();

            if chains >= 2 {
                findings.push(Finding {
                    vulnerability_type: VulnerabilityType::ClusterMerge,
                    severity: Severity::High,
                    description: format!(
                        "TX {} merges UTXOs from {} different funding chains",
                        txid, chains
                    ),
                    details: Some(json!({
                        "txid": txid,
                        "chains": labels.iter()
                            .map(|label| {
                                origins.iter().zip(&chain)
                                    .filter(|(_, c)| *c == label)
                                    .map(|(o, _)| json!({
                                        "funding_txid": o.funding_txid,
                                        "funding_vout": o.funding_vout,
                                        "address": o.address,
                                    }))
                                    .collect::<Vec<_>>()
                            })
                            .collect::<Vec<_>>(),
                    })),
                    correction: Some(
                        "Use coin control to spend UTXOs from only one funding source \
                         per transaction. Keep UTXOs received from different counterparties \
                         in separate wallets."
                            .into(),
                    ),
                });
            }
        }
    }

    /// Whether `txid` is a coinbase whose every output at an address is ours, and every
    /// other one worth nothing (an OP_RETURN, the witness commitment). A pool's coinbase
    /// that also pays strangers reads as payouts to several miners: two of its coins are
    /// two sources until a spend joins them.
    fn own_coinbase(&self, txid: &Txid) -> bool {
        self.is_coinbase(txid)
            && self.fetch_tx(txid).is_some_and(|tx| {
                tx.vout
                    .iter()
                    .all(|o| o.address.is_some() || o.value == Amount::ZERO)
            })
            && self
                .get_output_addresses(txid)
                .iter()
                .all(|o| self.is_ours(&o.address))
    }

    // ── 15. Deterministic Link Detection ───────────────────────────────────
    //
    // Port of: am-i-exposed/src/lib/analysis/chain/linkability.ts
    //
    // For small transactions (≤4 inputs, ≤4 outputs) we enumerate all
    // valid input→output assignments to find deterministic links — cases
    // where a specific input can only map to one specific output (or
    // vice versa). This indicates zero ambiguity for that link.

    pub(super) fn detect_deterministic_links(
        &self,
        thresholds: &DetectorThresholds,
        findings: &mut Vec<Finding>,
        warnings: &mut Vec<Finding>,
    ) {
        let low_ambiguity_cutoff = thresholds.low_ambiguity_cutoff;
        let txids = self.ordered_txids();
        for txid in txids {
            let inputs = self.get_input_addresses(&txid);
            let outputs = self.get_output_addresses(&txid);

            if inputs.is_empty() || outputs.is_empty() || inputs.len() < 2 || outputs.len() < 2 {
                continue;
            }

            // Only our sends
            if !inputs.iter().any(|ia| self.is_ours(&ia.address)) {
                continue;
            }

            let n_in = inputs.len();
            let n_out = outputs.len();

            // Skip large transactions (too expensive to enumerate)
            if n_in > 4 || n_out > 4 {
                continue;
            }

            let in_sats: Vec<u64> = inputs.iter().map(|i| i.value.to_sat()).collect();
            let out_sats: Vec<u64> = outputs.iter().map(|o| o.value.to_sat()).collect();

            // Count how many times each input→output pair appears in valid
            // assignments (a valid assignment maps each input to one output
            // such that the assigned inputs can fund each output).
            let mut pair_count = vec![vec![0u64; n_out]; n_in];
            let mut total_valid: u64 = 0;

            // Enumerate all n_out^n_in assignments (≤ 4^4 = 256)
            let total_combos = (n_out as u64).pow(n_in as u32);
            for combo in 0..total_combos {
                let mut assignment = vec![0usize; n_in];
                let mut c = combo;
                for slot in assignment.iter_mut().take(n_in) {
                    *slot = (c % n_out as u64) as usize;
                    c /= n_out as u64;
                }

                // Check validity: each output must receive at least its value
                let mut output_funding = vec![0u64; n_out];
                for (i, &out_idx) in assignment.iter().enumerate() {
                    output_funding[out_idx] += in_sats[i];
                }
                let valid = output_funding
                    .iter()
                    .zip(out_sats.iter())
                    .all(|(&funded, &needed)| funded >= needed);
                if valid {
                    total_valid += 1;
                    for (i, &out_idx) in assignment.iter().enumerate() {
                        pair_count[i][out_idx] += 1;
                    }
                }
            }

            if total_valid == 0 {
                continue;
            }

            // A deterministic link exists when an input maps to the same
            // output in 100% of valid assignments (probability = 1.0).
            let mut det_links = Vec::new();
            for (i, row) in pair_count.iter().enumerate() {
                for (j, count) in row.iter().enumerate() {
                    if *count == total_valid {
                        det_links.push(json!({
                            "input_index": i,
                            "output_index": j,
                            "input_address": inputs[i].address.assume_checked_ref().to_string(),
                            "output_address": outputs[j].address.assume_checked_ref().to_string(),
                            "input_sats": in_sats[i],
                            "output_sats": out_sats[j],
                        }));
                    }
                }
            }

            // Compute average ambiguity
            let mut max_probs = Vec::new();
            for row in pair_count.iter().take(n_in) {
                let max_p = (0..n_out)
                    .map(|j| row[j] as f64 / total_valid as f64)
                    .fold(0.0f64, f64::max);
                max_probs.push(max_p);
            }
            let avg_max_prob: f64 = max_probs.iter().sum::<f64>() / max_probs.len() as f64;
            let ambiguity = 1.0 - avg_max_prob;

            if !det_links.is_empty() {
                findings.push(Finding {
                    vulnerability_type: VulnerabilityType::DeterministicLink,
                    severity: Severity::High,
                    description: format!(
                        "TX {} has {} deterministic input→output link(s) out of {} valid interpretations",
                        txid,
                        det_links.len(),
                        total_valid
                    ),
                    details: Some(json!({
                        "txid": txid.to_string(),
                        "deterministic_links": det_links,
                        "total_valid_interpretations": total_valid,
                        "ambiguity_pct": (ambiguity * 100.0).round() as u32,
                    })),
                    correction: Some(
                        "Create transactions where multiple valid input→output mappings exist. \
                         Use CoinJoin or PayJoin to increase ambiguity."
                            .into(),
                    ),
                });
            } else if ambiguity > 0.0 && ambiguity < low_ambiguity_cutoff {
                // No fully deterministic link, but ambiguity is low —
                // an analyst can guess the input→output mapping with
                // high confidence. Surface this as a warning (warnings
                // flag risks, not good privacy). High-ambiguity
                // transactions emit nothing.
                warnings.push(Finding {
                    vulnerability_type: VulnerabilityType::DeterministicLink,
                    severity: Severity::Low,
                    description: format!(
                        "TX {} has low ambiguity ({:.0}%, {} valid interpretations) — \
                         input→output mapping is largely guessable",
                        txid,
                        ambiguity * 100.0,
                        total_valid
                    ),
                    details: Some(json!({
                        "txid": txid.to_string(),
                        "total_valid_interpretations": total_valid,
                        "ambiguity_pct": (ambiguity * 100.0).round() as u32,
                    })),
                    correction: Some(
                        "Use CoinJoin or PayJoin to add valid alternative \
                         input→output assignments and raise the ambiguity."
                            .into(),
                    ),
                });
            }
        }
    }

    // ── 16. Unnecessary Input Detection ────────────────────────────────────
    //
    // Port of: am-i-exposed/src/lib/analysis/chain/spending-patterns.ts
    //
    // A transaction has an unnecessary input when any single input is
    // larger than the total output value (excluding change). This means
    // a smaller UTXO selection was possible — including extra inputs
    // needlessly links more addresses via CIOH.

    pub(super) fn detect_unnecessary_input(&self, findings: &mut Vec<Finding>) {
        let txids = self.ordered_txids();
        for txid in txids {
            let input_addrs = self.get_input_addresses(&txid);
            if input_addrs.len() < 2 || self.coinjoin_shaped(&txid) {
                continue;
            }
            let our_in: Vec<_> = input_addrs
                .iter()
                .filter(|ia| self.is_ours(&ia.address))
                .collect();
            // Coins from a single address link nothing that address does not already.
            let our_addresses: HashSet<_> = our_in.iter().map(|ia| &ia.address).collect();
            if our_addresses.len() < 2 {
                continue;
            }

            let outputs = self.get_output_addresses(&txid);
            let ext_total_sats: u64 = outputs
                .iter()
                .filter(|o| !self.is_ours(&o.address))
                .map(|o| o.value.to_sat())
                .sum();
            if ext_total_sats == 0 {
                continue;
            }

            let in_total_sats: u64 = input_addrs.iter().map(|i| i.value.to_sat()).sum();
            let out_total_sats: u64 = outputs.iter().map(|o| o.value.to_sat()).sum();
            let fee_sats = in_total_sats.saturating_sub(out_total_sats);
            let needed_sats = ext_total_sats + fee_sats;

            // Check if any single input could have funded the payment + fee
            let mut oversized_inputs = Vec::new();
            for ia in &our_in {
                if ia.value.to_sat() >= needed_sats {
                    oversized_inputs.push(ia);
                }
            }

            // Keep the sufficient input whose address holds the most inputs; ties go to the
            // larger coin, then the lower address, so input order never matters.
            let at_address =
                |ia: &InputInfo| our_in.iter().filter(|o| o.address == ia.address).count();
            let sufficient = oversized_inputs.iter().max_by(|x, y| {
                (at_address(x), x.value)
                    .cmp(&(at_address(y), y.value))
                    .then_with(|| {
                        let (x, y) = (
                            x.address.assume_checked_ref(),
                            y.address.assume_checked_ref(),
                        );
                        y.to_string().cmp(&x.to_string())
                    })
            });
            if let Some(sufficient) = sufficient {
                // Inputs at the sufficient input's own address link nothing new.
                let extra_count = our_in
                    .iter()
                    .filter(|ia| ia.address != sufficient.address)
                    .count();
                findings.push(Finding {
                    vulnerability_type: VulnerabilityType::UnnecessaryInput,
                    severity: Severity::Medium,
                    description: format!(
                        "TX {} has {} unnecessary input(s): a single UTXO of {:.8} BTC \
                         could cover the {:.8} BTC payment + fee",
                        txid,
                        extra_count,
                        sufficient.value.to_sat() as f64 / 1e8,
                        ext_total_sats as f64 / 1e8,
                    ),
                    details: Some(json!({
                        "txid": txid.to_string(),
                        "sufficient_input": {
                            "address": sufficient.address.assume_checked_ref().to_string(),
                            "sats": sufficient.value.to_sat(),
                        },
                        "total_inputs_used": input_addrs.len(),
                        "unnecessary_count": extra_count,
                        "payment_sats": ext_total_sats,
                        "fee_sats": fee_sats,
                    })),
                    correction: Some(
                        "Use coin control to select only the single sufficient UTXO. \
                         Adding extra inputs needlessly links more of your addresses \
                         via common-input-ownership."
                            .into(),
                    ),
                });
            }
        }
    }
}

/// Where one of our inputs came from, as far back as cluster merge looks.
struct Origin {
    funding_txid: Txid,
    funding_vout: u32,
    address: Address<NetworkUnchecked>,
    /// Every input of the funding tx is a coin of ours, so we built it alone.
    own_funding: bool,
    /// The funding tx is a coinbase paying only our addresses: one payout to us.
    own_coinbase: bool,
}

impl Origin {
    /// Same funding tx built only from our coins or a coinbase paying only us, or same own
    /// address.
    fn same_chain(&self, other: &Origin) -> bool {
        (self.funding_txid == other.funding_txid && (self.own_funding || self.own_coinbase))
            || self.address == other.address
    }
}

#[cfg(test)]
mod tests;
