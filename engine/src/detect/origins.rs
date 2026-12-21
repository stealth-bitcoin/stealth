//! Detectors for where UTXOs came from: consolidation, exchange, taint.

use std::collections::HashSet;

use bitcoin::{Amount, Txid};
use serde_json::json;

use crate::config::DetectorThresholds;
use crate::graph::TxGraph;
use crate::types::*;

impl TxGraph {
    // ── 6. Consolidation Origin ────────────────────────────────────────────
    pub(super) fn detect_consolidation_origin(
        &self,
        thresholds: &DetectorThresholds,
        findings: &mut Vec<Finding>,
        warnings: &mut Vec<Finding>,
    ) {
        let min_inputs = thresholds.consolidation_min_inputs;
        let max_outputs = thresholds.consolidation_max_outputs;

        for utxo in &self.utxos {
            if !self.is_ours(&utxo.address) {
                continue;
            }
            let parent = match self.fetch_tx(&utxo.txid) {
                Some(t) => t,
                None => continue,
            };
            let n_in = parent.vin.len();
            let n_out = parent.vout.len();
            if n_in < min_inputs || n_out > max_outputs || self.coinjoin_shaped(&utxo.txid) {
                continue;
            }

            let resolved = self.get_input_addresses(&utxo.txid);
            let ours = resolved
                .iter()
                .filter(|ia| self.is_ours(&ia.address))
                .count();
            // Only a funding tx missing from the cache is unknown; an addressless prevout is not ours.
            let spent: Vec<_> = parent.vin.iter().filter(|input| !input.coinbase).collect();
            let unresolved = spent
                .iter()
                .filter(|input| self.fetch_tx(&input.previous_txid).is_none())
                .count();
            let unrecognised = spent.len().saturating_sub(unresolved + ours);
            let details = json!({
                "txid": utxo.txid,
                "vout": utxo.vout,
                "amount_sats": utxo.amount.to_sat(),
                "consolidation_inputs": n_in,
                "consolidation_outputs": n_out,
                "our_inputs_in_consolidation": ours,
                "unrecognised_inputs": unrecognised,
                "unresolved_inputs": unresolved,
            });

            if ours >= 2 {
                findings.push(Finding {
                    vulnerability_type: VulnerabilityType::Consolidation,
                    severity: Severity::Medium,
                    description: format!(
                        "UTXO {}:{} ({:.8} BTC) born from a {}-input consolidation",
                        utxo.txid,
                        utxo.vout,
                        utxo.amount.to_btc(),
                        n_in
                    ),
                    details: Some(details),
                    correction: Some(
                        "Avoid consolidating many UTXOs into one in a single transaction. \
                         If fee savings require consolidation, do it through a CoinJoin, \
                         or consolidate opportunistically inside a Payjoin (BIP-78) payment \
                         so the merge looks like an ordinary spend."
                            .into(),
                    ),
                });
            } else {
                // Only the user's wallet pays its change chain, alone or with others.
                let on_change = self.addr_map.get(&utxo.address).is_some_and(|m| m.internal);
                let vouched = self.ranged_addrs.contains(&utxo.address);
                if vouched && unresolved == 0 && !on_change {
                    continue;
                }
                let coin = format!(
                    "UTXO {}:{} ({:.8} BTC)",
                    utxo.txid,
                    utxo.vout,
                    utxo.amount.to_btc()
                );
                // Only a ranged change address with every input fetched points at our wallet.
                let (description, correction) = if on_change && vouched && unresolved == 0 {
                    (
                        format!(
                            "{coin} sits on your change address and came from a {n_in}-input \
                             consolidation; this scan recognises {ours} of its inputs as yours \
                             and cannot tell whose the others are. Either your wallet merged \
                             coins from another account or script type, or coins of this wallet \
                             beyond the scanned derivation range, or this was a collaborative \
                             transaction (Payjoin, CoinJoin, dual-funded channel) whose other \
                             inputs belong to others"
                        ),
                        "If these inputs were yours, from another account, script type or \
                         beyond the scanned derivation range: avoid merging many coins in one transaction; consolidate through a \
                         CoinJoin, or inside a Payjoin (BIP-78) payment so the merge looks like \
                         an ordinary spend.",
                    )
                } else {
                    (
                        format!(
                            "{coin} came from a {n_in}-input consolidation; this scan recognises \
                             {ours} of its inputs as yours and cannot tell whose the others are"
                        ),
                        "If these inputs were yours: avoid merging many coins in one \
                         transaction; consolidate through a CoinJoin, or inside a Payjoin \
                         (BIP-78) payment so the merge looks like an ordinary spend.",
                    )
                };
                warnings.push(Finding {
                    vulnerability_type: VulnerabilityType::Consolidation,
                    severity: Severity::Low,
                    description,
                    details: Some(details),
                    correction: Some(correction.into()),
                });
            }
        }
    }

    // ── 10. Exchange Origin ────────────────────────────────────────────────

    pub(super) fn detect_exchange_origin(
        &self,
        thresholds: &DetectorThresholds,
        findings: &mut Vec<Finding>,
        known_exchange_txids: Option<&HashSet<Txid>>,
    ) {
        let batch_threshold = thresholds.exchange_batch_min_outputs;

        let txids = self.ordered_txids();
        for txid in &txids {
            let input_addrs = self.get_input_addresses(txid);
            let recipients = self.recipient_outputs(txid);
            let n_out = recipients.len();
            let labelled = known_exchange_txids.is_some_and(|t| t.contains(txid));
            // A pool paying miners from its coinbase fans out like a batch: a coinbase is a
            // mining payout unless the user says otherwise.
            if !labelled && self.is_coinbase(txid) {
                continue;
            }
            // A CoinJoin round fans out to many equal outputs too; the user's label wins.
            if n_out < batch_threshold || (!labelled && self.coinjoin_shaped(txid)) {
                continue;
            }
            let unique_addr_count = recipients
                .iter()
                .map(|o| &o.address)
                .collect::<HashSet<_>>()
                .len();
            let many_recipients = unique_addr_count >= batch_threshold;
            // A batch pays many customers: few addresses is a split or a spray, unless labelled.
            if !many_recipients && !labelled {
                continue;
            }

            let our_inputs: Vec<_> = input_addrs
                .iter()
                .filter(|ia| self.is_ours(&ia.address))
                .collect();
            if !our_inputs.is_empty() {
                continue; // We're a sender, not a recipient.
            }

            let our_outputs: Vec<_> = self
                .get_output_addresses(txid)
                .into_iter()
                .filter(|o| self.is_ours(&o.address))
                .collect();
            if our_outputs.is_empty() {
                continue;
            }
            // Dust we received here is already reported as a dust attack.
            if our_outputs.iter().all(|o| o.value <= thresholds.dust)
                && self.dust_attack_evidence(txid, thresholds).is_some()
            {
                continue;
            }

            // Input-value to median-output-value ratio heuristic.
            let total_input = input_addrs
                .iter()
                .map(|ia| ia.value)
                .sum::<Amount>()
                .to_sat();
            let output_values: Vec<u64> = {
                let mut values: Vec<u64> = recipients.iter().map(|o| o.value.to_sat()).collect();
                values.sort_unstable();
                values
            };
            let fan_out = output_values
                .get(output_values.len() / 2)
                .filter(|&&median| median > 0 && total_input > 10 * median)
                .map(|median| {
                    format!(
                        "Input/median-output ratio: {}x (exchange-like fan-out)",
                        total_input / median
                    )
                });

            // Many recipients or the user's label is a second signal, so the tx is reported.
            let signals: Vec<String> = std::iter::once(format!("High output count: {n_out}"))
                .chain(
                    many_recipients
                        .then(|| format!("{unique_addr_count} unique recipient addresses")),
                )
                .chain(fan_out)
                .chain(labelled.then(|| "TX matches known exchange wallet history".to_owned()))
                .collect();

            findings.push(Finding {
                vulnerability_type: VulnerabilityType::ExchangeOrigin,
                severity: Severity::Medium,
                description: format!(
                    "TX {} looks like an exchange batch withdrawal ({} signal(s))",
                    txid,
                    signals.len()
                ),
                details: Some(json!({
                    "txid": txid,
                    "signals": signals,
                    "received_outputs": our_outputs.iter().map(|o| {
                        json!({"address": o.address.assume_checked_ref().to_string(), "sats": o.value.to_sat()})
                    }).collect::<Vec<_>>(),
                })),
                correction: Some(
                    "Withdraw via Lightning Network to avoid the exchange-origin fingerprint. \
                     After withdrawal, pass the UTXO through a CoinJoin."
                        .into(),
                ),
            });
        }
    }

    /// The user's coins from known risky sources among `our_in`, put into the CoinJoin
    /// round `txid`.
    fn tainted_into_round(
        &self,
        txid: &Txid,
        our_in: &[&InputInfo],
        risky_txids: &HashSet<Txid>,
    ) -> Option<Finding> {
        let tainted: Vec<_> = our_in
            .iter()
            .filter(|ia| risky_txids.contains(&ia.funding_txid))
            .collect();
        if tainted.is_empty() {
            return None;
        }
        Some(Finding {
            vulnerability_type: VulnerabilityType::TaintedUtxoMerge,
            severity: Severity::High,
            description: format!(
                "TX {} puts {} tainted coin{} of yours into a CoinJoin round",
                txid,
                tainted.len(),
                if tainted.len() == 1 { "" } else { "s" }
            ),
            details: Some(json!({
                "txid": txid,
                "tainted_inputs": tainted.iter().map(|t| {
                    json!({"address": t.address.assume_checked_ref().to_string(), "sats": t.value.to_sat(), "source_txid": t.funding_txid})
                }).collect::<Vec<_>>(),
            })),
            correction: Some(
                "A CoinJoin round does not erase where a tainted coin came from, and some \
                 coordinators refuse such coins. Freeze tainted coins instead of mixing them."
                    .into(),
            ),
        })
    }

    // ── 11. Tainted UTXOs ──────────────────────────────────────────────────

    pub(super) fn detect_tainted_utxos(
        &self,
        findings: &mut Vec<Finding>,
        warnings: &mut Vec<Finding>,
        known_risky_txids: Option<&HashSet<Txid>>,
    ) {
        let risky_txids = match known_risky_txids {
            Some(t) if !t.is_empty() => t,
            _ => return,
        };

        let txids = self.ordered_txids();

        for txid in &txids {
            let input_addrs = self.get_input_addresses(txid);
            let our_in: Vec<_> = input_addrs
                .iter()
                .filter(|ia| self.is_ours(&ia.address))
                .collect();
            if our_in.is_empty() || input_addrs.len() < 2 {
                continue;
            }
            // The other coins of a CoinJoin round are not the user's to merge.
            if self.coinjoin_shaped(txid) {
                findings.extend(self.tainted_into_round(txid, &our_in, risky_txids));
                continue;
            }

            let tainted: Vec<_> = input_addrs
                .iter()
                .filter(|ia| risky_txids.contains(&ia.funding_txid))
                .collect();
            let clean: Vec<_> = input_addrs
                .iter()
                .filter(|ia| !risky_txids.contains(&ia.funding_txid))
                .collect();

            if !tainted.is_empty() && !clean.is_empty() {
                let taint_pct =
                    (tainted.len() as f64 / input_addrs.len() as f64 * 100.0).round() as u32;
                findings.push(Finding {
                    vulnerability_type: VulnerabilityType::TaintedUtxoMerge,
                    severity: Severity::High,
                    description: format!(
                        "TX {} merges {} tainted + {} clean inputs ({}% taint)",
                        txid,
                        tainted.len(),
                        clean.len(),
                        taint_pct
                    ),
                    details: Some(json!({
                        "txid": txid,
                        "tainted_inputs": tainted.iter().map(|t| {
                            json!({"address": t.address.assume_checked_ref().to_string(), "sats": t.value.to_sat(), "source_txid": t.funding_txid})
                        }).collect::<Vec<_>>(),
                        "clean_inputs": clean.iter().map(|c| {
                            json!({"address": c.address.assume_checked_ref().to_string(), "sats": c.value.to_sat()})
                        }).collect::<Vec<_>>(),
                        "taint_pct": taint_pct,
                    })),
                    correction: Some(
                        "Freeze tainted UTXOs to prevent them from being spent alongside \
                         clean funds. Never merge inputs from known risky sources."
                            .into(),
                    ),
                });
            }
        }

        // Direct taint: we received directly from a risky source.
        for txid in &txids {
            if risky_txids.contains(txid) {
                let our_outs: Vec<_> = self
                    .get_output_addresses(txid)
                    .into_iter()
                    .filter(|o| self.is_ours(&o.address))
                    .collect();
                if !our_outs.is_empty() {
                    warnings.push(Finding {
                        vulnerability_type: VulnerabilityType::DirectTaint,
                        severity: Severity::High,
                        description: format!("TX {} is directly from a known risky source", txid),
                        details: Some(json!({
                            "txid": txid,
                            "received_outputs": our_outs.iter().map(|o| {
                                json!({"address": o.address.assume_checked_ref().to_string(), "sats": o.value.to_sat()})
                            }).collect::<Vec<_>>(),
                        })),
                        correction: None,
                    });
                }
            }
        }
    }
}
