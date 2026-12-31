//! Behavioral fingerprint detector.

use std::collections::{BTreeMap, HashSet};

use bitcoin::{Amount, Sequence, Txid};
use serde_json::json;

use crate::gateway::WalletTxCategory;
use crate::graph::TxGraph;
use crate::types::*;

/// What the exact `nSequence` of an input says about the software that set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SequenceClass {
    Final,
    LocktimeOnly,
    Rbf,
    RelativeTimelock,
    Other,
}

impl SequenceClass {
    fn of(sequence: Sequence, tx_version: i32) -> Self {
        match sequence {
            Sequence::MAX => Self::Final,
            Sequence::ENABLE_LOCKTIME_NO_RBF => Self::LocktimeOnly,
            Sequence::ENABLE_RBF_NO_LOCKTIME => Self::Rbf,
            // BIP-68 reads the version as unsigned.
            s if s.is_relative_lock_time() && tx_version.cast_unsigned() >= 2 => {
                Self::RelativeTimelock
            }
            _ => Self::Other,
        }
    }

    /// The class as the report's details name it.
    fn name(self) -> &'static str {
        match self {
            Self::Final => "final",
            Self::LocktimeOnly => "locktime_only",
            Self::Rbf => "rbf",
            Self::RelativeTimelock => "bip68_timelock",
            Self::Other => "other",
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::Final => "final",
            Self::LocktimeOnly => "locktime only",
            Self::Rbf => "RBF",
            Self::RelativeTimelock => "BIP-68 timelock, which signals RBF too",
            Self::Other => "other",
        }
    }

    /// Whether many wallets set this class's one value by default.
    fn is_common(self) -> bool {
        matches!(self, Self::Final | Self::LocktimeOnly | Self::Rbf)
    }
}

/// The user's inputs by exact `nSequence` and its class, counted.
type SequenceCounts = BTreeMap<(Sequence, SequenceClass), usize>;

/// The habit the user's inputs share in their `nSequence`, if any.
fn sequence_pattern(counts: &SequenceCounts) -> Option<String> {
    let total: usize = counts.values().sum();
    if total == 0 {
        return None;
    }
    if let Some(((sequence, class), _)) = counts.first_key_value() {
        if !class.is_common() && counts.keys().all(|(other, _)| other == sequence) {
            return Some(format!(
                "Same unusual sequence value: all {total} inputs use {sequence:#010x} ({}). The \
                 wallet repeats it in every spend.",
                class.text()
            ));
        }
    }
    let values = counts
        .iter()
        .map(|((sequence, class), n)| format!("{sequence:#010x} on {n} ({})", class.text()))
        .collect::<Vec<_>>()
        .join(", ");
    if counts.keys().all(|(sequence, _)| sequence.is_rbf()) {
        Some(format!(
            "RBF always enabled: 100% of inputs signal replace-by-fee. Sequence values: {values}."
        ))
    } else if !counts.keys().any(|(sequence, _)| sequence.is_rbf()) {
        Some(format!(
            "RBF never enabled: 0% of inputs signal replace-by-fee. Sequence values: {values}."
        ))
    } else {
        None
    }
}

impl TxGraph {
    // ── 12. Behavioral Fingerprint ─────────────────────────────────────────

    pub(super) fn detect_behavioral_fingerprint(&self, findings: &mut Vec<Finding>) {
        // Collect send transactions. Prefer explicit wallet-side `send`
        // labels and fall back to ownership inferred from inputs.
        let txids = self.ordered_txids();
        let send_labeled_txids: HashSet<Txid> = self
            .addr_txs
            .values()
            .flatten()
            .filter(|entry| entry.category == WalletTxCategory::Send)
            .map(|entry| entry.txid)
            .collect();
        let mut send_txids = Vec::new();
        for txid in &txids {
            // A CoinJoin coordinator, not the wallet, shapes the round.
            if self.coinjoin_shaped(txid) {
                continue;
            }
            let input_addrs = self.get_input_addresses(txid);
            let has_our_input = input_addrs.iter().any(|ia| self.is_ours(&ia.address));
            if has_our_input || send_labeled_txids.contains(txid) {
                send_txids.push(*txid);
            }
        }

        if send_txids.len() < 3 {
            return;
        }

        let mut output_counts = Vec::new();
        let mut input_script_types = Vec::new();
        let mut sequences = SequenceCounts::new();
        let mut locktime_values = Vec::new();
        let mut fee_rates: Vec<f64> = Vec::new();
        let mut uses_round_amounts: usize = 0;
        let mut total_payments: usize = 0;

        for txid in &send_txids {
            let tx = match self.fetch_tx(txid) {
                Some(t) => t,
                None => continue,
            };

            output_counts.push(tx.vout.len());

            locktime_values.push(tx.locktime as u64);

            let input_addrs = self.get_input_addresses(txid);
            let own_coins: HashSet<(Txid, u32)> = input_addrs
                .iter()
                .filter(|ia| self.is_ours(&ia.address))
                .map(|ia| (ia.funding_txid, ia.funding_vout))
                .collect();
            for vin in &tx.vin {
                if own_coins.contains(&(vin.previous_txid, vin.previous_vout)) {
                    let sequence = Sequence(vin.sequence);
                    let class = SequenceClass::of(sequence, tx.version);
                    *sequences.entry((sequence, class)).or_default() += 1;
                }
            }
            for ia in &input_addrs {
                if self.is_ours(&ia.address) {
                    input_script_types.push(self.script_type(&ia.address));
                }
            }

            let outputs = self.get_output_addresses(txid);
            for out in &outputs {
                if !self.is_ours(&out.address) {
                    let sats = out.value.to_sat();
                    total_payments += 1;
                    if sats > 0 && (sats % 100_000 == 0 || sats % 1_000_000 == 0) {
                        uses_round_amounts += 1;
                    }
                }
            }

            // Fee rate
            let vsize = tx.vsize as u64;
            if vsize > 0 {
                let in_total: Amount = input_addrs.iter().map(|ia| ia.value).sum();
                let out_total: Amount = tx.vout.iter().map(|o| o.value).sum();
                let fee_sats = in_total.to_sat().saturating_sub(out_total.to_sat());
                if fee_sats > 0 {
                    fee_rates.push(fee_sats as f64 / vsize as f64);
                }
            }
        }

        let mut problems = Vec::new();

        // Round amount pattern
        if total_payments > 0 {
            let round_pct = uses_round_amounts as f64 / total_payments as f64 * 100.0;
            if round_pct > 60.0 {
                problems.push(format!(
                    "Round payment amounts: {:.0}% of payments are round numbers.",
                    round_pct
                ));
            }
        }

        // Uniform output count
        if output_counts.len() >= 3 && output_counts.iter().all(|&c| c == output_counts[0]) {
            problems.push(format!(
                "Uniform output count: all {} send TXs have exactly {} outputs.",
                output_counts.len(),
                output_counts[0]
            ));
        }

        // Script type consistency
        let mut input_types: Vec<&String> = input_script_types
            .iter()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        input_types.sort_unstable();
        if input_types.len() > 1 {
            problems.push(format!(
                "Mixed input script types used across TXs: {:?}.",
                input_types
            ));
        }

        // Sequence values, RBF signaling included
        problems.extend(sequence_pattern(&sequences));

        // Locktime pattern
        if locktime_values.len() >= 3 {
            let all_nonzero = locktime_values.iter().all(|&lt| lt > 0);
            let all_zero = locktime_values.iter().all(|&lt| lt == 0);
            if all_nonzero {
                problems.push(
                    "Anti-fee-sniping locktime always set — consistent with Bitcoin Core.".into(),
                );
            } else if all_zero {
                problems.push("Locktime always 0 — no anti-fee-sniping.".into());
            }
        }

        // Fee rate consistency
        if fee_rates.len() >= 3 {
            let avg: f64 = fee_rates.iter().sum::<f64>() / fee_rates.len() as f64;
            if avg > 0.0 {
                let variance: f64 = fee_rates.iter().map(|f| (f - avg).powi(2)).sum::<f64>()
                    / fee_rates.len() as f64;
                let stddev = variance.sqrt();
                let cv = stddev / avg;
                if cv < 0.15 {
                    problems.push(format!(
                        "Very consistent fee rate: avg {:.1} sat/vB ± {:.1} (CV={:.2}).",
                        avg, stddev, cv
                    ));
                }
            }
        }

        if problems.is_empty() {
            return;
        }

        findings.push(Finding {
            vulnerability_type: VulnerabilityType::BehavioralFingerprint,
            severity: Severity::Medium,
            description: format!(
                "Behavioral fingerprint detected across {} send transactions ({} pattern(s))",
                send_txids.len(),
                problems.len()
            ),
            details: Some(json!({
                "send_tx_count": send_txids.len(),
                "patterns": problems,
                "sequences": sequences
                    .iter()
                    .map(|((sequence, class), inputs)| json!({
                        "value": format!("{sequence:#010x}"),
                        "class": class.name(),
                        "inputs": inputs,
                    }))
                    .collect::<Vec<_>>(),
            })),
            correction: Some(
                "Switch to wallet software that applies anti-fingerprinting defaults. \
                 Avoid sending only round amounts — add small random satoshi offsets. \
                 Standardize on a single modern script type (Taproot)."
                    .into(),
            ),
        });
    }
}

#[cfg(test)]
mod tests;
