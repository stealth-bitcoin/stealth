//! Lookback depth (UTXO age) detector.

use serde_json::json;

use crate::config::DetectorThresholds;
use crate::graph::TxGraph;
use crate::types::*;

impl TxGraph {
    // ── 9. Lookback Depth / UTXO Age ───────────────────────────────────────

    pub(super) fn detect_lookback_depth(
        &self,
        thresholds: &DetectorThresholds,
        findings: &mut Vec<Finding>,
        warnings: &mut Vec<Finding>,
    ) {
        let our_utxos: Vec<_> = self
            .utxos
            .iter()
            .filter(|u| self.is_ours(&u.address))
            .cloned()
            .collect();
        if our_utxos.len() < 2 {
            return;
        }

        let mut aged: Vec<_> = our_utxos.iter().map(|u| (u, u.confirmations)).collect();
        // Coins of one block by outpoint, then amount (one pasted twice), not as listed.
        aged.sort_by_key(|b| (std::cmp::Reverse(b.1), b.0.txid, b.0.vout, b.0.amount));

        let (Some(oldest), Some(newest)) = (aged.first(), aged.last()) else {
            return;
        };
        let spread = oldest.1 - newest.1;

        if spread < thresholds.utxo_age_spread_blocks {
            return;
        }

        findings.push(Finding {
            vulnerability_type: VulnerabilityType::UtxoAgeSpread,
            severity: Severity::Low,
            description: format!(
                "UTXO age spread of {} blocks between oldest and newest",
                spread
            ),
            details: Some(json!({
                "spread_blocks": spread,
                "oldest": {
                    "txid": oldest.0.txid,
                    "confirmations": oldest.1,
                    "amount_sats": oldest.0.amount.to_sat(),
                },
                "newest": {
                    "txid": newest.0.txid,
                    "confirmations": newest.1,
                    "amount_sats": newest.0.amount.to_sat(),
                },
            })),
            correction: Some(
                "Prefer spending older UTXOs first (FIFO coin selection) to normalize \
                 the age distribution of your UTXO set."
                    .into(),
            ),
        });

        let dormant_threshold = thresholds.dormant_utxo_blocks;
        let old_count = aged.iter().filter(|(_, c)| *c >= dormant_threshold).count();
        if old_count > 0 {
            warnings.push(Finding {
                vulnerability_type: VulnerabilityType::DormantUtxos,
                severity: Severity::Low,
                description: format!(
                    "{} UTXO(s) have ≥{} confirmations (dormant/hoarded coins pattern)",
                    old_count, dormant_threshold
                ),
                details: Some(json!({
                    "count": old_count,
                    "threshold_blocks": dormant_threshold,
                })),
                correction: None,
            });
        }
    }
}
