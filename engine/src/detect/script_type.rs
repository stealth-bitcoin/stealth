//! Script type mixing detector.

use std::collections::HashSet;

use serde_json::json;

use crate::graph::TxGraph;
use crate::types::*;

impl TxGraph {
    // ── 7. Script Type Mixing ──────────────────────────────────────────────

    pub(super) fn detect_script_type_mixing(&self, findings: &mut Vec<Finding>) {
        let txids = self.ordered_txids();
        for txid in &txids {
            let input_addrs = self.get_input_addresses(txid);
            // The other script types of a CoinJoin round are other people's coins.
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

            let mut types: HashSet<String> = HashSet::new();
            for ia in &input_addrs {
                let t = self.script_type(&ia.address);
                if t != "unknown" {
                    types.insert(t);
                }
            }

            if types.len() >= 2 {
                let mut sorted: Vec<String> = types.into_iter().collect();
                sorted.sort();
                findings.push(Finding {
                    vulnerability_type: VulnerabilityType::ScriptTypeMixing,
                    severity: Severity::High,
                    description: format!("TX {} mixes input script types: {:?}", txid, sorted),
                    details: Some(json!({
                        "txid": txid,
                        "script_types": sorted,
                    })),
                    correction: Some(
                        "Migrate all funds to a single address type — preferably Taproot (P2TR). \
                         Never mix P2PKH, P2SH, P2WPKH, P2WSH, and P2TR inputs in the same transaction. \
                         Taproot is also a prerequisite for receiving via Silent Payments."
                            .into(),
                    ),
                });
            }
        }
    }
}
