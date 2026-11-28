//! Change identification and toxic change detectors.

use std::collections::HashSet;

use bitcoin::Txid;
use serde_json::json;

use super::list_addresses;
use crate::config::DetectorThresholds;
use crate::graph::TxGraph;
use crate::types::*;

const MAX_CHANGE_REASONS: usize = 6;

/// Keeps at most `cap` reasons, the first of each heuristic before any other, in first-found order.
fn cap_reasons(problems: Vec<(&'static str, String)>, cap: usize) -> Vec<String> {
    let mut seen: HashSet<&str> = HashSet::new();
    let firsts: Vec<bool> = problems.iter().map(|(h, _)| seen.insert(h)).collect();
    let mut keep: Vec<bool> = firsts.iter().map(|_| false).collect();
    let mut room = cap;
    for pass_firsts in [true, false] {
        for (i, first) in firsts.iter().enumerate() {
            if room > 0 && *first == pass_firsts && !keep[i] {
                keep[i] = true;
                room -= 1;
            }
        }
    }
    problems
        .into_iter()
        .zip(keep)
        .filter_map(|((_, reason), kept)| kept.then_some(reason))
        .collect()
}

impl TxGraph {
    // ── 5. Change Detection ────────────────────────────────────────────────

    pub(super) fn detect_change_detection(
        &self,
        thresholds: &DetectorThresholds,
        findings: &mut Vec<Finding>,
    ) {
        let txids = self.ordered_txids();
        for txid in &txids {
            let outputs = self.get_output_addresses(txid);
            if outputs.len() < 2 {
                continue;
            }
            let input_addrs = self.get_input_addresses(txid);
            let our_in: Vec<_> = input_addrs
                .iter()
                .filter(|ia| self.is_ours(&ia.address))
                .collect();
            if our_in.is_empty() {
                continue;
            }

            let mut our_outs: Vec<_> = outputs
                .iter()
                .filter(|o| self.is_ours(&o.address))
                .collect();
            let ext_outs: Vec<_> = outputs
                .iter()
                .filter(|o| !self.is_ours(&o.address))
                .collect();
            if our_outs.is_empty() || ext_outs.is_empty() {
                continue;
            }
            // A round's other outputs are no payments to compare the change with.
            if self.coinjoin_shaped(txid) {
                // Dust alone carried through a round is the dust detector's to report.
                if our_in.iter().any(|ia| ia.value > thresholds.dust) {
                    findings.extend(self.coinjoin_change(txid, &our_in, &our_outs));
                }
                continue;
            }
            // A payment received with a coin of the user's added looks like change.
            let received = self.received_with_others(txid);
            let own_outputs = our_outs.len();

            let in_types: HashSet<String> = our_in
                .iter()
                .map(|ia| self.script_type(&ia.address))
                .collect();
            let mut problems: Vec<(&'static str, String)> = Vec::new();
            let mut matched: HashSet<&str> = HashSet::new();
            // Each heuristic counts once per transaction, and each reason is listed once.
            let mut note = |heuristic: &'static str, reason: String| {
                matched.insert(heuristic);
                if !problems.iter().any(|(_, r)| *r == reason) {
                    problems.push((heuristic, reason));
                }
            };
            // Change back to an input address is certain, so it is the only change judged.
            let back_to_input: Vec<_> = our_outs
                .iter()
                .copied()
                .filter(|o| our_in.iter().any(|ia| ia.address == o.address))
                .collect();
            for change in &back_to_input {
                note(
                    "input_address",
                    format!(
                        "Change went back to an input address (output {}, {} sats)",
                        change.index,
                        change.value.to_sat()
                    ),
                );
            }
            let change_back = !back_to_input.is_empty();
            if change_back {
                our_outs = back_to_input;
            }
            for change in &our_outs {
                let ch_sats = change.value.to_sat();
                let ch_round = ch_sats % 100_000 == 0 || ch_sats % 1_000_000 == 0;
                let ch_type = self.script_type(&change.address);

                for payment in &ext_outs {
                    let pay_sats = payment.value.to_sat();
                    let pay_round = pay_sats % 100_000 == 0 || pay_sats % 1_000_000 == 0;

                    if pay_round && !ch_round {
                        note(
                            "round_amount",
                            format!(
                                "Round payment ({} sats) vs non-round change ({} sats)",
                                pay_sats, ch_sats
                            ),
                        );
                    }

                    // Change back to an input address already implies these two lines.
                    if change_back {
                        continue;
                    }
                    if in_types.contains(&ch_type) && change.script_type != payment.script_type {
                        note(
                            "script_type",
                            format!(
                                "Change script type ({}) matches input type — different from payment ({})",
                                change.script_type, payment.script_type
                            ),
                        );
                    }

                    if let Some(meta) = self.addr_map.get(&change.address) {
                        if meta.internal {
                            note(
                                "derivation_path",
                                "Change uses an internal (BIP-44 /1/*) derivation path".into(),
                            );
                        }
                    }
                }
            }

            if !problems.is_empty() {
                let mut problems = cap_reasons(problems, MAX_CHANGE_REASONS);
                let mut details = json!({ "txid": txid });
                if let Some(received) = &received {
                    problems.push(format!(
                        "If {} not yours, this is a PayJoin you received and {}, not change",
                        received.inputs_phrase(),
                        if own_outputs == 1 {
                            "your output is the payment"
                        } else {
                            "your outputs are the payment"
                        }
                    ));
                    received.describe(&mut details);
                }
                details["reasons"] = json!(problems);
                findings.push(Finding {
                    vulnerability_type: VulnerabilityType::ChangeDetection,
                    // What looks like change may be the payment of a PayJoin received.
                    severity: if received.is_some() {
                        Severity::Low
                    } else {
                        Severity::Medium
                    },
                    description: format!(
                        "TX {} has identifiable change output(s) ({} heuristic(s) matched)",
                        txid,
                        matched.len()
                    ),
                    details: Some(details),
                    // Advice that fits both readings of a possible PayJoin received.
                    correction: Some(if received.is_some() {
                        "If this was a PayJoin you received, the output is your payment and \
                         there is nothing to fix. If those inputs are yours, this spend links \
                         them to your other coins in it: keep coins of different accounts or \
                         wallets apart, and send change to a fresh change address, never back \
                         to the address you spent from."
                            .to_string()
                    } else {
                        format!(
                            "{}Use PayJoin (BIP-78) so the receiver also contributes an input. \
                             Avoid sending round amounts so the change amount is not the obvious \
                             leftover.",
                            if change_back {
                                "Send change to a fresh change address, never back to the \
                                 address you spent from; wallets do this by default. "
                            } else {
                                ""
                            }
                        )
                    }),
                });
            }
        }
    }

    /// The change of the user's inputs to the CoinJoin round `txid`: those of `our_outs`
    /// at a value no other output pays. The user's equal outputs are mixed coins. Change
    /// paid for by inputs at several of the user's addresses ties those addresses together.
    fn coinjoin_change(
        &self,
        txid: &Txid,
        our_in: &[&InputInfo],
        our_outs: &[&OutputInfo],
    ) -> Option<Finding> {
        let change: Vec<String> = our_outs
            .iter()
            .filter(|o| !self.coinjoin_denomination(txid, o.value))
            .map(|o| format!("{} ({} sats)", o.index, o.value.to_sat()))
            .collect();
        // One reason names them all, so the list stays within MAX_CHANGE_REASONS and no
        // output to freeze is left out.
        let mut reasons = vec![match change.split_last()? {
            (only, []) => format!(
                "In this CoinJoin round no other party's output pays the value of your \
                 output {only}, so it is the change of your inputs"
            ),
            (last, rest) => format!(
                "In this CoinJoin round no other party's output pays the value of your \
                 outputs {} and {last}, so they are the change of your inputs",
                rest.join(", ")
            ),
        }];
        let mut tied: Vec<String> = Vec::new();
        for input in our_in {
            let text = input.address.assume_checked_ref().to_string();
            if !tied.contains(&text) {
                tied.push(text);
            }
        }
        if tied.len() < 2 {
            tied.clear();
        } else {
            reasons.push(format!(
                "It also ties your inputs at {} together, since together they paid for it",
                list_addresses(&tied)
            ));
        }
        Some(Finding {
            vulnerability_type: VulnerabilityType::ChangeDetection,
            severity: Severity::Medium,
            description: format!(
                "TX {txid} is a CoinJoin round with identifiable change output(s)"
            ),
            details: Some(json!({
                "txid": txid,
                "reasons": reasons,
                "tied_addresses": tied,
            })),
            correction: Some(
                "Change from a CoinJoin round is not mixed and stays tied to the coins you put \
                 in. Freeze it, and never spend it together with your mixed coins."
                    .into(),
            ),
        })
    }

    // ── 17. Toxic Change Detection ─────────────────────────────────────────
    //
    // Port of: am-i-exposed/src/lib/analysis/chain/forward.ts
    //
    // Detects when a small change output (< 10 000 sats) is later spent
    // alongside a larger UTXO, linking the two. "Toxic" change is the
    // non-round leftover from a payment that, when later consolidated,
    // reveals the connection between the payment transaction and the
    // user's larger holdings.

    pub(super) fn detect_toxic_change(
        &self,
        thresholds: &DetectorThresholds,
        findings: &mut Vec<Finding>,
    ) {
        let toxic_lower = thresholds.toxic_change_lower;
        let toxic_upper = thresholds.toxic_change_upper;

        let txids = self.ordered_txids();
        for txid in txids {
            let input_addrs = self.get_input_addresses(&txid);
            let our_in: Vec<_> = input_addrs
                .iter()
                .filter(|ia| self.is_ours(&ia.address))
                .collect();
            if our_in.is_empty() {
                continue;
            }

            let outputs = self.get_output_addresses(&txid);
            // Look for our outputs that are small "toxic change"
            for out in &outputs {
                if !self.is_ours(&out.address) {
                    continue;
                }
                // A round's equal outputs are mixed coins, not change.
                let received = self.received_with_others(&txid);
                if !(toxic_lower..=toxic_upper).contains(&out.value)
                    || self.coinjoin_denomination(&txid, out.value)
                    || (self.coinjoin_shaped(&txid)
                        && !our_in.iter().any(|ia| ia.value > thresholds.dust))
                {
                    continue;
                }
                let sats = out.value.to_sat();

                // Check if this toxic change was later spent alongside
                // a larger UTXO (the dangerous consolidation).
                let Some(child_txid) = self.spending_index.get(&(txid, out.index)).copied() else {
                    continue;
                };
                let child_inputs = self.get_input_addresses(&child_txid);
                // Inputs to a CoinJoin round are not tied to each other.
                if child_inputs.len() < 2 || self.coinjoin_shaped(&child_txid) {
                    continue;
                }
                let larger = child_inputs.iter().filter(|ci| ci.value > toxic_upper);
                let own_larger = larger.clone().any(|ci| self.is_ours(&ci.address));
                if !own_larger
                    && !larger
                        .clone()
                        .any(|ci| self.unattributed(&child_txid, &ci.address))
                {
                    continue;
                }
                // Only addresses other than the change's are newly tied to it.
                let (tied, possibly_tied) = self.joined_addresses(&child_txid, &out.address);
                if tied.is_empty() && possibly_tied.is_empty() {
                    continue;
                }
                let if_yours = if possibly_tied.len() == 1 {
                    "if that address is yours"
                } else {
                    "if those addresses are yours"
                };
                let ties = match (tied.is_empty(), possibly_tied.is_empty()) {
                    (false, true) => format!(
                        "which ties {} to the change's address {}",
                        list_addresses(&tied),
                        out.address.assume_checked_ref()
                    ),
                    (false, false) => format!(
                        "which ties {} to the change's address {}; it also ties {} to it, {}",
                        list_addresses(&tied),
                        out.address.assume_checked_ref(),
                        list_addresses(&possibly_tied),
                        if_yours
                    ),
                    _ => format!(
                        "which ties {} to the change's address {}, {}",
                        list_addresses(&possibly_tied),
                        out.address.assume_checked_ref(),
                        if_yours
                    ),
                };
                let mut details = json!({
                    "source_txid": txid.to_string(),
                    "change_vout": out.index,
                    "change_address": out.address.assume_checked_ref().to_string(),
                    "change_sats": sats,
                    "spending_txid": child_txid.to_string(),
                    "total_inputs_in_child": child_inputs.len(),
                    "tied_addresses": tied,
                    "possibly_tied_addresses": possibly_tied,
                });
                if let Some(received) = &received {
                    received.describe(&mut details);
                }

                findings.push(Finding {
                    vulnerability_type: VulnerabilityType::ToxicChange,
                    // A tie only to addresses the scan cannot attribute may not be the user's.
                    severity: if received.is_some() {
                        // It may be the payment of a PayJoin received, not change.
                        Severity::Low
                    } else if !tied.is_empty() && own_larger {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    description: format!(
                        "Toxic change ({} sats) from TX {}:{} was later spent with a larger \
                         coin in TX {}, {}{}",
                        sats,
                        txid,
                        out.index,
                        child_txid,
                        ties,
                        received
                            .as_ref()
                            .map(|r| r.condition(&txid))
                            .map(|c| format!("; {c} and this output is the payment, not change"))
                            .unwrap_or_default()
                    ),
                    details: Some(details),
                    correction: Some(
                        "Freeze small change like this in your wallet from now on and never \
                         merge it with your other coins: that ties their addresses together."
                            .into(),
                    ),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
