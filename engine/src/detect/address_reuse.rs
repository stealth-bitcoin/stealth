//! Address reuse detection.

use std::collections::HashSet;

use bitcoin::Txid;
use serde_json::json;

use super::payjoin::Received;
use super::signatures::{coins_spent_text, holds_one_key, Signed, SignedByAddress};
use crate::gateway::WalletTxCategory;
use crate::graph::TxGraph;
use crate::types::*;

/// Most possible PayJoins received at an address its reuse correction names before counting
/// the rest; the details keep every one's other input addresses.
const MAX_NAMED_PAYJOINS: usize = 5;

impl TxGraph {
    // ── 1. Address Reuse ───────────────────────────────────────────────────

    pub(super) fn detect_address_reuse(
        &self,
        signed: &SignedByAddress,
        exact: bool,
        findings: &mut Vec<Finding>,
    ) {
        let mut addrs: Vec<_> = self.our_addrs.iter().collect();
        addrs.sort_unstable();
        for addr in addrs {
            let entries = match self.addr_txs.get(addr) {
                Some(e) => e,
                None => continue,
            };
            let receive_txids: HashSet<Txid> = entries
                .iter()
                .filter(|e| e.category == WalletTxCategory::Receive)
                .map(|e| e.txid)
                .collect();

            if receive_txids.len() >= 2 {
                let mut reuse_txids: Vec<Txid> = receive_txids.iter().copied().collect();
                reuse_txids.sort_unstable();
                let signed_inputs = signed.get(addr).map_or(0, Signed::count);
                let one_key = holds_one_key(&self.script_type(addr));
                let spent_text = coins_spent_text(signed_inputs, exact, one_key);
                let meta = self.addr_map.get(addr);
                let role = if meta.is_some_and(|m: &AddressInfo| m.internal) {
                    "change"
                } else {
                    "receive"
                };
                // More confirmations means an earlier block; equal counts leave the order unknown.
                let confirmations = |t: &Txid| {
                    entries
                        .iter()
                        .find(|e| e.txid == *t)
                        .map_or(0, |e| e.confirmations)
                };
                // The PayJoins the user may have received at this address. Up to
                // MAX_NAMED_PAYJOINS are named; the rest are counted.
                let received: Vec<_> = reuse_txids
                    .iter()
                    .filter_map(|t| self.received_with_others(t).map(|r| (*t, r)))
                    .collect();
                // A payment the user made sent its change back to the coin's own address,
                // or onto this address after it had received in an earlier block.
                let sent_change_back = |t: &Txid| {
                    let inputs = self.get_input_addresses(t);
                    let pays_out = self
                        .get_output_addresses(t)
                        .iter()
                        .any(|o| !self.is_ours(&o.address));
                    let back_to_input = inputs.iter().any(|ia| ia.address == *addr);
                    let after_a_receive = inputs.iter().any(|ia| self.is_ours(&ia.address))
                        && reuse_txids
                            .iter()
                            .any(|r| confirmations(r) > confirmations(t));
                    pays_out && (back_to_input || after_a_receive)
                };
                let change_back = reuse_txids.iter().any(sent_change_back);
                let mut details = json!({
                    "address": addr.assume_checked_ref().to_string(),
                    "role": role,
                    "tx_count": reuse_txids.len(),
                    "txids": reuse_txids,
                    "signed_inputs": signed_inputs,
                    "signed_inputs_at_least": !exact,
                });
                let payjoin = if received.is_empty() {
                    String::new()
                } else {
                    Received::describe_all(received.iter().map(|(_, r)| r), &mut details);
                    // Past the cap, the txs the change line counts are named before the
                    // others, since "not change" answers it; the rest are counted, their
                    // addresses in the details. The named ones keep their order.
                    let mut rest: Vec<_> = received.iter().collect();
                    rest.sort_by_key(|(t, _)| !sent_change_back(t));
                    let rest = rest.split_off(rest.len().min(MAX_NAMED_PAYJOINS));
                    let mut sentences: Vec<String> = received
                        .iter()
                        .filter(|r| !rest.contains(r))
                        .map(|(t, received)| {
                            format!(
                                "In TX {t}, if {} not yours, that was a PayJoin you received \
                                 here{}",
                                received.inputs_phrase(),
                                // "Not change" answers the change line, so only for a tx it
                                // counts.
                                if sent_change_back(t) {
                                    ", not change"
                                } else {
                                    ""
                                }
                            )
                        })
                        .collect();
                    if !rest.is_empty() {
                        let not_change =
                            match rest.iter().filter(|(t, _)| sent_change_back(t)).count() {
                                0 => String::new(),
                                n if n == rest.len() => ", not change".to_string(),
                                n => format!(", {n} of them not change"),
                            };
                        sentences.push(match rest.len() {
                            1 => format!(
                                "1 more transaction here may also be a PayJoin you \
                                 received{not_change}, if its other inputs are not yours"
                            ),
                            n => format!(
                                "{n} more transactions here may also be PayJoins you \
                                 received{not_change}, if their other inputs are not yours"
                            ),
                        });
                    }
                    format!(
                        "{}: receive each PayJoin at a fresh address. ",
                        sentences.join(". ")
                    )
                };
                findings.push(Finding {
                    vulnerability_type: VulnerabilityType::AddressReuse,
                    severity: Severity::High,
                    description: format!(
                        "Address {} ({}) reused across {} transactions{}",
                        addr.assume_checked_ref(),
                        role,
                        receive_txids.len(),
                        spent_text.map(|t| format!(", {t}")).unwrap_or_default()
                    ),
                    details: Some(details),
                    correction: Some(format!(
                        "{}{payjoin}Generate a fresh address for every payment received. \
                         Enable HD wallet derivation (BIP-32/44/84) so your wallet \
                         produces a new address automatically. \
                         For a recurring or published receiving address, use a Silent \
                         Payments address (sp1...): the sp1 string never appears on-chain \
                         and every payment to it lands on a fresh, unrelated address, so \
                         publishing it does not link the payments you receive.",
                        if change_back {
                            "Your own spends sent change to this address: send change to a \
                             fresh change address instead, as wallets do by default. "
                        } else {
                            ""
                        }
                    )),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
