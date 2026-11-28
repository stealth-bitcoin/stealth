//! The user's role in a transaction someone else also added inputs to.
//!
//! In a PayJoin the receiver adds a coin to the payment they get, so an output of theirs in
//! a tx they spent from is the payment, not change. Getting back more than they put in, by
//! more than a fee, makes the user look like the receiver; otherwise they paid, or joined a
//! mix. The scan cannot prove the other inputs are not the user's own, so the findings about
//! a receiver's outputs stay, lowered and with the condition said. Third-party PayJoins are
//! not looked for.

use std::collections::HashSet;

use bitcoin::Txid;
use serde_json::json;

use super::list_addresses;
use crate::graph::TxGraph;

/// A tx the user may have received as a PayJoin: their balance says so, but the other
/// inputs, `inputs` of them at `addresses`, may still be coins of theirs the scan does not
/// know (another account, script type or wallet), so no finding is hidden for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Received {
    addresses: Vec<String>,
    inputs: usize,
}

impl Received {
    /// Adds the addresses of the other inputs to `details`, all of them, since a sentence
    /// names at most five.
    pub(super) fn describe(&self, details: &mut serde_json::Value) {
        details["payjoin_other_input_addresses"] = json!(self.addresses);
    }

    /// Adds the addresses of the other inputs of each of `received` to `details`, all of
    /// them and each once, since a sentence names at most five of a tx's.
    pub(super) fn describe_all<'a>(
        received: impl IntoIterator<Item = &'a Self>,
        details: &mut serde_json::Value,
    ) {
        let mut seen = HashSet::new();
        let addresses: Vec<&String> = received
            .into_iter()
            .flat_map(|r| &r.addresses)
            .filter(|a| seen.insert(*a))
            .collect();
        details["payjoin_other_input_addresses"] = json!(addresses);
    }

    /// "the input at A is" / "the inputs at A, B are", for a conditional sentence.
    pub(super) fn inputs_phrase(&self) -> String {
        match self.inputs {
            1 => format!("the input at {} is", list_addresses(&self.addresses)),
            _ => format!("the inputs at {} are", list_addresses(&self.addresses)),
        }
    }

    /// "if the input at A is not yours, TX `txid` is a PayJoin you received".
    pub(super) fn condition(&self, txid: &Txid) -> String {
        format!(
            "if {} not yours, TX {txid} is a PayJoin you received",
            self.inputs_phrase()
        )
    }
}

impl TxGraph {
    /// Whether the user received `txid` from someone who also added inputs: the user added
    /// a coin too, an input is not the user's, every input is known, no output of the
    /// user's matches the value of another party's (that is a mix), and the user's outputs
    /// beat their inputs by more than the tx's fee. A gain within the fee is what a
    /// counterparty covering the fee, or a mix maker's fee, leaves; nobody pays a PayJoin
    /// smaller than it costs to send. A CoinJoin round follows its own rules.
    pub(super) fn received_with_others(&self, txid: &Txid) -> Option<Received> {
        let tx = self.fetch_tx(txid)?;
        let inputs = self.get_input_addresses(txid);
        // An input the scan cannot see may be the user's coin, so their balance is unknown.
        if inputs.len() != tx.vin.len() || self.coinjoin_shaped(txid) {
            return None;
        }
        let (mut put_in, mut all_in) = (0u64, 0u64);
        let (mut others, mut other_inputs) = (Vec::new(), 0);
        for input in &inputs {
            all_in = all_in.saturating_add(input.value.to_sat());
            if self.is_ours(&input.address) {
                put_in = put_in.saturating_add(input.value.to_sat());
                continue;
            }
            other_inputs += 1;
            let text = input.address.assume_checked_ref().to_string();
            if !others.contains(&text) {
                others.push(text);
            }
        }
        let outputs = self.get_output_addresses(txid);
        let (ours, theirs): (Vec<_>, Vec<_>) =
            outputs.iter().partition(|o| self.is_ours(&o.address));
        if ours
            .iter()
            .any(|o| theirs.iter().any(|t| t.value == o.value))
        {
            return None;
        }
        let got = ours
            .iter()
            .fold(0u64, |sum, o| sum.saturating_add(o.value.to_sat()));
        let paid_out = tx
            .vout
            .iter()
            .fold(0u64, |sum, o| sum.saturating_add(o.value.to_sat()));
        let fee = all_in.saturating_sub(paid_out);
        if put_in == 0 || got <= put_in.saturating_add(fee) {
            return None;
        }
        Some(Received {
            addresses: others,
            inputs: other_inputs,
        })
    }
}

#[cfg(test)]
mod tests;
