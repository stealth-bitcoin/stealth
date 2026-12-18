//! CoinJoin rounds, recognised by their shape.
//!
//! A round pays several outputs of one value to different owners, so the detectors that
//! read a tx's inputs as one owner's coins, or its odd outputs as payments, skip it. The
//! test is generic: Whirlpool, WabiSabi and JoinMarket rounds all pass it.

use std::collections::HashMap;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, Txid};

use crate::graph::TxGraph;

/// Fewest outputs of one value: the smallest JoinMarket round, a taker and two makers, pays
/// three. Whirlpool pays five and a WabiSabi round many at each denomination. Two equal
/// outputs happen by chance, as a payment that matches its change.
const MIN_EQUAL_OUTPUTS: usize = 3;
/// Fewest input addresses that are not the user's, the makers of the smallest round. A scan
/// that knows the whole wallet tells a round from the user's own batch payout by these.
const MIN_FOREIGN_ADDRESSES: usize = 2;
/// A partial scan cannot tell a stranger's input from one of the user's other addresses, so
/// it needs one more.
const MIN_FOREIGN_ADDRESSES_PARTIAL: usize = 3;

impl TxGraph {
    /// How many outputs of `txid` pay each value.
    fn output_values(&self, txid: &Txid) -> HashMap<Amount, usize> {
        let mut counts = HashMap::new();
        for output in self.output_cache.get(txid).into_iter().flatten() {
            *counts.entry(output.value).or_default() += 1;
        }
        counts
    }

    /// `txid` is shaped like a CoinJoin round: at least [`MIN_EQUAL_OUTPUTS`] outputs of one
    /// value, no more of them than distinct input addresses, and enough of those addresses
    /// that are not the user's. Every party of a round brings at least one coin, as in
    /// Whirlpool's 5 in and 5 out; a batch withdrawal pays many people from a few coins.
    pub(super) fn coinjoin_shaped(&self, txid: &Txid) -> bool {
        let mut addresses: Vec<&Address<NetworkUnchecked>> = Vec::new();
        for input in self.input_cache.get(txid).into_iter().flatten() {
            if !addresses.contains(&&input.address) {
                addresses.push(&input.address);
            }
        }
        let foreign = addresses.iter().filter(|a| !self.is_ours(a)).count();
        let min_foreign = if self.partial_scan {
            MIN_FOREIGN_ADDRESSES_PARTIAL
        } else {
            MIN_FOREIGN_ADDRESSES
        };
        let values = self.output_values(txid);
        if foreign < min_foreign
            || !values
                .values()
                .any(|&n| n >= MIN_EQUAL_OUTPUTS && n <= addresses.len())
        {
            return false;
        }
        // Taking part is the strong signal when the scan knows the wallet; otherwise, or
        // without it, the outputs must look like a round's.
        let joined = addresses.iter().any(|a| self.is_ours(a));
        (joined && !self.partial_scan) || round_outputs(&values)
    }

    /// An output of the CoinJoin round `txid` at a value an output not the user's also
    /// pays: a mixed coin, not change.
    pub(super) fn coinjoin_denomination(&self, txid: &Txid, value: Amount) -> bool {
        self.coinjoin_shaped(txid)
            && self
                .output_cache
                .get(txid)
                .into_iter()
                .flatten()
                .any(|o| o.value == value && !self.is_ours(&o.address))
    }
}

/// Outputs, counted per value, only a round pays: at least half at values two or more
/// outputs share, and not the batch withdrawal's shape of a single shared value plus a single
/// change. A round pays no change (Whirlpool), one change per party, or several
/// denominations (WabiSabi).
fn round_outputs(values: &HashMap<Amount, usize>) -> bool {
    let total: usize = values.values().sum();
    let shared: usize = values.values().filter(|&&n| n > 1).sum();
    let shared_values = values.values().filter(|&&n| n > 1).count();
    let odd = total - shared;
    2 * shared >= total && !(shared_values == 1 && odd == 1)
}

#[cfg(test)]
pub(super) mod tests;
