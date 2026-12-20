//! Coins spent from each of the wallet's addresses: each spend normally carries at least one
//! signature under the address's key or keys.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, OutPoint};

use crate::gateway::DecodedTransaction;
use crate::graph::TxGraph;

/// Confirmations from which Core's wallet lists a coinbase as unspent: one more than the
/// consensus maturity, though the mempool takes a spend of it one block earlier.
const WALLET_COINBASE_MATURITY: u32 = bitcoin::constants::COINBASE_MATURITY + 1;

/// The spends from each address, by address.
pub(super) type SignedByAddress<'a> = BTreeMap<&'a Address<NetworkUnchecked>, Signed>;

/// The spends from an address: the coins at it the history shows spent.
#[derive(Debug, Default)]
pub(super) struct Signed {
    coins: BTreeSet<OutPoint>,
}

impl Signed {
    /// Coins spent: a coin spent by two conflicting transactions counts once, though each
    /// version carries its own signatures.
    pub(super) fn count(&self) -> usize {
        self.coins.len()
    }
}

/// Whether every spend from an address is signed under one same key: a key hash address.
pub(super) fn holds_one_key(script_type: &str) -> bool {
    matches!(script_type, "p2pkh" | "p2wpkh")
}

/// The coins spent from an address in a sentence: a floor where the history may lack
/// spends, and nothing where that floor is 0.
pub(super) fn coins_spent_text(count: usize, exact: bool, one_key: bool) -> Option<String> {
    let coins = if count == 1 { "coin" } else { "coins" };
    let floor = if exact { "" } else { "at least " };
    let keys = match (count, one_key) {
        (0, _) => "",
        (1, true) => ", signed under its key",
        (1, false) => ", normally signed with the address's key or keys",
        (_, true) => ", each one signed under the same key",
        (_, false) => ", each spend normally signed with the address's key or keys",
    };
    (exact || count > 0).then(|| format!("{floor}{count} {coins} spent from it{keys}"))
}

impl TxGraph {
    /// Whether the counts of coins spent are exact rather than floors: the scan holds
    /// every transaction of the user's addresses; no transaction of the wallet's spends a
    /// coin whose transaction the history lacks, which may be a spend of the user's (the
    /// parents of a deep chain of the wallet's own transfers, say); every coin of the
    /// wallet's is accounted for; and the wallet has used no address past the range the
    /// scan derives, where a coin may have come and gone without the history showing it.
    pub(super) fn signed_inputs_exact(&self) -> bool {
        let touches_wallet = |tx: &DecodedTransaction| {
            self.our_txids.contains(&tx.txid)
                || tx
                    .vout
                    .iter()
                    .any(|o| o.address.as_ref().is_some_and(|a| self.is_ours(a)))
        };
        self.own_history_complete
            && !self.used_past_derived_range
            && self
                .tx_cache
                .values()
                .filter(|tx| touches_wallet(tx))
                .flat_map(|tx| &tx.vin)
                .all(|input| input.coinbase || self.tx_cache.contains_key(&input.previous_txid))
            && self.own_coins_accounted()
    }

    /// Whether every coin the history shows paid to the wallet is unspent, as the wallet's
    /// unspent set or the node says, or spent by a transaction in the history. A coin that
    /// is neither was spent by a transaction the history lacks (a transfer to a change
    /// address past the range the scan derives, say), which may spend more of the user's
    /// coins.
    fn own_coins_accounted(&self) -> bool {
        let unspent: HashSet<OutPoint> = self
            .utxos
            .iter()
            .map(|u| OutPoint::new(u.txid, u.vout))
            .chain(
                self.chain_unspent
                    .iter()
                    .filter(|(_, unspent)| **unspent)
                    .map(|((txid, vout), _)| OutPoint::new(*txid, *vout)),
            )
            .collect();
        let spent: HashSet<OutPoint> = self
            .tx_cache
            .values()
            .flat_map(|tx| &tx.vin)
            .map(|input| OutPoint::new(input.previous_txid, input.previous_vout))
            .collect();
        // The unspent set leaves out a coinbase the wallet does not count as mature yet.
        let immature = |tx: &DecodedTransaction| {
            tx.confirmations < WALLET_COINBASE_MATURITY && tx.vin.iter().any(|input| input.coinbase)
        };
        self.tx_cache
            .values()
            .filter(|tx| !immature(tx))
            .flat_map(|tx| {
                tx.vout
                    .iter()
                    .filter(|o| o.address.as_ref().is_some_and(|a| self.is_ours(a)))
                    .map(|o| OutPoint::new(tx.txid, o.n))
            })
            .all(|coin| unspent.contains(&coin) || spent.contains(&coin))
    }

    /// The coins spent from each of the wallet's addresses, read from every spend in the
    /// history whose input the scan places at that address.
    pub(super) fn signed_inputs(&self) -> SignedByAddress<'_> {
        self.input_cache
            .values()
            .flatten()
            .filter(|input| self.is_ours(&input.address))
            .fold(BTreeMap::new(), |mut by_address, input| {
                let signed: &mut Signed = by_address.entry(&input.address).or_default();
                signed
                    .coins
                    .insert(OutPoint::new(input.funding_txid, input.funding_vout));
                by_address
            })
    }
}

#[cfg(test)]
pub(super) mod tests;
