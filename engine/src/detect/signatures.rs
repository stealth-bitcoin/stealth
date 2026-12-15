//! Coins spent from each of the wallet's addresses: each spend normally carries at least one
//! signature under the address's key or keys.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, OutPoint, Txid};
use serde_json::json;

use crate::config::DetectorThresholds;
use crate::gateway::DecodedTransaction;
use crate::graph::TxGraph;
use crate::types::*;

/// The warning's severity: an exposure, not a leak seen.
const WARNING_SEVERITY: Severity = Severity::Medium;
/// The finding's severity: raised, still short of a leak seen.
const FINDING_SEVERITY: Severity = Severity::High;

/// Why the count matters, as the description ends.
const WHY: &str = ": each signature is one more sample for anyone trying to recover a key from a \
     flaw in the device or app that signed";

/// What the count measures, as every correction opens: 32 and 43 are 256 divided by 8 and by 6
/// bits, rounded up; about 52 is arXiv 2612.18307's figure for a 6-bit nonce suffix.
const MEASURE: &str = "Each coin spent from this address was normally signed, and each signature \
     made under one key is one more sample for anyone trying to recover that key from a flaw in \
     the device or app that signed. If the signer gives away 8 bits of the secret number each \
     signature uses, 32 signatures are enough in theory; if 6 bits, 43. Published attacks on a \
     6-bit flaw recovered keys from about 52, and a worse flaw needs fewer.";

/// Why the user cannot rule it out, what the count does not show, and what follows from it.
const RULE_OUT: &str = "A sound signer gives away nothing at any count, but such flaws have come \
     to light only after the signatures were on the chain, sometimes years later, and Stealth \
     cannot tell which device or app signed. This count alone does not show that a key has \
     leaked. The fewer signatures a key has made, the less any flaw, known or not yet found, can \
     cost; an address used once is never in this position.";

/// A leaked key and the account's public key give every key of the account, so the whole
/// account moves, to keys that have not signed: another script type of the same key (P2WPKH
/// and P2SH-P2WPKH or P2PKH of one public key) keeps the count going.
const MOVE: &str = "move every coin of the account this address belongs to, not only those at \
     it, to addresses whose keys have not signed before: a wallet with a new seed if you can, or at \
     least another account of the same seed, as a leaked key can expose the other addresses of its \
     account. A different script type alone is not enough when it comes from the same key.";

const UPDATE: &str = "If the device or app that signed has a known signing flaw, update it";

/// Stopping the reuse of a receive address.
const RECEIVE_STOP: &str = "stop receiving at it, and if your wallet sends change back to it, set \
     it to send change to a fresh address.";

/// For a change address, which the wallet picks, not the user; others may pay it too.
const CHANGE_STOP: &str = "it is one of your wallet's change addresses, so if your wallet sends \
     change to it again and again, use a wallet or setting that sends each change output to a \
     fresh address.";

/// The advice, cheap steps first: a warning leads with stopping the reuse and moves the coins
/// only for a flawed signer; a finding leads with the move.
fn advice(stop: &str, found: bool) -> String {
    if found {
        format!("First, {MOVE} {UPDATE} before signing that move. Then stop reusing this address: {stop}")
    } else {
        format!(
            "Stop reusing this address: {stop} {UPDATE} before signing again. If it has, or later \
             turns out to have, such a flaw, {MOVE}"
        )
    }
}

/// Confirmations from which Core's wallet lists a coinbase as unspent: one more than the
/// consensus maturity, though the mempool takes a spend of it one block earlier.
const WALLET_COINBASE_MATURITY: u32 = bitcoin::constants::COINBASE_MATURITY + 1;

/// The spends from each address, by address.
pub(super) type SignedByAddress<'a> = BTreeMap<&'a Address<NetworkUnchecked>, Signed>;

/// The spends from an address: the coins at it the history shows spent, and the
/// transactions that spent them.
#[derive(Debug, Default)]
pub(super) struct Signed {
    coins: BTreeSet<OutPoint>,
    spends: BTreeSet<Txid>,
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
            .iter()
            .flat_map(|(txid, inputs)| inputs.iter().map(move |input| (txid, input)))
            .filter(|(_, input)| self.is_ours(&input.address))
            .fold(BTreeMap::new(), |mut by_address, (txid, input)| {
                let signed: &mut Signed = by_address.entry(&input.address).or_default();
                signed
                    .coins
                    .insert(OutPoint::new(input.funding_txid, input.funding_vout));
                signed.spends.insert(*txid);
                by_address
            })
    }

    /// Each address of the wallet's with many coins spent from it: a warning, or a finding
    /// from the higher cut on.
    pub(super) fn detect_many_signed_inputs(
        &self,
        signed: &SignedByAddress,
        exact: bool,
        thresholds: &DetectorThresholds,
        findings: &mut Vec<Finding>,
        warnings: &mut Vec<Finding>,
    ) {
        let (found, warned): (Vec<_>, Vec<_>) = signed
            .iter()
            .filter(|(_, s)| s.count() >= thresholds.many_signed_warning_min)
            .partition(|(_, s)| s.count() >= thresholds.many_signed_finding_min);
        let raise = |(address, s): (&&Address<NetworkUnchecked>, &Signed), found| {
            self.many_signed(address, s, exact, thresholds, found)
        };
        findings.extend(found.into_iter().map(|entry| raise(entry, true)));
        warnings.extend(warned.into_iter().map(|entry| raise(entry, false)));
    }

    fn many_signed(
        &self,
        address: &Address<NetworkUnchecked>,
        signed: &Signed,
        exact: bool,
        thresholds: &DetectorThresholds,
        found: bool,
    ) -> Finding {
        let count = signed.count();
        let (role, stop) = if self.addr_map.get(address).is_some_and(|m| m.internal) {
            ("change", CHANGE_STOP)
        } else {
            ("receive", RECEIVE_STOP)
        };
        let script_type = self.script_type(address);
        // A key hash holds one key; a script hash may be a multisig, and a Taproot output may
        // be spent by a script, which the scan cannot tell from a key-path spend.
        let one_key = holds_one_key(&script_type);
        let shown = address.assume_checked_ref().to_string();
        let spent = coins_spent_text(count, exact, one_key).unwrap_or_default();
        Finding {
            vulnerability_type: VulnerabilityType::ManySignedInputs,
            severity: if found {
                FINDING_SEVERITY
            } else {
                WARNING_SEVERITY
            },
            description: format!("Address {shown} ({role}) has {spent}{WHY}"),
            details: Some(json!({
                "address": shown,
                "role": role,
                "script_type": script_type,
                "one_key": one_key,
                "signed_inputs": count,
                "signed_inputs_at_least": !exact,
                "spend_txids": signed.spends,
                "warning_from": thresholds.many_signed_warning_min,
                "finding_from": thresholds.many_signed_finding_min,
            })),
            correction: Some(format!(
                "{MEASURE} {} {RULE_OUT} {}",
                cuts_text(thresholds),
                advice(stop, found)
            )),
        }
    }
}

/// The cuts as the correction states them. Only Stealth's defaults carry their reason, the
/// theoretical counts of [`MEASURE`].
fn cuts_text(thresholds: &DetectorThresholds) -> String {
    let (warning, finding) = (
        thresholds.many_signed_warning_min,
        thresholds.many_signed_finding_min,
    );
    let defaults = DetectorThresholds::default();
    if (warning, finding)
        == (
            defaults.many_signed_warning_min,
            defaults.many_signed_finding_min,
        )
    {
        format!(
            "Stealth's cuts, a warning from {warning} coins spent and a finding from {finding}, \
             are its own choice, taken from those counts: 256 divided by the bits given away."
        )
    } else {
        format!(
            "The cuts here are a warning from {warning} coins spent and a finding from {finding}."
        )
    }
}

#[cfg(test)]
pub(super) mod tests;
