//! Dust reception and dust spending detectors.

use std::collections::{HashMap, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, OutPoint, Txid};
use serde_json::json;

use super::list_addresses;
use super::payjoin::Received;
use crate::config::DetectorThresholds;
use crate::gateway::DecodedTransaction;
use crate::graph::TxGraph;
use crate::types::*;

/// How to get rid of a live dust coin without linking it, given after "freeze it".
const FEE_ONLY_SPEND: &str = "To get rid of it, spend it alone as fee: one coin per transaction, \
     with a single input and one 0-value OP_RETURN output carrying 4 bytes of data, sent when \
     mempool fee rates are low enough for it to confirm (a 546-sat coin pays about 6 to 7 sat/vB \
     from a native segwit or taproot address, about 5 from wrapped segwit and about 3 from \
     legacy). Send each one apart from the others, at different times and not in the same \
     block, since transactions of the same shape sent together can be grouped. If the coin \
     holds an ordinals inscription or runes, spending it as fee loses them: an ordinals \
     inscription goes to the miner and runes are burned; either way they are lost.";

/// Advice for small change of the user's own spend, given after the freeze advice. The
/// output may be the one the spend meant to make, such as inscription postage.
const NEXT_TIME: &str = "If it is a remainder, next time let a remainder this small go to the \
     fee, or leave it in the payment instead of splitting it off as change; if it carries an \
     inscription or runes, or is a CoinJoin output, keep it as its own coin.";

/// Most own hops of dust alone walked back to find where moved dust came from.
const MAX_DUST_HOPS: usize = 16;

/// Whose spend made a dust coin, from the inputs of its parent tx, or of the tx the dust it
/// was moved from came out of.
#[derive(Clone)]
enum Origin {
    /// Someone sent it: no normal coin of the wallet paid for it.
    Received,
    /// The spend spends a normal coin of the wallet: it is the user's change.
    OwnChange(Spend),
    /// In a partial scan, the spend spends coins the scan cannot attribute: it is the user's
    /// change if they are the user's, and is otherwise reported as received dust, since a
    /// sender's inputs are never the scanned address.
    PossiblyOwnChange(Spend),
    /// In a partial scan, the spend spends dust the scan cannot attribute and no normal coin:
    /// if that dust is the user's, the coin is dust moved from it, of unknown origin; reported
    /// as received dust.
    PossiblyMovedDust(Spend),
}

/// Lineages of dust coins already worked out in one scan, keyed by spend and hops left, so
/// a history where moved dust merges and splits again is walked once per spend.
#[derive(Default)]
struct Lineages {
    known: HashMap<(Txid, usize), (Origin, Option<serde_json::Value>)>,
    /// How many lineages were worked out rather than looked up.
    computed: usize,
}

/// The spend that made a coin the user's change, or possibly theirs.
#[derive(Clone)]
struct Spend {
    txid: Txid,
    /// Addresses of the spend's inputs that make it the user's, or possibly theirs.
    from: Vec<String>,
    /// Addresses of the spend's inputs that link the coin to the user: `from`, and the
    /// user's own dust next to coins the scan cannot attribute.
    linking: Vec<String>,
    /// When the coin was moved from an output of the spend, the own input addresses of the
    /// coin's own parent.
    moved_by: Option<Vec<String>>,
    /// When the spend may be a PayJoin the user received, its other inputs, which make it
    /// one if they are not the user's.
    payjoin: Option<Received>,
}

impl Origin {
    fn label(&self) -> &'static str {
        match self {
            Origin::Received => "received",
            Origin::OwnChange(..) => "own_change",
            Origin::PossiblyOwnChange(..) => "possibly_own_change",
            Origin::PossiblyMovedDust(..) => "possibly_moved_dust",
        }
    }

    /// What the description calls the coin.
    fn noun(&self) -> &'static str {
        match self {
            Origin::OwnChange(..) => "change",
            _ => "dust",
        }
    }

    /// Adds the origin to `details`, with the input addresses of the coin's parent that make
    /// it the user's, or possibly theirs, the spend it was moved from, and the other inputs
    /// of a spend that may be a PayJoin they received.
    fn describe(&self, details: &mut serde_json::Value) {
        details["origin"] = json!(self.label());
        if let Origin::OwnChange(spend)
        | Origin::PossiblyOwnChange(spend)
        | Origin::PossiblyMovedDust(spend) = self
        {
            match &spend.moved_by {
                Some(parent_inputs) => {
                    details["linking_input_addresses"] = json!(parent_inputs);
                    details["source_txid"] = json!(spend.txid);
                }
                None => details["linking_input_addresses"] = json!(spend.linking),
            }
            if let Some(received) = &spend.payjoin {
                received.describe(details);
            }
        }
    }

    /// The description's note on whose spend made the coin, in the present or past tense.
    fn note(&self, spent: bool) -> String {
        let (spends, is) = if spent {
            ("spent", "was")
        } else {
            ("spends", "is")
        };
        match self {
            Origin::Received => String::new(),
            Origin::OwnChange(Spend {
                txid,
                from,
                moved_by,
                payjoin,
                ..
            }) => {
                let payjoin = payjoin
                    .as_ref()
                    .map(|r| {
                        format!(
                            "; {} and this coin is part of the payment, not change",
                            r.condition(txid)
                        )
                    })
                    .unwrap_or_default();
                match moved_by {
                    None => format!(
                        "; it {is} small change of your own spend in TX {txid}, which {spends} \
                         your coins at {}{payjoin}",
                        list_addresses(from)
                    ),
                    Some(_) => format!(
                        "; it was moved from change of your own spend in TX {txid}, which spent \
                         your coins at {}{payjoin}",
                        list_addresses(from)
                    ),
                }
            }
            Origin::PossiblyOwnChange(Spend {
                txid,
                from,
                moved_by: None,
                ..
            }) => format!(
                "; if the inputs of TX {txid} at {} are yours, this {is} small change of your \
                 own spend; it {is} already linked to that chain",
                list_addresses(from)
            ),
            Origin::PossiblyMovedDust(Spend {
                txid,
                from,
                moved_by: None,
                ..
            }) => format!(
                "; if the inputs of TX {txid} at {} are yours, it may be dust moved from them, \
                 of unknown origin",
                list_addresses(from)
            ),
            Origin::PossiblyMovedDust(Spend { txid, from, .. }) => format!(
                "; it was moved from an output of TX {txid}; if the inputs of that TX at {} are \
                 yours, it may be dust moved from them, of unknown origin",
                list_addresses(from)
            ),
            Origin::PossiblyOwnChange(Spend { txid, from, .. }) => format!(
                "; it was moved from an output of TX {txid}; if the inputs of that TX at {} are \
                 yours, it was moved from small change of your own spend; it {is} already \
                 linked to that chain",
                list_addresses(from)
            ),
        }
    }
}

impl Origin {
    /// How exposed a coin of this origin is, for moved dust of several origins.
    fn exposure(&self) -> u8 {
        match self {
            Origin::OwnChange(..) => 0,
            Origin::PossiblyOwnChange(..) => 1,
            Origin::PossiblyMovedDust(..) => 2,
            Origin::Received => 3,
        }
    }
}

impl Spend {
    /// The spend as seen from a coin moved from its output by a tx with these own inputs.
    fn moved_by(self, parent_inputs: Vec<String>) -> Spend {
        Spend {
            moved_by: Some(parent_inputs),
            ..self
        }
    }
}

/// The description's note on a dust-attack match: of the coin's parent `txid`, or of the tx
/// the dust it was moved from came out of.
fn attack_note(txid: &Txid, evidence: &serde_json::Value) -> String {
    match evidence["parent_txid"].as_str() {
        Some(source) if source != txid.to_string() => {
            format!(" — it was moved from dust of TX {source}, which matches a dust-attack pattern")
        }
        _ => format!(" — parent TX {txid} matches a dust-attack pattern"),
    }
}

fn add_once(list: &mut Vec<String>, text: &str) {
    if !list.iter().any(|known| known == text) {
        list.push(text.to_owned());
    }
}

/// `text` with its first letter in upper case.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

impl TxGraph {
    // ── 3. Dust UTXO Detection ─────────────────────────────────────────────
    //
    // Also detects the dust-attack pattern (formerly a standalone detector). Every
    // dust-attack output is by definition a dust UTXO, so the two
    // detectors fire on the same data — we collapse them by escalating
    // severity and attaching attack evidence to the existing Dust finding
    // when the parent transaction matches the attack signature.

    pub(super) fn detect_dust(&self, thresholds: &DetectorThresholds, findings: &mut Vec<Finding>) {
        let dust = thresholds.dust;
        let mut lineages = Lineages::default();

        // Current UTXOs; a pasted one is spent when a confirmed tx in the
        // history spends it or the node says so, and otherwise stays as pasted.
        for utxo in &self.utxos {
            if !self.is_ours(&utxo.address) || utxo.amount > dust {
                continue;
            }
            let key = (utxo.txid, utxo.vout);
            if self.disposed_alone(&key) {
                continue;
            }
            let finding =
                if self.confirmed_spend(&key) || self.chain_unspent.get(&key) == Some(&false) {
                    let mut finding = self.spent_dust_finding(
                        &utxo.txid,
                        utxo.vout,
                        &utxo.address,
                        utxo.amount,
                        thresholds,
                        &mut lineages,
                    );
                    let (origin, attack) =
                        self.dust_lineage(&utxo.txid, utxo.amount, thresholds, &mut lineages);
                    let note = match &attack {
                        Some(evidence) => attack_note(&utxo.txid, evidence),
                        None => origin.note(true),
                    };
                    finding.description = format!(
                    "{} output {}:{} at {} ({} sats) was pasted as unspent but is already spent{}",
                    capitalized(origin.noun()),
                    utxo.txid,
                    utxo.vout,
                    utxo.address.assume_checked_ref(),
                    utxo.amount.to_sat(),
                    note,
                );
                    finding
                } else {
                    self.unspent_dust_finding(
                        &utxo.txid,
                        utxo.vout,
                        &utxo.address,
                        utxo.amount,
                        thresholds,
                        &mut lineages,
                    )
                };
            findings.push(finding);
        }

        // Own dust outside the UTXO list: spent when a confirmed tx in the
        // history spends it, else the node's answer, else unknown.
        for (txid, out) in self.dust_outside_utxos(dust) {
            let key = (txid, out.index);
            if self.disposed_alone(&key) {
                continue;
            }
            let unspent = if self.confirmed_spend(&key) {
                Some(false)
            } else {
                self.chain_unspent.get(&key).copied()
            };
            let finding = match unspent {
                Some(true) => Self::unspent_dust_finding,
                Some(false) => Self::spent_dust_finding,
                None => Self::unknown_dust_finding,
            };
            findings.push(finding(
                self,
                &txid,
                out.index,
                &out.address,
                out.value,
                thresholds,
                &mut lineages,
            ));
        }
    }

    /// A confirmed tx in the history spends this output; an unconfirmed one
    /// may still be replaced.
    fn confirmed_spend(&self, key: &(Txid, u32)) -> bool {
        self.confirmed_child(key).is_some()
    }

    /// The confirmed tx spending this output, if any.
    fn confirmed_child(&self, key: &(Txid, u32)) -> Option<&DecodedTransaction> {
        self.spending_index
            .get(key)
            .and_then(|child| self.tx_cache.get(child))
            .filter(|child| child.confirmations > 0)
    }

    /// A confirmed tx spends this output as its only input into nothing but 0-value
    /// outputs with no address (OP_RETURN): the fee-only spend, which links nothing.
    fn disposed_alone(&self, key: &(Txid, u32)) -> bool {
        self.confirmed_child(key).is_some_and(|child| {
            child.vin.len() == 1
                && child
                    .vout
                    .iter()
                    .all(|o| o.address.is_none() && o.value == Amount::ZERO)
        })
    }

    /// Every input of the confirmed tx spending this output is at `address`, and every output
    /// stays there or is a 0-value output with no address (OP_RETURN), so the spend tied no
    /// other address to it.
    fn spent_from_its_address_only(
        &self,
        key: &(Txid, u32),
        address: &Address<NetworkUnchecked>,
    ) -> bool {
        self.confirmed_child(key).is_some_and(|child| {
            let inputs = self.get_input_addresses(&child.txid);
            inputs.len() == child.vin.len()
                && inputs.iter().all(|i| i.address == *address)
                && child.vout.iter().all(|o| match &o.address {
                    Some(a) => a == address,
                    None => o.value == Amount::ZERO,
                })
        })
    }

    /// Where a dust coin of `value` sats from `parent` came from, with the dust-attack
    /// evidence that marks it.
    fn dust_lineage(
        &self,
        parent: &Txid,
        value: Amount,
        thresholds: &DetectorThresholds,
        lineages: &mut Lineages,
    ) -> (Origin, Option<serde_json::Value>) {
        if let Some(change) = self.round_change(parent, value, thresholds) {
            return (change, None);
        }
        self.dust_lineage_within(parent, thresholds, MAX_DUST_HOPS, lineages)
    }

    /// The user's own change of a CoinJoin round they spent a normal coin into: an output of
    /// theirs at a value no one else's output pays. Their equal outputs are mixed coins.
    fn round_change(
        &self,
        parent: &Txid,
        value: Amount,
        thresholds: &DetectorThresholds,
    ) -> Option<Origin> {
        if !self.coinjoin_shaped(parent) || self.coinjoin_denomination(parent, value) {
            return None;
        }
        let inputs = self.get_input_addresses(parent);
        let own: Vec<_> = inputs.iter().filter(|i| self.is_ours(&i.address)).collect();
        if !own.iter().any(|i| i.value > thresholds.dust) {
            return None;
        }
        let mut from = Vec::new();
        for input in own {
            add_once(&mut from, &input.address.assume_checked_ref().to_string());
        }
        Some(Origin::OwnChange(Spend {
            txid: *parent,
            linking: from.clone(),
            from,
            moved_by: None,
            payjoin: None,
        }))
    }

    /// As [`Self::dust_lineage`], walking back at most `hops` own spends of dust alone.
    fn dust_lineage_within(
        &self,
        parent: &Txid,
        thresholds: &DetectorThresholds,
        hops: usize,
        lineages: &mut Lineages,
    ) -> (Origin, Option<serde_json::Value>) {
        if let Some(known) = lineages.known.get(&(*parent, hops)) {
            return known.clone();
        }
        lineages.computed += 1;
        let lineage = self.work_out_lineage(parent, thresholds, hops, lineages);
        lineages.known.insert((*parent, hops), lineage.clone());
        lineage
    }

    fn work_out_lineage(
        &self,
        parent: &Txid,
        thresholds: &DetectorThresholds,
        hops: usize,
        lineages: &mut Lineages,
    ) -> (Origin, Option<serde_json::Value>) {
        if let Some(evidence) = self.dust_attack_evidence(parent, thresholds) {
            return (Origin::Received, Some(evidence));
        }
        // A CoinJoin round breaks the link to the coins it spent.
        if self.coinjoin_shaped(parent) {
            return (Origin::Received, None);
        }
        let (mut own, mut unattributed, mut sources) = (Vec::new(), Vec::new(), Vec::new());
        let mut unattributed_normal = Vec::new();
        let mut own_normal = false;
        // Whether an address not the user's is unattributed turns on the spend, not on the
        // address, and telling a round reads every input: it is asked once per spend.
        let mut others_unattributed = None;
        for input in self.get_input_addresses(parent) {
            let normal = input.value > thresholds.dust;
            let text = input.address.assume_checked_ref().to_string();
            if self.is_ours(&input.address) {
                if normal {
                    own_normal = true;
                } else if !sources.contains(&(input.funding_txid, input.value)) {
                    sources.push((input.funding_txid, input.value));
                }
                add_once(&mut own, &text);
            } else if *others_unattributed
                .get_or_insert_with(|| self.unattributed(parent, &input.address))
            {
                add_once(&mut unattributed, &text);
                if normal {
                    add_once(&mut unattributed_normal, &text);
                }
            }
        }
        let spend = |from: Vec<String>| Spend {
            txid: *parent,
            linking: from.clone(),
            from,
            moved_by: None,
            payjoin: None,
        };
        if own_normal {
            let mut found = spend(own);
            // It may be part of a PayJoin received; the origin stays, with the condition.
            found.payjoin = self.received_with_others(parent);
            return (Origin::OwnChange(found), None);
        }
        // A normal coin the scan cannot attribute may be the user's: then this is their spend,
        // not a move of dust alone.
        if !unattributed_normal.is_empty() {
            let mut found = spend(unattributed_normal);
            found.linking = own.into_iter().chain(found.from.clone()).collect();
            return (Origin::PossiblyOwnChange(found), None);
        }
        if !own.is_empty() {
            // Dust moved with no normal coin keeps the origin of the dust it was moved from,
            // the most exposed one when there are several.
            if hops == 0 {
                return (Origin::Received, None);
            }
            // In a partial scan, dust next to it that the scan cannot attribute is one more
            // origin: if that dust is the user's, it is dust of unknown origin.
            let unknown = (!unattributed.is_empty()).then(|| {
                let mut found = spend(unattributed);
                found.linking = own.iter().cloned().chain(found.from.clone()).collect();
                Origin::PossiblyMovedDust(found)
            });
            let mut lineage: Option<Origin> = None;
            for (source, value) in &sources {
                // The round's change keeps its own origin, which the round's txid alone hides.
                let (origin, evidence) = match self.round_change(source, *value, thresholds) {
                    Some(change) => (change, None),
                    None => self.dust_lineage_within(source, thresholds, hops - 1, lineages),
                };
                if evidence.is_some() {
                    return (Origin::Received, evidence);
                }
                lineage = Some(match lineage {
                    Some(known) if known.exposure() >= origin.exposure() => known,
                    _ => origin,
                });
            }
            let lineage = match lineage {
                Some(Origin::OwnChange(found)) => Origin::OwnChange(found.moved_by(own)),
                Some(Origin::PossiblyOwnChange(found)) => {
                    Origin::PossiblyOwnChange(found.moved_by(own))
                }
                Some(Origin::PossiblyMovedDust(found)) => {
                    Origin::PossiblyMovedDust(found.moved_by(own))
                }
                _ => Origin::Received,
            };
            return match unknown {
                Some(unknown) if unknown.exposure() > lineage.exposure() => (unknown, None),
                _ => (lineage, None),
            };
        }
        if unattributed.is_empty() {
            (Origin::Received, None)
        } else {
            (Origin::PossiblyMovedDust(spend(unattributed)), None)
        }
    }

    /// Outpoints of own dust in the UTXO list that no confirmed tx in the
    /// history spends.
    pub(crate) fn listed_dust(&self, thresholds: &DetectorThresholds) -> Vec<OutPoint> {
        self.utxos
            .iter()
            .filter(|u| self.is_ours(&u.address) && u.amount <= thresholds.dust)
            .filter(|u| !self.confirmed_spend(&(u.txid, u.vout)))
            .map(|u| OutPoint::new(u.txid, u.vout))
            .collect()
    }

    /// Own outputs at or under `dust` that are not in the UTXO list, once each.
    fn dust_outside_utxos(&self, dust: Amount) -> Vec<(Txid, OutputInfo)> {
        let current_keys: HashSet<(Txid, u32)> =
            self.utxos.iter().map(|u| (u.txid, u.vout)).collect();
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        for txid in self.ordered_txids() {
            for out in self.get_output_addresses(&txid) {
                let key = (txid, out.index);
                if out.value <= dust
                    && self.is_ours(&out.address)
                    && !current_keys.contains(&key)
                    && seen.insert(key)
                {
                    found.push((txid, out));
                }
            }
        }
        found
    }

    /// Outpoints of own dust outside the UTXO list whose spend the history
    /// does not show, or shows only in an unconfirmed (replaceable) tx.
    pub(crate) fn dust_needing_chain_status(
        &self,
        thresholds: &DetectorThresholds,
    ) -> Vec<OutPoint> {
        self.dust_outside_utxos(thresholds.dust)
            .into_iter()
            .filter(|(txid, out)| !self.confirmed_spend(&(*txid, out.index)))
            .map(|(txid, out)| OutPoint::new(txid, out.index))
            .collect()
    }

    fn unspent_dust_finding(
        &self,
        txid: &Txid,
        vout: u32,
        address: &Address<NetworkUnchecked>,
        amt: Amount,
        thresholds: &DetectorThresholds,
        lineages: &mut Lineages,
    ) -> Finding {
        let strict_dust = thresholds.strict_dust;
        let label = if amt <= strict_dust {
            "STRICT_DUST"
        } else {
            "dust-class"
        };
        let base_severity = if amt <= strict_dust {
            Severity::High
        } else {
            Severity::Medium
        };
        let (origin, attack) = self.dust_lineage(txid, amt, thresholds, lineages);
        let severity = match origin {
            _ if attack.is_some() => Severity::Critical,
            // Change of inputs the scan cannot attribute may still be someone else's dust.
            Origin::Received | Origin::PossiblyOwnChange(..) | Origin::PossiblyMovedDust(..) => {
                base_severity
            }
            Origin::OwnChange(..) => Severity::Low,
        };
        let mut details = json!({
            "status": "unspent",
            "address": address.assume_checked_ref().to_string(),
            "sats": amt.to_sat(),
            "label": label,
            "txid": txid,
            "vout": vout,
        });
        origin.describe(&mut details);
        if let Some(ev) = attack.as_ref() {
            details["dust_attack"] = ev.clone();
        }
        let description = if let Some(ev) = attack.as_ref() {
            format!(
                "Dust UTXO {}:{} at {} ({} sats, {}, unspent){}",
                txid,
                vout,
                address.assume_checked_ref(),
                amt.to_sat(),
                label,
                attack_note(txid, ev),
            )
        } else {
            format!(
                "{} UTXO {}:{} at {} ({} sats, {}, unspent){}",
                capitalized(origin.noun()),
                txid,
                vout,
                address.assume_checked_ref(),
                amt.to_sat(),
                label,
                origin.note(false),
            )
        };
        let correction = match &origin {
            Origin::OwnChange(..) => format!(
                "Freeze it in your wallet: as change of your own spend, it is already linked \
                 to the coins that spend came from, and spending it with coins of another \
                 origin links those to them as well. {FEE_ONLY_SPEND} {NEXT_TIME}"
            ),
            Origin::Received | Origin::PossiblyOwnChange(..) | Origin::PossiblyMovedDust(..) => {
                format!(
                    "Freeze it in your wallet: spending it with your other coins links your \
                 other addresses to this one. {FEE_ONLY_SPEND}"
                )
            }
        };
        Finding {
            vulnerability_type: VulnerabilityType::Dust,
            severity,
            description,
            details: Some(details),
            correction: Some(correction),
        }
    }

    fn spent_dust_finding(
        &self,
        txid: &Txid,
        vout: u32,
        address: &Address<NetworkUnchecked>,
        amt: Amount,
        thresholds: &DetectorThresholds,
        lineages: &mut Lineages,
    ) -> Finding {
        let (origin, attack) = self.dust_lineage(txid, amt, thresholds, lineages);
        let alone = self.spent_from_its_address_only(&(*txid, vout), address);
        let severity = if attack.is_some() && !alone {
            Severity::Critical
        } else {
            Severity::Low
        };
        let mut details = json!({
            "status": "spent",
            "address": address.assume_checked_ref().to_string(),
            "sats": amt.to_sat(),
            "txid": txid,
            "vout": vout,
        });
        origin.describe(&mut details);
        if let Some(ev) = attack.as_ref() {
            details["dust_attack"] = ev.clone();
        }
        let description = if let Some(ev) = attack.as_ref() {
            format!(
                "Historical dust output {}:{} at {} ({} sats, already spent){}",
                txid,
                vout,
                address.assume_checked_ref(),
                amt.to_sat(),
                attack_note(txid, ev),
            )
        } else {
            format!(
                "Historical {} output {}:{} at {} ({} sats, already spent){}",
                origin.noun(),
                txid,
                vout,
                address.assume_checked_ref(),
                amt.to_sat(),
                origin.note(true),
            )
        };
        let correction = match (&origin, alone) {
            (Origin::OwnChange(..), true) => format!(
                "This change has already been spent with no coins from your other \
                 addresses, so this spend added no new link to it. {NEXT_TIME}"
            ),
            (Origin::OwnChange(..), false) => format!(
                "This change has already been spent. From now on, freeze small change like \
                 this in your wallet's coin control so it is never spent with your other \
                 coins. {NEXT_TIME}"
            ),
            (_, true) => "This dust has already been spent with no coins from your other \
                 addresses, so it linked none of them to this one. Keep any other dust \
                 like it frozen in your wallet's coin control."
                .into(),
            (_, false) => "This dust has already been spent. From now on, freeze dust like \
                 this in your wallet's coin control so it is never spent with your other coins."
                .into(),
        };
        Finding {
            vulnerability_type: VulnerabilityType::Dust,
            severity,
            description,
            details: Some(details),
            correction: Some(correction),
        }
    }

    fn unknown_dust_finding(
        &self,
        txid: &Txid,
        vout: u32,
        address: &Address<NetworkUnchecked>,
        amt: Amount,
        thresholds: &DetectorThresholds,
        lineages: &mut Lineages,
    ) -> Finding {
        let (origin, attack) = self.dust_lineage(txid, amt, thresholds, lineages);
        let severity = if attack.is_some() {
            Severity::Critical
        } else {
            Severity::Low
        };
        let mut details = json!({
            "status": "unknown",
            "address": address.assume_checked_ref().to_string(),
            "sats": amt.to_sat(),
            "txid": txid,
            "vout": vout,
        });
        origin.describe(&mut details);
        if let Some(ev) = attack.as_ref() {
            details["dust_attack"] = ev.clone();
        }
        let description = if let Some(ev) = attack.as_ref() {
            format!(
                "Dust output {}:{} at {} ({} sats, spend status unknown){}",
                txid,
                vout,
                address.assume_checked_ref(),
                amt.to_sat(),
                attack_note(txid, ev),
            )
        } else {
            format!(
                "{} output {}:{} at {} ({} sats, spend status unknown){}",
                capitalized(origin.noun()),
                txid,
                vout,
                address.assume_checked_ref(),
                amt.to_sat(),
                origin.note(false),
            )
        };
        Finding {
            vulnerability_type: VulnerabilityType::Dust,
            severity,
            description,
            details: Some(details),
            correction: Some(
                "Stealth could not confirm whether this output was spent. \
                 Check it in your wallet before relying on this entry."
                    .into(),
            ),
        }
    }

    /// If `parent_txid` matches the dust-attack signature (many outputs,
    /// many dust outputs, high address diversity, and not one of our own
    /// sends), judged on its outputs that do not pay back to its own input
    /// addresses, return a JSON evidence blob suitable for attaching to a
    /// Dust finding; otherwise return `None`.
    pub(super) fn dust_attack_evidence(
        &self,
        parent_txid: &Txid,
        thresholds: &DetectorThresholds,
    ) -> Option<serde_json::Value> {
        let min_outputs = thresholds.dust_attack_min_outputs;
        let min_dust_outputs = thresholds.dust_attack_min_dust_outputs;
        let dust_threshold = thresholds.strict_dust;
        let min_diversity = thresholds.dust_attack_diversity;

        // Dust-attack txs are received, not sent — skip our own sends.
        let inputs = self.get_input_addresses(parent_txid);
        if inputs.iter().any(|ia| self.is_ours(&ia.address)) {
            return None;
        }
        // A pool paying small rewards from its coinbase fans out like an attack: its
        // payouts are ordinary dust.
        if self.is_coinbase(parent_txid) {
            return None;
        }

        let outputs = self.recipient_outputs(parent_txid);
        if outputs.len() < min_outputs {
            return None;
        }
        let dust_outputs: Vec<_> = outputs
            .iter()
            .filter(|o| o.value <= dust_threshold)
            .collect();
        if dust_outputs.len() < min_dust_outputs {
            return None;
        }
        let unique_addrs: HashSet<String> = outputs
            .iter()
            .map(|o| o.address.assume_checked_ref().to_string())
            .collect();
        let diversity = unique_addrs.len() as f64 / outputs.len() as f64;
        if diversity < min_diversity {
            return None;
        }

        Some(json!({
            "parent_txid": parent_txid.to_string(),
            "total_outputs": outputs.len(),
            "dust_outputs": dust_outputs.len(),
            "unique_addresses": unique_addrs.len(),
            "diversity_ratio": (diversity * 100.0).round() as u32,
        }))
    }

    // ── 4. Dust Spent with Normal Inputs ───────────────────────────────────

    pub(super) fn detect_dust_spending(
        &self,
        thresholds: &DetectorThresholds,
        findings: &mut Vec<Finding>,
    ) {
        let dust = thresholds.dust;
        let normal_min = thresholds.normal_input_min;

        let txids = self.ordered_txids();
        for txid in &txids {
            let input_addrs = self.get_input_addresses(txid);
            // A CoinJoin round's inputs are not tied to each other.
            if input_addrs.len() < 2 || self.coinjoin_shaped(txid) {
                continue;
            }

            let mut dust_inputs = Vec::new();
            let mut normal_inputs = Vec::new();
            let mut own_normal = false;
            for ia in &input_addrs {
                if !self.is_ours(&ia.address) {
                    // In a partial scan an unattributed coin may be the user's normal coin.
                    if ia.value > normal_min && self.unattributed(txid, &ia.address) {
                        normal_inputs.push(ia);
                    }
                    continue;
                }
                own_normal |= ia.value > normal_min;
                let amt = ia.value;
                if amt <= dust {
                    dust_inputs.push(ia);
                } else if amt > normal_min {
                    normal_inputs.push(ia);
                }
            }

            // Dust is newly tied only to addresses other than its own.
            let mut certain = false;
            let mut possible: Vec<String> = Vec::new();
            dust_inputs.retain(|d| {
                let (own, unattributed) = self.joined_addresses(txid, &d.address);
                certain |= !own.is_empty();
                for address in &unattributed {
                    if !possible.contains(address) {
                        possible.push(address.clone());
                    }
                }
                !own.is_empty() || !unattributed.is_empty()
            });
            if !dust_inputs.is_empty() && !normal_inputs.is_empty() {
                let mut description = format!(
                    "TX {} spends {} dust input(s) alongside {} normal input(s)",
                    txid,
                    dust_inputs.len(),
                    normal_inputs.len()
                );
                if !possible.is_empty() {
                    description.push_str(&format!(
                        "; this ties the dust to {}, if {} yours",
                        list_addresses(&possible),
                        if possible.len() == 1 {
                            "that address is"
                        } else {
                            "those addresses are"
                        }
                    ));
                }
                findings.push(Finding {
                    vulnerability_type: VulnerabilityType::DustSpending,
                    // A tie only to addresses the scan cannot attribute may not be the user's.
                    severity: if certain && own_normal {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    description,
                    details: Some(json!({
                        "txid": txid,
                        "possibly_joined_addresses": possible,
                        "dust_inputs": dust_inputs.iter().map(|d| {
                            json!({"address": d.address.assume_checked_ref().to_string(), "sats": d.value.to_sat()})
                        }).collect::<Vec<_>>(),
                        "normal_inputs": normal_inputs.iter().map(|n| {
                            json!({"address": n.address.assume_checked_ref().to_string(), "sats": n.value.to_sat()})
                        }).collect::<Vec<_>>(),
                    })),
                    correction: Some(
                        "Freeze dust like this in your wallet from now on, so it is never \
                         spent with your other coins again."
                            .into(),
                    ),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests;
