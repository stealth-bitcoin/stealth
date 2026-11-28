//! Findings a piece legitimately drags along, as data: one row per entry, each with
//! the reason it is not a false positive. The map is the delicate part of the
//! harness; a row that is too generous hides real false positives, so every row has
//! a test in `main.rs` showing the implied finding appears in a minimal story and that
//! the property fails on that story without the row.
//!
//! Pairs left out of the map, and why:
//! - Consolidate -> UTXO_AGE_SPREAD: the detector reads the ages of the unspent coins, and a
//!   consolidation spends the coins it joins; neither tier can show the row, so it stays out.
//! - DustAttack -> DUST: the engine reports the attack as the DUST finding itself (CRITICAL,
//!   with `dust_attack` evidence), so the piece plants that finding directly.
//! - ReceiveTainted spent together -> TAINTED_UTXO_MERGE: planted by the piece directly.
//! - Consolidate, SpendDust, ReceiveTainted spent together -> CIOH: covered by the general
//!   row on spends of two or more own addresses.

use std::collections::HashSet;

use stealth_engine::VulnerabilityType;

use crate::oracle::{Kind, Reported, Where};
use crate::pieces::Piece;
use crate::story::{SendRecord, Story};

/// What brings the implied finding along.
#[derive(Debug, Clone, Copy)]
pub enum By {
    /// A transaction or address made by a piece of this kind.
    Piece(Piece),
    /// A planted send whose inputs sit at two or more own addresses.
    OwnInputsFromDifferentAddresses,
    /// Three or more sends of the story, from any pieces, share a habit the fingerprint
    /// detector reads; judged by [`fingerprint_expected`] over every planted send.
    SendsShareAHabit,
}

#[derive(Debug, Clone, Copy)]
pub struct Implication {
    pub by: By,
    pub implied: VulnerabilityType,
    pub kind: Kind,
    pub why: &'static str,
}

impl Implication {
    /// Whether this row explains the reported finding `r` in `story`.
    pub fn explains(&self, story: &Story, r: &Reported<'_>) -> bool {
        if r.vtype != self.implied || r.kind != self.kind {
            return false;
        }
        match self.by {
            By::Piece(piece) => story
                .pieces
                .iter()
                .enumerate()
                .any(|(index, planted)| planted.same_kind(&piece) && story.owns(index, &r.at)),
            By::OwnInputsFromDifferentAddresses => match &r.at {
                Where::Tx(txid) => story
                    .sends
                    .iter()
                    .any(|send| send.txid == *txid && send.own_addresses >= 2),
                _ => false,
            },
            By::SendsShareAHabit => r.at == Where::Wallet && fingerprint_expected(&story.sends),
        }
    }
}

const fn row(by: By, implied: VulnerabilityType, why: &'static str) -> Implication {
    Implication {
        by,
        implied,
        kind: Kind::Finding,
        why,
    }
}

const fn piece(piece: Piece, implied: VulnerabilityType, why: &'static str) -> Implication {
    row(By::Piece(piece), implied, why)
}

/// The coins of two receives from payers the scan does not know are two funding chains.
const TWO_RECEIVES: &str = "the coins it spends together reached the wallet in separate \
     transactions from payers the scan does not know: two funding chains";

pub const MAP: &[Implication] = &[
    row(
        By::OwnInputsFromDifferentAddresses,
        VulnerabilityType::Cioh,
        "spending coins of two or more own addresses together is the common-input-ownership \
         leak itself, whatever else the piece plants",
    ),
    row(
        By::SendsShareAHabit,
        VulnerabilityType::BehavioralFingerprint,
        "the fingerprint is read over every send of the wallet: three sends of other pieces \
         that happen to share an output count, or any other habit, are a fingerprint too",
    ),
    piece(
        Piece::Consolidate,
        VulnerabilityType::ClusterMerge,
        "three coins received in separate transactions from unknown payers are three funding \
         chains; joining them merges the clusters",
    ),
    piece(
        Piece::SpendTwoInputs,
        VulnerabilityType::ClusterMerge,
        TWO_RECEIVES,
    ),
    piece(
        Piece::SpendDust,
        VulnerabilityType::Dust,
        "the dust coin itself is reported by the dust detector, as already spent",
    ),
    piece(
        Piece::SpendDust,
        VulnerabilityType::ClusterMerge,
        "the dust came from its sender and the normal coin from another: two funding chains",
    ),
    piece(
        Piece::PeelChain { hops: 0 },
        VulnerabilityType::ChangeDetection,
        "every hop leaves change the payment gives away (here the payee's legacy script type)",
    ),
    piece(
        Piece::LeaveDormant,
        VulnerabilityType::UtxoAgeSpread,
        "a coin kept still for 100+ blocks next to a recent one is an age spread of 100+ \
         blocks; the detector judges dormancy only after it sees the spread",
    ),
    piece(
        Piece::MixScriptTypes,
        VulnerabilityType::ClusterMerge,
        TWO_RECEIVES,
    ),
    piece(
        Piece::UnnecessaryInput,
        VulnerabilityType::ClusterMerge,
        TWO_RECEIVES,
    ),
    piece(
        Piece::DeterministicSplit,
        VulnerabilityType::ClusterMerge,
        TWO_RECEIVES,
    ),
    piece(
        Piece::DeterministicSplitAmbiguous,
        VulnerabilityType::ClusterMerge,
        TWO_RECEIVES,
    ),
    piece(
        Piece::ToxicChange,
        VulnerabilityType::ClusterMerge,
        "the toxic change comes from an own spend and the larger coin from a receive: two \
         funding chains",
    ),
    piece(
        Piece::ReceiveTaintedSpentTogether,
        VulnerabilityType::ClusterMerge,
        TWO_RECEIVES,
    ),
    piece(
        Piece::SpendSameAddress,
        VulnerabilityType::AddressReuse,
        "two coins at one address are two receives at it",
    ),
    piece(
        Piece::ChangeBackToInput,
        VulnerabilityType::AddressReuse,
        "Core lists change paid to an address that already received as a receive, so the \
         address received twice",
    ),
];

/// Whether the fingerprint detector should find a pattern across `sends`: three or more
/// sends that share a habit. The rules are the detector's defaults, stated over what the
/// story planted: over 60% round payments, one output count, more than one input script
/// type, RBF on every input or on none, locktime always set or always zero, or fee rates
/// within a 15% coefficient of variation. It only excuses a fingerprint other pieces'
/// sends bring about (and waives a planted one they diluted); the thresholds themselves
/// are held by RepeatPattern and RepeatPatternVaried, which sit on either side of the
/// round-payment cutoff.
pub fn fingerprint_expected(sends: &[SendRecord]) -> bool {
    if sends.len() < 3 {
        return false;
    }
    let payments: Vec<u64> = sends
        .iter()
        .flat_map(|s| s.payments.iter().copied())
        .collect();
    let round = payments
        .iter()
        .filter(|&&v| v > 0 && (v % 100_000 == 0 || v % 1_000_000 == 0))
        .count();
    if !payments.is_empty() && round as f64 / payments.len() as f64 * 100.0 > 60.0 {
        return true;
    }
    if sends.iter().all(|s| s.outputs == sends[0].outputs) {
        return true;
    }
    let types: HashSet<&String> = sends.iter().flat_map(|s| &s.own_script_types).collect();
    if types.len() > 1 {
        return true;
    }
    let rbf: Vec<bool> = sends
        .iter()
        .flat_map(|s| s.sequences.iter().map(|&q| q < 0xffff_fffe))
        .collect();
    if !rbf.is_empty() && (rbf.iter().all(|&b| b) || !rbf.iter().any(|&b| b)) {
        return true;
    }
    if sends.iter().all(|s| s.locktime > 0) || sends.iter().all(|s| s.locktime == 0) {
        return true;
    }
    let rates: Vec<f64> = sends
        .iter()
        .filter(|s| s.vsize > 0 && s.fee > 0)
        .map(|s| s.fee as f64 / s.vsize as f64)
        .collect();
    if rates.len() >= 3 {
        let avg = rates.iter().sum::<f64>() / rates.len() as f64;
        let variance = rates.iter().map(|r| (r - avg).powi(2)).sum::<f64>() / rates.len() as f64;
        if avg > 0.0 && variance.sqrt() / avg < 0.15 {
            return true;
        }
    }
    false
}
