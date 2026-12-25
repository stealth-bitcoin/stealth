use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, Txid};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::AnalysisError;
use crate::gateway::WalletTxCategory;

/// Serde helper: serialize an [`Address<NetworkUnchecked>`] via its checked
/// display representation. Deserialization delegates to the standard
/// `Address<NetworkUnchecked>` deserializer.
pub mod serde_addr {
    use bitcoin::address::NetworkUnchecked;
    use bitcoin::Address;
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(addr: &Address<NetworkUnchecked>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        s.collect_str(addr.assume_checked_ref())
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Address<NetworkUnchecked>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Address::<NetworkUnchecked>::deserialize(d)
    }
}

/// Serde helper for `Option<Address<NetworkUnchecked>>`.
pub mod serde_addr_opt {
    use bitcoin::address::NetworkUnchecked;
    use bitcoin::Address;
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(addr: &Option<Address<NetworkUnchecked>>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match addr {
            Some(a) => s.collect_str(a.assume_checked_ref()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Option<Address<NetworkUnchecked>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<Address<NetworkUnchecked>>::deserialize(d)
    }
}

/// Serde helper for `HashSet<Address<NetworkUnchecked>>`.
pub mod serde_addr_set {
    use bitcoin::address::NetworkUnchecked;
    use bitcoin::Address;
    use serde::{self, Deserialize, Deserializer, Serializer};
    use std::collections::HashSet;

    pub fn serialize<S>(addrs: &HashSet<Address<NetworkUnchecked>>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(addrs.len()))?;
        for addr in addrs {
            seq.serialize_element(&addr.assume_checked_ref().to_string())?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D>(d: D) -> Result<HashSet<Address<NetworkUnchecked>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let strings: Vec<String> = Vec::deserialize(d)?;
        strings
            .into_iter()
            .map(|s| {
                s.parse::<Address<NetworkUnchecked>>()
                    .map_err(serde::de::Error::custom)
            })
            .collect()
    }
}

/// Severity levels for privacy vulnerability findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl core::fmt::Display for Severity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// The category of privacy vulnerability detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VulnerabilityType {
    AddressReuse,
    Cioh,
    Dust,
    DustSpending,
    ChangeDetection,
    Consolidation,
    ScriptTypeMixing,
    ClusterMerge,
    UtxoAgeSpread,
    DormantUtxos,
    ExchangeOrigin,
    TaintedUtxoMerge,
    DirectTaint,
    BehavioralFingerprint,
    DustAttack,
    PeelChain,
    DeterministicLink,
    UnnecessaryInput,
    ToxicChange,
    /// Many coins spent from one address, each spend normally signed with its key or keys.
    ManySignedInputs,
}

impl core::fmt::Display for VulnerabilityType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AddressReuse => write!(f, "ADDRESS_REUSE"),
            Self::Cioh => write!(f, "CIOH"),
            Self::Dust => write!(f, "DUST"),
            Self::DustSpending => write!(f, "DUST_SPENDING"),
            Self::ChangeDetection => write!(f, "CHANGE_DETECTION"),
            Self::Consolidation => write!(f, "CONSOLIDATION"),
            Self::ScriptTypeMixing => write!(f, "SCRIPT_TYPE_MIXING"),
            Self::ClusterMerge => write!(f, "CLUSTER_MERGE"),
            Self::UtxoAgeSpread => write!(f, "UTXO_AGE_SPREAD"),
            Self::DormantUtxos => write!(f, "DORMANT_UTXOS"),
            Self::ExchangeOrigin => write!(f, "EXCHANGE_ORIGIN"),
            Self::TaintedUtxoMerge => write!(f, "TAINTED_UTXO_MERGE"),
            Self::DirectTaint => write!(f, "DIRECT_TAINT"),
            Self::BehavioralFingerprint => write!(f, "BEHAVIORAL_FINGERPRINT"),
            Self::DustAttack => write!(f, "DUST_ATTACK"),
            Self::PeelChain => write!(f, "PEEL_CHAIN"),
            Self::DeterministicLink => write!(f, "DETERMINISTIC_LINK"),
            Self::UnnecessaryInput => write!(f, "UNNECESSARY_INPUT"),
            Self::ToxicChange => write!(f, "TOXIC_CHANGE"),
            Self::ManySignedInputs => write!(f, "MANY_SIGNED_INPUTS"),
        }
    }
}

/// A single privacy vulnerability finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    #[serde(rename = "type")]
    pub vulnerability_type: VulnerabilityType,
    pub severity: Severity,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correction: Option<String>,
}

/// Aggregate statistics about the scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub transactions_analyzed: usize,
    pub addresses_seen: usize,
    pub utxos_current: usize,
    /// Addresses behind a pasted UTXO set whose chain history the node could
    /// not serve; their counts cover only the pasted outputs.
    #[serde(default)]
    pub addresses_without_history: usize,
    /// Wallet transactions left out because Core reports them as conflicted,
    /// sorted by their displayed hex.
    #[serde(default)]
    pub conflicted_txids: Vec<Txid>,
    /// Wallet transactions left out because a tx in the mempool, not confirmed
    /// yet, conflicts with them, sorted by their displayed hex.
    #[serde(default)]
    pub mempool_conflicted_txids: Vec<MempoolConflict>,
    /// Wallet transactions left out because they were abandoned in the
    /// wallet, sorted by their displayed hex.
    #[serde(default)]
    pub abandoned_txids: Vec<Txid>,
    /// Unconfirmed wallet transactions left out because the node does not
    /// have them, sorted by their displayed hex.
    #[serde(default)]
    pub unavailable_txids: Vec<Txid>,
    /// Coinbases left out because their block is no longer in the chain,
    /// sorted by their displayed hex.
    #[serde(default)]
    pub orphaned_txids: Vec<Txid>,
}

/// A wallet transaction a tx in the mempool conflicts with. That tx may not be
/// a wallet one, so the scan may not analyze it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolConflict {
    pub txid: Txid,
    pub conflicts_with: Txid,
}

/// Summary of the scan results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub findings: usize,
    pub warnings: usize,
    /// The scan ran over at least one transaction and turned up no
    /// findings or warnings. False when nothing was analyzed — see
    /// `analyzed_nothing`.
    pub clean: bool,
    /// No transactions were analyzed at all (an unused address, a birth
    /// date past all activity, purely off-chain history, or a node behind
    /// the tip). Distinct from `clean`, which means "analyzed and safe".
    pub analyzed_nothing: bool,
}

/// The complete vulnerability scan report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub stats: Stats,
    pub findings: Vec<Finding>,
    pub warnings: Vec<Finding>,
    pub summary: Summary,
}

impl Report {
    /// Construct a report from collected findings and warnings.
    pub fn new(stats: Stats, findings: Vec<Finding>, warnings: Vec<Finding>) -> Self {
        let analyzed_nothing = stats.transactions_analyzed == 0;
        let summary = Summary {
            findings: findings.len(),
            warnings: warnings.len(),
            clean: !analyzed_nothing && findings.is_empty() && warnings.is_empty(),
            analyzed_nothing,
        };
        Report {
            stats,
            findings,
            warnings,
            summary,
        }
    }
}

#[cfg(test)]
mod vulnerability_type_tests {
    use super::VulnerabilityType::{self, *};

    /// Every variant. The match stops compiling when a variant is added: list it here too.
    fn every_variant() -> Vec<VulnerabilityType> {
        let all = vec![
            AddressReuse,
            Cioh,
            Dust,
            DustSpending,
            ChangeDetection,
            Consolidation,
            ScriptTypeMixing,
            ClusterMerge,
            UtxoAgeSpread,
            DormantUtxos,
            ExchangeOrigin,
            TaintedUtxoMerge,
            DirectTaint,
            BehavioralFingerprint,
            DustAttack,
            PeelChain,
            DeterministicLink,
            UnnecessaryInput,
            ToxicChange,
            ManySignedInputs,
        ];
        all.iter().for_each(|v| match v {
            AddressReuse
            | Cioh
            | Dust
            | DustSpending
            | ChangeDetection
            | Consolidation
            | ScriptTypeMixing
            | ClusterMerge
            | UtxoAgeSpread
            | DormantUtxos
            | ExchangeOrigin
            | TaintedUtxoMerge
            | DirectTaint
            | BehavioralFingerprint
            | DustAttack
            | PeelChain
            | DeterministicLink
            | UnnecessaryInput
            | ToxicChange
            | ManySignedInputs => {}
        });
        all
    }

    #[test]
    fn every_type_has_one_name_in_json_and_in_text() {
        for v in every_variant() {
            let name = v.to_string();
            assert_eq!(serde_json::to_value(v).unwrap(), name.as_str(), "{v:?}");
            let back: VulnerabilityType = serde_json::from_value(name.clone().into()).unwrap();
            assert_eq!(back, v, "{name}");
        }
    }
}

#[cfg(test)]
mod summary_tests {
    use super::*;

    fn stats(txs: usize) -> Stats {
        Stats {
            transactions_analyzed: txs,
            addresses_seen: 0,
            utxos_current: 0,
            addresses_without_history: 0,
            conflicted_txids: Vec::new(),
            mempool_conflicted_txids: Vec::new(),
            abandoned_txids: Vec::new(),
            unavailable_txids: Vec::new(),
            orphaned_txids: Vec::new(),
        }
    }

    #[test]
    fn zero_transactions_is_analyzed_nothing_not_clean() {
        let report = Report::new(stats(0), Vec::new(), Vec::new());
        assert!(report.summary.analyzed_nothing);
        assert!(!report.summary.clean);
    }

    #[test]
    fn transactions_without_findings_is_clean_not_analyzed_nothing() {
        let report = Report::new(stats(7), Vec::new(), Vec::new());
        assert!(report.summary.clean);
        assert!(!report.summary.analyzed_nothing);
    }

    #[test]
    fn left_out_txids_go_out_as_hex_and_may_be_absent() {
        let txid = "515ef5fdbfaebe7e5819b68a302739e92d7485517893b8fd3f7706e5496b2ccb";
        let mut with = stats(2);
        with.conflicted_txids = vec![txid.parse().unwrap()];
        let json = serde_json::to_value(&with).unwrap();
        assert_eq!(json["conflicted_txids"], serde_json::json!([txid]));

        let older: Stats = serde_json::from_value(serde_json::json!({
            "transactions_analyzed": 2, "addresses_seen": 0, "utxos_current": 0,
        }))
        .unwrap();
        assert!(older.conflicted_txids.is_empty());
        assert!(older.mempool_conflicted_txids.is_empty());
        assert!(older.abandoned_txids.is_empty());
        assert!(older.unavailable_txids.is_empty());
        assert!(older.orphaned_txids.is_empty());

        let other = "a179853216e3e6c3bee813fb7f16c5cf4b81a85e974ebd8a99f45ebd13add7ab";
        with.mempool_conflicted_txids = vec![MempoolConflict {
            txid: txid.parse().unwrap(),
            conflicts_with: other.parse().unwrap(),
        }];
        with.abandoned_txids = vec![other.parse().unwrap()];
        let json = serde_json::to_value(&with).unwrap();
        assert_eq!(
            json["mempool_conflicted_txids"],
            serde_json::json!([{ "txid": txid, "conflicts_with": other }])
        );
        assert_eq!(json["abandoned_txids"], serde_json::json!([other]));
    }

    #[test]
    fn transactions_with_findings_is_neither() {
        let finding = Finding {
            vulnerability_type: VulnerabilityType::AddressReuse,
            severity: Severity::High,
            description: "reuse".into(),
            details: None,
            correction: None,
        };
        let report = Report::new(stats(3), vec![finding], Vec::new());
        assert!(!report.summary.clean);
        assert!(!report.summary.analyzed_nothing);
    }
}

/// Convert a BTC f64 value, as the node reports it, to an [`Amount`].
///
/// A negative, non-finite or above-supply value is an error: casting it
/// would saturate to a plausible-looking amount instead.
pub fn btc_to_amount(btc: f64) -> Result<Amount, AnalysisError> {
    let max_btc = Amount::MAX_MONEY.to_btc();
    if !btc.is_finite() || btc < 0.0 || btc > max_btc {
        return Err(AnalysisError::UnexpectedReply {
            message: format!("invalid BTC amount from the node: {btc}"),
        });
    }
    Ok(Amount::from_sat((btc * 1e8).round() as u64))
}

/// Metadata about a derived address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressInfo {
    /// The script type (e.g. "p2wpkh", "p2tr", "p2sh", "p2wsh", "p2pkh").
    pub script_type: String,
    /// Whether this is a change (internal) address.
    pub internal: bool,
    /// The derivation index.
    pub index: usize,
}

/// Information about a transaction input, resolved from the parent transaction.
#[derive(Debug, Clone)]
pub struct InputInfo {
    pub address: Address<NetworkUnchecked>,
    pub value: Amount,
    pub funding_txid: Txid,
    pub funding_vout: u32,
}

/// Information about a transaction output.
#[derive(Debug, Clone)]
pub struct OutputInfo {
    pub address: Address<NetworkUnchecked>,
    pub value: Amount,
    pub index: u32,
    pub script_type: String,
}

/// A wallet transaction entry (from `listtransactions`).
#[derive(Debug, Clone)]
pub struct WalletTx {
    pub txid: Txid,
    pub address: Address<NetworkUnchecked>,
    pub category: WalletTxCategory,
    pub amount: Amount,
    pub confirmations: u32,
}

#[cfg(test)]
mod amount_tests {
    use super::*;

    #[test]
    fn valid_amounts_convert_to_the_nearest_satoshi() {
        let cases = [
            (0.0, 0),
            (0.00000001, 1),
            (0.1, 10_000_000),
            (1.23456789, 123_456_789),
            (20_999_999.99999999, 2_099_999_999_999_999),
            (21_000_000.0, 2_100_000_000_000_000),
        ];
        for (btc, sat) in cases {
            assert_eq!(btc_to_amount(btc).unwrap(), Amount::from_sat(sat), "{btc}");
        }
    }

    #[test]
    fn values_that_cannot_be_an_amount_are_errors_not_zero() {
        for btc in [
            -0.00000001,
            -1.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            21_000_000.00000001,
        ] {
            let error = btc_to_amount(btc).expect_err("must be rejected");
            assert!(
                matches!(error, AnalysisError::UnexpectedReply { .. }),
                "{btc}: {error:?}"
            );
        }
    }
}
