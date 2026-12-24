use std::collections::HashSet;

use bitcoin::Amount;

use crate::error::AnalysisError;

/// Identifies a specific detector for enable/disable configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DetectorId {
    AddressReuse,
    Cioh,
    Dust,
    DustSpending,
    ChangeDetection,
    Consolidation,
    ScriptTypeMixing,
    ClusterMerge,
    UtxoAgeSpread,
    ExchangeOrigin,
    TaintedUtxoMerge,
    BehavioralFingerprint,
    DustAttack,
    PeelChain,
    DeterministicLink,
    UnnecessaryInput,
    ToxicChange,
}

/// Numeric thresholds used by the detectors.
///
/// `Eq` is intentionally not derived — `f64` does not implement `Eq`. Use
/// `PartialEq` for comparisons.
#[derive(Debug, Clone, PartialEq)]
pub struct DetectorThresholds {
    pub dust: Amount,
    pub strict_dust: Amount,
    pub normal_input_min: Amount,
    pub consolidation_min_inputs: usize,
    pub consolidation_max_outputs: usize,
    pub utxo_age_spread_blocks: u32,
    pub dormant_utxo_blocks: u32,
    /// Least number of recipient outputs, and of distinct recipient addresses, for
    /// a transaction to read as an exchange batch withdrawal; outputs back to an
    /// input address are not recipients. The distinct-address minimum does not
    /// apply to a transaction the user labelled as an exchange's.
    pub exchange_batch_min_outputs: usize,
    pub dust_attack_min_outputs: usize,
    pub dust_attack_min_dust_outputs: usize,
    /// Minimum unique-address-to-output ratio for a transaction to be
    /// classified as a dust attack.
    pub dust_attack_diversity: f64,
    /// Lower bound (inclusive) on values considered "toxic change".
    pub toxic_change_lower: Amount,
    pub toxic_change_upper: Amount,
    /// Most hops a peel-chain finding counts, and most txids it lists. A
    /// longer chain is reported as "at least" this many hops; a finding that
    /// does not list every tx of its chains is marked truncated.
    pub peel_chain_max_hops: u32,
    /// Minimum hop count required to emit a peel-chain finding.
    pub peel_chain_min_hops: u32,
    /// Hop count at which a peel chain escalates to `Critical`.
    pub peel_chain_critical_hops: u32,
    /// Maximum small/large output ratio that still looks like a peel.
    pub peel_chain_ratio: f64,
    /// Strict upper bound (exclusive) on the `ambiguity` value that
    /// triggers a deterministic-link warning. Transactions with
    /// `ambiguity >= low_ambiguity_cutoff` emit nothing.
    pub low_ambiguity_cutoff: f64,
    /// Coins spent from one address from which it gets a many-signed-inputs warning. Each
    /// signature under one key is one more sample for anyone trying to recover that key from a
    /// flaw in the signer that gives away bits of each signature's nonce. Both default cuts are
    /// Stealth's choice, taken from the fewest signatures enough in theory when `b` bits of
    /// every nonce are given away, 256 divided by `b` and rounded up: 32 for 8 bits, the
    /// warning, and 43 for 6 bits, the finding. Published attacks needed more, and a worse flaw
    /// needs fewer: "Harvesting Private Keys at Internet Scale" (Umezulike et al., NDSS 2027,
    /// <https://arxiv.org/abs/2612.18307>) found Taproot keys whose nonces had a 6-bit zero
    /// suffix "recoverable from about 52 signatures each". The count alone does not show a leak.
    pub many_signed_warning_min: usize,
    /// Coins spent from one address from which the warning becomes a finding.
    pub many_signed_finding_min: usize,
}

impl DetectorThresholds {
    /// Fails on cuts that cannot hold together: the warning must be at least 1 and below the
    /// finding.
    pub fn validate(&self) -> Result<(), AnalysisError> {
        let (warning, finding) = (self.many_signed_warning_min, self.many_signed_finding_min);
        if warning == 0 || warning >= finding {
            return Err(AnalysisError::InvalidThresholds {
                message: format!(
                    "many_signed_warning_min ({warning}) must be above 0 and below \
                     many_signed_finding_min ({finding})"
                ),
            });
        }
        Ok(())
    }
}

impl Default for DetectorThresholds {
    fn default() -> Self {
        Self {
            dust: Amount::from_sat(1_000),
            strict_dust: Amount::from_sat(546),
            normal_input_min: Amount::from_sat(10_000),
            consolidation_min_inputs: 3,
            consolidation_max_outputs: 2,
            utxo_age_spread_blocks: 10,
            dormant_utxo_blocks: 100,
            exchange_batch_min_outputs: 5,
            dust_attack_min_outputs: 10,
            dust_attack_min_dust_outputs: 5,
            dust_attack_diversity: 0.8,
            toxic_change_lower: Amount::from_sat(546),
            toxic_change_upper: Amount::from_sat(10_000),
            peel_chain_max_hops: 1_000,
            peel_chain_min_hops: 2,
            peel_chain_critical_hops: 4,
            peel_chain_ratio: 0.3,
            low_ambiguity_cutoff: 0.4,
            // 256 divided by 8 and by 6 known nonce bits, rounded up; see the fields.
            many_signed_warning_min: 32,
            many_signed_finding_min: 43,
        }
    }
}

/// Top-level analysis configuration.
///
/// `Eq` is intentionally not derived — `DetectorThresholds` carries
/// `f64` fields that only implement `PartialEq`.
#[derive(Debug, Clone, PartialEq)]
pub struct AnalysisConfig {
    pub derivation_range_end: u32,
    pub thresholds: DetectorThresholds,
    pub enabled_detectors: HashSet<DetectorId>,
    /// Maximum ancestor-fetch depth when resolving UTXO history.
    /// `0` means only UTXO's own tx; `2` (the default)
    pub max_ancestor_depth: u32,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            derivation_range_end: 999,
            thresholds: DetectorThresholds::default(),
            enabled_detectors: HashSet::from([
                DetectorId::AddressReuse,
                DetectorId::Cioh,
                DetectorId::Dust,
                DetectorId::DustSpending,
                DetectorId::ChangeDetection,
                DetectorId::Consolidation,
                DetectorId::ScriptTypeMixing,
                DetectorId::ClusterMerge,
                DetectorId::UtxoAgeSpread,
                DetectorId::ExchangeOrigin,
                DetectorId::TaintedUtxoMerge,
                DetectorId::BehavioralFingerprint,
                DetectorId::DustAttack,
                DetectorId::PeelChain,
                DetectorId::DeterministicLink,
                DetectorId::UnnecessaryInput,
                DetectorId::ToxicChange,
            ]),
            max_ancestor_depth: 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DetectorThresholds;

    #[test]
    fn the_default_cuts_are_the_floors_for_8_and_6_known_nonce_bits() {
        let defaults = DetectorThresholds::default();
        assert_eq!(defaults.many_signed_warning_min, 256usize.div_ceil(8));
        assert_eq!(defaults.many_signed_finding_min, 256usize.div_ceil(6));
        assert!(defaults.validate().is_ok());
    }

    #[test]
    fn the_many_signed_warning_must_be_at_least_1_and_below_the_finding() {
        let with = |warning, finding| DetectorThresholds {
            many_signed_warning_min: warning,
            many_signed_finding_min: finding,
            ..DetectorThresholds::default()
        };
        for (warning, finding, valid) in [
            (32, 43, true),
            (42, 43, true),
            (1, 2, true),
            (43, 43, false),
            (44, 43, false),
            (0, 43, false),
            (0, 0, false),
            (1, 1, false),
        ] {
            assert_eq!(
                with(warning, finding).validate().is_ok(),
                valid,
                "{warning}, {finding}"
            );
        }
    }
}
