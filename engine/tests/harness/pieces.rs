//! The pieces a wallet story is made of: each appends real-looking transactions to
//! the story and records what it planted. Amounts are chosen so that a piece trips
//! its own detector and, apart from the implication map, no other: payments are not
//! round, change is above the toxic band, every input is needed, and the
//! input-to-output mapping of a two-output spend is never unique by accident.

use std::fmt;
use std::str::FromStr;

use bitcoin::OutPoint;
use stealth_engine::{Severity, VulnerabilityType};

use crate::oracle::{Check, Expectation, Kind, Where};
use crate::story::{Builder, FEE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece {
    ReceiveFresh,
    ReceiveReused,
    SpendTwoInputs,
    Consolidate,
    ReceiveDust,
    DustAttack,
    DustAttackLowDiversity,
    DustAttackSenderChange,
    SpendDust,
    PayRoundAmount,
    PayRoundAmountTwoClues,
    MixScriptTypes,
    MergeClusters,
    SpreadAges,
    LeaveDormant,
    ReceiveFromExchange,
    PeelChain { hops: u8 },
    UnnecessaryInput,
    DeterministicSplit,
    DeterministicSplitAmbiguous,
    ToxicChange,
    RepeatPattern,
    RepeatPatternVaried,
    ReceiveTainted,
    ReceiveTaintedSpentTogether,
    SpendSameAddress,
    ReceiveSweep,
    SpendSameChain,
    SpendSameAddressHop,
    ChangeBackToInput,
    OwnSmallChange,
    ConflictedTx,
}

impl Piece {
    /// Every piece once; a peel chain with the fewest hops.
    pub fn all() -> Vec<Piece> {
        vec![
            Piece::ReceiveFresh,
            Piece::ReceiveReused,
            Piece::SpendTwoInputs,
            Piece::Consolidate,
            Piece::ReceiveDust,
            Piece::DustAttack,
            Piece::DustAttackLowDiversity,
            Piece::DustAttackSenderChange,
            Piece::SpendDust,
            Piece::PayRoundAmount,
            Piece::PayRoundAmountTwoClues,
            Piece::MixScriptTypes,
            Piece::MergeClusters,
            Piece::SpreadAges,
            Piece::LeaveDormant,
            Piece::ReceiveFromExchange,
            Piece::PeelChain { hops: 2 },
            Piece::UnnecessaryInput,
            Piece::DeterministicSplit,
            Piece::DeterministicSplitAmbiguous,
            Piece::ToxicChange,
            Piece::RepeatPattern,
            Piece::RepeatPatternVaried,
            Piece::ReceiveTainted,
            Piece::ReceiveTaintedSpentTogether,
            Piece::SpendSameAddress,
            Piece::ReceiveSweep,
            Piece::SpendSameChain,
            Piece::SpendSameAddressHop,
            Piece::ChangeBackToInput,
            Piece::OwnSmallChange,
            Piece::ConflictedTx,
        ]
    }

    /// Why the regtest tier cannot build this piece, when it cannot.
    pub fn regtest_skip(&self) -> Option<&'static str> {
        match self {
            Piece::ConflictedTx => Some(
                "a descriptor scan rescans the chain into a fresh watch-only wallet, and a \
                 conflicted transaction is in no block: only a wallet that saw its broadcast \
                 knows it (the gateway's conflicted handling is covered by the integration \
                 tests, in wallet mode and with a cache wallet)",
            ),
            _ => None,
        }
    }

    /// Same piece, whatever its parameters.
    pub fn same_kind(&self, other: &Piece) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }

    fn name(&self) -> &'static str {
        match self {
            Piece::ReceiveFresh => "ReceiveFresh",
            Piece::ReceiveReused => "ReceiveReused",
            Piece::SpendTwoInputs => "SpendTwoInputs",
            Piece::Consolidate => "Consolidate",
            Piece::ReceiveDust => "ReceiveDust",
            Piece::DustAttack => "DustAttack",
            Piece::DustAttackLowDiversity => "DustAttackLowDiversity",
            Piece::DustAttackSenderChange => "DustAttackSenderChange",
            Piece::SpendDust => "SpendDust",
            Piece::PayRoundAmount => "PayRoundAmount",
            Piece::PayRoundAmountTwoClues => "PayRoundAmountTwoClues",
            Piece::MixScriptTypes => "MixScriptTypes",
            Piece::MergeClusters => "MergeClusters",
            Piece::SpreadAges => "SpreadAges",
            Piece::LeaveDormant => "LeaveDormant",
            Piece::ReceiveFromExchange => "ReceiveFromExchange",
            Piece::PeelChain { .. } => "PeelChain",
            Piece::UnnecessaryInput => "UnnecessaryInput",
            Piece::DeterministicSplit => "DeterministicSplit",
            Piece::DeterministicSplitAmbiguous => "DeterministicSplitAmbiguous",
            Piece::ToxicChange => "ToxicChange",
            Piece::RepeatPattern => "RepeatPattern",
            Piece::RepeatPatternVaried => "RepeatPatternVaried",
            Piece::ReceiveTainted => "ReceiveTainted",
            Piece::ReceiveTaintedSpentTogether => "ReceiveTaintedSpentTogether",
            Piece::SpendSameAddress => "SpendSameAddress",
            Piece::ReceiveSweep => "ReceiveSweep",
            Piece::SpendSameChain => "SpendSameChain",
            Piece::SpendSameAddressHop => "SpendSameAddressHop",
            Piece::ChangeBackToInput => "ChangeBackToInput",
            Piece::OwnSmallChange => "OwnSmallChange",
            Piece::ConflictedTx => "ConflictedTx",
        }
    }

    pub fn plant(&self, b: &mut Builder) {
        let label = self.to_string();
        let finding = |vtype, at| Expectation::new(vtype, Kind::Finding, at, &label);
        let warning = |vtype, at| Expectation::new(vtype, Kind::Warning, at, &label);
        match *self {
            Piece::ReceiveFresh => {
                let a = b.own();
                b.receive(&a, 1_234_567);
            }
            Piece::ReceiveReused => {
                let a = b.own();
                b.receive(&a, 1_234_567);
                b.receive(&a, 2_345_678);
                let at = Where::Address(a.assume_checked_ref().to_string());
                b.expect(finding(VulnerabilityType::AddressReuse, at));
            }
            Piece::SpendTwoInputs => {
                // Neither coin covers the payment alone, so both are needed.
                let (a, c) = (b.own(), b.own());
                let coins = [b.receive(&a, 600_000), b.receive(&c, 500_000)];
                let (payee, change) = (b.external(), b.own_change());
                let (s, _) = b.spend(&coins, &[(payee, 700_123), (change, 389_877)]);
                b.expect(finding(VulnerabilityType::Cioh, Where::Tx(s)));
            }
            Piece::Consolidate => {
                let addresses = [b.own(), b.own(), b.own()];
                let coins = [
                    b.receive(&addresses[0], 300_000),
                    b.receive(&addresses[1], 400_000),
                    b.receive(&addresses[2], 500_000),
                ];
                let into = b.own();
                let (s, _) = b.spend(&coins, &[(into, 1_200_000 - FEE)]);
                b.expect(finding(VulnerabilityType::Consolidation, Where::Tx(s)));
            }
            Piece::ReceiveDust => {
                let a = b.own();
                let coin = b.receive(&a, 700);
                b.expect(
                    finding(
                        VulnerabilityType::Dust,
                        Where::Output(coin.outpoint.txid, 0),
                    )
                    .check(Check::Origin("received")),
                );
            }
            Piece::DustAttack => {
                // Ten outputs to ten addresses, five of them dust; one dust output is ours.
                let a = b.own();
                let mut outputs = vec![(a, 500)];
                for _ in 1..5 {
                    let victim = b.external();
                    outputs.push((victim, 500));
                }
                for n in 5..10u64 {
                    let other = b.external();
                    outputs.push((other, 5_000_000 + n));
                }
                let from = b.phantom_outpoint();
                let (t, _) = b.external_tx(vec![from], &outputs);
                // Gap: the engine never emits a DUST_ATTACK type; the attack is this DUST finding.
                b.expect(
                    finding(VulnerabilityType::Dust, Where::Output(t, 0))
                        .check(Check::DustAttack)
                        .check(Check::Severity(Severity::Critical)),
                );
            }
            Piece::DustAttackLowDiversity => {
                // Ten outputs, six of them dust, but nine go to one address: not an attack.
                let (a, hoard) = (b.own(), b.external());
                let mut outputs = vec![(a, 500)];
                for n in 1..6u64 {
                    outputs.push((hoard.clone(), 500 + n));
                }
                for n in 6..10u64 {
                    outputs.push((hoard.clone(), 20_000 + n));
                }
                let from = b.phantom_outpoint();
                let (t, _) = b.external_tx(vec![from], &outputs);
                b.expect(
                    finding(VulnerabilityType::Dust, Where::Output(t, 0))
                        .check(Check::NoDustAttack)
                        .check(Check::Severity(Severity::High)),
                );
            }
            Piece::DustAttackSenderChange => {
                // Ten outputs, five of them dust, but six go back to the sender's own six
                // input addresses: only four recipients, so not an attack.
                let mut inputs = Vec::new();
                let mut senders = Vec::new();
                for _ in 0..6 {
                    let sender = b.external();
                    inputs.push(b.payer_coin(&sender, 200_000));
                    senders.push(sender);
                }
                let a = b.own();
                let mut outputs = vec![(a, 500)];
                for n in 1..4u64 {
                    let victim = b.external();
                    outputs.push((victim, 500 + n));
                }
                outputs.push((senders[0].clone(), 504));
                for (n, sender) in senders.iter().enumerate().skip(1) {
                    outputs.push((sender.clone(), 100_000 + n as u64));
                }
                let (t, _) = b.external_tx(inputs, &outputs);
                b.expect(
                    finding(VulnerabilityType::Dust, Where::Output(t, 0))
                        .check(Check::NoDustAttack)
                        .check(Check::Severity(Severity::High)),
                );
            }
            Piece::SpendDust => {
                let (a, c) = (b.own(), b.own());
                let coins = [b.receive(&a, 700), b.receive(&c, 1_000_000)];
                let payee = b.external();
                let (s, _) = b.spend(&coins, &[(payee, 1_000_700 - FEE)]);
                b.expect(finding(VulnerabilityType::DustSpending, Where::Tx(s)));
            }
            Piece::PayRoundAmount => {
                let a = b.own();
                let coin = b.receive(&a, 1_512_345);
                let (payee, change) = (b.external(), b.own_change());
                let (s, _) = b.spend(&[coin], &[(payee, 1_000_000), (change, 512_345 - FEE)]);
                b.expect(finding(VulnerabilityType::ChangeDetection, Where::Tx(s)));
            }
            Piece::PayRoundAmountTwoClues => {
                // A round payment to a legacy address: two clues, one finding for the tx.
                let a = b.own();
                let coin = b.receive(&a, 1_512_345);
                let (payee, change) = (b.external_legacy(), b.own_change());
                let (s, _) = b.spend(&[coin], &[(payee, 1_000_000), (change, 512_345 - FEE)]);
                b.expect(
                    finding(VulnerabilityType::ChangeDetection, Where::Tx(s))
                        .check(Check::ReasonContains("Round payment"))
                        .check(Check::ReasonContains("script type")),
                );
            }
            Piece::MixScriptTypes => {
                let (a, t) = (b.own(), b.own_taproot());
                let coins = [b.receive(&a, 600_000), b.receive(&t, 500_000)];
                let (payee, change) = (b.external(), b.own_change());
                let (s, _) = b.spend(&coins, &[(payee, 700_123), (change, 389_877)]);
                b.expect(finding(VulnerabilityType::ScriptTypeMixing, Where::Tx(s)));
            }
            Piece::MergeClusters => {
                // Two coins from two payers the scan can read.
                let mut coins = Vec::new();
                for sats in [690_000, 590_000] {
                    let payer = b.external();
                    let paid = b.payer_coin(&payer, sats + FEE);
                    let a = b.own();
                    let (_, mut received) = b.external_tx(vec![paid], &[(a, sats)]);
                    coins.push(received.remove(0));
                }
                let payee = b.external();
                let (s, _) = b.spend(&coins, &[(payee, 1_280_000 - FEE)]);
                b.expect(finding(VulnerabilityType::ClusterMerge, Where::Tx(s)));
            }
            Piece::SpreadAges => {
                // The wallet holds two coins 15 blocks apart in age.
                let (a, c) = (b.own(), b.own());
                b.receive_aged(&a, 1_000_000, 5);
                b.receive_aged(&c, 1_000_000, 20);
                b.expect(finding(VulnerabilityType::UtxoAgeSpread, Where::Wallet));
            }
            Piece::LeaveDormant => {
                // Gap: the dormant warning only comes after an age spread, hence the fresh coin.
                let (a, c) = (b.own(), b.own());
                b.receive_aged(&a, 1_000_000, 150);
                b.receive_aged(&c, 1_000_000, 5);
                b.expect(warning(VulnerabilityType::DormantUtxos, Where::Wallet));
            }
            Piece::ReceiveFromExchange => {
                let a = b.own();
                let mut outputs = vec![(a, 1_000_000)];
                for n in 1..6u64 {
                    let other = b.external();
                    outputs.push((other, 900_000 + 12_345 * n));
                }
                let from = b.phantom_outpoint();
                let (t, _) = b.external_tx(vec![from], &outputs);
                b.expect(finding(VulnerabilityType::ExchangeOrigin, Where::Tx(t)));
            }
            Piece::PeelChain { hops } => {
                // Each hop pays a legacy address and passes the rest on to fresh change.
                let a = b.own();
                let mut coin = b.receive(&a, 100_000_000);
                let mut ids = Vec::new();
                for _ in 0..hops {
                    let (payee, change) = (b.external_legacy(), b.own_change());
                    let rest = coin.sats - 1_234_567 - FEE;
                    let (s, mut out) = b.spend(&[coin], &[(payee, 1_234_567), (change, rest)]);
                    ids.push(s);
                    coin = out.remove(0);
                }
                let severity = if hops >= 4 {
                    Severity::Critical
                } else {
                    Severity::High
                };
                b.expect(
                    finding(VulnerabilityType::PeelChain, Where::Tx(ids[0]))
                        .check(Check::PeelHops(ids.clone()))
                        .check(Check::Severity(severity)),
                );
            }
            Piece::UnnecessaryInput => {
                // The first coin alone covers payment and fee.
                let (a, c) = (b.own(), b.own());
                let coins = [b.receive(&a, 1_000_000), b.receive(&c, 300_000)];
                let (payee, change) = (b.external(), b.own_change());
                let (s, _) = b.spend(&coins, &[(payee, 500_123), (change, 789_877)]);
                b.expect(finding(VulnerabilityType::UnnecessaryInput, Where::Tx(s)));
            }
            Piece::DeterministicSplit => {
                // Only the large coin can pay the payment and only the small one the change.
                let (a, c) = (b.own(), b.own());
                let coins = [b.receive(&a, 1_000_000), b.receive(&c, 350_000)];
                let (payee, change) = (b.external(), b.own_change());
                let (s, _) = b.spend(&coins, &[(payee, 990_123), (change, 349_877)]);
                b.expect(finding(VulnerabilityType::DeterministicLink, Where::Tx(s)));
            }
            Piece::DeterministicSplitAmbiguous => {
                // Three equal coins pay two people: any two fund the large payment, so
                // the mapping is guessable but not certain.
                let addresses = [b.own(), b.own(), b.own()];
                let coins = [
                    b.receive(&addresses[0], 500_000),
                    b.receive(&addresses[1], 500_000),
                    b.receive(&addresses[2], 500_000),
                ];
                let (first, second) = (b.external(), b.external());
                let (s, _) = b.spend(&coins, &[(first, 990_123), (second, 499_877)]);
                b.expect(warning(VulnerabilityType::DeterministicLink, Where::Tx(s)));
            }
            Piece::ToxicChange => {
                let a = b.own();
                let coin = b.receive(&a, 1_000_000);
                let (payee, change) = (b.external(), b.own_change());
                let (s1, mut out) = b.spend(&[coin], &[(payee, 985_000), (change, 5_000)]);
                let toxic = out.remove(0);
                let c = b.own();
                let larger = b.receive(&c, 2_000_000);
                let payee = b.external();
                b.spend(&[toxic, larger], &[(payee, 2_005_000 - FEE)]);
                b.expect(finding(
                    VulnerabilityType::ToxicChange,
                    Where::Output(s1, 1),
                ));
            }
            Piece::RepeatPattern => {
                // Pays round amounts every time: 4 of 6 payments (67%), past the 60% cutoff;
                // output counts and the other habits vary, so this is the only habit.
                let round = |n: u64| n * 1_000_000;
                b.payout(&[round(1), 234_567]);
                b.payout(&[round(1), round(2), 345_678]);
                b.payout(&[round(1)]);
                b.expect(finding(
                    VulnerabilityType::BehavioralFingerprint,
                    Where::Wallet,
                ));
            }
            Piece::RepeatPatternVaried => {
                // Round amounts in 5 of 9 payments (56%): under the cutoff, and no other habit.
                let round = |n: u64| n * 1_000_000;
                b.payout(&[round(1), 234_567]);
                b.payout(&[round(1), round(2), 345_678, 456_789]);
                b.payout(&[round(1), round(3), 567_890]);
            }
            Piece::ReceiveTainted => {
                let a = b.own();
                let coin = b.receive(&a, 1_000_000);
                b.mark_risky(coin.outpoint.txid);
                b.expect(warning(
                    VulnerabilityType::DirectTaint,
                    Where::Tx(coin.outpoint.txid),
                ));
            }
            Piece::ReceiveTaintedSpentTogether => {
                let (a, c) = (b.own(), b.own());
                let tainted = b.receive(&a, 1_000_000);
                b.mark_risky(tainted.outpoint.txid);
                let risky = tainted.outpoint.txid;
                let clean = b.receive(&c, 500_000);
                let payee = b.external();
                let (s, _) = b.spend(&[tainted, clean], &[(payee, 1_500_000 - FEE)]);
                b.expect(warning(VulnerabilityType::DirectTaint, Where::Tx(risky)));
                b.expect(finding(VulnerabilityType::TaintedUtxoMerge, Where::Tx(s)));
            }
            Piece::SpendSameAddress => {
                // Coins of one address link nothing that address does not already.
                let a = b.own();
                let coins = [b.receive(&a, 600_000), b.receive(&a, 500_000)];
                let payee = b.external();
                b.spend(&coins, &[(payee, 1_100_000 - FEE)]);
            }
            Piece::ReceiveSweep => {
                // Someone else joins three coins of theirs into one payment to us.
                let mut inputs = Vec::new();
                for _ in 0..3 {
                    let payer = b.external();
                    inputs.push(b.payer_coin(&payer, 500_000));
                }
                let a = b.own();
                b.external_tx(inputs, &[(a, 1_500_000 - FEE)]);
            }
            Piece::SpendSameChain => {
                // A self-payment and its change, two outputs of one own transaction at
                // two own addresses, spent together: the co-spend is the CIOH leak, and
                // one funding chain is no CLUSTER_MERGE (the oracle flags one if it
                // appears). The same-address shape is SpendSameAddress; the same-chain
                // regression is SpendSameAddressHop.
                let z = b.own();
                let coin = b.receive(&z, 1_300_000);
                let (w1, w2) = (b.own(), b.own_change());
                let (_, outs) = b.spend(&[coin], &[(w1, 800_000), (w2, 490_000)]);
                let payee = b.external();
                let (s, _) = b.spend(&outs, &[(payee, 1_290_000 - FEE)]);
                b.expect(finding(VulnerabilityType::Cioh, Where::Tx(s)));
            }
            Piece::SpendSameAddressHop => {
                // The mainnet shape of the cluster-merge same-chain repro, tx dfa822be...:
                // both coins at one own address, one is source:0, the other was paid by a
                // tx that spent source:1. One address, one chain: no CIOH, no CLUSTER_MERGE;
                // the two receives at the address are its reuse.
                let (a, payer) = (b.own(), b.external());
                let from = b.phantom_outpoint();
                let (source, mut ours) =
                    b.external_tx(vec![from], &[(a.clone(), 400_000), (payer, 600_000)]);
                let first = ours.remove(0);
                let from2 = b.phantom_outpoint();
                let (_, mut ours2) = b.external_tx(
                    vec![from2, OutPoint::new(source, 1)],
                    &[(a.clone(), 500_000)],
                );
                let second = ours2.remove(0);
                let payee = b.external();
                b.spend(&[first, second], &[(payee, 900_000 - FEE)]);
                let at = Where::Address(a.assume_checked_ref().to_string());
                b.expect(finding(VulnerabilityType::AddressReuse, at));
            }
            Piece::ChangeBackToInput => {
                let a = b.own();
                let coin = b.receive(&a, 1_512_345);
                let payee = b.external();
                let (s, _) = b.spend(&[coin], &[(payee, 700_123), (a, 812_222 - FEE)]);
                b.expect(
                    finding(VulnerabilityType::ChangeDetection, Where::Tx(s)).check(
                        Check::ReasonContains("Change went back to an input address"),
                    ),
                );
            }
            Piece::OwnSmallChange => {
                let a = b.own();
                let coin = b.receive(&a, 1_000_000);
                let (payee, change) = (b.external(), b.own_change());
                let (s, _) = b.spend(&[coin], &[(payee, 1_000_000 - 800 - FEE), (change, 800)]);
                b.expect(
                    finding(VulnerabilityType::Dust, Where::Output(s, 1))
                        .check(Check::Origin("own_change"))
                        .check(Check::Severity(Severity::Low)),
                );
            }
            Piece::ConflictedTx => {
                let a = b.own();
                let coin = b.receive(&a, 1_000_000);
                b.conflicted_spend(&coin);
            }
        }
    }
}

impl fmt::Display for Piece {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Piece::PeelChain { hops } => write!(f, "PeelChain:{hops}"),
            other => write!(f, "{}", other.name()),
        }
    }
}

impl FromStr for Piece {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Some(hops) = text.strip_prefix("PeelChain:") {
            let hops = hops.parse().map_err(|e| format!("{text}: {e}"))?;
            return Ok(Piece::PeelChain { hops });
        }
        Piece::all()
            .into_iter()
            .find(|p| p.name() == text)
            .ok_or_else(|| format!("unknown piece {text:?}"))
    }
}

/// Parses a comma-separated story, as the failure message prints it.
pub fn parse_story(text: &str) -> Result<Vec<Piece>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(Piece::from_str)
        .collect()
}
