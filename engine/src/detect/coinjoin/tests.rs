//! Unit tests for CoinJoin recognition and for the detectors that leave a round alone. The
//! history builder is shared with the PayJoin tests.

use std::collections::{HashMap, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::Hash;
use bitcoin::{
    Address, Amount, Network, ScriptBuf, Txid, WPubkeyHash, WitnessProgram, WitnessVersion,
};
use serde_json::Value;

use crate::config::DetectorThresholds;
use crate::gateway::{
    DecodedTransaction, DescriptorType, TxInputRef, TxOutput, Utxo, WalletHistory,
    WalletTxCategory, WalletTxEntry,
};
use crate::graph::TxGraph;
use crate::types::{Finding, VulnerabilityType};

pub(in crate::detect) type Addr = Address<NetworkUnchecked>;

fn txid(n: u32) -> Txid {
    format!("{n:064x}").parse().expect("txid")
}

fn parse(script: ScriptBuf) -> Addr {
    Address::from_script(&script, Network::Regtest)
        .expect("address")
        .to_string()
        .parse()
        .expect("unchecked address")
}

pub(in crate::detect) fn wpkh(seed: u8) -> Addr {
    parse(ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(
        [seed; 20],
    )))
}

fn tr(seed: u8) -> Addr {
    let program = WitnessProgram::new(WitnessVersion::V1, &[seed; 32]).expect("v1 program");
    parse(ScriptBuf::new_witness_program(&program))
}

fn vin(previous_txid: Txid, previous_vout: u32) -> TxInputRef {
    TxInputRef {
        previous_txid,
        previous_vout,
        sequence: 0xffff_fffd,
        coinbase: false,
    }
}

fn entry(id: Txid, address: Option<&Addr>, category: WalletTxCategory) -> WalletTxEntry {
    WalletTxEntry {
        txid: id,
        address: address.cloned(),
        category,
        amount: Amount::from_sat(0),
        confirmations: 3,
        blockheight: 100,
    }
}

/// A history built one tx at a time, seen by a wallet owning `ours`.
pub(in crate::detect) struct Chain {
    ours: Vec<Addr>,
    pub(in crate::detect) internal: Vec<Addr>,
    txs: Vec<DecodedTransaction>,
}

impl Chain {
    pub(in crate::detect) fn new(ours: &[&Addr]) -> Self {
        Chain {
            ours: ours.iter().map(|a| (*a).clone()).collect(),
            internal: Vec::new(),
            txs: Vec::new(),
        }
    }

    fn push(&mut self, vin: Vec<TxInputRef>, outputs: &[(&Addr, u64)]) -> Txid {
        let id = txid(self.txs.len() as u32 + 1);
        let vout = outputs
            .iter()
            .enumerate()
            .map(|(n, (address, sats))| TxOutput {
                n: n as u32,
                address: Some((*address).clone()),
                value: Amount::from_sat(*sats),
                script_type: DescriptorType::P2wpkh,
            })
            .collect();
        self.txs.push(DecodedTransaction {
            txid: id,
            vin,
            vout,
            version: 2,
            locktime: 0,
            vsize: 200,
            confirmations: 3,
        });
        id
    }

    /// A coinbase transaction paying `outputs`.
    fn coinbase(&mut self, outputs: &[(&Addr, u64)]) -> Txid {
        let mut input = vin(txid(0), u32::MAX);
        input.coinbase = true;
        self.push(vec![input], outputs)
    }

    /// A coin of `sats` at `address`, paid by a tx whose own input the history lacks.
    pub(in crate::detect) fn coin(&mut self, address: &Addr, sats: u64) -> (Txid, u32) {
        let missing = txid(100_000 + self.txs.len() as u32);
        (self.push(vec![vin(missing, 0)], &[(address, sats)]), 0)
    }

    /// A tx spending `inputs` to `outputs`, in order.
    pub(in crate::detect) fn spend(
        &mut self,
        inputs: &[(Txid, u32)],
        outputs: &[(&Addr, u64)],
    ) -> Txid {
        self.push(inputs.iter().map(|(t, v)| vin(*t, *v)).collect(), outputs)
    }

    /// One fresh coin per entry of `inputs`, all spent together to `outputs`.
    pub(in crate::detect) fn round(
        &mut self,
        inputs: &[(&Addr, u64)],
        outputs: &[(&Addr, u64)],
    ) -> Txid {
        let coins: Vec<_> = inputs.iter().map(|(a, s)| self.coin(a, *s)).collect();
        self.spend(&coins, outputs)
    }

    pub(in crate::detect) fn graph(&self, partial: bool) -> TxGraph {
        let by_id: HashMap<Txid, &DecodedTransaction> =
            self.txs.iter().map(|t| (t.txid, t)).collect();
        let spent: HashSet<(Txid, u32)> = self
            .txs
            .iter()
            .flat_map(|t| t.vin.iter().map(|i| (i.previous_txid, i.previous_vout)))
            .collect();
        let (mut wallet_txs, mut utxos) = (Vec::new(), Vec::new());
        for t in &self.txs {
            let sends = t.vin.iter().any(|i| {
                by_id
                    .get(&i.previous_txid)
                    .and_then(|p| p.vout.iter().find(|o| o.n == i.previous_vout))
                    .and_then(|o| o.address.as_ref())
                    .is_some_and(|a| self.ours.contains(a))
            });
            if sends {
                wallet_txs.push(entry(t.txid, None, WalletTxCategory::Send));
            }
            for o in &t.vout {
                let Some(address) = o.address.as_ref().filter(|a| self.ours.contains(a)) else {
                    continue;
                };
                wallet_txs.push(entry(t.txid, Some(address), WalletTxCategory::Receive));
                if !spent.contains(&(t.txid, o.n)) {
                    utxos.push(Utxo {
                        txid: t.txid,
                        vout: o.n,
                        address: Some(address.clone()),
                        amount: o.value,
                        confirmations: 3,
                        script_type: DescriptorType::P2wpkh,
                    });
                }
            }
        }
        let ours: HashSet<Addr> = self.ours.iter().cloned().collect();
        let mut graph = TxGraph::from_wallet_history(WalletHistory {
            wallet_txs,
            utxos,
            transactions: self.txs.iter().map(|t| (t.txid, t.clone())).collect(),
            internal_addresses: self.internal.iter().cloned().collect(),
            derived_addresses: ours.clone(),
            ranged_addresses: if partial { HashSet::new() } else { ours },
            left_out: Default::default(),
            used_past_derived_range: false,
        });
        graph.partial_scan = partial;
        graph
    }
}

/// Findings and warnings of `vtype` from a full run over `graph`.
fn run_with(
    graph: &TxGraph,
    thresholds: &DetectorThresholds,
    vtype: VulnerabilityType,
) -> Vec<Finding> {
    let report = graph.detect_all(thresholds, None, None);
    report
        .findings
        .into_iter()
        .chain(report.warnings)
        .filter(|f| f.vulnerability_type == vtype)
        .collect()
}

pub(in crate::detect) fn run(graph: &TxGraph, vtype: VulnerabilityType) -> Vec<Finding> {
    run_with(graph, &DetectorThresholds::default(), vtype)
}

/// The addresses the user holds in the rounds below.
fn own() -> Vec<Addr> {
    (1..=6).map(wpkh).chain((11..=16).map(wpkh)).collect()
}

fn chain_of(ours: &[Addr]) -> Chain {
    Chain::new(&ours.iter().collect::<Vec<_>>())
}

/// A Whirlpool-like 5x5 round: five coins from five addresses, the user's at `wpkh(1)`,
/// paying five outputs of the 1,000,000-sat pool, the user's at `wpkh(11)`.
fn whirlpool(c: &mut Chain) -> Txid {
    let inputs: Vec<Addr> = std::iter::once(wpkh(1))
        .chain((201..=204).map(wpkh))
        .collect();
    let outputs: Vec<Addr> = std::iter::once(wpkh(11))
        .chain((211..=214).map(wpkh))
        .collect();
    c.round(
        &inputs.iter().map(|a| (a, 1_050_000)).collect::<Vec<_>>(),
        &outputs.iter().map(|a| (a, 1_000_000)).collect::<Vec<_>>(),
    )
}

/// A JoinMarket-like round: the user as taker with coins at `wpkh(1)` and `wpkh(2)`, two
/// makers with one coin each, three 2,000,000-sat outputs and everyone's change; the user's
/// equal output is at `wpkh(11)` (output 0) and their change at `wpkh(12)` (output 3).
fn joinmarket(c: &mut Chain, maker: fn(u8) -> Addr) -> Txid {
    c.round(
        &[
            (&wpkh(1), 3_000_000),
            (&wpkh(2), 400_000),
            (&maker(201), 2_500_000),
            (&maker(202), 2_600_000),
        ],
        &[
            (&wpkh(11), 2_000_000),
            (&wpkh(211), 2_000_000),
            (&wpkh(212), 2_000_000),
            (&wpkh(12), 1_390_000),
            (&wpkh(221), 500_300),
            (&wpkh(222), 600_300),
        ],
    )
}

/// A WabiSabi-like round: eleven coins, several denominations with two or more outputs
/// each and a few odd amounts; the user gets one 1,048,576-sat and one 531,441-sat output
/// and 13,337 sats of change.
fn wabisabi(c: &mut Chain) -> Txid {
    let mut inputs = vec![(wpkh(1), 1_600_000)];
    inputs.extend((201..=210).map(|s| (wpkh(s), 1_100_000)));
    let mut outputs = vec![
        (wpkh(11), 1_048_576),
        (wpkh(12), 531_441),
        (wpkh(13), 13_337),
    ];
    outputs.extend((211..=213).map(|s| (wpkh(s), 1_048_576)));
    outputs.extend((214..=215).map(|s| (wpkh(s), 531_441)));
    outputs.extend((216..=217).map(|s| (wpkh(s), 200_000)));
    outputs.extend([
        (wpkh(218), 4_000_000),
        (wpkh(219), 2_187_000),
        (wpkh(220), 41_002),
    ]);
    c.round(
        &inputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
        &outputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
    )
}

/// The user's own batch payout: coins at three own addresses paying five strangers
/// 100,000 sats each, change to `wpkh(12)`.
fn own_batch(c: &mut Chain) -> Txid {
    let mut outputs: Vec<(Addr, u64)> = (211..=215).map(|s| (wpkh(s), 100_000)).collect();
    outputs.push((wpkh(12), 1_390_000));
    c.round(
        &[
            (&wpkh(1), 1_000_000),
            (&wpkh(2), 500_000),
            (&wpkh(3), 400_000),
        ],
        &outputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
    )
}

/// An exchange batch withdrawal from two addresses paying five people 100,000 sats each,
/// the user at `wpkh(11)`.
fn exchange_batch(c: &mut Chain) -> Txid {
    let mut outputs: Vec<(Addr, u64)> = (211..=214).map(|s| (wpkh(s), 100_000)).collect();
    outputs.push((wpkh(11), 100_000));
    outputs.push((wpkh(230), 3_000_000));
    c.round(
        &[(&wpkh(201), 2_000_000), (&wpkh(202), 1_550_000)],
        &outputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
    )
}

/// Spends at `wpkh(1)` and `wpkh(2)` plus one stranger's coin to three equal outputs.
fn one_stranger(c: &mut Chain) -> Txid {
    c.round(
        &[
            (&wpkh(1), 3_000_000),
            (&wpkh(2), 400_000),
            (&wpkh(201), 2_500_000),
        ],
        &[
            (&wpkh(11), 2_000_000),
            (&wpkh(211), 2_000_000),
            (&wpkh(212), 2_000_000),
            (&wpkh(12), 1_390_000),
        ],
    )
}

fn shaped(build: fn(&mut Chain) -> Txid, partial: bool) -> bool {
    let mut c = chain_of(&own());
    let round = build(&mut c);
    c.graph(partial).coinjoin_shaped(&round)
}

// ── the shape ───────────────────────────────────────────────────────────────

#[test]
fn a_whirlpool_round_is_a_coinjoin() {
    assert!(shaped(whirlpool, false));
}

#[test]
fn a_joinmarket_round_with_two_makers_is_a_coinjoin() {
    assert!(shaped(|c| joinmarket(c, wpkh), false));
}

#[test]
fn a_wabisabi_round_with_several_denominations_is_a_coinjoin() {
    assert!(shaped(wabisabi, false));
}

#[test]
fn the_users_own_equal_batch_payout_is_not_a_coinjoin() {
    assert!(!shaped(own_batch, false));
}

#[test]
fn an_equal_batch_from_two_addresses_is_not_a_coinjoin() {
    assert!(!shaped(exchange_batch, false));
}

#[test]
fn a_normal_two_output_payment_is_not_a_coinjoin() {
    let payment = |c: &mut Chain| {
        c.round(
            &[(&wpkh(1), 60_000), (&wpkh(2), 40_000)],
            &[(&wpkh(211), 50_000), (&wpkh(12), 49_000)],
        )
    };
    assert!(!shaped(payment, false));
}

#[test]
fn one_strangers_coin_does_not_make_a_coinjoin() {
    assert!(!shaped(one_stranger, false));
}

#[test]
fn two_equal_outputs_do_not_make_a_coinjoin() {
    let two_equal = |c: &mut Chain| {
        c.round(
            &[
                (&wpkh(1), 3_000_000),
                (&wpkh(201), 2_500_000),
                (&wpkh(202), 2_600_000),
                (&wpkh(203), 2_600_000),
            ],
            &[
                (&wpkh(11), 2_000_000),
                (&wpkh(211), 2_000_000),
                (&wpkh(212), 1_500_000),
                (&wpkh(213), 2_100_000),
            ],
        )
    };
    assert!(!shaped(two_equal, false));
}

#[test]
fn a_partial_scan_needs_a_third_stranger_since_one_may_be_the_users() {
    let strangers = |n: u8| {
        move |c: &mut Chain| {
            let mut inputs = vec![(wpkh(1), 3_000_000)];
            inputs.extend((0..n).map(|i| (wpkh(201 + i), 2_500_000)));
            c.round(
                &inputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
                &[
                    (&wpkh(11), 2_000_000),
                    (&wpkh(211), 2_000_000),
                    (&wpkh(212), 2_000_000),
                ],
            )
        }
    };
    let mut c = chain_of(&[wpkh(1), wpkh(11)]);
    let two = strangers(2)(&mut c);
    let three = strangers(3)(&mut c);
    let partial = c.graph(true);
    assert!(!partial.coinjoin_shaped(&two));
    assert!(partial.coinjoin_shaped(&three));
    let full = c.graph(false);
    assert!(full.coinjoin_shaped(&two));
}

// ── detectors that assume one owner ─────────────────────────────────────────

#[test]
fn cioh_is_silent_on_a_coinjoin() {
    let mut c = chain_of(&own());
    joinmarket(&mut c, wpkh);
    let findings = run(&c.graph(false), VulnerabilityType::Cioh);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn cioh_still_fires_on_the_same_shape_with_one_stranger() {
    let mut c = chain_of(&own());
    one_stranger(&mut c);
    let findings = run(&c.graph(false), VulnerabilityType::Cioh);
    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn cioh_still_fires_on_an_own_equal_batch_payout() {
    let mut c = chain_of(&own());
    own_batch(&mut c);
    let findings = run(&c.graph(false), VulnerabilityType::Cioh);
    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn cluster_merge_is_silent_on_a_coinjoin() {
    let mut c = chain_of(&own());
    joinmarket(&mut c, wpkh);
    let findings = run(&c.graph(false), VulnerabilityType::ClusterMerge);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn cluster_merge_still_fires_on_the_same_shape_with_one_stranger() {
    let mut c = chain_of(&own());
    one_stranger(&mut c);
    let findings = run(&c.graph(false), VulnerabilityType::ClusterMerge);
    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn coins_of_one_coinbase_are_one_funding_chain() {
    // One coinbase paying only the user's addresses is one source: spent together the
    // coins merge no chains, and next to a coin of another source they make two chains.
    // An output at no address counts only worth nothing (an OP_RETURN, the witness
    // commitment); a pool's coinbase that also pays strangers, at an address or not, reads
    // as two miners' payouts, and two coins a stranger's spend paid are two chains.
    let ours = [wpkh(1), wpkh(2), wpkh(3)];
    let strangers: Vec<Addr> = (0..30).map(|n| wpkh(100 + n)).collect();
    for (coinbase, paid_strangers, unaddressed, other, chains) in [
        (true, 0, None, false, None),
        (true, 0, Some(0), false, None),
        (true, 0, Some(10_000), false, Some(2)),
        (true, 0, None, true, Some(2)),
        (true, 30, None, false, Some(2)),
        (false, 0, None, false, Some(2)),
    ] {
        let mut c = chain_of(&ours);
        let paid: Vec<(&Addr, u64)> = [(&ours[0], 300_000), (&ours[1], 200_000)]
            .into_iter()
            .chain(strangers.iter().take(paid_strangers).map(|a| (a, 10_000)))
            .collect();
        let payout = if coinbase {
            c.coinbase(&paid)
        } else {
            c.round(&[(&wpkh(201), 600_000)], &paid)
        };
        if let (Some(sats), Some(tx)) = (unaddressed, c.txs.last_mut()) {
            tx.vout.push(TxOutput {
                n: tx.vout.len() as u32,
                address: None,
                value: Amount::from_sat(sats),
                script_type: DescriptorType::Unknown,
            });
        }
        let coins: Vec<_> = [(payout, 0), (payout, 1)]
            .into_iter()
            .chain(other.then(|| c.coin(&ours[2], 100_000)))
            .collect();
        let spend = c.spend(&coins, &[(&wpkh(240), 450_000)]);
        let graph = c.graph(false);
        let merges = run(&graph, VulnerabilityType::ClusterMerge);
        let expected: Vec<String> = chains
            .map(|n| format!("TX {spend} merges UTXOs from {n} different funding chains"))
            .into_iter()
            .collect();
        let found: Vec<&String> = merges.iter().map(|f| &f.description).collect();
        assert_eq!(found, expected.iter().collect::<Vec<_>>(), "{merges:?}");
        let cioh = run(&graph, VulnerabilityType::Cioh);
        assert_eq!(cioh.len(), 1, "{cioh:?}");
    }
}

/// Thresholds that let a six-output tx count as a consolidation.
fn wide_consolidation() -> DetectorThresholds {
    DetectorThresholds {
        consolidation_max_outputs: 6,
        ..DetectorThresholds::default()
    }
}

#[test]
fn consolidation_is_silent_on_a_coinjoin() {
    let mut c = chain_of(&own());
    joinmarket(&mut c, wpkh);
    let findings = run_with(
        &c.graph(false),
        &wide_consolidation(),
        VulnerabilityType::Consolidation,
    );
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn consolidation_still_fires_on_the_same_shape_when_every_input_is_the_users() {
    let mut ours = own();
    ours.extend([wpkh(201), wpkh(202)]);
    let mut c = chain_of(&ours);
    joinmarket(&mut c, wpkh);
    let findings = run_with(
        &c.graph(false),
        &wide_consolidation(),
        VulnerabilityType::Consolidation,
    );
    assert!(!findings.is_empty(), "{findings:?}");
}

#[test]
fn script_type_mixing_is_silent_on_a_coinjoin() {
    let mut c = chain_of(&own());
    joinmarket(&mut c, tr);
    let findings = run(&c.graph(false), VulnerabilityType::ScriptTypeMixing);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn script_type_mixing_still_fires_with_one_stranger_of_another_type() {
    let mut c = chain_of(&own());
    c.round(
        &[
            (&wpkh(1), 3_000_000),
            (&wpkh(2), 400_000),
            (&tr(201), 2_500_000),
        ],
        &[
            (&wpkh(11), 2_000_000),
            (&wpkh(211), 2_000_000),
            (&wpkh(212), 2_000_000),
            (&wpkh(12), 1_390_000),
        ],
    );
    let findings = run(&c.graph(false), VulnerabilityType::ScriptTypeMixing);
    assert_eq!(findings.len(), 1, "{findings:?}");
}

#[test]
fn unnecessary_input_is_silent_on_a_coinjoin() {
    let mut c = chain_of(&own());
    c.round(
        &[
            (&wpkh(1), 9_000_000),
            (&wpkh(2), 100_000),
            (&wpkh(201), 2_500_000),
            (&wpkh(202), 2_600_000),
        ],
        &[
            (&wpkh(11), 2_000_000),
            (&wpkh(211), 2_000_000),
            (&wpkh(212), 2_000_000),
            (&wpkh(12), 7_090_000),
            (&wpkh(221), 500_300),
            (&wpkh(222), 600_300),
        ],
    );
    let findings = run(&c.graph(false), VulnerabilityType::UnnecessaryInput);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn a_coinjoin_received_in_a_partial_scan_is_no_exchange_withdrawal() {
    let mut c = chain_of(&[wpkh(11)]);
    whirlpool(&mut c);
    let findings = run(&c.graph(true), VulnerabilityType::ExchangeOrigin);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn an_equal_batch_from_two_addresses_still_looks_like_an_exchange_withdrawal() {
    let mut c = chain_of(&[wpkh(11)]);
    exchange_batch(&mut c);
    let findings = run(&c.graph(true), VulnerabilityType::ExchangeOrigin);
    assert_eq!(findings.len(), 1, "{findings:?}");
}

/// The exchange-origin findings for a stranger's coin of `input_sats` at `wpkh(201)`
/// paying `outputs`, the user at `wpkh(11)`; the user labelled the tx as an exchange
/// withdrawal when `labelled`.
fn fan_out(input_sats: u64, outputs: &[(&Addr, u64)], labelled: bool) -> Vec<Finding> {
    fan_out_from(&[(&wpkh(201), input_sats)], outputs, labelled)
}

/// As [`fan_out`], with strangers' coins `inputs`.
fn fan_out_from(inputs: &[(&Addr, u64)], outputs: &[(&Addr, u64)], labelled: bool) -> Vec<Finding> {
    let mut c = chain_of(&[wpkh(11)]);
    let tx = c.round(inputs, outputs);
    let labels = HashSet::from([tx]);
    let report = c.graph(false).detect_all(
        &DetectorThresholds::default(),
        None,
        labelled.then_some(&labels),
    );
    report
        .findings
        .into_iter()
        .chain(report.warnings)
        .filter(|f| f.vulnerability_type == VulnerabilityType::ExchangeOrigin)
        .collect()
}

/// The signals of the one finding in `findings`.
fn signals_of(findings: &[Finding]) -> Vec<String> {
    assert_eq!(findings.len(), 1, "{findings:?}");
    serde_json::from_value(findings[0].details.as_ref().expect("details")["signals"].clone())
        .expect("signals")
}

#[test]
fn a_fan_out_to_one_other_address_is_no_exchange_withdrawal_unless_labelled() {
    // A stranger splits one coin into nine outputs at a single address of theirs and pays
    // the user one more: ten outputs, but only two recipients, so no batch of customers.
    // The user's output is dust once (a dust spray aimed at one address) and a payment once.
    let (user, hoard) = (wpkh(11), wpkh(211));
    let spray = |ours: u64| -> Vec<(&Addr, u64)> {
        std::iter::once((&user, ours))
            .chain((1..10).map(|n| (&hoard, 20_000 + n)))
            .collect()
    };
    for ours in [500, 100_000] {
        let findings = fan_out(2_000_000, &spray(ours), false);
        assert!(findings.is_empty(), "{ours} sats: {findings:?}");
    }
    // The user's label wins over the shape, and claims no recipients the tx lacks.
    let findings = fan_out(2_000_000, &spray(100_000), true);
    assert_eq!(
        signals_of(&findings),
        [
            "High output count: 10",
            "Input/median-output ratio: 99x (exchange-like fan-out)",
            "TX matches known exchange wallet history",
        ]
    );
    assert!(
        findings[0].description.ends_with("(3 signal(s))"),
        "{}",
        findings[0].description
    );
}

#[test]
fn four_distinct_recipients_are_no_exchange_batch_and_five_are() {
    // Five recipient outputs each time, and seven small outputs back to the payer's own
    // address: they neither count as recipients nor drag the median down to 1,000 sats.
    let (user, payer) = (wpkh(11), wpkh(201));
    let strangers: Vec<Addr> = (211..=214).map(wpkh).collect();
    let back = std::iter::repeat_n((&payer, 1_000), 7);
    let four: Vec<(&Addr, u64)> = std::iter::once((&user, 150_000))
        .chain(strangers[..3].iter().map(|a| (a, 150_000)))
        .chain([(&strangers[0], 150_000)])
        .chain(back.clone())
        .collect();
    let findings = fan_out(1_000_000, &four, false);
    assert!(findings.is_empty(), "{findings:?}");

    let five: Vec<(&Addr, u64)> = std::iter::once((&user, 150_000))
        .chain(strangers.iter().map(|a| (a, 150_000)))
        .chain(back)
        .collect();
    assert_eq!(
        signals_of(&fan_out(1_000_000, &five, false)),
        ["High output count: 5", "5 unique recipient addresses"]
    );
}

#[test]
fn a_fan_out_to_ten_addresses_is_an_exchange_batch() {
    let user = wpkh(11);
    let strangers: Vec<Addr> = (211..=219).map(wpkh).collect();
    let outputs: Vec<(&Addr, u64)> = std::iter::once((&user, 10_000))
        .chain(strangers.iter().map(|a| (a, 10_000)))
        .collect();
    assert_eq!(
        signals_of(&fan_out(1_000_000, &outputs, false)),
        [
            "High output count: 10",
            "10 unique recipient addresses",
            "Input/median-output ratio: 100x (exchange-like fan-out)",
        ]
    );
}

#[test]
fn the_recipients_signal_counts_addresses_not_outputs() {
    // Six outputs to five addresses, one stranger paid twice; 7x the median, no ratio.
    let user = wpkh(11);
    let strangers: Vec<Addr> = (211..=214).map(wpkh).collect();
    let outputs: Vec<(&Addr, u64)> = std::iter::once((&user, 100_000))
        .chain(strangers.iter().map(|a| (a, 100_000)))
        .chain([(&strangers[0], 100_000)])
        .collect();
    assert_eq!(
        signals_of(&fan_out(700_000, &outputs, false)),
        ["High output count: 6", "5 unique recipient addresses"]
    );
}

#[test]
fn the_ratio_signal_needs_more_than_ten_times_the_median_of_all_inputs() {
    // Six recipients listed out of order, so only the sorted fourth value, 80,000 sats, is
    // the median; two strangers' coins of half the total each pay for them.
    let user = wpkh(11);
    let strangers: Vec<Addr> = (211..=215).map(wpkh).collect();
    let values = [100_000, 20_000, 120_000, 60_000, 80_000, 40_000];
    let outputs: Vec<(&Addr, u64)> = std::iter::once(&user)
        .chain(&strangers)
        .zip(values)
        .collect();
    let base = ["High output count: 6", "6 unique recipient addresses"];
    for (total, ratio) in [
        (760_000, None),
        (800_000, None),
        (
            840_000,
            Some("Input/median-output ratio: 10x (exchange-like fan-out)"),
        ),
    ] {
        let inputs = [(&wpkh(201), total / 2), (&wpkh(202), total / 2)];
        let expected: Vec<&str> = base.into_iter().chain(ratio).collect();
        assert_eq!(
            signals_of(&fan_out_from(&inputs, &outputs, false)),
            expected,
            "{total} sats in"
        );
    }
}

#[test]
fn a_coinbase_paying_many_addresses_is_no_exchange_withdrawal_unless_labelled() {
    // A pool paying miners from its coinbase fans out like a batch withdrawal, but it is a
    // mining payout unless the user says otherwise. The same outputs from an ordinary spend
    // still look like a batch.
    let ours = wpkh(11);
    let others: Vec<Addr> = (211..=215).map(wpkh).collect();
    let outputs: Vec<(&Addr, u64)> = others
        .iter()
        .chain([&ours])
        .zip(0..)
        .map(|(a, n)| (a, 100_000 + 1_000 * n))
        .collect();
    for (coinbase, labelled, expected) in [(true, false, 0), (true, true, 1), (false, false, 1)] {
        let mut c = Chain::new(&[&ours]);
        let tx = if coinbase {
            c.coinbase(&outputs)
        } else {
            c.round(&[(&wpkh(201), 2_000_000)], &outputs)
        };
        let labels = HashSet::from([tx]);
        let report = c.graph(false).detect_all(
            &DetectorThresholds::default(),
            None,
            labelled.then_some(&labels),
        );
        let found = report
            .findings
            .iter()
            .chain(&report.warnings)
            .filter(|f| f.vulnerability_type == VulnerabilityType::ExchangeOrigin)
            .count();
        assert_eq!(
            found, expected,
            "coinbase {coinbase}, labelled {labelled}: {report:?}"
        );
    }
}

#[test]
fn only_a_tx_whose_one_input_is_a_coinbase_is_a_coinbase() {
    let ours = wpkh(11);
    let mut c = Chain::new(&[&ours]);
    let coinbase = c.coinbase(&[(&ours, 100_000)]);
    let no_input = c.push(Vec::new(), &[(&ours, 100_000)]);
    let spend = c.round(&[(&wpkh(201), 200_000)], &[(&ours, 100_000)]);
    let graph = c.graph(false);
    assert!(graph.is_coinbase(&coinbase));
    assert!(!graph.is_coinbase(&no_input));
    assert!(!graph.is_coinbase(&spend));
}

/// Three Whirlpool-like rounds, each spending a fresh own coin; `strangers` says whether the
/// other four inputs are someone else's.
fn three_rounds(strangers: bool) -> TxGraph {
    let mut ours = own();
    if !strangers {
        ours.extend((201..=204).map(wpkh));
    }
    let mut c = chain_of(&ours);
    for _ in 0..3 {
        whirlpool(&mut c);
    }
    c.graph(false)
}

#[test]
fn coinjoin_rounds_leave_no_behavioral_fingerprint() {
    let findings = run(
        &three_rounds(true),
        VulnerabilityType::BehavioralFingerprint,
    );
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn the_same_txs_built_alone_still_leave_a_behavioral_fingerprint() {
    let findings = run(
        &three_rounds(false),
        VulnerabilityType::BehavioralFingerprint,
    );
    assert_eq!(findings.len(), 1, "{findings:?}");
}

// ── change in a round ───────────────────────────────────────────────────────

pub(in crate::detect) fn reasons(finding: &Finding) -> Vec<String> {
    finding
        .details
        .as_ref()
        .and_then(|d| d["reasons"].as_array())
        .map(|r| {
            r.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn only_the_users_odd_output_of_a_round_is_change() {
    let mut c = chain_of(&own());
    joinmarket(&mut c, wpkh);
    let findings = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let reasons = reasons(&findings[0]);
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert!(reasons[0].contains("output 3"), "{reasons:?}");
    assert!(reasons[0].contains("1390000 sats"), "{reasons:?}");
}

#[test]
fn round_change_says_it_ties_the_users_input_addresses_together() {
    let mut c = chain_of(&own());
    joinmarket(&mut c, wpkh);
    let findings = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    let (a, b) = (
        wpkh(1).assume_checked_ref().to_string(),
        wpkh(2).assume_checked_ref().to_string(),
    );
    let reasons = reasons(&findings[0]);
    assert_eq!(
        reasons[1],
        format!("It also ties your inputs at {a}, {b} together, since together they paid for it"),
        "{reasons:?}"
    );
    let details = findings[0].details.as_ref().expect("details");
    assert_eq!(details["tied_addresses"], serde_json::json!([a, b]));
}

#[test]
fn round_change_of_one_input_address_ties_nothing_together() {
    let mut c = chain_of(&own());
    wabisabi(&mut c);
    let findings = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    let details = findings[0].details.as_ref().expect("details");
    assert_eq!(details["tied_addresses"], serde_json::json!([]));
}

#[test]
fn a_round_paying_the_user_only_equal_outputs_leaves_no_change() {
    let mut c = chain_of(&own());
    // A postmix address on the change chain is no sign of change: no observer sees its
    // derivation path.
    c.internal.push(wpkh(11));
    whirlpool(&mut c);
    let findings = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn every_odd_output_of_the_user_in_a_wabisabi_round_is_change() {
    let mut c = chain_of(&own());
    wabisabi(&mut c);
    let findings = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let reasons = reasons(&findings[0]);
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(reasons[0].contains("output 2"), "{reasons:?}");
}

/// Ten outputs of the user at values no other party pays: the round's change finding keeps
/// to the six reasons every change finding keeps, and still names each of those outputs.
#[test]
fn every_change_output_of_a_round_is_named_within_the_reasons_cap() {
    let mut c = chain_of(&own());
    let me = wpkh(1);
    let strangers: Vec<Addr> = (201..=204).map(wpkh).collect();
    let mut inputs: Vec<(&Addr, u64)> = vec![(&me, 9_000_000)];
    inputs.extend(strangers.iter().map(|s| (s, 1_100_000)));
    let theirs: Vec<Addr> = (211..=214).map(wpkh).collect();
    let mine: Vec<Addr> = (11..=16).map(wpkh).chain((3..=6).map(wpkh)).collect();
    let values: Vec<u64> = (0..mine.len() as u64)
        .map(|i| 100_000 + 7_919 * i)
        .collect();
    let mut outputs: Vec<(&Addr, u64)> = theirs.iter().map(|a| (a, 1_000_000)).collect();
    outputs.extend(mine.iter().zip(values.iter().copied()));
    c.round(&inputs, &outputs);
    let findings = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let reasons = reasons(&findings[0]);
    assert!(
        reasons.len() <= 6,
        "{} reasons: {reasons:#?}",
        reasons.len()
    );
    // The user's outputs follow the other four: outputs 4 to 13.
    for (n, sats) in values.iter().enumerate() {
        let named = format!(" {} ({sats} sats)", n + 4);
        assert!(
            reasons.iter().any(|r| r.contains(&named)),
            "{named}: {reasons:#?}"
        );
    }
}

/// A round with a 5,000-sat denomination: the user's equal output at `wpkh(11)` (output 0)
/// and 2,000 sats of change at `wpkh(12)` (output 4).
fn small_round(c: &mut Chain) -> Txid {
    c.round(
        &[
            (&wpkh(1), 8_000),
            (&wpkh(201), 6_000),
            (&wpkh(202), 6_000),
            (&wpkh(203), 6_000),
        ],
        &[
            (&wpkh(11), 5_000),
            (&wpkh(211), 5_000),
            (&wpkh(212), 5_000),
            (&wpkh(213), 5_000),
            (&wpkh(12), 2_000),
        ],
    )
}

#[test]
fn a_rounds_equal_output_merged_later_is_not_toxic_change() {
    let mut c = chain_of(&own());
    let round = small_round(&mut c);
    let big = c.coin(&wpkh(3), 50_000);
    c.spend(&[(round, 0), big], &[(&wpkh(240), 54_000)]);
    let findings = run(&c.graph(false), VulnerabilityType::ToxicChange);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn a_rounds_odd_output_merged_later_is_toxic_change() {
    let mut c = chain_of(&own());
    let round = small_round(&mut c);
    let big = c.coin(&wpkh(3), 50_000);
    c.spend(&[(round, 4), big], &[(&wpkh(240), 51_000)]);
    let findings = run(&c.graph(false), VulnerabilityType::ToxicChange);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let details = findings[0].details.as_ref().expect("details");
    assert_eq!(details["source_txid"], round.to_string());
    assert_eq!(details["change_vout"], 4);
}

#[test]
fn small_change_remixed_in_a_round_ties_nothing() {
    let mut c = chain_of(&own());
    let payment = c.round(
        &[(&wpkh(1), 100_000)],
        &[(&wpkh(240), 90_000), (&wpkh(12), 2_000)],
    );
    let big = c.coin(&wpkh(3), 1_000_000);
    let mut coins = vec![(payment, 1), big];
    coins.extend((201..=203).map(|s| c.coin(&wpkh(s), 1_100_000)));
    c.spend(
        &coins,
        &[
            (&wpkh(11), 1_000_000),
            (&wpkh(211), 1_000_000),
            (&wpkh(212), 1_000_000),
            (&wpkh(213), 1_000_000),
            (&wpkh(14), 1_500),
        ],
    );
    let findings = run(&c.graph(false), VulnerabilityType::ToxicChange);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn change_equal_to_the_payment_of_an_ordinary_spend_is_still_toxic() {
    let mut c = chain_of(&own());
    let payment = c.round(
        &[(&wpkh(1), 10_000)],
        &[(&wpkh(240), 4_000), (&wpkh(12), 4_000)],
    );
    let big = c.coin(&wpkh(3), 50_000);
    c.spend(&[(payment, 1), big], &[(&wpkh(241), 53_000)]);
    let findings = run(&c.graph(false), VulnerabilityType::ToxicChange);
    assert_eq!(findings.len(), 1, "{findings:?}");
}

// ── as many input addresses as equal outputs ────────────────────────────────

/// A hot wallet's batch withdrawal: coins at `addresses` exchange addresses paying five
/// people 100,000 sats each, the user at `wpkh(11)`, and change.
fn hot_wallet_batch(c: &mut Chain, addresses: u8) -> Txid {
    let inputs: Vec<(Addr, u64)> = (0..addresses).map(|i| (wpkh(201 + i), 400_000)).collect();
    let mut outputs: Vec<(Addr, u64)> = (211..=214).map(|s| (wpkh(s), 100_000)).collect();
    outputs.push((wpkh(11), 100_000));
    outputs.push((wpkh(230), 400_000 * u64::from(addresses) - 510_000));
    c.round(
        &inputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
        &outputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
    )
}

#[test]
fn a_batch_paying_more_equal_outputs_than_it_has_input_addresses_is_not_a_coinjoin() {
    for (addresses, partial) in [(3, false), (3, true), (4, false), (4, true)] {
        let mut c = chain_of(&[wpkh(11)]);
        let batch = hot_wallet_batch(&mut c, addresses);
        let graph = c.graph(partial);
        assert!(!graph.coinjoin_shaped(&batch), "{addresses} {partial}");
        let findings = run(&graph, VulnerabilityType::ExchangeOrigin);
        assert_eq!(findings.len(), 1, "{addresses} {partial}: {findings:?}");
    }
}

#[test]
fn a_whirlpool_round_the_user_only_received_from_is_a_coinjoin() {
    for partial in [false, true] {
        let mut c = chain_of(&[wpkh(11)]);
        let round = whirlpool(&mut c);
        assert!(c.graph(partial).coinjoin_shaped(&round), "{partial}");
    }
}

#[test]
fn a_joinmarket_round_of_one_input_per_party_is_a_coinjoin() {
    let mut c = chain_of(&own());
    let round = c.round(
        &[
            (&wpkh(1), 2_300_000),
            (&wpkh(201), 2_500_000),
            (&wpkh(202), 2_600_000),
        ],
        &[
            (&wpkh(11), 2_000_000),
            (&wpkh(211), 2_000_000),
            (&wpkh(212), 2_000_000),
            (&wpkh(12), 290_000),
            (&wpkh(221), 500_300),
            (&wpkh(222), 600_300),
        ],
    );
    assert!(c.graph(false).coinjoin_shaped(&round));
}

#[test]
fn a_users_output_at_a_value_one_other_output_pays_is_mixed() {
    let mut c = chain_of(&own());
    let mut inputs: Vec<(Addr, u64)> = vec![(wpkh(1), 1_300_000)];
    inputs.extend((201..=204).map(|s| (wpkh(s), 1_300_000)));
    let mut outputs: Vec<(Addr, u64)> = vec![(wpkh(11), 1_000_000), (wpkh(12), 262_144)];
    outputs.extend((211..=214).map(|s| (wpkh(s), 1_000_000)));
    outputs.push((wpkh(215), 262_144));
    c.round(
        &inputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
        &outputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
    );
    let findings = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert!(findings.is_empty(), "{findings:?}");
}

// ── txs the user only received from ─────────────────────────────────────────

/// A received-only tx from `inputs` stranger addresses of 1,000,000 sats each to `outputs`,
/// the user's output first at `wpkh(11)`.
fn received_from(inputs: u8, outputs: &[u64]) -> (Chain, Txid) {
    let mut c = chain_of(&[wpkh(11)]);
    let coins: Vec<(Addr, u64)> = (0..inputs).map(|i| (wpkh(201 + i), 1_000_000)).collect();
    let paid: Vec<(Addr, u64)> = outputs
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let to = if i == 0 {
                wpkh(11)
            } else {
                wpkh(160 + i as u8)
            };
            (to, *s)
        })
        .collect();
    let tx = c.round(
        &coins.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
        &paid.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
    );
    (c, tx)
}

#[test]
fn a_batch_from_five_addresses_with_one_change_is_not_a_coinjoin() {
    for partial in [false, true] {
        let (c, batch) =
            received_from(5, &[100_000, 100_000, 100_000, 100_000, 100_000, 4_490_000]);
        let graph = c.graph(partial);
        assert!(!graph.coinjoin_shaped(&batch), "{partial}");
        let findings = run(&graph, VulnerabilityType::ExchangeOrigin);
        assert_eq!(findings.len(), 1, "{partial}: {findings:?}");
    }
}

#[test]
fn a_batch_with_few_equal_outputs_among_many_is_not_a_coinjoin() {
    let mut outputs = vec![100_000; 3];
    outputs.extend((1..=12).map(|i| 200_000 + i * 1_111));
    let (c, batch) = received_from(6, &outputs);
    assert!(!c.graph(false).coinjoin_shaped(&batch));
}

#[test]
fn a_joinmarket_round_the_user_only_received_from_is_a_coinjoin() {
    let (c, round) = received_from(3, &[2_000_000, 2_000_000, 2_000_000, 500_300, 600_300]);
    assert!(c.graph(false).coinjoin_shaped(&round));
    assert!(c.graph(true).coinjoin_shaped(&round));
}

#[test]
fn a_wabisabi_round_the_user_only_received_from_is_a_coinjoin() {
    let mut c = chain_of(&[wpkh(11)]);
    let round = wabisabi(&mut c);
    assert!(c.graph(false).coinjoin_shaped(&round));
}

#[test]
fn change_split_into_equal_outputs_only_the_user_holds_is_still_change() {
    let mut c = chain_of(&own());
    c.round(
        &[
            (&wpkh(1), 3_000_000),
            (&wpkh(2), 400_000),
            (&wpkh(201), 2_500_000),
            (&wpkh(202), 2_600_000),
        ],
        &[
            (&wpkh(11), 2_000_000),
            (&wpkh(211), 2_000_000),
            (&wpkh(212), 2_000_000),
            (&wpkh(12), 650_000),
            (&wpkh(13), 650_000),
            (&wpkh(221), 500_300),
            (&wpkh(222), 600_300),
        ],
    );
    let findings = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert_eq!(findings.len(), 1, "{findings:?}");
    // One reason names both change outputs, then the tie of the user's two input addresses.
    let reasons = reasons(&findings[0]);
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert!(
        reasons[0].contains("outputs 3 (650000 sats) and 4 (650000 sats), so they are"),
        "{reasons:?}"
    );
}

#[test]
fn a_received_round_with_as_many_changes_as_equal_outputs_is_a_coinjoin() {
    let (c, round) = received_from(
        3,
        &[2_000_000, 2_000_000, 2_000_000, 500_300, 600_300, 700_100],
    );
    assert!(c.graph(false).coinjoin_shaped(&round));
}

/// Five 1,048,576-sat, three 531,441-sat and two 200,000-sat outputs, then `odd`.
fn denominations_only(odd: &[u64]) -> Vec<u64> {
    let mut outputs = vec![1_048_576; 5];
    outputs.extend([531_441; 3]);
    outputs.extend([200_000; 2]);
    outputs.extend(odd);
    outputs
}

#[test]
fn a_received_round_of_denominations_only_is_a_coinjoin() {
    for odd in [&[][..], &[77_777][..]] {
        let (c, round) = received_from(10, &denominations_only(odd));
        let graph = c.graph(false);
        assert!(graph.coinjoin_shaped(&round), "{odd:?}");
        let findings = run(&graph, VulnerabilityType::ExchangeOrigin);
        assert!(findings.is_empty(), "{odd:?}: {findings:?}");
    }
}

#[test]
fn a_received_batch_of_one_value_and_one_change_is_not_a_coinjoin() {
    let (c, batch) = received_from(6, &[100_000, 100_000, 100_000, 100_000, 100_000, 77_777]);
    assert!(!c.graph(false).coinjoin_shaped(&batch));
}

/// The user's coin and `strangers` strangers' coins paying five 100,000-sat outputs, the
/// user's at `wpkh(11)`, and the user's change.
fn joined_batch(strangers: u8) -> bool {
    let mut c = chain_of(&own());
    let mut coins = vec![(wpkh(1), 300_000)];
    coins.extend((0..strangers).map(|i| (wpkh(201 + i), 300_000)));
    let mut outputs = vec![(wpkh(11), 100_000)];
    outputs.extend((211..=214).map(|s| (wpkh(s), 100_000)));
    outputs.push((wpkh(12), 150_000));
    let tx = c.round(
        &coins.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
        &outputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
    );
    c.graph(false).coinjoin_shaped(&tx)
}

#[test]
fn a_joined_tx_with_more_equal_outputs_than_input_addresses_is_not_a_coinjoin() {
    assert!(!joined_batch(2));
    assert!(!joined_batch(3));
}

#[test]
fn a_joined_tx_with_as_many_input_addresses_as_equal_outputs_is_a_coinjoin() {
    assert!(joined_batch(4));
}

#[test]
fn a_received_round_of_two_denominations_and_one_change_is_a_coinjoin() {
    let mut outputs = vec![1_048_576; 3];
    outputs.extend([531_441; 3]);
    outputs.push(77_777);
    let (c, round) = received_from(6, &outputs);
    assert!(c.graph(false).coinjoin_shaped(&round));
}

// ── dust and labels on a round ──────────────────────────────────────────────

/// A round the user spends a coin of `coin` sats into, paying four `equal` outputs, the
/// user's at `wpkh(11)` (output 0), and the user's `odd` sats at `wpkh(12)` (output 4).
fn round_with_dust(coin: u64, equal: u64, odd: u64) -> TxGraph {
    let mut c = chain_of(&own());
    let mut inputs = vec![(wpkh(1), coin)];
    inputs.extend((201..=203).map(|s| (wpkh(s), 1_100_000)));
    let mut outputs = vec![(wpkh(11), equal)];
    outputs.extend((211..=213).map(|s| (wpkh(s), equal)));
    outputs.push((wpkh(12), odd));
    outputs.extend((221..=223).map(|s| (wpkh(s), 90_000 + u64::from(s))));
    c.round(
        &inputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
        &outputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
    );
    c.graph(false)
}

fn dust_origin(f: &Finding) -> String {
    f.details
        .as_ref()
        .and_then(|d| d["origin"].as_str())
        .unwrap_or_default()
        .to_string()
}

#[test]
fn the_users_odd_dust_output_of_a_round_they_joined_is_their_change_in_both_detectors() {
    let graph = round_with_dust(1_100_000, 1_000_000, 600);
    let change = run(&graph, VulnerabilityType::ChangeDetection);
    assert_eq!(change.len(), 1, "{change:?}");
    assert!(
        reasons(&change[0])[0].contains("output 4 (600 sats)"),
        "{change:?}"
    );
    let dust = run(&graph, VulnerabilityType::Dust);
    assert_eq!(dust.len(), 1, "{dust:?}");
    assert_eq!(dust_origin(&dust[0]), "own_change", "{dust:?}");
    assert_eq!(dust[0].severity, crate::types::Severity::Low, "{dust:?}");
}

#[test]
fn the_users_equal_dust_output_of_a_round_stays_received_dust() {
    let graph = round_with_dust(1_100_000, 900, 50_000);
    let dust = run(&graph, VulnerabilityType::Dust);
    assert_eq!(dust.len(), 1, "{dust:?}");
    assert_eq!(dust_origin(&dust[0]), "received", "{dust:?}");
}

#[test]
fn a_tx_labelled_as_an_exchange_withdrawal_is_one_even_when_shaped_like_a_round() {
    let mut c = chain_of(&[wpkh(11)]);
    let round = whirlpool(&mut c);
    let graph = c.graph(true);
    let labelled = HashSet::from([round]);
    let report = graph.detect_all(&DetectorThresholds::default(), None, Some(&labelled));
    let found = report
        .findings
        .iter()
        .filter(|f| f.vulnerability_type == VulnerabilityType::ExchangeOrigin)
        .count();
    assert_eq!(found, 1, "{:?}", report.findings);
}

#[test]
fn odd_dust_of_a_round_the_user_put_only_dust_into_stays_received_dust() {
    for coin in [800, 1_000] {
        let graph = round_with_dust(coin, 1_000_000, 600);
        let dust: Vec<_> = run(&graph, VulnerabilityType::Dust)
            .into_iter()
            .filter(|f| f.description.contains(":4 "))
            .collect();
        assert_eq!(dust.len(), 1, "{coin}: {dust:?}");
        assert_eq!(dust_origin(&dust[0]), "received", "{coin}: {dust:?}");
    }
}

#[test]
fn dust_moved_on_from_a_rounds_change_keeps_the_own_change_origin() {
    let mut c = chain_of(&own());
    let round = c.round(
        &[
            (&wpkh(1), 100_000),
            (&wpkh(201), 60_000),
            (&wpkh(202), 60_000),
        ],
        &[
            (&wpkh(11), 50_000),
            (&wpkh(211), 50_000),
            (&wpkh(212), 50_000),
            (&wpkh(12), 600),
            (&wpkh(221), 9_000),
            (&wpkh(222), 9_100),
        ],
    );
    let moved = c.spend(&[(round, 3)], &[(&wpkh(13), 400)]);
    let dust: Vec<_> = run(&c.graph(false), VulnerabilityType::Dust)
        .into_iter()
        .filter(|f| f.description.contains(&format!("{moved}:0")))
        .collect();
    assert_eq!(dust.len(), 1, "{dust:?}");
    assert_eq!(dust_origin(&dust[0]), "own_change", "{dust:?}");
    assert_eq!(dust[0].severity, crate::types::Severity::Low, "{dust:?}");
    assert!(
        dust[0].description.contains(&format!(
            "moved from change of your own spend in TX {round}"
        )),
        "{}",
        dust[0].description
    );
}

#[test]
fn a_round_the_user_put_only_dust_into_leaves_no_change_finding() {
    // 1,000 sats is still dust.
    for coin in [800, 1_000] {
        let graph = round_with_dust(coin, 1_000_000, 600);
        let findings = run(&graph, VulnerabilityType::ChangeDetection);
        assert!(findings.is_empty(), "{coin}: {findings:?}");
    }
}

#[test]
fn dust_spent_into_a_round_is_no_dust_spending() {
    let mut c = chain_of(&own());
    let mut inputs: Vec<(Addr, u64)> = vec![(wpkh(1), 800), (wpkh(2), 1_050_000)];
    inputs.extend((201..=204).map(|s| (wpkh(s), 1_050_000)));
    let mut outputs: Vec<(Addr, u64)> = vec![(wpkh(11), 1_000_000)];
    outputs.extend((211..=214).map(|s| (wpkh(s), 1_000_000)));
    c.round(
        &inputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
        &outputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
    );
    let findings = run(&c.graph(false), VulnerabilityType::DustSpending);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn odd_output_of_a_round_the_user_put_only_dust_into_is_no_toxic_change() {
    for (coin, toxic) in [(900, 0), (1_000, 0), (1_001, 1)] {
        let mut c = chain_of(&own());
        let mut inputs = vec![(wpkh(1), coin)];
        inputs.extend((201..=203).map(|s| (wpkh(s), 1_100_000)));
        let mut outputs = vec![(wpkh(11), 1_000_000)];
        outputs.extend((211..=213).map(|s| (wpkh(s), 1_000_000)));
        outputs.push((wpkh(12), 600));
        outputs.extend((221..=223).map(|s| (wpkh(s), 90_000 + u64::from(s))));
        let round = c.round(
            &inputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
            &outputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
        );
        let big = c.coin(&wpkh(3), 50_000);
        c.spend(&[(round, 4), big], &[(&wpkh(240), 50_000)]);
        let findings = run(&c.graph(false), VulnerabilityType::ToxicChange);
        assert_eq!(findings.len(), toxic, "{coin}: {findings:?}");
    }
}

#[test]
fn small_change_of_an_ordinary_spend_of_dust_is_still_toxic() {
    let mut c = chain_of(&own());
    let spend = c.round(&[(&wpkh(1), 900)], &[(&wpkh(240), 200), (&wpkh(12), 600)]);
    let big = c.coin(&wpkh(3), 50_000);
    c.spend(&[(spend, 1), big], &[(&wpkh(241), 50_000)]);
    let findings = run(&c.graph(false), VulnerabilityType::ToxicChange);
    assert_eq!(findings.len(), 1, "{findings:?}");
}

// ── partial scans with the user's input ─────────────────────────────────────

#[test]
fn a_partial_scan_of_the_users_own_batch_from_unknown_addresses_is_not_a_coinjoin() {
    // Two of the paying addresses are known; the other three are the user's too.
    let mut c = chain_of(&[wpkh(1), wpkh(2), wpkh(12)]);
    let mut inputs: Vec<(Addr, u64)> = vec![(wpkh(1), 200_000), (wpkh(2), 200_000)];
    inputs.extend((3..=5).map(|s| (wpkh(s), 200_000)));
    let mut outputs: Vec<(Addr, u64)> = (211..=215).map(|s| (wpkh(s), 100_000)).collect();
    outputs.push((wpkh(12), 490_000));
    let batch = c.round(
        &inputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
        &outputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
    );
    let graph = c.graph(true);
    assert!(!graph.coinjoin_shaped(&batch));
    assert_eq!(run(&graph, VulnerabilityType::Cioh).len(), 1);
}

#[test]
fn real_rounds_the_user_joined_still_pass_in_a_partial_scan() {
    let mut c = chain_of(&[wpkh(1), wpkh(2), wpkh(11), wpkh(12)]);
    let whirlpool = whirlpool(&mut c);
    let joinmarket = c.round(
        &[
            (&wpkh(1), 3_000_000),
            (&wpkh(2), 400_000),
            (&wpkh(201), 2_500_000),
            (&wpkh(202), 2_600_000),
            (&wpkh(203), 2_600_000),
        ],
        &[
            (&wpkh(11), 2_000_000),
            (&wpkh(211), 2_000_000),
            (&wpkh(212), 2_000_000),
            (&wpkh(213), 2_000_000),
            (&wpkh(12), 1_390_000),
            (&wpkh(221), 500_300),
            (&wpkh(222), 600_300),
            (&wpkh(223), 600_100),
        ],
    );
    let graph = c.graph(true);
    assert!(graph.coinjoin_shaped(&whirlpool));
    assert!(graph.coinjoin_shaped(&joinmarket));
}

#[test]
fn a_rounds_change_description_names_the_round_not_a_heuristic_count() {
    let mut c = chain_of(&own());
    let round = joinmarket(&mut c, wpkh);
    let findings = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert_eq!(
        findings[0].description,
        format!("TX {round} is a CoinJoin round with identifiable change output(s)")
    );
}

#[test]
fn a_rounds_change_reason_says_no_other_party_pays_its_value() {
    let mut c = chain_of(&own());
    joinmarket(&mut c, wpkh);
    let findings = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert_eq!(
        reasons(&findings[0])[0],
        "In this CoinJoin round no other party's output pays the value of your output 3 \
         (1390000 sats), so it is the change of your inputs"
    );
}

/// Tainted-merge findings of a Whirlpool round whose input funded by `risky` is tainted;
/// the user's coin is funded by `txid(1)`, the strangers' by `txid(2)` to `txid(5)`.
fn tainted_round(risky: u32) -> Vec<Finding> {
    let mut c = chain_of(&own());
    whirlpool(&mut c);
    let risky = HashSet::from([txid(risky)]);
    c.graph(false)
        .detect_all(&DetectorThresholds::default(), Some(&risky), None)
        .findings
        .into_iter()
        .filter(|f| f.vulnerability_type == VulnerabilityType::TaintedUtxoMerge)
        .collect()
}

#[test]
fn a_tainted_coin_of_the_user_put_into_a_round_is_reported_as_such() {
    let findings = tainted_round(1);
    assert_eq!(findings.len(), 1, "{findings:?}");
    let f = &findings[0];
    assert_eq!(f.severity, crate::types::Severity::High);
    assert!(
        f.description
            .ends_with("puts 1 tainted coin of yours into a CoinJoin round"),
        "{}",
        f.description
    );
    let details = f.details.as_ref().expect("details");
    assert_eq!(details["tainted_inputs"].as_array().map(Vec::len), Some(1));
    assert!(details.get("clean_inputs").is_none(), "{details}");
    let correction = f.correction.as_deref().unwrap_or_default();
    assert!(!correction.contains("merge"), "{correction}");
}

#[test]
fn a_strangers_tainted_coin_in_a_round_is_not_the_users_merge() {
    let findings = tainted_round(2);
    assert!(findings.is_empty(), "{findings:?}");
}
