//! Unit tests for the count of inputs signed at one address, against an in-memory history.

use std::collections::{HashMap, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::Hash;
use bitcoin::{
    Address, Amount, Network, PubkeyHash, ScriptBuf, ScriptHash, Txid, WPubkeyHash, WitnessProgram,
    WitnessVersion,
};
use serde_json::json;

use crate::config::DetectorThresholds;
use crate::gateway::{
    DecodedTransaction, DescriptorType, TxInputRef, TxOutput, Utxo, WalletHistory,
    WalletTxCategory, WalletTxEntry,
};
use crate::graph::TxGraph;
use crate::types::{Finding, Severity, VulnerabilityType};

pub(in crate::detect) type Addr = Address<NetworkUnchecked>;

fn txid(n: u32) -> Txid {
    format!("{n:064x}").parse().expect("txid")
}

pub(in crate::detect) fn parse(script: ScriptBuf) -> Addr {
    Address::from_script(&script, Network::Regtest)
        .expect("address")
        .into_unchecked()
}

pub(in crate::detect) fn wpkh(seed: u8) -> Addr {
    parse(ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(
        [seed; 20],
    )))
}

fn coinbase() -> TxInputRef {
    TxInputRef {
        previous_txid: Txid::all_zeros(),
        previous_vout: u32::MAX,
        sequence: u32::MAX,
        coinbase: true,
    }
}

fn spending(previous_txid: Txid) -> TxInputRef {
    TxInputRef {
        previous_txid,
        previous_vout: 0,
        sequence: 0xffff_fffd,
        coinbase: false,
    }
}

fn tx(id: Txid, vin: Vec<TxInputRef>, to: &Addr) -> DecodedTransaction {
    DecodedTransaction {
        txid: id,
        vin,
        vout: vec![TxOutput {
            n: 0,
            address: Some(to.clone()),
            value: Amount::from_sat(20_000),
            script_type: DescriptorType::Unknown,
        }],
        version: 2,
        locktime: 0,
        vsize: 110,
        confirmations: 6,
    }
}

fn entry(id: Txid, address: &Addr, category: WalletTxCategory) -> WalletTxEntry {
    WalletTxEntry {
        txid: id,
        address: Some(address.clone()),
        category,
        amount: Amount::from_sat(20_000),
        confirmations: 6,
        blockheight: 100,
    }
}

/// The txid of the spend of the `i`th coin in [`spent_from`].
pub(in crate::detect) fn spend_txid(i: u32) -> Txid {
    txid(10_000 + i)
}

/// A wallet whose `address` received `count` coins, each in its own coinbase, and spent each
/// alone to a stranger.
pub(crate) fn spent_from(address: &Addr, count: u32) -> WalletHistory {
    spent_from_coins(&[(address, 0..count)])
}

/// [`spent_from`] for several addresses, each with its coins numbered apart from the others.
fn spent_from_coins(coins: &[(&Addr, std::ops::Range<u32>)]) -> WalletHistory {
    let stranger = wpkh(200);
    let (wallet_txs, transactions): (Vec<_>, Vec<_>) = coins
        .iter()
        .flat_map(|(address, numbers)| numbers.clone().map(move |i| (*address, i)))
        .map(|(address, i)| {
            let (fund, spend) = (txid(1 + i), spend_txid(i));
            (
                [
                    entry(fund, address, WalletTxCategory::Receive),
                    entry(spend, &stranger, WalletTxCategory::Send),
                ],
                [
                    (fund, tx(fund, vec![coinbase()], address)),
                    (spend, tx(spend, vec![spending(fund)], &stranger)),
                ],
            )
        })
        .unzip();
    WalletHistory {
        wallet_txs: wallet_txs.into_iter().flatten().collect(),
        utxos: vec![],
        transactions: transactions
            .into_iter()
            .flatten()
            .collect::<HashMap<_, _>>(),
        internal_addresses: HashSet::new(),
        derived_addresses: coins.iter().map(|(a, _)| (*a).clone()).collect(),
        ranged_addresses: HashSet::new(),
        left_out: Default::default(),
        used_past_derived_range: false,
    }
}

/// `history` with one more payment to `address`, from a transaction the history lacks.
pub(in crate::detect) fn with_unloaded_parent(
    history: WalletHistory,
    address: &Addr,
) -> WalletHistory {
    let paid = txid(90_000);
    let listed = with_tx(history, tx(paid, vec![spending(txid(90_001))], address));
    WalletHistory {
        wallet_txs: listed
            .wallet_txs
            .into_iter()
            .chain([entry(paid, address, WalletTxCategory::Receive)])
            .collect(),
        ..listed
    }
}

/// `history` with one more transaction fetched, not listed.
fn with_tx(history: WalletHistory, added: DecodedTransaction) -> WalletHistory {
    WalletHistory {
        transactions: history
            .transactions
            .into_iter()
            .chain([(added.txid, added)])
            .collect(),
        ..history
    }
}

pub(in crate::detect) fn tr(seed: u8) -> Addr {
    let program = WitnessProgram::new(WitnessVersion::V1, &[seed; 32]).expect("v1 program");
    parse(ScriptBuf::new_witness_program(&program))
}

/// A P2WSH address, which may hold several keys.
pub(in crate::detect) fn wsh(seed: u8) -> Addr {
    let program = WitnessProgram::new(WitnessVersion::V0, &[seed; 32]).expect("v0 program");
    parse(ScriptBuf::new_witness_program(&program))
}

/// The graph of `history`, as a scan whose history is complete, or not, builds it.
pub(in crate::detect) fn graph(history: WalletHistory, complete: bool) -> TxGraph {
    TxGraph {
        own_history_complete: complete,
        ..TxGraph::from_wallet_history(history)
    }
}

#[test]
fn a_spend_of_a_coin_the_history_lacks_makes_every_count_a_floor() {
    let a = wpkh(1);
    assert!(graph(spent_from(&a, 3), true).signed_inputs_exact());
    assert!(!graph(spent_from(&a, 3), false).signed_inputs_exact());
    let lacking = with_unloaded_parent(spent_from(&a, 3), &a);
    assert!(!graph(lacking, true).signed_inputs_exact());
    // A transfer between the wallet's own addresses, which Core does not list, fetched as a
    // parent: its own parent, a spend of the user's too, is missing.
    let transfer = |to: &Addr| tx(txid(95_000), vec![spending(txid(95_001))], to);
    let unlisted = with_tx(spent_from(&a, 3), transfer(&a));
    assert!(!graph(unlisted, true).signed_inputs_exact());
    // A stranger's transaction with a parent the history lacks says nothing of the wallet.
    let theirs = with_tx(spent_from(&a, 3), transfer(&wpkh(2)));
    assert!(graph(theirs, true).signed_inputs_exact());
    // A listed send that pays only strangers, from a coin the history lacks: it may spend
    // one of the user's coins.
    let send = txid(96_000);
    let fetched = with_tx(
        spent_from(&a, 3),
        tx(send, vec![spending(txid(96_001))], &wpkh(2)),
    );
    let sent = WalletHistory {
        wallet_txs: fetched
            .wallet_txs
            .into_iter()
            .chain([entry(send, &wpkh(2), WalletTxCategory::Send)])
            .collect(),
        ..fetched
    };
    assert!(!graph(sent, true).signed_inputs_exact());
}

/// A coin paid to `address` in a coinbase of its own, `confirmations` deep.
fn coinbase_to(n: u32, address: &Addr, confirmations: u32) -> DecodedTransaction {
    DecodedTransaction {
        confirmations,
        ..tx(txid(n), vec![coinbase()], address)
    }
}

/// The only output of `paid`, as the wallet's unspent set lists it.
fn unspent(paid: &DecodedTransaction) -> Utxo {
    Utxo {
        txid: paid.txid,
        vout: 0,
        address: paid.vout[0].address.clone(),
        amount: Amount::from_sat(20_000),
        confirmations: paid.confirmations,
        script_type: DescriptorType::Unknown,
    }
}

/// `history` with `listed` as listed transactions of the wallet's, each at the address of its
/// only output, and `utxos` added to its unspent set.
fn with_listed(
    history: WalletHistory,
    listed: &[(DecodedTransaction, WalletTxCategory)],
    utxos: &[Utxo],
) -> WalletHistory {
    let fetched = listed
        .iter()
        .map(|(paid, _)| paid.clone())
        .fold(history, with_tx);
    WalletHistory {
        wallet_txs: fetched
            .wallet_txs
            .into_iter()
            .chain(listed.iter().filter_map(|(paid, category)| {
                let to = paid.vout.first()?.address.as_ref()?;
                Some(entry(paid.txid, to, *category))
            }))
            .collect(),
        utxos: fetched.utxos.into_iter().chain(utxos.to_vec()).collect(),
        ..fetched
    }
}

#[test]
fn a_coin_of_the_wallets_neither_unspent_nor_spent_in_the_history_makes_every_count_a_floor() {
    use WalletTxCategory::{Receive, Send};
    let a = wpkh(1);
    // Two more coins at the address, the shape of a coin whose spend left the history: its
    // spend is a transfer to a change address past the range the scan derives.
    let (first, second) = (coinbase_to(60_000, &a, 200), coinbase_to(60_001, &a, 200));
    let received = [(first.clone(), Receive), (second.clone(), Receive)];
    let spend_first = (tx(txid(60_002), vec![spending(first.txid)], &wpkh(2)), Send);
    let unconfirmed_spend = (
        DecodedTransaction {
            confirmations: 0,
            ..spend_first.0.clone()
        },
        Send,
    );
    // An unconfirmed coin from a stranger whose transaction the history holds.
    let theirs = coinbase_to(60_003, &wpkh(2), 200);
    let unconfirmed = DecodedTransaction {
        confirmations: 0,
        ..tx(txid(60_004), vec![spending(theirs.txid)], &a)
    };
    let with_theirs = || with_tx(spent_from(&a, 3), theirs.clone());
    let unconfirmed_receipt = [(unconfirmed.clone(), Receive)];
    // A coinbase of the wallet's that the wallet does not count as spendable yet, which the
    // unspent set leaves out.
    let immature = |confirmations| [(coinbase_to(60_005, &a, confirmations), Receive)];
    // Two coins of the wallet's in one transaction: the one at vout 1 unspent, the other spent.
    let pair = DecodedTransaction {
        vout: [0, 1]
            .map(|n| TxOutput {
                n,
                ..first.vout[0].clone()
            })
            .to_vec(),
        ..coinbase_to(60_006, &a, 200)
    };
    let second_of_pair = Utxo {
        vout: 1,
        ..unspent(&pair)
    };
    let spend_pair = (tx(txid(60_007), vec![spending(pair.txid)], &wpkh(2)), Send);
    // A coin of the wallet's paid by a transaction fetched as an ancestor, not listed.
    let ancestor = coinbase_to(60_008, &a, 200);
    let cases: [(&str, WalletHistory, bool); 12] = [
        (
            "no spend, not unspent",
            with_listed(spent_from(&a, 3), &received, &[]),
            false,
        ),
        (
            "both unspent",
            with_listed(
                spent_from(&a, 3),
                &received,
                &[unspent(&first), unspent(&second)],
            ),
            true,
        ),
        (
            "one unspent, one spent in the history",
            with_listed(
                spent_from(&a, 3),
                &[
                    received[0].clone(),
                    received[1].clone(),
                    spend_first.clone(),
                ],
                &[unspent(&second)],
            ),
            true,
        ),
        (
            "one unspent, one spent unconfirmed",
            with_listed(
                spent_from(&a, 3),
                &[received[0].clone(), received[1].clone(), unconfirmed_spend],
                &[unspent(&second)],
            ),
            true,
        ),
        (
            "one unspent, one with no spend",
            with_listed(spent_from(&a, 3), &received, &[unspent(&second)]),
            false,
        ),
        (
            "unconfirmed receipt, unspent",
            with_listed(
                with_theirs(),
                &unconfirmed_receipt,
                &[unspent(&unconfirmed)],
            ),
            true,
        ),
        (
            "unconfirmed receipt, not unspent",
            with_listed(with_theirs(), &unconfirmed_receipt, &[]),
            false,
        ),
        (
            "coinbase at 99 confirmations",
            with_listed(spent_from(&a, 3), &immature(99), &[]),
            true,
        ),
        // Spendable in the mempool, still left out of the wallet's unspent set.
        (
            "coinbase at 100 confirmations",
            with_listed(spent_from(&a, 3), &immature(100), &[]),
            true,
        ),
        (
            "coinbase at 101 confirmations, not unspent",
            with_listed(spent_from(&a, 3), &immature(101), &[]),
            false,
        ),
        (
            "two coins in one transaction, one unspent at vout 1, one spent",
            with_listed(
                spent_from(&a, 3),
                &[(pair.clone(), Receive), spend_pair],
                &[second_of_pair],
            ),
            true,
        ),
        (
            "a coin paid by an unlisted transaction, not unspent",
            with_tx(spent_from(&a, 3), ancestor),
            false,
        ),
    ];
    for (case, history, exact) in cases {
        assert_eq!(graph(history, true).signed_inputs_exact(), exact, "{case}");
    }
    // The node's answer for a coin the history does not settle, as the engine asks it for dust.
    let asked = |answer: bool| TxGraph {
        chain_unspent: HashMap::from([((second.txid, 0), answer)]),
        ..graph(with_listed(spent_from(&a, 3), &received[1..], &[]), true)
    };
    assert!(asked(true).signed_inputs_exact());
    assert!(!asked(false).signed_inputs_exact());
}

#[test]
fn a_wallet_used_past_the_derived_range_makes_every_count_a_floor() {
    let a = wpkh(1);
    let past = |history: WalletHistory| WalletHistory {
        used_past_derived_range: true,
        ..history
    };
    assert!(graph(spent_from(&a, 3), true).signed_inputs_exact());
    assert!(!graph(past(spent_from(&a, 3)), true).signed_inputs_exact());
    // The cuts still raise, each as a floor.
    for (coins, severity) in [(32, Severity::Medium), (43, Severity::High)] {
        let (findings, warnings) = many_signed(&graph(past(spent_from(&a, coins)), true));
        let all: Vec<&Finding> = findings.iter().chain(&warnings).collect();
        assert_eq!(all.len(), 1, "{coins}: {all:?}");
        assert_eq!(all[0].severity, severity, "{coins}");
        assert!(
            all[0]
                .description
                .contains(&format!(" has at least {coins} coins ")),
            "{all:?}"
        );
        let details = all[0].details.as_ref().expect("details");
        assert_eq!(details["signed_inputs_at_least"], true, "{details}");
    }
}

#[test]
fn only_the_wallets_addresses_count_and_each_coin_once() {
    let (a, b) = (wpkh(1), wpkh(2));
    // A stranger's coin, spent, and second spends of the first two coins, as replacements
    // the history kept with them: 6 spending transactions, 5 coins.
    let (theirs, their_spend) = (txid(70_000), txid(70_001));
    let (again, again_too) = (txid(80_000), txid(80_001));
    // Two coins at the address in one transaction, both spent by one transaction.
    let (pair, both) = (txid(85_000), txid(85_001));
    let two_coins = DecodedTransaction {
        vout: [0, 1]
            .map(|n| TxOutput {
                n,
                ..tx(pair, vec![], &a).vout[0].clone()
            })
            .to_vec(),
        ..tx(pair, vec![coinbase()], &a)
    };
    let spend_both = tx(
        both,
        vec![
            spending(pair),
            TxInputRef {
                previous_vout: 1,
                ..spending(pair)
            },
        ],
        &b,
    );
    let mixed = [
        tx(theirs, vec![coinbase()], &b),
        tx(their_spend, vec![spending(theirs)], &a),
        tx(again, vec![spending(txid(1))], &b),
        tx(again_too, vec![spending(txid(2))], &b),
        two_coins,
        spend_both,
    ]
    .into_iter()
    .fold(spent_from(&a, 3), with_tx);
    let g = graph(mixed, true);
    let counts: Vec<(Addr, usize)> = g
        .signed_inputs()
        .into_iter()
        .map(|(address, signed)| (address.clone(), signed.count()))
        .collect();
    assert_eq!(counts, vec![(a, 5)]);
}

fn pkh(seed: u8) -> Addr {
    parse(ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(
        [seed; 20],
    )))
}

fn sh(seed: u8) -> Addr {
    parse(ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(
        [seed; 20],
    )))
}

/// Why it matters, as the description ends.
const WHY: &str = ": each signature is one more sample for anyone trying to recover a key from a \
     flaw in the device or app that signed";

/// What the count measures, as every correction opens.
const MEASURE: &str = "Each coin spent from this address was normally signed, and each signature \
     made under one key is one more sample for anyone trying to recover that key from a flaw in \
     the device or app that signed. If the signer gives away 8 bits of the secret number each \
     signature uses, 32 signatures are enough in theory; if 6 bits, 43. Published attacks on a \
     6-bit flaw recovered keys from about 52, and a worse flaw needs fewer.";

const DEFAULT_CUTS: &str = "Stealth's cuts, a warning from 32 coins spent and a finding from 43, \
     are its own choice, taken from those counts: 256 divided by the bits given away.";

/// Why the user cannot rule it out, what the count does not show, and what follows.
const RULE_OUT: &str = "A sound signer gives away nothing at any count, but such flaws have come \
     to light only after the signatures were on the chain, sometimes years later, and Stealth \
     cannot tell which device or app signed. This count alone does not show that a key has \
     leaked. The fewer signatures a key has made, the less any flaw, known or not yet found, can \
     cost; an address used once is never in this position.";

const MOVE: &str = "move every coin of the account this address belongs to, not only those at \
     it, to addresses whose keys have not signed before: a wallet with a new seed if you can, or at \
     least another account of the same seed, as a leaked key can expose the other addresses of its \
     account. A different script type alone is not enough when it comes from the same key.";

const RECEIVE_STOP: &str = "stop receiving at it, and if your wallet sends change back to it, set \
     it to send change to a fresh address.";

const CHANGE_STOP: &str = "it is one of your wallet's change addresses, so if your wallet sends \
     change to it again and again, use a wallet or setting that sends each change output to a \
     fresh address.";

const UPDATE: &str = "If the device or app that signed has a known signing flaw, update it";

/// At the warning level the cheap step leads, and the move is for a flawed signer.
fn warning_correction(stop: &str) -> String {
    format!(
        "Stop reusing this address: {stop} {UPDATE} before signing again. If it has, or later \
         turns out to have, such a flaw, {MOVE}"
    )
}

/// At the finding level the move comes first.
fn finding_correction(stop: &str) -> String {
    format!(
        "First, {MOVE} {UPDATE} before signing that move. Then stop reusing this address: {stop}"
    )
}

#[test]
fn the_warning_leads_with_stopping_the_reuse_and_the_finding_with_the_move() {
    let a = wpkh(1);
    let internal = |history: WalletHistory| WalletHistory {
        internal_addresses: HashSet::from([a.clone()]),
        ..history
    };
    for (history, expected) in [
        (spent_from(&a, 32), warning_correction(RECEIVE_STOP)),
        (
            internal(spent_from(&a, 32)),
            warning_correction(CHANGE_STOP),
        ),
        (spent_from(&a, 43), finding_correction(RECEIVE_STOP)),
        (
            internal(spent_from(&a, 43)),
            finding_correction(CHANGE_STOP),
        ),
    ] {
        let (findings, warnings) = many_signed(&graph(history, true));
        let all: Vec<&Finding> = findings.iter().chain(&warnings).collect();
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(
            all[0].correction.as_deref(),
            Some(format!("{MEASURE} {DEFAULT_CUTS} {RULE_OUT} {expected}").as_str())
        );
    }
}

/// The findings and the warnings about many signed inputs in a run over `graph`.
fn many_signed(graph: &TxGraph) -> (Vec<Finding>, Vec<Finding>) {
    let report = graph.detect_all(&DetectorThresholds::default(), None, None);
    let of_type = |list: Vec<Finding>| -> Vec<Finding> {
        list.into_iter()
            .filter(|f| f.vulnerability_type == VulnerabilityType::ManySignedInputs)
            .collect()
    };
    (of_type(report.findings), of_type(report.warnings))
}

#[test]
fn the_warning_and_the_finding_start_at_their_cuts_and_say_a_floor() {
    let a = wpkh(1);
    let shown = a.assume_checked_ref().to_string();
    let one_key = "each one signed under the same key";
    // (coins, complete, severity and whether a finding, the count as the description says it)
    let cases = [
        (31, true, None, ""),
        (32, true, Some((Severity::Medium, false)), "32"),
        (42, true, Some((Severity::Medium, false)), "42"),
        (43, true, Some((Severity::High, true)), "43"),
        (31, false, None, ""),
        (32, false, Some((Severity::Medium, false)), "at least 32"),
        (42, false, Some((Severity::Medium, false)), "at least 42"),
        (43, false, Some((Severity::High, true)), "at least 43"),
    ];
    for (coins, complete, raised, count) in cases {
        let (findings, warnings) = many_signed(&graph(spent_from(&a, coins), complete));
        let all: Vec<&Finding> = findings.iter().chain(&warnings).collect();
        let Some((severity, found)) = raised else {
            assert!(all.is_empty(), "{coins}: {all:?}");
            continue;
        };
        assert_eq!(all.len(), 1, "{coins}: {all:?}");
        assert_eq!(findings.len(), usize::from(found), "{coins}: {all:?}");
        assert_eq!(all[0].severity, severity, "{coins}");
        assert_eq!(
            all[0].description,
            format!("Address {shown} (receive) has {count} coins spent from it, {one_key}{WHY}")
        );
        let details = all[0].details.as_ref().expect("details");
        assert_eq!(details["signed_inputs"], coins, "{details}");
        assert_eq!(details["signed_inputs_at_least"], !complete, "{details}");
    }
    // A floor of 43 in a history that lacks the parent of a payment to the address.
    let lacking = with_unloaded_parent(spent_from(&a, 43), &a);
    let (findings, _) = many_signed(&graph(lacking, true));
    assert!(
        findings[0].description.contains(" has at least 43 coins "),
        "{findings:?}"
    );
    // A floor of 32 in a history that lacks the spend of a coin paid to the address.
    let gone = coinbase_to(60_000, &a, 200);
    let short = with_listed(
        spent_from(&a, 32),
        &[(gone, WalletTxCategory::Receive)],
        &[],
    );
    let (_, warnings) = many_signed(&graph(short, true));
    assert!(
        warnings[0].description.contains(" has at least 32 coins "),
        "{warnings:?}"
    );
}

#[test]
fn the_finding_names_the_address_its_spends_and_the_cuts() {
    let spends: Vec<Txid> = (0..43).map(spend_txid).collect();
    let one_key = "each one signed under the same key";
    let several = "each spend normally signed with the address's key or keys";
    // One key is claimed only for a key hash address.
    for (address, script_type, keys) in [
        (wpkh(1), "p2wpkh", one_key),
        (pkh(1), "p2pkh", one_key),
        (sh(1), "p2sh", several),
        (tr(1), "p2tr", several),
    ] {
        let (findings, _) = many_signed(&graph(spent_from(&address, 43), true));
        let shown = address.assume_checked_ref().to_string();
        assert_eq!(
            findings[0].description,
            format!("Address {shown} (receive) has 43 coins spent from it, {keys}{WHY}")
        );
        assert_eq!(
            findings[0].details,
            Some(json!({
                "address": shown,
                "role": "receive",
                "script_type": script_type,
                "one_key": keys == one_key,
                "signed_inputs": 43,
                "signed_inputs_at_least": false,
                "spend_txids": spends,
                "warning_from": 32,
                "finding_from": 43,
            }))
        );
        assert_eq!(
            findings[0].correction.as_deref(),
            Some(
                format!(
                    "{MEASURE} {DEFAULT_CUTS} {RULE_OUT} {}",
                    finding_correction(RECEIVE_STOP)
                )
                .as_str()
            )
        );
    }
    // A change address says so.
    let a = wpkh(1);
    let internal = WalletHistory {
        internal_addresses: HashSet::from([a.clone()]),
        ..spent_from(&a, 43)
    };
    let (findings, _) = many_signed(&graph(internal, true));
    assert!(
        findings[0].description.contains(" (change) has 43 coins "),
        "{findings:?}"
    );
    let details = findings[0].details.as_ref().expect("details");
    assert_eq!(details["role"], "change", "{details}");
    // The user does not choose a change address, and coins from others may have reached it.
    assert_eq!(
        findings[0].correction.as_deref(),
        Some(
            format!(
                "{MEASURE} {DEFAULT_CUTS} {RULE_OUT} {}",
                finding_correction(CHANGE_STOP)
            )
            .as_str()
        )
    );
}

#[test]
fn each_address_gets_its_own_warning_or_finding_in_address_order() {
    let (a, b, c) = (wpkh(1), wpkh(2), wpkh(3));
    let history = spent_from_coins(&[(&a, 0..43), (&b, 100..132), (&c, 200..260)]);
    let (findings, warnings) = many_signed(&graph(history, true));
    let addresses = |list: &[Finding]| -> Vec<String> {
        list.iter()
            .map(|f| f.details.as_ref().expect("details")["address"].to_string())
            .collect()
    };
    let shown = |x: &Addr| format!("{:?}", x.assume_checked_ref().to_string());
    let mut expected = vec![shown(&a), shown(&c)];
    expected.sort();
    assert_eq!(addresses(&findings), expected);
    assert_eq!(addresses(&warnings), vec![shown(&b)]);
}

#[test]
fn the_detector_reads_its_cuts_from_the_thresholds() {
    let a = wpkh(1);
    let thresholds = DetectorThresholds {
        many_signed_warning_min: 2,
        many_signed_finding_min: 4,
        ..DetectorThresholds::default()
    };
    // (coins, severity and whether a finding)
    for (coins, raised) in [
        (1, None),
        (2, Some((Severity::Medium, false))),
        (3, Some((Severity::Medium, false))),
        (4, Some((Severity::High, true))),
    ] {
        let report = graph(spent_from(&a, coins), true).detect_all(&thresholds, None, None);
        let of_type = |list: &[Finding]| -> Vec<Finding> {
            list.iter()
                .filter(|f| f.vulnerability_type == VulnerabilityType::ManySignedInputs)
                .cloned()
                .collect()
        };
        let (findings, warnings) = (of_type(&report.findings), of_type(&report.warnings));
        let all: Vec<&Finding> = findings.iter().chain(&warnings).collect();
        let Some((severity, found)) = raised else {
            assert!(all.is_empty(), "{coins}: {all:?}");
            continue;
        };
        assert_eq!(all.len(), 1, "{coins}: {all:?}");
        assert_eq!(findings.len(), usize::from(found), "{coins}: {all:?}");
        assert_eq!(all[0].severity, severity, "{coins}");
        let details = all[0].details.as_ref().expect("details");
        assert_eq!(details["warning_from"], 2, "{details}");
        assert_eq!(details["finding_from"], 4, "{details}");
        // Other cuts are not Stealth's, and the reason for its own does not hold for them.
        let correction = all[0].correction.as_deref().unwrap_or_default();
        assert!(
            correction.starts_with(&format!(
                "{MEASURE} The cuts here are a warning from 2 coins spent and a finding from 4. \
                 {RULE_OUT} "
            )),
            "{correction}"
        );
    }
}
