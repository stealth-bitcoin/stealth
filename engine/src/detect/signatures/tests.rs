//! Unit tests for the count of inputs signed at one address, against an in-memory history.

use std::collections::{HashMap, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::Hash;
use bitcoin::{
    Address, Amount, Network, ScriptBuf, Txid, WPubkeyHash, WitnessProgram, WitnessVersion,
};

use crate::gateway::{
    DecodedTransaction, DescriptorType, TxInputRef, TxOutput, Utxo, WalletHistory,
    WalletTxCategory, WalletTxEntry,
};
use crate::graph::TxGraph;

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
    let stranger = wpkh(200);
    let (wallet_txs, transactions): (Vec<_>, Vec<_>) = (0..count)
        .map(|i| {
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
        derived_addresses: HashSet::from([address.clone()]),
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
