//! Unit tests for the sequence signal, against an in-memory wallet history.

use std::collections::{HashMap, HashSet};

use bitcoin::address::NetworkUnchecked;
use bitcoin::hashes::Hash;
use bitcoin::{Address, Amount, Network, ScriptBuf, Txid, WPubkeyHash};
use serde_json::{json, Value};

use crate::gateway::{
    DecodedTransaction, DescriptorType, TxInputRef, TxOutput, WalletHistory, WalletTxCategory,
    WalletTxEntry,
};
use crate::graph::TxGraph;

const OURS: u8 = 1;
const STRANGER: u8 = 2;

fn txid(n: u32) -> Txid {
    format!("{n:064x}").parse().expect("txid")
}

fn wpkh(seed: u8) -> Address<NetworkUnchecked> {
    let script = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([seed; 20]));
    Address::from_script(&script, Network::Regtest)
        .expect("address")
        .to_string()
        .parse()
        .expect("unchecked address")
}

fn tx(id: Txid, version: i32, vin: Vec<TxInputRef>, to: u8) -> DecodedTransaction {
    DecodedTransaction {
        txid: id,
        vin,
        vout: vec![TxOutput {
            n: 0,
            address: Some(wpkh(to)),
            value: Amount::from_sat(100_000),
            script_type: DescriptorType::P2wpkh,
        }],
        version,
        locktime: 0,
        vsize: 200,
        confirmations: 3,
    }
}

/// The details of the fingerprint of a wallet that made `sends`: the version of each, and the
/// owner and sequence of each of its inputs.
fn details(sends: &[(i32, &[(u8, u32)])]) -> Value {
    let mut transactions = HashMap::new();
    let mut wallet_txs = Vec::new();
    let mut next = 0;
    let mut new_txid = || {
        next += 1;
        txid(next)
    };
    for (version, inputs) in sends {
        let vin = inputs
            .iter()
            .map(|&(owner, sequence)| {
                let coin = new_txid();
                transactions.insert(coin, tx(coin, 2, vec![], owner));
                TxInputRef {
                    previous_txid: coin,
                    previous_vout: 0,
                    sequence,
                    coinbase: false,
                }
            })
            .collect();
        let send = new_txid();
        transactions.insert(send, tx(send, *version, vin, STRANGER));
        wallet_txs.push(WalletTxEntry {
            txid: send,
            address: None,
            category: WalletTxCategory::Send,
            amount: Amount::ZERO,
            confirmations: 3,
            blockheight: 100,
        });
    }
    let graph = TxGraph::from_wallet_history(WalletHistory {
        wallet_txs,
        utxos: vec![],
        transactions,
        internal_addresses: HashSet::new(),
        derived_addresses: HashSet::from([wpkh(OURS)]),
        ranged_addresses: HashSet::new(),
        left_out: Default::default(),
        used_past_derived_range: false,
    });
    let mut findings = Vec::new();
    graph.detect_behavioral_fingerprint(&mut findings);
    // The sends share an output count and a locktime, so there is a finding either way.
    assert_eq!(findings.len(), 1, "{findings:?}");
    findings.remove(0).details.expect("details")
}

/// The pattern the sequence signal adds, if any.
fn pattern(details: &Value) -> Option<&str> {
    let found: Vec<&str> = details["patterns"]
        .as_array()
        .expect("patterns")
        .iter()
        .filter_map(Value::as_str)
        .filter(|p| p.contains("equence value"))
        .collect();
    assert!(found.len() <= 1, "one sequence pattern at most: {found:?}");
    found.first().copied()
}

/// The details of three sends of `version`, each with one own input of `sequence`.
fn repeated(version: i32, sequence: u32) -> Value {
    let inputs = [(OURS, sequence)];
    details(&[(version, &inputs[..]); 3])
}

#[test]
fn final_inputs_never_signal_rbf() {
    let d = repeated(2, 0xffff_ffff);
    assert_eq!(
        d["sequences"],
        json!([{ "value": "0xffffffff", "class": "final", "inputs": 3 }])
    );
    assert_eq!(
        pattern(&d),
        Some(
            "RBF never enabled: 0% of inputs signal replace-by-fee. \
             Sequence values: 0xffffffff on 3 (final)."
        )
    );
}

#[test]
fn locktime_only_inputs_never_signal_rbf() {
    let d = repeated(2, 0xffff_fffe);
    assert_eq!(
        d["sequences"],
        json!([{ "value": "0xfffffffe", "class": "locktime_only", "inputs": 3 }])
    );
    assert_eq!(
        pattern(&d),
        Some(
            "RBF never enabled: 0% of inputs signal replace-by-fee. \
             Sequence values: 0xfffffffe on 3 (locktime only)."
        )
    );
}

#[test]
fn rbf_inputs_always_signal_rbf() {
    let d = repeated(2, 0xffff_fffd);
    assert_eq!(
        d["sequences"],
        json!([{ "value": "0xfffffffd", "class": "rbf", "inputs": 3 }])
    );
    assert_eq!(
        pattern(&d),
        Some(
            "RBF always enabled: 100% of inputs signal replace-by-fee. \
             Sequence values: 0xfffffffd on 3 (RBF)."
        )
    );
}

#[test]
fn a_repeated_timelock_is_named_and_signals_rbf_too() {
    // BIP-68 reads the version as unsigned, so a negative one is above 2.
    for version in [2, 3, -1] {
        let d = repeated(version, 1);
        assert_eq!(
            d["sequences"],
            json!([{ "value": "0x00000001", "class": "bip68_timelock", "inputs": 3 }])
        );
        assert_eq!(
            pattern(&d),
            Some(
                "Same unusual sequence value: all 3 inputs use 0x00000001 \
                 (BIP-68 timelock, which signals RBF too). The wallet repeats it in every spend."
            )
        );
    }
}

#[test]
fn a_low_sequence_is_no_timelock_before_version_2() {
    let d = repeated(1, 1);
    assert_eq!(
        d["sequences"],
        json!([{ "value": "0x00000001", "class": "other", "inputs": 3 }])
    );
}

#[test]
fn a_repeated_value_with_bit_31_set_is_other() {
    let d = repeated(2, 0x8000_0000);
    assert_eq!(
        d["sequences"],
        json!([{ "value": "0x80000000", "class": "other", "inputs": 3 }])
    );
    assert_eq!(
        pattern(&d),
        Some(
            "Same unusual sequence value: all 3 inputs use 0x80000000 (other). \
             The wallet repeats it in every spend."
        )
    );
}

#[test]
fn different_rbf_values_are_each_counted() {
    let d = details(&[
        (2, &[(OURS, 0xffff_fffd), (OURS, 0xffff_fffd)]),
        (2, &[(OURS, 1)]),
        (2, &[(OURS, 0xffff_fffd)]),
    ]);
    assert_eq!(
        d["sequences"],
        json!([
            { "value": "0x00000001", "class": "bip68_timelock", "inputs": 1 },
            { "value": "0xfffffffd", "class": "rbf", "inputs": 3 },
        ])
    );
    assert_eq!(
        pattern(&d),
        Some(
            "RBF always enabled: 100% of inputs signal replace-by-fee. Sequence values: \
             0x00000001 on 1 (BIP-68 timelock, which signals RBF too), 0xfffffffd on 3 (RBF)."
        )
    );
}

#[test]
fn a_mix_of_rbf_and_final_is_listed_but_is_no_habit() {
    let d = details(&[
        (2, &[(OURS, 0xffff_ffff)]),
        (2, &[(OURS, 0xffff_fffd)]),
        (2, &[(OURS, 0xffff_ffff)]),
    ]);
    assert_eq!(
        d["sequences"],
        json!([
            { "value": "0xfffffffd", "class": "rbf", "inputs": 1 },
            { "value": "0xffffffff", "class": "final", "inputs": 2 },
        ])
    );
    assert_eq!(pattern(&d), None);
}

#[test]
fn a_stranger_s_input_is_not_counted() {
    let d = details(&[
        (2, &[(OURS, 0xffff_fffd), (STRANGER, 0xffff_ffff)]),
        (2, &[(OURS, 0xffff_fffd)]),
        (2, &[(OURS, 0xffff_fffd)]),
    ]);
    assert_eq!(
        d["sequences"],
        json!([{ "value": "0xfffffffd", "class": "rbf", "inputs": 3 }])
    );
}
