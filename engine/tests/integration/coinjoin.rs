use crate::common::*;

// ─── CoinJoin rounds ───────────────────────────────────────────────────────

const DENOMINATION: u64 = 1_000_000;

/// The only unspent coin of `wallet` at `addr`, as a raw-tx input.
fn input_at(wallet: &corepc_node::Client, addr: &Address) -> Input {
    let text = addr.to_string();
    let utxos = wallet.list_unspent().unwrap();
    let u = utxos
        .0
        .iter()
        .find(|u| u.address == text)
        .expect("coin at address");
    Input {
        txid: u.txid.parse().unwrap(),
        vout: u.vout as u64,
        sequence: None,
    }
}

/// Findings of `vtype` about `txid`.
fn about(
    report: &stealth_engine::Report,
    vtype: VulnerabilityType,
    key: &str,
    txid: &Txid,
) -> Vec<stealth_engine::Finding> {
    report
        .findings
        .iter()
        .chain(&report.warnings)
        .filter(|f| f.vulnerability_type == vtype)
        .filter(|f| {
            f.details
                .as_ref()
                .is_some_and(|d| d[key] == txid.to_string())
        })
        .cloned()
        .collect()
}

#[test]
fn a_coinjoin_round_is_no_merge_of_the_participants_coins() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);

    // Alice brings two coins from two addresses; bob, carol and dave one each, bob's at a
    // Taproot address so the round mixes script types.
    let names = ["alice", "bob", "carol", "dave"];
    let wallets: Vec<_> = names
        .iter()
        .map(|n| node.create_wallet(n).unwrap())
        .collect();
    let mut coins = Vec::new();
    for (i, sats) in [
        (0, 600_000),
        (0, 409_000),
        (1, 1_500_000),
        (2, 1_200_000),
        (3, 1_100_000),
    ] {
        let addr = if i == 1 {
            wallets[i]
                .new_address_with_type(AddressType::Bech32m)
                .unwrap()
        } else {
            wallets[i].new_address().unwrap()
        };
        node.client
            .send_to_address(&addr, Amount::from_sat(sats))
            .unwrap();
        coins.push((i, addr));
    }
    mine(&node, 1, &da);

    // One equal output each, then each one's change; alice keeps 6,000 sats of change.
    let inputs: Vec<Input> = coins
        .iter()
        .map(|(i, a)| input_at(&wallets[*i], a))
        .collect();
    let mut outputs: Vec<Output> = wallets
        .iter()
        .map(|w| Output::new(w.new_address().unwrap(), Amount::from_sat(DENOMINATION)))
        .collect();
    let alice_change = wallets[0].new_address().unwrap();
    outputs.push(Output::new(alice_change.clone(), Amount::from_sat(6_000)));
    for (w, sats) in wallets[1..].iter().zip([497_000, 197_000, 97_000]) {
        outputs.push(Output::new(
            w.new_address().unwrap(),
            Amount::from_sat(sats),
        ));
    }
    let raw = wallets[0]
        .create_raw_transaction(&inputs, &outputs)
        .unwrap();
    let mut tx = raw.transaction().unwrap();
    for w in &wallets {
        tx = w
            .sign_raw_transaction_with_wallet(&tx)
            .unwrap()
            .into_model()
            .unwrap()
            .tx;
    }
    let round = tx.compute_txid();
    wallets[0].send_raw_transaction(&tx).unwrap();
    mine(&node, 1, &da);

    // Alice later spends that change with a larger coin of hers.
    let big = wallets[0].new_address().unwrap();
    node.client
        .send_to_address(&big, Amount::from_sat(200_000))
        .unwrap();
    mine(&node, 1, &da);
    let merge = wallets[0]
        .create_raw_transaction(
            &[
                input_at(&wallets[0], &alice_change),
                input_at(&wallets[0], &big),
            ],
            &[Output::new(da.clone(), Amount::from_sat(196_000))],
        )
        .unwrap()
        .transaction()
        .unwrap();
    let signed = wallets[0].sign_raw_transaction_with_wallet(&merge).unwrap();
    wallets[0]
        .send_raw_transaction(&signed.into_model().unwrap().tx)
        .unwrap();
    mine(&node, 1, &da);

    // An output limit the round's eight outputs fit, so only the round skip keeps
    // consolidation quiet.
    let thresholds = stealth_engine::config::DetectorThresholds {
        consolidation_max_outputs: 8,
        ..Default::default()
    };
    let history = gateway_for(&node).scan_wallet("alice").unwrap();
    let report = TxGraph::from_wallet_history(history).detect_all(&thresholds, None, None);
    for vtype in [
        VulnerabilityType::Cioh,
        VulnerabilityType::ClusterMerge,
        VulnerabilityType::Consolidation,
        VulnerabilityType::ScriptTypeMixing,
        VulnerabilityType::UnnecessaryInput,
    ] {
        let found = about(&report, vtype, "txid", &round);
        assert!(found.is_empty(), "{vtype}: {found:?}");
    }

    // Only alice's 6,000-sat output (output 4) is change, and its merge is toxic.
    let change = about(&report, VulnerabilityType::ChangeDetection, "txid", &round);
    assert_eq!(change.len(), 1, "{change:?}");
    let reasons = change[0].details.as_ref().expect("details")["reasons"].clone();
    assert_eq!(reasons.as_array().map(Vec::len), Some(2), "{reasons}");
    assert!(
        reasons[0]
            .as_str()
            .is_some_and(|r| r.contains("output 4 (6000 sats)")),
        "{reasons}"
    );
    // Alice's two coins paid for that change together, so it ties their addresses.
    let tied = change[0].details.as_ref().expect("details")["tied_addresses"].clone();
    let mut expected = vec![coins[0].1.to_string(), coins[1].1.to_string()];
    let mut got: Vec<String> = tied
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a.as_str().map(String::from))
        .collect();
    expected.sort();
    got.sort();
    assert_eq!(got, expected, "{tied}");

    let toxic = about(
        &report,
        VulnerabilityType::ToxicChange,
        "source_txid",
        &round,
    );
    assert_eq!(toxic.len(), 1, "{toxic:?}");
    assert_eq!(
        toxic[0].details.as_ref().expect("details")["change_vout"],
        4
    );
}
