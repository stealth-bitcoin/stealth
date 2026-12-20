use crate::common::*;
use stealth_engine::engine::HistoryLimit;

// ─── 1. Address Reuse ───────────────────────────────────────────────────────

#[test]
fn detect_address_reuse() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);

    let alice = node.create_wallet("alice").unwrap();
    let bob = node.create_wallet("bob").unwrap();
    let ba = bob.new_address().unwrap();
    node.client.send_to_address(&ba, Amount::ONE_BTC).unwrap();
    mine(&node, 1, &da);

    // Reuse the same alice address twice
    let reused = alice.new_address().unwrap();
    bob.send_to_address(&reused, Amount::from_sat(1_000_000))
        .unwrap();
    bob.send_to_address(&reused, Amount::from_sat(2_000_000))
        .unwrap();
    mine(&node, 1, &da);

    let gateway = gateway_for(&node);
    let report = scan_wallet(&gateway, "alice");
    assert!(has_finding(&report, VulnerabilityType::AddressReuse));
    let reuse = reuse_correction(&report, &reused);
    assert!(
        reuse.starts_with("Generate a fresh address for every payment received."),
        "{reuse}"
    );
}

fn reuse_correction(report: &stealth_engine::Report, address: &Address) -> String {
    let address = address.to_string();
    let found: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.vulnerability_type == VulnerabilityType::AddressReuse)
        .filter(|f| f.details.as_ref().unwrap()["address"] == address.as_str())
        .collect();
    assert_eq!(found.len(), 1, "{:?}", report.findings);
    found[0].correction.clone().unwrap()
}

#[test]
fn reuse_from_change_back_to_the_input_address_says_so() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);
    let alice = node.create_wallet("alice").unwrap();
    let funded = alice.new_address().unwrap();
    let reused = pay_with_change_back_to_input(&node, &alice, funded);

    let report = scan_wallet(&gateway_for(&node), "alice");
    let reuse = reuse_correction(&report, &reused);
    assert!(
        reuse.starts_with(
            "Your own spends sent change to this address: send change to a fresh \
             change address instead, as wallets do by default."
        ),
        "{reuse}"
    );
    assert!(
        reuse.contains("Generate a fresh address for every payment received."),
        "{reuse}"
    );
}

/// Alice spends every coin she holds in one transaction to `outputs`.
fn spend_all(alice: &corepc_node::Client, outputs: impl Fn(u64) -> Vec<Output>) {
    let coins = alice.list_unspent().unwrap().0;
    let inputs: Vec<Input> = coins
        .iter()
        .map(|u| Input {
            txid: u.txid.parse().unwrap(),
            vout: u.vout as u64,
            sequence: None,
        })
        .collect();
    let total: u64 = coins.iter().map(|u| (u.amount * 1e8).round() as u64).sum();
    let raw = alice
        .create_raw_transaction(&inputs, &outputs(total - 10_000))
        .unwrap();
    let signed = alice
        .sign_raw_transaction_with_wallet(&raw.transaction().unwrap())
        .unwrap();
    alice
        .send_raw_transaction(&signed.into_model().unwrap().tx)
        .unwrap();
}

#[test]
fn a_self_consolidation_into_a_reused_address_keeps_the_plain_correction() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);
    let alice = node.create_wallet("alice").unwrap();
    let (a, b) = (alice.new_address().unwrap(), alice.new_address().unwrap());
    node.client.send_to_address(&a, Amount::ONE_BTC).unwrap();
    node.client.send_to_address(&b, Amount::ONE_BTC).unwrap();
    mine(&node, 1, &da);
    spend_all(&alice, |sats| {
        vec![Output::new(a.clone(), Amount::from_sat(sats))]
    });
    mine(&node, 1, &da);

    let report = scan_wallet(&gateway_for(&node), "alice");
    let reuse = reuse_correction(&report, &a);
    assert!(
        reuse.starts_with("Generate a fresh address for every payment received."),
        "{reuse}"
    );
}

#[test]
fn reuse_by_payments_later_spent_to_a_fresh_change_address_keeps_the_plain_correction() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);
    let alice = node.create_wallet("alice").unwrap();
    let bob = node.create_wallet("bob").unwrap();
    let reused = alice.new_address().unwrap();
    node.client
        .send_to_address(&reused, Amount::ONE_BTC)
        .unwrap();
    node.client
        .send_to_address(&reused, Amount::ONE_BTC)
        .unwrap();
    mine(&node, 1, &da);
    let (payee, change) = (bob.new_address().unwrap(), alice.new_address().unwrap());
    spend_all(&alice, |sats| {
        vec![
            Output::new(payee.clone(), Amount::from_sat(30_000_000)),
            Output::new(change.clone(), Amount::from_sat(sats - 30_000_000)),
        ]
    });
    mine(&node, 1, &da);

    let report = scan_wallet(&gateway_for(&node), "alice");
    let reuse = reuse_correction(&report, &reused);
    assert!(
        reuse.starts_with("Generate a fresh address for every payment received."),
        "{reuse}"
    );
}

#[test]
fn change_from_another_address_landing_on_a_used_one_says_so() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);
    let alice = node.create_wallet("alice").unwrap();
    let bob = node.create_wallet("bob").unwrap();
    let (used, other) = (alice.new_address().unwrap(), alice.new_address().unwrap());
    node.client.send_to_address(&used, Amount::ONE_BTC).unwrap();
    mine(&node, 1, &da);
    let coin_at_used = alice.list_unspent().unwrap().0.remove(0);
    node.client
        .send_to_address(&other, Amount::ONE_BTC)
        .unwrap();
    mine(&node, 1, &da);
    let coin = alice
        .list_unspent()
        .unwrap()
        .0
        .into_iter()
        .find(|u| u.txid != coin_at_used.txid)
        .unwrap();
    let raw = alice
        .create_raw_transaction(
            &[Input {
                txid: coin.txid.parse().unwrap(),
                vout: coin.vout as u64,
                sequence: None,
            }],
            &[
                Output::new(bob.new_address().unwrap(), Amount::from_sat(30_000_000)),
                Output::new(used.clone(), Amount::from_sat(69_990_000)),
            ],
        )
        .unwrap();
    let signed = alice
        .sign_raw_transaction_with_wallet(&raw.transaction().unwrap())
        .unwrap();
    alice
        .send_raw_transaction(&signed.into_model().unwrap().tx)
        .unwrap();
    mine(&node, 1, &da);

    let report = scan_wallet(&gateway_for(&node), "alice");
    let reuse = reuse_correction(&report, &used);
    assert!(
        reuse.starts_with("Your own spends sent change to this address"),
        "{reuse}"
    );
}

#[test]
fn change_to_a_fresh_address_paid_again_later_keeps_the_plain_correction() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);
    let alice = node.create_wallet("alice").unwrap();
    let bob = node.create_wallet("bob").unwrap();
    let funded = alice.new_address().unwrap();
    node.client
        .send_to_address(&funded, Amount::ONE_BTC)
        .unwrap();
    mine(&node, 1, &da);
    let fresh = alice.new_address().unwrap();
    let payee = bob.new_address().unwrap();
    spend_all(&alice, |sats| {
        vec![
            Output::new(payee.clone(), Amount::from_sat(30_000_000)),
            Output::new(fresh.clone(), Amount::from_sat(sats - 30_000_000)),
        ]
    });
    mine(&node, 1, &da);
    node.client
        .send_to_address(&fresh, Amount::ONE_BTC)
        .unwrap();
    mine(&node, 1, &da);

    let report = scan_wallet(&gateway_for(&node), "alice");
    let reuse = reuse_correction(&report, &fresh);
    assert!(
        reuse.starts_with("Generate a fresh address for every payment received."),
        "{reuse}"
    );
}

/// The details of the reuse finding of a scan of alice's wpkh account.
fn reuse_details(gateway: &BitcoinCoreRpc, alice: &corepc_node::Client) -> serde_json::Value {
    reuse_details_with(gateway, alice, EngineSettings::default())
}

fn reuse_details_with(
    gateway: &BitcoinCoreRpc,
    alice: &corepc_node::Client,
    settings: EngineSettings,
) -> serde_json::Value {
    let report = AnalysisEngine::new(gateway, settings)
        .analyze(ScanTarget::Descriptors(wpkh_account(alice)))
        .expect("scan");
    report
        .findings
        .into_iter()
        .find(|f| f.vulnerability_type == VulnerabilityType::AddressReuse)
        .and_then(|f| f.details)
        .expect("address reuse details")
}

#[test]
fn coins_spent_through_a_chain_of_own_transfers_are_counted() {
    let node = node();
    let (alice, _) = own_transfer_chain(&node, 3);
    let details = reuse_details(&gateway_for(&node), &alice);
    assert_eq!(details["signed_inputs"], 3, "{details}");
    assert_eq!(details["signed_inputs_at_least"], false, "{details}");
}

#[test]
fn a_chain_of_own_transfers_longer_than_the_cap_leaves_a_floor() {
    let node = node();
    let (alice, _) = own_transfer_chain(&node, 4);
    let capped = EngineSettings {
        history_limit: HistoryLimit {
            max_own_transfers: Some(1),
            ..HistoryLimit::default()
        },
        ..EngineSettings::default()
    };
    let details = reuse_details_with(&gateway_for(&node), &alice, capped);
    // The count is a floor here: the spend of the coins lies past the cap.
    assert_eq!(details["signed_inputs"], 0, "{details}");
    assert_eq!(details["signed_inputs_at_least"], true, "{details}");
}

/// Alice's three coins at one address: an own transfer spends two of them to a change
/// address past the range the scan derives, the coin moves once more, then pays bob with the
/// third. Past the ancestor depth the walk follows only transactions that pay a derived
/// address, so the transfer that spent the two coins is left out of the history, as on a
/// wallet whose change moved through over a thousand own transfers before a payment.
#[test]
fn coins_spent_by_a_transfer_past_the_derived_range_leave_a_floor() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);
    let alice = node.create_wallet("alice").unwrap();
    let bob = node.create_wallet("bob").unwrap();
    let reused = alice.new_address().unwrap();
    let mut inputs = fund_coins_at(&node, &alice, vec![reused; 3], 1_000_000);
    let third = inputs.remove(2);
    // Change indices 0 and 1 lie in a range ending at 1; the transfers pay 2 and 3.
    let change: Vec<Address> = (0..4).map(|_| change_address(&alice)).collect();
    merge_into(&node, &[&alice], &inputs, change[2].clone(), 2_000_000);
    let transfer = only_coin_at(&alice, &change[2]);
    merge_into(&node, &[&alice], &[transfer], change[3].clone(), 1_990_000);
    let last = only_coin_at(&alice, &change[3]);
    let payment = [Output::new(
        bob.new_address().unwrap(),
        Amount::from_sat(2_950_000),
    )];
    spend(&node, &[&alice], &[last, third], &payment);

    let short = EngineSettings {
        config: stealth_engine::config::AnalysisConfig {
            derivation_range_end: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let gateway = gateway_for(&node).with_max_ancestor_depth(1);
    let details = reuse_details_with(&gateway, &alice, short);
    assert_eq!(details["signed_inputs"], 1, "{details}");
    assert_eq!(details["signed_inputs_at_least"], true, "{details}");
    // With the default range and depth the history holds the transfer: all three, exact.
    let details = reuse_details(&gateway_for(&node), &alice);
    assert_eq!(details["signed_inputs"], 3, "{details}");
    assert_eq!(details["signed_inputs_at_least"], false, "{details}");
}

/// A mining wallet paid three coinbases at one address: one spent, one unspent, and one at
/// exactly 100 confirmations, which Core's wallet leaves out of its unspent set until the
/// next block. Two payments to the address, still unspent, make it a reused one (Core does
/// not list a coinbase as a receipt).
#[test]
fn a_coinbase_one_block_short_of_the_unspent_set_keeps_the_count_exact() {
    let node = node();
    let da = node.client.new_address().unwrap();
    let alice = node.create_wallet("alice").unwrap();
    let bob = node.create_wallet("bob").unwrap();
    let miner = alice.new_address().unwrap();
    mine(&node, 2, &miner);
    mine(&node, 100, &da);
    let oldest = alice
        .list_unspent()
        .unwrap()
        .0
        .into_iter()
        .max_by_key(|u| u.confirmations)
        .unwrap();
    let input = Input {
        txid: oldest.txid.parse().unwrap(),
        vout: oldest.vout as u64,
        sequence: None,
    };
    let sats = (oldest.amount * 1e8).round() as u64;
    let payment = [Output::new(
        bob.new_address().unwrap(),
        Amount::from_sat(sats - 10_000),
    )];
    spend(&node, &[&alice], &[input], &payment);
    fund_coins_at(&node, &alice, vec![miner.clone(); 2], 1_000_000);
    mine(&node, 1, &miner);
    mine(&node, 99, &da);
    assert_eq!(alice.list_unspent().unwrap().0.len(), 3);

    let details = reuse_details(&gateway_for(&node), &alice);
    assert_eq!(details["signed_inputs"], 1, "{details}");
    assert_eq!(details["signed_inputs_at_least"], false, "{details}");
}

/// Alice's only coin at `address`, as an input.
fn only_coin_at(alice: &corepc_node::Client, address: &Address) -> Input {
    let coins: Vec<_> = alice
        .list_unspent()
        .unwrap()
        .0
        .into_iter()
        .filter(|u| u.address == address.to_string())
        .collect();
    assert_eq!(coins.len(), 1, "{coins:?}");
    Input {
        txid: coins[0].txid.parse().unwrap(),
        vout: coins[0].vout as u64,
        sequence: None,
    }
}

/// A coin at `address` of exactly `sats`, as an input.
fn coin_of(alice: &corepc_node::Client, address: &Address, sats: u64) -> Input {
    let coins: Vec<_> = alice
        .list_unspent()
        .unwrap()
        .0
        .into_iter()
        .filter(|u| u.address == address.to_string() && (u.amount * 1e8).round() as u64 == sats)
        .collect();
    assert_eq!(coins.len(), 1, "{coins:?}");
    Input {
        txid: coins[0].txid.parse().unwrap(),
        vout: coins[0].vout as u64,
        sequence: None,
    }
}

/// A change address funded by two coins from outside, and a third coin that reaches it from a
/// change address past the range the scan derives and leaves it to two more such addresses
/// before a payment spends it with the other two. The receipt of the third coin and its spend
/// both pay addresses the scan does not derive, so the history shows neither the coin nor its
/// spend: the wallet's use of addresses past the range is what says the count is short.
#[test]
fn a_coin_whose_receipt_and_spend_lie_past_the_derived_range_leaves_a_floor() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);
    let alice = node.create_wallet("alice").unwrap();
    let bob = node.create_wallet("bob").unwrap();
    // Change indices 0 and 1 lie in a range ending at 1; 2, 3 and 4 lie past it.
    let change: Vec<Address> = (0..5).map(|_| change_address(&alice)).collect();
    let reused = change[0].clone();
    let external = fund_coins_at(&node, &alice, vec![reused.clone(); 2], 1_000_000);
    let funds = fund_coins_at(&node, &alice, vec![alice.new_address().unwrap()], 1_000_000);
    let payment = [
        Output::new(bob.new_address().unwrap(), Amount::from_sat(400_000)),
        Output::new(change[2].clone(), Amount::from_sat(590_000)),
    ];
    spend(&node, &[&alice], &funds, &payment);
    let moved = coin_of(&alice, &change[2], 590_000);
    merge_into(&node, &[&alice], &[moved], reused.clone(), 590_000);
    let third = coin_of(&alice, &reused, 580_000);
    merge_into(&node, &[&alice], &[third], change[3].clone(), 580_000);
    let moved = coin_of(&alice, &change[3], 570_000);
    merge_into(&node, &[&alice], &[moved], change[4].clone(), 570_000);
    let last = coin_of(&alice, &change[4], 560_000);
    let inputs: Vec<Input> = [last].into_iter().chain(external).collect();
    let payment = [Output::new(
        bob.new_address().unwrap(),
        Amount::from_sat(2_500_000),
    )];
    spend(&node, &[&alice], &inputs, &payment);
    let short = EngineSettings {
        config: stealth_engine::config::AnalysisConfig {
            derivation_range_end: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let gateway = gateway_for(&node).with_max_ancestor_depth(1);
    let details = reuse_details_with(&gateway, &alice, short);
    assert_eq!(details["signed_inputs"], 2, "{details}");
    assert_eq!(details["signed_inputs_at_least"], true, "{details}");
    let details = reuse_details(&gateway_for(&node), &alice);
    assert_eq!(details["signed_inputs"], 3, "{details}");
    assert_eq!(details["signed_inputs_at_least"], false, "{details}");
}
