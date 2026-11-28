use crate::common::*;

// ─── PayJoin: the user's role ──────────────────────────────────────────────

/// Findings of `vtype` in `wallet`'s report.
fn of(report: &stealth_engine::Report, vtype: VulnerabilityType) -> Vec<stealth_engine::Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.vulnerability_type == vtype)
        .cloned()
        .collect()
}

/// The correction of the address reuse finding about `address`.
fn reuse_correction(report: &stealth_engine::Report, address: &Address) -> String {
    let reuse: Vec<_> = of(report, VulnerabilityType::AddressReuse)
        .into_iter()
        .filter(|f| {
            f.details
                .as_ref()
                .is_some_and(|d| d["address"] == address.to_string())
        })
        .collect();
    assert_eq!(reuse.len(), 1, "{:?}", report.findings);
    reuse[0].correction.clone().unwrap_or_default()
}

/// `sender` pays `receiver` 100,000 sats as a PayJoin at `at`, and `receiver` adds the
/// 50,000-sat coin it holds at `at`.
fn receive_payjoin(
    node: &Node,
    receiver: &corepc_node::Client,
    sender: &corepc_node::Client,
    at: &Address,
) {
    let mut coins = fund_coins_at(node, receiver, vec![at.clone()], 50_000);
    coins.extend(fund_coins(node, sender, 1, 1_000_000));
    spend(
        node,
        &[receiver, sender],
        &coins,
        &[
            Output::new(at.clone(), Amount::from_sat(150_000)),
            Output::new(sender.new_address().unwrap(), Amount::from_sat(890_000)),
        ],
    );
}

#[test]
fn a_payjoin_receiver_keeps_the_finding_explained_and_a_payer_keeps_the_change_leak() {
    let node = node();
    let da = node.client.new_address().unwrap();
    mine(&node, 110, &da);
    let [alice, bob, carol, dave] =
        ["alice", "bob", "carol", "dave"].map(|n| node.create_wallet(n).unwrap());

    // Bob pays alice 100,000 sats as a PayJoin; alice adds the 50,000-sat coin she holds at
    // the address she is paid at. Bob's input may be a coin of hers the scan does not know,
    // so the change finding stays, lowered, and says what it is if that input is not hers.
    let at = alice.new_address().unwrap();
    receive_payjoin(&node, &alice, &bob, &at);
    let gateway = gateway_for(&node);
    let report = scan_wallet(&gateway, "alice");
    let change = of(&report, VulnerabilityType::ChangeDetection);
    assert_eq!(change.len(), 1, "{change:?}");
    assert_eq!(
        change[0].severity,
        stealth_engine::Severity::Low,
        "{change:?}"
    );
    let reasons = change[0].details.as_ref().expect("details")["reasons"].to_string();
    assert!(
        reasons.contains("this is a PayJoin you received and your output is the payment"),
        "{reasons}"
    );
    let correction = reuse_correction(&report, &at);
    assert!(
        correction.starts_with("Your own spends sent change to this address"),
        "{correction}"
    );
    assert!(
        correction.contains("that was a PayJoin you received here, not change: receive each PayJoin at a fresh address"),
        "{correction}"
    );

    // Carol pays dave 100,000 sats as a PayJoin from a 1,000,000-sat coin, dave adds a
    // 50,000-sat coin, and carol's change goes back to the address she spent from.
    let spent_from = carol.new_address().unwrap();
    let mut coins = fund_coins_at(&node, &carol, vec![spent_from.clone()], 1_000_000);
    coins.extend(fund_coins(&node, &dave, 1, 50_000));
    spend(
        &node,
        &[&carol, &dave],
        &coins,
        &[
            Output::new(dave.new_address().unwrap(), Amount::from_sat(150_000)),
            Output::new(spent_from.clone(), Amount::from_sat(890_000)),
        ],
    );
    let report = scan_wallet(&gateway, "carol");
    let change = of(&report, VulnerabilityType::ChangeDetection);
    assert_eq!(change.len(), 1, "{change:?}");
    let reasons = change[0].details.as_ref().expect("details")["reasons"].to_string();
    assert!(
        reasons.contains("Change went back to an input address (output 1, 890000 sats)"),
        "{reasons}"
    );
    let correction = reuse_correction(&report, &spent_from);
    assert!(
        correction.starts_with("Your own spends sent change to this address"),
        "{correction}"
    );
    assert!(!correction.contains("PayJoin"), "{correction}");
}
