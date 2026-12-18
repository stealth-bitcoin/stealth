//! Unit tests for the user's role in a transaction someone else also added inputs to.

use bitcoin::Txid;
use serde_json::json;

use crate::detect::coinjoin::tests::{reasons, run, wpkh, Addr, Chain};
use crate::graph::TxGraph;
use crate::types::{Finding, Severity, VulnerabilityType};

const CHANGE_BACK: &str = "Your own spends sent change to this address";
const RECEIVE_FRESH: &str = "receive each PayJoin at a fresh address";
/// The details key that lists the addresses of the other inputs of a possible PayJoin.
const OTHER_INPUTS: &str = "payjoin_other_input_addresses";

fn text(address: &Addr) -> String {
    address.assume_checked_ref().to_string()
}

/// The address reuse finding about `address`.
fn reuse_of(findings: &[Finding], address: &Addr) -> Finding {
    let about: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.details
                .as_ref()
                .is_some_and(|d| d["address"] == text(address))
        })
        .collect();
    assert_eq!(about.len(), 1, "{findings:?}");
    about[0].clone()
}

fn wallet(ours: &[&Addr]) -> Chain {
    Chain::new(ours)
}

fn correction(finding: &Finding) -> String {
    finding.correction.clone().unwrap_or_default()
}

/// The change reason a possible PayJoin received adds, for one input at `wpkh(201)` and
/// `outputs` outputs of the user's.
fn payjoin_reason(outputs: usize) -> String {
    format!(
        "If the input at {} is not yours, this is a PayJoin you received and {}, not change",
        text(&wpkh(201)),
        if outputs == 1 {
            "your output is the payment"
        } else {
            "your outputs are the payment"
        }
    )
}

/// The reuse advice a possible PayJoin received in `t` adds.
fn payjoin_advice(t: Txid) -> String {
    format!(
        "In TX {t}, if the input at {} is not yours, that was a PayJoin you received here, \
         not change: {RECEIVE_FRESH}",
        text(&wpkh(201))
    )
}

/// "if the input at `wpkh(201)` is not yours, TX `t` is a PayJoin you received".
fn if_not_yours(t: Txid) -> String {
    format!(
        "if the input at {} is not yours, TX {t} is a PayJoin you received",
        text(&wpkh(201))
    )
}

/// The user, at `wpkh(1)`, receives 100,000 sats as a PayJoin and adds the 50,000-sat coin
/// they hold at that same address; the sender's 300,000-sat coin is at `wpkh(201)`, their
/// change goes to `wpkh(202)` (output 0) and the user's 150,000 sats back to `wpkh(1)`
/// (output 1).
fn received_on_the_coins_address(c: &mut Chain) -> Txid {
    let user = c.coin(&wpkh(1), 50_000);
    let sender = c.coin(&wpkh(201), 300_000);
    c.spend(
        &[user, sender],
        &[(&wpkh(202), 199_000), (&wpkh(1), 150_000)],
    )
}

/// The change finding and the reuse correction for `wpkh(1)`.
fn change_and_reuse(graph: &TxGraph) -> (Vec<Finding>, String) {
    let change = run(graph, VulnerabilityType::ChangeDetection);
    let reuse = reuse_of(&run(graph, VulnerabilityType::AddressReuse), &wpkh(1));
    (change, correction(&reuse))
}

/// A possible PayJoin received keeps its change-back finding, lowered, with the condition,
/// and its reuse change-back line with the PayJoin advice.
fn assert_possibly_received(graph: &TxGraph, payjoin: Txid, back: (u32, u64), outputs: usize) {
    let (change, correction) = change_and_reuse(graph);
    assert_eq!(change.len(), 1, "{change:?}");
    assert_eq!(change[0].severity, Severity::Low, "{change:?}");
    let reasons = reasons(&change[0]);
    assert_eq!(
        reasons.first().cloned().unwrap_or_default(),
        format!(
            "Change went back to an input address (output {}, {} sats)",
            back.0, back.1
        )
    );
    assert_eq!(
        reasons.last().cloned().unwrap_or_default(),
        payjoin_reason(outputs)
    );
    assert_eq!(
        change[0].correction.as_deref(),
        Some(
            "If this was a PayJoin you received, the output is your payment and there is \
             nothing to fix. If those inputs are yours, this spend links them to your other \
             coins in it: keep coins of different accounts or wallets apart, and send change \
             to a fresh change address, never back to the address you spent from."
        )
    );
    assert!(correction.starts_with(CHANGE_BACK), "{correction}");
    assert!(
        correction.contains(&payjoin_advice(payjoin)),
        "{correction}"
    );
}

#[test]
fn a_payjoin_received_on_the_added_coins_address_keeps_its_findings_lowered_and_explained() {
    for partial in [false, true] {
        let mut c = wallet(&[&wpkh(1)]);
        let payjoin = received_on_the_coins_address(&mut c);
        assert_possibly_received(&c.graph(partial), payjoin, (1, 150_000), 1);
    }
}

#[test]
fn the_reuse_of_a_payjoin_received_on_the_coins_address_stays_high() {
    let mut c = wallet(&[&wpkh(1)]);
    received_on_the_coins_address(&mut c);
    let reuse = reuse_of(
        &run(&c.graph(false), VulnerabilityType::AddressReuse),
        &wpkh(1),
    );
    assert_eq!(reuse.severity, Severity::High, "{reuse:?}");
}

#[test]
fn a_receiver_is_known_by_the_balance_of_all_their_outputs() {
    // 40,000 sats back to `wpkh(1)` is less than the coin, 110,000 at `wpkh(2)` more.
    let mut c = wallet(&[&wpkh(1), &wpkh(2)]);
    let user = c.coin(&wpkh(1), 50_000);
    let sender = c.coin(&wpkh(201), 300_000);
    let payjoin = c.spend(
        &[user, sender],
        &[
            (&wpkh(202), 199_000),
            (&wpkh(1), 40_000),
            (&wpkh(2), 110_000),
        ],
    );
    assert_possibly_received(&c.graph(false), payjoin, (1, 40_000), 2);
}

#[test]
fn the_users_own_unscanned_coin_as_the_other_input_is_never_hidden() {
    // A change coin plus a coin of an account the scan does not cover pays 200,000 sats;
    // the 899,000 sats of change look like more than the user put in.
    let mut c = wallet(&[&wpkh(1), &wpkh(2)]);
    let change_coin = c.coin(&wpkh(1), 100_000);
    let unscanned = c.coin(&wpkh(201), 1_000_000);
    c.spend(
        &[change_coin, unscanned],
        &[(&wpkh(202), 200_000), (&wpkh(2), 899_000)],
    );
    let change = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert_eq!(change.len(), 1, "{change:?}");
    assert_eq!(change[0].severity, Severity::Low, "{change:?}");
    let reasons = reasons(&change[0]);
    assert!(reasons[0].starts_with("Round payment"), "{reasons:?}");
    assert_eq!(
        reasons.last().cloned().unwrap_or_default(),
        payjoin_reason(1)
    );
}

/// The user pays 100,000 sats as a PayJoin from a 200,000-sat coin at `wpkh(1)`; the
/// receiver adds a 50,000-sat coin at `wpkh(201)` and takes 150,000 sats at `wpkh(202)`
/// (output 0), and the user's 99,000 sats of change go back to `wpkh(1)` (output 1).
fn paid_with_change_back(c: &mut Chain) -> Txid {
    let user = c.coin(&wpkh(1), 200_000);
    let receiver = c.coin(&wpkh(201), 50_000);
    c.spend(
        &[user, receiver],
        &[(&wpkh(202), 150_000), (&wpkh(1), 99_000)],
    )
}

/// The change-back finding and reuse line stand as they are: medium, no PayJoin line.
fn assert_change_back_kept(graph: &TxGraph, output: u32, sats: u64) {
    let (change, correction) = change_and_reuse(graph);
    assert_eq!(change.len(), 1, "{change:?}");
    assert_eq!(change[0].severity, Severity::Medium, "{change:?}");
    let reasons = reasons(&change[0]);
    assert_eq!(
        reasons.first().cloned().unwrap_or_default(),
        format!("Change went back to an input address (output {output}, {sats} sats)")
    );
    assert!(
        reasons.iter().all(|r| !r.contains("PayJoin")),
        "{reasons:?}"
    );
    let advice = change[0].correction.as_deref().unwrap_or_default();
    assert!(advice.contains("Use PayJoin (BIP-78)"), "{advice}");
    assert!(correction.starts_with(CHANGE_BACK), "{correction}");
    assert!(!correction.contains("PayJoin"), "{correction}");
}

#[test]
fn a_payjoin_payer_sending_change_back_to_the_input_still_leaks_it() {
    for partial in [false, true] {
        let mut c = wallet(&[&wpkh(1)]);
        paid_with_change_back(&mut c);
        assert_change_back_kept(&c.graph(partial), 1, 99_000);
    }
}

#[test]
fn two_other_input_addresses_and_two_outputs_use_the_plural() {
    let mut c = wallet(&[&wpkh(1), &wpkh(2)]);
    let user = c.coin(&wpkh(1), 50_000);
    let a = c.coin(&wpkh(201), 150_000);
    let b = c.coin(&wpkh(203), 150_000);
    c.spend(
        &[user, a, b],
        &[
            (&wpkh(202), 199_000),
            (&wpkh(1), 40_000),
            (&wpkh(2), 110_000),
        ],
    );
    let change = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert_eq!(change.len(), 1, "{change:?}");
    assert_eq!(
        reasons(&change[0]).last().cloned().unwrap_or_default(),
        format!(
            "If the inputs at {}, {} are not yours, this is a PayJoin you received and \
             your outputs are the payment, not change",
            text(&wpkh(201)),
            text(&wpkh(203))
        ),
    );
}

#[test]
fn two_inputs_at_one_other_address_are_named_once() {
    let mut c = wallet(&[&wpkh(1)]);
    let user = c.coin(&wpkh(1), 50_000);
    let a = c.coin(&wpkh(201), 150_000);
    let b = c.coin(&wpkh(201), 150_000);
    c.spend(&[user, a, b], &[(&wpkh(202), 199_000), (&wpkh(1), 150_000)]);
    let change = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert_eq!(change.len(), 1, "{change:?}");
    assert_eq!(
        reasons(&change[0]).last().cloned().unwrap_or_default(),
        format!(
            "If the inputs at {} are not yours, this is a PayJoin you received and your \
             output is the payment, not change",
            text(&wpkh(201))
        ),
    );
}

#[test]
fn reuse_says_not_change_only_next_to_its_change_line() {
    // The user's coin and another party's go to the user's address alone: the tx pays no
    // one else, so the reuse finding has no change line for the PayJoin advice to answer.
    for partial in [false, true] {
        let mut c = wallet(&[&wpkh(1)]);
        let user = c.coin(&wpkh(1), 50_000);
        let other = c.coin(&wpkh(201), 300_000);
        let t = c.spend(&[user, other], &[(&wpkh(1), 349_000)]);
        let reuse = reuse_of(
            &run(&c.graph(partial), VulnerabilityType::AddressReuse),
            &wpkh(1),
        );
        let correction = correction(&reuse);
        assert!(
            correction.starts_with(&format!(
                "In TX {t}, if the input at {} is not yours, that was a PayJoin you received \
                 here: {RECEIVE_FRESH}. ",
                text(&wpkh(201))
            )),
            "{correction}"
        );
    }
}

#[test]
fn reuse_says_not_change_only_of_a_tx_its_change_line_counts() {
    // A possible PayJoin pays `wpkh(1)` from the user's coin at `wpkh(2)`; their own spend
    // of that output later sends change back to `wpkh(1)`, and the change line is that
    // spend's alone.
    for partial in [false, true] {
        let mut c = wallet(&[&wpkh(1), &wpkh(2)]);
        let user = c.coin(&wpkh(2), 50_000);
        let other = c.coin(&wpkh(201), 300_000);
        let t = c.spend(
            &[user, other],
            &[(&wpkh(202), 199_000), (&wpkh(1), 150_000)],
        );
        c.spend(&[(t, 1)], &[(&wpkh(230), 100_000), (&wpkh(1), 49_000)]);
        let reuse = reuse_of(
            &run(&c.graph(partial), VulnerabilityType::AddressReuse),
            &wpkh(1),
        );
        let correction = correction(&reuse);
        assert!(correction.starts_with(CHANGE_BACK), "{correction}");
        assert!(
            correction.contains(&format!(
                "In TX {t}, if the input at {} is not yours, that was a PayJoin you received \
                 here: {RECEIVE_FRESH}. ",
                text(&wpkh(201))
            )),
            "{correction}"
        );
    }
}

#[test]
fn reuse_names_every_possible_payjoin_received_at_the_address() {
    // Two possible PayJoins pay `wpkh(1)`. The first adds the user's coin at `wpkh(2)`, so
    // the change line does not count it. The second adds the first one's output at
    // `wpkh(1)` itself, so the change line is that tx's alone.
    for partial in [false, true] {
        let mut c = wallet(&[&wpkh(1), &wpkh(2)]);
        let user = c.coin(&wpkh(2), 50_000);
        let other = c.coin(&wpkh(201), 300_000);
        let first = c.spend(
            &[user, other],
            &[(&wpkh(202), 199_000), (&wpkh(1), 150_000)],
        );
        let other = c.coin(&wpkh(203), 300_000);
        let second = c.spend(
            &[(first, 1), other],
            &[(&wpkh(204), 199_000), (&wpkh(1), 250_000)],
        );
        let reuse = reuse_of(
            &run(&c.graph(partial), VulnerabilityType::AddressReuse),
            &wpkh(1),
        );
        let correction = correction(&reuse);
        assert!(correction.starts_with(CHANGE_BACK), "{correction}");
        assert!(
            correction.contains(&format!(
                "In TX {first}, if the input at {} is not yours, that was a PayJoin you \
                 received here. In TX {second}, if the input at {} is not yours, that was a \
                 PayJoin you received here, not change: {RECEIVE_FRESH}. ",
                text(&wpkh(201)),
                text(&wpkh(203))
            )),
            "{correction}"
        );
        assert_eq!(
            reuse.details.as_ref().expect("details")[OTHER_INPUTS],
            json!([text(&wpkh(201)), text(&wpkh(203))]),
            "{reuse:?}"
        );
    }
}

/// `wpkh(1)` paid by `count` possible PayJoins in a row, each adding the user's coin the one
/// before paid there, so the change line counts each; with `first_from_elsewhere` the first
/// adds a coin at `wpkh(2)` instead, so the change line leaves it out. Each payer's coin is
/// at its own address, `wpkh(100)` on. The txs in order.
fn payjoins_at_one_address(count: u8, first_from_elsewhere: bool) -> (Chain, Vec<Txid>) {
    let mut c = wallet(&[&wpkh(1), &wpkh(2)]);
    let start = if first_from_elsewhere {
        wpkh(2)
    } else {
        wpkh(1)
    };
    let mut prev = c.coin(&start, 50_000);
    let mut value = 50_000;
    let mut txs = Vec::new();
    for i in 0..count {
        let other = c.coin(&wpkh(100 + i), 300_000);
        value += 100_000;
        let tx = c.spend(&[prev, other], &[(&wpkh(200), 199_000), (&wpkh(1), value)]);
        txs.push(tx);
        prev = (tx, 1);
    }
    (c, txs)
}

#[test]
fn reuse_names_five_possible_payjoins_received_and_counts_the_rest() {
    for partial in [false, true] {
        let (c, _) = payjoins_at_one_address(30, false);
        let reuse = reuse_of(
            &run(&c.graph(partial), VulnerabilityType::AddressReuse),
            &wpkh(1),
        );
        let correction = correction(&reuse);
        assert_eq!(
            correction
                .matches("that was a PayJoin you received here, not change")
                .count(),
            5,
            "{correction}"
        );
        assert!(
            correction.contains(
                "here, not change. 25 more transactions here may also be PayJoins you \
                 received, not change, if their other inputs are not yours: receive each \
                 PayJoin at a fresh address. "
            ),
            "{correction}"
        );
        assert_eq!(
            reuse.details.as_ref().expect("details")[OTHER_INPUTS],
            json!((100..130).map(|i| text(&wpkh(i))).collect::<Vec<_>>()),
            "{reuse:?}"
        );
    }
}

#[test]
fn reuse_names_the_possible_payjoins_its_change_line_counts_first() {
    // Six possible PayJoins: the first adds a coin at `wpkh(2)`, so the change line leaves
    // it out; the five it counts are named and the first is counted.
    let (c, txs) = payjoins_at_one_address(6, true);
    let reuse = reuse_of(
        &run(&c.graph(false), VulnerabilityType::AddressReuse),
        &wpkh(1),
    );
    let correction = correction(&reuse);
    assert!(correction.starts_with(CHANGE_BACK), "{correction}");
    assert!(!correction.contains(&txs[0].to_string()), "{correction}");
    for (i, t) in txs.iter().enumerate().skip(1) {
        assert!(
            correction.contains(&format!(
                "In TX {t}, if the input at {} is not yours, that was a PayJoin you received \
                 here, not change",
                text(&wpkh(100 + i as u8))
            )),
            "{correction}"
        );
    }
    assert!(
        correction.contains(
            "here, not change. 1 more transaction here may also be a PayJoin you received, \
             if its other inputs are not yours: receive each PayJoin at a fresh address. "
        ),
        "{correction}"
    );
}

#[test]
fn reuse_counts_how_many_of_the_unnamed_possible_payjoins_its_change_line_counts() {
    // Eight: the change line counts all but the first, so five of its seven are named and
    // the other two are counted with the first.
    let (c, _) = payjoins_at_one_address(8, true);
    let reuse = reuse_of(
        &run(&c.graph(false), VulnerabilityType::AddressReuse),
        &wpkh(1),
    );
    let correction = correction(&reuse);
    assert!(
        correction.contains(
            "here, not change. 3 more transactions here may also be PayJoins you received, \
             2 of them not change, if their other inputs are not yours: receive each \
             PayJoin at a fresh address. "
        ),
        "{correction}"
    );
}

#[test]
fn one_payer_address_in_two_possible_payjoins_is_listed_once() {
    // One payer, paying twice from the same address, into one reused address of the user's.
    let mut c = wallet(&[&wpkh(1), &wpkh(2)]);
    let user = c.coin(&wpkh(2), 50_000);
    let other = c.coin(&wpkh(201), 300_000);
    let first = c.spend(
        &[user, other],
        &[(&wpkh(202), 199_000), (&wpkh(1), 150_000)],
    );
    let other = c.coin(&wpkh(201), 300_000);
    c.spend(
        &[(first, 1), other],
        &[(&wpkh(204), 199_000), (&wpkh(1), 250_000)],
    );
    let reuse = reuse_of(
        &run(&c.graph(false), VulnerabilityType::AddressReuse),
        &wpkh(1),
    );
    assert_eq!(
        reuse.details.as_ref().expect("details")[OTHER_INPUTS],
        json!([text(&wpkh(201))]),
        "{reuse:?}"
    );
}

#[test]
fn the_details_name_every_other_input_address_past_the_five_a_text_names() {
    let mut c = wallet(&[&wpkh(1)]);
    let others: Vec<Addr> = (201..207).map(wpkh).collect();
    let mut coins = vec![c.coin(&wpkh(1), 50_000)];
    coins.extend(others.iter().map(|other| c.coin(other, 50_000)));
    c.spend(&coins, &[(&wpkh(220), 199_000), (&wpkh(1), 150_000)]);
    let graph = c.graph(false);
    let change = run(&graph, VulnerabilityType::ChangeDetection);
    assert_eq!(change.len(), 1, "{change:?}");
    let reuse = reuse_of(&run(&graph, VulnerabilityType::AddressReuse), &wpkh(1));
    let all = json!(others.iter().map(text).collect::<Vec<_>>());
    for (finding, said) in [
        (&change[0], reasons(&change[0]).join(" ")),
        (&reuse, correction(&reuse)),
    ] {
        assert!(said.contains(" and 1 more are not yours"), "{said}");
        assert_eq!(
            finding.details.as_ref().expect("details")[OTHER_INPUTS],
            all,
            "{finding:?}"
        );
    }
}

#[test]
fn a_payment_received_without_adding_a_coin_is_no_payjoin() {
    let mut c = wallet(&[&wpkh(1)]);
    c.coin(&wpkh(1), 50_000);
    let sender = c.coin(&wpkh(201), 300_000);
    c.spend(&[sender], &[(&wpkh(202), 199_000), (&wpkh(1), 100_000)]);
    let reuse = reuse_of(
        &run(&c.graph(false), VulnerabilityType::AddressReuse),
        &wpkh(1),
    );
    assert!(!correction(&reuse).contains("PayJoin"), "{reuse:?}");
}

#[test]
fn a_possible_payjoin_received_at_a_change_address_keeps_only_what_an_observer_sees() {
    // The 150,000 sats land on the user's change chain at `wpkh(2)`; the sender's round
    // 200,000 sats back is what marks the user's output.
    let mut c = wallet(&[&wpkh(1), &wpkh(2)]);
    c.internal.push(wpkh(2));
    let user = c.coin(&wpkh(1), 50_000);
    let sender = c.coin(&wpkh(201), 300_500);
    c.spend(
        &[user, sender],
        &[(&wpkh(202), 200_000), (&wpkh(2), 150_000)],
    );
    let change = run(&c.graph(false), VulnerabilityType::ChangeDetection);
    assert_eq!(change.len(), 1, "{change:?}");
    assert_eq!(change[0].severity, Severity::Low, "{change:?}");
    assert_eq!(
        reasons(&change[0]),
        vec![
            "Round payment (200000 sats) vs non-round change (150000 sats)".to_string(),
            payjoin_reason(1),
        ]
    );
}

// ── toxic change and dust ───────────────────────────────────────────────────

/// The user adds a 3,000-sat coin at `wpkh(1)` to a 4,000-sat PayJoin payment received at
/// `wpkh(2)` (output 1), then spends that output with a 50,000-sat coin at `wpkh(3)`.
fn small_payjoin_merged(c: &mut Chain) -> Txid {
    let user = c.coin(&wpkh(1), 3_000);
    let sender = c.coin(&wpkh(201), 300_000);
    let payjoin = c.spend(&[user, sender], &[(&wpkh(202), 295_000), (&wpkh(2), 7_000)]);
    let big = c.coin(&wpkh(3), 50_000);
    c.spend(&[(payjoin, 1), big], &[(&wpkh(240), 56_000)]);
    payjoin
}

#[test]
fn toxic_change_of_a_possible_payjoin_received_stays_lowered_with_the_condition() {
    for partial in [false, true] {
        let mut c = wallet(&[&wpkh(1), &wpkh(2), &wpkh(3)]);
        let payjoin = small_payjoin_merged(&mut c);
        let toxic = run(&c.graph(partial), VulnerabilityType::ToxicChange);
        assert_eq!(toxic.len(), 1, "{toxic:?}");
        assert_eq!(toxic[0].severity, Severity::Low, "{toxic:?}");
        assert!(
            toxic[0].description.ends_with(&format!(
                "; {} and this output is the payment, not change",
                if_not_yours(payjoin)
            )),
            "{}",
            toxic[0].description
        );
    }
}

#[test]
fn small_change_of_a_payjoin_the_user_paid_merged_later_is_still_toxic() {
    let mut c = wallet(&[&wpkh(1), &wpkh(2), &wpkh(3)]);
    let user = c.coin(&wpkh(1), 300_000);
    let receiver = c.coin(&wpkh(201), 3_000);
    let payjoin = c.spend(
        &[user, receiver],
        &[(&wpkh(202), 295_000), (&wpkh(2), 7_000)],
    );
    let big = c.coin(&wpkh(3), 50_000);
    c.spend(&[(payjoin, 1), big], &[(&wpkh(240), 56_000)]);
    let toxic = run(&c.graph(false), VulnerabilityType::ToxicChange);
    assert_eq!(toxic.len(), 1, "{toxic:?}");
    assert_eq!(toxic[0].severity, Severity::High, "{toxic:?}");
    assert!(!toxic[0].description.contains("PayJoin"), "{toxic:?}");
}

#[test]
fn own_change_dust_of_a_possible_payjoin_received_keeps_its_origin_with_the_condition() {
    for partial in [false, true] {
        // 150,000 sats at `wpkh(1)` and 800 at `wpkh(2)` (output 2), the 800 later spent
        // with a 50,000-sat coin at `wpkh(3)`.
        let mut c = wallet(&[&wpkh(1), &wpkh(2), &wpkh(3)]);
        let user = c.coin(&wpkh(1), 50_000);
        let sender = c.coin(&wpkh(201), 300_000);
        let payjoin = c.spend(
            &[user, sender],
            &[(&wpkh(202), 198_200), (&wpkh(1), 150_000), (&wpkh(2), 800)],
        );
        let big = c.coin(&wpkh(3), 50_000);
        c.spend(&[(payjoin, 2), big], &[(&wpkh(240), 49_000)]);
        let dust: Vec<_> = run(&c.graph(partial), VulnerabilityType::Dust)
            .into_iter()
            .filter(|f| {
                f.details
                    .as_ref()
                    .is_some_and(|d| d["origin"] == "own_change")
            })
            .collect();
        assert_eq!(dust.len(), 1, "{dust:?}");
        assert_eq!(dust[0].severity, Severity::Low, "{dust:?}");
        assert!(
            dust[0].description.ends_with(&format!(
                "; {} and this coin is part of the payment, not change",
                if_not_yours(payjoin)
            )),
            "{}",
            dust[0].description
        );
    }
}

#[test]
fn dust_moved_on_from_own_change_of_a_possible_payjoin_received_keeps_the_condition() {
    // The 800 sats at `wpkh(2)` (output 2) move alone to 600 sats at `wpkh(4)`.
    let mut c = wallet(&[&wpkh(1), &wpkh(2), &wpkh(4)]);
    let user = c.coin(&wpkh(1), 50_000);
    let sender = c.coin(&wpkh(201), 300_000);
    let payjoin = c.spend(
        &[user, sender],
        &[(&wpkh(202), 198_200), (&wpkh(1), 150_000), (&wpkh(2), 800)],
    );
    let moved = c.spend(&[(payjoin, 2)], &[(&wpkh(4), 600)]);
    let dust: Vec<_> = run(&c.graph(false), VulnerabilityType::Dust)
        .into_iter()
        .filter(|f| f.description.contains(&format!("{moved}:0")))
        .collect();
    assert_eq!(dust.len(), 1, "{dust:?}");
    assert!(
        dust[0].description.contains(&format!(
            "moved from change of your own spend in TX {payjoin}"
        )),
        "{}",
        dust[0].description
    );
    assert!(
        dust[0].description.ends_with(&format!(
            "; {} and this coin is part of the payment, not change",
            if_not_yours(payjoin)
        )),
        "{}",
        dust[0].description
    );
    assert_eq!(
        dust[0].details.as_ref().expect("details")[OTHER_INPUTS],
        json!([text(&wpkh(201))]),
        "{dust:?}"
    );
}

#[test]
fn toxic_change_and_dust_name_every_other_input_address_in_the_details() {
    // 800 sats at `wpkh(2)` (output 2), later spent with a 50,000-sat coin at `wpkh(3)`.
    let mut c = wallet(&[&wpkh(1), &wpkh(2), &wpkh(3)]);
    let others: Vec<Addr> = (201..207).map(wpkh).collect();
    let mut coins = vec![c.coin(&wpkh(1), 50_000)];
    coins.extend(others.iter().map(|other| c.coin(other, 50_000)));
    let payjoin = c.spend(
        &coins,
        &[(&wpkh(220), 198_200), (&wpkh(1), 150_000), (&wpkh(2), 800)],
    );
    let big = c.coin(&wpkh(3), 50_000);
    c.spend(&[(payjoin, 2), big], &[(&wpkh(240), 49_000)]);
    let graph = c.graph(false);
    let toxic = run(&graph, VulnerabilityType::ToxicChange);
    let dust: Vec<_> = run(&graph, VulnerabilityType::Dust)
        .into_iter()
        .filter(|f| {
            f.details
                .as_ref()
                .is_some_and(|d| d["origin"] == "own_change")
        })
        .collect();
    assert_eq!((toxic.len(), dust.len()), (1, 1), "{toxic:?} {dust:?}");
    let all = json!(others.iter().map(text).collect::<Vec<_>>());
    for finding in [&toxic[0], &dust[0]] {
        assert!(
            finding.description.contains(" and 1 more are not yours"),
            "{}",
            finding.description
        );
        assert_eq!(
            finding.details.as_ref().expect("details")[OTHER_INPUTS],
            all,
            "{finding:?}"
        );
    }
}

// ── CoinJoin rounds first ──────────────────────────────────────────────────

/// Three 100,000-sat outputs to others, and the user, adding 3,000 sats at `wpkh(1)`, takes
/// 9,000 sats at `wpkh(12)` (output 3), more than they put in plus the 4,000-sat fee, and
/// later spends it with a 50,000-sat coin at `wpkh(3)`. `strangers` coins of 400,000 sats
/// in all come from as many other addresses.
fn more_out_than_in(strangers: u8) -> TxGraph {
    let mut c = wallet(&[&wpkh(1), &wpkh(3), &wpkh(12)]);
    let each = 400_000 / u64::from(strangers);
    let mut inputs = vec![(wpkh(1), 3_000)];
    inputs.extend((201..201 + strangers).map(|s| (wpkh(s), each)));
    let tx = c.round(
        &inputs.iter().map(|(a, s)| (a, *s)).collect::<Vec<_>>(),
        &[
            (&wpkh(211), 100_000),
            (&wpkh(212), 100_000),
            (&wpkh(213), 100_000),
            (&wpkh(12), 9_000),
            (&wpkh(221), 90_000),
        ],
    );
    let big = c.coin(&wpkh(3), 50_000);
    c.spend(&[(tx, 3), big], &[(&wpkh(240), 58_000)]);
    c.graph(false)
}

#[test]
fn a_coinjoin_round_follows_the_round_rules_even_when_the_user_gets_more_out() {
    let graph = more_out_than_in(2);
    let change = run(&graph, VulnerabilityType::ChangeDetection);
    assert_eq!(change.len(), 1, "{change:?}");
    assert!(
        change[0].description.contains("is a CoinJoin round"),
        "{}",
        change[0].description
    );
    assert!(reasons(&change[0])[0].contains("output 3"), "{change:?}");
    let toxic = run(&graph, VulnerabilityType::ToxicChange);
    assert_eq!(toxic.len(), 1, "{toxic:?}");
    assert!(!toxic[0].description.contains("PayJoin"), "{toxic:?}");
}

#[test]
fn the_same_tx_with_one_stranger_is_no_round_and_may_be_a_payjoin_received() {
    let graph = more_out_than_in(1);
    let change = run(&graph, VulnerabilityType::ChangeDetection);
    assert_eq!(change.len(), 1, "{change:?}");
    assert!(!change[0].description.contains("CoinJoin"), "{change:?}");
    assert_eq!(
        reasons(&change[0]).last().cloned().unwrap_or_default(),
        payjoin_reason(1)
    );
    let toxic = run(&graph, VulnerabilityType::ToxicChange);
    assert_eq!(toxic.len(), 1, "{toxic:?}");
    assert!(toxic[0].description.contains("PayJoin"), "{toxic:?}");
}

// ── what is no receive ─────────────────────────────────────────────────────

/// A two-party join: the user, as maker, puts 600,000 sats in at `wpkh(1)` and takes a
/// 500,000-sat output at `wpkh(11)` like the taker's, plus `back` sats to `wpkh(1)`
/// (output 2); the taker's 1,000,000-sat coin pays the rest less a 700-sat fee.
fn two_party_join(back: u64) -> TxGraph {
    let mut c = wallet(&[&wpkh(1), &wpkh(11)]);
    let user = c.coin(&wpkh(1), 600_000);
    let taker = c.coin(&wpkh(201), 1_000_000);
    c.spend(
        &[user, taker],
        &[
            (&wpkh(11), 500_000),
            (&wpkh(211), 500_000),
            (&wpkh(1), back),
            (&wpkh(212), 1_599_300 - 500_000 - back),
        ],
    );
    c.graph(false)
}

#[test]
fn a_makers_fee_in_a_two_party_join_is_no_payment_received() {
    assert_change_back_kept(&two_party_join(100_300), 2, 100_300);
}

#[test]
fn an_output_at_the_value_another_party_gets_is_a_mix_not_a_payment() {
    // More than a fee over what the user put in, still a mix.
    assert_change_back_kept(&two_party_join(120_000), 2, 120_000);
}

/// The user adds 50,000 sats at `wpkh(1)` and gets `50,000 + gain` back there; the other
/// party's 300,000-sat coin pays the rest less a 1,000-sat fee.
fn gain_of(gain: u64) -> (TxGraph, Txid) {
    let mut c = wallet(&[&wpkh(1)]);
    let user = c.coin(&wpkh(1), 50_000);
    let other = c.coin(&wpkh(201), 300_000);
    let tx = c.spend(
        &[user, other],
        &[(&wpkh(202), 299_000 - gain), (&wpkh(1), 50_000 + gain)],
    );
    (c.graph(false), tx)
}

#[test]
fn a_gain_no_larger_than_the_fee_is_no_payment_received() {
    assert_change_back_kept(&gain_of(1_000).0, 1, 51_000);
}

#[test]
fn a_gain_larger_than_the_fee_may_be_a_payment_received() {
    let (graph, tx) = gain_of(1_001);
    assert_possibly_received(&graph, tx, (1, 51_001), 1);
}

#[test]
fn a_balanced_collaboration_is_no_payment_received() {
    // The other party pays the whole fee, as in a Stonewallx2.
    let mut c = wallet(&[&wpkh(1)]);
    let user = c.coin(&wpkh(1), 100_000);
    let other = c.coin(&wpkh(201), 300_000);
    c.spend(
        &[user, other],
        &[(&wpkh(202), 298_000), (&wpkh(1), 100_000)],
    );
    assert_change_back_kept(&c.graph(false), 1, 100_000);
}

#[test]
fn an_input_whose_parent_is_not_loaded_is_not_someone_elses() {
    let mut c = wallet(&[&wpkh(1)]);
    let user = c.coin(&wpkh(1), 50_000);
    let other = c.coin(&wpkh(201), 300_000);
    // Its coin may be the user's, so their balance in the tx is unknown.
    let unloaded: Txid = format!("{:064x}", 0xdead_u32).parse().expect("txid");
    c.spend(
        &[user, other, (unloaded, 0)],
        &[(&wpkh(202), 199_000), (&wpkh(1), 150_000)],
    );
    assert_change_back_kept(&c.graph(false), 1, 150_000);
}
