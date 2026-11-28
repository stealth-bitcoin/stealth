//! The behaviour five cases of four detectors are meant to have, kept next to the pieces.
//! Each case is a pair over one story: the intended test, ignored and naming the gap in
//! words, and a guard that holds today's behaviour. The day the detector catches up the
//! guard fails and says to un-ignore the intended test, and to revisit the piece that
//! encodes the gap or, where no piece plants the case yet, to add one. Both read one
//! predicate, `open`, so they can never drift apart: the guard asserts the gap is open,
//! the intended test that it is closed.

use stealth_engine::types::{Report, VulnerabilityType};

use crate::oracle::Kind;
use crate::pieces::Piece;
use crate::story::{build, Builder, Style, FEE, RBF};

/// Whether the gap of a case is still open in `report`.
struct Case {
    story: fn() -> Report,
    open: fn(&Report) -> bool,
    /// Said by the guard when the gap closes.
    then: &'static str,
}

fn guard(case: &Case) {
    let report = (case.story)();
    assert!(
        (case.open)(&report),
        "the detector caught up: {}\n{report:#?}",
        case.then
    );
}

fn intended(case: &Case) {
    let report = (case.story)();
    assert!(!(case.open)(&report), "the gap is still open\n{report:#?}");
}

fn fingerprints(report: &Report) -> Vec<Vec<String>> {
    report
        .findings
        .iter()
        .filter(|f| f.vulnerability_type == VulnerabilityType::BehavioralFingerprint)
        .map(|f| {
            f.details
                .as_ref()
                .and_then(|d| d["patterns"].as_array())
                .map(|patterns| {
                    patterns
                        .iter()
                        .filter_map(|p| p.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect()
}

// ─── age spread judged on a spend ───────────────────────────────────────────

/// Two coins 15 blocks apart in age, spent together; nothing stays unspent.
fn merged_ages() -> Report {
    let mut b = Builder::new();
    b.begin(0);
    let (a, c) = (b.own(), b.own());
    let young = b.receive_aged(&a, 1_000_000, 5);
    let old = b.receive_aged(&c, 1_000_000, 20);
    let payee = b.external();
    b.spend(&[young, old], &[(payee, 2_000_000 - FEE)]);
    b.finish(&[]).scan()
}

const AGE_SPREAD_ON_A_SPEND: Case = Case {
    story: merged_ages,
    open: |report| !crate::has(report, Kind::Finding, VulnerabilityType::UtxoAgeSpread),
    then: "UTXO_AGE_SPREAD is judged on the coins a spend merges: un-ignore \
           age_spread_is_judged_on_the_coins_a_spend_merges and add a piece that spends \
           coins of different ages together (SpreadAges leaves its coins unspent)",
};

/// Today the age detector reads the unspent set only; a spend that merged a young coin
/// with an old one shows nothing once both are gone.
#[test]
fn today_a_spend_merging_coins_of_different_ages_shows_no_age_spread() {
    guard(&AGE_SPREAD_ON_A_SPEND);
}

#[test]
#[ignore = "gap: the age detector reads the unspent set only, never the coins a spend merges"]
fn age_spread_is_judged_on_the_coins_a_spend_merges() {
    intended(&AGE_SPREAD_ON_A_SPEND);
}

// ─── dormant without an age spread ──────────────────────────────────────────

/// Every coin of the wallet is well past 100 blocks, and they are 5 blocks apart.
fn all_coins_old() -> Report {
    let mut b = Builder::new();
    b.begin(0);
    let (a, c) = (b.own(), b.own());
    b.receive_aged(&a, 1_000_000, 150);
    b.receive_aged(&c, 1_000_000, 155);
    b.finish(&[]).scan()
}

const DORMANT_WITHOUT_SPREAD: Case = Case {
    story: all_coins_old,
    open: |report| !crate::has(report, Kind::Warning, VulnerabilityType::DormantUtxos),
    then: "DORMANT_UTXOS fires when every coin is old: un-ignore \
           dormant_coins_are_reported_when_every_coin_is_old and revisit LeaveDormant",
};

/// Today the detector returns before the dormant check unless the unspent coins are 10+
/// blocks apart in age; a wallet of coins that are all old shows nothing.
#[test]
fn today_a_wallet_of_coins_that_are_all_old_shows_no_dormant_warning() {
    guard(&DORMANT_WITHOUT_SPREAD);
    assert!(
        !crate::has(
            &all_coins_old(),
            Kind::Finding,
            VulnerabilityType::UtxoAgeSpread
        ),
        "the story has no age spread by design"
    );
}

#[test]
#[ignore = "gap: the dormant check only runs after an age spread of 10+ blocks"]
fn dormant_coins_are_reported_when_every_coin_is_old() {
    intended(&DORMANT_WITHOUT_SPREAD);
}

// ─── a dust attack as its own finding ───────────────────────────────────────

fn dust_attack() -> Report {
    build(&[Piece::DustAttack]).scan()
}

const DUST_ATTACK_AS_ITS_OWN_TYPE: Case = Case {
    story: dust_attack,
    open: |report| {
        let as_dust = report.findings.iter().any(|f| {
            f.vulnerability_type == VulnerabilityType::Dust
                && f.details
                    .as_ref()
                    .is_some_and(|d| d.get("dust_attack").is_some())
        });
        as_dust && !crate::has(report, Kind::Finding, VulnerabilityType::DustAttack)
    },
    then: "a dust attack is its own DUST_ATTACK finding: un-ignore \
           a_dust_attack_is_reported_as_its_own_finding and revisit DustAttack",
};

/// Today the attack is a DUST finding with `dust_attack` evidence; the DUST_ATTACK type
/// exists and is never emitted.
#[test]
fn today_a_dust_attack_is_a_dust_finding_with_attack_evidence() {
    guard(&DUST_ATTACK_AS_ITS_OWN_TYPE);
}

#[test]
#[ignore = "gap: the DUST_ATTACK type exists but the attack is reported as a DUST finding"]
fn a_dust_attack_is_reported_as_its_own_finding() {
    intended(&DUST_ATTACK_AS_ITS_OWN_TYPE);
    // Closed by the attack's own finding, not by the attack going unrecognised.
    assert!(
        crate::has(&dust_attack(), Kind::Finding, VulnerabilityType::DustAttack),
        "the attack is a DUST_ATTACK finding"
    );
}

// ─── one fingerprint finding per signal ─────────────────────────────────────

/// Three sends with two habits: round payments (4 of 6) and RBF on every input; the
/// other habits vary.
fn two_habits() -> Report {
    let mut b = Builder::new();
    b.begin(0);
    let round = |n: u64| n * 1_000_000;
    let payouts: [&[u64]; 3] = [
        &[round(1), 234_567],
        &[round(1), round(2), 345_678],
        &[round(1)],
    ];
    for (n, payments) in payouts.iter().enumerate() {
        let a = b.own();
        let coin = b.receive(&a, payments.iter().sum::<u64>() + FEE);
        let outputs: Vec<_> = payments.iter().map(|&p| (b.external(), p)).collect();
        let style = Style {
            sequence: RBF,
            locktime: if n % 2 == 0 { 0 } else { 800_000 + n as u32 },
            rate: [1, 20, 80][n],
        };
        b.spend_styled(&[coin], &outputs, style);
    }
    b.finish(&[]).scan()
}

const ONE_FINDING_PER_SIGNAL: Case = Case {
    story: two_habits,
    open: |report| {
        let found = fingerprints(report);
        found.len() == 1 && found[0].len() >= 2
    },
    then: "BEHAVIORAL_FINGERPRINT gives one finding per signal: un-ignore \
           each_fingerprint_signal_is_its_own_finding and revisit RepeatPattern",
};

/// Today two habits make one BEHAVIORAL_FINGERPRINT finding listing both patterns.
#[test]
fn today_two_habits_make_one_fingerprint_finding() {
    guard(&ONE_FINDING_PER_SIGNAL);
    let found = fingerprints(&two_habits());
    assert!(
        found[0].iter().any(|p| p.contains("ound")) && found[0].iter().any(|p| p.contains("RBF")),
        "the two habits are the round amounts and RBF: {found:?}"
    );
}

#[test]
#[ignore = "gap: the fingerprint detector makes one finding per wallet, not one per signal with its evidence"]
fn each_fingerprint_signal_is_its_own_finding() {
    intended(&ONE_FINDING_PER_SIGNAL);
    let found = fingerprints(&two_habits());
    assert!(found.len() >= 2, "{found:?}");
    assert!(
        found.iter().all(|patterns| patterns.len() <= 1),
        "each finding carries one signal: {found:?}"
    );
}

// ─── reuse counted per output received ──────────────────────────────────────

/// One transaction pays two outputs to one own address; the wallet spends them
/// together.
fn two_outputs_of_one_tx_at_one_address() -> Report {
    let mut b = Builder::new();
    b.begin(0);
    let (a, payer) = (b.own(), b.external());
    let from = b.payer_coin(&payer, 1_100_000 + FEE);
    let (_, coins) = b.external_tx(vec![from], &[(a.clone(), 600_000), (a, 500_000)]);
    let payee = b.external();
    b.spend(&coins, &[(payee, 1_100_000 - FEE)]);
    b.finish(&[]).scan()
}

const REUSE_PER_OUTPUT: Case = Case {
    story: two_outputs_of_one_tx_at_one_address,
    open: |report| !crate::has(report, Kind::Finding, VulnerabilityType::AddressReuse),
    then: "ADDRESS_REUSE counts the outputs an address received, not the transactions: \
           un-ignore two_outputs_of_one_tx_at_one_address_are_a_reuse and add a piece in \
           which one transaction pays one own address twice (SpendSameAddress pays its \
           address in two transactions)",
};

/// Whatever the reuse detector does, two coins of one address spent together are one
/// owner already known: no CIOH and no CLUSTER_MERGE.
fn one_address_links_nothing_new(report: &Report) {
    assert!(
        !crate::has(report, Kind::Finding, VulnerabilityType::Cioh),
        "{report:#?}"
    );
    assert!(
        !crate::has(report, Kind::Finding, VulnerabilityType::ClusterMerge),
        "{report:#?}"
    );
}

/// Today the reuse detector counts the distinct transactions that paid the address, so
/// an address paid twice by one transaction is not a reuse.
#[test]
fn today_two_outputs_of_one_tx_at_one_address_are_no_reuse() {
    guard(&REUSE_PER_OUTPUT);
    one_address_links_nothing_new(&two_outputs_of_one_tx_at_one_address());
}

#[test]
#[ignore = "gap: the reuse detector counts receiving transactions, not the outputs received"]
fn two_outputs_of_one_tx_at_one_address_are_a_reuse() {
    intended(&REUSE_PER_OUTPUT);
    one_address_links_nothing_new(&two_outputs_of_one_tx_at_one_address());
}
