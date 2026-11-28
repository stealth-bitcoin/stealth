// Detector-correctness harness: random wallet stories built from pieces of
// known effect, scanned by the engine; the oracle checks the report carries
// exactly the failures the pieces planted, no more and no less.
//
// The property and the per-piece tests run in memory. The regtest tests
// (regtest.rs) realise stories on a throwaway bitcoind, which must be on PATH
// or named by BITCOIND_EXE. To replay a story the property printed, see
// `replay_story_from_env` at the bottom; `replay_story_on_regtest` replays one
// on a node.

mod common;
mod implications;
mod intended;
mod oracle;
mod pieces;
mod regtest;
mod report;
mod story;

use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use stealth_engine::{Report, VulnerabilityType};

use implications::{By, Implication, MAP};
use oracle::{judge, Expectation, Kind, Where};
use pieces::{parse_story, Piece};
use story::{build, describe, Story};

fn scan(pieces: &[Piece]) -> (Story, Report) {
    let story = build(pieces);
    let report = story.scan();
    (story, report)
}

fn problems(pieces: &[Piece]) -> Vec<String> {
    let (story, report) = scan(pieces);
    judge(&story, &report, MAP)
}

fn assert_clean(pieces: &[Piece]) {
    let found = problems(pieces);
    assert!(
        found.is_empty(),
        "story {}:\n{}",
        describe(pieces),
        found.join("\n")
    );
}

fn has(report: &Report, kind: Kind, vtype: VulnerabilityType) -> bool {
    let list = match kind {
        Kind::Finding => &report.findings,
        Kind::Warning => &report.warnings,
    };
    list.iter().any(|f| f.vulnerability_type == vtype)
}

// ─── every piece alone ──────────────────────────────────────────────────────

#[test]
fn every_piece_alone_is_reported_exactly() {
    let mut pieces = Piece::all();
    pieces.extend([Piece::PeelChain { hops: 3 }, Piece::PeelChain { hops: 4 }]);
    for piece in pieces {
        assert_clean(&[piece]);
    }
}

#[test]
fn every_piece_once_in_one_story_is_reported_exactly() {
    assert_clean(&Piece::all());
}

#[test]
fn a_repeated_pattern_is_a_behavioural_fingerprint() {
    let (_, report) = scan(&[Piece::RepeatPattern]);
    assert!(has(
        &report,
        Kind::Finding,
        VulnerabilityType::BehavioralFingerprint
    ));
}

#[test]
fn coins_of_one_address_spent_together_are_not_cioh() {
    let (_, report) = scan(&[Piece::SpendSameAddress]);
    assert!(!has(&report, Kind::Finding, VulnerabilityType::Cioh));
    assert!(!has(
        &report,
        Kind::Finding,
        VulnerabilityType::ClusterMerge
    ));
}

#[test]
fn a_consolidation_made_by_someone_else_is_not_ours() {
    let (_, report) = scan(&[Piece::ReceiveSweep]);
    assert!(!has(
        &report,
        Kind::Finding,
        VulnerabilityType::Consolidation
    ));
    assert!(!has(
        &report,
        Kind::Warning,
        VulnerabilityType::Consolidation
    ));
}

#[test]
fn a_coin_and_its_change_spent_together_are_one_chain() {
    // Two own addresses spent together is the CIOH leak, planted by the piece; one
    // funding chain is no CLUSTER_MERGE.
    let (story, report) = scan(&[Piece::SpendSameChain]);
    let planted: Vec<&Expectation> = story
        .expectations
        .iter()
        .filter(|e| e.vtype == VulnerabilityType::Cioh && e.kind == Kind::Finding)
        .collect();
    assert_eq!(planted.len(), 1, "{:?}", story.expectations);
    assert!(matches!(planted[0].at, Where::Tx(_)));
    assert!(has(&report, Kind::Finding, VulnerabilityType::Cioh));
    assert!(!has(
        &report,
        Kind::Finding,
        VulnerabilityType::ClusterMerge
    ));
}

#[test]
fn two_coins_at_one_address_one_paid_through_the_others_sibling_are_one_chain() {
    let (_, report) = scan(&[Piece::SpendSameAddressHop]);
    assert!(!has(&report, Kind::Finding, VulnerabilityType::Cioh));
    assert!(!has(
        &report,
        Kind::Finding,
        VulnerabilityType::ClusterMerge
    ));
}

#[test]
fn every_txid_of_a_story_differs_in_its_first_sixteen_hex_chars() {
    let story = build(&Piece::all());
    let mut prefixes: Vec<String> = story
        .history
        .transactions
        .keys()
        .map(|t| t.to_string()[..16].to_owned())
        .collect();
    assert!(prefixes.len() > 50, "{}", prefixes.len());
    prefixes.sort();
    let before = prefixes.len();
    prefixes.dedup();
    assert_eq!(prefixes.len(), before, "two txids share a 16-char prefix");
}

#[test]
fn a_conflicted_tx_is_named_and_not_analysed() {
    let (story, report) = scan(&[Piece::ConflictedTx]);
    assert_eq!(report.stats.conflicted_txids, story.conflicted);
    assert!(report.findings.is_empty() && report.warnings.is_empty());
}

#[test]
fn round_payments_every_time_are_the_only_habit_of_a_repeated_pattern() {
    let (_, report) = scan(&[Piece::RepeatPattern]);
    let finding = report
        .findings
        .iter()
        .find(|f| f.vulnerability_type == VulnerabilityType::BehavioralFingerprint)
        .expect("a fingerprint");
    let patterns = finding.details.as_ref().expect("details")["patterns"]
        .as_array()
        .cloned()
        .expect("patterns");
    assert_eq!(patterns.len(), 1, "{patterns:?}");
    assert!(
        patterns[0]
            .as_str()
            .is_some_and(|p| p.starts_with("Round payment amounts: 67%")),
        "{patterns:?}"
    );
}

#[test]
fn round_payments_in_most_but_not_enough_sends_are_no_fingerprint() {
    let (_, report) = scan(&[Piece::RepeatPatternVaried]);
    assert!(!has(
        &report,
        Kind::Finding,
        VulnerabilityType::BehavioralFingerprint
    ));
}

#[test]
fn two_change_clues_in_one_tx_are_one_finding() {
    let (_, report) = scan(&[Piece::PayRoundAmountTwoClues]);
    let changes: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.vulnerability_type == VulnerabilityType::ChangeDetection)
        .collect();
    assert_eq!(changes.len(), 1, "{changes:#?}");
    assert!(
        changes[0].description.contains("2 heuristic(s) matched"),
        "{}",
        changes[0].description
    );
}

#[test]
fn a_dust_spray_to_one_address_or_back_to_its_sender_is_no_attack() {
    for piece in [Piece::DustAttackLowDiversity, Piece::DustAttackSenderChange] {
        let (_, report) = scan(&[piece]);
        let dust: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.vulnerability_type == VulnerabilityType::Dust)
            .collect();
        assert_eq!(dust.len(), 1, "{piece}: {dust:#?}");
        assert!(dust[0]
            .details
            .as_ref()
            .expect("details")
            .get("dust_attack")
            .is_none());
    }
}

// ─── the oracle, proven by mutation ─────────────────────────────────────────

#[test]
fn the_oracle_flags_a_planted_failure_the_engine_misses() {
    // A fresh receive is clean; claiming address reuse on it must come back as a miss.
    let mut story = build(&[Piece::ReceiveFresh]);
    let address = story.history.wallet_txs[0]
        .address
        .clone()
        .expect("the receive has an address")
        .assume_checked()
        .to_string();
    story.expectations.push(Expectation::new(
        VulnerabilityType::AddressReuse,
        Kind::Finding,
        Where::Address(address),
        "the mutation",
    ));
    let found = judge(&story, &story.scan(), MAP);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("false negative: ADDRESS_REUSE"),
        "{found:?}"
    );
}

#[test]
fn the_oracle_flags_a_finding_nobody_planted() {
    let mut story = build(&[Piece::DeterministicSplit]);
    story.expectations.clear();
    let found = judge(&story, &story.scan(), MAP);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("false positive: finding DETERMINISTIC_LINK"),
        "{found:?}"
    );
}

#[test]
fn the_oracle_flags_an_expected_warning_reported_as_a_finding() {
    let mut story = build(&[Piece::ReceiveTainted]);
    story.expectations[0].kind = Kind::Finding;
    let found = judge(&story, &story.scan(), MAP);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("expected as a finding but reported as a warning"),
        "{found:?}"
    );
}

#[test]
fn the_oracle_flags_a_wrong_severity() {
    let mut story = build(&[Piece::OwnSmallChange]);
    story.expectations[0].checks = vec![oracle::Check::Severity(stealth_engine::Severity::High)];
    let found = judge(&story, &story.scan(), MAP);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("severity LOW instead of HIGH"),
        "{found:?}"
    );
}

#[test]
fn a_fingerprint_on_a_diluted_pattern_is_nobody_s() {
    // 4 round payments in 7 and no other habit: RepeatPattern's expectation is dropped, not
    // left to absorb a fingerprint a detector that fires on any three sends would report.
    let pieces = [
        Piece::RepeatPattern,
        Piece::SpendTwoInputs,
        Piece::Consolidate,
    ];
    let (story, report) = scan(&pieces);
    assert!(!implications::fingerprint_expected(&story.sends));
    assert!(judge(&story, &report, MAP).is_empty());
    let mut spurious = report.clone();
    spurious.findings.push(stealth_engine::Finding {
        vulnerability_type: VulnerabilityType::BehavioralFingerprint,
        severity: stealth_engine::Severity::Medium,
        description: "Behavioral fingerprint detected across 5 send transactions".into(),
        details: None,
        correction: None,
    });
    let found = judge(&story, &spurious, MAP);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("false positive: finding BEHAVIORAL_FINGERPRINT"),
        "{found:?}"
    );
}

#[test]
fn two_dust_outputs_of_one_tx_spent_together_are_two_dust_findings() {
    // One receive pays dust to two of our addresses; both are spent with a normal coin.
    let mut b = story::Builder::new();
    b.begin(0);
    let (a, c, n) = (b.own(), b.own(), b.own());
    let from = b.phantom_outpoint();
    let (_, mut coins) = b.external_tx(vec![from], &[(a, 700), (c, 600)]);
    coins.push(b.receive(&n, 1_000_000));
    let payee = b.external();
    let (s, _) = b.spend(&coins, &[(payee, 1_001_300 - story::FEE)]);
    b.expect(Expectation::new(
        VulnerabilityType::DustSpending,
        Kind::Finding,
        Where::Tx(s),
        "the pair",
    ));
    let story = b.finish(&[Piece::SpendDust]);
    let report = story.scan();
    let dust = report
        .findings
        .iter()
        .filter(|f| f.vulnerability_type == VulnerabilityType::Dust)
        .count();
    assert_eq!(dust, 2);
    let found = judge(&story, &report, MAP);
    assert!(found.is_empty(), "{found:?}");
    let found = judge(
        &story,
        &with_duplicate(&report, VulnerabilityType::Dust),
        MAP,
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

/// The report with its first finding of `vtype` pushed a second time.
fn with_duplicate(report: &Report, vtype: VulnerabilityType) -> Report {
    let mut twice = report.clone();
    let first = report
        .findings
        .iter()
        .find(|f| f.vulnerability_type == vtype)
        .expect("the finding to duplicate")
        .clone();
    twice.findings.push(first);
    twice
}

#[test]
fn the_oracle_flags_a_finding_reported_twice() {
    // Once planted, once explained by a row (MergeClusters plants CLUSTER_MERGE and the
    // co-spend of two own addresses brings CIOH), once planted wallet-wide: each
    // explains one.
    for (pieces, vtype) in [
        (vec![Piece::SpendTwoInputs], VulnerabilityType::Cioh),
        (vec![Piece::MergeClusters], VulnerabilityType::Cioh),
        (
            vec![Piece::PeelChain { hops: 2 }],
            VulnerabilityType::ChangeDetection,
        ),
        (
            vec![Piece::RepeatPattern],
            VulnerabilityType::BehavioralFingerprint,
        ),
    ] {
        let (story, report) = scan(&pieces);
        assert!(judge(&story, &report, MAP).is_empty());
        let found = judge(&story, &with_duplicate(&report, vtype), MAP);
        assert_eq!(found.len(), 1, "{}: {found:?}", describe(&pieces));
        assert!(
            found[0].starts_with(&format!("false positive: finding {vtype}")),
            "{found:?}"
        );
    }
}

#[test]
fn the_oracle_flags_a_conflicted_tx_the_report_forgets() {
    let mut story = build(&[Piece::ConflictedTx]);
    story.history.left_out.conflicted.clear();
    let found = judge(&story, &story.scan(), MAP);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("does not name the conflicted TX"),
        "{found:?}"
    );
}

#[test]
fn the_oracle_flags_a_finding_that_names_a_conflicted_tx() {
    // The conflicted TX is left out of the analysis: no finding may name it, in its
    // description or in its details.
    let (story, report) = scan(&[Piece::ConflictedTx, Piece::ReceiveReused]);
    assert!(judge(&story, &report, MAP).is_empty());
    let conflicted = story.conflicted[0].to_string();
    let reuse = report
        .findings
        .iter()
        .position(|f| f.vulnerability_type == VulnerabilityType::AddressReuse)
        .expect("the reuse ReceiveReused planted");
    let mut in_description = report.clone();
    in_description.findings[reuse].description += &format!(", then spent by {conflicted}");
    let mut in_details = report.clone();
    in_details.findings[reuse]
        .details
        .as_mut()
        .expect("details")["spent_by"] = serde_json::json!(conflicted);
    for (case, named) in [("description", in_description), ("details", in_details)] {
        let found = judge(&story, &named, MAP);
        assert_eq!(found.len(), 1, "{case}: {found:?}");
        assert!(
            found[0].contains(&format!("mentions the conflicted TX {conflicted}")),
            "{case}: {found:?}"
        );
    }
}

// ─── the implication map, one test per row ──────────────────────────────────

/// The implied finding appears in the minimal story, the full map explains it, and
/// the map without the row does not.
fn assert_row_needed(pieces: &[Piece], by: By, implied: VulnerabilityType) {
    let (story, report) = scan(pieces);
    assert!(
        has(&report, Kind::Finding, implied),
        "{} does not bring {implied} along",
        describe(pieces)
    );
    let found = judge(&story, &report, MAP);
    assert!(found.is_empty(), "{found:?}");

    let is_row = |row: &Implication| {
        row.implied == implied
            && match (row.by, by) {
                (By::Piece(p), By::Piece(q)) => p.same_kind(&q),
                (By::OwnInputsFromDifferentAddresses, By::OwnInputsFromDifferentAddresses)
                | (By::SendsShareAHabit, By::SendsShareAHabit) => true,
                _ => false,
            }
    };
    let row = MAP
        .iter()
        .find(|row| is_row(row))
        .expect("the row is in the map");
    let without: Vec<Implication> = MAP.iter().copied().filter(|r| !is_row(r)).collect();
    assert_eq!(without.len(), MAP.len() - 1);
    let found = judge(&story, &report, &without);
    let needle = format!("false positive: finding {implied}");
    assert!(
        found.iter().any(|p| p.starts_with(&needle)),
        "the row \"{}\" is not needed: {found:?}",
        row.why
    );
}

#[test]
fn row_spends_of_two_own_addresses_bring_cioh() {
    // MergeClusters plants CLUSTER_MERGE only; the CIOH of its co-spend is the row's.
    assert_row_needed(
        &[Piece::MergeClusters],
        By::OwnInputsFromDifferentAddresses,
        VulnerabilityType::Cioh,
    );
}

#[test]
fn row_sends_that_share_a_habit_bring_a_fingerprint() {
    // Three peel hops have two outputs each: a habit no piece planted.
    assert_row_needed(
        &[Piece::PeelChain { hops: 3 }],
        By::SendsShareAHabit,
        VulnerabilityType::BehavioralFingerprint,
    );
}

#[test]
fn row_consolidate_brings_cluster_merge() {
    let piece = Piece::Consolidate;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::ClusterMerge);
}

#[test]
fn row_spend_two_inputs_brings_cluster_merge() {
    let piece = Piece::SpendTwoInputs;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::ClusterMerge);
}

#[test]
fn row_spend_dust_brings_dust() {
    let piece = Piece::SpendDust;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::Dust);
}

#[test]
fn row_spend_dust_brings_cluster_merge() {
    let piece = Piece::SpendDust;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::ClusterMerge);
}

#[test]
fn row_peel_chain_brings_change_detection() {
    let piece = Piece::PeelChain { hops: 2 };
    assert_row_needed(
        &[piece],
        By::Piece(piece),
        VulnerabilityType::ChangeDetection,
    );
}

#[test]
fn row_leave_dormant_brings_utxo_age_spread() {
    let piece = Piece::LeaveDormant;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::UtxoAgeSpread);
}

#[test]
fn row_mix_script_types_brings_cluster_merge() {
    let piece = Piece::MixScriptTypes;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::ClusterMerge);
}

#[test]
fn row_unnecessary_input_brings_cluster_merge() {
    let piece = Piece::UnnecessaryInput;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::ClusterMerge);
}

#[test]
fn row_deterministic_split_brings_cluster_merge() {
    let piece = Piece::DeterministicSplit;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::ClusterMerge);
}

#[test]
fn row_deterministic_split_ambiguous_brings_cluster_merge() {
    let piece = Piece::DeterministicSplitAmbiguous;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::ClusterMerge);
}

#[test]
fn row_toxic_change_brings_cluster_merge() {
    let piece = Piece::ToxicChange;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::ClusterMerge);
}

#[test]
fn row_tainted_spent_together_brings_cluster_merge() {
    let piece = Piece::ReceiveTaintedSpentTogether;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::ClusterMerge);
}

#[test]
fn row_spend_same_address_brings_address_reuse() {
    let piece = Piece::SpendSameAddress;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::AddressReuse);
}

#[test]
fn row_change_back_to_input_brings_address_reuse() {
    let piece = Piece::ChangeBackToInput;
    assert_row_needed(&[piece], By::Piece(piece), VulnerabilityType::AddressReuse);
}

#[test]
fn every_row_has_a_test() {
    // The tests above cover the map row by row; this keeps the count honest.
    assert_eq!(MAP.len(), 16);
}

#[test]
fn a_row_is_no_wider_than_it_states() {
    // SpendSameAddress spends two coins of one address and brings that address's reuse
    // along; ReceiveFresh brings nothing. Each report below steps past one limit of a row:
    // its kind, the transactions and addresses of its piece, its spends of two addresses.
    let (story, report) = scan(&[Piece::ReceiveFresh, Piece::SpendSameAddress]);
    assert!(judge(&story, &report, MAP).is_empty());
    let reuse = report
        .findings
        .iter()
        .find(|f| f.vulnerability_type == VulnerabilityType::AddressReuse)
        .expect("the reuse SpendSameAddress brings along")
        .clone();
    let reused = oracle::locate(&reuse);
    let fresh = story.history.wallet_txs[0]
        .address
        .clone()
        .expect("the fresh receive has an address")
        .assume_checked()
        .to_string();
    let spend = story.sends[0].txid;

    let mut as_warning = report.clone();
    as_warning
        .findings
        .retain(|f| f.vulnerability_type != VulnerabilityType::AddressReuse);
    as_warning.warnings.push(reuse.clone());
    let mut at_fresh = report.clone();
    let mut elsewhere = reuse;
    elsewhere.details.as_mut().expect("details")["address"] = serde_json::json!(fresh);
    at_fresh.findings.push(elsewhere);
    let mut cioh = report.clone();
    cioh.findings.push(stealth_engine::Finding {
        vulnerability_type: VulnerabilityType::Cioh,
        severity: stealth_engine::Severity::High,
        description: "Common input ownership".into(),
        details: Some(serde_json::json!({ "txid": spend.to_string() })),
        correction: None,
    });

    for (case, wider, expected) in [
        (
            "the implied reuse as a warning",
            as_warning,
            format!("warning ADDRESS_REUSE at {reused}"),
        ),
        (
            "a reuse at ReceiveFresh's address",
            at_fresh,
            format!("finding ADDRESS_REUSE at address {fresh}"),
        ),
        (
            "a CIOH on a spend of one address",
            cioh,
            format!("finding CIOH at TX {spend}"),
        ),
    ] {
        let found = judge(&story, &wider, MAP);
        assert_eq!(found.len(), 1, "{case}: {found:?}");
        assert!(
            found[0].starts_with(&format!("false positive: {expected}")),
            "{case}: {found:?}"
        );
    }

    // PeelChain brings change detection along on its own hops, and SpendTwoInputs a CIOH on
    // its spend of two addresses; neither row reaches SpendSameAddress's spend of one address
    // in the same story.
    let (story, report) = scan(&[
        Piece::SpendSameAddress,
        Piece::PeelChain { hops: 2 },
        Piece::SpendTwoInputs,
    ]);
    assert!(judge(&story, &report, MAP).is_empty());
    let spend = story.sends[0].txid;
    assert_eq!(story.sends[0].own_addresses, 1);
    for vtype in [VulnerabilityType::ChangeDetection, VulnerabilityType::Cioh] {
        let mut wider = report.clone();
        wider.findings.push(stealth_engine::Finding {
            vulnerability_type: vtype,
            severity: stealth_engine::Severity::High,
            description: "on another piece's spend".into(),
            details: Some(serde_json::json!({ "txid": spend.to_string() })),
            correction: None,
        });
        let found = judge(&story, &wider, MAP);
        assert_eq!(found.len(), 1, "{vtype}: {found:?}");
        assert!(
            found[0].starts_with(&format!("false positive: finding {vtype} at TX {spend}")),
            "{vtype}: {found:?}"
        );
    }
}

// ─── the property ───────────────────────────────────────────────────────────

fn piece() -> impl Strategy<Value = Piece> {
    (prop::sample::select(Piece::all()), 2u8..=4).prop_map(|(piece, hops)| match piece {
        Piece::PeelChain { .. } => Piece::PeelChain { hops },
        other => other,
    })
}

fn story_pieces() -> impl Strategy<Value = Vec<Piece>> {
    prop::collection::vec(piece(), 1..=12)
}

// A failure is persisted to engine/tests/harness/main.proptest-regressions, next to this
// file; committing that file is intended, so every run replays the story first.
proptest! {
    #![proptest_config(ProptestConfig {
        cases: 512,
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource("proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn the_report_carries_exactly_what_the_story_planted(pieces in story_pieces()) {
        let found = problems(&pieces);
        prop_assert!(
            found.is_empty(),
            "story {} (replay: STEALTH_STORY='{}' cargo test -p stealth-engine --test harness \
             replay_story_from_env -- --ignored --nocapture)\n{}",
            describe(&pieces),
            describe(&pieces),
            found.join("\n")
        );
    }
}

// ─── the regtest tier ───────────────────────────────────────────────────────

/// One short story end to end on a regtest node: the pieces become real transactions,
/// the gateway scans the harness wallet's descriptors and the oracle judges the report.
/// SpreadAges holds coins 15 blocks apart, so its age spread is reported only if the
/// blocks between two levels of confirmations are mined. A story with a piece the tier
/// cannot build is refused.
#[test]
fn a_short_story_holds_on_regtest() {
    let mut stage = regtest::Stage::start();
    let refused = stage
        .problems(&[Piece::ConflictedTx])
        .expect_err("a piece the tier cannot build is refused");
    assert!(
        refused.starts_with("ConflictedTx cannot be built on regtest"),
        "{refused}"
    );
    let pieces = [
        Piece::ReceiveReused,
        Piece::SpendTwoInputs,
        Piece::SpreadAges,
    ];
    let (realized, problems) = stage.problems(&pieces).expect("the story is realised");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(
        [
            VulnerabilityType::Cioh,
            VulnerabilityType::AddressReuse,
            VulnerabilityType::UtxoAgeSpread,
        ]
        .into_iter()
        .all(|vtype| has(&realized.report, Kind::Finding, vtype)),
        "{:#?}",
        realized.report
    );
    assert!(realized.elapsed_ms < 60_000, "{} ms", realized.elapsed_ms);
    let datadir = stage.datadir().to_path_buf();
    let name = datadir
        .file_name()
        .and_then(|n| n.to_str())
        .expect("a directory name");
    assert!(
        name.starts_with(&format!("stealth-harness-{}-", std::process::id())),
        "{name}"
    );
    assert!(
        datadir.join("regtest/bitcoind.pid").exists(),
        "the node runs"
    );
    drop(stage);
    assert!(
        !datadir.exists(),
        "the node's directory goes with the stage"
    );
}

/// The fee rate is the one habit the regtest tier cannot realise (`regtest::judged`):
/// a wallet whose only habit would be an aligned fee rate is judged clean, and the only
/// fingerprint the engine may report for it is made of the fee rate alone.
#[test]
fn a_varied_wallet_shows_no_fingerprint_on_regtest() {
    let mut stage = regtest::Stage::start();
    let (realized, problems) = stage
        .problems(&[Piece::RepeatPatternVaried])
        .expect("the story is realised");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(
        !has(
            &regtest::judged(&realized.report),
            Kind::Finding,
            VulnerabilityType::BehavioralFingerprint
        ),
        "{:#?}",
        realized.report.findings
    );
    for finding in realized
        .report
        .findings
        .iter()
        .filter(|f| f.vulnerability_type == VulnerabilityType::BehavioralFingerprint)
    {
        let patterns = finding
            .details
            .as_ref()
            .and_then(|d| d["patterns"].as_array())
            .cloned()
            .unwrap_or_default();
        assert!(
            !patterns.is_empty()
                && patterns
                    .iter()
                    .all(|p| p.as_str().is_some_and(|p| p.contains("fee rate"))),
            "only the fee rate is left out: {patterns:?}"
        );
    }
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// The smallest story still failing for the same defect: pieces are dropped one at a
/// time, front to back, and a drop is kept when the story still fails with the
/// signature of `problems`. A drop that leaves another failure standing (a piece that
/// always fails next to one carrying a new defect) is not kept, so no defect is lost.
fn shrink_with(
    mut judge: impl FnMut(&[Piece]) -> Option<Vec<String>>,
    pieces: &[Piece],
    problems: &[String],
) -> Vec<Piece> {
    let wanted = signature(problems);
    let mut current = pieces.to_vec();
    let mut index = 0;
    while current.len() > 1 && index < current.len() {
        let mut candidate = current.clone();
        candidate.remove(index);
        match judge(&candidate) {
            Some(found) if signature(&found) == wanted => current = candidate,
            _ => index += 1,
        }
    }
    current
}

fn shrink_on_regtest(
    stage: &mut regtest::Stage,
    pieces: &[Piece],
    problems: &[String],
) -> Vec<Piece> {
    shrink_with(
        |candidate| {
            regtest::halt_if_stopping();
            caught(|| stage.problems(candidate))
                .ok()
                .map(|(_, found)| found)
        },
        pieces,
        problems,
    )
}

#[test]
fn shrinking_keeps_the_defect_next_to_a_piece_that_always_fails() {
    // ReceiveDust carries a new defect ("defect A"); DustAttackLowDiversity fails on its
    // own ("defect B"), whatever the story. Dropping ReceiveDust would still fail, for
    // B alone: that drop loses A, so the shrunk story keeps both pieces.
    let judge = |pieces: &[Piece]| {
        let mut found = Vec::new();
        if pieces.contains(&Piece::ReceiveDust) {
            found.push("defect A at tx 1111".to_owned());
        }
        if pieces.contains(&Piece::DustAttackLowDiversity) {
            found.push("defect B at tx 2222".to_owned());
        }
        Some(found)
    };
    let story = [
        Piece::ReceiveFresh,
        Piece::ReceiveDust,
        Piece::DustAttackLowDiversity,
        Piece::SpreadAges,
    ];
    let problems = judge(&story).expect("judged");
    assert_eq!(
        shrink_with(judge, &story, &problems),
        [Piece::ReceiveDust, Piece::DustAttackLowDiversity]
    );

    // Alone, a defect met on its own shrinks to the piece that carries it.
    let story = [Piece::ReceiveFresh, Piece::DustAttackLowDiversity];
    let problems = judge(&story).expect("judged");
    assert_eq!(
        shrink_with(judge, &story, &problems),
        [Piece::DustAttackLowDiversity]
    );

    // A candidate that cannot be realised is not a kept drop either.
    let story = [Piece::ReceiveFresh, Piece::ReceiveDust];
    let problems = judge(&story).expect("judged");
    let flaky = |pieces: &[Piece]| (pieces.len() > 1).then(|| judge(pieces)).flatten();
    assert_eq!(shrink_with(flaky, &story, &problems), story);
}

#[test]
fn two_defects_of_one_detector_do_not_share_a_signature() {
    // Three oracle problems as oracle::judge words them: a wrong severity, dust-attack
    // evidence where none is due and a finding reported as a warning. Three defects.
    let severity = [
        "DUST at output aa:1 (planted by OwnSmallChange): severity HIGH instead of LOW".to_owned(),
    ];
    let evidence = [
        "DUST at output bb:0 (planted by DustAttackLowDiversity): dust-attack evidence where \
         none is due"
            .to_owned(),
    ];
    let kind = [
        "DUST at output cc:0 (planted by ReceiveDust) was expected as a finding but reported \
         as a warning"
            .to_owned(),
    ];
    assert_ne!(signature(&severity), signature(&evidence));
    assert_ne!(signature(&severity), signature(&kind));
}

#[test]
fn shrinking_does_not_trade_a_defect_for_another_of_the_same_detector() {
    // OwnSmallChange carries a wrong severity; DustAttackLowDiversity, dust-attack evidence
    // where none is due. The story fails for the first only while both pieces are there.
    let judge = |pieces: &[Piece]| {
        if pieces.contains(&Piece::OwnSmallChange)
            && pieces.contains(&Piece::DustAttackLowDiversity)
        {
            Some(vec![
                "DUST at output aa:1 (planted by OwnSmallChange): severity HIGH instead of LOW"
                    .to_owned(),
            ])
        } else if pieces.contains(&Piece::DustAttackLowDiversity) {
            Some(vec![
                "DUST at output bb:0 (planted by DustAttackLowDiversity): dust-attack evidence \
                 where none is due"
                    .to_owned(),
            ])
        } else {
            Some(Vec::new())
        }
    };
    let story = [Piece::OwnSmallChange, Piece::DustAttackLowDiversity];
    let problems = judge(&story).expect("judged");
    assert_eq!(shrink_with(judge, &story, &problems), story);
}

#[test]
fn a_defect_shrinks_through_the_new_ids_of_each_realisation() {
    // On a node every realisation of a story draws new txids and addresses: the same
    // defect comes back under other ids, and the drops that keep it are kept.
    use bitcoin::hashes::Hash as _;
    let mut realisations = 0u8;
    let mut judge = |pieces: &[Piece]| {
        realisations += 1;
        let txid = format!("{realisations:064x}");
        let address = bitcoin::Address::from_script(
            &bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                [realisations; 20],
            )),
            bitcoin::Network::Regtest,
        )
        .expect("an address");
        let mut found = Vec::new();
        if pieces.contains(&Piece::OwnSmallChange) {
            found.push(format!(
                "DUST at output {txid}:1 (planted by OwnSmallChange): severity HIGH instead of LOW"
            ));
            found.push(format!(
                "false positive: finding ADDRESS_REUSE at address {address} that no piece \
                 planted: Address {address} (receive) reused across 2 transactions"
            ));
        }
        Some(found)
    };
    let story = [
        Piece::ReceiveFresh,
        Piece::OwnSmallChange,
        Piece::SpreadAges,
    ];
    let problems = judge(&story).expect("judged");
    assert_eq!(
        shrink_with(judge, &story, &problems),
        [Piece::OwnSmallChange]
    );
}

#[test]
fn a_piece_drawn_twice_shrinks_to_one_copy() {
    // The tier draws pieces with repetition: a piece that always fails, twice in a
    // story, gives the same problem under two txids.
    let mut txids = 0u8;
    let mut judge = |pieces: &[Piece]| {
        let mut found = Vec::new();
        for piece in pieces {
            if *piece == Piece::DustAttackLowDiversity {
                txids += 1;
                let txid = format!("{txids:064x}");
                found.push(format!(
                    "false positive: finding EXCHANGE_ORIGIN at TX {txid} that no piece \
                     planted: TX {txid} looks like an exchange batch withdrawal (2 signal(s))"
                ));
            }
        }
        Some(found)
    };
    let story = [
        Piece::DustAttackLowDiversity,
        Piece::ReceiveFresh,
        Piece::DustAttackLowDiversity,
    ];
    let problems = judge(&story).expect("judged");
    assert_eq!(
        shrink_with(judge, &story, &problems),
        [Piece::DustAttackLowDiversity]
    );
}

#[test]
fn a_defect_shrinks_when_its_problems_come_back_in_another_order() {
    // The report sorts a type's findings by their descriptions, ids included, and each
    // realisation draws new ids: one story's problems can come back in another order.
    let mut realisations = 0u8;
    let mut judge = |pieces: &[Piece]| {
        realisations += 1;
        let txid = format!("{realisations:064x}");
        let mut found = Vec::new();
        if pieces.contains(&Piece::ReceiveDust) {
            found.push(format!("defect A at tx {txid}"));
        }
        if pieces.contains(&Piece::DustAttackLowDiversity) {
            found.push(format!("defect B at tx {txid}"));
        }
        if realisations.is_multiple_of(2) {
            found.reverse();
        }
        Some(found)
    };
    let story = [
        Piece::ReceiveFresh,
        Piece::ReceiveDust,
        Piece::DustAttackLowDiversity,
    ];
    let problems = judge(&story).expect("judged");
    assert_eq!(
        shrink_with(judge, &story, &problems),
        [Piece::ReceiveDust, Piece::DustAttackLowDiversity]
    );
}

/// The pieces the regtest tier builds, and the strategy drawing its stories from them.
fn regtest_pieces() -> Vec<Piece> {
    Piece::all()
        .into_iter()
        .filter(|p| p.regtest_skip().is_none())
        .collect()
}

#[test]
fn the_tier_draws_every_piece_it_can_build_and_no_other() {
    let drawn = regtest_pieces();
    for piece in Piece::all() {
        assert_eq!(
            drawn.contains(&piece),
            piece.regtest_skip().is_none(),
            "{piece}"
        );
    }
}

/// The outcome of `run`, with a panic inside it turned into an error that carries the
/// panic message: one story that trips (a builder assertion, a node call) is then its
/// own failure in the report, and the tier goes on to the next story.
fn caught<T>(run: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(outcome) => outcome,
        Err(payload) => {
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_else(|| "no message".to_owned());
            Err(format!("panicked: {message}"))
        }
    }
}

#[test]
fn a_panic_inside_a_story_is_its_failure_not_the_tiers() {
    let text: Result<(), String> = caught(|| panic!("the builder tripped over {}", 7));
    assert_eq!(text, Err("panicked: the builder tripped over 7".to_owned()));
    let literal: Result<(), String> = caught(|| panic!("a literal"));
    assert_eq!(literal, Err("panicked: a literal".to_owned()));
    assert_eq!(caught(|| Ok::<u8, String>(3)), Ok(3));
    assert_eq!(
        caught(|| Err::<u8, String>("why".into())),
        Err("why".into())
    );
}

fn regtest_story_pieces() -> impl Strategy<Value = Vec<Piece>> {
    let piece =
        (prop::sample::select(regtest_pieces()), 2u8..=4).prop_map(|(piece, hops)| match piece {
            Piece::PeelChain { .. } => Piece::PeelChain { hops },
            other => other,
        });
    prop::collection::vec(piece, 1..=12)
}

/// How many draws the tier makes, at most, for each random story asked for.
const DRAWS_PER_CASE: usize = 50;

/// The stories a run realises and how drawing them went.
struct Selection<T> {
    stories: Vec<T>,
    /// How many of `stories` were drawn: the ones after the fixed stories.
    random: usize,
    /// Fixed or drawn stories left out as duplicates.
    skipped: usize,
    draws: usize,
}

/// The stories a run realises: `fixed` first, then up to `cases` drawn stories, each
/// story (its pieces in order) at most once. Drawing stops after `DRAWS_PER_CASE` draws
/// for each story asked for, so a space with fewer stories than asked for still ends.
fn unique_stories<T: PartialEq>(
    fixed: Vec<T>,
    mut draw: impl FnMut() -> T,
    cases: usize,
) -> Selection<T> {
    let mut stories: Vec<T> = Vec::with_capacity(fixed.len() + cases);
    let mut skipped = 0;
    for story in fixed {
        if stories.contains(&story) {
            skipped += 1;
        } else {
            stories.push(story);
        }
    }
    let fixed_count = stories.len();
    let max_draws = cases.saturating_mul(DRAWS_PER_CASE);
    let mut draws = 0;
    while stories.len() < fixed_count + cases && draws < max_draws {
        draws += 1;
        let story = draw();
        if stories.contains(&story) {
            skipped += 1;
        } else {
            stories.push(story);
        }
    }
    Selection {
        random: stories.len() - fixed_count,
        stories,
        skipped,
        draws,
    }
}

impl<T> Selection<T> {
    /// What the tier prints before its first story: a note when the draw found fewer
    /// random stories than the `cases` asked for, then the header line.
    fn header(&self, seed: u64, cases: usize) -> Vec<String> {
        let mut lines = Vec::new();
        if self.random < cases {
            lines.push(format!(
                "only {} unique random stories found in {} draws; running those",
                self.random, self.draws
            ));
        }
        lines.push(format!(
            "regtest tier: seed {seed}, {} stories ({} random, {} duplicates skipped)",
            self.stories.len(),
            self.random,
            self.skipped
        ));
        lines
    }
}

/// A draw that walks through `sequence` in order, then repeats its last story.
fn scripted(sequence: Vec<Vec<u8>>) -> impl FnMut() -> Vec<u8> {
    let mut next = 0;
    move || {
        let story = sequence[next.min(sequence.len() - 1)].clone();
        next += 1;
        story
    }
}

fn has_no_duplicate(stories: &[Vec<u8>]) -> bool {
    stories
        .iter()
        .enumerate()
        .all(|(i, story)| !stories[..i].contains(story))
}

#[test]
fn a_drawn_story_equal_to_a_fixed_or_earlier_one_is_skipped() {
    let fixed = vec![vec![1], vec![2], vec![1, 2]];
    let draw = scripted(vec![
        vec![1],
        vec![3],
        vec![3],
        vec![1, 2],
        vec![2, 1],
        vec![4],
    ]);
    let selection = unique_stories(fixed.clone(), draw, 3);
    let stories = &selection.stories;
    assert!(has_no_duplicate(stories), "{stories:?}");
    assert_eq!(&stories[..3], &fixed[..]);
    assert_eq!(&stories[3..], &[vec![3], vec![2, 1], vec![4]]);
    assert_eq!(selection.skipped, 3);
}

#[test]
fn a_repeated_fixed_story_is_kept_once() {
    let draw = scripted(vec![vec![5]]);
    let selection = unique_stories(vec![vec![1], vec![1]], draw, 1);
    assert_eq!(selection.stories, vec![vec![1], vec![5]]);
    assert_eq!(
        selection.header(7, 1),
        ["regtest tier: seed 7, 2 stories (1 random, 1 duplicates skipped)"]
    );
}

#[test]
fn the_requested_count_is_reached_when_the_space_allows() {
    let mut n = 0u8;
    let draw = move || {
        n = n.wrapping_add(1);
        vec![n % 7]
    };
    let selection = unique_stories(vec![vec![0]], draw, 6);
    assert_eq!(selection.stories.len(), 7);
    assert!(has_no_duplicate(&selection.stories));
}

#[test]
fn drawing_stops_at_the_bound_when_the_space_is_tiny() {
    let mut draws = 0usize;
    let draw = || {
        draws += 1;
        vec![draws as u8 % 2]
    };
    let selection = unique_stories(Vec::new(), draw, 10);
    assert_eq!(selection.stories, vec![vec![1], vec![0]]);
    assert_eq!(draws, 500);
    assert_eq!(
        selection.header(7, 10),
        [
            "only 2 unique random stories found in 500 draws; running those",
            "regtest tier: seed 7, 2 stories (2 random, 498 duplicates skipped)",
        ]
    );
}

#[test]
fn one_seed_draws_one_list_of_regtest_stories() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{RngAlgorithm, TestRng, TestRunner};
    let list = |seed: u8| {
        let mut runner = TestRunner::new_with_rng(
            ProptestConfig::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
        );
        let draw = || {
            regtest_story_pieces()
                .new_tree(&mut runner)
                .expect("a story is drawn")
                .current()
        };
        unique_stories(Vec::new(), draw, 30).stories
    };
    assert_eq!(list(7), list(7));
    assert_ne!(list(7), list(8));
}

/// What a failure is about: its problems without their ids, which every realisation of a
/// story draws anew. Two stories with one signature share a shrunk case, so a defect the
/// run meets again is not shrunk again.
fn signature(problems: &[String]) -> Vec<String> {
    let mut masked: Vec<String> = problems.iter().map(|p| without_ids(p)).collect();
    masked.sort();
    masked.dedup();
    masked
}

/// `text` with each txid in it written `<txid>` and each address `<address>`; every
/// other word, the detector, the piece and what is wrong, is kept.
fn without_ids(text: &str) -> String {
    let mut masked = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        let (word, tail) = rest.split_at(end);
        if word.len() == 64 && word.bytes().all(|b| b.is_ascii_hexdigit()) {
            masked.push_str("<txid>");
        } else if !word.is_empty() && word.parse::<story::Addr>().is_ok() {
            masked.push_str("<address>");
        } else {
            masked.push_str(word);
        }
        let mut chars = tail.chars();
        masked.extend(chars.next());
        rest = chars.as_str();
    }
    masked
}

/// The regtest tier: every piece alone, every piece once, then random stories, each
/// realised on a throwaway node and judged by the oracle. `STEALTH_REGTEST_CASES` random
/// stories (40 by default) from `STEALTH_REGTEST_SEED` (the clock by default); a failure
/// is shrunk and, with `STEALTH_REPORT_DIR` set, written to `<dir>/<date>-regtest.md`.
#[test]
#[ignore = "the regtest tier runs on demand: cargo test ... regtest_tier -- --ignored --nocapture"]
fn regtest_tier() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{RngAlgorithm, TestRng, TestRunner};

    let cases: usize = env_or("STEALTH_REGTEST_CASES", 40);
    let seed: u64 = env_or(
        "STEALTH_REGTEST_SEED",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    );
    let mut seed_bytes = [0u8; 32];
    seed_bytes[..8].copy_from_slice(&seed.to_le_bytes());
    let mut runner = TestRunner::new_with_rng(
        ProptestConfig::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    for piece in Piece::all() {
        if let Some(why) = piece.regtest_skip() {
            println!("skipping {piece}: {why}");
        }
    }
    let mut fixed: Vec<Vec<Piece>> = regtest_pieces().into_iter().map(|p| vec![p]).collect();
    fixed.push(regtest_pieces());
    let draw = || {
        regtest_story_pieces()
            .new_tree(&mut runner)
            .expect("a story is drawn")
            .current()
    };
    let selection = unique_stories(fixed, draw, cases);
    for line in selection.header(seed, cases) {
        println!("{line}");
    }
    let stories = selection.stories;

    let started = std::time::Instant::now();
    let mut stage = regtest::Stage::start();
    let mut failures: Vec<report::Failure> = Vec::new();
    let mut shrunk_by_signature: Vec<(Vec<String>, Vec<Piece>)> = Vec::new();
    for (n, pieces) in stories.iter().enumerate() {
        regtest::halt_if_stopping();
        let label = format!("story {}/{}: {}", n + 1, stories.len(), describe(pieces));
        match caught(|| stage.problems(pieces)) {
            Ok((realized, problems)) if problems.is_empty() => {
                println!("{label}: ok ({} ms)", realized.elapsed_ms);
            }
            Ok((realized, problems)) => {
                // Once a stop is under way the problems are the shutdown's, not the story's.
                regtest::halt_if_stopping();
                println!("{label}: FAILED\n  {}", problems.join("\n  "));
                let signature = signature(&problems);
                let shrunk = match shrunk_by_signature.iter().find(|(s, _)| *s == signature) {
                    Some((_, shrunk)) => shrunk.clone(),
                    None => {
                        let shrunk = shrink_on_regtest(&mut stage, pieces, &problems);
                        shrunk_by_signature.push((signature, shrunk.clone()));
                        shrunk
                    }
                };
                println!("  shrunk to {}", describe(&shrunk));
                failures.push(report::Failure::from_realized(
                    pieces, &shrunk, &realized, &problems,
                ));
            }
            Err(why) => {
                regtest::halt_if_stopping();
                println!("{label}: could not be realised: {why}");
                failures.push(report::Failure {
                    pieces: pieces.clone(),
                    shrunk: pieces.clone(),
                    expected: Vec::new(),
                    reported: Vec::new(),
                    problems: vec![format!("not realised on regtest: {why}")],
                });
            }
        }
    }
    regtest::halt_if_stopping();
    let elapsed = started.elapsed();
    println!(
        "regtest tier: {} stories in {:.1} s, {} failed (seed {seed})",
        stories.len(),
        elapsed.as_secs_f64(),
        failures.len()
    );
    if failures.is_empty() {
        return;
    }
    let date = report::date(std::env::var("STEALTH_REPORT_DATE").ok());
    let text = report::render("regtest", &date, seed, cases, &failures);
    if let Ok(dir) = std::env::var("STEALTH_REPORT_DIR") {
        let path = report::path(&dir, &date, "regtest");
        // Written whole before a stop, or not at all: a signal from here on waits for it.
        let written = regtest::unless_stopping(|| {
            std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, &text))
        });
        let Some(written) = written else {
            regtest::halt_if_stopping();
            return;
        };
        written.expect("the report is written");
        println!("report written to {}", path.display());
    } else {
        println!("{text}");
    }
    panic!(
        "{} of {} stories failed on regtest",
        failures.len(),
        stories.len()
    );
}

/// Realises the story in `STEALTH_STORY` on regtest, prints the report and judges it.
#[test]
#[ignore = "run on demand with STEALTH_STORY set"]
fn replay_story_on_regtest() {
    let text = std::env::var("STEALTH_STORY").expect("STEALTH_STORY is set");
    let pieces = parse_story(&text).expect("STEALTH_STORY parses");
    let mut stage = regtest::Stage::start();
    let (realized, problems) = stage.problems(&pieces).expect("the story is realised");
    println!(
        "{}",
        serde_json::to_string_pretty(&realized.report).expect("report serialises")
    );
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// ─── replay ─────────────────────────────────────────────────────────────────

/// Judges the story in `STEALTH_STORY` (pieces separated by commas, as the property
/// prints them) and prints the report.
#[test]
#[ignore = "run on demand with STEALTH_STORY set"]
fn replay_story_from_env() {
    let text = std::env::var("STEALTH_STORY").expect("STEALTH_STORY is set");
    let pieces = parse_story(&text).expect("STEALTH_STORY parses");
    let (story, report) = scan(&pieces);
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("report serialises")
    );
    let found = judge(&story, &report, MAP);
    assert!(found.is_empty(), "{}", found.join("\n"));
}
