// Detector-correctness harness: random wallet stories built from pieces of
// known effect, scanned by the engine; the oracle checks the report carries
// exactly the failures the pieces planted, no more and no less.
//
// The property and the per-piece tests run in memory. The regtest tests
// (regtest.rs) realise stories on a throwaway bitcoind, which must be on PATH
// or named by BITCOIND_EXE. To replay a story the property printed, see
// `replay_story_from_env` at the bottom; `replay_story_on_regtest` replays one
// on a node.

mod implications;
mod oracle;
mod pieces;
mod regtest;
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
