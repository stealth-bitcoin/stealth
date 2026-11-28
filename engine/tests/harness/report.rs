//! The failure report of a tier run: what the tier planted, what the engine reported,
//! and how to replay it. Pure text, ending in two empty sections, Diagnosis and
//! Follow-up, for whoever reads the report to fill.

use crate::oracle::reported;
use crate::pieces::Piece;
use crate::regtest::Realized;
use crate::story::describe;

/// One failing story of a run.
#[derive(Debug, Clone)]
pub struct Failure {
    pub pieces: Vec<Piece>,
    /// The smallest story still failing, found by dropping pieces one at a time.
    pub shrunk: Vec<Piece>,
    pub expected: Vec<String>,
    pub reported: Vec<String>,
    pub problems: Vec<String>,
}

impl Failure {
    pub fn from_realized(
        pieces: &[Piece],
        shrunk: &[Piece],
        r: &Realized,
        problems: &[String],
    ) -> Self {
        Failure {
            pieces: pieces.to_vec(),
            shrunk: shrunk.to_vec(),
            expected: r
                .story
                .expectations
                .iter()
                .map(|e| {
                    format!(
                        "{} {} at {} (planted by {})",
                        e.kind, e.vtype, e.at, e.piece
                    )
                })
                .collect(),
            reported: reported(&r.report)
                .iter()
                .map(|r| {
                    format!(
                        "{} {} at {}: {}",
                        r.kind, r.vtype, r.at, r.finding.description
                    )
                })
                .collect(),
            problems: problems.to_vec(),
        }
    }
}

/// The command that replays `pieces` on `tier` and prints its report.
pub fn replay_command(tier: &str, pieces: &[Piece]) -> String {
    let test = match tier {
        "regtest" => "replay_story_on_regtest",
        _ => "replay_story_from_env",
    };
    format!(
        "STEALTH_STORY='{}' cargo test -p stealth-engine --test harness {test} -- --ignored --nocapture",
        describe(pieces)
    )
}

/// The date a report is named by: the one the caller passes, else today's, as
/// `YYYY-MM-DD` in local time.
pub fn date(given: Option<String>) -> String {
    given.filter(|d| !d.is_empty()).unwrap_or_else(today)
}

/// Today in local time, as `date +%F` prints it, read from the C library
/// (no process is started: the tests keep every process isolated); when the C library
/// has no local time, the UTC date.
fn today() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let time = libc::time_t::try_from(seconds).unwrap_or(0);
    let mut local = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: both pointers are valid for the call; localtime_r fills the struct it is
    // given and returns null when it cannot, in which case it is never read.
    let filled = unsafe { libc::localtime_r(&time, local.as_mut_ptr()) };
    if filled.is_null() {
        let (year, month, day) = civil_from_days((seconds / 86_400) as i64);
        return format!("{year:04}-{month:02}-{day:02}");
    }
    // SAFETY: localtime_r returned the struct it filled.
    let local = unsafe { local.assume_init() };
    format!(
        "{:04}-{:02}-{:02}",
        i64::from(local.tm_year) + 1900,
        local.tm_mon + 1,
        local.tm_mday
    )
}

/// The proleptic Gregorian date of a day count since 1970-01-01 (Howard Hinnant's
/// algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Where a report of `tier` dated `date` goes under `dir`.
pub fn path(dir: &str, date: &str, tier: &str) -> std::path::PathBuf {
    std::path::Path::new(dir).join(format!("{date}-{tier}.md"))
}

/// The Markdown report of a failed run.
pub fn render(tier: &str, date: &str, seed: u64, cases: usize, failures: &[Failure]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Detector harness failure: {tier} tier, {date}\n\n"
    ));
    out.push_str(&format!(
        "- Tier: {tier}\n- Seed: {seed}\n- Cases: {cases}\n"
    ));
    out.push_str(&format!("- Failures: {}\n", failures.len()));
    for (n, failure) in failures.iter().enumerate() {
        out.push_str(&format!("\n## Failure {}\n\n", n + 1));
        out.push_str(&format!(
            "- Pieces in order: `{}`\n",
            describe(&failure.pieces)
        ));
        out.push_str(&format!("- Shrunk to: `{}`\n", describe(&failure.shrunk)));
        list(&mut out, "Expected", &failure.expected);
        list(&mut out, "Reported", &failure.reported);
        list(&mut out, "Problems", &failure.problems);
        out.push_str("\n### Replay\n\n```bash\n");
        out.push_str(&replay_command(tier, &failure.shrunk));
        out.push_str("\n```\n");
    }
    out.push_str("\n## Diagnosis\n\n## Follow-up\n");
    out
}

fn list(out: &mut String, title: &str, items: &[String]) {
    out.push_str(&format!("\n### {title}\n\n"));
    if items.is_empty() {
        out.push_str("- (none)\n");
    }
    for item in items {
        out.push_str(&format!("- {item}\n"));
    }
}

// ─── tests ──────────────────────────────────────────────────────────────────

#[test]
fn the_report_carries_the_tier_seed_pieces_expected_reported_and_replay() {
    let failure = Failure {
        pieces: vec![Piece::ReceiveFresh, Piece::PeelChain { hops: 3 }],
        shrunk: vec![Piece::PeelChain { hops: 3 }],
        expected: vec!["finding PEEL_CHAIN at TX aa (planted by PeelChain:3)".into()],
        reported: vec![
            "finding PEEL_CHAIN at TX aa: 3 hops".into(),
            "finding CIOH at TX bb: x".into(),
        ],
        problems: vec!["false positive: finding CIOH at TX bb that no piece planted: x".into()],
    };
    let text = render("regtest", "2026-11-04", 42, 7, &[failure]);
    assert_eq!(
        text,
        "# Detector harness failure: regtest tier, 2026-11-04\n\n\
         - Tier: regtest\n- Seed: 42\n- Cases: 7\n- Failures: 1\n\n\
         ## Failure 1\n\n\
         - Pieces in order: `ReceiveFresh,PeelChain:3`\n\
         - Shrunk to: `PeelChain:3`\n\n\
         ### Expected\n\n- finding PEEL_CHAIN at TX aa (planted by PeelChain:3)\n\n\
         ### Reported\n\n- finding PEEL_CHAIN at TX aa: 3 hops\n- finding CIOH at TX bb: x\n\n\
         ### Problems\n\n- false positive: finding CIOH at TX bb that no piece planted: x\n\n\
         ### Replay\n\n```bash\nSTEALTH_STORY='PeelChain:3' cargo test -p stealth-engine \
         --test harness replay_story_on_regtest -- --ignored --nocapture\n```\n\n\
         ## Diagnosis\n\n## Follow-up\n"
    );
}

#[test]
fn a_report_is_named_by_the_given_date_or_today() {
    assert_eq!(date(Some("2026-11-04".into())), "2026-11-04");
    let today = date(None);
    assert_eq!(today.len(), 10, "{today}");
    assert!(
        today.bytes().enumerate().all(|(n, b)| if n == 4 || n == 7 {
            b == b'-'
        } else {
            b.is_ascii_digit()
        }),
        "{today}"
    );
    assert!(today.starts_with("20"));
    assert_eq!(date(Some(String::new())), today, "an empty date is none");
    let path = path("/reports", &date(None), "regtest");
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("a file name");
    assert_eq!(name, format!("{today}-regtest.md"));
    assert!(!name.starts_with("today"));
}

#[test]
fn the_fallback_calendar_is_right_on_known_days() {
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(civil_from_days(20_760), (2026, 11, 3));
    assert_eq!(civil_from_days(20_879), (2027, 3, 2), "after a February");
    assert_eq!(civil_from_days(21_243), (2028, 2, 29), "a leap day");
}

#[test]
fn an_empty_list_says_so_and_the_memory_tier_replays_in_memory() {
    let failure = Failure {
        pieces: vec![Piece::ReceiveDust],
        shrunk: vec![Piece::ReceiveDust],
        expected: Vec::new(),
        reported: Vec::new(),
        problems: vec!["not realised on regtest: no node".into()],
    };
    let text = render("memory", "d", 1, 0, &[failure]);
    assert!(text.contains("### Expected\n\n- (none)\n"));
    assert!(text.contains("### Reported\n\n- (none)\n"));
    assert!(text.contains("replay_story_from_env -- --ignored"));
    assert!(!text.contains("replay_story_on_regtest"));
}
