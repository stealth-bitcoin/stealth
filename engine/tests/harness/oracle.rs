//! The oracle: compares the report with what the story planted, by type and
//! by transaction (or address), findings and warnings apart.

use std::collections::HashSet;
use std::fmt;

use bitcoin::Txid;
use stealth_engine::{Finding, Report, Severity, VulnerabilityType};

use crate::implications::{fingerprint_expected, Implication};
use crate::story::Story;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Finding,
    Warning,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Kind::Finding => write!(f, "finding"),
            Kind::Warning => write!(f, "warning"),
        }
    }
}

/// What a finding concerns: a transaction, an address, or the wallet as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Where {
    Tx(Txid),
    /// One output of a transaction: dust and toxic change are reported per output.
    Output(Txid, u32),
    Address(String),
    Wallet,
}

impl fmt::Display for Where {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Where::Tx(txid) => write!(f, "TX {txid}"),
            Where::Output(txid, vout) => write!(f, "output {txid}:{vout}"),
            Where::Address(address) => write!(f, "address {address}"),
            Where::Wallet => write!(f, "the wallet"),
        }
    }
}

/// A closer look at a reported finding, beyond its type and place.
#[derive(Debug, Clone)]
pub enum Check {
    Severity(Severity),
    /// `details.origin` of a dust finding.
    Origin(&'static str),
    /// The dust finding carries dust-attack evidence.
    DustAttack,
    /// The dust finding carries no dust-attack evidence.
    NoDustAttack,
    /// One of `details.reasons` of a change finding contains this text.
    ReasonContains(&'static str),
    /// The peel-chain finding lists exactly these hops, in order.
    PeelHops(Vec<Txid>),
}

impl Check {
    fn verify(&self, finding: &Finding) -> Result<(), String> {
        let details = finding.details.clone().unwrap_or_default();
        match self {
            Check::Severity(severity) if finding.severity != *severity => Err(format!(
                "severity {} instead of {severity}",
                finding.severity
            )),
            Check::Origin(origin) if details["origin"] != *origin => {
                Err(format!("origin {} instead of {origin}", details["origin"]))
            }
            Check::DustAttack if details.get("dust_attack").is_none() => {
                Err("no dust-attack evidence".into())
            }
            Check::NoDustAttack if details.get("dust_attack").is_some() => {
                Err("dust-attack evidence where none is due".into())
            }
            Check::ReasonContains(text) => {
                let reasons = details["reasons"].as_array().cloned().unwrap_or_default();
                if reasons
                    .iter()
                    .any(|r| r.as_str().is_some_and(|r| r.contains(text)))
                {
                    Ok(())
                } else {
                    Err(format!("no reason contains {text:?}: {reasons:?}"))
                }
            }
            Check::PeelHops(hops) => {
                let listed: Vec<String> = details["txids"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|t| t.as_str().map(str::to_owned))
                    .collect();
                let expected: Vec<String> = hops.iter().map(Txid::to_string).collect();
                if listed == expected && details["hops"] == hops.len() {
                    Ok(())
                } else {
                    Err(format!("hops {listed:?} instead of {expected:?}"))
                }
            }
            _ => Ok(()),
        }
    }
}

/// A failure a piece planted and the report must carry.
#[derive(Debug, Clone)]
pub struct Expectation {
    pub vtype: VulnerabilityType,
    pub kind: Kind,
    pub at: Where,
    pub checks: Vec<Check>,
    /// The piece that planted it, for the failure message.
    pub piece: String,
}

impl Expectation {
    pub fn new(vtype: VulnerabilityType, kind: Kind, at: Where, piece: &str) -> Self {
        Expectation {
            vtype,
            kind,
            at,
            checks: Vec::new(),
            piece: piece.to_owned(),
        }
    }

    pub fn check(mut self, check: Check) -> Self {
        self.checks.push(check);
        self
    }
}

/// One reported finding or warning, located.
pub struct Reported<'a> {
    pub kind: Kind,
    pub vtype: VulnerabilityType,
    pub at: Where,
    pub finding: &'a Finding,
}

/// Where a reported finding points, read from the details each detector writes.
pub fn locate(finding: &Finding) -> Where {
    let details = finding.details.clone().unwrap_or_default();
    let txid = |key: &str| {
        details[key]
            .as_str()
            .and_then(|t| t.parse::<Txid>().ok())
            .map(Where::Tx)
    };
    let output = |key: &str, vout: &str| match (txid(key), details[vout].as_u64()) {
        (Some(Where::Tx(txid)), Some(vout)) => Some(Where::Output(txid, vout as u32)),
        _ => None,
    };
    match finding.vulnerability_type {
        VulnerabilityType::AddressReuse => details["address"]
            .as_str()
            .map(|a| Where::Address(a.to_owned())),
        VulnerabilityType::Dust => output("txid", "vout"),
        VulnerabilityType::ToxicChange => output("source_txid", "change_vout"),
        VulnerabilityType::PeelChain => txid("start_txid"),
        VulnerabilityType::UtxoAgeSpread
        | VulnerabilityType::DormantUtxos
        | VulnerabilityType::BehavioralFingerprint => Some(Where::Wallet),
        _ => txid("txid"),
    }
    .unwrap_or(Where::Wallet)
}

pub fn reported(report: &Report) -> Vec<Reported<'_>> {
    fn located(kind: Kind, finding: &Finding) -> Reported<'_> {
        Reported {
            kind,
            vtype: finding.vulnerability_type,
            at: locate(finding),
            finding,
        }
    }
    report
        .findings
        .iter()
        .map(|f| located(Kind::Finding, f))
        .chain(report.warnings.iter().map(|f| located(Kind::Warning, f)))
        .collect()
}

/// Everything wrong with `report` for `story`: planted failures it misses, failures
/// nobody planted that `map` does not explain, warnings that came out as findings
/// (or the reverse), and checks a planted finding fails. Empty when the report is right.
pub fn judge(story: &Story, report: &Report, map: &[Implication]) -> Vec<String> {
    let mut problems = Vec::new();
    let reported = reported(report);
    let mut used = vec![false; reported.len()];
    // A planted failure or a row explains one finding per type and place; a second is a duplicate.
    let mut covered: HashSet<(VulnerabilityType, Where)> = HashSet::new();
    let mut excused: HashSet<(usize, VulnerabilityType, Where)> = HashSet::new();

    // The fingerprint is wallet-wide: other pieces' sends can dilute the habit a piece
    // planted, and then no finding is due and none is covered; alone, the piece is held to it.
    let diluted = |e: &Expectation| {
        e.vtype == VulnerabilityType::BehavioralFingerprint
            && story.pieces.len() > 1
            && !fingerprint_expected(&story.sends)
    };
    for expectation in story.expectations.iter().filter(|e| !diluted(e)) {
        let key = (expectation.vtype, expectation.at.clone());
        // A wallet-wide finding is one per wallet, however many pieces plant it.
        if expectation.at == Where::Wallet && covered.contains(&key) {
            continue;
        }
        covered.insert(key);
        let found = reported
            .iter()
            .enumerate()
            .position(|(i, r)| !used[i] && r.vtype == expectation.vtype && r.at == expectation.at);
        let Some(index) = found else {
            problems.push(format!(
                "false negative: {} expected as a {} at {} (planted by {}) was not reported",
                expectation.vtype, expectation.kind, expectation.at, expectation.piece
            ));
            continue;
        };
        used[index] = true;
        let r = &reported[index];
        if r.kind != expectation.kind {
            problems.push(format!(
                "{} at {} (planted by {}) was expected as a {} but reported as a {}",
                r.vtype, r.at, expectation.piece, expectation.kind, r.kind
            ));
        }
        for check in &expectation.checks {
            if let Err(why) = check.verify(r.finding) {
                problems.push(format!(
                    "{} at {} (planted by {}): {why}",
                    r.vtype, r.at, expectation.piece
                ));
            }
        }
    }

    for (index, r) in reported.iter().enumerate() {
        if used[index] {
            continue;
        }
        let key = (r.vtype, r.at.clone());
        let explained = !covered.contains(&key)
            && map.iter().enumerate().any(|(row, implication)| {
                implication.explains(story, r) && excused.insert((row, r.vtype, r.at.clone()))
            });
        if explained {
            continue;
        }
        problems.push(format!(
            "false positive: {} {} at {} that no piece planted: {}",
            r.kind, r.vtype, r.at, r.finding.description
        ));
    }

    for txid in &story.conflicted {
        if !report.stats.conflicted_txids.contains(txid) {
            problems.push(format!("the report does not name the conflicted TX {txid}"));
        }
        let text = txid.to_string();
        for r in &reported {
            let details = r.finding.details.as_ref().map(ToString::to_string);
            if r.finding.description.contains(&text) || details.is_some_and(|d| d.contains(&text)) {
                problems.push(format!(
                    "{} {} mentions the conflicted TX {txid}, which was left out of the analysis",
                    r.kind, r.vtype
                ));
            }
        }
    }

    problems
}
