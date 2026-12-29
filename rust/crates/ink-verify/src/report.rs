//! The verification report (spec/ink-format.md section 10.12): result per check with coded findings, the trust roots
//! and instant used, and on every run the list of what was not checked. Text for people, JSON for tools; the JSON
//! member names follow the `verification-report` predicate.
use serde::Serialize;

use crate::codes::{Check, Code, Severity};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub code: Code,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Findings in the order they were found, bounded so a hostile bundle cannot flood the report.
#[derive(Debug, Default)]
pub struct Findings {
    items: Vec<Finding>,
    dropped: usize,
    pub(crate) stopped: bool,
}

const MAX_FINDINGS: usize = 1000;

impl Findings {
    pub fn add(&mut self, code: Code, path: Option<&str>, message: impl Into<String>) {
        if self.items.len() >= MAX_FINDINGS {
            self.dropped += 1;
            // Keep at least one example of every code even after the detail budget runs out.
            if self.has(code) {
                return;
            }
        }
        self.items.push(Finding { code, message: message.into(), path: path.map(str::to_string) });
    }

    pub fn has(&self, code: Code) -> bool {
        self.items.iter().any(|f| f.code == code)
    }

    pub fn items(&self) -> &[Finding] {
        &self.items
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckResult {
    Pass,
    Fail,
    Indeterminate,
    NotChecked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Outcome {
    Pass,
    Fail,
    Indeterminate,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub id: &'static str,
    pub result: CheckResult,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verifier {
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub system: Option<String>,
    pub subjects: Vec<String>,
    pub records: usize,
    pub contents: usize,
    pub anchors: usize,
    pub keys: usize,
    pub trails: Vec<String>,
    pub established: usize,
    pub claimed: usize,
    pub signatures: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub verifier: Verifier,
    pub spec_version: &'static str,
    pub trust_roots: Vec<String>,
    pub as_of: String,
    pub bundle: String,
    pub summary: Summary,
    pub checks: Vec<CheckReport>,
    pub result: Outcome,
    pub limits: Vec<&'static str>,
}

/// What the verifier cannot establish (whitepaper 3 section 2.2), and what this build does not check yet.
pub const LIMITS: [&str; 7] = [
    "test adequacy: a signed pass shows a qualified harness recorded a pass, not that the test exercised the requirement",
    "reviewer diligence: a review record shows a named reviewer recorded an outcome, not that the review was attentive",
    "identity proofing of signers: performed by the deployer and recorded at enrollment",
    "truth of records at the time of writing: anchors protect against later rewrites only",
    "credential revocation outside the supplied authorization intervals, cross-bundle replay, and authenticator attestation",
    "appropriateness of the selected policy, unrecorded real-world events and independent selection of the intended release",
    "full JSON Schema validation of predicate bodies (B-SCHEMA): producers validate; this build checks envelopes, \
statements, headers and the members it relies on",
];

pub fn build(findings: Findings, mut report: Report) -> Report {
    let mut checks = Vec::new();
    for check in Check::ALL {
        let mine: Vec<Finding> = findings.items.iter().filter(|f| f.code.check() == check).cloned().collect();
        let result = if !check.implemented() || (findings.stopped && check != Check::Bundle && mine.is_empty()) {
            CheckResult::NotChecked
        } else if mine.iter().any(|f| f.code.severity() == Severity::Fail) {
            CheckResult::Fail
        } else if mine.iter().any(|f| f.code.severity() == Severity::Indeterminate) {
            CheckResult::Indeterminate
        } else {
            CheckResult::Pass
        };
        checks.push(CheckReport { id: check.id(), result, findings: mine });
    }
    report.result = if checks.iter().any(|c| c.result == CheckResult::Fail) {
        Outcome::Fail
    } else if checks.iter().any(|c| c.result == CheckResult::Indeterminate) {
        Outcome::Indeterminate
    } else {
        Outcome::Pass
    };
    if findings.dropped > 0 {
        report.limits.push("repeated findings omitted after 1000 details");
    }
    report.checks = checks;
    report
}

impl Report {
    /// 0 pass, 1 fail, 3 indeterminate (2 is the CLI's usage error).
    pub fn exit_code(&self) -> i32 {
        match self.result {
            Outcome::Pass => 0,
            Outcome::Fail => 1,
            Outcome::Indeterminate => 3,
        }
    }

    pub fn codes(&self) -> Vec<Code> {
        self.checks.iter().flat_map(|c| c.findings.iter().map(|f| f.code)).collect()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("a report always serialises")
    }

    pub fn to_text(&self) -> String {
        let s = &self.summary;
        let mut out = format!(
            "{} {}  spec {}  as-of {}\nBUNDLE      {}  {}  manifest {}\n",
            self.verifier.name,
            self.verifier.version,
            self.spec_version,
            self.as_of,
            s.system.as_deref().unwrap_or("-"),
            s.subjects.join(", "),
            self.bundle
        );
        out += &format!("ROOTS       {}\n", self.trust_roots.join(", "));
        out += &format!(
            "CONTENTS    {} records, {} content files, {} anchors, {} keys vouched for; trails: {}\n",
            s.records,
            s.contents,
            s.anchors,
            s.keys,
            if s.trails.is_empty() { "-".to_string() } else { s.trails.join("; ") }
        );
        out += &format!("TIME        {} record times established, {} claimed only\n", s.established, s.claimed);
        for line in &s.signatures {
            out += &format!("SIGNATURE   {line}\n");
        }
        for check in &self.checks {
            let label = match check.result {
                CheckResult::Pass => "PASS",
                CheckResult::Fail => "FAIL",
                CheckResult::Indeterminate => "INDETERMINATE",
                CheckResult::NotChecked => "NOT CHECKED",
            };
            out += &format!("{:<11} {label}\n", check.id.to_uppercase());
            for f in &check.findings {
                let at = f.path.as_deref().map(|p| format!(" [{p}]")).unwrap_or_default();
                out += &format!("            {} {}{at}\n", f.code.as_str(), f.message);
            }
        }
        let verdict = match self.result {
            Outcome::Pass => "PASS",
            Outcome::Fail => "FAIL",
            Outcome::Indeterminate => "INDETERMINATE",
        };
        out += &format!("RESULT      {verdict}\nNOT CHECKED\n");
        for limit in &self.limits {
            out += &format!("            - {limit}\n");
        }
        out
    }
}
