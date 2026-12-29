//! The report: every check listed, the standing limits on every run, JSON member names of the verification-report
//! predicate, exit codes 0/1/3, and trust roots never read from the bundle alone.
mod common;
use ink_verify::{parse_root, verify, Limits, Options, Outcome};

/// @req INK-FR-18 INK-INV-03
#[test]
fn a_report_lists_every_check_the_limits_and_uses_the_predicate_member_names() {
    let report = common::run("good/release.ink", "pem");
    assert_eq!(report.result, Outcome::Pass);
    assert_eq!(report.exit_code(), 0);
    let ids: Vec<&str> = report.checks.iter().map(|c| c.id).collect();
    assert_eq!(ids, ["bundle", "trust", "integrity", "time", "authority", "chains", "signers", "complete"]);
    let text = report.to_text();
    for needle in [
        "RESULT      PASS",
        "COMPLETE    PASS",
        "NOT CHECKED",
        "test adequacy",
        "identity proofing",
        "release-approval: Printed Name A",
    ] {
        assert!(text.contains(needle), "text report lacks {needle}");
    }
    let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    for member in ["verifier", "specVersion", "trustRoots", "asOf", "bundle", "checks", "result", "limits"] {
        assert!(json.get(member).is_some(), "JSON report lacks {member}");
    }
    assert_eq!(json["summary"]["established"], 6);
    assert_eq!(json["summary"]["claimed"], 0);
}

/// @req INK-FR-18
#[test]
fn exit_codes_are_one_for_failure_and_three_for_indeterminate() {
    assert_eq!(common::run("bad/I-DIGEST/tampered-byte.ink", "pem").exit_code(), 1);
    assert_eq!(common::run("bad/TM-CLAIMED/unanchored.ink", "pem").exit_code(), 3);
}

/// @req INK-INV-02 INK-FR-10
#[test]
fn without_a_supplied_root_nothing_in_the_bundle_is_trusted() {
    let options = Options { roots: vec![], as_of: common::as_of(), limits: Limits::default() };
    let report = verify(&common::read("conformance/good/release.ink"), &options);
    assert_eq!(report.result, Outcome::Fail);
    let codes: Vec<&str> = report.codes().iter().map(|c| c.as_str()).collect();
    assert!(codes.contains(&"T-ROOT") && codes.contains(&"T-UNVOUCHED"), "{codes:?}");
    assert!(parse_root("sha256:ABC").is_err());
    assert!(parse_root("not a key").is_err());
}

/// @req INK-FR-18 INK-INV-03
#[test]
fn unreadable_input_cannot_claim_unperformed_checks_passed() {
    let report = common::run("bad/B-READ/truncated-bundle.ink", "pem");
    assert!(report.checks[1..].iter().all(|c| c.result == ink_verify::CheckResult::NotChecked));
}

/// @req INK-FR-18 INK-INV-03
#[test]
fn a_warning_flood_cannot_hide_a_later_failure() {
    use ink_verify::{report::Findings, Code};
    let mut f = Findings::default();
    for _ in 0..1100 {
        f.add(Code::BUnknown, None, "warning");
    }
    f.add(Code::ISignature, None, "invalid");
    assert!(f.has(Code::ISignature));
}

/// @req INK-FR-27
#[test]
fn policy_expires_at_the_supplied_instant() {
    let options = Options {
        roots: vec![common::root("pem")],
        as_of: ink_verify::time::parse_utc("2028-01-01T00:00:00Z").unwrap(),
        limits: Limits::default(),
    };
    let report = verify(&common::read("conformance/good/release.ink"), &options);
    assert!(report.codes().contains(&ink_verify::Code::COverdue));
}

/// @req INK-FR-32
#[test]
fn an_anchor_outside_the_records_system_or_after_the_cutoff_cannot_establish_time() {
    let report = common::run("bad/A-KIND/anchor-system.ink", "pem");
    assert_eq!(report.result, Outcome::Fail);
    assert!(report.codes().iter().any(|code| code.as_str() == "A-KIND"));
    let options = Options {
        roots: vec![common::root("pem")],
        as_of: ink_verify::time::parse_utc("2026-11-04T16:09:59Z").unwrap(),
        limits: Limits::default(),
    };
    let early = verify(&common::read("conformance/good/release.ink"), &options);
    assert!(early.codes().contains(&ink_verify::Code::TmOrder));
    assert_eq!(serde_json::from_str::<serde_json::Value>(&early.to_json()).unwrap()["summary"]["established"], 0);
}

/// @req INK-FR-11 INK-FR-16 INK-INV-03
#[test]
fn unlisted_or_ambiguous_anchors_do_not_establish_time_even_with_valid_timestamp_tokens() {
    for (file, result) in [
        ("bad/TM-CLAIMED/unknown-anchors.ink", Outcome::Indeterminate),
        ("bad/I-DANGLING/unlisted-anchors.ink", Outcome::Fail),
        ("bad/B-SCHEMA/misplaced-duplicates.ink", Outcome::Fail),
    ] {
        let report = common::run(file, "pem");
        assert_eq!(report.result, result);
        assert_eq!(report.summary.anchors, 0);
        assert_eq!(report.summary.established, 0);
        assert_eq!(report.summary.claimed, 6);
        assert!(report.codes().contains(&ink_verify::Code::TmClaimed));
    }
}
