//! The conformance corpus (testdata/conformance/, built by scripts/corpus/build.ts from the TypeScript producer): every
//! known-good bundle passes and every known-bad bundle fails with its Appendix G code.
mod common;
use common::check_cases;

/// @req INK-FR-21 INK-FR-22
#[test]
fn known_good_bundles_pass_with_the_pem_root_and_with_the_fingerprint() {
    assert_eq!(check_cases(None), 5);
}

/// @req INK-FR-21 INK-FR-09 INK-INV-05
#[test]
fn bundle_defects_fail_with_their_codes() {
    assert!(check_cases(Some(&["B-"])) >= 6);
}

/// @req INK-FR-21 INK-FR-10 INK-INV-02
#[test]
fn trust_defects_fail_with_their_codes() {
    assert!(check_cases(Some(&["T-"])) >= 6);
}

/// @req INK-FR-21 INK-FR-11 INK-FR-13 INK-FR-14
#[test]
fn integrity_defects_fail_with_their_codes() {
    assert!(check_cases(Some(&["I-"])) >= 7);
}

/// @req INK-FR-21 INK-FR-16 INK-FR-30
#[test]
fn time_defects_are_detected_with_their_codes() {
    assert!(check_cases(Some(&["TM-"])) >= 5);
}

/// @req INK-FR-21 INK-FR-13 INK-FR-10
#[test]
fn authority_defects_fail_with_their_codes() {
    assert!(check_cases(Some(&["A-"])) >= 2);
}

/// @req INK-FR-21 INK-FR-15
#[test]
fn chain_defects_fail_with_their_codes() {
    assert!(check_cases(Some(&["CH-"])) >= 4);
}

/// @req INK-FR-21 INK-FR-17 INK-FR-28
#[test]
fn signature_defects_fail_with_their_codes() {
    assert!(check_cases(Some(&["S-"])) >= 6);
}

/// @req INK-FR-21 INK-INV-03
#[test]
fn every_fail_code_of_this_build_has_a_known_bad_bundle() {
    let manifest = common::corpus();
    let covered: Vec<&str> = manifest["cases"].as_array().unwrap().iter().filter_map(|c| c["code"].as_str()).collect();
    for code in ink_verify::Code::ALL {
        assert!(covered.contains(&code.as_str()), "{} has no corpus case", code.as_str());
    }
}

/// @req INK-FR-27 INK-FR-21
#[test]
fn completeness_defects_fail_with_their_codes() {
    assert!(check_cases(Some(&["C-"])) >= 6);
}
