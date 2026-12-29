use ink_wasm::{inspect_bundle, inspect_expected, verify_bundle};
use serde_json::{json, Value};

const ROOT: &str = include_str!("../../../../testdata/conformance/root.pem");
const GOOD: &[u8] = include_bytes!("../../../../testdata/conformance/good/release.ink");
const EXTRA: &[u8] = include_bytes!("../../../../testdata/conformance/good/unknown-entry.ink");
const BAD: &[u8] = include_bytes!("../../../../testdata/conformance/bad/I-DIGEST/tampered-byte.ink");
const CLAIMED: &[u8] = include_bytes!("../../../../testdata/conformance/bad/TM-CLAIMED/unanchored.ink");
const UNKNOWN: &[u8] = include_bytes!("../../../../testdata/conformance/bad/TM-CLAIMED/unknown-anchors.ink");
const AS_OF: &str = "2027-07-14T09:00:00Z";

/// @req INK-FR-26 INK-INV-07
#[test]
fn inspection_only_exposes_manifest_covered_evidence_after_a_pass() {
    let roots = json!([ROOT]).to_string();
    let good: Value = serde_json::from_str(&inspect_bundle(GOOD, &roots, AS_OF)).unwrap();
    let expected_report: Value = serde_json::from_str(&verify_bundle(GOOD, &roots, AS_OF)).unwrap();
    assert_eq!(good["report"], expected_report);
    assert_eq!(good["report"]["result"], "PASS");
    let evidence = &good["evidence"];
    assert!(good["fileDigest"].as_str().unwrap().starts_with("sha256:"));
    let records = evidence["records"].as_array().unwrap();
    assert!(records.iter().any(|entry| entry["kind"] == "requirement-verification"));
    assert!(evidence["previews"]
        .as_object()
        .unwrap()
        .values()
        .any(|entry| { entry["text"].as_str().unwrap().contains("baseline fail, candidate pass") }));

    let extra: Value = serde_json::from_str(&inspect_bundle(EXTRA, &roots, AS_OF)).unwrap();
    assert_eq!(extra["report"]["result"], "PASS");
    assert!(extra["report"].to_string().contains("B-UNKNOWN"));
    assert_eq!(extra["evidence"]["records"].as_array(), Some(records));
}

/// @req INK-FR-26 INK-INV-07
#[test]
fn inspection_withholds_failed_and_indeterminate_evidence() {
    let roots = json!([ROOT]).to_string();
    for (bundle, result, code) in
        [(BAD, "FAIL", "I-DIGEST"), (CLAIMED, "INDETERMINATE", "TM-CLAIMED"), (UNKNOWN, "INDETERMINATE", "TM-CLAIMED")]
    {
        let inspection: Value = serde_json::from_str(&inspect_bundle(bundle, &roots, AS_OF)).unwrap();
        assert_eq!(inspection["report"]["result"], result);
        assert!(inspection["report"].to_string().contains(code));
        assert!(inspection.get("evidence").is_none());
    }
}

/// @req INK-INV-07
#[test]
fn inspection_rejects_missing_roots_and_invalid_time() {
    for (roots, time) in [("[]".to_string(), AS_OF), (json!([ROOT]).to_string(), "no date")] {
        let inspection: Value = serde_json::from_str(&inspect_bundle(GOOD, &roots, time)).unwrap();
        assert!(inspection["error"].is_string());
        assert!(inspection.get("report").is_none());
        assert!(inspection.get("evidence").is_none());
    }
}

/// @req INK-FR-39 INK-INV-07
#[test]
fn malformed_expectations_never_become_an_unconstrained_review() {
    let roots = json!([ROOT]).to_string();
    for (policy, commit) in [("", "ab"), ("bad", ""), ("", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")] {
        let inspection: Value =
            serde_json::from_str(&inspect_expected(GOOD, &roots, AS_OF, policy, commit, "")).unwrap();
        assert!(inspection["error"].is_string());
        assert!(inspection.get("receipt").is_none());
        assert!(inspection.get("evidence").is_none());
    }
}
