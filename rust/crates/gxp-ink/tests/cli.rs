//! `gxp-ink verify` as an auditor runs it: exit 0 pass, 1 fail, 2 usage error, 3 indeterminate; text or JSON report;
//! the trust root is required on the command line and never taken from the bundle.
use std::path::PathBuf;
use std::process::{Command, Output};

fn testdata(path: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata").join(path).to_string_lossy().into_owned()
}

fn gxp_ink(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gxp-ink")).args(args).output().unwrap()
}

fn verify(bundle: &str, extra: &[&str]) -> Output {
    let (bundle, root) = (testdata(&format!("conformance/{bundle}")), testdata("conformance/root.pem"));
    let mut args = vec!["verify", bundle.as_str(), "--trust-root", root.as_str(), "--as-of", "2027-07-14T09:00:00Z"];
    args.extend_from_slice(extra);
    gxp_ink(&args)
}

/// @req INK-FR-19 INK-FR-18
#[test]
fn a_good_bundle_exits_zero_and_prints_the_result_and_the_limits() {
    let out = verify("good/release.ink", &[]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("RESULT      PASS") && text.contains("NOT CHECKED"), "{text}");
}

/// @req INK-FR-19 INK-FR-18
#[test]
fn failures_exit_one_and_claimed_times_exit_three_with_a_json_report() {
    let out = verify("bad/S-REVISION/different-revision.ink", &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["result"], "FAIL");
    assert!(report.to_string().contains("S-REVISION"));
    assert_eq!(verify("bad/TM-CLAIMED/unanchored.ink", &[]).status.code(), Some(3));
    assert_eq!(verify("bad/B-READ/truncated-bundle.ink", &[]).status.code(), Some(1));
}

/// @req INK-FR-19 INK-INV-02
#[test]
fn a_fingerprint_root_uses_the_bundled_key_only_when_it_matches() {
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(testdata("conformance/manifest.json")).unwrap()).unwrap();
    let fingerprint = manifest["rootFingerprint"].as_str().unwrap();
    let bundle = testdata("conformance/good/release.ink");
    let out = gxp_ink(&["verify", &bundle, "--trust-root", fingerprint, "--as-of", "2027-07-14T09:00:00Z"]);
    assert_eq!(out.status.code(), Some(0));
    let other = format!("sha256:{}", "ab".repeat(32));
    assert_eq!(gxp_ink(&["verify", &bundle, "--trust-root", &other]).status.code(), Some(1));
}

/// @req INK-FR-19
#[test]
fn usage_errors_exit_two() {
    let bundle = testdata("conformance/good/release.ink");
    for args in [
        vec!["verify", bundle.as_str()],
        vec!["verify", bundle.as_str(), "--trust-root"],
        vec!["verify", bundle.as_str(), "--trust-root", "sha256:XYZ"],
        vec!["verify", bundle.as_str(), "--trust-root", "/no/such/root.pem"],
        vec!["verify", bundle.as_str(), "--trust-root", bundle.as_str(), "--bogus"],
        vec!["verify", "/no/such/bundle.ink", "--trust-root", &bundle],
        vec!["sign"],
        vec![],
    ] {
        let out = gxp_ink(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    let version = gxp_ink(&["--version"]);
    assert!(String::from_utf8(version.stdout).unwrap().starts_with("gxp-ink 0.1.0"));
}

/// @req INK-FR-27
#[test]
fn policy_render_is_explicitly_unverified() {
    let out = gxp_ink(&["policy-render", &testdata("conformance/good/release.ink")]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        out.status.success() && text.contains("UNVERIFIED POLICY") && text.contains("requirement-verification"),
        "{text}"
    );
}

/// @req INK-FR-31
#[test]
fn recipient_can_insist_on_a_policy_and_commit_before_accepting_valid_evidence() {
    let policy = "sha256:d23e45cebe30b0abf72cf922f2c3e74379a1ccdab470cf0f44613c1fcff56fa8";
    let commit = "9f2c4e1a5b7d3c6e8f0a1b2c3d4e5f60718293a4";
    let check = |args: &[&str]| verify("good/release.ink", args);
    assert!(check(&["--expect-policy", policy, "--expect-commit", commit]).status.success());
    for (flag, value, code) in [
        ("--expect-policy", format!("sha256:{}", "0".repeat(64)), "C-POLICY"),
        ("--expect-commit", "1".repeat(40), "S-REVISION"),
    ] {
        let out = check(&["--json", flag, &value]);
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8(out.stdout).unwrap().contains(code));
        assert_eq!(check(&[flag, &value, flag, &value]).status.code(), Some(2));
        assert_eq!(check(&[flag, "bad"]).status.code(), Some(2));
    }
}

/// @req INK-FR-39 INK-FR-31
#[test]
fn receipt_records_exact_archive_and_selected_constraints_without_changing_json_or_status() {
    let path = "good/release.ink";
    let commit = "1".repeat(40);
    let policy = format!("sha256:{}", "0".repeat(64));
    let check = |output: &str| verify(path, &["--expect-commit", &commit, "--expect-policy", &policy, output]);
    let result = check("--receipt");
    assert_eq!(result.status.code(), Some(1));
    let receipt: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(receipt["report"], serde_json::from_slice::<serde_json::Value>(&check("--json").stdout).unwrap());
    assert_eq!(receipt["expectedCommit"], commit);
    assert_eq!(receipt["expectedPolicy"], policy);
    assert_ne!(receipt["fileDigest"], receipt["report"]["bundle"]);
    assert_eq!(receipt["report"]["result"], "FAIL");
    for flags in [["--receipt", "--json"], ["--json", "--receipt"]] {
        assert_eq!(verify(path, &flags).status.code(), Some(2));
    }
}

/// @req INK-FR-44 INK-FR-31
#[test]
fn release_job_rejects_a_new_head_wrong_class_or_unbound_approval() {
    let policy = "sha256:d23e45cebe30b0abf72cf922f2c3e74379a1ccdab470cf0f44613c1fcff56fa8";
    let commit = "9f2c4e1a5b7d3c6e8f0a1b2c3d4e5f60718293a4";
    let class = "release-approval";
    let other_commit = "1".repeat(40);
    let gate = |file, head, required| {
        verify(
            file,
            &["--expect-policy", policy, "--expect-commit", head, "--require-signature", required, "--receipt"],
        )
    };
    assert!(gate("good/release.ink", commit, class).status.success());
    assert!(verify("good/non-release.ink", &["--expect-policy", policy, "--expect-commit", commit]).status.success());
    for output in [
        gate("good/non-release.ink", commit, class),
        gate("bad/S-REVISION/unbound.ink", commit, class),
        gate("good/release.ink", &other_commit, class),
        gate("good/release.ink", commit, "test-approval"),
    ] {
        assert_eq!(output.status.code(), Some(1));
        let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(receipt["requiredSignature"].is_string());
        assert!(receipt["report"]["checks"].to_string().contains("S-REVISION"));
    }
    for invalid in ["", " ", "bad\nname", "--json"] {
        assert_eq!(gate("good/release.ink", commit, invalid).status.code(), Some(2));
    }
    assert_eq!(
        verify("good/release.ink", &["--require-signature", class, "--require-signature", class]).status.code(),
        Some(2)
    );
}
