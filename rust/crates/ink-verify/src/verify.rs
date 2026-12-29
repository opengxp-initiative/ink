//! The verification algorithm (spec/ink-format.md section 10). Check the manifest inventory before any entry
//! supplies evidence. Continue independent checks after a failure unless the container or manifest is unreadable.
use std::collections::BTreeMap;

use crate::anchors;
use crate::chain;
use crate::checks;
use crate::codes::Code;
use crate::format::SPEC_VERSION;
use crate::records::{self, Place, Rec};
use crate::report::{self, Findings, Outcome, Report, Summary, Verifier, LIMITS};
use crate::signers;
use crate::time::format_utc;
use crate::trust::{self, Keyring, Root, Use};
use crate::zip::{self, Limits};

#[derive(Debug, Clone)]
pub struct Options {
    /// Trust roots supplied by the caller, never read from the bundle (plan Section 4.3, item 2).
    pub roots: Vec<Root>,
    /// The verification instant T, Unix milliseconds.
    pub as_of: i64,
    pub limits: Limits,
}

pub const VERIFIER: &str = "gxp-ink";

pub fn verify(bundle: &[u8], options: &Options) -> Report {
    verify_expected(bundle, options, None, None)
}

/// Optional recipient constraints must come from outside the bundle.
pub fn verify_expected(bundle: &[u8], options: &Options, policy: Option<&str>, commit: Option<&str>) -> Report {
    review(bundle, options, policy, commit, None).report
}

/// Unsigned comparison output. The report can name the signed manifest even if two ZIP files differ.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt<'a> {
    pub file_digest: String,
    pub expected_policy: Option<&'a str>,
    pub expected_commit: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_signature: Option<&'a str>,
    pub report: Report,
}

impl Receipt<'_> {
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("a receipt always serialises") + "\n"
    }
}

pub fn review<'a>(
    bundle: &[u8],
    options: &Options,
    policy: Option<&'a str>,
    commit: Option<&'a str>,
    required_signature: Option<&'a str>,
) -> Receipt<'a> {
    let file_digest = checks::digest_of(bundle);
    let report = check_bundle(bundle, options, &file_digest, policy, commit, required_signature);
    Receipt { file_digest, expected_policy: policy, expected_commit: commit, required_signature, report }
}

fn check_bundle(
    bundle: &[u8],
    options: &Options,
    digest: &str,
    policy: Option<&str>,
    commit: Option<&str>,
    required_signature: Option<&str>,
) -> Report {
    let mut findings = Findings::default();
    let mut report = Report {
        verifier: Verifier { name: VERIFIER, version: env!("CARGO_PKG_VERSION") },
        spec_version: SPEC_VERSION,
        trust_roots: options.roots.iter().map(describe_root).collect(),
        as_of: format_utc(options.as_of),
        bundle: digest.to_string(),
        summary: Summary::default(),
        checks: Vec::new(),
        result: Outcome::Fail,
        limits: LIMITS.to_vec(),
    };
    let mut files = match zip::read(bundle, options.limits) {
        Ok(files) => files,
        Err(e) => {
            findings.add(e.code, None, e.message);
            findings.stopped = true;
            return report::build(findings, report);
        }
    };
    let Some(manifest_bytes) = files.get("manifest.dsse.json") else {
        findings.add(Code::BSchema, None, "manifest.dsse.json is absent");
        findings.stopped = true;
        return report::build(findings, report);
    };
    let manifest = records::read("manifest.dsse.json", manifest_bytes, Place::Manifest, &mut findings);
    let Some(ref m) = manifest else {
        findings.stopped = true;
        return report::build(findings, report);
    };
    if policy.is_some_and(|expected| m.body()["policy"]["digest"] != expected) {
        findings.add(Code::CPolicy, Some(&m.path), "recipient expected a different policy digest");
    }
    if let Some(expected) = commit {
        let mut commits =
            m.statement["subject"].as_array().into_iter().flatten().filter_map(|s| s["digest"].get("gitCommit"));
        if commits.next().and_then(serde_json::Value::as_str) != Some(expected) || commits.next().is_some() {
            findings.add(Code::SRevision, Some(&m.path), "recipient requires exactly one matching Git commit");
        }
    }
    // The signer checks below require every binding class to be present, authorized and bound to all subjects.
    if let Some(class) = required_signature {
        if !m.body()["bindingClasses"].as_array().is_some_and(|classes| classes.iter().any(|c| c == class)) {
            findings.add(
                Code::SRevision,
                Some(&m.path),
                "recipient requires a signature class absent from the subject bindings",
            );
        }
    }
    let listed = checks::checked_entries(m, &files, &mut findings);
    files.retain(|path, _| listed.contains_key(path.as_str()));
    let (mut recs, policies, authorizations) = read_records(&files, &mut findings);
    recs.retain(|rec| {
        let matches =
            listed.get(rec.path.as_str()).is_some_and(|item| item["predicateType"] == rec.statement["predicateType"]);
        if !matches {
            findings.add(Code::BSchema, Some(&rec.path), "manifest predicateType differs from the signed record");
        }
        matches
    });

    let bundled = trust::bundled_root(files.get("trust/root.pem").map(Vec::as_slice));
    let roots = trust::resolve_roots(&options.roots, bundled, &mut findings);
    let keyring = Keyring::build(&roots, bundled, &authorizations, &mut findings);
    authority(&keyring, m, Code::IManifest, &mut findings);
    for rec in policies.iter().chain(&recs) {
        authority(&keyring, rec, Code::ISignature, &mut findings);
    }
    checks::references(&recs, &policies, &files, &mut findings);
    let trails = chain::trails(&recs);
    chain::check(&trails, &mut findings);
    let tsa = anchors::trusted_root(files.get("trust/trusted_root.json"), &keyring, &mut findings);
    let anchored = anchors::check(&files, &keyring, &trails, tsa.as_ref(), options.as_of, &mut findings);
    let (established, claimed) = checks::time(&trails, &anchored, &mut findings);
    let signatures = signers::check(&recs, &policies, m, &mut findings);

    crate::authn::check(m, &policies, &recs, &files, &keyring, &mut findings);
    crate::policy::check(m, &policies, &recs, &anchored, options.as_of, &mut findings);
    report.summary = Summary {
        system: m.body()["system"].as_str().map(str::to_string),
        subjects: checks::subject_digests(&m.statement["subject"])
            .into_iter()
            .map(|(a, v)| format!("{a} {v}"))
            .collect(),
        records: recs.len(),
        contents: files.keys().filter(|p| p.starts_with("content/")).count(),
        anchors: anchored.len(),
        keys: keyring.len(),
        trails: chain::describe(&trails),
        established,
        claimed,
        signatures,
    };
    report.bundle = m.digest.clone();
    report::build(findings, report)
}

/// Every DSSE file in the checked inventory, read by the place it sits in.
fn read_records(files: &BTreeMap<String, Vec<u8>>, findings: &mut Findings) -> (Vec<Rec>, Vec<Rec>, Vec<Rec>) {
    let (mut recs, mut policies, mut authorizations) = (Vec::new(), Vec::new(), Vec::new());
    for (path, bytes) in files {
        let (place, list) = if path.starts_with("records/") {
            (Place::Records, &mut recs)
        } else if path.starts_with("policy/") {
            (Place::Policies, &mut policies)
        } else if path.starts_with("trust/authorizations/") {
            (Place::Authorizations, &mut authorizations)
        } else {
            continue;
        };
        list.extend(records::read(path, bytes, place, findings));
    }
    (recs, policies, authorizations)
}

/// Every signature by a key vouched for, valid, granted this predicate at the record's claimed time; the header names
/// one of the signers.
fn authority(keyring: &Keyring, rec: &Rec, sig_code: Code, findings: &mut Findings) {
    let (time, system) = (rec.header.issued_at, Some(rec.header.system.as_str()));
    let use_ = Use { what: rec.predicate, system, time, sig_code, path: &rec.path };
    keyring.authorize(&rec.envelope, &use_, findings);
    if !rec.envelope.signatures.iter().any(|s| s.keyid == rec.header.key_id) {
        findings.add(
            Code::ISignature,
            Some(&rec.path),
            format!("header.issuer.keyId {} did not sign", rec.header.key_id),
        );
    }
}

fn describe_root(root: &Root) -> String {
    match root {
        Root::Key(key) => format!("{} ({})", trust::key_id(key), trust::fingerprint(key)),
        Root::Fingerprint(fp) => fp.clone(),
    }
}
