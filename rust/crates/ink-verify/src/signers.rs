//! Approval signatures (spec/ink-format.md section 10.9; whitepaper 3 v0.2 sections 4.3, 4.7, 4.8 and Appendix G7).
//! This build recomputes the manifest digest, checks that the evidence the mode needs is present and bound to that
//! digest, checks mode and meaning against the signature class of the policy the record names, checks that binding
//! classes bind the bundle's subjects, and reports an attached qualified signature without validating it.
//! Cryptographic and identity checks live in authn.rs.
use std::collections::BTreeSet;

use serde_json::Value;

use crate::checks::{digest_of, subject_digests};
use crate::codes::Code;
use crate::jcs;
use crate::records::Rec;
use crate::report::Findings;

pub fn check(recs: &[Rec], policies: &[Rec], manifest: &Rec, findings: &mut Findings) -> Vec<String> {
    let binding: BTreeSet<&str> =
        manifest.body()["bindingClasses"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let wanted = subject_digests(&manifest.statement["subject"]);
    let mut lines = Vec::new();
    for rec in recs.iter().filter(|r| r.predicate == "approval-signature") {
        let body = rec.body();
        let m = &body["manifest"];
        let digest = digest_of(jcs::canonical(m).as_bytes());
        if body["manifestDigest"].as_str() != Some(digest.as_str()) {
            findings.add(Code::SManifest, Some(&rec.path), format!("manifestDigest is not the recomputed {digest}"));
        }
        let class = m["class"].as_str().unwrap_or("?");
        let mode = m["authMode"].as_str().unwrap_or("?");
        evidence(rec, mode, &digest, findings);
        against_policy(rec, policies, class, mode, m["meaning"].as_str().unwrap_or("?"), findings);
        if binding.contains(class) {
            let bound = manifest_subjects(&m["subjects"]);
            for (alg, value) in wanted.iter().filter(|w| !bound.contains(w)) {
                findings.add(
                    Code::SRevision,
                    Some(&rec.path),
                    format!("{class} signature does not bind bundle subject {alg} {value}"),
                );
            }
        }
        chain_matches_header(rec, findings);
        qualified(rec, &digest, findings);
        let s = &m["signer"];
        lines.push(format!(
            "{class}: {} \"{}\" {} {} {mode} [{}]",
            s["name"].as_str().unwrap_or("?"),
            m["meaning"].as_str().unwrap_or("?"),
            s["role"].as_str().unwrap_or("?"),
            m["signedAt"].as_str().unwrap_or("?"),
            rec.digest
        ));
    }
    lines
}

/// The mode's evidence is present: a user-verified passkey assertion whose challenge is the manifest digest, and in
/// the default mode an identity-provider token whose nonce is the manifest digest.
fn evidence(rec: &Rec, mode: &str, digest: &str, findings: &mut Findings) {
    let items = rec.body()["authentication"].as_array().cloned().unwrap_or_default();
    let of = |method: &str| items.iter().find(|i| i["method"].as_str() == Some(method));
    let needs_idp = match mode {
        "passkey+idp" => true,
        "passkey" => false,
        other => return findings.add(Code::SMode, Some(&rec.path), format!("unknown signature mode {other}")),
    };
    match of("webauthn") {
        None => findings.add(Code::SAuthn, Some(&rec.path), "no passkey assertion"),
        Some(w) => {
            if w["challenge"].as_str() != Some(digest) {
                findings.add(Code::SAuthn, Some(&rec.path), "the passkey challenge is not the manifest digest");
            }
            if w["userVerified"].as_bool() != Some(true) {
                findings.add(Code::SUv, Some(&rec.path), "the passkey assertion is not user-verified");
            }
        }
    }
    match (needs_idp, of("oidc")) {
        (true, None) => {
            findings.add(Code::SAuthn, Some(&rec.path), "the default mode needs an identity-provider token")
        }
        (_, Some(o)) if o["nonce"].as_str() != Some(digest) => {
            findings.add(Code::SAuthn, Some(&rec.path), "the identity token's nonce is not the manifest digest")
        }
        _ => {}
    }
}

/// Mode and meaning are allowed for the class by the policy the record names (when that policy is in the bundle).
fn against_policy(rec: &Rec, policies: &[Rec], class: &str, mode: &str, meaning: &str, findings: &mut Findings) {
    let Some(policy) = rec.header.policy.as_ref().and_then(|p| policies.iter().find(|r| r.digest == p.digest)) else {
        return;
    };
    let classes = policy.body()["signatureClasses"].as_array().cloned().unwrap_or_default();
    let Some(entry) = classes.iter().find(|c| c["class"].as_str() == Some(class)) else {
        return findings.add(Code::SMode, Some(&rec.path), format!("policy {} defines no class {class}", policy.path));
    };
    let listed = |member: &str, value: &str| {
        entry[member].as_array().is_some_and(|a| a.iter().any(|v| v.as_str() == Some(value)))
    };
    if !listed("authModes", mode) {
        findings.add(Code::SMode, Some(&rec.path), format!("mode {mode} is not allowed for {class}"));
    }
    if !listed("meanings", meaning) {
        findings.add(
            Code::SMeaning,
            Some(&rec.path),
            format!("meaning \"{meaning}\" is not in the {class} vocabulary"),
        );
    }
}

/// `chain{seq, prev}` (Appendix A) restates the service chain position; it must equal `header.trail`.
fn chain_matches_header(rec: &Rec, findings: &mut Findings) {
    let chain = &rec.body()["chain"];
    let same = rec
        .header
        .trail
        .as_ref()
        .is_some_and(|t| chain["seq"].as_u64() == Some(t.seq) && chain["prev"].as_str() == Some(&t.prev));
    if !same {
        findings.add(Code::BSchema, Some(&rec.path), "chain{seq, prev} differs from header.trail");
    }
}

/// An attached qualified signature is bound to the manifest digest and reported as not validated.
fn qualified(rec: &Rec, digest: &str, findings: &mut Findings) {
    let q = &rec.body()["qualified"];
    if q.is_null() {
        return;
    }
    if q["covers"].as_str() != Some(digest) {
        return findings.add(
            Code::SManifest,
            Some(&rec.path),
            "the qualified signature does not cover the manifest digest",
        );
    }
    let level = q["level"].as_str().unwrap_or("?");
    let provider = q["provider"].as_str().unwrap_or("?");
    findings.add(
        Code::SQesAttached,
        Some(&rec.path),
        format!("{level} by {provider} attached, bound to the manifest; not validated by this verifier"),
    );
}

/// (key, value) pairs of manifest subjects: algorithm-tagged values plus labels.
fn manifest_subjects(subjects: &Value) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for subject in subjects.as_array().into_iter().flatten() {
        for (key, value) in subject.as_object().into_iter().flatten() {
            out.extend(value.as_str().map(|v| (key.clone(), v.to_string())));
        }
    }
    out
}
