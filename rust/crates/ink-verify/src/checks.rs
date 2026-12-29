//! Integrity, references, time and signer checks (spec/ink-format.md sections 10.5, 10.7, 10.10 and 10.11).
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::anchors::Anchor;
use crate::chain::Trails;
use crate::codes::Code;
use crate::format::{self, resolved_references, values_at};
use crate::records::Rec;
use crate::report::Findings;
use crate::time::format_utc;

/// Tolerated difference between a claimed time and a timestamp authority's clock.
pub const SKEW_MS: i64 = 5 * 60 * 1000;

const LISTS: [(&str, &str); 5] = [
    ("records", "records/"),
    ("policies", "policy/"),
    ("contents", "content/"),
    ("anchors", "anchors/"),
    ("trust", "trust/"),
];

/// Every entry the manifest lists is present with the listed digest; nothing is present that it does not list; every
/// content-addressed name carries the digest of its bytes.
pub fn integrity(manifest: &Rec, files: &BTreeMap<String, Vec<u8>>, findings: &mut Findings) {
    checked_entries(manifest, files, findings);
}

/// Hash each entry at most once here. Only matching manifest entries can supply evidence to later checks.
pub(crate) fn checked_entries<'a>(
    manifest: &'a Rec,
    files: &BTreeMap<String, Vec<u8>>,
    findings: &mut Findings,
) -> BTreeMap<&'a str, &'a Value> {
    let mut listed = BTreeMap::new();
    let mut rejected = BTreeSet::new();
    for (list, prefix) in LISTS {
        let Some(items) = manifest.body()[list].as_array() else {
            findings.add(Code::BSchema, Some(&manifest.path), format!("bundle manifest has no {list} list"));
            continue;
        };
        for item in items {
            let Some(path) = item["path"].as_str() else {
                findings.add(Code::BSchema, Some(&manifest.path), format!("a {list} entry lacks a path"));
                continue;
            };
            // Even a malformed occurrence makes a second listing of this path ambiguous.
            if listed.insert(path, item).is_some() {
                rejected.insert(path);
                findings.add(Code::BSchema, Some(path), "duplicate manifest entry");
            }
            if !path.starts_with(prefix) || !in_layout(path) || !item["digest"].is_string() {
                rejected.insert(path);
                findings.add(Code::BSchema, Some(path), "misplaced manifest entry, unknown path or missing digest");
            }
            if !files.contains_key(path) {
                listed.remove(path);
                findings.add(Code::IDangling, Some(path), "listed in the manifest but absent");
            }
        }
    }
    for (path, bytes) in files {
        if rejected.contains(path.as_str()) {
            listed.remove(path.as_str());
            continue;
        }
        if path == "manifest.dsse.json" {
            continue;
        }
        let Some(item) = listed.get(path.as_str()) else {
            let code = if in_layout(path) { Code::IDangling } else { Code::BUnknown };
            findings.add(code, Some(path), "present but not listed in the manifest");
            continue;
        };
        let actual = digest_of(bytes);
        if item["digest"] != actual {
            findings.add(Code::IDigest, Some(path), format!("bytes have {actual}, manifest lists {}", item["digest"]));
            listed.remove(path.as_str());
        } else if named_digest(path).is_some_and(|name| name != actual) {
            findings.add(Code::IDigest, Some(path), format!("filename does not match digest {actual}"));
            listed.remove(path.as_str());
        }
    }
    listed
}

/// The digest a content-addressed entry name carries (`…/sha256-<hex>[.dsse.json]`).
pub fn named_digest(path: &str) -> Option<String> {
    let file = path.rsplit('/').next()?;
    let hex = file.strip_prefix("sha256-")?;
    let hex = hex.strip_suffix(".dsse.json").unwrap_or(hex);
    Some(format!("sha256:{hex}"))
}

pub fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", pin_chain::sha256_hex(bytes))
}

/// The digests a record must resolve name a record, policy or content file of this bundle; `header.policy` names a
/// policy record with the same id and version. The inventory check already matched each content path to its bytes.
pub fn references(recs: &[Rec], policies: &[Rec], files: &BTreeMap<String, Vec<u8>>, findings: &mut Findings) {
    let mut present: BTreeSet<String> = recs.iter().chain(policies).map(|r| r.digest.clone()).collect();
    present.extend(files.keys().filter(|p| p.starts_with("content/")).filter_map(|p| named_digest(p)));
    for rec in recs {
        for member in resolved_references(rec.predicate) {
            for digest in values_at(rec.body(), member) {
                if !present.contains(digest) {
                    findings.add(
                        Code::IDangling,
                        Some(&rec.path),
                        format!("{member} names {digest}, which is not in the bundle"),
                    );
                }
            }
        }
        let Some(policy) = &rec.header.policy else { continue };
        match policies.iter().find(|p| p.digest == policy.digest) {
            None => findings.add(
                Code::IDangling,
                Some(&rec.path),
                format!("header.policy names {}, which is not in the bundle", policy.digest),
            ),
            Some(p)
                if p.body()["id"].as_str() != Some(&policy.id)
                    || p.body()["version"].as_str() != Some(&policy.version) =>
            {
                findings.add(
                    Code::IDangling,
                    Some(&rec.path),
                    format!("{} is not policy {} version {}", p.path, policy.id, policy.version),
                )
            }
            Some(_) => {}
        }
    }
}

/// Established and claimed record times. A record is established when a timestamped anchor at or after its position
/// covers it; its claimed time must not lie after that anchor's time, nor before the time of an earlier anchor.
pub fn time(trails: &Trails, anchors: &[Anchor], findings: &mut Findings) -> (usize, usize) {
    let (mut established, mut claimed) = (0, 0);
    for (name, positions) in trails {
        let stamped: Vec<(u64, i64)> =
            anchors.iter().filter(|a| &a.trail == name).filter_map(|a| a.time.map(|t| (a.seq, t))).collect();
        let mut unstamped = Vec::new();
        for (&seq, recs) in positions {
            let upper = stamped.iter().filter(|(s, _)| *s >= seq).map(|(_, t)| *t).min();
            let lower = stamped.iter().filter(|(s, _)| *s < seq).map(|(_, t)| *t).max();
            for rec in recs {
                match upper {
                    Some(bound) if rec.header.issued_at > bound + SKEW_MS => findings.add(
                        Code::TmOrder,
                        Some(&rec.path),
                        format!(
                            "claims {} but an anchor proves it existed at {}",
                            format_utc(rec.header.issued_at),
                            format_utc(bound)
                        ),
                    ),
                    Some(_) => {}
                    None => unstamped.push(seq),
                }
                if let Some(bound) = lower.filter(|b| rec.header.issued_at + SKEW_MS < *b) {
                    let message = format!(
                        "claims {} before an earlier anchor at {}",
                        format_utc(rec.header.issued_at),
                        format_utc(bound)
                    );
                    findings.add(Code::TmOrder, Some(&rec.path), message);
                }
            }
            established += recs.len() * usize::from(upper.is_some());
        }
        if let (Some(first), Some(last)) = (unstamped.first(), unstamped.last()) {
            claimed += unstamped.len();
            findings.add(
                Code::TmClaimed,
                None,
                format!("trail {name}: {} record time(s) claimed only (seq {first}-{last})", unstamped.len()),
            );
        }
    }
    (established, claimed)
}

/// (algorithm, value) pairs of in-toto subjects' digest maps.
pub fn subject_digests(subjects: &Value) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for subject in subjects.as_array().into_iter().flatten() {
        for (alg, value) in subject["digest"].as_object().into_iter().flatten() {
            out.extend(value.as_str().map(|v| (alg.clone(), v.to_string())));
        }
    }
    out
}

/// Whether a path follows the v0.1 layout (spec section 6.1).
pub fn in_layout(path: &str) -> bool {
    let hashed = |prefix: &str, suffix: &str| {
        path.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(suffix))
            .and_then(|rest| rest.strip_prefix("sha256-"))
            .is_some_and(|hex| format::is_digest(&format!("sha256:{hex}")))
    };
    path == "manifest.dsse.json"
        || path == "trust/root.pem"
        || path == "trust/trusted_root.json"
        || hashed("records/", ".dsse.json")
        || hashed("policy/", ".dsse.json")
        || hashed("trust/authorizations/", ".dsse.json")
        || hashed("content/", "")
        || path
            .strip_prefix("anchors/")
            .and_then(|r| r.strip_suffix(".sigstore.json"))
            .is_some_and(|n| n.len() == 4 && n.bytes().all(|b| b.is_ascii_digit()))
}
