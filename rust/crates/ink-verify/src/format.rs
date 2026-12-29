//! Names, URIs and the common header of Ink v0.1 (spec/ink-format.md sections 2, 3 and 5). The twin of
//! ts/packages/format/src/constants.ts: the namespace is one constant in each language.
use serde_json::Value;

use crate::time::parse_utc;

/// Placeholder until the project domain is registered (plan decision D10); see the TypeScript twin.
pub const NAMESPACE: &str = "https://opengxp.example/ink";
pub const FORMAT_VERSION: &str = "v0.1";
pub const SPEC_VERSION: &str = "ink/v0.1";
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
/// Grant name for the right to sign anchors (not a predicate).
pub const ANCHOR: &str = "anchor";

/// Record predicates: chained, policy-bound (header.trail and header.policy required).
pub const RECORD_PREDICATES: [&str; 12] = [
    "requirement-verification",
    "risk-classification",
    "review",
    "approval-signature",
    "deviation",
    "agent-run",
    "factory-qualification",
    "periodic-review",
    "change-record",
    "check-receipt",
    "configuration-baseline",
    "proposal",
];

pub const STRUCTURAL_PREDICATES: [&str; 5] =
    ["bundle", "policy", "authorization", "import-observation", "verification-report"];

/// The v0.1 predicate a type URI names; another version or an unknown name gives `None`.
pub fn predicate_name(predicate_type: &str) -> Option<&'static str> {
    let rest = predicate_type.strip_prefix(NAMESPACE)?.strip_prefix('/')?;
    let name = rest.strip_suffix(FORMAT_VERSION)?.strip_suffix('/')?;
    RECORD_PREDICATES.iter().chain(STRUCTURAL_PREDICATES.iter()).find(|p| **p == name).copied()
}

pub fn predicate_type(name: &str) -> String {
    format!("{NAMESPACE}/{name}/{FORMAT_VERSION}")
}

/// Whether the header must carry `trail` and `policy`.
pub fn is_chained(name: &str) -> bool {
    RECORD_PREDICATES.contains(&name) || name == "import-observation"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trail {
    pub name: String,
    pub seq: u64,
    pub prev: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRef {
    pub id: String,
    pub version: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub record_id: String,
    pub system: String,
    pub issued_at: i64,
    pub key_id: String,
    pub trail: Option<Trail>,
    pub policy: Option<PolicyRef>,
}

/// The five issuer kinds of whitepaper 3 Appendix A.2, plus `authority` for the root and delegated administration
/// keys that sign `authorization` records (a proposed addition; spec section 3.2).
const ISSUER_KINDS: [&str; 5] = ["controller", "agent", "person", "importer", "service"];

/// The common header of a predicate (spec section 3.2), checked for the members the verifier relies on.
pub fn header(predicate: &Value, name: &str) -> Result<Header, String> {
    let h = predicate.get("header").ok_or("no header")?;
    let record_id = text(h, "recordId")?;
    if !record_id.starts_with("ink:") || record_id.len() < 5 {
        return Err("recordId must start with ink:".into());
    }
    let system = text(h, "system")?.to_string();
    let issued_at = parse_utc(text(h, "issuedAt")?).ok_or("issuedAt is not an RFC 3339 UTC instant")?;
    let issuer = h.get("issuer").ok_or("no issuer")?;
    let kind = text(issuer, "kind")?;
    if !(ISSUER_KINDS.contains(&kind) || (kind == "authority" && name == "authorization")) {
        return Err("issuer.kind is not a known kind".into());
    }
    text(issuer, "id")?;
    let key_id = text(issuer, "keyId")?;
    if !is_key_id(key_id) {
        return Err("issuer.keyId is not ed25519:<16 hex>".into());
    }
    let trail = h.get("trail").map(trail).transpose()?;
    let policy = h.get("policy").map(policy).transpose()?;
    if is_chained(name) && (trail.is_none() || policy.is_none()) {
        return Err(format!("{name} needs header.trail and header.policy"));
    }
    Ok(Header { record_id: record_id.to_string(), system, issued_at, key_id: key_id.to_string(), trail, policy })
}

fn trail(value: &Value) -> Result<Trail, String> {
    let seq =
        value.get("seq").and_then(Value::as_u64).filter(|s| *s >= 1).ok_or("trail.seq must be an integer >= 1")?;
    let prev = text(value, "prev")?;
    if !is_digest(prev) {
        return Err("trail.prev is not a sha256 digest".into());
    }
    if let Some(checkpoint) = value.get("checkpoint") {
        if !checkpoint.as_str().is_some_and(is_digest) {
            return Err("trail.checkpoint is not a sha256 digest".into());
        }
    }
    Ok(Trail { name: text(value, "name")?.to_string(), seq, prev: prev.to_string() })
}

fn policy(value: &Value) -> Result<PolicyRef, String> {
    let digest = text(value, "digest")?;
    if !is_digest(digest) {
        return Err("policy.digest is not a sha256 digest".into());
    }
    Ok(PolicyRef {
        id: text(value, "id")?.to_string(),
        version: text(value, "version")?.to_string(),
        digest: digest.into(),
    })
}

/// A non-empty string member.
pub fn text<'a>(value: &'a Value, member: &str) -> Result<&'a str, String> {
    value.get(member).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or(format!("{member} is missing or empty"))
}

pub fn is_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| hex.len() == 64 && hex.bytes().all(is_lower_hex))
}

pub fn is_git_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(is_lower_hex)
}

pub fn is_signature_class(text: &str) -> bool {
    !text.is_empty()
        && text.trim() == text
        && !text.starts_with("--")
        && text.encode_utf16().count() <= 256
        && !text.chars().any(char::is_control)
}

pub fn is_key_id(text: &str) -> bool {
    text.strip_prefix("ed25519:").is_some_and(|hex| hex.len() == 16 && hex.bytes().all(is_lower_hex))
}

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

/// Members whose digest must resolve inside the bundle (spec section 10.6; `RESOLVED_REFERENCES` in TypeScript).
pub fn resolved_references(name: &str) -> &'static [&'static str] {
    match name {
        "requirement-verification" => &[
            "requirement.digest",
            "riskRecord",
            "tests.*.approvedBy",
            "tests.*.log",
            "factoryConfig.digest",
            "receipts.*",
        ],
        "risk-classification" => &["item.digest", "decision", "proposal"],
        "review" => &["scope.*", "findings.*.text", "findings.*.dispositionBy", "proposal"],
        "approval-signature" => &[
            "authentication.*.assertion",
            "authentication.*.idToken",
            "comment",
            "qualified.signature",
            "qualified.validationReport",
            "proposal",
        ],
        "deviation" => &["approvals.*", "draftedBy.run", "proposal"],
        "agent-run" => &["config.digest"],
        "factory-qualification" => &["checks.*.evidence.*", "signedOff"],
        "periodic-review" => &["inputs.*", "findings.*.text", "approvals.*"],
        "change-record" => &[
            "requirements.*.digest",
            "riskRecord",
            "impactAssessment.draft",
            "impactAssessment.text",
            "impactAssessment.confirmedBy",
        ],
        "check-receipt" => &["outputs.stdout", "outputs.stderr", "outputs.artifacts.*"],
        "configuration-baseline" => &["previous"],
        "import-observation" => &["mapping.digest"],
        _ => &[],
    }
}

/// Every string at a dotted path (`*` walks an array); absent members contribute nothing.
pub fn values_at<'a>(value: &'a Value, path: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    collect(value, &path.split('.').collect::<Vec<_>>(), &mut out);
    out
}

fn collect<'a>(value: &'a Value, path: &[&str], out: &mut Vec<&'a str>) {
    match (path.first(), value) {
        (None, Value::String(s)) => out.push(s),
        (Some(&"*"), Value::Array(items)) => items.iter().for_each(|item| collect(item, &path[1..], out)),
        (Some(member), Value::Object(map)) => {
            if let Some(next) = map.get(*member) {
                collect(next, &path[1..], out);
            }
        }
        _ => {}
    }
}
