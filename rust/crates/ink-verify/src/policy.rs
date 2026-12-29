//! Bounded policy language. Each rule scans a non-empty selection once. No user expressions or recursion.
use crate::{
    format::RECORD_PREDICATES,
    records::{self, Place, Rec},
    report::Findings,
    time::parse_utc,
    Code,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    rule: String,
    params: Value,
}

pub fn check(
    m: &Rec,
    policies: &[Rec],
    records: &[Rec],
    anchors: &[crate::anchors::Anchor],
    at: i64,
    f: &mut Findings,
) {
    let reference = &m.body()["policy"];
    let Some(p) = policies.iter().find(|p| {
        reference["digest"] == p.digest
            && reference["id"] == p.body()["id"]
            && reference["version"] == p.body()["version"]
    }) else {
        return f.add(Code::CPolicy, Some(&m.path), "no matching governing policy");
    };
    if m.body()["system"] != m.header.system
        || p.header.system != m.header.system
        || records.iter().any(|r| r.header.system != m.header.system || r.body()["header"]["policy"] != *reference)
    {
        f.add(Code::CPolicy, Some(&p.path), "system or policy mismatch");
    }
    let body = p.body();
    let Some(rules) = body["rules"].as_array().filter(|a| !a.is_empty() && a.len() <= 128) else {
        return f.add(Code::CPolicy, Some(&p.path), "expected 1 to 128 rules");
    };
    if let Some(w) = body.get("witness") {
        let Some(kinds) = w["required"]
            .as_array()
            .filter(|a| a.iter().all(|v| v.as_str().is_some_and(|s| RECORD_PREDICATES.contains(&s))))
        else {
            return f.add(Code::CPolicy, Some(&p.path), "invalid witness requirement");
        };
        for r in records.iter().filter(|r| kinds.iter().any(|k| *k == r.predicate)) {
            if !r
                .header
                .trail
                .as_ref()
                .is_some_and(|t| anchors.iter().any(|a| a.witnessed && a.trail == t.name && a.seq >= t.seq))
            {
                f.add(Code::TmWitness, Some(&r.path), "required witnessed anchor absent");
            }
        }
    }
    let mut last_review = p.header.issued_at;
    for r in records {
        if r.predicate == "deviation"
            && !matches!(
                r.body()["disposition"].as_str(),
                Some("closed-accepted" | "closed-corrected" | "closed-rejected")
            )
        {
            f.add(Code::CDeviationOpen, Some(&r.path), "unresolved deviation");
        }
        if r.predicate == "periodic-review" {
            last_review = last_review.max(r.header.issued_at);
            if r.body()["nextDue"].as_str().and_then(parse_utc).is_none_or(|t| t < at) {
                f.add(Code::COverdue, Some(&r.path), "periodic review overdue");
            }
        }
        if r.header.issued_at > at {
            f.add(Code::COverdue, Some(&r.path), "record postdates evaluation");
        }
    }
    if m.header.issued_at > at || p.header.issued_at > at {
        f.add(Code::COverdue, Some(&m.path), "bundle or policy postdates evaluation");
    }
    if let Some(fresh) = body.get("freshness") {
        match fresh.get("periodicReviewDays").and_then(Value::as_i64) {
            Some(days @ 1..=36500) => {
                if expired(last_review, at, days) {
                    f.add(Code::COverdue, Some(&m.path), "periodic review required");
                }
            }
            _ => f.add(Code::CPolicy, Some(&p.path), "invalid review period"),
        }
    }
    let mut ids = BTreeSet::new();
    let targets = records.iter().map(|r| (r.digest.as_str(), r.predicate)).collect();
    for raw in rules {
        let Ok(rule) = serde_json::from_value::<Rule>(raw.clone()) else {
            f.add(Code::CPolicy, Some(&p.path), "invalid rule");
            continue;
        };
        if !valid(&rule.id) || !ids.insert(rule.id.clone()) {
            f.add(Code::CPolicy, Some(&p.path), "invalid or duplicate rule id");
            continue;
        }
        if let Err(code) = evaluate(&rule, records, &targets, at) {
            f.add(code, Some(&p.path), format!("rule {:?} ({:?}) failed", rule.id, rule.rule));
        }
    }
}
fn valid(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 256
}
fn expired(t: i64, at: i64, days: i64) -> bool {
    t > at || at.saturating_sub(t) > days * 86_400_000
}
fn evaluate(rule: &Rule, records: &[Rec], targets: &BTreeMap<&str, &str>, at: i64) -> Result<(), Code> {
    use Code::*;
    let p = &rule.params;
    let obj = p.as_object().ok_or(CPolicy)?;
    let fields = |names: &[&str]| if obj.keys().all(|k| names.contains(&k.as_str())) { Ok(()) } else { Err(CPolicy) };
    let string = |key: &str| p[key].as_str().filter(|s| valid(s)).ok_or(CPolicy);
    let list = |key: &str| {
        p[key]
            .as_array()
            .filter(|a| (1..=128).contains(&a.len()) && a.iter().all(|v| v.as_str().is_some_and(valid)))
            .ok_or(CPolicy)
    };
    let kind = if rule.rule == "meaning-in" { "approval-signature" } else { string("kind")? };
    if !RECORD_PREDICATES.contains(&kind) {
        return Err(CPolicy);
    }
    let mut selected: Vec<_> = records.iter().filter(|r| r.predicate == kind).collect();
    let field = || {
        let path = string("field")?;
        if path.len() > 128
            || path.split('.').count() > 8
            || !path.split('.').all(|s| {
                s.starts_with(|c: char| c.is_ascii_alphabetic()) && s.bytes().all(|c| c.is_ascii_alphanumeric())
            })
        {
            return Err(CPolicy);
        }
        Ok(path)
    };
    let all = |ok: bool, code| if ok { Ok(()) } else { Err(code) };
    match rule.rule.as_str() {
        "require" => {
            fields(&["kind", "tier", "result"])?;
            if obj.contains_key("tier") {
                let tier = p["tier"].as_u64().filter(|n| *n <= 3).ok_or(CPolicy)?;
                selected.retain(|r| r.body()["riskTier"] == tier || r.body()["tier"] == tier);
            }
            if obj.contains_key("result") {
                let result = string("result")?;
                if !matches!(result, "pass" | "fail" | "not-run" | "unavailable" | "error") {
                    return Err(CPolicy);
                }
                all(selected.iter().all(|r| r.body()["result"] == result), CResult)?;
            }
        }
        "count" => {
            fields(&["kind", "min", "max"])?;
            let min = p["min"].as_u64().ok_or(CPolicy)?;
            let max = if obj.contains_key("max") { p["max"].as_u64().ok_or(CPolicy)? } else { 20000 };
            if min == 0 || min > max || max > 20000 {
                return Err(CPolicy);
            }
            all((min..=max).contains(&(selected.len() as u64)), CReqMissing)?;
        }
        "meaning-in" => {
            fields(&["class", "meanings"])?;
            let class = string("class")?;
            let allowed = list("meanings")?;
            selected.retain(|r| r.body()["manifest"]["class"] == class);
            all(selected.iter().all(|r| allowed.contains(&r.body()["manifest"]["meaning"])), CResult)?;
        }
        "issuer-in" => {
            fields(&["kind", "keys"])?;
            let keys = list("keys")?;
            if !keys.iter().all(|v| v.as_str().is_some_and(crate::format::is_key_id)) {
                return Err(CPolicy);
            }
            all(selected.iter().all(|r| keys.iter().any(|k| *k == r.header.key_id)), CResult)?;
        }
        "for-each" | "distinct" | "link" | "max-age" => {
            let path = field()?;
            let values = selected.iter().map(|r| path.split('.').fold(r.body(), |v, k| &v[k]));
            match rule.rule.as_str() {
                "for-each" => {
                    fields(&["kind", "field", "equals"])?;
                    let expected = string("equals")?;
                    all(values.into_iter().all(|v| *v == expected), CResult)?;
                }
                "distinct" => {
                    fields(&["kind", "field"])?;
                    let mut seen = BTreeSet::new();
                    all(values.into_iter().all(|v| v.as_str().is_some_and(|s| valid(s) && seen.insert(s))), CResult)?;
                }
                "link" => {
                    fields(&["kind", "field", "to"])?;
                    let to = string("to")?;
                    if !RECORD_PREDICATES.contains(&to) {
                        return Err(CPolicy);
                    }
                    let resolves = |v: &Value| v.as_str().and_then(|d| targets.get(d)) == Some(&to);
                    all(
                        values.into_iter().all(|v| match v.as_array() {
                            Some(a) => !a.is_empty() && a.iter().all(resolves),
                            None => resolves(v),
                        }),
                        CLink,
                    )?;
                }
                _ => {
                    fields(&["kind", "field", "days"])?;
                    let days = p["days"].as_i64().filter(|d| (1..=36500).contains(d)).ok_or(CPolicy)?;
                    all(
                        values
                            .into_iter()
                            .all(|v| v.as_str().and_then(parse_utc).is_some_and(|t| !expired(t, at, days))),
                        COverdue,
                    )?;
                }
            }
        }
        _ => return Err(CPolicy),
    }
    all(!selected.is_empty(), CReqMissing)
}

/// Display only. The caller must verify the bundle before relying on its policy.
pub fn render(bytes: &[u8]) -> Result<String, String> {
    let mut f = Findings::default();
    let mut policy = bytes;
    let files;
    if bytes.starts_with(b"PK") {
        files = crate::zip::read(bytes, Default::default()).map_err(|e| e.message)?;
        let m = records::read(
            "manifest.dsse.json",
            files.get("manifest.dsse.json").ok_or("missing manifest")?,
            Place::Manifest,
            &mut f,
        )
        .ok_or("invalid manifest")?;
        let hex =
            m.body()["policy"]["digest"].as_str().and_then(|s| s.strip_prefix("sha256:")).ok_or("missing policy")?;
        policy = files.get(&format!("policy/sha256-{hex}.dsse.json")).ok_or("policy absent")?;
    }
    let p = records::read("policy", policy, Place::Policies, &mut f).ok_or("invalid policy")?;
    let mut table =
        format!("UNVERIFIED POLICY {} {} {}\nID\tRULE\tPARAMETERS\n", p.body()["id"], p.body()["version"], p.digest);
    for r in p.body()["rules"].as_array().ok_or("missing rules")? {
        table += &format!("{}\t{}\t{}\n", r["id"], r["rule"], r["params"]);
    }
    Ok(table)
}
