//! Reading the signed records of a bundle (spec/ink-format.md section 10.4, check `records`): envelope form,
//! canonical payload, in-toto statement, known predicate at the right place, common header.
use serde_json::Value;

use crate::codes::Code;
use crate::dsse::{self, Envelope};
use crate::format::{self, Header};
use crate::jcs;
use crate::report::Findings;

/// A record whose envelope, statement and header could be read. Signatures are not checked yet.
#[derive(Debug, Clone)]
pub struct Rec {
    pub path: String,
    pub digest: String,
    pub envelope: Envelope,
    pub statement: Value,
    pub predicate: &'static str,
    pub header: Header,
}

impl Rec {
    pub fn body(&self) -> &Value {
        &self.statement["predicate"]
    }
}

/// Where a DSSE file sits in the layout, which decides the predicates allowed there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Manifest,
    Records,
    Policies,
    Authorizations,
}

impl Place {
    fn allows(self, name: &str) -> bool {
        match self {
            Place::Manifest => name == "bundle",
            Place::Policies => name == "policy",
            Place::Authorizations => name == "authorization",
            Place::Records => !matches!(name, "bundle" | "policy" | "authorization"),
        }
    }
}

pub fn read(path: &str, bytes: &[u8], place: Place, findings: &mut Findings) -> Option<Rec> {
    let at = Some(path);
    let envelope = match dsse::parse(bytes) {
        Ok(envelope) => envelope,
        Err(why) => return fail(findings, Code::BSchema, at, why),
    };
    if !envelope.canonical {
        findings.add(Code::BSchema, at, "stored envelope is not RFC 8785 canonical JSON");
    }
    let statement = match jcs::parse(&envelope.payload) {
        Ok((value, canonical)) => {
            if !canonical && place == Place::Manifest {
                findings.add(Code::BSchema, at, "the manifest payload is not RFC 8785 canonical JSON");
            } else if !canonical {
                findings.add(Code::INonCanonical, at, "payload bytes are not RFC 8785 canonical JSON");
            }
            value
        }
        Err(e) => return fail(findings, Code::BSchema, at, format!("payload is not JSON: {e}")),
    };
    let predicate_type = match statement_type(&statement) {
        Ok(predicate_type) => predicate_type,
        Err(why) => return fail(findings, Code::BSchema, at, why),
    };
    let Some(name) = format::predicate_name(predicate_type) else {
        return fail(findings, Code::BSchema, at, format!("{predicate_type} is not an Ink v0.1 predicate"));
    };
    if !place.allows(name) {
        return fail(findings, Code::BSchema, at, format!("a {name} record is not allowed here"));
    }
    let header = match format::header(&statement["predicate"], name) {
        Ok(header) => header,
        Err(why) => return fail(findings, Code::BSchema, at, why),
    };
    let digest = format!("sha256:{}", pin_chain::sha256_hex(bytes));
    Some(Rec { path: path.to_string(), digest, envelope, statement, predicate: name, header })
}

/// The predicate type of an in-toto Statement v1 with at least one well-formed subject.
fn statement_type(statement: &Value) -> Result<&str, String> {
    if statement.get("_type").and_then(Value::as_str) != Some(format::STATEMENT_TYPE) {
        return Err(format!("_type is not {}", format::STATEMENT_TYPE));
    }
    let subjects = statement.get("subject").and_then(Value::as_array).filter(|s| !s.is_empty());
    let Some(subjects) = subjects else { return Err("subject must be a non-empty array".into()) };
    for subject in subjects {
        let digest = subject.get("digest").and_then(Value::as_object).filter(|d| !d.is_empty());
        if subject.get("name").and_then(Value::as_str).is_none() || digest.is_none() {
            return Err("every subject needs a name and a non-empty digest map".into());
        }
    }
    if !statement.get("predicate").is_some_and(Value::is_object) {
        return Err("predicate is not an object".into());
    }
    statement.get("predicateType").and_then(Value::as_str).ok_or_else(|| "predicateType is missing".into())
}

fn fail(findings: &mut Findings, code: Code, path: Option<&str>, message: impl Into<String>) -> Option<Rec> {
    findings.add(code, path, message);
    None
}
