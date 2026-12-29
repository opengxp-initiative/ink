//! Anchors (spec/ink-format.md section 8, check `anchors`): a DSSE statement over the head of one trail, signed by a
//! key authorized for `anchor`, in the shape of a Sigstore bundle v0.3. An RFC 3161 token in
//! `verificationMaterial.timestampVerificationData.rfc3161Timestamps` covers the SHA-256 of the raw signature bytes and
//! is verified with Pin's `pin-chain` against the timestamp authorities of a vouched `trust/trusted_root.json`.
use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use pin_chain::tsa::{verify_token, TrustAnchors};
use serde_json::Value;

use crate::chain::Trails;
use crate::codes::Code;
use crate::dsse::{self, Envelope};
use crate::format::{self, text};
use crate::jcs;
use crate::report::Findings;
use crate::time::parse_utc;
use crate::trust::{Keyring, Use};

pub const MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

/// An anchor that verified and binds a record of the bundle; `time` is the TSA genTime when a token verified.
#[derive(Debug, Clone)]
pub struct Anchor {
    pub trail: String,
    pub seq: u64,
    pub time: Option<i64>,
    pub witnessed: bool,
}

/// Timestamp authorities from a vouched trusted root, with the digest of the file that named them.
pub struct Tsa {
    pub anchors: TrustAnchors,
    pub digest: String,
}

pub fn check(
    files: &BTreeMap<String, Vec<u8>>,
    keyring: &Keyring,
    trails: &Trails,
    tsa: Option<&Tsa>,
    as_of: i64,
    findings: &mut Findings,
) -> Vec<Anchor> {
    let mut heads: BTreeMap<(String, u64), (String, String)> = BTreeMap::new();
    let mut verified = Vec::new();
    for (path, bytes) in files.iter().filter(|(p, _)| p.starts_with("anchors/")) {
        let Some((statement, envelope, anchored_at)) = read(path, bytes, findings) else { continue };
        let (trail, seq, head) = statement;
        if let Some((other, other_path)) = heads.get(&(trail.clone(), seq)) {
            if other != &head {
                findings.add(
                    Code::ChRewrite,
                    Some(path),
                    format!("{other_path} anchors trail {trail} seq {seq} to another head"),
                );
            }
        }
        heads.insert((trail.clone(), seq), (head.clone(), path.clone()));
        let Some(owner) =
            trails.get(&trail).and_then(|t| t.get(&seq)).and_then(|recs| recs.iter().find(|r| r.digest == head))
        else {
            findings.add(Code::TmReplay, Some(path), format!("no matching anchored head for trail {trail} seq {seq}"));
            continue;
        };
        let use_ = Use {
            what: format::ANCHOR,
            system: Some(&owner.header.system),
            time: anchored_at,
            sig_code: Code::ISignature,
            path,
        };
        if !keyring.authorize(&envelope, &use_, findings) {
            continue;
        }
        let time = timestamp(path, bytes, &envelope, keyring, tsa, findings);
        if time.is_some_and(|t| t > as_of) || anchored_at > as_of {
            findings.add(Code::TmOrder, Some(path), "anchor or timestamp is later than the verification instant");
            continue;
        }
        let witnessed = witness(path, bytes, owner, keyring, findings);
        verified.push(Anchor { trail, seq, time, witnessed });
    }
    verified
}

/// Parse first. The exact head record supplies the system for authorization.
type ParsedAnchor = ((String, u64, String), Envelope, i64);
fn read(path: &str, bytes: &[u8], findings: &mut Findings) -> Option<ParsedAnchor> {
    let malformed = |findings: &mut Findings, why: String| {
        findings.add(Code::BSchema, Some(path), why);
        None
    };
    let (value, canonical) = match jcs::parse(bytes) {
        Ok(parsed) => parsed,
        Err(e) => return malformed(findings, format!("not JSON: {e}")),
    };
    if !canonical || value.get("mediaType").and_then(Value::as_str) != Some(MEDIA_TYPE) {
        return malformed(findings, format!("not a canonical {MEDIA_TYPE} document"));
    }
    let envelope = match dsse::from_value(&value["dsseEnvelope"], true) {
        Ok(envelope) => envelope,
        Err(why) => return malformed(findings, format!("dsseEnvelope: {why}")),
    };
    let statement = match statement(&envelope) {
        Ok(statement) => statement,
        Err(why) => return malformed(findings, why),
    };
    if value["verificationMaterial"]["publicKey"]["hint"].as_str() != Some(statement.3.as_str()) {
        return malformed(findings, "publicKey.hint does not name the statement's keyId".into());
    }
    Some(((statement.0, statement.1, statement.2), envelope, statement.4))
}

/// (trail, seq, head, keyId, anchoredAt) of a canonical anchor statement whose subject names the head.
fn statement(envelope: &Envelope) -> Result<(String, u64, String, String, i64), String> {
    let (value, canonical) = jcs::parse(&envelope.payload).map_err(|e| format!("payload is not JSON: {e}"))?;
    if !canonical || value["_type"].as_str() != Some(format::STATEMENT_TYPE) {
        return Err("payload is not a canonical in-toto statement".into());
    }
    if value["predicateType"].as_str() != Some(format::predicate_type(format::ANCHOR).as_str()) {
        return Err("predicateType is not the Ink v0.1 anchor statement".into());
    }
    let p = &value["predicate"];
    let trail = text(&p["trail"], "name")?.to_string();
    let seq = p["trail"]["seq"].as_u64().filter(|s| *s >= 1).ok_or("trail.seq must be an integer >= 1")?;
    let head = text(&p["trail"], "head")?.to_string();
    let key_id = text(p, "keyId")?.to_string();
    let anchored_at = parse_utc(text(p, "anchoredAt")?).ok_or("anchoredAt is not an instant")?;
    let subject = &value["subject"][0];
    let named = subject["name"].as_str() == Some(format!("trail:{trail}").as_str());
    if !format::is_digest(&head) || !named || subject["digest"]["sha256"].as_str() != head.strip_prefix("sha256:") {
        return Err("the subject does not name the anchored trail head".into());
    }
    if !envelope.signatures.iter().any(|s| s.keyid == key_id) {
        return Err("keyId is not a signer of the anchor".into());
    }
    Ok((trail, seq, head, key_id, anchored_at))
}

/// The earliest genTime of the anchor's tokens that verify; each failing token is a finding.
fn timestamp(
    path: &str,
    bytes: &[u8],
    envelope: &Envelope,
    keyring: &Keyring,
    tsa: Option<&Tsa>,
    findings: &mut Findings,
) -> Option<i64> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let tokens = value["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"].as_array()?;
    let signature = &envelope.signatures.first()?.sig;
    let mut earliest: Option<i64> = None;
    for token in tokens {
        let Some(der) = token["signedTimestamp"].as_str().and_then(|t| STANDARD.decode(t).ok()) else {
            findings.add(Code::BSchema, Some(path), "signedTimestamp is not base64");
            continue;
        };
        let Some(tsa) = tsa else {
            findings.add(Code::TUnvouched, Some(path), "a timestamp is present but no trusted root is vouched for");
            continue;
        };
        match verify_token(&der, signature, None, &tsa.anchors) {
            Ok(info) => match pin_chain::tsa::generalized_time_to_unix(&info.gen_time).map(|s| s * 1000) {
                Some(gen) if keyring.vouches(&tsa.digest, gen) => earliest = Some(earliest.map_or(gen, |e| e.min(gen))),
                Some(_) => findings.add(Code::TUnvouched, Some(path), "the trusted root is not vouched for at genTime"),
                None => findings.add(Code::TmAnchor, Some(path), format!("unreadable genTime {}", info.gen_time)),
            },
            Err(e) => findings.add(Code::TmAnchor, Some(path), format!("RFC 3161 token: {e}")),
        }
    }
    earliest
}

/// The timestamp authorities of `trust/trusted_root.json` (Sigstore trusted-root shape): the last certificate of
/// each chain is a trust anchor. `None` when the file is absent, unreadable or not vouched for.
pub fn trusted_root(bytes: Option<&Vec<u8>>, keyring: &Keyring, findings: &mut Findings) -> Option<Tsa> {
    let bytes = bytes?;
    let digest = format!("sha256:{}", pin_chain::sha256_hex(bytes));
    if !keyring.files.iter().any(|(d, _)| d == &digest) {
        findings.add(
            Code::TUnvouched,
            Some("trust/trusted_root.json"),
            "no authorization vouches for this trusted root",
        );
        return None;
    }
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let mut pem = String::new();
    for authority in value["timestampAuthorities"].as_array()? {
        let root = authority["certChain"]["certificates"].as_array()?.last()?["rawBytes"].as_str()?;
        let der = STANDARD.decode(root).ok()?;
        let body = STANDARD.encode(der);
        let lines: Vec<&str> = body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
        pem += &format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"));
    }
    match TrustAnchors::from_pem(&pem) {
        Ok(anchors) => Some(Tsa { anchors, digest }),
        Err(e) => {
            findings.add(Code::BSchema, Some("trust/trusted_root.json"), format!("trusted root: {e}"));
            None
        }
    }
}

fn witness(path: &str, bytes: &[u8], owner: &crate::records::Rec, keyring: &Keyring, f: &mut Findings) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else { return false };
    let Some(proof) = value["verificationMaterial"].get("witness") else { return false };
    let raw = &value["dsseEnvelope"];
    let id = proof["keyid"].as_str().unwrap_or("");
    let sig = proof["sig"].as_str().and_then(|s| STANDARD.decode(s).ok()).unwrap_or_default();
    let env = Envelope {
        payload: jcs::canonical(raw).into_bytes(),
        payload_type: "application/vnd.opengxp.ink.anchor-witness+json".into(),
        signatures: vec![dsse::Sig { keyid: id.into(), sig }],
        canonical: true,
    };
    let Ok(anchor) = dsse::from_value(raw, true) else { return false };
    let Ok((_, _, _, _, time)) = statement(&anchor) else { return false };
    let use_ = Use { what: "witness", system: Some(&owner.header.system), time, sig_code: Code::TmWitness, path };
    if id == owner.header.key_id
        || anchor.signatures.iter().any(|s| s.keyid == id)
        || !keyring.authorize(&env, &use_, f)
    {
        f.add(Code::TmWitness, Some(path), "invalid or non-independent witness");
        return false;
    }
    true
}
