//! Trust (spec/ink-format.md section 9; whitepaper 3 v0.2 sections 5.1 and Appendix G2). Nothing in a bundle is
//! trusted on its own. The caller supplies the root (a key, or a fingerprint matched against `trust/root.pem`); every
//! other key counts only when an `authorization` record chaining to that root vouches for it.
//!
//! Authorities sign authorizations: a supplied root (unlimited scope), a key the root granted `authorization`
//! (a delegated administration key, same scope as its issuer), and another organization's root accepted by a
//! **cross-authorization** (subject kind `root`), whose scope is the record kinds and system the cross-authorization
//! names. Every grant an authority issues is cut down to the authority's scope.
use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::pkcs8::{DecodePublicKey, EncodePublicKey};
use ed25519_dalek::VerifyingKey;
use serde_json::Value;

use crate::codes::Code;
use crate::dsse;
use crate::format::{self, text};
use crate::records::Rec;
use crate::report::Findings;
use crate::time::{format_utc, parse_utc};

/// A trust root as the caller names it.
#[derive(Debug, Clone)]
pub enum Root {
    Key(VerifyingKey),
    /// `sha256:<hex>` of the DER SubjectPublicKeyInfo; the key itself comes from `trust/root.pem`.
    Fingerprint(String),
}

/// What an authority may vouch for: `None` is unlimited (a supplied root and its delegates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub predicates: BTreeSet<String>,
    pub system: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Grant {
    pub grants: BTreeSet<String>,
    pub system: Option<String>,
    pub valid_from: i64,
    pub valid_until: Option<i64>,
    /// Set when this grant makes the key an authority (root, delegated administration key, cross-authorized root).
    pub authority: Option<Option<Scope>>,
}

impl Grant {
    fn covers(&self, time: i64) -> bool {
        self.valid_from <= time && self.valid_until.is_none_or(|until| time <= until)
    }
}

#[derive(Debug, Default)]
pub struct Keyring {
    keys: BTreeMap<String, (VerifyingKey, Vec<Grant>)>,
    /// Files vouched for by digest (`trusted-root` authorizations), with their validity.
    pub files: Vec<(String, Grant)>,
    identities: Vec<(Value, Grant)>,
}

pub fn key_id(key: &VerifyingKey) -> String {
    format!("ed25519:{}", pin_chain::key_id(key))
}

pub fn fingerprint(key: &VerifyingKey) -> String {
    let der = key.to_public_key_der().expect("an Ed25519 key always encodes");
    format!("sha256:{}", pin_chain::sha256_hex(der.as_bytes()))
}

pub fn bundled_root(pem: Option<&[u8]>) -> Option<VerifyingKey> {
    pem.and_then(|p| std::str::from_utf8(p).ok()).and_then(|p| pin_chain::public_key_from_pem(p).ok())
}

/// The root keys this bundle can be checked under.
pub fn resolve_roots(roots: &[Root], bundled: Option<VerifyingKey>, findings: &mut Findings) -> Vec<VerifyingKey> {
    let mut keys = Vec::new();
    for root in roots {
        match (root, bundled) {
            (Root::Key(key), _) => keys.push(*key),
            (Root::Fingerprint(fp), Some(key)) if &fingerprint(&key) == fp => keys.push(key),
            (Root::Fingerprint(fp), Some(key)) => findings.add(
                Code::TSelfRooted,
                Some("trust/root.pem"),
                format!("the bundle offers root {}, not the supplied {fp}", fingerprint(&key)),
            ),
            (Root::Fingerprint(fp), None) => findings.add(
                Code::TRoot,
                None,
                format!("fingerprint {fp} given but the bundle carries no readable trust/root.pem"),
            ),
        }
    }
    keys
}

enum Admission {
    Admitted,
    Rejected,
    Pending,
}

impl Keyring {
    /// Admits authorizations until no more can be admitted; the rest do not chain to a supplied root.
    pub fn build(
        roots: &[VerifyingKey],
        bundled: Option<VerifyingKey>,
        auths: &[Rec],
        findings: &mut Findings,
    ) -> Keyring {
        let mut ring = Keyring::default();
        for root in roots {
            let grant = Grant {
                grants: BTreeSet::from(["authorization".into()]),
                system: None,
                valid_from: i64::MIN,
                valid_until: None,
                authority: Some(None),
            };
            ring.keys.insert(key_id(root), (*root, vec![grant]));
        }
        let mut pending: Vec<&Rec> = auths.iter().collect();
        for _ in 0..8 {
            let before = pending.len();
            pending.retain(|rec| matches!(ring.admit(rec, findings), Admission::Pending));
            if pending.len() == before {
                break;
            }
        }
        let offered = bundled.filter(|b| !roots.contains(b)).map(|b| key_id(&b));
        for rec in pending {
            let signers: Vec<&str> = rec.envelope.signatures.iter().map(|s| s.keyid.as_str()).collect();
            let (code, why) = if signers.iter().any(|s| Some(*s) == offered.as_deref()) {
                (Code::TSelfRooted, "the bundle's own root")
            } else {
                (Code::TRoot, "a key that does not chain to a supplied root")
            };
            findings.add(code, Some(&rec.path), format!("authorization signed by {} ({why})", signers.join(", ")));
        }
        ring
    }

    fn admit(&mut self, rec: &Rec, findings: &mut Findings) -> Admission {
        let time = rec.header.issued_at;
        let mut scope: Option<Option<Scope>> = None;
        for sig in &rec.envelope.signatures {
            let Some((key, grants)) = self.keys.get(&sig.keyid) else { return Admission::Pending };
            let Some(authority) = grants.iter().filter(|g| g.covers(time)).find_map(|g| g.authority.clone()) else {
                return Admission::Pending;
            };
            if !dsse::verifies(&rec.envelope, sig, key) {
                findings.add(Code::ISignature, Some(&rec.path), format!("signature by {} does not verify", sig.keyid));
                return Admission::Rejected;
            }
            scope = Some(authority);
        }
        let Some(scope) = scope else { return Admission::Pending };
        if !rec.envelope.signatures.iter().any(|s| s.keyid == rec.header.key_id) {
            findings.add(
                Code::ISignature,
                Some(&rec.path),
                "header.issuer.keyId is not a signer of this authorization",
            );
        }
        if let Err(why) = self.add(rec.body(), scope) {
            findings.add(Code::BSchema, Some(&rec.path), why);
            return Admission::Rejected;
        }
        Admission::Admitted
    }

    fn add(&mut self, body: &Value, scope: Option<Scope>) -> Result<(), String> {
        let requested: BTreeSet<String> = body["grants"]["predicates"]
            .as_array()
            .ok_or("grants.predicates is not an array")?
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        let system = body["grants"]["system"].as_str().map(str::to_string);
        let (grants, system) = match &scope {
            None => (requested, system),
            Some(s) => {
                if system.is_some() && s.system.is_some() && system != s.system {
                    return Err("grants a system outside the cross-authorization's scope".into());
                }
                (requested.intersection(&s.predicates).cloned().collect(), s.system.clone().or(system))
            }
        };
        let valid_from = parse_utc(text(body, "validFrom")?).ok_or("validFrom is not an instant")?;
        let valid_until = match body.get("validUntil") {
            None => None,
            Some(v) => Some(v.as_str().and_then(parse_utc).ok_or("validUntil is not an instant")?),
        };
        let subject = body.get("subject").ok_or("no subject")?;
        let kind = text(subject, "kind")?;
        let mut grant = Grant { grants, system, valid_from, valid_until, authority: None };
        match kind {
            "key" | "root" => {
                if kind == "root" && scope.is_some() {
                    return Err("a cross-authorized root cannot cross-authorize further roots".into());
                }
                grant.authority = match kind {
                    "root" => Some(Some(Scope { predicates: grant.grants.clone(), system: grant.system.clone() })),
                    _ if grant.grants.contains("authorization") => Some(scope.clone()),
                    _ => None,
                };
                let key = subject_key(subject)?;
                let entry = self.keys.entry(key_id(&key)).or_insert((key, Vec::new()));
                if entry.0 != key {
                    return Err("two different keys share one key id".into());
                }
                entry.1.push(grant);
            }
            "credential" | "person" | "idp" => {
                if scope.is_some() || !grant.grants.is_empty() || grant.system.is_none() {
                    return Err(
                        "identity needs an explicit system and an unrestricted authority, without predicate grants"
                            .into(),
                    );
                }
                self.identities.push((subject.clone(), grant));
            }
            "trusted-root" => {
                if scope.is_some() {
                    return Err("a cross-authorized root cannot grant timestamp trust".into());
                }
                let digest = text(subject, "digest")?;
                if !format::is_digest(digest) {
                    return Err("subject.digest is not a sha256 digest".into());
                }
                self.files.push((digest.to_string(), grant));
            }
            other => return Err(format!("subject kind {other} is not supported by this build")),
        }
        Ok(())
    }

    pub(crate) fn identity(&self, rec: &Rec, kind: &str, field: &str, id: &str) -> Option<&Value> {
        let mut matches = self.identities.iter().filter(|(s, g)| {
            s["kind"] == kind
                && s[field] == id
                && g.covers(rec.header.issued_at)
                && g.system.as_deref() == Some(&rec.header.system)
        });
        let (subject, _) = matches.next()?;
        matches.next().is_none().then_some(subject)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Checks every signature of an envelope: vouched-for key, valid signature (else `sig_code`), a grant for `what`
    /// (and the exact record system for scoped grants), valid at `time`.
    pub fn authorize(&self, env: &dsse::Envelope, use_: &Use, f: &mut Findings) -> bool {
        let Use { what, system, time, sig_code, path } = *use_;
        let mut ok = true;
        for sig in &env.signatures {
            let Some((key, grants)) = self.keys.get(&sig.keyid) else {
                f.add(
                    Code::TUnvouched,
                    Some(path),
                    format!("{} is not vouched for under the supplied root", sig.keyid),
                );
                ok = false;
                continue;
            };
            let fits = |g: &&Grant| g.grants.contains(what) && (g.system.is_none() || g.system.as_deref() == system);
            if !dsse::verifies(env, sig, key) {
                f.add(sig_code, Some(path), format!("signature by {} does not verify", sig.keyid));
                ok = false;
            } else if !grants.iter().any(|g| fits(&g)) {
                let at = system.map(|s| format!(" for system {s}")).unwrap_or_default();
                f.add(Code::AKind, Some(path), format!("{} is not authorized for {what}{at}", sig.keyid));
                ok = false;
            } else if !grants.iter().filter(fits).any(|g| g.covers(time)) {
                f.add(
                    Code::TInterval,
                    Some(path),
                    format!("{} is not authorized for {what} at {}", sig.keyid, format_utc(time)),
                );
                ok = false;
            }
        }
        ok
    }

    /// Whether a file digest is vouched for at `time`.
    pub fn vouches(&self, digest: &str, time: i64) -> bool {
        self.files.iter().any(|(d, g)| d == digest && g.covers(time))
    }
}

/// What a signature is used for: the predicate (or `anchor`), the record's system (also for anchors), the claimed
/// time, the code for a signature that does not verify, and the entry path for findings.
#[derive(Debug, Clone, Copy)]
pub struct Use<'a> {
    pub what: &'a str,
    pub system: Option<&'a str>,
    pub time: i64,
    pub sig_code: Code,
    pub path: &'a str,
}

/// The Ed25519 key of a `key` or `root` subject, whose `keyId` must name it.
fn subject_key(subject: &Value) -> Result<VerifyingKey, String> {
    let der = STANDARD.decode(text(subject, "publicKey")?).map_err(|_| "publicKey is not base64")?;
    let key = VerifyingKey::from_public_key_der(&der).map_err(|_| "publicKey is not an Ed25519 SPKI")?;
    if text(subject, "keyId")? != key_id(&key) {
        return Err("subject.keyId does not name subject.publicKey".into());
    }
    Ok(key)
}
