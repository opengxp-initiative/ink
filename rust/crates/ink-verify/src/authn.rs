//! Strict Ed25519 verification profile. Identity material is admitted only by the external trust chain.
use crate::{jcs, records::Rec, report::Findings, time::parse_utc, trust::Keyring, Code};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as URL},
    Engine,
};
use ed25519_dalek::{pkcs8::DecodePublicKey, Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

type Files = BTreeMap<String, Vec<u8>>;
type Result<T> = std::result::Result<T, Code>;

pub fn check(bundle: &Rec, policies: &[Rec], recs: &[Rec], files: &Files, ring: &Keyring, f: &mut Findings) {
    if bundle.body().get("release").is_some()
        && !contains(&bundle.body()["bindingClasses"], &Value::from("release-approval"))
    {
        f.add(Code::SRevision, Some(&bundle.path), "release lacks the release-approval binding");
    }
    for policy in policies {
        let body = policy.body();
        let mut names = BTreeSet::new();
        let Some(classes) = body["signatureClasses"].as_array() else {
            f.add(Code::CPolicy, Some(&policy.path), "no signature class list");
            continue;
        };
        for entry in classes {
            let name = entry["class"].as_str().unwrap_or("");
            if name.is_empty()
                || !names.insert(name)
                || !entry["requesterMaySign"].is_boolean()
                || entry["distinctSigners"].as_u64().is_none_or(|n| n == 0)
                || !entry["roles"].as_array().is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_string))
                || !entry["meanings"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty() && a.iter().all(|m| m.is_string() && contains(&body["meanings"], m)))
                || !entry["authModes"].as_array().is_some_and(|a| {
                    !a.is_empty() && a.iter().all(|m| matches!(m.as_str(), Some("passkey" | "passkey+idp")))
                })
            {
                f.add(Code::CPolicy, Some(&policy.path), "invalid or ambiguous signature class");
            }
            if contains(&entry["authModes"], &Value::from("passkey"))
                && entry["passkeyOnlyRationale"]
                    .as_str()
                    .and_then(|d| d.strip_prefix("sha256:"))
                    .is_none_or(|hex| files.get(&format!("content/sha256-{hex}")).is_none_or(|b| b.is_empty()))
            {
                f.add(Code::SMode, Some(&policy.path), "passkey-only class lacks its documented rationale");
            }
        }
    }
    let mut seen = BTreeSet::new();
    let mut counters = BTreeMap::new();
    let mut groups: BTreeMap<_, BTreeSet<&str>> = BTreeMap::new();
    let mut signed = BTreeSet::new();
    let mut approvals: Vec<_> = recs.iter().filter(|r| r.predicate == "approval-signature").collect();
    approvals.sort_by_key(|r| (r.header.issued_at, r.header.trail.as_ref().map(|t| t.seq)));
    for r in approvals {
        let m = &r.body()["manifest"];
        let class = m["class"].as_str().unwrap_or("");
        let user = m["signer"]["userId"].as_str().unwrap_or("");
        let request = m["requestId"].as_str().unwrap_or("");
        if request.is_empty() || !seen.insert((request, user)) {
            f.add(Code::SReplay, Some(&r.path), "duplicate request for signer");
        }
        let Some(policy) = policies.iter().find(|p| m["policy"]["digest"] == p.digest) else {
            f.add(Code::CPolicy, Some(&r.path), "no signature policy");
            continue;
        };
        let Some(entry) =
            policy.body()["signatureClasses"].as_array().and_then(|a| a.iter().find(|e| e["class"] == class))
        else {
            f.add(Code::SMode, Some(&r.path), "missing signature class");
            continue;
        };
        if m["policy"] != r.body()["header"]["policy"]
            || m["signedAt"]
                .as_str()
                .and_then(crate::time::parse_utc)
                .is_none_or(|t| !(0..=120000).contains(&r.header.issued_at.saturating_sub(t)))
        {
            f.add(Code::SManifest, Some(&r.path), "signature policy or time differs from record");
        }
        let role = &m["signer"]["role"];
        if user.is_empty()
            || !role.is_string()
            || !contains(&entry["roles"], role)
            || !ring.identity(r, "person", "userId", user).is_some_and(|s| {
                s["printedName"].is_string() && s["printedName"] == m["signer"]["name"] && contains(&s["roles"], role)
            })
        {
            f.add(Code::SRole, Some(&r.path), "role or printed name missing from active roster or policy");
        }
        if entry["requesterMaySign"] != true
            && m["requester"]["userId"].as_str().is_none_or(|id| id.is_empty() || id == user)
        {
            f.add(Code::SDistinct, Some(&r.path), "requester missing or self-approval");
        }
        let group = (
            class,
            request,
            jcs::canonical(&m["subjects"]),
            jcs::canonical(&m["requester"]),
            entry["distinctSigners"].as_u64().unwrap_or(0),
        );
        groups.entry(group).or_default().insert(user);
        signed.insert(class);
        match evidence(r, ring, files, user) {
            Ok((id, count)) => {
                let prev = counters.entry(id).or_insert(0);
                if (*prev != 0 || count != 0) && count <= *prev {
                    f.add(Code::SReplay, Some(&r.path), "non-increasing credential counter");
                }
                *prev = count;
            }
            Err(code) => f.add(code, Some(&r.path), code.meaning()),
        }
    }
    for ((_, _, _, _, required), users) in groups {
        if required == 0 || (users.len() as u64) < required {
            f.add(Code::SDistinct, Some(&bundle.path), "too few distinct signers for one request and revision");
        }
    }
    if !bundle.body()["bindingClasses"]
        .as_array()
        .is_some_and(|a| a.iter().all(|c| c.as_str().is_some_and(|s| signed.contains(s))))
    {
        f.add(Code::SDistinct, Some(&bundle.path), "required signature class absent");
    }
}
fn contains(items: &Value, item: &Value) -> bool {
    items.as_array().is_some_and(|a| a.contains(item))
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().filter(|s| !s.is_empty()).ok_or(Code::SAuthn)
}
fn decode(v: &Value, k: &str) -> Result<Vec<u8>> {
    STANDARD.decode(text(v, k)?).map_err(|_| Code::SAuthn)
}
fn content<'a>(files: &'a Files, v: &Value, k: &str) -> Result<&'a [u8]> {
    let hex = text(v, k)?.strip_prefix("sha256:").ok_or(Code::SAuthn)?;
    files.get(&format!("content/sha256-{hex}")).filter(|b| b.len() <= 65536).map(Vec::as_slice).ok_or(Code::SAuthn)
}
fn verify(key: &Value, message: &[u8], sig: &[u8]) -> Result<()> {
    if key["algorithm"] != "EdDSA" {
        return Err(Code::SAuthn);
    }
    let pk = VerifyingKey::from_public_key_der(&decode(key, "publicKey")?).map_err(|_| Code::SAuthn)?;
    pk.verify_strict(message, &Signature::from_slice(sig).map_err(|_| Code::SAuthn)?).map_err(|_| Code::SAuthn)
}
fn json(bytes: &[u8]) -> Result<Value> {
    jcs::parse(bytes).map(|p| p.0).map_err(|_| Code::SAuthn)
}
fn evidence<'a>(r: &'a Rec, ring: &Keyring, files: &Files, user: &str) -> Result<(&'a str, u32)> {
    let m = &r.body()["manifest"];
    let digest = text(r.body(), "manifestDigest")?;
    let items = r.body()["authentication"].as_array().ok_or(Code::SAuthn)?;
    let method = |name: &str| items.iter().find(|i| i["method"] == name).ok_or(Code::SAuthn);
    let idp = m["authMode"] == "passkey+idp";
    if items.len() != if idp { 2 } else { 1 } {
        return Err(Code::SAuthn);
    }
    let w = method("webauthn")?;
    let id = text(w, "credentialId")?;
    let key = ring.identity(r, "credential", "credentialId", id).ok_or(Code::TUnvouched)?;
    if key["userId"] != user {
        return Err(Code::SAuthn);
    }
    let a = json(content(files, w, "assertion")?)?;
    let mut data = decode(&a, "authenticatorData")?;
    let client = decode(&a, "clientDataJSON")?;
    let c = json(&client)?;
    let rp = text(key, "rpId")?;
    let origin = text(key, "origin")?;
    if data.len() != 37
        || data[..32] != Sha256::digest(rp.as_bytes())[..]
        || c["type"] != "webauthn.get"
        || c["challenge"] != URL.encode(digest)
        || c["origin"] != origin
        || origin != format!("https://{rp}")
        || c.get("crossOrigin").is_some_and(|v| *v != false)
        || data[32] & 0xc0 != 0
    {
        return Err(Code::SAuthn);
    }
    if data[32] & 5 != 5 {
        return Err(Code::SUv);
    }
    let counter = u32::from_be_bytes(data[33..37].try_into().map_err(|_| Code::SAuthn)?);
    data.extend(Sha256::digest(&client));
    verify(key, &data, &decode(&a, "signature")?)?;
    if idp {
        token(r, ring, files, method("oidc")?, digest, user)?;
    }
    Ok((id, counter))
}
fn token(r: &Rec, ring: &Keyring, files: &Files, o: &Value, digest: &str, user: &str) -> Result<()> {
    let raw = std::str::from_utf8(content(files, o, "idToken")?).map_err(|_| Code::SAuthn)?;
    let (msg, sig) = raw.rsplit_once('.').ok_or(Code::SAuthn)?;
    let (head, payload) = msg.split_once('.').ok_or(Code::SAuthn)?;
    let bytes = |s: &str| URL.decode(s).map_err(|_| Code::SAuthn);
    let h = json(&bytes(head)?)?;
    if h["alg"] != "EdDSA" || h.get("crit").is_some() || h.get("b64").is_some() {
        return Err(Code::SAuthn);
    }
    let key = ring.identity(r, "idp", "kid", text(&h, "kid")?).ok_or(Code::TUnvouched)?;
    verify(key, msg.as_bytes(), &bytes(sig)?)?;
    let claims = json(&bytes(payload)?)?;
    let instant = |k: &str| claims[k].as_i64().and_then(|t| t.checked_mul(1000)).ok_or(Code::SAuthn);
    let t = r.header.issued_at;
    let auth = instant("auth_time")?;
    if claims["iss"] != text(key, "issuer")?
        || claims["aud"] != text(key, "audience")?
        || claims["sub"] != user
        || claims["nonce"] != digest
        || instant("exp")? <= t
        || instant("iat")? > t
        || instant("iat")? < auth
        || (claims.get("nbf").is_some() && instant("nbf")? > t)
        || o.get("issuer").is_some_and(|i| *i != claims["iss"])
        || parse_utc(text(o, "authTime")?) != Some(auth)
    {
        return Err(Code::SAuthn);
    }
    if !(0..=120000).contains(&t.saturating_sub(auth))
        || !contains(&claims["amr"], &Value::from("pwd"))
        || claims["amr"] != o["amr"]
    {
        return Err(Code::SKnowledge);
    }
    Ok(())
}
