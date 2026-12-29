//! DSSE envelopes as Ink stores them (spec/ink-format.md section 7): exactly `payload`, `payloadType` and
//! `signatures[{keyid, sig}]`, standard base64 with padding, the whole file in RFC 8785 canonical form.
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::jcs;

pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sig {
    pub keyid: String,
    pub sig: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub payload: Vec<u8>,
    pub payload_type: String,
    pub signatures: Vec<Sig>,
    /// The stored bytes were RFC 8785 canonical JSON.
    pub canonical: bool,
}

/// Parses an envelope from its stored bytes, or says what is wrong with it.
pub fn parse(bytes: &[u8]) -> Result<Envelope, String> {
    let (value, canonical) = jcs::parse(bytes).map_err(|e| format!("not JSON: {e}"))?;
    from_value(&value, canonical)
}

/// An envelope embedded in another document (an anchor's `dsseEnvelope`).
pub fn from_value(value: &Value, canonical: bool) -> Result<Envelope, String> {
    let object = value.as_object().ok_or("not a JSON object")?;
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys != ["payload", "payloadType", "signatures"] {
        return Err(format!("members must be payload, payloadType, signatures (found {})", keys.join(", ")));
    }
    let payload_type = object["payloadType"].as_str().ok_or("payloadType is not a string")?;
    if payload_type != PAYLOAD_TYPE {
        return Err(format!("payloadType {payload_type} is not {PAYLOAD_TYPE}"));
    }
    let payload = decode(&object["payload"], "payload")?;
    let list = object["signatures"].as_array().ok_or("signatures is not an array")?;
    if list.is_empty() {
        return Err("no signatures".into());
    }
    let signatures = list.iter().map(signature).collect::<Result<Vec<_>, _>>()?;
    Ok(Envelope { payload, payload_type: payload_type.to_string(), signatures, canonical })
}

fn signature(value: &Value) -> Result<Sig, String> {
    let object = value.as_object().ok_or("a signature is not an object")?;
    if object.len() != 2 || !object.contains_key("keyid") || !object.contains_key("sig") {
        return Err("a signature must have exactly keyid and sig".into());
    }
    let keyid = object["keyid"].as_str().ok_or("keyid is not a string")?.to_string();
    Ok(Sig { keyid, sig: decode(&object["sig"], "sig")? })
}

fn decode(value: &Value, what: &str) -> Result<Vec<u8>, String> {
    let text = value.as_str().ok_or(format!("{what} is not a string"))?;
    STANDARD.decode(text).map_err(|_| format!("{what} is not standard base64 with padding"))
}

/// PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body.
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!("DSSEv1 {} {} {} ", payload_type.len(), payload_type, payload.len()).into_bytes();
    out.extend_from_slice(payload);
    out
}

/// Strict Ed25519 verification of one signature over the envelope's PAE.
pub fn verifies(envelope: &Envelope, sig: &Sig, key: &VerifyingKey) -> bool {
    let Ok(signature) = Signature::from_slice(&sig.sig) else { return false };
    key.verify_strict(&pae(&envelope.payload_type, &envelope.payload), &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @req INK-FR-04
    #[test]
    fn pae_matches_the_dsse_specification_example() {
        // DSSE protocol.md: PAE("http://example.com/HelloWorld", "hello world").
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec()
        );
    }

    /// @req INK-FR-04
    #[test]
    fn malformed_envelopes_are_refused_with_a_reason() {
        let ok = r#"{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[{"keyid":"k","sig":"AA=="}]}"#;
        assert!(parse(ok.as_bytes()).unwrap().canonical);
        for (bad, why) in [
            (
                r#"{"payload":"e30=","payloadType":"text/plain","signatures":[{"keyid":"k","sig":"AA=="}]}"#,
                "payloadType",
            ),
            (r#"{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[]}"#, "no signatures"),
            (
                r#"{"payload":"e30","payloadType":"application/vnd.in-toto+json","signatures":[{"keyid":"k","sig":"AA=="}]}"#,
                "base64",
            ),
            (
                r#"{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[{"keyid":"k"}]}"#,
                "exactly",
            ),
            (r#"{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[],"x":1}"#, "members"),
            ("[]", "object"),
        ] {
            let message = parse(bad.as_bytes()).unwrap_err();
            assert!(message.contains(why), "{bad}: {message}");
        }
        let spaced = r#"{"payload": "e30=","payloadType":"application/vnd.in-toto+json","signatures":[{"keyid":"k","sig":"AA=="}]}"#;
        assert!(!parse(spaced.as_bytes()).unwrap().canonical);
    }
}
