//! Cross-language vectors: the TypeScript kit and producer wrote them; Rust must agree byte for byte.
mod common;

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::pkcs8::DecodePublicKey;
use ed25519_dalek::VerifyingKey;
use ink_verify::{dsse, jcs, trust};
use serde_json::Value;

/// @req INK-FR-01 INK-FR-22
#[test]
fn rfc8785_object_and_number_vectors_match_the_typescript_kit() {
    let vectors = common::json("jcs/vectors.json");
    let objects = vectors["objects"].as_array().unwrap();
    let numbers = vectors["numbers"].as_array().unwrap();
    assert!(objects.len() >= 8 && numbers.len() > 2000);
    for v in objects.iter().chain(numbers) {
        let input = v["input"].as_str().unwrap();
        let value: Value = serde_json::from_str(input).unwrap_or_else(|e| panic!("{input}: {e}"));
        assert_eq!(jcs::canonical(&value), v["canonical"].as_str().unwrap(), "{input}");
    }
}

/// @req INK-FR-01
#[test]
fn rfc8785_invalid_vectors_are_refused() {
    for v in common::json("jcs/vectors.json")["invalid"].as_array().unwrap() {
        let input = v["input"].as_str().unwrap();
        assert!(serde_json::from_str::<Value>(input).is_err(), "{}: {input} was accepted", v["name"]);
    }
}

/// @req INK-FR-02 INK-FR-04 INK-FR-05 INK-FR-22
#[test]
fn every_record_written_by_the_producer_has_the_same_digest_key_id_payload_and_signature_in_rust() {
    let vectors = common::json("vectors/records.json");
    let records = vectors["records"].as_array().unwrap();
    assert!(records.len() >= 10);
    for r in records {
        let name = r["name"].as_str().unwrap();
        let bytes = r["envelope"].as_str().unwrap().as_bytes();
        assert_eq!(format!("sha256:{}", pin_chain::sha256_hex(bytes)), r["digest"].as_str().unwrap(), "{name}: digest");
        let hex = r["digest"].as_str().unwrap().strip_prefix("sha256:").unwrap();
        assert!(r["path"].as_str().unwrap().ends_with(&format!("sha256-{hex}.dsse.json")), "{name}: path");
        let envelope = dsse::parse(bytes).unwrap();
        assert!(envelope.canonical, "{name}: envelope is canonical");
        assert_eq!(std::str::from_utf8(&envelope.payload).unwrap(), r["payload"].as_str().unwrap(), "{name}: payload");
        let (statement, canonical) = jcs::parse(&envelope.payload).unwrap();
        assert!(canonical, "{name}: payload is canonical");
        let spki = STANDARD.decode(r["publicKeySpki"].as_str().unwrap()).unwrap();
        let key = VerifyingKey::from_public_key_der(&spki).unwrap();
        assert_eq!(trust::key_id(&key), r["keyId"].as_str().unwrap(), "{name}: key id");
        assert!(dsse::verifies(&envelope, &envelope.signatures[0], &key), "{name}: signature");
        if let Some(expected) = r["manifestDigest"].as_str() {
            let manifest = jcs::canonical(&statement["predicate"]["manifest"]);
            assert_eq!(
                format!("sha256:{}", pin_chain::sha256_hex(manifest.as_bytes())),
                expected,
                "{name}: manifest digest"
            );
        }
    }
}

/// @req INK-FR-04 INK-FR-05 INK-FR-22
#[test]
fn the_signed_example_of_whitepaper_appendix_a6_reproduces() {
    let digest = "sha256:c77654adb380006712f1b2d7ca4f82036d07fcbe352b3ce8d500bc0d0a3efeb4";
    let vectors = common::json("vectors/records.json");
    let record =
        vectors["records"].as_array().unwrap().iter().find(|r| r["digest"] == digest).expect("paper example present");
    let envelope = dsse::parse(record["envelope"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(envelope.payload.len(), 1210);
    assert_eq!(
        format!("sha256:{}", pin_chain::sha256_hex(&envelope.payload)),
        "sha256:fe29601857b7eaea50af267791432eb4e63bdbd85b0d62101025edd19d7ebb61"
    );
    assert_eq!(envelope.signatures[0].keyid, "ed25519:f6630cac46160e15");
    assert_eq!(
        STANDARD.encode(&envelope.signatures[0].sig),
        "+TMinT43iOi6tCrcyVuEzmcI+Ggq4lwcQXbF0sy7tqpwdlzO0oOqWOdHtiLnMcIJp6GETwY2BymqCsBy2zRlBQ=="
    );
    let raw = STANDARD.decode("GHwecn+Dx4+5KKim89Co0+B2SZiDFVmsLD+rpcWXSNg=").unwrap();
    let key = VerifyingKey::from_bytes(&raw.try_into().unwrap()).unwrap();
    assert_eq!(trust::key_id(&key), "ed25519:f6630cac46160e15");
    assert!(dsse::verifies(&envelope, &envelope.signatures[0], &key));
}
