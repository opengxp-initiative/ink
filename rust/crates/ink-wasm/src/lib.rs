//! Browser bindings for the offline Ink viewer. Only passing bundles yield evidence data.
#![forbid(unsafe_code)]

mod inspection;

use ink_verify::{format, parse_root, time::parse_utc, verify, verify::review, Limits, Options, Outcome};
use serde_json::json;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

/// Verify bytes using out-of-band roots (a JSON array of SPKI PEMs or fingerprints) and an RFC 3339 UTC instant.
/// Returns the verifier's report JSON, or an object containing an `error` for invalid input.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn verify_bundle(bundle: &[u8], roots_json: &str, as_of_rfc3339: &str) -> String {
    match options(roots_json, as_of_rfc3339) {
        Ok(options) => verify(bundle, &options).to_json(),
        Err(error) => json!({ "error": error }).to_string(),
    }
}

/// Return the verification report and, if it passes, the evidence covered by the signed bundle manifest.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn inspect_bundle(bundle: &[u8], roots_json: &str, as_of_rfc3339: &str) -> String {
    inspect_expected(bundle, roots_json, as_of_rfc3339, "", "", "")
}

/// Empty recipient fields mean no constraint. Never infer them from the submitted bundle.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn inspect_expected(
    bundle: &[u8],
    roots_json: &str,
    as_of_rfc3339: &str,
    policy: &str,
    commit: &str,
    signature: &str,
) -> String {
    let options = match options(roots_json, as_of_rfc3339) {
        Ok(options) => options,
        Err(error) => return json!({ "error": error }).to_string(),
    };
    if !policy.is_empty() && !format::is_digest(policy) {
        return json!({ "error": "Enter a policy digest with sha256: and 64 lowercase hex digits." }).to_string();
    }
    if !commit.is_empty() && !format::is_git_commit(commit) {
        return json!({ "error": "Enter a full Git commit with 40 or 64 lowercase hex digits." }).to_string();
    }
    if !signature.is_empty() && !format::is_signature_class(signature) {
        return json!({ "error": "Enter a signature class without leading or trailing spaces." }).to_string();
    }
    let receipt = review(
        bundle,
        &options,
        (!policy.is_empty()).then_some(policy),
        (!commit.is_empty()).then_some(commit),
        (!signature.is_empty()).then_some(signature),
    );
    let mut result =
        json!({ "report": receipt.report, "fileDigest": receipt.file_digest, "receipt": receipt.to_json() });
    if receipt.report.result == Outcome::Pass {
        match inspection::inspect(bundle, options.limits) {
            Ok(evidence) => result["evidence"] = json!(evidence),
            Err(error) => result["error"] = json!(error),
        }
    }
    result.to_string()
}

fn options(roots_json: &str, instant: &str) -> Result<Options, String> {
    let roots: Vec<String> =
        serde_json::from_str(roots_json).map_err(|_| "Supply the trust roots as a JSON array of public keys.")?;
    if roots.is_empty() {
        return Err("Supply at least one trust root from outside the bundle.".into());
    }
    let roots = roots.iter().map(|root| parse_root(root)).collect::<Result<_, _>>()?;
    let as_of = parse_utc(instant).ok_or("Enter an RFC 3339 UTC instant ending in Z, such as 2027-07-14T09:00:00Z.")?;
    Ok(Options { roots, as_of, limits: Limits::default() })
}
