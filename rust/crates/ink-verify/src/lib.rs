//! Ink evidence bundle verification: the core of `gxp-ink` and of the viewer's WebAssembly module.
//!
//! Pure functions over bytes: nothing here opens files, reads clocks or environment, or touches the network
//! (plan Section 4.3). The caller supplies the bundle bytes, the trust roots and the instant T; the result is a
//! [`Report`] with a stable reason code for every finding (spec/ink-format.md section 11).
#![forbid(unsafe_code)]

pub mod anchors;
mod authn;
pub mod chain;
pub mod checks;
pub mod codes;
pub mod dsse;
pub mod format;
pub mod jcs;
pub mod policy;
pub mod records;
pub mod report;
pub mod signers;
pub mod time;
pub mod trust;
pub mod verify;
pub mod zip;

pub use codes::{Check, Code};
pub use report::{CheckResult, Outcome, Report};
pub use trust::Root;
pub use verify::{verify, verify_expected, Options};
pub use zip::Limits;

/// A trust root from the text a caller passes: `sha256:<hex>` (SPKI fingerprint) or an SPKI PEM public key.
pub fn parse_root(text: &str) -> Result<Root, String> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("sha256:") {
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Ok(Root::Fingerprint(text.to_string()));
        }
        return Err("a fingerprint is sha256: followed by 64 lower-case hex digits".into());
    }
    pin_chain::public_key_from_pem(text).map(Root::Key).map_err(|e| e.to_string())
}
