//! Helpers shared by the integration tests: the repository's testdata directory and the corpus manifest.
#![allow(dead_code)]
use std::path::PathBuf;

use ink_verify::{parse_root, verify, Limits, Options, Report, Root};
use serde_json::Value;

pub fn testdata(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata").join(path)
}

pub fn read(path: &str) -> Vec<u8> {
    std::fs::read(testdata(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn json(path: &str) -> Value {
    serde_json::from_slice(&read(path)).unwrap()
}

pub fn corpus() -> Value {
    json("conformance/manifest.json")
}

pub fn root(kind: &str) -> Root {
    let manifest = corpus();
    match kind {
        "fingerprint" => parse_root(manifest["rootFingerprint"].as_str().unwrap()).unwrap(),
        _ => parse_root(std::str::from_utf8(&read("conformance/root.pem")).unwrap()).unwrap(),
    }
}

pub fn as_of() -> i64 {
    ink_verify::time::parse_utc(corpus()["asOf"].as_str().unwrap()).unwrap()
}

pub fn run(file: &str, root_kind: &str) -> Report {
    let options = Options { roots: vec![root(root_kind)], as_of: as_of(), limits: Limits::default() };
    verify(&read(&format!("conformance/{file}")), &options)
}

/// Every corpus case whose expected code starts with one of `prefixes` (or, with `None`, the cases without a code)
/// yields the expected result and reports the expected code; returns how many cases ran.
pub fn check_cases(prefixes: Option<&[&str]>) -> usize {
    let mut ran = 0;
    for case in corpus()["cases"].as_array().unwrap() {
        let code = case["code"].as_str();
        let selected = match (prefixes, code) {
            (None, None) => true,
            (Some(p), Some(c)) => p.iter().any(|p| c.starts_with(p)),
            _ => false,
        };
        if !selected {
            continue;
        }
        let file = case["file"].as_str().unwrap();
        let bytes = read(&format!("conformance/{file}"));
        assert_eq!(pin_chain::sha256_hex(&bytes), case["sha256"].as_str().unwrap(), "{file}: not the committed bytes");
        let report = run(file, case["root"].as_str().unwrap());
        let codes: Vec<&str> = report.codes().iter().map(|c| c.as_str()).collect();
        let result = serde_json::to_value(report.result).unwrap();
        assert_eq!(result, case["result"], "{file}: result (codes {codes:?})");
        if let Some(code) = code {
            assert!(codes.contains(&code), "{file}: expected {code}, got {codes:?}");
        }
        ran += 1;
    }
    ran
}
