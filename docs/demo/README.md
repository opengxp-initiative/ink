# Verify a release offline

[Watch the Ink demo](https://www.opengxp.net/ink/#demo) · [Transcript](#transcript) · [Run it locally](#reproduce-the-run)

This walkthrough presents selected results from a synthetic run. Commands in the video are abbreviated. Generated identifiers and digests can vary.

## Reproduce the run

From the Ink repository root, use the pinned Rust toolchain. The root and clock below are specific to the synthetic conformance fixtures. The last two verifications must fail.

```sh
(cd rust && cargo build --locked -p gxp-ink)
ink=rust/target/debug/gxp-ink
fixtures=testdata/conformance
"$ink" policy-render "$fixtures/good/release.ink"
verify_fixture() {
  "$ink" verify "$fixtures/$1" --trust-root "$fixtures/root.pem" --as-of 2027-07-14T09:00:00Z --json
}
verify_fixture good/release.ink
verify_fixture bad/I-DIGEST/tampered-byte.ink
verify_fixture bad/S-UV/user-not-verified.ink
```

## Transcript

### 00:00 · Read the claimed policy

Start by inspecting the rules. Trust still needs an independent source.

- Policy — csv-policy — VERSION 3
- Rules — 8 — DECLARED
- Trust — Policy from the bundle — UNVERIFIED

### 00:07 · Supply the trust root

This run uses the fixture root. In practice, obtain the approved root separately.

- Fixture time — 2027-07-14 09:00 UTC — FIXED
- Bundle — SHA-256 1869505ea7… — LOADED
- Trust root — Ed25519 0415d1cc… — PASS

### 00:14 · Trace the release

Check the subject against the intended release before relying on the result.

- Subject — Git commit 9f2c4e1a5b… — FOUND
- Evidence — 6 records and 3 anchors — CHECKED
- Chains — Linked history — PASS

### 00:21 · Read the signer’s intent

A signature can record intent. It cannot show how thoroughly someone reviewed.

- Role — QA approver — CHECKED
- Meaning — Approved for release — RECORDED
- Verification — All 8 checks — PASS

### 00:28 · Change one byte

A digest mismatch invalidates the evidence even when the file still opens.

- Evidence — Modified copy — LOADED
- Finding — I-DIGEST — DETECTED
- Verification — Integrity check — FAIL

### 00:35 · Check user verification

This signature fails a different rule. The finding tells the reviewer where to look.

- Fixture — User verification absent — LOADED
- Finding — S-UV — DETECTED
- Verification — Signer check — FAIL
