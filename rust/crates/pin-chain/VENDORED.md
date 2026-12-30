# Vendored: pin-chain

This Apache-2.0 crate comes from the OpenGxP Initiative’s Pin project. The original copy came from the pre-publication branch `fix/ci-integration` at `68341d1` (10 November 2026). The Rust source in `src/` matches [Pin’s public source snapshot](https://github.com/opengxp-initiative/pin/tree/b162b56955b531024fdf7a544f5971c474a9fd63/crates/pin-chain/src). The two snapshots have different `node-chain.json` fixtures.

**Why keep a local copy?** Pin’s crates use `publish = false`. Ink’s dependency policy rejects unapproved Git sources. Vendoring keeps the verifier’s inputs in one lockfile and lets readers build from the Ink checkout alone.

**What Ink uses.** `tsa::verify_token` and `tsa::TrustAnchors` (full RFC 3161 token verification against a caller-supplied
trust anchor) for anchor timestamps, and `sha256_hex`/`to_hex`. Ink's record chain uses Ink's own digest rule (a record's
digest is the SHA-256 of its stored envelope), not Pin's `link_hash`; `ChainVerifier` and the Pin anchor statement are
kept for the legacy Pin-anchor adapter planned for v0.5 (plan Section 11.2).

**Changes from the source.** The manifest follows Pin’s patched dependency pins. No algorithm changes in `src/` and `tests/` apart from removing `tests/fixtures/make-node-fixture.ts`
(it imports Pin's TypeScript server; the fixture it wrote, `node-chain.json`, is kept). The `fuzz/` directory is not
copied. Test tags (`/// @req FR-36` and similar) refer to Pin's requirements registry; Ink's traceability check does not
apply its tag rule to this crate (`scripts/traceability/rust.ts`).

**Updating.** Copy `src/` and `tests/` again from a reviewed Pin commit, record the commit here, and run the full Rust
suite and `cargo deny`. Do not edit the copy in place: fix Pin first, then re-vendor.
