# Dependency register and supply chain

Status: 10 November 2026. Plan Sections 1 (licensing rule), 3 (leverage vs custom) and decision D11 (verifier dependency policy). Requirements: INK-ING-01, INK-ING-02, INK-ING-04, INK-INV-01.

## 1. Rule

Shipped code depends only on components under Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, Unicode-DFS-2016, 0BSD, PostgreSQL or BlueOak-1.0.0. A component offered under a choice of licences passes when one option is on the list; the elected option is recorded below. MPL, GPL, LGPL, AGPL, SSPL, BUSL, RPL and CDLA-Sharing are refused. `deny.toml` (cargo-deny) and `scripts/licence-gate.ts` (npm) enforce this in CI and fail closed; `scripts/rust/licence-canary.sh` and `tests/licence-gate.test.ts` prove that banned licences are rejected. The verifier's graph also bans HTTP, TLS and socket crates (`deny.toml`), and `ink-verify` has no I/O (`rust/crates/ink-verify/tests/no_io.rs`).

## 2. Rust: direct dependencies of the verifier

Exact versions (`=`) in `Cargo.toml`, `rust/Cargo.lock` committed, toolchain 1.96.1 (`rust-toolchain.toml`).

| Crate | Version | Licence (elected) | Why | Note |
|---|---|---|---|---|
| `ed25519-dalek` | 3.0.0 | BSD-3-Clause | Ed25519 verification (strict) and SPKI decoding | dalek family; default features off |
| `sha2` | 0.11.1 | MIT OR Apache-2.0 (Apache-2.0) | SHA-256 | RustCrypto |
| `base64` | 0.22.1 | MIT OR Apache-2.0 (Apache-2.0) | Envelope and token decoding | same version as Pin |
| `serde`, `serde_json` | 1.0.230, 1.0.157 | MIT OR Apache-2.0 (Apache-2.0) | JSON parsing; `float_roundtrip` so numbers parse as `JSON.parse` does | |
| `miniz_oxide` | 0.9.1 | MIT OR Zlib OR Apache-2.0 (Apache-2.0) | Deflate for the in-house ZIP reader | replaces the `zip` crate, whose non-optional `getrandom`, `nix` and `libc` break wasm32 and widen the trusted set |
| `pin-chain` | 0.1.0 (vendored) | Apache-2.0 | RFC 3161 token verification, key ids | from Pin with a manifest refresh, see `rust/crates/pin-chain/VENDORED.md`; brings `der`, `x509-cert`, `p256`, `p384`, `rsa`, `spki` (all RustCrypto, Apache-2.0 OR MIT) |
| `proptest` (dev) | 1.12.0 | MIT OR Apache-2.0 (Apache-2.0) | Property tests | not shipped |

Transitive dual-licensed crates with a non-allowed option: `r-efi` (MIT OR Apache-2.0 OR LGPL-2.1-or-later; elected MIT, UEFI targets only, not in a shipped target), `memchr` (Unlicense OR MIT; elected MIT, dev only via proptest), `fiat-crypto` (MIT OR Apache-2.0 OR BSD-1-Clause; elected MIT). `getrandom` reaches the graph through RustCrypto's `crypto-bigint` default features; on wasm32 it is built with the `unsupported` backend (`rust/.cargo/config.toml`) because the verifier draws no random numbers.

`cargo-vet` audit records (plan D11) are not set up yet.

The browser bridge `ink-wasm` reuses `ink-verify`, `serde` and `serde_json`. Its WASM-only addition, `wasm-bindgen` 0.2.130, supplies typed byte and string bindings (MIT OR Apache-2.0, elected Apache-2.0). The matching `wasm-bindgen-cli` 0.2.130 runs at build time under the same elected licence.

## 3. npm

| Package | Version | Licence | Used by | Why |
|---|---|---|---|---|
| `pg`, `@types/pg` | 8.16.3, 8.15.5 | MIT | Signature API | PostgreSQL transactions and development types |
| `zod` | 4.6.7 | MIT | `@opengxp/ink-format`, signature service | Schemas; JSON Schema and OpenAPI generation (`z.toJSONSchema`) |
| `fflate` | 0.8.3 | MIT | `@opengxp/ink-format` | Deterministic ZIP writing and reading of bundles |
| `typescript`, `tsx`, `prettier`, `@types/node`, `fast-check` | 5.9.3, 4.20.6, 3.9.9, 24.7.2, 4.10.2 | Apache-2.0, MIT, MIT, MIT, MIT | development only | Same versions as Pin |
| `esbuild` | 0.25.12 | MIT | Ink Viewer build only | Bundles the local browser code and generated WASM bindings into a single script. The same version was already required by `tsx`. |

The npm gate is in-house (`scripts/licence-gate.ts`, about 90 lines) rather than `license-checker-rseidelsohn` (BSD-3-Clause, checked 10 November 2026): it reads `package-lock.json` directly, evaluates SPDX expressions with OR, AND and WITH, and needs no further dependency.

## 4. Reproducible builds and SBOMs

`.github/workflows/ci.yml` builds `gxp-ink` for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` on two independent `ubuntu-24.04` x86_64 builders (different checkout paths, one with a space, different `CARGO_HOME`, no cache) with `scripts/rust/reproducible-build.sh` (from Pin: `--locked`, `--remap-path-prefix`, fixed `SOURCE_DATE_EPOCH`, `rust-lld` for musl) and fails unless `scripts/rust/compare-digests.sh` finds byte-identical binaries. Both builders share the host architecture because the host triple enters the build (Pin's finding of 10 November 2026). A CycloneDX SBOM is written for the release binary (`cargo-cyclonedx`) and for the npm workspace (`@cyclonedx/cyclonedx-npm`, run with `npx` in CI only, not a dependency). An independent second builder outside the team (plan §10.5, v1.0) is a later goal.
