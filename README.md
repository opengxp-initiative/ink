<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/ink-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="brand/ink-logo-light.svg">
    <img src="brand/ink-logo-light.svg" alt="Ink" width="228">
  </picture>

  <h1>Signing and verifying GxP evidence</h1>
  <p>An open record format for GxP evidence, an offline verifier and an electronic signature service.<br>Pin it. Jig it. Ink it. Tap it.</p>
  <p><strong>Specification · JSON Schemas · TypeScript producer · Rust verifier · <code>gxp-ink</code> command line · Conformance corpus</strong></p>
  <p>
    <a href="#try-it">Try it</a> ·
    <a href="#what-the-verifier-checks">What it checks</a> ·
    <a href="#repository-map">Repository map</a> ·
    <a href="spec/ink-format.md">Specification</a> ·
    <a href="https://www.opengxp.net/ink/">opengxp.net</a>
  </p>
</div>

---

**Ink is the third project of the OpenGxP Initiative**, open-source infrastructure for regulated (GxP) work. It defines GxP evidence records as in-toto statements in DSSE envelopes, packs them into a single `.ink` bundle, and checks them offline with a verifier that needs nothing but the bundle and the issuers' trust roots: who signed what, with which meaning, when, and whether anything was changed, removed or reordered since. The PostgreSQL signature API binds a person, a stated meaning and an exact digest at signing time.

> **Developer preview, format v0.1.** Build from source and try the synthetic bundles. The [release gates](ROADMAP.md) require independent review, a pilot and a human decision before 1.0. No release packages have been published.

[![Verify a release offline in Ink. Open the video player.](docs/demo/preview.gif)](https://www.opengxp.net/ink/#demo)

**[Watch the Ink demo](https://www.opengxp.net/ink/#demo)** · [Transcript](docs/demo/README.md#transcript) · [Run it locally](docs/demo/README.md#reproduce-the-run) · [Developer preview](https://www.opengxp.net/developers/#ink)

## Try it

Start with the offline CLI. This checkout includes the verifier, the vendored trail code, the test bundles and their synthetic trust root. No sibling repository or earlier Git history is required. Install Rust with rustup using the pinned `rust-toolchain.toml`. Node.js 24, npm and OpenSSL 3 or later are needed for the TypeScript checks.

```sh
git clone https://github.com/opengxp-initiative/ink.git
cd ink
(cd rust && cargo build --locked -p gxp-ink)
```

Verify a known-good bundle from the conformance corpus at a fixed instant:

```sh
rust/target/debug/gxp-ink verify testdata/conformance/good/release.ink \
  --trust-root testdata/conformance/root.pem --as-of 2027-07-14T09:00:00Z
```

The report names the bundle, roots, records, trails and signatures, then gives one result per check and the list of what was not checked:

```text
BUNDLE      PASS
TRUST       PASS
INTEGRITY   PASS
TIME        PASS
AUTHORITY   PASS
CHAINS      PASS
SIGNERS     PASS
COMPLETE    PASS
RESULT      PASS
NOT CHECKED
            - test adequacy: a signed pass shows a qualified harness recorded a pass, not that the test exercised the requirement
            ...
```

Run the same command on `testdata/conformance/bad/I-DIGEST/tampered-byte.ink`, where one content byte was changed, and it fails with `I-DIGEST`. The exit status is 0 for pass, 1 for fail, 3 for indeterminate (a time or trust not established) and 2 for a usage error; `--json` writes the report for tools.

For a review, obtain the expected commit, policy digest and public key independently. Add `--expect-commit <full Git object id>` and `--expect-policy sha256:<hex>` to the verification command. A mismatch fails even for a genuine bundle. To inspect the rules separately, run `rust/target/debug/gxp-ink policy-render testdata/conformance/good/release.ink`.

Use `--receipt` or **Save receipt** in the viewer to retain the archive digest, expected policy and commit, and full report as unsigned JSON. The [offline review exercise](docs/independent-review.md) shows how a second reviewer can reproduce both acceptance and refusal without contacting a producer.

For a [release job](docs/independent-review.md#require-an-approval-in-ci), also supply `--require-signature release-approval`. A history export can contain a signed decision without declaring that it covers the submitted release. The job must require the binding explicitly and check the exact candidate commit.

### Explore evidence or run a signing rehearsal

- Run the [isolated signing rehearsal](deploy/README.md) with Docker Compose. It provisions a private PostgreSQL database and synthetic identities, exercises the actual signing API and checks the resulting export. It uses no external identity or timestamp service.
- Run `npm ci` before using the TypeScript tools below.
- Build the [single-file viewer](ts/apps/viewer/README.md) with `npm run viewer:check` after installing the WASM target and matching wasm-bindgen CLI. Open the HTML locally, select the example bundle and public root above, set the same UTC instant, then search for `REQ-142`.
- Use the same root and instant with [history.ink](testdata/conformance/good/history.ink) and open **Timeline** to inspect a corrected deviation, a qualification check and a periodic review requiring action.
- Run the [signing service integration tests](ts/apps/signature-service/test/ceremony.test.ts) by setting `INK_TEST_DATABASE_URL` to a disposable PostgreSQL 17 database before `npm test`. They test competing approvals, identity and credential failures, access control and proof export. Without this setting database tests skip.
- Rehearse [credential rotation and audit replay](spec/signature-service.md#rotate-a-credential). Auditors can reconcile a retired credential with the revocation event and compare the restored event chain with a separately retained digest.
- [Print a signed decision](spec/signature-service.md#reproduce-a-printable-decision) and compare the saved HTML with an independently reproduced copy from the original JSON record.
- [Request a decision on a frozen file](spec/signature-service.md#request-a-decision-on-a-frozen-file) such as a Pin export. Match the service record to the exact file, request ID, class and meaning offline.
- See [service integration and deployment limits](spec/signature-service.md) before connecting an identity provider. The API requires authenticated server-side adapters, provisioned roles and independent keys.

## What the verifier checks

A check that is not implemented is reported as NOT CHECKED, never as passed. Every report also lists what no verifier can establish.

| Check | In v0.1 |
| --- | --- |
| **Bundle:** the container is readable, within its limits and laid out as specified | Checked |
| **Trust:** keys are admitted only through authorisations that lead back to a trust root given by the caller, including signed cross-authorisations between organisations | Checked |
| **Authority:** every signature verifies, and its key was authorised for that kind of record and system at the record's time | Checked |
| **Integrity:** every file matches the digest the signed manifest names; no reference points at something missing | Checked |
| **Chains:** each issuer's records form a hash chain without gaps, forks, rewrites or reordering | Checked |
| **Time:** RFC 3161 timestamped anchors establish when records existed; a record without one is reported as claimed only | Checked |
| **Signatures:** the signature manifest, the stated meaning and mode against the named policy, the binding to the bundle's subject (the revision), and the presence of a passkey assertion and identity token bound to the manifest digest | Checked |
| Cryptographic verification of passkey assertions and identity tokens | Ed25519 profile with pinned RP, origin, issuer and audience |
| Signer’s role, requester exclusion, distinct signers and replay | Checked within supplied grants and bundle |
| Completeness against the [signed policy](spec/policy-language.md) | Eight bounded rules, deviations and freshness |
| Witness countersignatures on anchors | Checked when supplied or required |
| Full JSON Schema validation of predicate bodies in the verifier | Producers validate; the verifier checks envelopes, statements, headers and the members it relies on |
| Whether a test was meaningful, a reviewer attentive, a signer's identity proofed, or a record true when written | Cannot be established by any verifier (whitepaper Section 2.2); listed in every report |

The [specification](spec/ink-format.md) gives the full algorithm (Section 10) and every failure code (Section 11). Whether a record, signature or report is acceptable evidence remains the decision of the regulated company's quality unit; no inspectorate has ruled on the format.

### Connect a signing test environment

The [integration guide](spec/signature-service.md#operator-integration) describes the HTTPS authorization-code adapter with S256 PKCE and the nonce-bound timestamp adapter. Supply the timestamp CA fingerprint independently. New service instances require an explicit timestamp configuration. Review the [recovery procedure](spec/signature-service.md#protect-a-restore-against-a-missing-suffix) before using a retained signing checkpoint.

## Verify changes

The RFC 3161 tests run the `openssl` command directly, even with synthetic fixtures. Use a test environment with the OpenSSL 3 CLI or later on `PATH`. The slim rehearsal image runs with timestamping disabled and omits the CLI.

```sh
openssl version
npm ci
(cd rust && cargo build --locked -p gxp-ink)
npm run typecheck
npm run format:check
npm run schemas:check       # JSON Schemas are generated from the zod schemas and up to date
npm run openapi:check       # the signature service's OpenAPI contract is up to date
npm run corpus:check        # the producer rebuilds the corpus and record vectors byte for byte
npm run licences            # npm licence gate: permissive allow-list, fails closed
npm run traceability:check  # every test tagged, every tag known, every high-risk requirement tested
npm test
(cd rust && cargo fmt --all --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked)
```

GitHub Actions is disabled for this preview. The [reference workflow](.github/workflows/ci.yml) defines additional checks including cargo-deny (licences, banned network crates, advisories), a WebAssembly build of `ink-verify`, reproducible release builds of `gxp-ink` compared across two builders, SBOMs and the traceability matrix.

Three rules keep the TypeScript producers and the Rust verifier in step:

- A format change lands as one change to the specification, the zod schema, the generated JSON Schema, the vectors and the corpus.
- A new verifier check gets a stable finding code, an entry in the specification and at least one known-bad bundle in `testdata/conformance/bad/`.
- Every test carries a requirement tag (`@req`) from [`qualification/requirements.json`](qualification/requirements.json); new behaviour gets its registry entry first.

## Repository map

| Path | Responsibility |
| --- | --- |
| [`spec`](spec) | Record format v0.1 (`ink-format.md`) and the signature ceremony rules (`signature-service.md`) |
| [`schemas/v0.1`](schemas/v0.1) | JSON Schemas (2020-12), generated from the zod schemas |
| [`ts/packages/kit`](ts/packages/kit) | `@opengxp/kit`: RFC 8785 canonical JSON and digests, intended as the shared kit for Pin, Jig and Ink |
| [`ts/packages/format`](ts/packages/format) | `@opengxp/ink-format`: schemas, DSSE signing, trail chains, anchors and the `.ink` bundle writer |
| [`ts/apps/signature-service`](ts/apps/signature-service) | PostgreSQL signing API, migrations and ceremony |
| [`deploy`](deploy/README.md) | Private synthetic rehearsal and health checks |
| [`ts/apps/viewer`](ts/apps/viewer) | Offline traceability, evidence and print views powered by the Rust verifier |
| [`rust/crates/ink-verify`](rust/crates/ink-verify) | Verifier library: no I/O, no network, no unsafe code; builds for WebAssembly |
| [`rust/crates/gxp-ink`](rust/crates/gxp-ink) | Command-line verifier |
| [`rust/crates/pin-chain`](rust/crates/pin-chain) | RFC 3161 timestamp token verification, vendored from Pin |
| [`testdata`](testdata) | RFC 8785 vectors, record vectors, the conformance corpus and a synthetic timestamping PKI ([test data notes](testdata/README.md)) |
| [`qualification`](qualification) | Requirements registry |
| [`scripts`](scripts) | Schema, corpus and vector generation, licence gate, traceability, reproducible builds |
| [`docs/development`](docs/development) | Dependency register with the licence of every dependency |
| [`brand`](brand) | The Ink logo, the Initial mark and the two rejected candidates, with rationale |

The npm packages use the `@opengxp` scope; the command line is always `gxp-ink`, never a bare `ink`.

## Read and comment

Whitepaper 3, *Ink: Evidence a GxP Auditor Can Verify*, version 0.3, review draft for comment, by Oliver Fuß (Normivo GmbH) and Andreas Kwiatkowski (how.fm GmbH).

- [Read the summary or request the full whitepaper](https://www.opengxp.net/whitepapers/signing-and-verifying-gxp-evidence/) (also [in German](https://www.opengxp.net/de/whitepapers/signing-and-verifying-gxp-evidence/))

Comments are welcome as issues in this repository, in particular from quality units, CSV consultants, software suppliers and inspectors who can say what a verifier report must contain before they would rely on it.

## Part of OpenGxP

Pin governs AI use. Jig checks changes to software and exports Ink evidence. Tap evaluates local AI configurations. Pin retains its JSON records and can [export signed Ink bundles](https://github.com/opengxp-initiative/pin/blob/main/docs/qualification/ink.md).

| Project | What it is | Stage | Whitepaper |
| --- | --- | --- | --- |
| [Pin](https://github.com/opengxp-initiative/pin) | Governed AI workspace with policy, approvals, a hash-chained audit Trail and an egress gateway | Developer preview with synthetic data | [Governing AI use in a GxP quality system](https://www.opengxp.net/whitepapers/governing-ai-use-in-gxp/), v0.8 |
| [Jig](https://github.com/opengxp-initiative/jig) | Validating software factory for developing GxP software with coding agents | Local factory rehearsal and signed registry | [Developing GxP software with built-in validation](https://www.opengxp.net/whitepapers/developing-gxp-software-with-built-in-validation/), v0.6 |
| **Ink** (this repository) | Open evidence record format, offline verifier and electronic signature service | Offline verifier, viewer and PostgreSQL signing API | [Signing and verifying GxP evidence](https://www.opengxp.net/whitepapers/signing-and-verifying-gxp-evidence/), v0.3 |
| [Tap](https://github.com/opengxp-initiative/tap) | Configured-item identity and bilingual evaluation of local AI | 96 synthetic EN/DE cases, local runner and synthetic node | [Running and qualifying AI models on your own hardware](https://www.opengxp.net/whitepapers/running-and-qualifying-ai-models/), v0.3 |

The whitepaper summaries are on [opengxp.net](https://www.opengxp.net/whitepapers/), where the full drafts can be requested.

## Security and contact

See [Contributing](CONTRIBUTING.md) for local checks and how to propose a change.

Report suspected vulnerabilities privately, as described in [SECURITY.md](SECURITY.md); a bundle the verifier wrongly accepts is a security report. For everything else, write to hello@opengxp.net.

## Licence and sponsors

Code in this repository is licensed under [Apache-2.0](LICENSE). The documents under `docs/` and the brand assets under `brand/` are licensed under [CC BY 4.0](docs/LICENSE-CC-BY-4.0.md). Shipped code depends only on permissively licensed components (Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, Unicode-DFS-2016, 0BSD, PostgreSQL, BlueOak-1.0.0; a dual-licensed component under its permissive option), enforced by `deny.toml` and the npm licence gate and recorded in the [dependency register](docs/development/dependencies.md).

The OpenGxP Initiative is a project of Normivo GmbH, sponsored by [Normivo](https://www.normivo.com) and [how.fm](https://how.fm).
