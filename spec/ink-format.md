# Ink record format v0.1

Draft `ink/v0.1` began on 10 November 2026. The 0.x series makes no compatibility promise. This document covers the record format, the `.ink` bundle, canonicalisation and digests, the DSSE envelope profile, anchors, key identifiers and trust roots, and the verification algorithm with its failure codes. The [whitepaper summary](https://www.opengxp.net/whitepapers/signing-and-verifying-gxp-evidence/) gives the rationale. The [schemas](../schemas/v0.1), [conformance corpus](../testdata/conformance) and [requirements](../qualification/requirements.json) accompany the TypeScript producers in `ts/packages` and Rust verifier in `rust/crates`.

## 1. Why

Evidence that a regulated company relies on must be checkable by someone who trusts neither the system that wrote it nor the vendor that built that system. A record is therefore one signed statement about digests, records reference each other by digest, every issuer's records form a hash chain, independent timestamps fix the chains in time, and a verifier that never goes online checks all of it under a trust root it receives out of band. This document fixes the bytes, so that two implementations in two languages reach the same verdict.

## 2. Names, URIs and versions

| Item | Value |
|---|---|
| Family and version | `ink`, `v0.1`; specification version string `ink/v0.1` |
| Predicate type | `https://opengxp.example/ink/<predicate>/v0.1` |
| Schema `$id` | `https://opengxp.example/ink/schemas/v0.1/<predicate>.json` |
| Statement type | `https://in-toto.io/Statement/v1` |
| DSSE payload type | `application/vnd.in-toto+json` |

`opengxp.example` is a placeholder until the project domain is registered (plan D10). It is one constant per language: `NAMESPACE` in `ts/packages/format/src/constants.ts` and `ink_verify::format::NAMESPACE`. Moving it is a mechanical rewrite followed by regenerating schemas, vectors and corpus.

**Predicates.** Record predicates (chained, policy-bound): `requirement-verification`, `risk-classification`, `review`, `approval-signature`, `deviation`, `agent-run`, `factory-qualification`, `periodic-review`, `change-record`, `check-receipt`, `configuration-baseline`, and `proposal` (**reserved, Jig-driven**: fields provisional until Jig's addendum). Structural predicates: `bundle`, `policy`, `authorization`, `import-observation` (chained like a record predicate), `verification-report`. The lists are append-only: a predicate is added at the end and never renamed, renumbered or removed within a major version, so adding one changes no existing vector.

**Versioning.** A predicate type of another version (for example `review/v0.2`) is not interpreted by a v0.1 verifier (`B-SCHEMA`). Within v0.1 the schemas are strict (`additionalProperties: false`); from v1.0 changes within a major version are additive and verifiers will report uninterpreted members instead of failing (whitepaper §3.6).

## 3. Statement and common header

### 3.1 Statement

Every record is an in-toto Statement v1: `_type`, `subject[]` (each `{name, digest}` with an algorithm-tagged map of lower-case hex values, in-toto convention, for example `{"gitCommit": "9f2c…"}` or `{"sha256": "…"}`), `predicateType` and `predicate`.

### 3.2 Header

`header` is a **required member** of every predicate (not "the first field": canonical JSON sorts members).

| Member | Content | Required |
|---|---|---|
| `recordId` | `ink:` followed by an identifier unique per issuer (`[A-Za-z0-9._:/@-]{1,200}`) | always |
| `system` | The system the record is about, as the policy names it | always |
| `issuedAt` | RFC 3339 instant in UTC with `Z`, optional fraction up to 9 digits; claimed until an anchor establishes it | always |
| `issuer` | `kind` (`controller`, `agent`, `person`, `importer`, `service`), `id`, `keyId` (Section 9.1) | always |
| `trail` | `name`, `seq` (≥ 1), `prev` (digest of the issuer's previous stored envelope; seq 1 links to `sha256:` + 64 zeros), `checkpoint` (optional: head hash of the emitting system's internal trail) | record predicates and `import-observation` |
| `policy` | `id`, `version`, `digest` (of the `policy` record in force) | record predicates and `import-observation` |

`authorization` records may use issuer kind `authority` (a root or delegated administration key). This is a **proposed addition** to the five kinds of whitepaper Appendix A.2; nothing else uses it.

## 4. Canonicalisation and digests

- **RFC 8785 (JCS).** Members sorted by UTF-16 code units, no insignificant whitespace, numbers in ECMAScript `Number::toString` form, strings escaped as `JSON.stringify` escapes them; lone surrogates, NaN and infinities are refused. The TypeScript implementation is Pin's `canonicalJson` (copied with attribution into `@opengxp/kit`); the Rust implementation is `ink_verify::jcs`. Both reproduce `testdata/jcs/vectors.json` (Pin's cases, 2,000 seeded random doubles, invalid inputs). Numbers are read as IEEE 754 doubles, so integers beyond 2^53 round as in JavaScript.
- **Payloads are canonical.** A producer writes the RFC 8785 form of the statement as the DSSE payload. A non-canonical payload of a record is reported (`I-NONCANONICAL`, warning); of the bundle manifest it is `B-SCHEMA`.
- **Envelopes are canonical.** The stored envelope file is the RFC 8785 form of the envelope object, so one record has one byte form and one digest (`B-SCHEMA` otherwise).
- **Digest scheme.** `sha256:<64 lower-case hex>`. A file's digest is the SHA-256 of its bytes; a record's digest is the SHA-256 of its stored envelope file; an object hashed on its own (the signature manifest, a configuration) is hashed over its RFC 8785 form. A signature reference is the digest of an `approval-signature` record.

## 5. Record predicates

Fields are those of whitepaper 3 v0.2 Appendix A.3; the zod schemas in `ts/packages/format/src/schemas/records.ts` are the source and `schemas/v0.1/*.json` are generated from them. Where the sketch left a detail open, v0.1 fixes it as follows.

| Predicate | v0.1 detail |
|---|---|
| `requirement-verification` | `result` and test outcomes take `pass`, `fail`, `not-run`, `error`, `unavailable`; `receipts[]` names `check-receipt` records |
| `risk-classification` | `decision` names an `approval-signature`; optional `proposal` (Jig, reserved) |
| `review` | `reviewer{kind, id?, config?}` needs `id` or `config`; `findings[].text` is a content digest; optional `proposal` |
| `approval-signature` | `manifest` (Appendix B) with `authMode` ∈ {`passkey+idp`, `passkey`}; `authentication[]` of one or two evidences (`webauthn`: `credentialId`, `userVerified: true`, `challenge`, `assertion`; `oidc`: `idToken`, `nonce`, `authTime`, `amr[]`, `issuer?`); `chain{seq, prev}` equal to `header.trail`; optional `qualified{level, format, provider, covers, signature, validationReport?}`, `comment`, `proposal`, `dwellMs`, `editedFromProposal` |
| `change-record` | `base{gitCommit}`, `impactAssessment{draft?, text, confirmedBy?}`, `references[]` informational, never resolved |
| `check-receipt` | `check{id, kind}`, `command{argv, cwdTree}`, `environment{image, tools}`, `outputs{stdout?, stderr?, artifacts[]}` |
| `configuration-baseline` | `adapter{id, version}`, `items[]{kind, name, digest}`, `diff{added[], removed[], changed[]}` of item names |
| `proposal` | reserved: `step`, `proposer{model, promptVersion}`, `inputs[]`, `output`, `targetRecordType` |

**Resolved references.** These members must name a record, policy or content file of the same bundle (`I-DANGLING` otherwise; `*` walks an array; absent optional members are skipped). Other digests (an image, a Git tree, a trail checkpoint) name things outside the bundle.

| Predicate | Members |
|---|---|
| `requirement-verification` | `requirement.digest`, `riskRecord`, `tests.*.approvedBy`, `tests.*.log`, `factoryConfig.digest`, `receipts.*` |
| `risk-classification` | `item.digest`, `decision`, `proposal` |
| `review` | `scope.*`, `findings.*.text`, `findings.*.dispositionBy`, `proposal` |
| `approval-signature` | `authentication.*.assertion`, `authentication.*.idToken`, `comment`, `qualified.signature`, `qualified.validationReport`, `proposal` |
| `deviation` | `approvals.*`, `draftedBy.run`, `proposal` |
| `agent-run` | `config.digest` |
| `factory-qualification` | `checks.*.evidence.*`, `signedOff` |
| `periodic-review` | `inputs.*`, `findings.*.text`, `approvals.*` |
| `change-record` | `requirements.*.digest`, `riskRecord`, `impactAssessment.draft`, `impactAssessment.text`, `impactAssessment.confirmedBy` |
| `check-receipt` | `outputs.stdout`, `outputs.stderr`, `outputs.artifacts.*` |
| `configuration-baseline` | `previous` |
| `import-observation` | `mapping.digest` |
| every record predicate | `header.policy.digest` (a `policy` record with the same `id` and `version`) |

## 6. Bundle container (`.ink`)

### 6.1 Layout

| Entry | Content |
|---|---|
| `manifest.dsse.json` | The signed `bundle` record |
| `records/sha256-<hex>.dsse.json` | One stored envelope per record (any predicate except `bundle`, `policy`, `authorization`) |
| `policy/sha256-<hex>.dsse.json` | `policy` records |
| `content/sha256-<hex>` | Content files: requirement versions, logs, assertions, identity tokens, renderings |
| `anchors/<nnnn>.sigstore.json` | Anchors (Section 8), four-digit index |
| `trust/authorizations/sha256-<hex>.dsse.json` | `authorization` records |
| `trust/root.pem` | Optional SPKI PEM of the organization's root, for auditors who hold only its fingerprint; never trusted on its own |
| `trust/trusted_root.json` | Timestamp authorities in the Sigstore trusted-root shape; counts only when vouched for (Section 9.3) |

`<hex>` is the digest of the entry's bytes. Each manifest entry must use the exact path syntax above. A duplicate path, misplaced entry, unsupported path in a manifest list or mismatch between `records[].predicateType` and the signed statement fails with `B-SCHEMA`. The writer coalesces identical inputs at one path and refuses conflicting bytes or metadata.

An unlisted entry inside the layout fails with `I-DANGLING`. An unlisted entry outside the layout receives one `B-UNKNOWN` warning. Neither supplies evidence, even under `anchors/` or `content/`.

### 6.2 Container rules

ZIP, one disk, no ZIP64, no encryption; methods stored (0) or deflate (8); entry names are relative, `/`-separated printable ASCII without `\`, empty, `.` or `..` segments, at most four segments and 255 bytes, unique, and the local header name equals the central one. Digests are over uncompressed bytes. The reader refuses archives over 20,000 entries, 64 MiB per entry or 512 MiB in total (`B-LIMIT`), and unsafe or duplicate names (`B-PATH`). The writer (`sealBundle`) sorts entries by name and fixes every timestamp, so the same inputs give the same bytes.

### 6.3 The `bundle` record

Predicate members: `header` (structural: `trail` and `policy` optional), `system`, `release{id, version}`, `policy` (the policy the bundle is assembled under), `records[]{path, digest, predicateType}`, `policies[]`, `contents[]{path, digest, mediaType?}`, `anchors[]`, `trust[]` (each `{path, digest}`), `bindingClasses[]`, `producer{name, version}`. The statement's `subject` is what the bundle is about (typically the released commit); it plays the role of Appendix A.4's `subjects[]`. `bindingClasses` names the signature classes whose `approval-signature` records must bind every bundle subject (default `release-approval`). `policies`, `trust` and `bindingClasses` are v0.1 additions to the Appendix A.4 sketch, needed so that the manifest lists every entry.

## 7. DSSE envelope profile

`{"payload": <base64>, "payloadType": "application/vnd.in-toto+json", "signatures": [{"keyid": <key id>, "sig": <base64>}]}`, exactly these members, standard base64 with padding, at least one signature. Each signature is Ed25519 (RFC 8032, strict verification) over PAE(payloadType, payload) = `"DSSEv1" SP LEN(type) SP type SP LEN(body) SP body`, lengths as ASCII decimal byte counts. Every signature must be by a vouched-for key and verify; `header.issuer.keyId` must be one of the signers (`I-SIGNATURE`). Whitepaper Appendix A.6 is a known-answer vector; both implementations reproduce it.

## 8. Anchors

An anchor is a DSSE envelope (as Section 7) over an in-toto statement with `predicateType` `https://opengxp.example/ink/anchor/v0.1`, subject `{name: "trail:<trail name>", digest: {sha256: <head hex>}}` and predicate `{trail{name, seq, head}, anchoredAt, keyId}`, stored in the shape of a Sigstore bundle v0.3:

```json
{"dsseEnvelope": {…}, "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
 "verificationMaterial": {"publicKey": {"hint": "<keyId>"},
                          "timestampVerificationData": {"rfc3161Timestamps": [{"signedTimestamp": "<base64 DER>"}]}}}
```

The file is canonical JSON. The signing key needs the grant `anchor`. Each RFC 3161 token covers SHA-256 of the raw signature bytes of the anchor (Sigstore's convention) and is verified end to end with Pin's `pin-chain` (`tsa::verify_token`: CMS SignedData, imprint, signed attributes, ESS signing certificate, signature, critical `timeStamping` EKU, path to a trust anchor valid at `genTime`) against the root certificates of a vouched `trust/trusted_root.json`. The anchor statement is not a record predicate. Witness countersignatures (Rekor v2, SCITT) are milestone M10.

## 9. Key identifiers and trust roots

### 9.1 Key identifiers

`ed25519:` followed by the first 16 hex digits of SHA-256 over the DER SubjectPublicKeyInfo: Pin's anchor-key scheme with the algorithm named. A key id names a key; it never authenticates one. A root is named to an auditor by its fingerprint, `sha256:` + the full SHA-256 of the DER SPKI.

### 9.2 Roots and authorizations

The verifier takes one or more roots from its caller (`--trust-root <pem>` or `--trust-root sha256:<fingerprint>`); a fingerprint selects `trust/root.pem` only if it matches. An `authorization` record vouches for one subject: `key` (an Ed25519 key with `keyId`, `algorithm`, `publicKey` = base64 DER SPKI), `root` (another organization's root: a **cross-authorization**, whitepaper §5.1), or `trusted-root` (the digest of `trust/trusted_root.json`). It carries `holder`, `grants{predicates[], system?}`, `validFrom`, `validUntil?` and `proofing?`. Grantable names are the predicates, `anchor`, and `authorization` (delegation).

Admission (iterated until nothing changes, at most eight rounds): an authorization is admitted when every signature is by an **authority** valid at the authorization's `issuedAt` and verifies. Authorities are the supplied roots (unlimited scope), keys granted `authorization` (the scope of their issuer), and cross-authorized roots, whose scope is the record kinds and system their cross-authorization names. Every grant an authority issues is cut down to its scope; a cross-authorized root cannot cross-authorize further roots. What remains unadmitted is `T-SELF-ROOTED` when signed by the bundle's own `trust/root.pem` key and `T-ROOT` otherwise.

### 9.3 Use of a key

A signature counts for a record of predicate P, system S at claimed time t when its key has a grant naming P, the grant's system (if any) equals S, and the grant is valid at t. Otherwise: unknown key `T-UNVOUCHED`, no grant for P or S `A-KIND`, outside the interval `T-INTERVAL`. An anchor requires an `anchor` grant for the system of the record matching the trail name, sequence and head digest. A checkpoint claimed after the verification instant or whose earliest verified timestamp is later than that instant fails with `TM-ORDER` and cannot establish record times. A timestamp counts only if a `trusted-root` authorization for the digest of `trust/trusted_root.json` is valid at the token's `genTime` (`T-UNVOUCHED` otherwise).

## 10. Verification algorithm

Inputs: the bundle bytes, the roots, the instant T (default now). The library does no I/O. Every check runs even after an earlier one failed; only an unreadable container or a missing manifest stops the run. Codes are listed in Section 11.

Recipients may additionally supply independent policy, commit and signature class expectations. A policy digest mismatch fails with `C-POLICY`. A commit constraint requires exactly one matching `gitCommit` among the manifest's subjects. A required signature class must occur in `bindingClasses`, including for non-release submissions. Either binding mismatch fails with `S-REVISION`. The usual checks for the declared classes still run. See the [recipient example](../docs/independent-review.md#require-an-approval-in-ci).

1. **Bundle (G1).** Read the container (6.2): `B-READ`, `B-LIMIT`, `B-PATH`. Report entries outside the layout (`B-UNKNOWN`). Require `manifest.dsse.json` (`B-SCHEMA`).
2. **Records.** For every DSSE file: envelope form and canonical bytes, payload JSON and canonical form, Statement v1 with non-empty subjects, a v0.1 predicate allowed in its folder, a valid header (`B-SCHEMA`, `I-NONCANONICAL`).
3. **Trust (G2).** Resolve the roots (9.2) and admit authorizations (`T-ROOT`, `T-SELF-ROOTED`, `I-SIGNATURE`, `B-SCHEMA`).
4. **Authority (G5, G2, G3).** For the manifest, policies and records, check every signature and the header's issuer key (9.3; `T-UNVOUCHED`, `I-MANIFEST` for the manifest, `I-SIGNATURE`, `A-KIND`, `T-INTERVAL`).
5. **Integrity (G3).** Every entry the manifest lists is present with its digest and every content-addressed name carries the digest of its bytes. The verifier checks this inventory before using entries for any other check. Unlisted, ambiguous and mismatched entries never satisfy references, confer trust or establish time (Section 6.1, `B-SCHEMA`, `I-DANGLING`, `I-DIGEST`, `B-UNKNOWN`).
6. **References (G3).** Resolved references and `header.policy` (Section 5; `I-DANGLING`).
7. **Chains (G6).** Per trail: one record per position (`CH-FORK`), consecutive positions (`CH-GAP`), `prev` equal to the predecessor's digest and genesis at seq 1 (`CH-GAP`), claimed time not before the predecessor's (`TM-ORDER`).
8. **Anchors (G4).** Well-formed canonical anchor with authorized signature (`B-SCHEMA`, `I-SIGNATURE`, `T-UNVOUCHED`, `A-KIND`); the record at the anchored position has the anchored digest (`TM-REPLAY`); two anchors with different heads for one position (`CH-REWRITE`); tokens verify (`TM-ANCHOR`) under a vouched trusted root (`T-UNVOUCHED`).
9. **Time (G4).** A record is *established* when a verified, timestamped anchor of its trail at its position or later covers it; its claimed time must not lie more than 5 minutes after the earliest such `genTime`, nor more than 5 minutes before the latest `genTime` of an anchor at an earlier position (`TM-ORDER`). A record without such an anchor is *claimed* (`TM-CLAIMED`, indeterminate).
10. **Signatures (G7).** For each `approval-signature`: recompute the manifest digest (`S-MANIFEST`); require a passkey assertion with `challenge` = manifest digest and `userVerified` (`S-AUTHN`, `S-UV`) and, in `passkey+idp`, an identity token with `nonce` = manifest digest (`S-AUTHN`); check the mode and meaning against the class in the named policy (`S-MODE`, `S-MEANING`); for a class in `bindingClasses`, require every bundle subject among the manifest subjects (`S-REVISION`); require `chain` = `header.trail` (`B-SCHEMA`); report an attached qualified signature whose `covers` is the manifest digest as not validated (`S-QES-ATTACHED`).
11. **Completeness (G8).** Apply [all governing policy rules](policy-language.md), check system and policy consistency, unresolved deviations, freshness and required witnesses.
12. **Report.** Result per check (pass, fail, indeterminate, not checked), every finding with code, message and path, roots, T, a summary (system, subjects, counts, trails, established and claimed times, signatures) and the standing limits. Result FAIL if any fail-severity code, else INDETERMINATE if any indeterminate code, else PASS. Exit 0 pass, 1 fail, 3 indeterminate; 2 is a usage error of the CLI. Text for people, JSON for tools (member names of the `verification-report` predicate).

**Proof profile.** Active grants for a person, Ed25519 credential and identity provider bind their attributes to the system. The verifier checks the assertion signature, RP ID hash, exact HTTPS origin, UP and UV bits, 37-byte authenticator data, challenge and counter. For dual-factor approvals it checks the EdDSA JWT signature, issuer, audience, subject, nonce, timestamps and password method. It checks the printed name, role and requester, counts distinct signers per request and subject set, and rejects repeated request/signer pairs. Release manifests must bind a release approval. A witness signs the canonical anchor DSSE envelope using DSSE payload type `application/vnd.opengxp.ink.anchor-witness+json`. Its separate `witness` grant authorizes the `verificationMaterial.witness` key and signature.

**Limits.** Reports describe incomplete Rust schema coverage, off-bundle revocation and replay, identity proofing, physical key custody, truth of source data, suitability of policy, test adequacy and human diligence.

## 11. Codes

The codes of whitepaper 3 v0.2 Appendix G, with this build's coverage. "Corpus" names the known-bad bundles in `testdata/conformance/` that must produce the code.

| Check | Code | Severity | Implemented | Corpus |
|---|---|---|---|---|
| G1 Bundle | `B-READ` (**proposed addition**: not a readable ZIP) | fail | yes | `bad/B-READ/truncated-bundle.ink` |
| | `B-LIMIT` | fail | yes | `bad/B-LIMIT/deflate-bomb.ink` |
| | `B-PATH` | fail | yes | `bad/B-PATH/path-traversal.ink` |
| | `B-SCHEMA` | fail | partly (structure and header, not full schema) | `bad/B-SCHEMA/missing-manifest.ink`, `unknown-predicate-version.ink`, `non-canonical-envelope.ink` |
| | `B-UNKNOWN` | warning | yes | `good/unknown-entry.ink` |
| G2 Trust | `T-ROOT` | fail | yes | `bad/T-ROOT/foreign-root.ink` |
| | `T-UNVOUCHED` | fail | yes | `bad/T-UNVOUCHED/wrong-key.ink`, `unvouched-tsa.ink` |
| | `T-SELF-ROOTED` | fail | yes | `bad/T-SELF-ROOTED/self-rooted.ink`, `fingerprint-mismatch.ink` |
| | `T-INTERVAL` | fail | yes (validity; revocation records not yet) | `bad/T-INTERVAL/expired-authorization.ink` |
| G3 Integrity | `I-MANIFEST` | fail | yes | `bad/I-MANIFEST/manifest-signature.ink` |
| | `I-DIGEST` | fail | yes | `bad/I-DIGEST/tampered-byte.ink` |
| | `I-SIGNATURE` | fail | yes | `bad/I-SIGNATURE/tampered-record.ink`, `issuer-not-signer.ink` |
| | `I-DANGLING` | fail | yes | `bad/I-DANGLING/missing-attachment.ink`, `dangling-reference.ink` |
| | `I-NONCANONICAL` | warning | yes | `bad/I-NONCANONICAL/reordered-keys.ink` |
| G4 Time | `TM-ANCHOR` | fail | yes (RFC 3161) | `bad/TM-ANCHOR/replayed-token.ink` |
| | `TM-REPLAY` | fail | yes | `bad/TM-REPLAY/replayed-anchor.ink` |
| | `TM-ORDER` | fail | yes | `bad/TM-ORDER/forward-dated-record.ink`, `backdated-record.ink` |
| | `TM-WITNESS` | fail | yes | `bad/TM-WITNESS/missing.ink` |
| | `TM-CLAIMED` | indeterminate | yes | `bad/TM-CLAIMED/unanchored.ink` |
| G5 Authority | `A-KIND` | fail | yes (kinds and system) | `bad/A-KIND/outside-cross-authorization.ink`, `policy-by-emitter-key.ink` |
| G6 Chains | `CH-GAP` | fail | yes | `bad/CH-GAP/missing-record.ink`, `broken-link.ink` |
| | `CH-FORK` | fail | yes | `bad/CH-FORK/fork.ink` |
| | `CH-REWRITE` | fail | yes (two anchors, one position) | `bad/CH-REWRITE/two-heads.ink` |
| G7 Signatures | `S-MANIFEST` | fail | yes | `bad/S-MANIFEST/manifest-digest.ink` |
| | `S-AUTHN` | fail | yes (Ed25519 profile) | `bad/S-AUTHN/missing-idp-evidence.ink` |
| | `S-UV` | fail | yes (including authenticator data) | `bad/S-UV/user-not-verified.ink` |
| | `S-KNOWLEDGE`, `S-REPLAY`, `S-ROLE`, `S-DISTINCT` | fail | yes | [corpus](../testdata/conformance/manifest.json) |
| | `S-MODE` | fail | yes | `bad/S-MODE/passkey-only-not-allowed.ink` |
| | `S-MEANING` | fail | yes | `bad/S-MEANING/meaning-outside-vocabulary.ink` |
| | `S-REVISION` | fail | yes | `bad/S-REVISION/different-revision.ink`, `unbound.ink` |
| | `S-QES-ATTACHED` | warning | yes | `good/qes-attached.ink` |
| G8 Completeness | [`C-POLICY`, `C-REQ-MISSING`, `C-LINK`, `C-RESULT`, `C-DEVIATION-OPEN`, `C-OVERDUE`](policy-language.md) | fail | yes | [corpus](../testdata/conformance/manifest.json) |

## 12. Conformance corpus and vectors

`scripts/corpus/build.ts` uses the TypeScript producer to write the positive and negative bundles in `testdata/conformance/`, `root.pem` and the [case inventory](../testdata/conformance/manifest.json) with each expected result, code and SHA-256 as of 2027-07-14T09:00:00Z. It also writes `testdata/vectors/records.json` (stored envelopes with the producer's digest, key id, payload and manifest digest, including whitepaper Appendix A.6). All keys come from published test seeds. The test TSA (`testdata/tsa/`) is synthetic and its tokens are cached, so the build is byte-identical. `npm run corpus:check` proves the producer reproduces every byte. `cargo test` checks the verifier against every expectation and recomputes every vector.

## 13. Decisions taken in this draft (for review)

1. **ZIP reader in-house.** The `zip` crate pulls `getrandom`, `nix` and `libc` as non-optional dependencies, which do not build for `wasm32-unknown-unknown` and widen the trusted set; a strict reader on `miniz_oxide` with in-house CRC-32 replaces it (plan §3.5 named `zip`).
2. **`pin-chain` vendored** verbatim from Pin for RFC 3161 verification (VENDORED.md).
3. **Anchor format**: DSSE statement `anchor/v0.1` in a Sigstore bundle v0.3 shape; the anchor statement is not a record predicate.
4. **Approval signatures** keep `chain{seq, prev}` (Appendix A) and require it to equal `header.trail`.
5. **Issuer kind `authority`** for authorization records (proposed addition to Appendix A.2).
6. **Code `B-READ`** for an unreadable container (proposed addition to Appendix G).
7. **Release binding of the bundle digest.** A release signature cannot bind the digest of the bundle that contains it; v0.1 binds the bundle's statement subjects (the released commit). How the bundle digest is bound (two-stage sealing or a signature over the manifest without signatures) is open.
8. **Jig's Merkle root** over record digests has no field in `bundle` (plan-alignment open item 1); the manifest lists every entry by digest instead.
