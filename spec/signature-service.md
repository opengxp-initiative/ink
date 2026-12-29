# Ink signing API

The service is an embeddable Node HTTP API. It records an authenticated signer's decision over specific subject digests. The tools requesting a signature cannot supply the signer or the decision. For an executable integration example see [the signing tests](../ts/apps/signature-service/test/ceremony.test.ts) and the [generated OpenAPI contract](../ts/apps/signature-service/openapi.json).

## Run the rehearsal

Use Node 24, a disposable PostgreSQL 17 database and an account allowed to create schemas. From the repository root, install with `npm ci`, set `INK_TEST_DATABASE_URL` using your local secret mechanism and run:

```sh
node --import tsx --test ts/apps/signature-service/test/*.test.ts
```

The tests isolate their schemas and use synthetic keys. Check the skip count. With no database URL, the database cases skip. The competing-submissions case should produce one signed record, one consumed manifest and one failed step-up event. Also check that a tool principal cannot export proofs. The auditor receives both proof files and no unrelated bytes.

## Assemble a host

Import `migrate`, `SignatureService` and `ServiceOptions` from `@opengxp/ink-signature-service`. The host supplies a PostgreSQL pool, verified settings, authentication and private connectivity. Use one system and chain per database. Run migrations with a separate owner. Schedule migrations 0003 and 0004 before reopening writes because they index existing anchors, credential keys and revocation events. Give the runtime role only the table and sequence privileges necessary for the handlers.

Migration 0004 requires unique public keys across all credentials, including revoked ones, and across pending and approved enrollments. Check both tables before the upgrade. Each query should return no rows. If either reports a conflict, preserve the original history and investigate the identities and decisions before migrating. Do not remove historical rows to force a successful upgrade.

```sql
SELECT count(*) FROM credentials GROUP BY public_key HAVING count(*) > 1;
SELECT count(*) FROM enrollments WHERE status IN ('pending', 'approved')
GROUP BY public_key HAVING count(*) > 1;
```

```ts
await migrate(ownerPool)
const service = await SignatureService.open(runtimePool, settings)
const server = service.server(authenticate)
server.listen(8080, '127.0.0.1')
```

- `settings` pins the system, chain, canonical signed policy and independent QA public key, service seal, RP ID, identity provider and freshness and lockout limits. The identity adapter exchanges an authorization code with the configured provider and returns a compact token. It must protect client secrets, verify TLS, bind the redirect, enforce deadlines and prevent code reuse. Choose the timestamp mode explicitly. Omitted timestamp settings stop startup.
- `authenticate` returns the authenticated actor's id, access type and system, or null. Use a protected transport and an authenticated session or service credential. Never derive privileges from request JSON or an unverified header. The host owns session isolation, CSRF defenses, throttling and alert delivery.
- Provision the role roster under change control. An administrator submits the proofing reference and verified Ed25519 credential SPKI. A separate administrator approves enrollment. The service enforces separation and revocation. Registration and device attestation remain external.
- Provide independent offline trust grants for the service, signer identity, credential, policy and IdP key. Keep the seal and QA keys separate. The bundled public root cannot establish trust on its own.

## Operator integration

Use `oidcProvider` from `@opengxp/ink-signature-service` with an operator-approved HTTPS issuer, same-origin `authorizationEndpoint` and `tokenEndpoint`, a registered HTTPS `redirectUri`, a public `clientId`, pinned Ed25519 public `signingKey` and `kid`. Set `pkceKey` to an independent Node secret KeyObject containing at least 32 cryptographically random bytes. Load it from a secret manager, keep it consistent across replicas, and expire pending ceremonies before rotation. Never put it in a repository or a bundle.

Require the provider to enforce S256 [PKCE](https://www.rfc-editor.org/rfc/rfc7636.html), single-use codes, the exact redirect and fresh authentication with password evidence. Ink derives the verifier from server-only material, state and manifest. The provider exchanges a code only by HTTPS POST, without redirects or cookies, with a ten-second timeout. The API still checks the token signature, issuer, audience, subject, nonce, freshness and knowledge factor. Use the immutable subject under this issuer as the enrolled user ID. Re-enrol under change control when switching issuers. A custom identity adapter must implement the same contract. The signed profile accepts only the exact HTTPS RP origin and `pwd`. Device attestation must be checked externally.

Set `settings.tsa` to an object containing a fixed HTTPS `endpoint`, a PEM-encoded self-signed CA in `rootPem` and the independently approved `sha256:` digest of its DER bytes in `expectedRoot`. The online producer requires OpenSSL 3 or later on a protected PATH. It sends a nonce and the SHA-256 imprint of the anchor signature, checks the [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161.html) reply against that exact query and CA, and aborts the transaction on timeout, invalid response or mismatch. Allow only the approved outbound route. The offline recipient separately needs an authorized timestamp trust document. Verify compatibility with the actual provider, including certificate chain and algorithm, before use. A timestamp bounds when evidence existed. It cannot establish the exact time a person acted.

Only local tests may opt into `tsa: 'unstamped-rehearsal'`. Such records have no externally established time. Test roots, test issuers and simulated signers cannot authorize a production release.

## Ceremony

1. A tool calls `POST /v1/signature-requests` with its authenticated requester, signature class, subjects and presentation. No meaning is accepted here. The service rejects callbacks.
2. An authorized signer opens the ceremony data. The host must display the actual digests, requester, meaning and revision before submission. Render supplied titles and descriptions as text. Never follow untrusted links automatically.
3. The signer submits a permitted meaning. The API issues a short-lived canonical UTC manifest, WebAuthn challenge and, for the dual-factor mode, OIDC authorization URL. The challenge encodes the manifest digest. The nonce is that digest. Comments are unsupported.
4. The signer submits fresh evidence. The service checks the role, requester exclusion, Ed25519 assertion, exact HTTPS origin, user verification and counter. If `passkey+idp` is available it requires this mode, pinned EdDSA identity claims, matching state, subject and nonce, fresh timestamps and `pwd`. A passkey-only class requires a policy rationale. The maximum freshness interval is 120 seconds.
5. The transaction consumes one manifest, appends the sealed record, stores the authentication bytes, anchors the service chain and updates the quorum. A failed submission rolls back the signing writes and records a failure event. Repeated `step-up.failed` events within 15 minutes lock the actor out at the configured threshold. A timestamp request or verification failure after authentication returns HTTP 503 and records `timestamp.failed` separately. It leaves the failure count unchanged. After the provider recovers, start a fresh ceremony because the identity provider may have consumed the authorization code.
6. The requester can poll for completion. An auditor can retrieve the record or export a chain with anchors and referenced authentication bytes. Export requires a continuous sequence starting at one, one matching anchor per signature and matching stored digests. A missing or inconsistent entry stops export with HTTP 500. Compare an independently retained checkpoint at its recorded position to detect a missing suffix after restore. Verify the assembled bundle offline. **Treat this export as sensitive.** It contains identity claims and raw signed tokens. Limit access and retention, encrypt storage and transfers, and never publish live exports as examples.

## Request a decision on a frozen file

Keep the original file under access control. Verify its contents and provenance separately, including the issuer and any required timestamps. Use this workflow for an independent decision on **all the bytes of a single file**, including the container itself. A new export, even of the same run, requires a new decision.

From the Ink root with the TypeScript dependencies installed, prepare a request for the tool principal configured by your host. Replace the example class with one permitted by your policy.

```sh
npm run decision:file -- request evidence.ink "$SYSTEM" "$TOOL_ID" "$CLASS" "Review the retained export" request.json
```

The command streams the file, creates a new owner-only JSON file and makes no network requests. The payload includes the SHA-256 digest, tool identity, class and presentation. It omits the file path and contents. Keep sensitive data out of the title. No existing output is overwritten.

1. Have the authenticated tool submit the generated body to `POST /v1/signature-requests`. Compare the returned subject and class with the request and retain the request ID.
2. The signer reviews the original file, independently compares its SHA-256 with the ceremony subject, chooses a meaning and completes the configured authentication. A title alone does not identify a file.
3. Check request completion and all required decisions. Retain each expected record digest independently of the downloaded JSON. Have an auditor retrieve the JSON from `GET /v1/signatures/{digest}` and obtain the service public key through a trusted channel.
4. With the expected meaning from your review policy, check each decision against the retained file.

```sh
npm run decision:file -- check evidence.ink record.json service-public.pem "$RECORD_DIGEST" "$REQUEST_ID" "$CLASS" "$MEANING"
```

The digest uses `sha256:<lowercase hex>`. The command checks the service seal, canonical record, manifest and both subject lists. It rejects any missing, different or additional subject. A match alone cannot establish signer authority, validate authentication proofs or grant release. Verify the complete evidence chain, policy, trust grants, timestamps and signature threshold separately. Keep the decision beside the file. Embedding it would change the bytes it covers.

## Reproduce a printable decision

An authenticated auditor can request `GET /v1/signatures/{digest}` as JSON or add `?format=html` for a printable decision. The service checks the record digest, service seal and manifest digest before rendering. HTML preserves the signed instant and time zone, contains no scripts or external resources and includes the record and manifest digests. The HTTP `Content-Digest` header covers the returned HTML bytes. It provides no independent authentication of a saved copy. The server rejects unsupported formats, extra parameters and time zone overrides.

Retain the original JSON response as `record.json` and the unmodified HTML response as `decision.html`. Use the same reviewed renderer version, an independently retained record digest and the authorized service seal public key in SPKI PEM form. The seal key differs from the organization's root. After seal rotation, use the historical public key with the offline command. The HTTP renderer accepts only records verifiable with its currently configured service key.

```sh
node --import tsx scripts/render-decision.ts record.json service-public.pem "$EXPECTED_DIGEST" --check decision.html
```

Exit 0 means the retained HTML matches the independently regenerated bytes. A changed rendering exits 1. Invalid inputs or an unverifiable decision exit 2. Omit `--check decision.html` to write the exact HTML to standard output. The browser can print the result or produce a PDF, but PDF bytes and paper copies cannot be compared this way. Protect copies as sensitive records because they include names, roles and subject identifiers.

The rendering remains unsigned. Verify the complete bundle to check the trust grants, human authentication proofs, authorization, policy and timestamps. A matching rendering alone establishes none of these.

## Rotate a credential

1. Revoke a lost or compromised credential promptly with `POST /v1/credentials/{id}/revoke` and a nonblank reason. For a planned replacement, arrange independent approval of the replacement before retiring the old credential if continued access is required.
2. Register a **new** Ed25519 key on the replacement authenticator. Submit its credential ID, canonical SPKI public key and proofing reference through `POST /v1/enrollments`. A separate administrator must approve it through `POST /v1/enrollments/{id}/approve`. Reusing a registered key under another ID returns 409. Enrollments do not grant roles.
3. Have an auditor inspect `GET /v1/credentials/{id}/history` for both credentials. Compare the public key digest, proofing reference and administrators with the enrollment records. For the retired credential also reconcile the reason, actor, time and revocation event digest. A missing or ambiguous revocation event makes the lookup fail. The returned history describes this database. Issue independent time-bounded offline trust grants separately.
4. Start a fresh ceremony with the replacement. Confirm in a disposable rehearsal that the old key is refused. The [rotation tests](../ts/apps/signature-service/test/audit.test.ts) exercise pending, approved and revoked credentials.

## Replay service events

An authenticated auditor can read a page of up to 250 events with `GET /v1/events/{after}`. Begin at `GENESIS` (`sha256:` and 64 zeros) or a previously retained event digest. For each page, recompute every predecessor link and payload digest with `verifyAuditPage`. Retain the original page under access controls before advancing. The host supplies the authenticated read and storage functions in this example.

```ts
import { GENESIS } from '@opengxp/ink-format'
import { verifyAuditPage } from '@opengxp/ink-signature-service'

let after = GENESIS
for (;;) {
  const raw = await auditorGet('/v1/events/' + encodeURIComponent(after))
  const page = verifyAuditPage(after, raw)
  await retainPage(after, raw)
  after = page.head
  if (!page.more) break
}
```

Monitor `signer.locked` for lockout alerts. The event follows the failed step-up reaching the configured threshold. The host delivers alerts. A separate `timestamp.failed` event records a timestamp outage. These records include actor and object identifiers. Do not forward the trail to an unrestricted log.

After a restore, replay from genesis and require the latest independently retained head to occur in the same order. Check that the retained cursor still resolves on the restored service. A missing cursor returns 409 and a broken page returns 500. Investigate both before reopening traffic. The event hash covers its predecessor, kind and payload. The database sequence can have gaps after rollbacks. Neither the page boundary nor an empty final page proves completeness. A party able to rewrite the database could regenerate this unsigned chain. Retain the latest verified head independently and reconcile credential details, roles and the separately signed decision chain.

## Recover after a timestamp outage

On HTTP 503 with `Timestamp unavailable`, inspect the timestamp provider and the configured trust root. Do not disable timestamps or change the trusted root to force a retry. If the connection to Ink itself dropped, first poll the original request to determine whether a decision was already recorded. After recovery, start a new ceremony on the same open request. Use a fresh manifest, passkey assertion and one-time authorization code. Check for a single new decision, its matching anchor and timestamp, and separate `timestamp.failed` events for the earlier failed attempts.

The local recovery rehearsal discards a valid timestamp reply, returns that stale reply on a fresh request and then supplies a matching one. It verifies the exported token against the anchor signature with OpenSSL using only the synthetic CA.

## Protect a restore against a missing suffix

1. From an authenticated auditor export, independently verify the assembled bundle with the expected trust roots and policy. Retain the **exact string** at `anchors.at(-1)` alongside the system and chain name. Keep a versioned copy under separate access controls outside the database and its backup set. An empty chain has no checkpoint.
2. Advance the retained position only after verifying the previous anchor remains at its original position. Protect the latest copy against rollback. A missing suffix after the last retained anchor cannot be detected this way. Capture one after each decision if every decision must survive restore checks.
3. Before opening traffic, load the latest value into every replica. Pass it as `retainedAnchor` to `SignatureService.open`. If your host cannot retrieve the required copy, stop startup. Do not silently omit this setting. Existing hosts that omit it have no independent suffix check.

```ts
const service = await SignatureService.open(runtimePool, { ...settings, retainedAnchor })
```

4. Startup checks the whole chain and referenced proof bytes, so allow memory and time comparable to an export. A matching chain may contain later records. Missing, malformed or different retained evidence stops startup. Before each signature submission, the running service rechecks the pinned record and requires exactly one matching anchor at that position. Export checks the full chain again. A checkpoint mismatch returns HTTP 503. Reopen services to apply an advanced checkpoint.
5. On failure, isolate the restored database. Compare the latest trusted copy and backup records, recover a consistent snapshot and repeat the check. Never replace the retained value with one from the suspect database. Verify a fresh export offline before serving traffic. This check covers the signing chain only. Reconcile roles, revocations and events separately.

The [restore rehearsal](../ts/apps/signature-service/test/recovery.test.ts) copies a synthetic PostgreSQL snapshot into a second schema and switches an open service to the older copy. It exercises application recovery checks. Rehearse your actual backup, standby and checkpoint storage procedures separately.

## Release limits

This preview supplies JSON endpoints. A production integration still needs a reviewed signing page, protected credentials, operational monitoring, backup and recovery drills, device and IdP interoperability tests and independent proof of identity. The offline checks cover supplied authorization intervals and in-bundle replay. They cannot establish unreported revocation, operator diligence or the quality of an identity check. Ink does not issue or validate qualified electronic signatures.
