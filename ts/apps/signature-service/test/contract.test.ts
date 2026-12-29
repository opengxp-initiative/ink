import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { digestOf } from '@opengxp/kit';
import {
  DEFAULT_MODE,
  loadCeremonyConfig,
  modesFor,
  openApi,
  routes,
  signatureCreate,
  signatureRequestCreate,
} from '../src/index.ts';

/** Contract, configuration and migration checks. Ceremony tests use disposable schemas. */
const base = {
  webauthn: { rpId: 'sign.pharma.example', origins: ['https://sign.pharma.example'] },
  oidc: { issuer: 'https://idp.pharma.example/realms/pharma', clientId: 'ink-signer' },
};

// @req INK-FR-23
test('the OpenAPI document is generated from the zod contract and lists every route of plan section 8.1', () => {
  const committed = JSON.parse(readFileSync(new URL('../openapi.json', import.meta.url), 'utf8'));
  assert.deepEqual(committed, JSON.parse(JSON.stringify(openApi())), 'openapi.json is out of date');
  assert.equal(committed.openapi, '3.1.0');
  const paths = Object.keys(committed.paths);
  for (const path of [
    '/v1/signature-requests',
    '/v1/signature-requests/{id}/manifest',
    '/v1/signature-requests/{id}/signatures',
    '/v1/enrollments/{id}/approve',
    '/v1/credentials/{id}/revoke',
    '/v1/credentials/{id}/history',
    '/v1/events/{after}',
  ])
    assert.ok(paths.includes(path), path);
});

// @req INK-INV-06 INK-FR-23
test('a requester cannot supply a meaning, and the only signing call requires step-up evidence', () => {
  const request = {
    class: 'release-approval',
    subjects: [{ gitCommit: 'ab'.repeat(20) }],
    requester: { system: 'jig' },
    presentation: { title: 'Release 2.4.0' },
  };
  assert.ok(signatureRequestCreate.safeParse(request).success);
  assert.equal(signatureRequestCreate.safeParse({ ...request, meaning: 'Approved' }).success, false);
  const signing = routes.filter(r => r.path.endsWith('/signatures') && r.method === 'post');
  assert.equal(signing.length, 1);
  assert.equal(signing[0].body, signatureCreate);
  assert.equal(
    signatureCreate.safeParse({ manifestDigest: digestOf('m') }).success,
    false,
    'no evidence, no signature',
  );
});

// @req INK-FR-25 INK-INV-06
test('ceremony modes: passkey+idp by default, passkey-only only with a rationale, no identity-provider-only mode', () => {
  const config = loadCeremonyConfig({ ...base, classes: [{ class: 'release-approval' }] });
  assert.equal(DEFAULT_MODE, 'passkey+idp');
  assert.deepEqual(modesFor(config, 'release-approval'), ['passkey+idp']);
  assert.deepEqual(modesFor(config, 'unknown-class'), ['passkey+idp']);
  assert.equal(config.freshnessMs, 120_000);
  assert.throws(
    () => loadCeremonyConfig({ ...base, classes: [{ class: 'test-approval', modes: ['passkey'] }] }),
    /rationale/,
  );
  const opened = loadCeremonyConfig({
    ...base,
    classes: [
      { class: 'test-approval', modes: ['passkey+idp', 'passkey'], passkeyOnlyRationale: digestOf('rationale') },
    ],
  });
  assert.deepEqual(modesFor(opened, 'test-approval'), ['passkey+idp', 'passkey']);
  for (const mode of ['idp', 'C', 'oidc'])
    assert.throws(() => loadCeremonyConfig({ ...base, classes: [{ class: 'x', modes: [mode] }] }));
  assert.throws(() => loadCeremonyConfig({ ...base, freshnessMs: 600_000, classes: [{ class: 'x' }] }));
});

// @req INK-FR-24
test('the initial migration makes chain, roster, policy, anchor, content-blob and event tables append-only', () => {
  const sql = readFileSync(new URL('../migrations/0001_initial.sql', import.meta.url), 'utf8');
  for (const table of ['roster_events', 'policies', 'signatures', 'anchors', 'events', 'content_blobs']) {
    assert.match(sql, new RegExp(`CREATE TRIGGER ${table}_append_only BEFORE UPDATE OR DELETE ON ${table}`), table);
    assert.match(sql, new RegExp(`CREATE TRIGGER ${table}_no_truncate BEFORE TRUNCATE ON ${table}`), table);
  }
  assert.match(sql, /CHECK \(approved_by <> enrolled_by\)/, 'dual control on enrollment');
  assert.match(sql, /manifest_digest text NOT NULL UNIQUE/, 'one signature per manifest');
  assert.match(sql, /presentation\s+jsonb NOT NULL/, 'signature request stores presentation');
  assert.match(sql, /CREATE TABLE enrollments/, 'pending dual-control enrollment table');
  assert.match(sql, /CREATE TABLE issued_manifests/, 'one-time manifest freshness table');
  assert.match(
    sql,
    /CREATE TRIGGER enrollments_decision_only BEFORE UPDATE ON enrollments/,
    'enrollment single-decision trigger',
  );
  assert.match(
    sql,
    /CREATE TRIGGER issued_manifests_consume_only BEFORE UPDATE ON issued_manifests/,
    'manifest one-time consume trigger',
  );
  // Active credentials must be able to advance sign_count without revoking, while still rejecting regression/un-revoke.
  assert.doesNotMatch(
    sql,
    /IF OLD\.revoked_at IS NOT NULL OR NEW\.revoked_at IS NULL/,
    'must allow sign_count updates on active credentials',
  );
  assert.match(
    sql,
    /NEW\.revoked_at IS NULL AND \(NEW\.revoke_reason IS NOT NULL OR NEW\.sign_count <= OLD\.sign_count\)/,
    'active credential updates must strictly increment sign_count with null revoke_reason',
  );
});
