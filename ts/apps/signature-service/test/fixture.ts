import { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, createHash, generateKeySync } from 'node:crypto';
import { Pool } from 'pg';
import { canonicalDigest, digestOf, sha256Hex } from '@opengxp/kit';
import { createRecord } from '@opengxp/ink-format';
import {
  artifacts,
  issuer,
  audience,
  kid,
  rpId,
  credentialId,
  userId,
  type Fault,
} from '../../../../scripts/corpus/authentication.ts';
import { keys } from '../../../../scripts/corpus/fixture.ts';
import { migrate, SignatureService, type Principal, type ServiceOptions } from '../src/index.ts';
import { signatureRequest, manifestIssued } from '../src/api.ts';

const database = process.env.INK_TEST_DATABASE_URL;
export const pg = { skip: database ? false : 'Requires a disposable INK_TEST_DATABASE_URL' };
const system = 'lims';
export const chain = 'signatures';
export const actor = (access: Principal['access'], id: string) => ({ id, access, system });
export const requester = actor('tool', 'requester'),
  signer = actor('signer', userId),
  auditor = actor('auditor', 'auditor');
const policy = createRecord(
  {
    predicate: 'policy',
    subject: [{ name: 'policy', digest: { sha256: sha256Hex('test') } }],
    body: {
      header: {
        recordId: 'ink:test/policy',
        system,
        issuedAt: '2026-01-01T00:00:00Z',
        issuer: { id: 'qa', kind: 'person', keyId: keys.qa.keyId },
      },
      id: 'test',
      version: '1',
      meanings: ['Approved'],
      rules: [{ id: 'one', rule: 'require', params: { kind: 'approval-signature' } }],
      signatureClasses: [
        {
          class: 'release-approval',
          meanings: ['Approved'],
          roles: ['QA approver'],
          distinctSigners: 1,
          requesterMaySign: false,
          authModes: ['passkey+idp'],
        },
      ],
    },
  },
  keys.qa,
);

export async function testDatabase(t: TestContext) {
  const schema = 'ink_service_' + randomUUID().replaceAll('-', '');
  const admin = new Pool({ connectionString: database });
  await admin.query('CREATE SCHEMA ' + schema);
  const pool = new Pool({ connectionString: database, options: '-c search_path=' + schema });
  t.after(async () => {
    await pool.end();
    await admin.query('DROP SCHEMA ' + schema + ' CASCADE');
    await admin.end();
  });
  await migrate(pool);
  await migrate(pool);
  return { schema, pool };
}

export async function fixture(t: TestContext, limit = 10, tsa: ServiceOptions['tsa'] = 'unstamped-rehearsal') {
  const { schema, pool } = await testDatabase(t);
  let token = '';
  const settings: ServiceOptions = {
    tsa,
    seal: keys.service,
    chain,
    system,
    rpId,
    freshnessMs: 120000,
    lockoutAfter: limit,
    policyBytes: policy.bytes,
    policyKey: keys.qa.publicKey,
    idp: {
      issuer,
      clientId: audience,
      authorizationEndpoint: issuer + '/authorize',
      redirectUri: 'https://signer.example/return',
      kid,
      signingKey: keys.idp.publicKey,
      pkceKey: generateKeySync('hmac', { length: 256 }),
      async exchange(code, secret) {
        assert.equal(params.get('code_challenge_method'), 'S256');
        assert.equal(createHash('sha256').update(secret).digest('base64url'), params.get('code_challenge'));
        assert.ok(!issued.oidc!.authorizationUrl.includes(secret));
        assert.equal(code, 'test-code-' + params.get('state'));
        return token;
      },
    },
  };
  await assert.rejects(SignatureService.open(pool, { ...settings, policyKey: keys.attacker.publicKey }), /Untrusted/);
  const service = await SignatureService.open(pool, settings);
  const post = (principal: Principal, path: string, body: unknown) =>
    service.handle(principal, 'POST', '/v1/' + path, body);
  const enrollment = {
    userId,
    printedName: 'Printed Name A',
    proofing: digestOf('test proofing'),
    credential: { id: credentialId, publicKey: keys.passkey.publicKeySpki },
  };
  await assert.rejects(post(signer, 'enrollments', enrollment), /Administrator/);
  const en = (await post(actor('admin', 'first'), 'enrollments', enrollment)) as { id: string };
  const approval = 'enrollments/' + en.id + '/approve';
  await assert.rejects(post(actor('admin', 'first'), approval, { approver: 'first' }), /Independent/);
  await assert.rejects(post(actor('admin', 'second'), approval, { approver: 'other' }), /authenticated/);
  await post(actor('admin', 'second'), approval, { approver: 'second' });
  await pool.query(
    "INSERT INTO roster_events(user_id,role,action,valid_from,requested_by,approved_by) VALUES ($1,'QA approver','grant',now(),'first','second')",
    [userId],
  );
  const input = {
    class: 'release-approval',
    requester: { system, userId: requester.id },
    subjects: [{ gitCommit: '12'.repeat(20) }],
    presentation: { title: 'Synthetic release', summary: 'Check changes' },
  };
  await assert.rejects(post(requester, 'signature-requests', { ...input, meaning: 'Approved' }));
  const request = async () =>
    'signature-requests/' + signatureRequest.parse(await post(requester, 'signature-requests', input)).id;
  const path = await request();
  await assert.rejects(post(actor('signer', requester.id), path + '/manifest', { meaning: 'Approved' }), /Requester/);
  await assert.rejects(post(signer, path + '/manifest', { meaning: 'Other' }), /vocabulary/);
  const issue = async (target: string) =>
    manifestIssued.parse(await post(signer, target + '/manifest', { meaning: 'Approved' }));
  let issued = await issue(path);
  assert.equal(issued.manifestDigest, canonicalDigest(issued.manifest));
  let params = new URL(issued.oidc!.authorizationUrl).searchParams;
  assert.deepEqual(
    ['prompt', 'nonce', 'max_age'].map(k => params.get(k)),
    ['login', issued.manifestDigest, '0'],
  );
  const proof = (fault?: Fault, counter = 1, credential = { id: credentialId, key: keys.passkey }) => {
    const data = artifacts(issued.manifestDigest, issued.manifest.signedAt, credential.key, keys.idp, fault, counter);
    token = data.idToken.toString();
    return {
      manifestDigest: issued.manifestDigest,
      webauthn: { credentialId: credential.id, ...JSON.parse(data.assertion.toString()) },
      oidc: { state: params.get('state'), code: 'test-code-' + params.get('state') },
    };
  };
  const submit = (payload: unknown) => post(signer, path + '/signatures', payload);
  const fresh = async (target: string) => {
    issued = await issue(target);
    params = new URL(issued.oidc!.authorizationUrl).searchParams;
  };
  return { service, pool, schema, settings, submit, proof, path, post, request, fresh };
}
