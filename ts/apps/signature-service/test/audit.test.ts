import { test } from 'node:test';
import assert from 'node:assert/strict';
import { GENESIS, signerFromSeed } from '@opengxp/ink-format';
import { canonicalDigest, digestOf } from '@opengxp/kit';
import { credentialId, userId } from '../../../../scripts/corpus/authentication.ts';
import { keys, seedOf } from '../../../../scripts/corpus/fixture.ts';
import { auditPageSize, credentialHistory, signatureRecord, verifyAuditPage } from '../src/index.ts';
import { event, transaction } from '../src/db.ts';
import { actor, auditor, fixture, pg, requester, signer } from './fixture.ts';

const first = actor('admin', 'first');
const second = actor('admin', 'second');
const replacement = { id: 'replacement', key: signerFromSeed(seedOf('rotated-passkey')) };
const path = (id: string) => '/v1/credentials/' + id + '/history';
const enrollment = (id: string, key = replacement.key, user = userId) => ({
  userId: user,
  printedName: 'Printed Name A',
  proofing: digestOf('second proofing'),
  credential: { id, publicKey: key.publicKeySpki },
});

// @req INK-FR-41 INK-INV-06
test('a dual-controlled replacement signs after revocation and the original key stays retired', pg, async t => {
  const f = await fixture(t);
  const history = async (id: string) => credentialHistory.parse(await f.service.handle(auditor, 'GET', path(id)));
  for (const actor of [first, signer, requester]) {
    await assert.rejects(f.service.handle(actor, 'GET', path(credentialId)), { status: 403 });
  }
  await assert.rejects(history('absent'), { status: 404 });
  const original = await history(credentialId);
  assert.equal(original.revocation, null);
  assert.equal(original.publicKeyDigest, digestOf(Buffer.from(keys.passkey.publicKeySpki, 'base64')));
  await assert.rejects(f.post(first, 'enrollments', enrollment('other-person', keys.passkey, 'another')), {
    status: 409,
  });
  const pending = (await f.post(first, 'enrollments', enrollment(replacement.id))) as { id: string };
  await assert.rejects(f.post(first, 'enrollments', enrollment('renamed')), { status: 409 });
  const approve = 'enrollments/' + pending.id + '/approve';
  await assert.rejects(f.post(first, approve, { approver: first.id }), { status: 403 });
  await assert.rejects(f.submit(f.proof(undefined, 1, replacement)), { status: 403 });
  await f.post(second, approve, { approver: second.id });
  const revoke = 'credentials/' + credentialId + '/revoke';
  await assert.rejects(f.post(second, revoke, { reason: ' ' }), { status: 400 });
  const revoked = (await f.post(second, revoke, { reason: 'Replaced' })) as { revokedAt: string };
  await assert.rejects(f.post(first, 'enrollments', enrollment('renamed-old', keys.passkey)), { status: 409 });
  await assert.rejects(f.submit(f.proof()), { status: 403 });
  await f.fresh(f.path);
  signatureRecord.parse(await f.submit(f.proof(undefined, 1, replacement)));

  const events = verifyAuditPage(GENESIS, await f.service.handle(auditor, 'GET', '/v1/events/' + GENESIS));
  const revocation = events.events.find(e => e.kind === 'credential.revoked')!;
  assert.deepEqual(await history(credentialId), {
    ...original,
    revocation: { at: revoked.revokedAt, by: second.id, reason: 'Replaced', event: revocation.hash },
  });
  const current = await history(replacement.id);
  assert.equal(current.revocation, null);
  assert.equal(current.enrolledBy, first.id);
  assert.equal(current.approvedBy, second.id);
  assert.doesNotMatch(JSON.stringify(current), /publicKeySpki|sign_count|assertion/);
});

// @req INK-FR-41
test(
  'concurrent enrollment of one public key has one winner and missing revocation evidence fails closed',
  pg,
  async t => {
    const { post, pool, service } = await fixture(t);
    const attempts = await Promise.allSettled(['one', 'two'].map(id => post(first, 'enrollments', enrollment(id))));
    assert.equal(attempts.filter(result => result.status === 'fulfilled').length, 1);
    assert.ok(attempts.some(result => result.status === 'rejected' && result.reason.status === 409));
    await pool.query("UPDATE credentials SET revoked_at=clock_timestamp(),revoke_reason='Missing event'");
    await assert.rejects(service.handle(auditor, 'GET', path(credentialId)), { status: 500 });
  },
);

// @req INK-FR-42
test('auditors can replay failures and a lockout, without proofs or repeated lockout alerts', pg, async t => {
  const f = await fixture(t, 1);
  const read = (after: string) => f.service.handle(auditor, 'GET', '/v1/events/' + after);
  for (const actor of [first, signer, requester]) {
    await assert.rejects(f.service.handle(actor, 'GET', '/v1/events/' + GENESIS), { status: 403 });
  }
  const before = verifyAuditPage(GENESIS, await read(GENESIS));
  await assert.rejects(f.submit(f.proof('signature')), { status: 403 });
  await assert.rejects(f.submit(f.proof()), { status: 429 });
  const replay = verifyAuditPage(before.head, await read(before.head));
  assert.deepEqual(
    replay.events.map(e => e.kind),
    ['step-up.failed', 'signer.locked'],
  );
  assert.deepEqual(
    replay.events.map(e => e.payload.actor),
    [userId, userId],
  );
  assert.doesNotMatch(JSON.stringify(replay), /webauthn|token|assertion|credentialId/);
  assert.equal(verifyAuditPage(replay.head, await read(replay.head)).events.length, 0);
  await assert.rejects(read('invalid'), { status: 400 });
  await assert.rejects(read(digestOf('missing event')), { status: 409 });
  await f.pool.query(
    'INSERT INTO events(prev_hash,hash,kind,payload) SELECT prev_hash,$1,kind,payload FROM events ORDER BY seq DESC LIMIT 1',
    [digestOf('broken event')],
  );
  await assert.rejects(read(replay.head), { status: 500 });
});

// @req INK-FR-42
test('a busy event trail resumes at the last verified digest without repeating or skipping an event', pg, async t => {
  const { pool, service } = await fixture(t);
  const read = async (after: string) =>
    verifyAuditPage(after, await service.handle(auditor, 'GET', '/v1/events/' + after));
  const initial = await read(GENESIS);
  await transaction(pool, async db => {
    for (let i = 0; i <= auditPageSize; i++) await event(db, 'request.created', requester.id, 'request-' + i);
  });
  const firstPage = await read(initial.head);
  const lastPage = await read(firstPage.head);
  assert.equal(firstPage.more, true);
  assert.equal(firstPage.events.length, auditPageSize);
  assert.equal(lastPage.more, false);
  assert.deepEqual(
    lastPage.events.map(e => e.payload.object),
    ['request-' + auditPageSize],
  );
});

// @req INK-FR-42
test('offline replay requires the exact cursor, each event payload and every link', () => {
  const entry = (prev: string, object: string) => {
    const fields = {
      prev,
      kind: 'request.created',
      payload: { actor: 'requester', object, at: '2026-01-01T00:00:00Z' },
    };
    return { ...fields, hash: canonicalDigest(fields) };
  };
  const start = entry(GENESIS, 'first');
  const end = entry(start.hash, 'second');
  const valid = { events: [start, end], more: false };
  assert.equal(verifyAuditPage(GENESIS, valid).head, end.hash);
  assert.throws(() => verifyAuditPage(end.hash, valid));
  assert.throws(() => verifyAuditPage(GENESIS, { ...valid, events: [end] }));
  assert.throws(() => verifyAuditPage(GENESIS, { ...valid, events: [start, start] }));
  assert.throws(() => verifyAuditPage(GENESIS, { ...valid, more: true }));
  assert.throws(() => verifyAuditPage(GENESIS, { ...valid, events: Array(auditPageSize + 1).fill(start) }));
  end.payload.actor = 'changed';
  assert.throws(() => verifyAuditPage(GENESIS, valid));
});
