import { test } from 'node:test';
import assert from 'node:assert/strict';
import { digestOf } from '@opengxp/kit';
import { GENESIS, verifyEnvelope } from '@opengxp/ink-format';
import { credentialId, userId } from '../../../../scripts/corpus/authentication.ts';
import { keys } from '../../../../scripts/corpus/fixture.ts';
import { syntheticTsa } from '../../../../tests/timestamp-authority.ts';
import { signatureRequest, signatureRecord } from '../src/api.ts';
import { actor, auditor, chain, fixture, pg, requester } from './fixture.ts';

// @req INK-FR-29 INK-INV-06 INK-FR-23 INK-FR-24 INK-FR-33
test('a concurrent signing replay yields exactly one sealed, anchored signature and one failure event', pg, async t => {
  const { service, pool, submit, proof, path } = await fixture(t);
  const result = await Promise.allSettled([submit(proof()), submit(proof())]);
  const passed = result.filter(r => r.status === 'fulfilled');
  assert.equal(passed.length, 1, JSON.stringify(result));
  const signed = signatureRecord.parse(passed[0].value);
  assert.equal(digestOf(signed.record), signed.digest);
  assert.ok(verifyEnvelope(JSON.parse(signed.record), new Map([[keys.service.keyId, keys.service.publicKey]])));
  const status = signatureRequest.parse(await service.handle(requester, 'GET', '/v1/' + path));
  assert.deepEqual(status.signatures, [signed.digest]);
  assert.equal(status.status, 'complete');
  const other = Buffer.from('another chain');
  await pool.query('INSERT INTO content_blobs(digest,media_type,bytes) VALUES ($1,$2,$3)', [
    digestOf(other),
    'text/plain',
    other,
  ]);
  await assert.rejects(service.handle(requester, 'GET', '/v1/chains/' + chain + '/export'), /Auditor required/);
  const archive = (await service.handle(auditor, 'GET', '/v1/chains/' + chain + '/export')) as {
    records: string[];
    anchors: string[];
    contents: { digest: string; mediaType: string; base64: string }[];
  };
  assert.deepEqual(archive.records, [signed.record]);
  assert.equal(archive.anchors.length, 1);
  assert.equal((await pool.query("SELECT * FROM events WHERE kind='step-up.failed'")).rowCount, 1);
  assert.deepEqual(archive.contents.map(c => c.mediaType).sort(), ['application/json', 'application/jwt']);
  for (const c of archive.contents) assert.equal(digestOf(Buffer.from(c.base64, 'base64')), c.digest);
  assert.equal((await pool.query('SELECT * FROM issued_manifests WHERE consumed_at IS NOT NULL')).rowCount, 1);
  await assert.rejects(pool.query("UPDATE signature_requests SET status='open'"), /reopened/);
});

// @req INK-FR-36
test('a partial restore cannot silently omit an unpaired signature or return stale bytes', pg, async t => {
  const { service, pool } = await fixture(t);
  const archive = () => service.handle(auditor, 'GET', '/v1/chains/' + chain + '/export');
  assert.deepEqual(await archive(), { records: [], anchors: [], contents: [] });
  const digest = digestOf('original record');
  await pool.query(
    `INSERT INTO signatures(chain,seq,prev,digest,request_id,manifest_digest,record)
     SELECT $1,1,$2,$3,request_id,manifest_digest,$4 FROM issued_manifests`,
    [chain, GENESIS, digest, Buffer.from('damaged record')],
  );
  await assert.rejects(archive(), { status: 500, message: 'Incomplete evidence' });
  await assert.rejects(service.handle(auditor, 'GET', '/v1/signatures/' + digest), {
    status: 500,
    message: 'Incomplete evidence',
  });
});

// @req INK-FR-36
test('only an unpaired anchor on the requested chain stops export', pg, async t => {
  const { service, pool, proof, submit } = await fixture(t);
  const signed = signatureRecord.parse(await submit(proof()));
  const archive = () => service.handle(auditor, 'GET', '/v1/chains/' + chain + '/export');
  const orphan = (name: string) =>
    pool.query('INSERT INTO anchors(chain,seq,head,bundle) SELECT $1,2,head,bundle FROM anchors WHERE seq=1', [name]);
  await orphan('unrelated');
  assert.deepEqual(((await archive()) as { records: string[] }).records, [signed.record]);
  await orphan(chain);
  await assert.rejects(archive(), { status: 500, message: 'Incomplete evidence' });
});

// @req INK-FR-36
test('a repeated anchor cannot duplicate a signed decision in the export', pg, async t => {
  const { service, pool, proof, submit } = await fixture(t);
  const signed = signatureRecord.parse(await submit(proof()));
  assert.deepEqual(await service.handle(auditor, 'GET', '/v1/signatures/' + signed.digest), signed);
  await pool.query('INSERT INTO anchors(chain,seq,head,bundle) SELECT chain,seq,head,bundle FROM anchors');
  await assert.rejects(service.handle(auditor, 'GET', '/v1/chains/' + chain + '/export'), {
    status: 500,
    message: 'Incomplete evidence',
  });
});

// @req INK-FR-29 INK-INV-06
test(
  'binding, signature, nonce, role, time, knowledge and revocation failures leave no partial writes',
  pg,
  async t => {
    const { pool, submit, proof, post } = await fixture(t);
    for (const fault of ['signature', 'challenge', 'nonce', 'uv', 'stale', 'knowledge', 'audience', 'subject'] as const)
      await assert.rejects(submit(proof(fault)), /refused/);
    const payload = proof();
    payload.oidc.state = 'wrong';
    await assert.rejects(submit(payload), /refused/);
    await post(actor('admin', 'second'), 'credentials/' + credentialId + '/revoke', { reason: 'Lost test key' });
    await assert.rejects(submit(proof()), /refused/);
    await assert.rejects(submit(proof()), /locked/);
    for (const table of ['signatures', 'content_blobs', 'anchors'])
      assert.equal((await pool.query('SELECT * FROM ' + table)).rowCount, 0);
    assert.equal((await pool.query('SELECT sign_count FROM credentials')).rows[0].sign_count, '0');
  },
);

// @req INK-FR-29 INK-INV-06
test('a revoked role cannot finish a pending ceremony and HTTP never accepts a client actor header', pg, async t => {
  const { service, submit, proof, pool, path } = await fixture(t);
  await pool.query(
    "INSERT INTO roster_events(user_id,role,action,valid_from,requested_by,approved_by) VALUES ($1,'QA approver','revoke',clock_timestamp(),'first','second')",
    [userId],
  );
  await assert.rejects(submit(proof()), /refused/);
  const server = service.server(async () => null);
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.close();
  });
  const addr = server.address();
  assert.ok(addr && typeof addr !== 'string');
  const response = await fetch('http://127.0.0.1:' + addr.port + '/v1/' + path, { headers: { 'X-User': 'auditor' } });
  assert.equal(response.status, 401);
  assert.match(response.headers.get('content-type')!, /problem\+json/);
  assert.equal(response.headers.get('cache-control'), 'no-store');
});

// @req INK-FR-34 INK-FR-35
test('a timestamp failure rolls back signing without locking out the signer', pg, async t => {
  let attempts = 0;
  const { submit, proof, pool } = await fixture(t, 1, {
    ...syntheticTsa(t).settings,
    send: async () => {
      attempts++;
      if (attempts === 1) throw new Error('test network outage');
      return new Response('unverified', { headers: { 'content-type': 'application/timestamp-reply' } });
    },
  });
  for (let i = 0; i < 2; i++) {
    await assert.rejects(submit(proof()), { status: 503, message: 'Timestamp unavailable' });
  }
  assert.equal(attempts, 2);
  assert.equal((await pool.query("SELECT * FROM events WHERE kind='timestamp.failed'")).rowCount, 2);
  assert.equal((await pool.query("SELECT * FROM events WHERE kind='step-up.failed'")).rowCount, 0);
  await assert.rejects(submit(proof('nonce')), /refused/);
  await assert.rejects(submit(proof()), /locked/);
  assert.equal((await pool.query('SELECT sign_count FROM credentials')).rows[0].sign_count, '0');
  for (const sql of [
    'SELECT * FROM signatures',
    'SELECT * FROM anchors',
    'SELECT * FROM content_blobs',
    'SELECT * FROM issued_manifests WHERE consumed_at IS NOT NULL',
  ])
    assert.equal((await pool.query(sql)).rowCount, 0);
});
