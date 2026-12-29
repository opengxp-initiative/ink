import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { Pool } from 'pg';
import { GENESIS, verifyEnvelope } from '@opengxp/ink-format';
import { keys } from '../../../../scripts/corpus/fixture.ts';
import { syntheticTsa } from '../../../../tests/timestamp-authority.ts';
import { SignatureService, signatureRecord, verifyAuditPage } from '../src/index.ts';
import { auditor, chain, fixture, pg, signer, testDatabase } from './fixture.ts';

// Restore into a separate schema with real constraints and append-only triggers.
async function snapshot(t: TestContext, source: string, omit?: 'content_blobs' | 'anchors') {
  const restored = await testDatabase(t);
  for (const table of [
    'persons',
    'enrollments',
    'credentials',
    'roster_events',
    'policies',
    'signature_requests',
    'issued_manifests',
    'content_blobs',
    'signatures',
    'anchors',
    'events',
  ]) {
    if (table !== omit) await restored.pool.query(`INSERT INTO ${table} SELECT * FROM ${source}.${table}`);
  }
  for (const [table, column] of [
    ['events', 'seq'],
    ['roster_events', 'id'],
    ['anchors', 'id'],
  ])
    await restored.pool.query(
      `SELECT setval(pg_get_serial_sequence('${table}', '${column}'), max(${column})) FROM ${table}`,
    );
  return restored;
}

async function archive(service: SignatureService) {
  return (await service.handle(auditor, 'GET', '/v1/chains/' + chain + '/export')) as {
    records: string[];
    anchors: string[];
  };
}

// Keep the same session so a schema switch stands in for a connection to a different snapshot.
function livePool(t: TestContext, schema: string) {
  const live = new Pool({
    connectionString: process.env.INK_TEST_DATABASE_URL,
    options: '-c search_path=' + schema,
    max: 1,
  });
  t.after(() => live.end());
  return live;
}

// @req INK-FR-42
test('replay after restore preserves a failed step-up and refuses a later missing event checkpoint', pg, async t => {
  const f = await fixture(t);
  const replay = async (service: SignatureService, after: string) =>
    verifyAuditPage(after, await service.handle(auditor, 'GET', '/v1/events/' + after));
  await assert.rejects(f.submit(f.proof('signature')), { status: 403 });
  const prior = await replay(f.service, GENESIS);
  assert.equal(prior.events.at(-1)?.kind, 'step-up.failed');
  const restored = await snapshot(t, f.schema);
  const standby = await SignatureService.open(restored.pool, f.settings);
  assert.deepEqual(await replay(standby, GENESIS), prior);
  await f.submit(f.proof());
  const latest = await replay(f.service, prior.head);
  assert.equal(latest.events.at(-1)?.kind, 'signature.sealed');
  await assert.rejects(replay(standby, latest.head), { status: 409 });
});

// @req INK-FR-36 INK-FR-37
test('a retained anchor detects a complete missing suffix but permits a later extension', pg, async t => {
  const f = await fixture(t);
  const first = signatureRecord.parse(await f.submit(f.proof()));
  const [firstAnchor] = (await archive(f.service)).anchors;
  const pinned = { ...f.settings, retainedAnchor: firstAnchor };
  const service = await SignatureService.open(f.pool, pinned);
  const path = await f.request();
  await f.fresh(path);
  const restored = await snapshot(t, f.schema);
  const submit = (host: SignatureService) =>
    host.handle(signer, 'POST', '/v1/' + path + '/signatures', f.proof(undefined, 2));
  const second = signatureRecord.parse(await submit(service));
  const exported = await archive(await SignatureService.open(f.pool, pinned));
  assert.deepEqual(exported.records, [first.record, second.record]);
  const retainedAnchor = exported.anchors[1];
  assert.ok(
    verifyEnvelope(JSON.parse(retainedAnchor).dsseEnvelope, new Map([[keys.service.keyId, keys.service.publicKey]])),
  );
  const latest = { ...f.settings, retainedAnchor };
  const old = await SignatureService.open(restored.pool, pinned);
  assert.deepEqual((await archive(old)).records, [first.record]);
  await assert.rejects(SignatureService.open(restored.pool, latest), /checkpoint/i);

  // A standby can replace the database after startup while the original request is open there.
  const live = livePool(t, f.schema);
  const host = await SignatureService.open(live, latest);
  await live.query('SET search_path TO ' + restored.schema);
  await assert.rejects(archive(host), /checkpoint/i);
  await assert.rejects(submit(host), { status: 503 });
  assert.equal((await restored.pool.query("SELECT * FROM events WHERE kind='step-up.failed'")).rowCount, 0);
  assert.deepEqual((await archive(old)).records, [first.record]);
});

// @req INK-FR-36 INK-FR-37
test('a live standby must retain exactly one matching anchor before the next signature', pg, async t => {
  const f = await fixture(t);
  await f.submit(f.proof());
  const [retainedAnchor] = (await archive(f.service)).anchors;
  const path = await f.request();
  await f.fresh(path);
  const live = livePool(t, f.schema);
  const service = await SignatureService.open(live, { ...f.settings, retainedAnchor });
  const restored = await snapshot(t, f.schema, 'anchors');
  await live.query('SET search_path TO ' + restored.schema);
  const submit = () => service.handle(signer, 'POST', '/v1/' + path + '/signatures', f.proof(undefined, 2));
  await assert.rejects(submit(), { status: 503 });
  const add = (value: string) =>
    restored.pool.query('INSERT INTO anchors(chain,seq,head,bundle) SELECT chain,seq,digest,$1 FROM signatures', [
      Buffer.from(value),
    ]);
  await add(retainedAnchor + ' ');
  await assert.rejects(submit(), { status: 503 });
  await add(retainedAnchor);
  await assert.rejects(submit(), { status: 503 });
  assert.equal((await restored.pool.query("SELECT * FROM events WHERE kind='step-up.failed'")).rowCount, 0);
  assert.equal((await restored.pool.query('SELECT * FROM signatures')).rowCount, 1);
  await live.query('SET search_path TO ' + f.schema);
  signatureRecord.parse(await submit());
});

// @req INK-FR-37
test('a retained checkpoint must match the exact anchor at the retained position', pg, async t => {
  const a = await fixture(t);
  const b = await fixture(t);
  await a.submit(a.proof());
  await b.submit(b.proof());
  const [other] = (await archive(b.service)).anchors;
  for (const retainedAnchor of [other, '', 'not an anchor', undefined]) {
    const settings = { ...a.settings, retainedAnchor };
    await assert.rejects(SignatureService.open(a.pool, settings), /checkpoint/i);
  }
});

// @req INK-FR-36 INK-FR-37
test('a restore without authentication proofs or anchors cannot start with a retained checkpoint', pg, async t => {
  const f = await fixture(t);
  await f.submit(f.proof());
  const [retainedAnchor] = (await archive(f.service)).anchors;
  for (const omitted of ['content_blobs', 'anchors'] as const) {
    const restored = await snapshot(t, f.schema, omitted);
    await assert.rejects(
      SignatureService.open(restored.pool, { ...f.settings, retainedAnchor }),
      /Incomplete evidence/,
    );
  }
});

// @req INK-FR-34 INK-FR-35 INK-FR-37
test('a lost timestamp reply and a stale retry leave one decision after fresh authentication', pg, async t => {
  const tsa = syntheticTsa(t);
  let lost: Buffer | undefined;
  let calls = 0;
  const f = await fixture(t, 1, {
    ...tsa.settings,
    send: async (_, init) => {
      calls++;
      const request = init!.body as Buffer;
      if (!lost) {
        lost = tsa.reply(request);
        throw new Error('Connection closed after stamping');
      }
      const reply = calls === 2 ? lost : tsa.reply(request);
      return new Response(new Uint8Array(reply), { headers: { 'content-type': 'application/timestamp-reply' } });
    },
  });
  const server = f.service.server(async () => signer);
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.close();
  });
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const endpoint = `http://127.0.0.1:${address.port}/v1/${f.path}/signatures`;
  const codes = new Set<string>();
  const attempt = (count: number) => {
    const proof = f.proof(undefined, count);
    codes.add(proof.oidc.code);
    return fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(proof),
    });
  };
  for (const count of [1, 2]) {
    const failed = await attempt(count);
    assert.equal(failed.status, 503);
    assert.equal(failed.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await failed.json(), { type: 'about:blank', status: 503, title: 'Timestamp unavailable' });
    assert.deepEqual(await archive(f.service), { records: [], anchors: [], contents: [] });
    assert.equal((await f.pool.query('SELECT sign_count FROM credentials')).rows[0].sign_count, '0');
    await f.fresh(f.path);
  }
  const success = await attempt(3);
  assert.equal(success.status, 200);
  const signed = signatureRecord.parse(await success.json());
  assert.equal(codes.size, 3);
  assert.equal(calls, 3);
  const { records, anchors } = await archive(f.service);
  assert.deepEqual(records, [signed.record]);
  assert.equal(anchors.length, 1);
  const { dsseEnvelope, verificationMaterial } = JSON.parse(anchors[0]);
  const tokens = verificationMaterial.timestampVerificationData.rfc3161Timestamps;
  assert.equal(tokens.length, 1);
  tsa.verifyToken(
    Buffer.from(tokens[0].signedTimestamp, 'base64'),
    Buffer.from(dsseEnvelope.signatures[0].sig, 'base64'),
  );
  assert.equal((await f.pool.query('SELECT sign_count FROM credentials')).rows[0].sign_count, '3');
  assert.equal((await f.pool.query('SELECT * FROM issued_manifests WHERE consumed_at IS NOT NULL')).rowCount, 1);
  const events = await f.pool.query(
    "SELECT kind FROM events WHERE kind IN ('timestamp.failed','step-up.failed','signature.sealed') ORDER BY seq",
  );
  assert.deepEqual(
    events.rows.map(r => r.kind),
    ['timestamp.failed', 'timestamp.failed', 'signature.sealed'],
  );
  await SignatureService.open(f.pool, { ...f.settings, retainedAnchor: anchors[0] });
});
