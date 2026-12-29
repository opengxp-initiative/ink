import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { rehearsal, probe, provision, requireReady } from '../src/rehearsal.ts';
import { SignatureService } from '../src/server.ts';
import { pg, testDatabase } from './fixture.ts';

// @req INK-FR-38
test('the isolated host refuses implicit mode, short keys and unrecognized credentials', async () => {
  const command = fileURLToPath(new URL('../src/host.ts', import.meta.url));
  const result = spawnSync(process.execPath, ['--import', 'tsx', command, 'serve'], {
    env: { ...process.env, INK_MODE: '' },
    timeout: 5000,
    encoding: 'utf8',
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Synthetic signing rehearsal failed/);
  assert.throws(() => rehearsal(Buffer.alloc(31)));
  const seed = randomBytes(32);
  const profile = rehearsal(seed);
  const second = rehearsal(randomBytes(32));
  assert.deepEqual(profile.settings.policyBytes, rehearsal(seed).settings.policyBytes);
  assert.notDeepEqual(profile.settings.policyBytes, second.settings.policyBytes);
  assert.equal(await profile.authenticate({ headers: {} }), null);
  for (const role of ['tool', 'signer', 'auditor'] as const) {
    const headers = { authorization: profile.authorization(role) };
    assert.equal((await profile.authenticate({ headers }))?.access, role);
    assert.equal(await second.authenticate({ headers }), null);
  }
});

// @req INK-FR-38
test('an HTTP listener alone does not establish signing readiness', async t => {
  let anonymous = true;
  const server = createServer((req, response) => {
    if (!anonymous && !req.headers.authorization) return response.writeHead(401).end();
    response.end(JSON.stringify({ records: [], anchors: [], ...(anonymous ? { contents: [] } : {}) }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
  });
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  await assert.rejects(probe(address.port, rehearsal(randomBytes(32))), /anonymous export refusal/);
  anonymous = false;
  await assert.rejects(probe(address.port, rehearsal(randomBytes(32))), /export unavailable/);
});

// @req INK-FR-38 INK-FR-36
test('rehearsal provisioning repeats safely and only an explicit exercise signs', pg, async t => {
  const { pool } = await testDatabase(t);
  const profile = rehearsal(randomBytes(32));
  await assert.rejects(requireReady(pool, profile), /unavailable/);
  await provision(pool, profile);
  await provision(pool, profile);
  await requireReady(pool, profile);
  const service = await SignatureService.open(pool, profile.settings);
  const server = service.server(profile.authenticate);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
  });
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const { port } = address;
  assert.equal((await probe(port, profile)).decisions, 0);
  assert.equal((await probe(port, profile, true)).decisions, 1);
  assert.equal((await probe(port, profile)).decisions, 1);
  await assert.rejects(probe(port, rehearsal(randomBytes(32))), /API unavailable/);
  // Return an authentic record already present in the export instead of signing the new manifest.
  const { rows } = await pool.query('SELECT record, digest FROM signatures');
  const handle = service.handle.bind(service);
  service.handle = async (...args) =>
    args[2].endsWith('/signatures') ? { record: rows[0].record.toString(), digest: rows[0].digest } : handle(...args);
  await assert.rejects(probe(port, profile, true), /did not match this request/);
  assert.equal((await probe(port, profile)).decisions, 1);
  await pool.query(
    "INSERT INTO roster_events(user_id,role,action,valid_from,requested_by,approved_by) SELECT user_id,role,'revoke',clock_timestamp(),requested_by,approved_by FROM roster_events",
  );
  await assert.rejects(requireReady(pool, profile), /unavailable/);
});

// @req INK-FR-38
test('a stored counter incompatible with the synthetic passkey prevents readiness', pg, async t => {
  const { pool } = await testDatabase(t);
  const profile = rehearsal(randomBytes(32));
  await provision(pool, profile);
  await pool.query('UPDATE credentials SET sign_count=1');
  await assert.rejects(requireReady(pool, profile), /unavailable/);
});
