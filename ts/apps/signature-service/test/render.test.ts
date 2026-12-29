import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalDigest, digestOf } from '@opengxp/kit';
import { createRecord, publicKeyPem, type Predicate } from '@opengxp/ink-format';
import { buildFixture, keys } from '../../../../scripts/corpus/fixture.ts';
import { fixtureTsa, tsaChain } from '../../../../scripts/corpus/tsa.ts';
import { renderDecision } from '../src/render.ts';
import { auditor, fixture, pg, requester } from './fixture.ts';

const root = fileURLToPath(new URL('../../../../', import.meta.url));
const source = (await buildFixture(fixtureTsa(root, false), tsaChain(root))).service[0];
const retained = { record: Buffer.from(source.bytes).toString(), digest: source.digest };
const key = keys.service.publicKey;
const hash = (value: string) => createHash('sha256').update(value).digest('base64');

// @req INK-FR-43
test('printable decisions require the expected record, service key and canonical manifest', () => {
  const { html, contentDigest, contentSecurityPolicy } = renderDecision(retained, retained.digest, key);
  assert.ok(html.includes('Approved for release') && html.includes('Printed Name A') && html.includes(retained.digest));
  assert.equal(contentDigest, 'sha-256=:' + hash(html) + ':');
  const css = html.match(/<style>([\s\S]+?)<\/style>/)![1];
  assert.ok(contentSecurityPolicy.includes("style-src 'sha256-" + hash(css) + "'"));
  assert.match(contentSecurityPolicy, /frame-ancestors 'none'/);
  assert.doesNotMatch(html, /clientDataJSON|authenticatorData|assertion|idToken|<script/);
  assert.throws(() => renderDecision(retained, digestOf('another decision'), key));
  assert.throws(() => renderDecision(retained, retained.digest, keys.attacker.publicKey));
  const body = structuredClone(source.statement.predicate) as Predicate<'approval-signature'>;
  body.manifest.meaning = '<img src="https://invalid.example/">\u202e';
  const seal = () => {
    const signed = createRecord(
      { predicate: 'approval-signature', subject: source.statement.subject, body },
      keys.service,
    );
    return { digest: signed.digest, record: Buffer.from(signed.bytes).toString() };
  };
  const mismatch = seal();
  assert.throws(() => renderDecision(mismatch, mismatch.digest, key));
  body.manifestDigest = canonicalDigest(body.manifest);
  const staleChallenge = seal();
  assert.throws(() => renderDecision(staleChallenge, staleChallenge.digest, key));
  for (const proof of body.authentication) {
    if (proof.method === 'webauthn') proof.challenge = body.manifestDigest;
    else proof.nonce = body.manifestDigest;
  }
  const special = seal();
  const escaped = renderDecision(special, special.digest, key).html;
  assert.ok(escaped.includes('&lt;img') && escaped.includes('\\u{202e}'));
  assert.doesNotMatch(escaped, /<img|\u202e/);
});

// @req INK-FR-43
test('only an auditor receives the sealed HTML decision, with the original JSON still available', pg, async t => {
  const { service, proof, submit } = await fixture(t);
  const decision = (await submit(proof())) as { digest: string };
  const server = service.server(async req =>
    req.headers.authorization === 'Bearer synthetic-auditor' ? auditor : requester,
  );
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
  });
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const path = 'http://127.0.0.1:' + address.port + '/v1/signatures/' + encodeURIComponent(decision.digest);
  const get = (query: string) => fetch(path + query, { headers: { authorization: 'Bearer synthetic-auditor' } });
  assert.equal((await fetch(path + '?format=html')).status, 403);
  assert.deepEqual(await (await get('')).json(), decision);
  const response = await get('?format=html');
  const copy = renderDecision(decision, decision.digest, key);
  assert.equal(response.status, 200);
  assert.match(response.headers.get('content-type')!, /^text\/html/);
  assert.equal(response.headers.get('content-digest'), copy.contentDigest);
  assert.equal(response.headers.get('content-security-policy'), copy.contentSecurityPolicy);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(await response.text(), copy.html);
  for (const q of ['?format=pdf', '?format=html&format=json', '?format=html&tz=other']) {
    assert.equal((await get(q)).status, 400);
  }
});

// @req INK-FR-43
test('the offline command reproduces an HTML decision and detects changed text or a substituted record', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'ink-decision-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const record = join(dir, 'record.json');
  const pem = join(dir, 'service.pem');
  const copy = join(dir, 'decision.html');
  await writeFile(record, JSON.stringify(retained));
  await writeFile(pem, publicKeyPem(key));
  const run = (...args: string[]) =>
    spawnSync(process.execPath, ['--import', 'tsx', join(root, 'scripts/render-decision.ts'), record, pem, ...args], {
      cwd: root,
      encoding: 'utf8',
      timeout: 5000,
    });
  const generated = run(retained.digest);
  assert.equal(generated.status, 0, generated.stderr);
  assert.equal(generated.stdout, renderDecision(retained, retained.digest, key).html);
  await writeFile(copy, generated.stdout);
  assert.equal(run(retained.digest, '--check', copy).status, 0);
  await writeFile(copy, generated.stdout.replace('Approved for release', 'Approved for another purpose'));
  assert.equal(run(retained.digest, '--check', copy).status, 1);
  const wrong = run(digestOf('wrong digest'));
  assert.equal(wrong.status, 2);
  assert.equal(wrong.stdout, '');
});
