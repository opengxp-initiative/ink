import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { publicKeyPem } from '@opengxp/ink-format';
import { sha256Hex } from '@opengxp/kit';
import { keys } from '../../../../scripts/corpus/fixture.ts';
import { signatureRecord, signatureRequest } from '../src/api.ts';
import { fixture, pg, requester, signer } from './fixture.ts';

const root = fileURLToPath(new URL('../../../../', import.meta.url));
const file = join(root, 'testdata/conformance/good/history.ink');
const run = (...args: string[]) =>
  spawnSync(process.execPath, ['--import', 'tsx', 'scripts/file-decision.ts', ...args], {
    cwd: root,
    encoding: 'utf8',
  });
const signatureClass = 'release-approval';

async function prepare(t: TestContext) {
  const dir = await mkdtemp(join(tmpdir(), 'ink-decision-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, 'request.json');
  const args = ['request', file, requester.system, requester.id, signatureClass, 'Review the frozen export', path];
  const result = run(...args);
  assert.equal(result.status, 0, result.stderr);
  return { dir, path, args, request: JSON.parse(await readFile(path, 'utf8')) };
}

// @req INK-FR-23
test('prepare only a digest request without disclosing the path or choosing a meaning', async t => {
  const { dir, path, args, request } = await prepare(t);
  const sha256 = sha256Hex(await readFile(file));
  assert.deepEqual(request.subjects, [{ sha256 }]);
  assert.deepEqual(request.requester, { system: requester.system, userId: requester.id });
  assert.equal(request.meaning, undefined);
  assert.ok(!JSON.stringify(request).includes(file));
  assert.equal(run(...args.slice(0, -2), 'Replacement', path).status, 1);
  assert.deepEqual(JSON.parse(await readFile(path, 'utf8')), request);
  const empty = join(dir, 'empty');
  await writeFile(empty, '');
  assert.equal(run('request', empty, ...args.slice(2, -1), path + '.new').status, 1);
});

// @req INK-FR-23 INK-FR-29
test('match a separate service decision to one frozen file, request, class and meaning', pg, async t => {
  const { dir, request } = await prepare(t);
  const f = await fixture(t);
  const { id } = signatureRequest.parse(await f.post(requester, 'signature-requests', request));
  const path = 'signature-requests/' + id;
  await f.fresh(path);
  const signed = signatureRecord.parse(await f.post(signer, path + '/signatures', f.proof()));
  const record = join(dir, 'record.json');
  const key = join(dir, 'key.pem');
  await writeFile(record, JSON.stringify(signed));
  await writeFile(key, publicKeyPem(keys.service.publicKey));
  const args = ['check', file, record, key, signed.digest, id, signatureClass, 'Approved'];
  const result = run(...args);
  assert.equal(result.status, 0, result.stderr);
  const altered = join(dir, 'changed.ink');
  await writeFile(altered, Buffer.concat([await readFile(file), Buffer.from([0])]));
  for (const [index, value] of [
    [1, altered],
    [4, 'sha256:' + '0'.repeat(64)],
    [5, 'other'],
    [6, 'review'],
    [7, 'Rejected'],
  ] as const)
    assert.equal(run(...args.map((arg, i) => (i === index ? value : arg))).status, 1);
  await writeFile(key, publicKeyPem(keys.attacker.publicKey));
  assert.equal(run(...args).status, 1);
});
