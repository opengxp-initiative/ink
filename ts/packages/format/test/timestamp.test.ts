import { test } from 'node:test';
import assert from 'node:assert/strict';
import { syntheticTsa } from '../../../../tests/timestamp-authority.ts';
import { digestOf } from '@opengxp/kit';
import { rfc3161 } from '../src/rfc3161.ts';

// @req INK-FR-34
test('operator TSA accepts a signed reply only for its own nonce, imprint and CA', async t => {
  const tsa = syntheticTsa(t);
  const { settings } = tsa;
  const signature = Buffer.from('synthetic signature');
  let reply: Buffer | undefined;
  const adapter = rfc3161(settings, async (url, init) => {
    assert.equal(String(url), settings.endpoint);
    assert.equal(init?.redirect, 'error');
    const query = init!.body as Buffer;
    assert.ok(!query.includes(signature));
    reply ??= tsa.reply(query);
    return new Response(new Uint8Array(reply), { headers: { 'content-type': 'application/timestamp-reply' } });
  });
  assert.ok((await adapter.stamp(signature)).byteLength > 100);
  await assert.rejects(async () => adapter.stamp(signature), /verification failed/);
  await assert.rejects(async () => adapter.stamp(Buffer.from('different')), /verification failed/);
  assert.throws(() => rfc3161({ ...settings, expectedRoot: digestOf('incorrect') }));
  assert.throws(() => rfc3161({ ...settings, endpoint: 'http://tsa.example/' }));
});
