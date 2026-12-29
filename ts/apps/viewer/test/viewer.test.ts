import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { assembleHtml } from '../scripts/build.ts';
import { EvidenceIndex } from '../src/evidence.ts';
import type { EvidenceRecord, Json } from '../src/types.ts';

// @req INK-FR-26 INK-INV-07
test('VIEW-01 inlines only hashed script and style under a network-denying CSP', async () => {
  const template = await readFile(new URL('../src/index.html', import.meta.url), 'utf8');
  const css = 'body { color: black; }';
  const script = 'console.log("Ink");';
  const html = assembleHtml(template, css, script, '<svg xmlns="http://www.w3.org/2000/svg"/>');
  const hash = (content: string) => "'sha256-" + createHash('sha256').update(content).digest('base64') + "'";
  assert.ok(html.includes("default-src 'none'; base-uri 'none'; connect-src 'none'; form-action 'none'"));
  const inlineScript = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
  const inlineStyle = html.match(/<style>([\s\S]*?)<\/style>/)?.[1];
  assert.equal(inlineScript?.trim(), script);
  assert.equal(inlineStyle?.trim(), css);
  assert.ok(html.includes("script-src 'wasm-unsafe-eval' " + hash(inlineScript)));
  assert.ok(html.includes('style-src ' + hash(inlineStyle)));
  assert.match(html, /href="data:image\/svg\+xml;base64,/);
  assert.doesNotMatch(html, /<(?:script\s+|link[^>]*rel="stylesheet")/i);
  assert.throws(() => assembleHtml(template, css, 'a'.repeat(20_000_000), ''), /20 MB/);
});

// @req INK-FR-26
test('traceability links exact requirement versions, referenced reviews and covering approvals', () => {
  const releaseSubject = [{ name: 'Release', digest: { gitCommit: 'release' } }];
  const current = { id: 'REQ-142', version: 2, digest: 'requirement-v2' };
  const prior = { id: 'REQ-142', version: 1, digest: 'requirement-v1' };
  const index = new EvidenceIndex({
    manifestDigest: 'manifest',
    manifest: { predicate: { bindingClasses: ['release-approval'] }, subject: releaseSubject },
    previews: {},
    records: [
      record('change', 'change-record', { requirements: [prior, current] }),
      record('risk', 'risk-classification', { item: current }),
      record(
        'verification',
        'requirement-verification',
        { requirement: current, receipts: ['receipt'] },
        releaseSubject,
      ),
      record('receipt', 'check-receipt', {}),
      record('review', 'review', { scope: ['verification'] }),
      record('unrelated', 'review', { scope: ['missing'] }),
      record('deviation', 'deviation', { affects: [{ sha256: 'requirement-v2' }] }),
      record('approval', 'approval-signature', {
        manifest: { class: 'release-approval', subjects: [{ gitCommit: 'release' }] },
      }),
      record('other', 'approval-signature', {
        manifest: { class: 'release-approval', subjects: [{ gitCommit: 'other' }] },
      }),
    ],
  });
  const [v1, v2] = index.requirements;
  assert.equal(v1.version, '1');
  assert.equal(v1.tests.size, 0);
  assert.equal(v2.version, '2');
  assert.deepEqual(
    [...v2.risks].map(record => record.digest),
    ['risk'],
  );
  assert.deepEqual(
    [...v2.dependencies].map(record => record.digest),
    ['receipt'],
  );
  assert.deepEqual(
    [...v2.reviews].map(record => record.digest),
    ['review'],
  );
  assert.deepEqual(
    [...v2.deviations].map(record => record.digest),
    ['deviation'],
  );
  assert.deepEqual(
    [...v2.approvals].map(record => record.digest),
    ['approval'],
  );
  assert.deepEqual(
    index.releaseApprovals.map(record => record.digest),
    ['approval'],
  );
});

function record(digest: string, kind: string, predicate: Json, subject: Json = []): EvidenceRecord {
  return { digest, kind, statement: { predicate, subject } };
}

// @req INK-FR-40
test('timeline uses UTC instants and then sequence within a trail without sorting the signed inventory', () => {
  const entry = (seq: number, issuedAt: string) =>
    record('record-' + seq, 'deviation', {
      header: { issuedAt, trail: { name: 'quality', seq } },
    });
  const records = [
    entry(3, '2026-01-01T00:00:00.500Z'),
    entry(2, '2026-01-01T00:00:00.5Z'),
    entry(1, '2026-01-01T00:00:00Z'),
  ];
  const index = new EvidenceIndex({ manifestDigest: 'example', manifest: {}, previews: {}, records });
  assert.deepEqual(
    index.history('deviation').map(item => item.sequence),
    [1, 2, 3],
  );
  assert.equal(records[0].digest, 'record-3');
  assert.deepEqual(index.history('periodic-review'), []);
});
