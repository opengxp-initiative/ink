import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import fc from 'fast-check';
import { canonicalDigest, canonicalJson, digestOf } from '@opengxp/kit';
import {
  createAnchor,
  createRecord,
  Emitter,
  envelopeBytes,
  GENESIS,
  pae,
  predicateName,
  predicateSchemas,
  predicateType,
  readBundle,
  RECORD_PREDICATES,
  schemaId,
  sealBundle,
  signerFromSeed,
  STRUCTURAL_PREDICATES,
  verifyEnvelope,
  type Signer,
} from '@opengxp/ink-format';
import { paperExample, PAPER } from '../../../../scripts/corpus/vectors.ts';

const seed = (name: string) => new Uint8Array(createHash('sha256').update(name).digest());
const signer = signerFromSeed(seed('format-test'));
const policy = { id: 'p', version: '1', digest: digestOf('policy') };
const schemaFile = (name: string) => new URL(`../../../../schemas/v0.1/${name}.json`, import.meta.url);

// @req INK-FR-03
test('the registry holds twelve record and five structural predicates, each with a generated JSON Schema', () => {
  assert.equal(RECORD_PREDICATES.length, 12);
  assert.ok(RECORD_PREDICATES.includes('change-record') && RECORD_PREDICATES.includes('proposal'));
  assert.deepEqual(Object.keys(predicateSchemas).sort(), [...RECORD_PREDICATES, ...STRUCTURAL_PREDICATES].sort());
  for (const name of Object.keys(predicateSchemas)) {
    const schema = JSON.parse(readFileSync(schemaFile(name), 'utf8'));
    assert.equal(schema.$id, schemaId(name));
    assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
    assert.ok(schema.required.includes('header'), `${name} requires header`);
  }
  assert.equal(predicateName(predicateType('review')), 'review');
  assert.equal(predicateName(predicateType('review').replace('v0.1', 'v0.2')), undefined);
});

// @req INK-FR-03 INK-INV-04
test('the producer refuses unknown members, wrong keys and values outside the v0.1 schema', () => {
  const emitter = new Emitter({
    system: 's',
    issuer: { kind: 'controller', id: 'c' },
    signer,
    trail: { name: 't' },
    policy,
  });
  const body = {
    reviewer: { kind: 'agent' as const, config: digestOf('cfg') },
    scope: [digestOf('x')],
    outcome: 'approved' as const,
    findings: [],
  };
  const subject = [{ name: 'thing', digest: { sha256: '00'.repeat(32) } }];
  assert.throws(() =>
    emitter.emit('review', { ...body, extra: 1 } as never, { subject, issuedAt: '2026-11-03T10:00:00Z' }),
  );
  assert.throws(() =>
    emitter.emit('review', { ...body, outcome: 'maybe' } as never, { subject, issuedAt: '2026-11-03T10:00:00Z' }),
  );
  assert.throws(() => emitter.emit('review', body, { subject, issuedAt: '2026-02-30T10:00:00Z' }), /calendar day/);
  const other = signerFromSeed(seed('other'));
  const header = {
    recordId: 'ink:x',
    system: 's',
    issuedAt: '2026-11-03T10:00:00Z',
    issuer: { kind: 'controller' as const, id: 'c', keyId: other.keyId },
    trail: { name: 't', seq: 1, prev: GENESIS },
    policy,
  };
  assert.throws(
    () => createRecord({ predicate: 'review', subject, body: { header, ...body } }, signer),
    /not the signing key/,
  );
});

// @req INK-FR-04 INK-FR-05 INK-FR-22
test('the signed example of whitepaper Appendix A.6 reproduces byte for byte', () => {
  const record = paperExample();
  assert.equal(record.envelope.signatures[0].keyid, PAPER.keyId);
  assert.equal(record.envelope.signatures[0].sig, PAPER.signature);
  assert.equal(digestOf(Buffer.from(record.envelope.payload, 'base64')), PAPER.payloadDigest);
  assert.equal(record.digest, PAPER.recordDigest);
  assert.equal(record.path, `records/sha256-${PAPER.recordDigest.slice(7)}.dsse.json`);
});

// @req INK-FR-04
test('DSSE: PAE follows the specification, envelopes are canonical and every byte is covered', () => {
  assert.equal(
    new TextDecoder().decode(pae('http://example.com/HelloWorld', new TextEncoder().encode('hello world'))),
    'DSSEv1 29 http://example.com/HelloWorld 11 hello world',
  );
  const record = paperExample();
  assert.equal(new TextDecoder().decode(record.bytes), canonicalJson(record.envelope));
  const keys = new Map([
    [
      record.envelope.signatures[0].keyid,
      signerFromSeed(new Uint8Array(createHash('sha256').update(PAPER.seedText).digest())).publicKey,
    ],
  ]);
  assert.ok(verifyEnvelope(record.envelope, keys));
  fc.assert(
    fc.property(fc.nat(), fc.integer({ min: 1, max: 255 }), (at, flip) => {
      const payload = Buffer.from(record.envelope.payload, 'base64');
      payload[at % payload.length] ^= flip;
      return !verifyEnvelope({ ...record.envelope, payload: payload.toString('base64') }, keys);
    }),
    { numRuns: 200 },
  );
});

// @req INK-FR-06
test('an emitter fills the header and links each record to the digest of the previous stored envelope', () => {
  const emitter = new Emitter({
    system: 's',
    issuer: { kind: 'controller', id: 'c' },
    signer,
    trail: { name: 'jig/s' },
    policy,
  });
  const subject = [{ name: 'thing', digest: { sha256: '00'.repeat(32) } }];
  const body = {
    reviewer: { kind: 'agent' as const, config: digestOf('cfg') },
    scope: [digestOf('x')],
    outcome: 'approved' as const,
    findings: [],
  };
  const first = emitter.emit('review', body, { subject, issuedAt: '2026-11-03T10:00:00Z' });
  const second = emitter.emit('review', body, { subject, issuedAt: '2026-11-03T11:00:00Z' });
  const header = (r: typeof first) =>
    (r.statement.predicate as { header: { trail: { seq: number; prev: string }; recordId: string } }).header;
  assert.deepEqual([header(first).trail.seq, header(first).trail.prev], [1, GENESIS]);
  assert.deepEqual([header(second).trail.seq, header(second).trail.prev], [2, first.digest]);
  assert.equal(header(second).recordId, 'ink:s/jig/s/2');
  assert.deepEqual(emitter.head, { name: 'jig/s', seq: 2, digest: second.digest });
});

// @req INK-FR-07 INK-FR-08
test('a sealed bundle is deterministic, lists every entry and refuses records that name missing content', async () => {
  const { input, log } = await smallBundle(signer);
  const a = sealBundle(input);
  const b = sealBundle(input);
  assert.deepEqual(Buffer.from(a.bytes), Buffer.from(b.bytes));
  const entries = readBundle(a.bytes);
  assert.deepEqual([...entries.keys()], [...entries.keys()].sort());
  const manifest = JSON.parse(
    Buffer.from(JSON.parse(new TextDecoder().decode(entries.get('manifest.dsse.json')!)).payload, 'base64').toString(),
  );
  const listed = ['records', 'policies', 'contents', 'anchors', 'trust'].flatMap(k =>
    manifest.predicate[k].map((e: { path: string }) => e.path),
  );
  assert.deepEqual(listed.sort(), [...entries.keys()].filter(p => p !== 'manifest.dsse.json').sort());
  const anchor = JSON.parse(new TextDecoder().decode(entries.get('anchors/0001.sigstore.json')!));
  assert.equal(anchor.mediaType, 'application/vnd.dev.sigstore.bundle.v0.3+json');
  assert.equal(anchor.verificationMaterial.timestampVerificationData.rfc3161Timestamps.length, 1);
  assert.throws(
    () => sealBundle({ ...input, contents: input.contents.filter(c => c.bytes !== log) }),
    /not in the bundle/,
  );
});

// @req INK-FR-07 INK-FR-11
test('duplicate inputs produce one manifest entry and conflicting metadata is refused', async () => {
  const { input, log } = await smallBundle(signer);
  const repeated = sealBundle({
    ...input,
    contents: [...input.contents, { bytes: log.slice() }],
    records: [...input.records, ...input.records],
    policies: [...input.policies, ...input.policies],
    anchors: [...input.anchors, ...input.anchors],
    authorizations: [...input.authorizations, ...input.authorizations],
  });
  assert.equal(digestOf(repeated.bytes), digestOf(sealBundle(input).bytes));
  assert.throws(
    () =>
      sealBundle({
        ...input,
        contents: [
          { bytes: log, mediaType: 'text/plain' },
          { bytes: log, mediaType: 'application/json' },
        ],
      }),
    /conflicting metadata/,
  );
});

// @req INK-FR-03 INK-FR-07
test('only signed envelopes use the DSSE filename suffix in a bundle manifest', async () => {
  const { input } = await smallBundle(signer);
  const body = predicateSchemas.bundle.parse(sealBundle(input).manifest.statement.predicate);
  for (const list of ['records', 'policies', 'contents', 'trust'] as const) {
    const changed = structuredClone(body);
    const entry = changed[list].find(item => item.path.includes('sha256-'))!;
    entry.path = list === 'contents' ? entry.path + '.dsse.json' : entry.path.replace('.dsse.json', '');
    assert.equal(predicateSchemas.bundle.safeParse(changed).success, false, list);
  }
});

// @req INK-FR-22 INK-FR-19
test(
  'cross-language: a fresh bundle from the TypeScript producer verifies with the Rust gxp-ink; a flipped byte fails',
  { skip: !existsSync(gxpInk()) && 'gxp-ink is not built (cargo build in rust/)' },
  async () => {
    const { spawnSync } = await import('node:child_process');
    const { mkdtempSync, writeFileSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const fresh = signerFromSeed(new Uint8Array(randomBytes(32)));
    const { input, root } = await smallBundle(fresh, false);
    const dir = mkdtempSync(join(tmpdir(), 'ink-cross-'));
    const bundle = sealBundle({ ...input, contents: [...input.contents, ...input.contents] }).bytes;
    writeFileSync(join(dir, 'root.pem'), root);
    const run = (bytes: Uint8Array) => {
      writeFileSync(join(dir, 'b.ink'), bytes);
      const out = spawnSync(gxpInk(), ['verify', join(dir, 'b.ink'), '--trust-root', join(dir, 'root.pem'), '--json'], {
        encoding: 'utf8',
      });
      const report = JSON.parse(out.stdout);
      return {
        status: out.status,
        codes: report.checks.flatMap((c: { findings: { code: string }[] }) => c.findings.map(f => f.code)),
      };
    };
    const ok = run(bundle);
    assert.equal(ok.status, 3, 'no timestamp authority: times are claimed only');
    assert.deepEqual([...new Set(ok.codes)], ['TM-CLAIMED']);
    const entries = readBundle(bundle);
    const content = [...entries.keys()].find(p => p.startsWith('content/'))!;
    const tampered = new Uint8Array(entries.get(content)!);
    tampered[0] ^= 1;
    entries.set(content, tampered);
    const { zipEntries } = await import('@opengxp/ink-format');
    const bad = run(zipEntries(entries));
    assert.equal(bad.status, 1);
    assert.ok(bad.codes.includes('I-DIGEST'), bad.codes.join(','));
  },
);

function gxpInk() {
  return process.env.INK_GXP_BIN ?? new URL('../../../../rust/target/debug/gxp-ink', import.meta.url).pathname;
}

/** A one-trail bundle: root authorizes the emitter, the emitter signs a review over a content file and anchors it. */
async function smallBundle(emitterKey: Signer, stamp = true) {
  const root = signerFromSeed(new Uint8Array(randomBytes(32)));
  const qa = emitterKey;
  const log = new TextEncoder().encode(`log ${randomBytes(4).toString('hex')}`);
  const auth = createRecord(
    {
      predicate: 'authorization',
      subject: [
        {
          name: `key:${emitterKey.keyId}`,
          digest: {
            sha256: createHash('sha256').update(Buffer.from(emitterKey.publicKeySpki, 'base64')).digest('hex'),
          },
        },
      ],
      body: {
        header: {
          recordId: 'ink:auth/1',
          system: 's',
          issuedAt: '2026-11-01T00:00:00Z',
          issuer: { kind: 'authority', id: 'root', keyId: root.keyId },
        },
        subject: { kind: 'key', keyId: emitterKey.keyId, algorithm: 'ed25519', publicKey: emitterKey.publicKeySpki },
        holder: { kind: 'controller', id: 'c' },
        grants: { predicates: ['review', 'policy', 'bundle', 'anchor'] },
        validFrom: '2026-11-01T00:00:00Z',
      },
    },
    root,
  );
  const pol = createRecord(
    {
      predicate: 'policy',
      subject: [{ name: 'policy:p@1', digest: { sha256: '11'.repeat(32) } }],
      body: {
        header: {
          recordId: 'ink:policy/p/1',
          system: 's',
          issuedAt: '2026-11-01T00:00:00Z',
          issuer: { kind: 'person', id: 'qa', keyId: qa.keyId },
        },
        id: 'p',
        version: '1',
        meanings: ['Approved'],
        signatureClasses: [],
        rules: [{ id: 'review', rule: 'require', params: { kind: 'review' } }],
      },
    },
    qa,
  );
  const policyRef = { id: 'p', version: '1', digest: pol.digest };
  const emitter = new Emitter({
    system: 's',
    issuer: { kind: 'controller', id: 'c' },
    signer: emitterKey,
    trail: { name: 'c/s' },
    policy: policyRef,
  });
  const subject = [{ name: 'git+https://example/repo', digest: { gitCommit: 'ab'.repeat(20) } }];
  const review = emitter.emit(
    'review',
    { reviewer: { kind: 'agent', config: digestOf(log) }, scope: [digestOf(log)], outcome: 'approved', findings: [] },
    { subject, issuedAt: '2026-11-03T10:00:00Z' },
  );
  const anchor = await createAnchor({
    trail: { name: 'c/s', seq: 1, head: review.digest },
    anchoredAt: '2026-11-03T11:00:00Z',
    signer: emitterKey,
    index: 1,
    tsa: stamp ? sig => new Uint8Array(createHash('sha256').update(sig).digest()) : undefined,
  });
  const pem = root.publicKey.export({ format: 'pem', type: 'spki' }).toString();
  const input = {
    system: 's',
    subject,
    policy: policyRef,
    bindingClasses: [],
    records: [review],
    policies: [pol],
    authorizations: [auth],
    contents: [{ bytes: log }],
    anchors: [anchor],
    rootPublicKeyPem: pem,
    producer: { name: 'test', version: '0' },
    header: {
      recordId: 'ink:bundle/1',
      issuedAt: '2026-11-03T12:00:00Z',
      issuer: { kind: 'controller' as const, id: 'c' },
    },
    signer: emitterKey,
  };
  void canonicalDigest;
  void envelopeBytes;
  return { input, log, root: pem };
}
