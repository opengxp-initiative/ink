import { canonicalJson, digestOf, hexOf } from '@opengxp/kit';
import { reviewHistory } from './history.ts';
import {
  createAnchor,
  createRecord,
  envelopeBytes,
  predicateType,
  sealBundle,
  signEnvelope,
  zipEntries,
  type BundleInput,
  type Predicate,
  type Signer,
  type TimestampAuthority,
} from '@opengxp/ink-format';
import {
  buildFixture,
  keys,
  OTHER_COMMIT,
  releaseSubject,
  rootPem,
  SYSTEM,
  T,
  type Fixture,
  type Options,
} from './fixture.ts';

/**
 * The conformance corpus (spec/ink-format.md section 12): one known-good release bundle and known-bad variants, each
 * with one labelled defect and the Appendix G code the verifier must report for it. Collateral findings are allowed;
 * the expected code and the expected result are not negotiable.
 */
export type Case = {
  file: string;
  description: string;
  root: 'pem' | 'fingerprint';
  result: 'PASS' | 'FAIL' | 'INDETERMINATE';
  code?: string;
  bytes: Uint8Array;
};

type Entries = Map<string, Uint8Array>;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function bundleInput(fx: Fixture, extra: Partial<BundleInput> = {}): BundleInput {
  return {
    system: SYSTEM,
    release: { id: 'lims', version: '2.4.0' },
    policy: fx.policyRef,
    subject: releaseSubject,
    records: fx.records,
    policies: fx.policies,
    authorizations: fx.authorizations,
    contents: fx.contents.map(bytes => ({ bytes })),
    anchors: fx.anchors,
    rootPublicKeyPem: rootPem(),
    trustedRoot: fx.trustedRoot,
    bindingClasses: ['release-approval'],
    producer: { name: 'ink-corpus', version: '0.1.0' },
    header: {
      recordId: 'ink:lims/bundle/2.4.0',
      issuedAt: T.sealed,
      issuer: { kind: 'controller', id: 'jig-controller@cfg-17' },
    },
    signer: keys.jig,
    ...extra,
  };
}

/** A new manifest over whatever entries are present now, signed by the Jig controller (an attacker holding it). */
export function reseal(entries: Entries, fx: Fixture): Uint8Array {
  const out = new Map([...entries].filter(([path]) => path !== 'manifest.dsse.json'));
  const list = (prefix: string) => [...out.keys()].filter(p => p.startsWith(prefix)).sort();
  const listed = (prefix: string) => list(prefix).map(path => ({ path, digest: digestOf(out.get(path)!) }));
  const body = {
    header: {
      recordId: 'ink:lims/bundle/2.4.0',
      system: SYSTEM,
      issuedAt: T.sealed,
      issuer: { kind: 'controller' as const, id: 'jig-controller@cfg-17', keyId: keys.jig.keyId },
    },
    system: SYSTEM,
    release: { id: 'lims', version: '2.4.0' },
    policy: fx.policyRef,
    records: list('records/').map(path => ({
      path,
      digest: digestOf(out.get(path)!),
      predicateType: typeOf(out.get(path)!),
    })),
    policies: listed('policy/'),
    contents: listed('content/'),
    anchors: listed('anchors/'),
    trust: listed('trust/'),
    bindingClasses: ['release-approval'],
    producer: { name: 'ink-corpus', version: '0.1.0' },
  };
  const manifest = createRecord({ predicate: 'bundle', subject: releaseSubject, body: body as never }, keys.jig);
  out.set(manifest.path, manifest.bytes);
  return zipEntries(out);
}

function typeOf(envelope: Uint8Array): string {
  try {
    const payload = JSON.parse(Buffer.from(JSON.parse(decoder.decode(envelope)).payload, 'base64').toString());
    return typeof payload.predicateType === 'string' && /^https?:\/\//.test(payload.predicateType)
      ? payload.predicateType
      : 'https://invalid.example/';
  } catch {
    return 'https://invalid.example/';
  }
}

/** A record signed as given, bypassing the producer's validation: how a faulty or hostile producer writes one. */
export function rawRecord(
  statement: object,
  signer: Signer,
  how: { payload?: 'canonical' | 'pretty'; envelope?: 'canonical' | 'pretty' } = {},
) {
  const payload = how.payload === 'pretty' ? JSON.stringify(statement, null, 1) : canonicalJson(statement);
  const envelope = signEnvelope(encoder.encode(payload), [signer]);
  const bytes = how.envelope === 'pretty' ? encoder.encode(JSON.stringify(envelope, null, 1)) : envelopeBytes(envelope);
  return { path: `records/sha256-${hexOf(digestOf(bytes))}.dsse.json`, bytes, digest: digestOf(bytes) };
}

/** Seq 5 of the Jig trail: a copy of the review record with a new header, for the defects of appended records. */
function nextJig(fx: Fixture, change: (statement: Record<string, any>) => void = () => {}) {
  const statement = structuredClone(fx.jig[3].statement) as Record<string, any>;
  statement.predicate.header = {
    ...statement.predicate.header,
    recordId: 'ink:lims/jig/lims/5',
    issuedAt: '2027-01-01T00:00:00Z',
    trail: { name: 'jig/lims', seq: 5, prev: fx.jig[3].digest },
  };
  change(statement);
  return statement;
}

const with_ = (entries: Entries, ...items: { path: string; bytes: Uint8Array }[]) => {
  const out = new Map(entries);
  for (const i of items) out.set(i.path, i.bytes);
  return out;
};
const without = (entries: Entries, test: (path: string) => boolean) => new Map([...entries].filter(([p]) => !test(p)));

export async function buildCases(tsa: TimestampAuthority, chain: Uint8Array[]): Promise<Case[]> {
  const make = (options: Options = {}) => buildFixture(tsa, chain, options);
  const fx = await make();
  const good = sealBundle(bundleInput(fx));
  const entries = good.entries;
  const log = [...entries.keys()].find(
    p => p.startsWith('content/') && decoder.decode(entries.get(p)!).startsWith('AT-142-03'),
  )!;
  const cases: Case[] = [];
  const add = (
    file: string,
    result: Case['result'],
    code: string | undefined,
    description: string,
    bytes: Uint8Array,
    root: Case['root'] = 'pem',
  ) => cases.push({ file, description, root, result, code, bytes });
  const variant = async (options: Options, extra: (f: Fixture) => Partial<BundleInput> = () => ({})) => {
    const f = await make(options);
    return sealBundle(bundleInput(f, extra(f))).bytes;
  };

  add(
    'good/release.ink',
    'PASS',
    undefined,
    'Known-good release bundle: two issuer trails, a supplier trail under cross-authorization, three timestamped anchors.',
    good.bytes,
  );
  add(
    'good/release.ink',
    'PASS',
    undefined,
    'The same bundle checked with the root fingerprint and the bundled trust/root.pem.',
    good.bytes,
    'fingerprint',
  );
  add(
    'good/history.ink',
    'PASS',
    undefined,
    'A closed deviation, qualification checks and a periodic review with a retained finding.',
    sealBundle(await reviewHistory(bundleInput(fx), fx.policyRef, tsa)).bytes,
  );
  add(
    'good/non-release.ink',
    'PASS',
    undefined,
    'A non-release export includes an approval in its history but declares no binding signature class.',
    await variant({}, () => ({ release: undefined, bindingClasses: [] })),
  );
  add(
    'good/unknown-entry.ink',
    'PASS',
    'B-UNKNOWN',
    'An extra top-level file the manifest does not list is reported as a warning and not interpreted.',
    zipEntries(with_(entries, { path: 'notes.txt', bytes: encoder.encode('hello') })),
  );
  add(
    'good/qes-attached.ink',
    'PASS',
    'S-QES-ATTACHED',
    'A qualified signature attached to the release signature is reported as attached, not validated.',
    await variant({ qualified: true }),
  );

  // G1 Bundle
  add(
    'bad/B-READ/truncated-bundle.ink',
    'FAIL',
    'B-READ',
    'The bundle is cut off half way.',
    good.bytes.slice(0, Math.floor(good.bytes.length / 2)),
  );
  add(
    'bad/B-LIMIT/deflate-bomb.ink',
    'FAIL',
    'B-LIMIT',
    'A content entry inflates to 80 MiB, beyond the 64 MiB entry limit.',
    zipEntries(with_(entries, { path: `content/sha256-${'0'.repeat(64)}`, bytes: new Uint8Array(80 << 20) })),
  );
  add(
    'bad/B-PATH/path-traversal.ink',
    'FAIL',
    'B-PATH',
    'An entry named ../escape.txt tries to leave the archive.',
    zipEntries(with_(entries, { path: '../escape.txt', bytes: encoder.encode('x') })),
  );
  add(
    'bad/B-SCHEMA/missing-manifest.ink',
    'FAIL',
    'B-SCHEMA',
    'manifest.dsse.json is absent.',
    zipEntries(without(entries, p => p === 'manifest.dsse.json')),
  );
  add(
    'bad/B-SCHEMA/unknown-predicate-version.ink',
    'FAIL',
    'B-SCHEMA',
    'A validly signed record uses review/v0.2, which v0.1 does not define.',
    reseal(
      with_(
        entries,
        rawRecord(
          nextJig(fx, s => (s.predicateType = predicateType('review').replace('/v0.1', '/v0.2'))),
          keys.jig,
        ),
      ),
      fx,
    ),
  );
  add(
    'bad/B-SCHEMA/non-canonical-envelope.ink',
    'FAIL',
    'B-SCHEMA',
    'A record envelope is stored pretty-printed, so it has more than one byte form.',
    reseal(with_(entries, rawRecord(nextJig(fx), keys.jig, { envelope: 'pretty' })), fx),
  );
  const changedManifest = (change: (body: Predicate<'bundle'>) => void) => {
    const statement = structuredClone(good.manifest.statement);
    change(statement.predicate as Predicate<'bundle'>);
    return { path: good.manifest.path, bytes: rawRecord(statement, keys.jig).bytes };
  };
  add(
    'bad/B-SCHEMA/duplicate-anchor.ink',
    'FAIL',
    'B-SCHEMA',
    'The manifest lists a single anchor twice.',
    zipEntries(
      with_(
        entries,
        changedManifest(b => b.anchors.push(b.anchors[0])),
      ),
    ),
  );
  add(
    'bad/B-SCHEMA/misplaced-duplicates.ink',
    'FAIL',
    'B-SCHEMA',
    'The manifest also lists every anchor under policies. Ambiguous entries cannot establish time.',
    zipEntries(
      with_(
        entries,
        changedManifest(b => b.policies.push(...b.anchors)),
      ),
    ),
  );
  add(
    'bad/B-SCHEMA/content-suffix.ink',
    'FAIL',
    'B-SCHEMA',
    'The manifest and ZIP give a content file the suffix reserved for DSSE envelopes.',
    zipEntries(
      with_(
        without(entries, p => p === log),
        changedManifest(b => (b.contents.find(c => c.path === log)!.path += '.dsse.json')),
        { path: log + '.dsse.json', bytes: entries.get(log)! },
      ),
    ),
  );
  add(
    'bad/B-SCHEMA/mislabeled-record.ink',
    'FAIL',
    'B-SCHEMA',
    'The manifest names another predicate type for a correctly signed record.',
    zipEntries(
      with_(
        entries,
        changedManifest(b => (b.records[0].predicateType = predicateType('periodic-review'))),
      ),
    ),
  );

  // G2 Trust
  add(
    'bad/T-ROOT/foreign-root.ink',
    'FAIL',
    'T-ROOT',
    'Every authorization is signed by a key that does not chain to the supplied root.',
    await variant({ authority: keys.attacker }),
  );
  add(
    'bad/T-SELF-ROOTED/self-rooted.ink',
    'FAIL',
    'T-SELF-ROOTED',
    'The bundle carries its own root and authorizations signed by it.',
    await variant({ authority: keys.attacker }, () => ({
      rootPublicKeyPem: keys.attacker.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
    })),
  );
  add(
    'bad/T-SELF-ROOTED/fingerprint-mismatch.ink',
    'FAIL',
    'T-SELF-ROOTED',
    'The auditor supplies the real root fingerprint; the bundle offers another root.',
    await variant({ authority: keys.attacker }, () => ({
      rootPublicKeyPem: keys.attacker.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
    })),
    'fingerprint',
  );
  add(
    'bad/T-UNVOUCHED/wrong-key.ink',
    'FAIL',
    'T-UNVOUCHED',
    'A record is signed by a key no authorization vouches for.',
    reseal(
      with_(
        entries,
        rawRecord(
          nextJig(fx, s => (s.predicate.header.issuer.keyId = keys.attacker.keyId)),
          keys.attacker,
        ),
      ),
      fx,
    ),
  );
  add(
    'bad/T-UNVOUCHED/unvouched-tsa.ink',
    'FAIL',
    'T-UNVOUCHED',
    'Anchors carry timestamps, but no authorization vouches for the TSA trusted root.',
    await variant({ unvouchedTsa: true }),
  );
  add(
    'bad/T-INTERVAL/expired-authorization.ink',
    'FAIL',
    'T-INTERVAL',
    "The Jig controller's authorization ended before most of its records were issued.",
    await variant({ jigValidUntil: '2026-11-03T12:00:00Z' }),
  );

  // G3 Integrity
  const manifestEnvelope = JSON.parse(decoder.decode(entries.get('manifest.dsse.json')!));
  manifestEnvelope.signatures[0].sig = Buffer.from(keys.jig.sign(encoder.encode('something else'))).toString('base64');
  add(
    'bad/I-MANIFEST/manifest-signature.ink',
    'FAIL',
    'I-MANIFEST',
    "The manifest's signature does not verify.",
    zipEntries(with_(entries, { path: 'manifest.dsse.json', bytes: encoder.encode(canonicalJson(manifestEnvelope)) })),
  );
  const tampered = new Uint8Array(entries.get(log)!);
  tampered[0] ^= 0x01;
  add(
    'bad/I-DIGEST/tampered-byte.ink',
    'FAIL',
    'I-DIGEST',
    'One byte of a test log is changed inside the bundle.',
    zipEntries(with_(entries, { path: log, bytes: tampered })),
  );
  add(
    'bad/I-SIGNATURE/tampered-record.ink',
    'FAIL',
    'I-SIGNATURE',
    'A review outcome is edited after signing; the attacker re-seals the manifest with the bundle key.',
    tamperedRecord(fx, entries),
  );
  add(
    'bad/I-SIGNATURE/issuer-not-signer.ink',
    'FAIL',
    'I-SIGNATURE',
    "The header names the signature service's key; the Jig controller signed.",
    reseal(
      with_(
        entries,
        rawRecord(
          nextJig(fx, s => (s.predicate.header.issuer.keyId = keys.service.keyId)),
          keys.jig,
        ),
      ),
      fx,
    ),
  );
  add(
    'bad/I-DANGLING/missing-attachment.ink',
    'FAIL',
    'I-DANGLING',
    'A test log the manifest lists is removed from the bundle.',
    zipEntries(without(entries, p => p === log)),
  );
  add(
    'bad/I-DANGLING/dangling-reference.ink',
    'FAIL',
    'I-DANGLING',
    'A test log is removed and the manifest re-sealed; the record still names it.',
    reseal(
      without(entries, p => p === log),
      fx,
    ),
  );
  add(
    'bad/I-DANGLING/unlisted-log.ink',
    'FAIL',
    'I-DANGLING',
    'An unlisted log outside the content layout cannot resolve a signed record reference.',
    zipEntries(
      with_(
        without(entries, p => p === log),
        changedManifest(b => (b.contents = b.contents.filter(c => c.path !== log))),
        { path: 'content/extra.log', bytes: entries.get(log)! },
      ),
    ),
  );
  add(
    'bad/I-NONCANONICAL/reordered-keys.ink',
    'INDETERMINATE',
    'I-NONCANONICAL',
    'A record payload is signed in insertion order with whitespace instead of RFC 8785 (warning; the record is also unanchored).',
    reseal(with_(entries, rawRecord(nextJig(fx), keys.jig, { payload: 'pretty' })), fx),
  );

  // G4 Time
  add(
    'bad/TM-ANCHOR/replayed-token.ink',
    'FAIL',
    'TM-ANCHOR',
    "An anchor carries another anchor's RFC 3161 token.",
    reseal(swapToken(entries), fx),
  );
  add(
    'bad/TM-REPLAY/replayed-anchor.ink',
    'FAIL',
    'TM-REPLAY',
    'The Jig anchor is replaced by a genuine anchor of another release of the same trail.',
    reseal(await replayedAnchor(make, entries), fx),
  );
  add(
    'bad/TM-ORDER/forward-dated-record.ink',
    'FAIL',
    'TM-ORDER',
    'A review claims a time after the anchor that proves it existed.',
    await variant({ reviewAt: '2027-01-15T10:00:00Z' }),
  );
  add(
    'bad/TM-ORDER/backdated-record.ink',
    'FAIL',
    'TM-ORDER',
    'A review claims a time before the record it follows in its trail.',
    await variant({ reviewAt: '2026-11-02T10:00:00Z' }),
  );
  add(
    'bad/TM-CLAIMED/unanchored.ink',
    'INDETERMINATE',
    'TM-CLAIMED',
    'All anchors are removed; every record time is claimed only.',
    reseal(
      without(entries, p => p.startsWith('anchors/')),
      fx,
    ),
  );
  const unstamped = sealBundle(bundleInput(fx, { anchors: [] }));
  add(
    'bad/TM-CLAIMED/unknown-anchors.ink',
    'INDETERMINATE',
    'TM-CLAIMED',
    'Unlisted files outside the anchor layout cannot establish record times.',
    zipEntries(with_(unstamped.entries, ...fx.anchors.map(a => ({ path: a.path + '.bak', bytes: a.bytes })))),
  );
  add(
    'bad/I-DANGLING/unlisted-anchors.ink',
    'FAIL',
    'I-DANGLING',
    'Unlisted files at canonical anchor paths fail integrity and cannot establish record times.',
    zipEntries(with_(unstamped.entries, ...fx.anchors)),
  );

  // G5 Authority
  add(
    'bad/A-KIND/anchor-system.ink',
    'FAIL',
    'A-KIND',
    'The anchor signer is authorized to anchor only another system.',
    await variant({ wrongAnchorSystem: true }),
  );
  add(
    'bad/A-KIND/outside-cross-authorization.ink',
    'FAIL',
    'A-KIND',
    "The supplier's root grants its controller only `review`, outside the cross-authorization's scope, so its check-receipt is unauthorized.",
    await variant({ supplierPredicate: 'review' }),
  );
  add(
    'bad/A-KIND/policy-by-emitter-key.ink',
    'FAIL',
    'A-KIND',
    'A weaker policy is signed with the Jig controller key instead of the policy key.',
    reseal(with_(entries, emitterPolicy()), fx),
  );

  // G6 Chains
  add(
    'bad/CH-GAP/missing-record.ink',
    'FAIL',
    'CH-GAP',
    'Seq 2 of the Jig trail is removed and the manifest re-sealed.',
    reseal(
      without(entries, p => p === fx.jig[1].path),
      fx,
    ),
  );
  add(
    'bad/CH-GAP/broken-link.ink',
    'FAIL',
    'CH-GAP',
    'Seq 5 names a prev that is not the digest of seq 4.',
    reseal(
      with_(
        entries,
        rawRecord(
          nextJig(fx, s => (s.predicate.header.trail.prev = fx.jig[1].digest)),
          keys.jig,
        ),
      ),
      fx,
    ),
  );
  add(
    'bad/CH-FORK/fork.ink',
    'FAIL',
    'CH-FORK',
    'A second, different record claims seq 4 of the Jig trail.',
    reseal(
      with_(
        entries,
        rawRecord(
          nextJig(fx, s => {
            s.predicate.header.trail = { name: 'jig/lims', seq: 4, prev: fx.jig[2].digest };
            s.predicate.outcome = 'rejected';
          }),
          keys.jig,
        ),
      ),
      fx,
    ),
  );
  add(
    'bad/CH-REWRITE/two-heads.ink',
    'FAIL',
    'CH-REWRITE',
    'Two anchors fix different heads for seq 4 of the Jig trail.',
    reseal(await twoHeads(make, entries), fx),
  );

  // G7 Signatures
  add(
    'bad/S-MANIFEST/manifest-digest.ink',
    'FAIL',
    'S-MANIFEST',
    'The recorded manifest digest is not the digest of the manifest.',
    await variant({ manifestDigest: digestOf('another manifest') }),
  );
  add(
    'bad/S-AUTHN/missing-idp-evidence.ink',
    'FAIL',
    'S-AUTHN',
    'A default-mode signature carries the passkey assertion only.',
    await variant({ dropIdpEvidence: true }),
  );
  add(
    'bad/S-MODE/passkey-only-not-allowed.ink',
    'FAIL',
    'S-MODE',
    'A release approval uses passkey-only, which the policy has not opened for this class.',
    await variant({ authMode: 'passkey' }),
  );
  add(
    'bad/S-MEANING/meaning-outside-vocabulary.ink',
    'FAIL',
    'S-MEANING',
    'The meaning "Reviewed" is not in the release-approval vocabulary.',
    await variant({ meaning: 'Reviewed' }),
  );
  const unverified = structuredClone(fx.service[0].statement) as Record<string, any>;
  unverified.predicate.authentication[0].userVerified = false;
  add(
    'bad/S-UV/user-not-verified.ink',
    'FAIL',
    'S-UV',
    'The passkey assertion is recorded without user verification (the service re-signed by a faulty build).',
    reseal(
      with_(
        without(entries, p => p === fx.service[0].path),
        rawRecord(unverified, keys.service),
      ),
      fx,
    ),
  );
  add(
    'bad/S-REVISION/different-revision.ink',
    'FAIL',
    'S-REVISION',
    'The release signature binds commit 7d1e03bb, not the released 9f2c4e1a.',
    await variant({ signedCommit: OTHER_COMMIT }),
  );
  for (const [fault, code] of [
    ['origin', 'S-AUTHN'],
    ['challenge', 'S-AUTHN'],
    ['uv', 'S-UV'],
    ['signature', 'S-AUTHN'],
    ['nonce', 'S-AUTHN'],
    ['audience', 'S-AUTHN'],
    ['subject', 'S-AUTHN'],
    ['expired', 'S-AUTHN'],
    ['alg', 'S-AUTHN'],
    ['token-signature', 'S-AUTHN'],
    ['knowledge', 'S-KNOWLEDGE'],
    ['stale', 'S-KNOWLEDGE'],
    ['role', 'S-ROLE'],
    ['requester', 'S-DISTINCT'],
  ] as const)
    add(`bad/${code}/${fault}.ink`, 'FAIL', code, `Signing evidence defect: ${fault}`, await variant({ fault }));
  add(
    'bad/S-DISTINCT/quorum.ink',
    'FAIL',
    'S-DISTINCT',
    'One signer against a two-person rule',
    await variant({ distinct: 2 }),
  );
  const duplicate = structuredClone(fx.service[0].statement) as Record<string, any>;
  duplicate.predicate.header.recordId = 'ink:duplicate';
  add(
    'bad/S-REPLAY/request.ink',
    'FAIL',
    'S-REPLAY',
    'Repeated signature request and counter',
    reseal(with_(entries, rawRecord(duplicate, keys.service)), fx),
  );
  const ruleCase = async (code: string, rule: NonNullable<Options['rules']>[number]) =>
    add(`bad/${code}/${rule.id}.ink`, 'FAIL', code, `Unsatisfied ${rule.rule}`, await variant({ rules: [rule] }));
  await ruleCase('C-REQ-MISSING', { id: 'missing', rule: 'require', params: { kind: 'periodic-review' } });
  await ruleCase('C-RESULT', {
    id: 'result',
    rule: 'require',
    params: { kind: 'requirement-verification', result: 'fail' },
  });
  await ruleCase('C-LINK', {
    id: 'link',
    rule: 'link',
    params: { kind: 'review', field: 'scope', to: 'approval-signature' },
  });
  await ruleCase('C-OVERDUE', {
    id: 'age',
    rule: 'max-age',
    params: { kind: 'review', field: 'header.issuedAt', days: 1 },
  });
  add(
    'bad/C-POLICY/absent.ink',
    'FAIL',
    'C-POLICY',
    'No governing policy',
    await variant({}, () => ({ policy: undefined })),
  );
  const deviation = nextJig(fx, s => {
    s.predicateType = predicateType('deviation');
    s.predicate = { header: s.predicate.header, disposition: 'open' };
  });
  add(
    'bad/C-DEVIATION-OPEN/open.ink',
    'FAIL',
    'C-DEVIATION-OPEN',
    'Unresolved deviation',
    reseal(with_(entries, rawRecord(deviation, keys.jig)), fx),
  );
  add(
    'good/witness.ink',
    'PASS',
    undefined,
    'Vouched independent witness for the review trail',
    await variant({ witness: 'valid' }),
  );
  for (const witness of ['missing', 'untrusted'] as const)
    add(
      'bad/TM-WITNESS/' + witness + '.ink',
      'FAIL',
      'TM-WITNESS',
      'Required witness ' + witness,
      await variant({ witness }),
    );
  add(
    'bad/S-REVISION/unbound.ink',
    'FAIL',
    'S-REVISION',
    'Release drops the binding class',
    await variant({}, () => ({ bindingClasses: [] })),
  );
  return cases;
}

function tamperedRecord(fx: Fixture, entries: Entries): Uint8Array {
  const review = fx.jig[3];
  const envelope = JSON.parse(decoder.decode(review.bytes));
  const statement = JSON.parse(Buffer.from(envelope.payload, 'base64').toString());
  statement.predicate.outcome = 'rejected';
  envelope.payload = Buffer.from(canonicalJson(statement)).toString('base64');
  const bytes = encoder.encode(canonicalJson(envelope));
  return reseal(
    with_(
      without(entries, p => p === review.path),
      { path: `records/sha256-${hexOf(digestOf(bytes))}.dsse.json`, bytes },
    ),
    fx,
  );
}

function swapToken(entries: Entries): Entries {
  const read = (path: string) => JSON.parse(decoder.decode(entries.get(path)!));
  const first = read('anchors/0001.sigstore.json');
  first.verificationMaterial.timestampVerificationData =
    read('anchors/0002.sigstore.json').verificationMaterial.timestampVerificationData;
  return with_(entries, { path: 'anchors/0001.sigstore.json', bytes: encoder.encode(canonicalJson(first)) });
}

async function replayedAnchor(make: (o?: Options) => Promise<Fixture>, entries: Entries): Promise<Entries> {
  const other = await make({ signedCommit: OTHER_COMMIT, reviewAt: '2026-11-03T16:30:00Z' });
  return with_(entries, { path: 'anchors/0001.sigstore.json', bytes: other.anchors[0].bytes });
}

async function twoHeads(make: (o?: Options) => Promise<Fixture>, entries: Entries): Promise<Entries> {
  const other = await make({ reviewAt: '2026-11-03T16:30:00Z' });
  const second = await createAnchor({
    trail: { name: 'jig/lims', seq: 4, head: other.jig[3].digest },
    anchoredAt: T.anchored,
    signer: keys.jig,
    index: 4,
  });
  return with_(entries, second);
}

function emitterPolicy() {
  const policy = createRecord(
    {
      predicate: 'policy',
      subject: [{ name: 'policy:csv-policy@3-weak', digest: { sha256: '00'.repeat(32) } }],
      body: {
        header: {
          recordId: 'ink:policy/weak',
          system: SYSTEM,
          issuedAt: T.policy,
          issuer: { kind: 'controller', id: 'jig-controller@cfg-17', keyId: keys.jig.keyId },
        },
        id: 'csv-policy',
        version: '3-weak',
        meanings: ['Approved'],
        signatureClasses: [],
        rules: [{ id: 'check', rule: 'require', params: { kind: 'review' } }],
      },
    },
    keys.jig,
  );
  return policy;
}
