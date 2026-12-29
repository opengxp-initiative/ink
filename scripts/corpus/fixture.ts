import { artifacts, audience, issuer, rpId, credentialId, userId, kid, type Fault } from './authentication.ts';
import { canonicalDigest, canonicalJson, digestOf, sha256Hex, type Digest } from '@opengxp/kit';
import {
  createAnchor,
  createRecord,
  Emitter,
  publicKeyPem,
  RECORD_PREDICATES,
  signerFromSeed,
  trustedRoot,
  type Anchor,
  type InkRecord,
  type Predicate,
  type Signer,
  type Subject,
  type TimestampAuthority,
} from '@opengxp/ink-format';

/**
 * The synthetic release bundle the corpus is built from: a LIMS release by a fictional manufacturer, with Jig's
 * controller trail, the signature service's trail, a QA policy, authorizations under the organization's root, two
 * timestamped anchors and a supplier's records accepted by cross-authorization. Every key comes from a published seed
 * (sha256 of `ink-test-seed/<name>`): these keys are for tests only and must never sign real records.
 */
export const seedOf = (name: string) => new Uint8Array(Buffer.from(sha256Hex(`ink-test-seed/${name}`), 'hex'));

export const keys = {
  witness: signerFromSeed(seedOf('witness')),
  passkey: signerFromSeed(seedOf('passkey')),
  idp: signerFromSeed(seedOf('idp')),
  root: signerFromSeed(seedOf('root')),
  qa: signerFromSeed(seedOf('qa-policy')),
  jig: signerFromSeed(seedOf('jig-controller')),
  service: signerFromSeed(seedOf('signature-service')),
  attacker: signerFromSeed(seedOf('attacker')),
  supplierRoot: signerFromSeed(seedOf('supplier-root')),
  supplier: signerFromSeed(seedOf('supplier-controller')),
};

export const COMMIT = '9f2c4e1a5b7d3c6e8f0a1b2c3d4e5f60718293a4';
export const OTHER_COMMIT = '7d1e03bb2c4a6e8f0b1d3f5a7c9e0b2d4f6a8c0e';
export const BASE_COMMIT = '3a5c7e9b1d2f4a6c8e0b2d4f6a8c0e1f3b5d7f9a';
export const TREE = 'c0ffee5b7d3c6e8f0a1b2c3d4e5f60718293a4b5';
export const SYSTEM = 'lims';
export const REPO = 'git+https://git.pharma.example/lims';
export const AS_OF = '2027-07-14T09:00:00Z';

export const T = {
  authorized: '2026-11-01T08:00:00Z',
  policy: '2026-11-01T09:00:00Z',
  change: '2026-11-03T09:00:00Z',
  check: '2026-11-03T14:10:00Z',
  verify: '2026-11-03T14:22:07Z',
  review: '2026-11-03T16:00:00Z',
  supplier: '2026-11-03T17:00:00Z',
  signed: '2026-11-04T15:58:40Z',
  anchored: '2026-11-04T16:10:00Z',
  sealed: '2026-11-04T16:15:00Z',
};

export const releaseSubject: Subject[] = [{ name: REPO, digest: { gitCommit: COMMIT } }];

export type Options = {
  wrongAnchorSystem?: boolean;
  fault?: Fault;
  witness?: 'valid' | 'missing' | 'untrusted';
  rules?: Predicate<'policy'>['rules'];
  distinct?: number;
  /** Commit the release signature binds (S-REVISION when not COMMIT). */
  signedCommit?: string;
  /** Overrides the recorded manifest digest (S-MANIFEST). */
  manifestDigest?: Digest;
  /** Signature mode and evidence (S-MODE, S-AUTHN). */
  authMode?: 'passkey+idp' | 'passkey';
  dropIdpEvidence?: boolean;
  meaning?: string;
  /** validUntil of the Jig controller's authorization (T-INTERVAL). */
  jigValidUntil?: string;
  /** Leave out the authorization of the TSA trusted root (T-UNVOUCHED for the timestamp). */
  unvouchedTsa?: boolean;
  /** Issue every authorization with this key instead of the organization's root (T-SELF-ROOTED). */
  authority?: Signer;
  /** issuedAt of the review record (TM-ORDER against its anchor). */
  reviewAt?: string;
  /** Grant the supplier controller a record kind outside the cross-authorization's scope (A-KIND). */
  supplierPredicate?: 'check-receipt' | 'review';
  /** Attach a (synthetic) qualified signature to the release signature (S-QES-ATTACHED). */
  qualified?: boolean;
};

export type Fixture = {
  records: InkRecord[];
  policies: InkRecord<'policy'>[];
  authorizations: InkRecord<'authorization'>[];
  contents: Uint8Array[];
  anchors: Anchor[];
  trustedRoot: Uint8Array;
  policyRef: { id: string; version: string; digest: Digest };
  jig: InkRecord[];
  service: InkRecord[];
  supplier: InkRecord[];
};

const encoder = new TextEncoder();
const content = (value: unknown) => encoder.encode(typeof value === 'string' ? value : canonicalJson(value));

const ALL_RECORDS = [...RECORD_PREDICATES];

export function authorizationOf(
  authority: Signer,
  subject: Predicate<'authorization'>['subject'],
  holder: Predicate<'authorization'>['holder'],
  grants: Predicate<'authorization'>['grants'],
  extra: { validUntil?: string; recordId: string },
): InkRecord<'authorization'> {
  const name = 'keyId' in subject ? `${subject.kind}:${subject.keyId}` : subject.kind;
  const hex =
    subject.kind === 'trusted-root'
      ? subject.digest.slice(7)
      : 'keyId' in subject
        ? sha256Hex(Buffer.from(subject.publicKey, 'base64'))
        : sha256Hex(canonicalJson(subject));
  return createRecord(
    {
      predicate: 'authorization',
      subject: [{ name, digest: { sha256: hex } }],
      body: {
        header: {
          recordId: extra.recordId,
          system: SYSTEM,
          issuedAt: T.authorized,
          issuer: {
            kind: 'authority',
            id: authority === keys.supplierRoot ? 'supplier-root' : 'pharma-root',
            keyId: authority.keyId,
          },
        },
        subject,
        holder,
        grants,
        validFrom: T.authorized,
        ...(extra.validUntil ? { validUntil: extra.validUntil } : {}),
      },
    },
    authority,
  );
}

const keySubject = (s: Signer) => ({
  kind: 'key' as const,
  keyId: s.keyId,
  algorithm: 'ed25519' as const,
  publicKey: s.publicKeySpki,
});

export async function buildFixture(
  tsa: TimestampAuthority,
  tsaChain: Uint8Array[],
  options: Options = {},
): Promise<Fixture> {
  const authority = options.authority ?? keys.root;
  const root = trustedRoot([{ name: 'Ink Test TSA (TEST ONLY)', chain: tsaChain, validFrom: '2026-11-01T00:00:00Z' }]);
  const identity = (subject: Predicate<'authorization'>['subject']) =>
    authorizationOf(
      authority,
      subject,
      { kind: 'organization', id: 'example' },
      { predicates: [], system: SYSTEM },
      { recordId: 'ink:auth/' + subject.kind },
    );
  const authorizations = [
    ...(options.wrongAnchorSystem
      ? [
          authorizationOf(
            authority,
            keySubject(keys.jig),
            { kind: 'controller', id: 'jig-controller@cfg-17' },
            { predicates: ['anchor'], system: 'unrelated' },
            { recordId: 'ink:auth/other-anchor' },
          ),
        ]
      : []),
    ...(options.witness
      ? [
          authorizationOf(
            authority,
            keySubject(keys.witness),
            { kind: 'service', id: 'independent-witness' },
            { predicates: ['witness'], system: SYSTEM },
            { recordId: 'ink:auth/witness' },
          ),
        ]
      : []),
    identity({
      kind: 'person',
      userId,
      printedName: 'Printed Name A',
      roles: [options.fault === 'role' ? 'Unrelated' : 'QA approver'],
    }),
    identity({
      kind: 'credential',
      userId,
      credentialId,
      algorithm: 'EdDSA',
      publicKey: keys.passkey.publicKeySpki,
      rpId,
      origin: 'https://' + rpId,
    }),
    identity({ kind: 'idp', issuer, audience, kid, algorithm: 'EdDSA', publicKey: keys.idp.publicKeySpki }),
    authorizationOf(
      authority,
      keySubject(keys.qa),
      { kind: 'person', id: 'quality-unit' },
      { predicates: ['policy'] },
      { recordId: 'ink:auth/qa' },
    ),
    authorizationOf(
      authority,
      keySubject(keys.jig),
      { kind: 'controller', id: 'jig-controller@cfg-17' },
      {
        predicates: [
          ...ALL_RECORDS.filter(p => p !== 'approval-signature'),
          'bundle',
          ...(options.wrongAnchorSystem ? [] : ['anchor' as const]),
        ],
      },
      { recordId: 'ink:auth/jig', validUntil: options.jigValidUntil },
    ),
    authorizationOf(
      authority,
      keySubject(keys.service),
      { kind: 'service', id: 'signature-service@pharma' },
      { predicates: ['approval-signature', 'anchor'] },
      { recordId: 'ink:auth/service' },
    ),
    authorizationOf(
      authority,
      {
        kind: 'root',
        organization: 'supplier.example',
        keyId: keys.supplierRoot.keyId,
        algorithm: 'ed25519',
        publicKey: keys.supplierRoot.publicKeySpki,
      },
      { kind: 'organization', id: 'supplier.example' },
      { predicates: ['check-receipt', 'anchor'], system: SYSTEM },
      { recordId: 'ink:auth/supplier-root' },
    ),
    authorizationOf(
      keys.supplierRoot,
      keySubject(keys.supplier),
      { kind: 'controller', id: 'supplier-ci@build-4' },
      { predicates: [options.supplierPredicate ?? 'check-receipt', 'anchor'] },
      { recordId: 'ink:auth/supplier-ci' },
    ),
    ...(options.unvouchedTsa
      ? []
      : [
          authorizationOf(
            authority,
            { kind: 'trusted-root', digest: digestOf(root) },
            { kind: 'service', id: 'tsa.example' },
            { predicates: [] },
            { recordId: 'ink:auth/tsa' },
          ),
        ]),
  ];

  const policy = createRecord(
    {
      predicate: 'policy',
      subject: [{ name: 'policy:csv-policy@3', digest: { sha256: sha256Hex('csv-policy v3') } }],
      body: {
        header: {
          recordId: 'ink:policy/csv-policy/3',
          system: SYSTEM,
          issuedAt: T.policy,
          issuer: { kind: 'person', id: 'quality-unit', keyId: keys.qa.keyId },
        },
        id: 'csv-policy',
        version: '3',
        meanings: ['Authored', 'Reviewed', 'Approved', 'Approved for release', 'Accepted risk', 'Responsible (QA)'],
        signatureClasses: [
          {
            class: 'release-approval',
            meanings: ['Approved for release', 'Approved'],
            roles: ['QA approver', 'Process owner'],
            distinctSigners: options.distinct ?? 1,
            requesterMaySign: false,
            authModes: ['passkey+idp'],
          },
          {
            class: 'test-approval',
            meanings: ['Approved'],
            roles: ['Test lead'],
            distinctSigners: 1,
            requesterMaySign: false,
            authModes: ['passkey+idp', 'passkey'],
            passkeyOnlyRationale: digestOf('passkey-only rationale for test-approval (synthetic)'),
          },
        ],
        rules: options.rules ?? [
          { id: 'R3', rule: 'require', params: { kind: 'requirement-verification', result: 'pass', tier: 3 } },
          {
            id: 'source',
            rule: 'link',
            params: { kind: 'requirement-verification', field: 'receipts', to: 'check-receipt' },
          },
          { id: 'unit', rule: 'for-each', params: { kind: 'check-receipt', field: 'result', equals: 'pass' } },
          { id: 'unique', rule: 'distinct', params: { kind: 'check-receipt', field: 'check.id' } },
          { id: 'scope', rule: 'count', params: { kind: 'change-record', min: 1, max: 1 } },
          { id: 'owner', rule: 'issuer-in', params: { kind: 'review', keys: [keys.jig.keyId] } },
          { id: 'age', rule: 'max-age', params: { kind: 'review', field: 'header.issuedAt', days: 365 } },
          {
            id: 'purpose',
            rule: 'meaning-in',
            params: { class: 'release-approval', meanings: ['Approved for release'] },
          },
        ],
        ...(options.witness ? { witness: { required: ['review' as const] } } : {}),
        freshness: { periodicReviewDays: 365 },
      },
    },
    keys.qa,
  );
  const policyRef = { id: 'csv-policy', version: '3', digest: policy.digest };

  const files = {
    requirement: content({
      id: 'REQ-142.3',
      version: 1,
      statement: 'A reason for change is required when an approved record is edited.',
    }),
    impact: content('Edits to approved records now require a reason for change; audit-trail entries record it.'),
    factoryConfig: content({ id: 'cfg-17', model: 'synthetic', policy: 'csv-policy@3' }),
    stdout: content('42 passed, 0 failed (synthetic)\n'),
    log: content('AT-142-03 baseline fail, candidate pass (synthetic)\n'),
    assertion: new Uint8Array(),
    idToken: new Uint8Array(),
    passkeyRationale: content('passkey-only rationale for test-approval (synthetic)'),
    supplierLog: content('supplier build 4: unit tests passed (synthetic)\n'),
    ...(options.qualified
      ? { qes: content('synthetic CAdES signature'), qesReport: content('synthetic QTSP validation report') }
      : {}),
  };

  const jig = new Emitter({
    system: SYSTEM,
    issuer: { kind: 'controller', id: 'jig-controller@cfg-17' },
    signer: keys.jig,
    trail: { name: 'jig/lims' },
    policy: policyRef,
  });
  const commitSubject: Subject[] = [{ name: REPO, digest: { gitCommit: COMMIT } }];
  const change = jig.emit(
    'change-record',
    {
      changeId: 'CHG-2026-0142',
      base: { gitCommit: BASE_COMMIT },
      requirements: [{ id: 'REQ-142.3', version: 1, digest: digestOf(files.requirement) }],
      tier: 3,
      mode: 'controlled',
      impactAssessment: { text: digestOf(files.impact) },
    },
    { subject: [{ name: REPO, digest: { gitCommit: BASE_COMMIT } }], issuedAt: T.change },
  );
  const receipt = jig.emit(
    'check-receipt',
    {
      check: { id: 'unit', kind: 'test' },
      command: { argv: ['npm', 'test'], cwdTree: TREE },
      environment: { image: digestOf('runner-image'), tools: { node: '24.22.1' } },
      exitCode: 0,
      result: 'pass',
      startedAt: T.check,
      finishedAt: T.check,
      outputs: { stdout: digestOf(files.stdout), artifacts: [] },
    },
    { subject: commitSubject, issuedAt: T.check },
  );
  const verification = jig.emit(
    'requirement-verification',
    {
      requirement: { id: 'REQ-142.3', version: 1, digest: digestOf(files.requirement) },
      riskTier: 3,
      tests: [
        {
          id: 'AT-142-03',
          author: 'agent:test-author@cfg-17',
          baseline: 'fail',
          candidate: 'pass',
          log: digestOf(files.log),
        },
      ],
      mutation: { scope: 'changed-lines', score: 0.91, floor: 0.85 },
      runner: { id: 'harness', version: '2026.10.3' },
      factoryConfig: { id: 'cfg-17', digest: digestOf(files.factoryConfig) },
      receipts: [receipt.digest],
      result: 'pass',
      startedAt: T.check,
      finishedAt: T.verify,
    },
    { subject: commitSubject, issuedAt: T.verify },
  );
  const review = jig.emit(
    'review',
    {
      reviewer: { kind: 'agent', config: digestOf(files.factoryConfig) },
      scope: [verification.digest],
      outcome: 'approved',
      findings: [],
      calibration: { corpus: 'review-corpus-v3', detectionRate: 0.82 },
    },
    { subject: commitSubject, issuedAt: options.reviewAt ?? T.review },
  );

  const supplier = new Emitter({
    system: SYSTEM,
    issuer: { kind: 'controller', id: 'supplier-ci@build-4' },
    signer: keys.supplier,
    trail: { name: 'supplier/lims-module' },
    policy: policyRef,
  });
  const supplied = supplier.emit(
    'check-receipt',
    {
      check: { id: 'supplier-unit', kind: 'test' },
      command: { argv: ['cargo', 'test'], cwdTree: TREE },
      environment: { image: digestOf('supplier-image'), tools: { rustc: '1.96.1' } },
      exitCode: 0,
      result: 'pass',
      startedAt: T.supplier,
      finishedAt: T.supplier,
      outputs: { stdout: digestOf(files.supplierLog), artifacts: [] },
    },
    { subject: commitSubject, issuedAt: T.supplier },
  );

  const signature = approval(policyRef, files, options);

  const tokens = { tsa };
  const anchors = [
    await createAnchor({
      trail: { name: 'jig/lims', seq: 4, head: review.digest },
      anchoredAt: T.anchored,
      signer: keys.jig,
      witness: options.witness === 'valid' ? keys.witness : options.witness === 'untrusted' ? keys.attacker : undefined,
      index: 1,
      tsa: tokens.tsa,
    }),
    await createAnchor({
      trail: { name: 'signature-service/pharma', seq: 1, head: signature.digest },
      anchoredAt: T.anchored,
      signer: keys.service,
      index: 2,
      tsa: tokens.tsa,
    }),
    await createAnchor({
      trail: { name: 'supplier/lims-module', seq: 1, head: supplied.digest },
      anchoredAt: T.anchored,
      signer: keys.supplier,
      index: 3,
      tsa: tokens.tsa,
    }),
  ];
  return {
    records: [change, receipt, verification, review, signature, supplied],
    policies: [policy],
    authorizations,
    contents: Object.values(files),
    anchors,
    trustedRoot: root,
    policyRef,
    jig: [change, receipt, verification, review],
    service: [signature],
    supplier: [supplied],
  };
}

/** The release signature, made the way the signature service makes it (default mode: passkey plus IdP). */
function approval(
  policyRef: Fixture['policyRef'],
  files: Record<string, Uint8Array>,
  options: Options,
): InkRecord<'approval-signature'> {
  const mode = options.authMode ?? 'passkey+idp';
  const manifest = {
    authMode: mode,
    class: 'release-approval',
    meaning: options.meaning ?? 'Approved for release',
    policy: policyRef,
    requester: { userId: options.fault === 'requester' ? userId : 'requester-1' },
    requestId: 'sr-2026-1104-0031',
    signedAt: T.signed,
    signer: { name: 'Printed Name A', role: 'QA approver', userId: 'qa-approver-1' },
    subjects: [{ gitCommit: options.signedCommit ?? COMMIT, repo: REPO }],
    timeZone: 'Europe/Berlin',
  };
  const digest = canonicalDigest(manifest);
  const evidence = artifacts(digest, T.signed, keys.passkey, keys.idp, options.fault);
  files.assertion = evidence.assertion;
  files.idToken = evidence.idToken;
  const authentication: Predicate<'approval-signature'>['authentication'] = [
    {
      method: 'webauthn',
      credentialId: 'Kx9-synthetic',
      userVerified: true,
      challenge: digest,
      assertion: digestOf(files.assertion),
    },
  ];
  if (mode === 'passkey+idp' && !options.dropIdpEvidence)
    authentication.push({
      method: 'oidc',
      idToken: digestOf(files.idToken),
      nonce: digest,
      authTime: evidence.authTime,
      amr: evidence.amr,
      issuer,
    });
  const service = new Emitter({
    system: SYSTEM,
    issuer: { kind: 'service', id: 'signature-service@pharma' },
    signer: keys.service,
    trail: { name: 'signature-service/pharma' },
    policy: policyRef,
  });
  const qualified = files.qes
    ? {
        level: 'QES' as const,
        format: 'CAdES-detached',
        provider: 'QTSP Example (synthetic)',
        covers: digest,
        signature: digestOf(files.qes),
        validationReport: digestOf(files.qesReport),
      }
    : undefined;
  return service.emit(
    'approval-signature',
    {
      manifest,
      manifestDigest: options.manifestDigest ?? digest,
      authentication,
      chain: { seq: 1, prev: `sha256:${'0'.repeat(64)}` },
      ...(qualified ? { qualified } : {}),
    },
    { subject: [{ name: REPO, digest: { gitCommit: options.signedCommit ?? COMMIT } }], issuedAt: T.signed },
  );
}

/** SPKI PEM of the organization's root: what an auditor is handed out of band. */
export const rootPem = () => publicKeyPem(keys.root.publicKey);
