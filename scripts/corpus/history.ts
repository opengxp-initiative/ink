import { digestOf } from '@opengxp/kit';
import { createAnchor, Emitter, type BundleInput, type TimestampAuthority } from '@opengxp/ink-format';
import { COMMIT, keys, releaseSubject, SYSTEM, T, type Fixture } from './fixture.ts';

/** A distinct, timestamped controller trail. The displayed review dates differ from the issue times. */
export async function reviewHistory(
  input: BundleInput,
  policy: Fixture['policyRef'],
  tsa: TimestampAuthority,
): Promise<BundleInput> {
  const issuer = new Emitter({
    system: SYSTEM,
    issuer: { kind: 'controller', id: 'jig-controller@cfg-17' },
    signer: keys.jig,
    trail: { name: 'quality/lims' },
    policy,
  });
  const deviation = issuer.emit(
    'deviation',
    {
      deviationId: 'DEV-014',
      detectedAt: T.check,
      description: 'The rehearsal log used an obsolete instrument label.',
      classification: 'minor',
      affects: [{ gitCommit: COMMIT }],
      impactAssessment: 'The corrected label refers to the same instrument.',
      draftedBy: { kind: 'controller' },
      disposition: 'closed-corrected',
      approvals: [],
    },
    { subject: releaseSubject, issuedAt: T.verify },
  );
  const check = input.records.find(record => record.predicate === 'check-receipt')!;
  const qualification = issuer.emit(
    'factory-qualification',
    {
      target: { kind: 'software-factory', id: 'jig-controller', version: 'cfg-17' },
      checks: [{ id: 'OQ-14', requirementIds: ['REQ-142.3'], result: 'pass', evidence: [check.digest] }],
      verdict: 'pass',
      runner: { version: '2026.10.3' },
    },
    { subject: releaseSubject, issuedAt: '2026-11-03T15:00:00Z' },
  );
  const finding = new TextEncoder().encode('Check instrument labels at the next rehearsal.');
  const review = issuer.emit(
    'periodic-review',
    {
      system: SYSTEM,
      period: { from: T.policy, to: T.review },
      inputs: [deviation.digest, qualification.digest],
      findings: [{ id: 'F-1', severity: 'minor', text: digestOf(finding) }],
      conclusion: 'action-required',
      nextDue: '2027-11-03T16:00:00Z',
      approvals: [],
    },
    { subject: releaseSubject, issuedAt: T.review },
  );
  const anchor = await createAnchor({
    trail: { name: issuer.head.name, seq: issuer.head.seq, head: issuer.head.digest },
    anchoredAt: T.anchored,
    signer: keys.jig,
    index: 4,
    tsa,
  });
  return {
    ...input,
    records: [...input.records, deviation, qualification, review],
    contents: [...input.contents, { bytes: finding }],
    anchors: [...input.anchors, anchor],
  };
}
