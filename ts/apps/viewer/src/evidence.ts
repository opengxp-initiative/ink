import { array, at, object, scalar, type Evidence, type EvidenceRecord, type Json } from './types.ts';

type RequirementVersion = {
  id: string;
  version: string;
  digest: string;
  sources: EvidenceRecord[];
  risks: Set<EvidenceRecord>;
  tests: Set<EvidenceRecord>;
  dependencies: Set<EvidenceRecord>;
  reviews: Set<EvidenceRecord>;
  deviations: Set<EvidenceRecord>;
  approvals: Set<EvidenceRecord>;
};

export function predicate(record: EvidenceRecord, ...path: string[]): Json | undefined {
  return at(record.statement, 'predicate', ...path);
}

export class EvidenceIndex {
  readonly byKind = new Map<string, EvidenceRecord[]>();
  readonly byDigest = new Map<string, EvidenceRecord>();
  readonly requirements: RequirementVersion[];
  readonly releaseApprovals: EvidenceRecord[];

  constructor(readonly evidence: Evidence) {
    for (const record of evidence.records) {
      this.byDigest.set(record.digest, record);
      this.indexKind(record);
    }

    this.releaseApprovals = this.findReleaseApprovals();
    this.requirements = this.findRequirements();
  }

  kind(name: string) {
    return this.byKind.get(name) ?? [];
  }

  /** Issuer times are UTC. Preserve trail order at equal instants and avoid inferring causality across trails. */
  history(kind: string) {
    const records = kind ? this.kind(kind) : this.evidence.records;
    return records
      .map(record => {
        const issuedAt = scalar(predicate(record, 'header', 'issuedAt'));
        const trail = scalar(predicate(record, 'header', 'trail', 'name'));
        const sequence = Number(predicate(record, 'header', 'trail', 'seq') ?? 0);
        return { record, issuedAt, trail, sequence, millis: Date.parse(issuedAt) };
      })
      .sort(
        (a, b) =>
          a.millis - b.millis ||
          a.trail.localeCompare(b.trail, 'en') ||
          a.sequence - b.sequence ||
          a.record.digest.localeCompare(b.record.digest, 'en'),
      );
  }

  private indexKind(record: EvidenceRecord) {
    const records = this.byKind.get(record.kind);
    if (records) records.push(record);
    else this.byKind.set(record.kind, [record]);
  }

  private findReleaseApprovals() {
    const binding = at(this.evidence.manifest, 'predicate', 'bindingClasses');
    const classes = new Set(Array.isArray(binding) ? binding : ['release-approval']);
    const wanted = subjects(this.evidence.manifest).flat();
    return this.kind('approval-signature').filter(record => {
      if (!classes.has(predicate(record, 'manifest', 'class') ?? null)) return false;
      return covers(signatureSubjects(record), wanted);
    });
  }

  private findRequirements() {
    const versions = new Map<string, RequirementVersion>();
    for (const source of this.kind('change-record')) {
      for (const member of array(predicate(source, 'requirements'))) {
        addVersion(versions, member)?.sources.push(source);
      }
    }
    for (const source of this.kind('requirement-verification')) {
      addVersion(versions, predicate(source, 'requirement'))?.tests.add(source);
    }

    const reviews = this.groupByReference(this.kind('review'), input => array(predicate(input, 'scope')));
    const risks = this.groupByReference(this.kind('risk-classification'), input => [
      predicate(input, 'item', 'digest'),
    ]);
    const deviations = this.groupByReference(this.kind('deviation'), input => {
      const affected = array(predicate(input, 'affects')).filter(object);
      return affected.flatMap(subject =>
        Object.entries(subject).flatMap(([key, value]) =>
          typeof value === 'string' ? [value, key + ':' + value] : [],
        ),
      );
    });

    for (const version of versions.values()) this.linkRequirement(version, reviews, risks, deviations);
    return [...versions.values()].sort(
      (a, b) => a.id.localeCompare(b.id) || a.version.localeCompare(b.version, undefined, { numeric: true }),
    );
  }

  private linkRequirement(
    version: RequirementVersion,
    reviews: Map<string, Set<EvidenceRecord>>,
    risks: Map<string, Set<EvidenceRecord>>,
    deviations: Map<string, Set<EvidenceRecord>>,
  ) {
    for (const risk of risks.get(version.digest) ?? []) version.risks.add(risk);
    for (const source of [...version.sources, ...version.tests]) {
      const risk = this.byDigest.get(scalar(predicate(source, 'riskRecord')));
      if (risk?.kind === 'risk-classification') version.risks.add(risk);
    }
    for (const test of version.tests) {
      const receipts = array(predicate(test, 'receipts'));
      this.addRecords(version.dependencies, receipts, 'check-receipt');
      const approvals = array(predicate(test, 'tests')).map(run => at(run, 'approvedBy'));
      this.addRecords(version.approvals, approvals, 'approval-signature');
      for (const release of this.releaseApprovals) {
        if (subjects(test.statement).some(subject => covers(signatureSubjects(release), subject))) {
          version.approvals.add(release);
        }
      }
    }
    for (const review of reviews.get(version.digest) ?? []) version.reviews.add(review);
    for (const related of [...version.sources, ...version.tests, ...version.risks, ...version.dependencies]) {
      for (const review of reviews.get(related.digest) ?? []) version.reviews.add(review);
    }
    for (const digest of [version.digest, ...[...version.tests].map(record => record.digest)]) {
      for (const deviation of deviations.get(digest) ?? []) version.deviations.add(deviation);
    }
    for (const risk of version.risks) {
      this.addRecords(version.approvals, [predicate(risk, 'decision')], 'approval-signature');
    }
    for (const deviation of version.deviations) {
      this.addRecords(version.approvals, array(predicate(deviation, 'approvals')), 'approval-signature');
    }
    for (const review of version.reviews) {
      this.addRecords(
        version.approvals,
        array(predicate(review, 'findings')).map(finding => at(finding, 'dispositionBy')),
        'approval-signature',
      );
    }
  }

  private groupByReference(records: EvidenceRecord[], references: (record: EvidenceRecord) => (Json | undefined)[]) {
    const grouped = new Map<string, Set<EvidenceRecord>>();
    for (const record of records) {
      for (const ref of references(record)) {
        const key = scalar(ref);
        if (!key) continue;
        const matches = grouped.get(key);
        if (matches) matches.add(record);
        else grouped.set(key, new Set([record]));
      }
    }
    return grouped;
  }

  private addRecords(target: Set<EvidenceRecord>, references: (Json | undefined)[], kind: string) {
    for (const digest of references) {
      const record = this.byDigest.get(scalar(digest));
      if (record?.kind === kind) target.add(record);
    }
  }
}

function addVersion(versions: Map<string, RequirementVersion>, member: Json | undefined) {
  const id = scalar(at(member, 'id'));
  const version = scalar(at(member, 'version'));
  const digest = scalar(at(member, 'digest'));
  if (!id || !version || !digest) return undefined;
  const key = JSON.stringify([id, version, digest]);
  let saved = versions.get(key);
  if (!saved) {
    saved = {
      id,
      version,
      digest,
      sources: [],
      risks: new Set(),
      tests: new Set(),
      dependencies: new Set(),
      reviews: new Set(),
      deviations: new Set(),
      approvals: new Set(),
    };
    versions.set(key, saved);
  }
  return saved;
}

function subjects(statement: Json) {
  return array(at(statement, 'subject'))
    .map(subject => at(subject, 'digest'))
    .filter(object)
    .map(digests);
}

function signatureSubjects(record: EvidenceRecord) {
  return new Set(
    array(predicate(record, 'manifest', 'subjects'))
      .filter(object)
      .flatMap(digests),
  );
}

function digests(subject: Record<string, Json>) {
  return Object.entries(subject)
    .filter(([, value]) => typeof value === 'string')
    .map(pair => JSON.stringify(pair));
}

function covers(approval: Set<string>, subject: string[]) {
  return subject.length > 0 && subject.every(digest => approval.has(digest));
}
