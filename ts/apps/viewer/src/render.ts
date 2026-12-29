import { element, metadata } from './dom.ts';
import { EvidenceIndex, predicate } from './evidence.ts';
import { array, at, scalar, type EvidenceRecord, type Expectations, type Json, type Report } from './types.ts';

const titles: Record<string, string> = {
  'approval-signature': 'Approval signature',
  'change-record': 'Change record',
  'check-receipt': 'Check receipt',
  'periodic-review': 'Periodic review',
  deviation: 'Deviation',
  'configuration-baseline': 'Configuration baseline',
  'factory-qualification': 'Factory qualification',
  'requirement-verification': 'Requirement verification',
  'risk-classification': 'Risk classification',
};

export function renderReport(report: Report, fileDigest: string, expected: Expectations, index?: EvidenceIndex) {
  const view = element('div', undefined, 'stack');
  const reportHeader = element('div', undefined, 'stack');
  reportHeader.append(element('h2', 'Verification report'));
  const entries: [string, string | HTMLElement][] = [
    ['Verifier', [report.verifier.name, report.verifier.version, '·', report.specVersion].join(' ')],
    ['As of', report.asOf],
    ['Bundle digest', element('code', fileDigest)],
    ['Trust roots', report.trustRoots.join(', ')],
    ['Expected policy', expected.policy ? element('code', expected.policy) : 'Unspecified'],
    ['Expected commit', expected.commit ? element('code', expected.commit) : 'Unspecified'],
    ['Required signature', expected.signature || 'Unspecified'],
  ];
  if (index) {
    entries.push(
      ['Manifest digest', element('code', index.evidence.manifestDigest)],
      ['Policy digest', element('code', scalar(at(index.evidence.manifest, 'predicate', 'policy', 'digest')))],
      ['System', report.summary.system ?? 'Unspecified'],
      ['Subjects', report.summary.subjects.join(', ') || 'Unspecified'],
      [
        'Evidence',
        [
          report.summary.records + ' records',
          report.summary.contents + ' content files',
          report.summary.anchors + ' anchors',
        ].join(' · '),
      ],
      ['Record times', report.summary.established + ' established · ' + report.summary.claimed + ' claimed'],
    );
  }
  reportHeader.append(metadata(entries));
  view.append(reportHeader, renderChecks(report));

  const limits = element('section', undefined, 'evidence-group');
  const list = element('ul');
  for (const limitation of report.limits) list.append(element('li', limitation));
  limits.append(element('h3', 'What the verifier did not check'), list);
  view.append(limits);
  return view;
}

function renderChecks(report: Report) {
  const section = element('section', undefined, 'evidence-group');
  const list = element('ul', undefined, 'checks');
  for (const check of report.checks) {
    const row = element('li');
    const title = element('div', undefined, 'check-summary');
    title.append(
      element('span', check.id, 'tab-title'),
      element('span', check.result.replaceAll('-', ' ').toUpperCase()),
    );
    row.append(title);
    if (check.findings.length) {
      const findings = element('ul', undefined, 'findings');
      for (const finding of check.findings) {
        const detail = element('li');
        detail.append(element('code', finding.code), ' ' + finding.message);
        if (finding.path) detail.append(' ', element('code', '[' + finding.path + ']'));
        findings.append(detail);
      }
      row.append(findings);
    }
    list.append(row);
  }
  section.append(element('h3', 'Checks and findings'), list);
  return section;
}

export function renderTrace(index: EvidenceIndex, query: string) {
  const result = document.createDocumentFragment();
  const filter = query.trim().toLowerCase();
  for (const version of index.requirements) {
    if (![version.id, version.digest].some(field => field.toLowerCase().includes(filter))) continue;
    const section = element('article', undefined, 'requirement');
    section.append(
      element('h3', version.id + ' · Version ' + version.version),
      renderPreview(index, 'Requirement version', version.digest),
      recordGroup(index, 'Change records', version.sources),
      recordGroup(index, 'Risk classification', version.risks, 'No linked risk classification in this bundle.'),
      recordGroup(
        index,
        'Verification and test logs',
        [...version.tests, ...version.dependencies],
        'No linked verification in this bundle.',
      ),
      recordGroup(index, 'Reviews', version.reviews, 'No linked review in this bundle.'),
      recordGroup(index, 'Deviations', version.deviations, 'No linked deviation in this bundle.'),
      recordGroup(index, 'Approvals', version.approvals, 'No linked approval in this bundle.'),
    );
    result.append(section);
  }
  if (!result.childNodes.length) {
    result.append(
      element(
        'p',
        filter ? 'No requirement versions match this search.' : 'No requirement versions in this bundle.',
        'muted',
      ),
    );
  }
  return result;
}

export function renderVModel(index: EvidenceIndex) {
  const wrapper = element('div', undefined, 'stack');
  wrapper.append(element('h2', 'V-model evidence'));

  const model = element('div', undefined, 'model');
  const plans = element('section', undefined, 'model-lane');
  const requirements = element('section', undefined, 'evidence-group');
  requirements.append(element('h4', 'Requirement versions'));
  for (const version of index.requirements) {
    requirements.append(renderPreview(index, version.id + ' · Version ' + version.version, version.digest));
  }
  if (!index.requirements.length) requirements.append(element('p', 'No requirement versions in this bundle.', 'muted'));
  plans.append(
    element('h3', 'Definition and risk'),
    recordGroup(
      index,
      'Policy and configuration',
      [...index.kind('policy'), ...index.kind('configuration-baseline')],
      'No listed policy or configuration.',
    ),
    requirements,
    recordGroup(index, 'Risk classification', index.kind('risk-classification'), 'No risk classification records.'),
  );
  const verification = element('section', undefined, 'model-lane');
  verification.append(element('h3', 'Verification'));
  const stageRecords = index.kind('factory-qualification');
  const remaining = new Set(stageRecords);
  for (const [name, pattern] of [
    ['Installation qualification', /^(?:iq|installation)(?:\b|_)/i],
    ['Operational qualification', /^(?:oq|operational)(?:\b|_)/i],
    ['Performance qualification', /^(?:pq|performance)(?:\b|_)/i],
  ] as const) {
    const staged = stageRecords.filter(record =>
      array(predicate(record, 'checks')).some(check => pattern.test(scalar(at(check, 'id')))),
    );
    for (const record of staged) remaining.delete(record);
    verification.append(recordGroup(index, name, staged, 'No evidence labelled for this stage.'));
  }
  verification.append(
    recordGroup(
      index,
      'Other verification evidence',
      [...remaining, ...index.kind('requirement-verification'), ...index.kind('check-receipt')],
      'No other verification records.',
    ),
  );
  model.append(plans, verification);
  const release = recordGroup(
    index,
    'Release approvals',
    index.releaseApprovals,
    'No listed release approval covers the bundle subjects.',
  );
  release.classList.add('release');
  wrapper.append(model, release);
  return wrapper;
}

function recordGroup(index: EvidenceIndex, label: string, records: Iterable<EvidenceRecord>, gap?: string) {
  const group = element('section', undefined, 'evidence-group');
  group.append(element('h4', label));
  let present = false;
  for (const record of records) {
    group.append(renderRecord(index, record));
    present = true;
  }
  if (!present) {
    if (gap) group.append(element('p', gap, 'muted'));
    else group.hidden = true;
  }
  return group;
}

function renderRecord(index: EvidenceIndex, record: EvidenceRecord) {
  const article = element('article', undefined, 'record');
  const header = element('header', undefined, 'record-head');
  const title = titles[record.kind] ?? record.kind[0].toUpperCase() + record.kind.slice(1).replaceAll('-', ' ');
  const id = scalar(predicate(record, 'header', 'recordId'));
  header.append(element('h4', title), element('span', id), element('code', record.digest, 'record-digest'));
  article.append(header);

  const body = element('div', undefined, 'record-body');
  if (record.kind === 'approval-signature') body.append(renderSignature(record));
  if (record.kind === 'deviation') {
    body.append(
      metadata([
        ['Deviation', scalar(predicate(record, 'deviationId'))],
        ['Detected', scalar(predicate(record, 'detectedAt'))],
        ['Classification', scalar(predicate(record, 'classification'))],
        ['Description', scalar(predicate(record, 'description'))],
        ['Impact assessment', scalar(predicate(record, 'impactAssessment'))],
      ]),
    );
  }
  if (record.kind === 'periodic-review') {
    body.append(
      metadata([
        ['Period start', scalar(predicate(record, 'period', 'from'))],
        ['Period end', scalar(predicate(record, 'period', 'to'))],
        ['Conclusion', scalar(predicate(record, 'conclusion'))],
        ['Next due', scalar(predicate(record, 'nextDue'))],
      ]),
    );
    for (const finding of array(predicate(record, 'findings'))) {
      const label = [scalar(at(finding, 'id')), scalar(at(finding, 'severity'))].join(' · ');
      body.append(renderPreview(index, label, scalar(at(finding, 'text'))));
    }
  }
  const result = scalar(
    predicate(record, 'result') ??
      predicate(record, 'outcome') ??
      predicate(record, 'disposition') ??
      predicate(record, 'verdict'),
  );
  if (result) body.append(element('span', 'Recorded outcome: ' + result));
  for (const test of array(predicate(record, 'tests'))) {
    const log = scalar(at(test, 'log'));
    if (log) body.append(renderPreview(index, scalar(at(test, 'id')) + ' test log', log));
  }
  if (record.kind === 'check-receipt') {
    for (const stream of ['stdout', 'stderr']) {
      const digest = scalar(predicate(record, 'outputs', stream));
      if (digest) body.append(renderPreview(index, stream, digest));
    }
  }
  const raw = element('details');
  raw.append(element('summary', 'Read record'), element('pre', JSON.stringify(record.statement, null, 2)));
  body.append(raw);
  article.append(body);
  return article;
}

function renderSignature(record: EvidenceRecord) {
  const manifest = predicate(record, 'manifest');
  return metadata([
    ['Printed name', scalar(at(manifest, 'signer', 'name')) || 'Unspecified'],
    ['User name', scalar(at(manifest, 'signer', 'userId')) || 'Unspecified'],
    ['Role', scalar(at(manifest, 'signer', 'role')) || 'Unspecified'],
    ['Meaning', scalar(at(manifest, 'meaning')) || 'Unspecified'],
    ['Class', scalar(at(manifest, 'class'))],
    ['Manifest digest', element('code', scalar(predicate(record, 'manifestDigest')))],
    ['Signed subjects', element('code', JSON.stringify(at(manifest, 'subjects')))],
    [
      'Signed at',
      [scalar(at(manifest, 'signedAt')), scalar(at(manifest, 'timeZone'))].filter(Boolean).join(' · ') || 'Unspecified',
    ],
  ]);
}

export function renderHistory(index: EvidenceIndex, kind: string) {
  const events = index.history(kind);
  const panel = document.createDocumentFragment();
  panel.append(
    element(
      'h3',
      (kind ? (titles[kind] ?? kind.replaceAll('-', ' ')) : 'All records and policies') + ' · ' + events.length,
    ),
  );
  if (!events.length) {
    panel.append(element('p', 'No matching records in this bundle.', 'muted'));
    return panel;
  }
  panel.append(
    element(
      'p',
      'Sorted by signed issue time in UTC. An anchor bounds when evidence existed. It cannot establish the exact time of an event or the order of independent trails.',
      'muted',
    ),
  );
  const timeline = element('ol', undefined, 'timeline');
  for (const { issuedAt, trail, sequence, record } of events) {
    const item = element('li');
    const time = element('time', issuedAt);
    time.dateTime = issuedAt;
    item.append(time);
    if (trail) item.append(element('span', trail + ' · Sequence ' + sequence, 'muted'));
    item.append(renderRecord(index, record));
    timeline.append(item);
  }
  panel.append(timeline);
  return panel;
}

function renderPreview(index: EvidenceIndex, title: string, digest: string) {
  const view = element('div', undefined, 'preview');
  view.append(element('h4', title), element('code', digest, 'preview-digest'));
  const preview = Object.hasOwn(index.evidence.previews, digest) && index.evidence.previews[digest];
  if (preview) {
    const text = element('details');
    text.append(element('summary', preview.truncated ? 'Read truncated text preview' : 'Read text preview'));
    text.append(element('pre', preview.text));
    view.append(text);
  }
  return view;
}
