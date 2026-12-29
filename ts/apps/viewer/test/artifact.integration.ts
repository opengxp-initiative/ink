import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { readFile, readdir } from 'node:fs/promises';
import test from 'node:test';
import { runViewer } from './harness.ts';

const dist = new URL('../dist/', import.meta.url);
const corpus = new URL('../../../../testdata/conformance/', import.meta.url);
const readFixture = async (path: string) => new File([Uint8Array.from(await readFile(new URL(path, corpus)))], path);

// @req INK-FR-26 INK-INV-07
test('VIEW-01 to VIEW-03 run the packaged WASM and preserve the failure banner across all tabs and print styling', async () => {
  const html = await readFile(new URL('viewer.html', dist), 'utf8');
  assert.deepEqual(await readdir(dist), ['viewer.html']);
  assert.ok(Buffer.byteLength(html) < 20_000_000);
  assert.match(html, /@media print[\s\S]+\.outcome-header\s*\{[^}]*display:\s*table-header-group/);
  const { id, network, finish } = runViewer(html);
  id('bundle').files = [await readFixture('good/release.ink')];
  id('roots').files = [await readFixture('root.pem')];
  id('as-of').value = '2027-07-14T09:00:00Z';
  id('bundle-form').signal('submit');

  assert.equal(id('status').dataset.state, 'working');
  assert.equal(id('view-tabs').hidden, true);
  assert.equal(id('trace-content').textContent, '');
  await finish();

  assert.equal(id('status').dataset.state, 'pass', id('status-description').textContent);
  id('tab-trace').signal('click');
  assert.match(id('trace-content').textContent, /REQ-142\.3/);
  assert.match(id('trace-content').textContent, /baseline fail, candidate pass/);
  assert.match(id('trace-content').textContent, /Approved for release/);
  assert.match(
    id('print-digest').textContent,
    /Bundle digest: sha256:[0-9a-f]{64}Manifest digest: sha256:[0-9a-f]{64}/,
  );

  id('bundle').files = [await readFixture('bad/I-DIGEST/tampered-byte.ink')];
  id('bundle').signal('input');
  assert.equal(id('trace-content').textContent, '');
  id('bundle-form').signal('submit');
  assert.equal(id('status').dataset.state, 'working');
  assert.equal(id('view-tabs').hidden, true);
  await finish();

  for (const view of ['report', 'trace', 'v-model', 'history']) {
    id('tab-' + view).signal('click');
    assert.equal(id(view).hidden, false);
    assert.equal(id('status').dataset.state, 'fail');
    assert.match(id('status-description').textContent, /I-DIGEST/);
    assert.doesNotMatch(id(view).textContent, /REQ-142\.3|Approved for release/);
  }
  assert.match(id('print-digest').textContent, /Bundle digest: sha256:[0-9a-f]{64}/);
  assert.deepEqual(network, []);
});

// @req INK-FR-40 INK-INV-07
test('timeline separates issue dates from review periods, findings and action dates', async () => {
  const { id, finish, network } = runViewer(await readFile(new URL('viewer.html', dist), 'utf8'));
  id('bundle').files = [await readFixture('good/history.ink')];
  id('roots').files = [await readFixture('root.pem')];
  id('as-of').value = '2027-07-14T09:00:00Z';
  id('bundle-form').signal('submit');
  await finish();
  assert.equal(id('status').dataset.state, 'pass');
  id('tab-history').signal('click');
  const history = id('history-content');
  assert.match(history.textContent, /DEV-014.*OQ-14.*action-required.*Approved for release/s);
  id('history-kind').value = 'periodic-review';
  id('history-kind').signal('change');
  assert.match(history.textContent, /quality\/lims · Sequence 3/);
  assert.match(history.textContent, /Next due2027-11-03T16:00:00Z/);
  assert.match(history.textContent, /Check instrument labels at the next rehearsal/);
  assert.doesNotMatch(history.textContent, /DEV-014|Approved for release/);
  id('history-kind').value = 'deviation';
  id('history-kind').signal('change');
  assert.match(history.textContent, /Detected2026-11-03T14:10:00Z/);
  assert.match(history.textContent, /closed-corrected/);
  id('history-kind').value = 'approval-signature';
  id('history-kind').signal('change');
  assert.match(history.textContent, /Manifest digestsha256:[a-f0-9]{64}Signed subjects/);
  id('as-of').value = '2027-11-04T00:00:00Z';
  id('as-of').signal('input');
  assert.equal(history.textContent, '');
  id('bundle-form').signal('submit');
  await finish();
  assert.equal(id('status').dataset.state, 'fail');
  assert.match(id('status-description').textContent, /C-OVERDUE/);
  id('tab-history').signal('click');
  assert.ok(id('history-toolbar').hidden);
  assert.doesNotMatch(history.textContent, /DEV-014|Check instrument labels/);
  assert.deepEqual(network, []);
});

// @req INK-FR-39 INK-FR-31 INK-INV-07
test('a saved review binds the selected policy and commit, including refusals', async () => {
  const { id, finish, downloads, network } = runViewer(await readFile(new URL('viewer.html', dist), 'utf8'));
  id('bundle').files = [await readFixture('good/release.ink')];
  id('roots').files = [await readFixture('root.pem')];
  id('as-of').value = '2027-07-14T09:00:00Z';
  const policy = 'sha256:d23e45cebe30b0abf72cf922f2c3e74379a1ccdab470cf0f44613c1fcff56fa8';
  const commit = '9f2c4e1a5b7d3c6e8f0a1b2c3d4e5f60718293a4';
  id('expected-policy').value = policy;
  id('expected-commit').value = commit;
  id('bundle-form').signal('submit');
  await finish();
  assert.equal(id('status').dataset.state, 'pass');
  assert.ok(id('print-digest').textContent.includes(commit));
  id('save').signal('click');
  const saved = JSON.parse(await downloads[0].text());
  assert.equal(saved.expectedPolicy, policy);
  assert.equal(saved.expectedCommit, commit);
  assert.equal(saved.report.result, 'PASS');
  assert.ok(!('evidence' in saved));
  assert.ok(!('previews' in saved));

  id('expected-commit').value = '1'.repeat(40);
  id('expected-commit').signal('input');
  assert.ok(id('save').hidden);
  assert.equal(id('report').textContent, '');
  id('save').signal('click');
  assert.equal(downloads.length, 1);
  id('expected-policy').value = 'sha256:' + '0'.repeat(64);
  id('bundle-form').signal('submit');
  await finish();
  assert.equal(id('status').dataset.state, 'fail');
  assert.match(id('status-description').textContent, /C-POLICY/);
  assert.match(id('status-description').textContent, /S-REVISION/);
  id('tab-trace').signal('click');
  assert.doesNotMatch(id('trace-content').textContent, /REQ-142/);
  id('save').signal('click');
  assert.equal(JSON.parse(await downloads[1].text()).report.result, 'FAIL');
  id('expected-policy').value = 'short';
  id('expected-policy').signal('input');
  id('bundle-form').signal('submit');
  await finish();
  assert.equal(id('status').dataset.state, 'error');
  assert.ok(id('save').hidden);
  assert.deepEqual(network, []);
});

// @req INK-FR-44 INK-INV-07
test('a recipient can refuse an unbound approval in an otherwise valid bundle', async () => {
  const { id, finish, downloads } = runViewer(await readFile(new URL('viewer.html', dist), 'utf8'));
  id('bundle').files = [await readFixture('good/non-release.ink')];
  id('roots').files = [await readFixture('root.pem')];
  id('as-of').value = '2027-07-14T09:00:00Z';
  id('bundle-form').signal('submit');
  await finish();
  assert.equal(id('status').dataset.state, 'pass');
  id('required-signature').value = 'release-approval';
  id('required-signature').signal('input');
  assert.ok(id('view-tabs').hidden && id('save').hidden);
  id('bundle-form').signal('submit');
  await finish();
  assert.equal(id('status').dataset.state, 'fail');
  assert.match(id('status-description').textContent, /S-REVISION/);
  id('save').signal('click');
  assert.equal(JSON.parse(await downloads[0].text()).requiredSignature, 'release-approval');
  id('tab-history').signal('click');
  assert.doesNotMatch(id('history-content').textContent, /Printed Name A/);
  id('bundle').files = [await readFixture('good/release.ink')];
  id('bundle').signal('input');
  id('bundle-form').signal('submit');
  await finish();
  assert.equal(id('status').dataset.state, 'pass');
  assert.match(id('print-digest').textContent, /Required signature release-approval/);
});

// @req INK-FR-39 INK-FR-21 INK-INV-07
test('the native CLI and shipped viewer produce identical receipts across the conformance corpus', async () => {
  const { id, finish, downloads, network } = runViewer(await readFile(new URL('viewer.html', dist), 'utf8'));
  const manifest = JSON.parse(await readFile(new URL('manifest.json', corpus), 'utf8'));
  const cli = fileURLToPath(
    new URL('../../rust/target/debug/gxp-ink' + (process.platform === 'win32' ? '.exe' : ''), corpus),
  );
  const pem = await readFixture('root.pem');
  id('as-of').value = manifest.asOf;
  for (const { file, root, result, sha256 } of manifest.cases) {
    const fingerprint = root === 'fingerprint';
    const native = spawnSync(
      cli,
      [
        'verify',
        fileURLToPath(new URL(file, corpus)),
        '--trust-root',
        fingerprint ? manifest.rootFingerprint : fileURLToPath(new URL('root.pem', corpus)),
        '--as-of',
        manifest.asOf,
        '--receipt',
      ],
      { encoding: 'utf8' },
    );
    assert.ifError(native.error);
    assert.equal(native.status, result === 'PASS' ? 0 : result === 'FAIL' ? 1 : 3, file);
    id('roots').files = fingerprint ? [] : [pem];
    id('root-text').value = fingerprint ? manifest.rootFingerprint : '';
    id('bundle').files = [await readFixture(file)];
    id('bundle').signal('input');
    id('bundle-form').signal('submit');
    await finish();
    assert.equal(id('status').dataset.state, result.toLowerCase(), file);
    id('save').signal('click');
    const downloaded = await downloads.pop()!.text();
    assert.equal(downloaded, native.stdout, file);
    assert.equal(JSON.parse(downloaded).fileDigest, 'sha256:' + sha256, file);
  }
  assert.deepEqual(network, []);
});
