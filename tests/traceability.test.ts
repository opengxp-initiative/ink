import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { checkTraceability, loadRegistry, type Registry } from '../scripts/traceability/registry.ts';
import { scanSource } from '../scripts/traceability/tags.ts';
import { scanRustSource } from '../scripts/traceability/rust.ts';
import { joinResults, requirementRows, type Case } from '../scripts/traceability/results.ts';

// @req INK-ING-03
test('the tag gate reports untagged tests, unknown tags, malformed ids and untested high-risk requirements', async () => {
  const registry: Registry = {
    version: 1,
    riskClasses: { high: 'h', medium: 'm', low: 'l' },
    requirements: [
      { id: 'INK-FR-01', group: 'feature', title: 'A', statement: 's', clauses: ['c'], risk: 'high', rationale: 'r' },
      { id: 'INK-FR-02', group: 'feature', title: 'B', statement: 's', clauses: ['c'], risk: 'high', rationale: 'r' },
      { id: 'FR-03', group: 'feature', title: 'C', statement: 's', clauses: ['c'], risk: 'low', rationale: 'r' },
    ],
  };
  const ts = scanSource(
    't.test.ts',
    "// @req INK-FR-01\ntest('tagged', () => {});\ntest('untagged', () => {});\n// @req INK-FR-99\ntest('unknown', () => {});\n",
  );
  const rust = scanRustSource(
    'verifier',
    'a.rs',
    '/// @req INK-FR-01\n#[test]\nfn tagged() {}\n#[test]\nfn untagged() {}\n',
  );
  const problems = checkTraceability(registry, ts, new Set(rust.map(t => t.name)), rust);
  assert.ok(
    problems.some(p => p.includes('"untagged" has no // @req tag')),
    problems.join('\n'),
  );
  assert.ok(problems.some(p => p.includes('unknown requirement tag INK-FR-99')));
  assert.ok(problems.some(p => p.includes('fn untagged has no /// @req tag')));
  assert.ok(problems.some(p => p.includes('malformed id FR-03')));
  assert.ok(problems.some(p => p.includes('INK-FR-02 (B) is high risk and has no test')));
  const real = await loadRegistry(process.cwd());
  assert.ok(real.requirements.length >= 30);
});

// @req INK-ING-03
test('disabled and commented tests cannot cover a high-risk requirement', async () => {
  const registry = await loadRegistry(process.cwd());
  registry.requirements = registry.requirements.filter(r => r.id === 'INK-FR-01');
  for (const call of [
    "test.skip('a',()=>{})",
    "test.todo('b')",
    "test('c',{skip:true},()=>{})",
    "test('d',{todo:'later'},()=>{})",
    "/*\n// @req INK-FR-01\ntest('e',()=>{})\n*/",
  ]) {
    const ts = scanSource('a.test.ts', '// @req INK-FR-01\n' + call);
    assert.ok(
      checkTraceability(registry, ts, new Set()).some(p => p.includes('has no test')),
      call,
    );
  }
  for (const attrs of ['#[test]\n#[ignore]', '#[ignore = "later"]\n#[test]']) {
    const rust = scanRustSource('verifier', 'a.rs', '/// @req INK-FR-01\n' + attrs + '\nfn deferred() {}');
    assert.ok(
      checkTraceability(registry, [], new Set(), rust).some(p => p.includes('has no test')),
      attrs,
    );
  }
});

// @req INK-ING-03
test('a requirement passes only when every linked test and all loop cases pass', async () => {
  const registry = await loadRegistry(process.cwd());
  registry.requirements = registry.requirements.filter(r => r.id === 'INK-FR-01');
  const tests = scanSource('a.test.ts', '// @req INK-FR-01\ntest(`case ${name}`,()=>{})');
  const rust = scanRustSource('verifier', 'a.rs', '/// @req INK-FR-01\n#[test]\nfn paired() {}');
  const verdict = (second: Case['status'], paired?: 'pass' | 'ignored' | 'fail') => {
    const { results } = joinResults(tests, [
      { file: 'a.test.ts', name: 'case A', seconds: 1, status: 'pass' },
      { file: 'a.test.ts', name: 'case B', seconds: 1, status: second },
    ]);
    const cargo = paired ? [{ crate: 'verifier', name: 'paired', status: paired }] : [];
    return requirementRows(registry, results, cargo, rust)[0].verdict;
  };
  assert.equal(verdict('pass', 'pass'), 'pass');
  assert.equal(verdict('skip', 'pass'), 'not-run');
  assert.equal(verdict('pass'), 'not-run');
  assert.equal(verdict('pass', 'ignored'), 'not-run');
  assert.equal(verdict('skip', 'fail'), 'fail');
  assert.equal(verdict('fail', 'pass'), 'fail');
});

// @req INK-ING-03
test('traceability --run writes the failure report and returns a failing exit status', async t => {
  await mkdir('test-report', { recursive: true });
  const dir = await mkdtemp(resolve('test-report/.ink-trace-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const registry = await loadRegistry(process.cwd());
  registry.requirements = registry.requirements.filter(r => r.id === 'INK-FR-01');
  await mkdir(join(dir, 'qualification'));
  await mkdir(join(dir, 'tests'));
  await writeFile(join(dir, 'qualification/requirements.json'), JSON.stringify(registry));
  await writeFile(
    join(dir, 'tests/example.test.ts'),
    "import { test } from 'node:test';\n// @req INK-FR-01\ntest('regression', () => { throw Error('expected failure') });\n",
  );
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  const run = spawnSync(process.execPath, ['--import', 'tsx', resolve('scripts/traceability.ts'), '--run'], {
    cwd: dir,
    env,
    encoding: 'utf8',
  });
  assert.equal(run.status, 1, run.stdout + run.stderr);
  assert.match(run.stdout, /expected failure/);
  const report = JSON.parse(await readFile(join(dir, 'traceability/traceability.json'), 'utf8'));
  assert.deepEqual(report.problems, []);
  assert.equal(report.requirements[0].verdict, 'fail');
});
