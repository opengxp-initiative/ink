// Adapted from the Pin repository (Apache-2.0, OpenGxP Initiative): scripts/traceability/registry.ts at commit e3010fc.
// Ink changes: registry path, ID pattern, test folders and Rust crate groups; the tag discipline is unchanged.
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { rustTagProblems, type RustTest } from './rust.ts';
import type { TaggedTest } from './tags.ts';

export { rustTestNames } from './rust.ts';

export type Risk = 'high' | 'medium' | 'low';

export interface Requirement {
  id: string;
  group: 'invariant' | 'feature' | 'engineering';
  title: string;
  statement: string;
  clauses: string[];
  risk: Risk;
  rationale: string;
  /** Rust test functions in an untagged crate group (vendored pin-chain) that verify this requirement. */
  rust?: string[];
  /** How the requirement is verified when no automated test can (hardware, signing, deployment). */
  manual?: string;
  /** A known shortfall the matrix must show next to the tests. */
  gap?: string;
}

export interface Registry {
  version: number;
  riskClasses: Record<Risk, string>;
  requirements: Requirement[];
}

export const registryPath = 'qualification/requirements.json';
const ID = /^INK-(FR|INV|ING)-\d{2}$/;

export async function loadRegistry(root: string): Promise<Registry> {
  return JSON.parse(await readFile(join(root, registryPath), 'utf8'));
}

/**
 * The gate the brief asks for. Empty means: every test is tagged, every tag is a known requirement, and every
 * high-risk requirement has at least one automated test (node, a tagged Rust test, or a Rust test the registry names).
 */
export function checkTraceability(
  registry: Registry,
  tests: TaggedTest[],
  rust: Set<string>,
  rustTests: RustTest[] = [],
): string[] {
  const problems = registryProblems(registry, rust);
  const known = new Set(registry.requirements.map(r => r.id));
  for (const t of tests) {
    const where = `${t.file}:${t.line} "${t.title}"`;
    if (!t.tags.length) problems.push(`${where} has no // @req tag`);
    for (const tag of t.tags) if (!known.has(tag)) problems.push(`${where} has unknown requirement tag ${tag}`);
  }
  problems.push(...rustTagProblems(rustTests, known));
  const tagged = new Set([...tests, ...rustTests].filter(t => !t.skip).flatMap(t => t.tags));
  const enabledRust = rustTests.length
    ? new Set(rustTests.filter(t => t.crate === 'pin-chain' && !t.skip).map(t => t.name))
    : rust;
  for (const r of registry.requirements)
    if (r.risk === 'high' && !tagged.has(r.id) && !r.rust?.some(name => enabledRust.has(name)))
      problems.push(`${r.id} (${r.title}) is high risk and has no test`);
  return problems;
}

function registryProblems(registry: Registry, rust: Set<string>) {
  const problems: string[] = [];
  const seen = new Set<string>();
  for (const r of registry.requirements) {
    if (!ID.test(r.id)) problems.push(`Registry: malformed id ${r.id}`);
    if (seen.has(r.id)) problems.push(`Registry: duplicate id ${r.id}`);
    seen.add(r.id);
    if (!['high', 'medium', 'low'].includes(r.risk)) problems.push(`Registry: ${r.id} has risk ${r.risk}`);
    if (!r.statement || !r.clauses?.length || !r.rationale) problems.push(`Registry: ${r.id} is incomplete`);
    for (const name of r.rust ?? [])
      if (!rust.has(name)) problems.push(`Registry: ${r.id} cites Rust test ${name}, which does not exist`);
  }
  return problems;
}
