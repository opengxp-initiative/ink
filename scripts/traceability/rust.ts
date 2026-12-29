// Adapted from the Pin repository (Apache-2.0, OpenGxP Initiative): scripts/traceability/rust.ts at commit e3010fc.
// Ink changes: registry path, ID pattern, test folders and Rust crate groups; the tag discipline is unchanged.
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

/**
 * Rust tests in several crate roots, one matrix column per crate group. A group either requires a `/// @req ID [ID ...]`
 * doc-comment tag above every `#[test]` or `#[tokio::test]` (the verifier crates in `rust/`, like the
 * node suite) or, for the vendored pin-chain crate, keeps the older rule: the registry's `rust` field names the functions and the
 * check confirms they exist.
 */
export type RustCrate = { name: string; label: string; roots: string[]; packages: string[]; requireTags: boolean };
export type RustTest = { crate: string; file: string; line: number; name: string; tags: string[]; skip: boolean };

export const rustCrates: RustCrate[] = [
  {
    name: 'verifier',
    label: 'Rust (ink-verify, gxp-ink, ink-wasm)',
    roots: ['rust/crates/ink-verify', 'rust/crates/gxp-ink', 'rust/crates/ink-wasm'],
    packages: ['ink-verify', 'gxp-ink', 'ink-wasm'],
    requireTags: true,
  },
  {
    // Vendored verbatim from Pin; its tags name Pin's registry, so the registry's `rust` field cites its tests.
    name: 'pin-chain',
    label: 'Rust (pin-chain, vendored from Pin)',
    roots: ['rust/crates/pin-chain'],
    packages: ['pin-chain'],
    requireTags: false,
  },
];

const TEST_FN = /#\[(?:tokio::)?test(?:\([^)]*\))?\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?(?:async\s+)?fn\s+(\w+)/g;
const TAG = /^\s*\/\/[/!]?\s*@req\s+(.+)$/;
const SKIP_DIRS = new Set(['target', 'fuzz', 'node_modules']);

/** Every `#[test]` function of every crate group, with the tags in the comment and attribute block above it. */
export async function scanRust(root: string, crates = rustCrates): Promise<RustTest[]> {
  const tests: RustTest[] = [];
  for (const crate of crates)
    for (const dir of crate.roots)
      for (const file of await rustFiles(join(root, dir)))
        tests.push(...scanRustSource(crate.name, `${dir}/${file}`, await readFile(join(root, dir, file), 'utf8')));
  return tests;
}

/** The crate group a `--cargo` report belongs to: a group name or one of its package names. */
export function crateGroup(name: string, crates = rustCrates) {
  return crates.find(c => c.name === name || c.packages.includes(name))?.name;
}

export function scanRustSource(crate: string, file: string, source: string): RustTest[] {
  const lines = source.split('\n');
  return [...source.matchAll(TEST_FN)].map(match => {
    const line = source.slice(0, match.index).split('\n').length;
    const before = attributesAbove(lines, line - 1);
    const skip = /#\[ignore\b/.test(match[0]) || before.some(s => /^\s*#\[ignore\b/.test(s));
    const tags = before.flatMap(s => {
      const tag = TAG.exec(s);
      return tag ? tag[1].trim().split(/[\s,]+/) : [];
    });
    return { crate, file, line, name: match[1], tags, skip };
  });
}

/** All test function names, across crates (the registry `rust` field may cite any of them). */
export async function rustTestNames(root: string) {
  return new Set((await scanRust(root)).map(t => t.name));
}

/** Tag problems for the crate groups that require tags; duplicate names would make cargo results ambiguous. */
export function rustTagProblems(tests: RustTest[], known: Set<string>, crates = rustCrates) {
  const problems: string[] = [];
  for (const crate of crates.filter(c => c.requireTags)) {
    const mine = tests.filter(t => t.crate === crate.name);
    const seen = new Set<string>();
    for (const t of mine) {
      const where = `${t.file}:${t.line} fn ${t.name}`;
      if (!t.tags.length) problems.push(`${where} has no /// @req tag`);
      for (const tag of t.tags) if (!known.has(tag)) problems.push(`${where} has unknown requirement tag ${tag}`);
      if (seen.has(t.name)) problems.push(`${where} repeats a test name in the ${crate.name} crates`);
      seen.add(t.name);
    }
  }
  return problems;
}

/** The comment, doc-comment and attribute lines directly above line `index` (the `#[test]` line). */
function attributesAbove(lines: string[], index: number) {
  let start = index;
  while (start > 0 && /^\s*(\/\/|#\[)/.test(lines[start - 1])) start--;
  return lines.slice(start, index);
}

async function rustFiles(dir: string, prefix = ''): Promise<string[]> {
  const entries = await readdir(join(dir, prefix), { withFileTypes: true }).catch(() => []);
  const files: string[] = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const path = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory() && !SKIP_DIRS.has(entry.name)) files.push(...(await rustFiles(dir, path)));
    else if (entry.isFile() && entry.name.endsWith('.rs')) files.push(path);
  }
  return files;
}
